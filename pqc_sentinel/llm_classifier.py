"""
Optional LLM-assisted migration classifier (experimental).

The rule classifier (migration_classifier.py) fails when the answer depends on something outside the code: who runs
the other end, whether a chip ROM or an HSM verifies the signature, which spec a format follows. This module asks a
language model to read what a maintainer would read (the code around each finding, the callers, the README and docs)
and to answer the labeling guide's question with **cited evidence**:

    first thing that has to change before this call can use PQ/hybrid crypto?
    change_code | upgrade_library | blocked_protocol | already_hybrid | needs_review (+ one question for a human)

Safety rails, so the model can't just make things up:
  * every committed answer must quote at least one piece of evidence that appears verbatim in the context we sent;
    if none does, the answer becomes needs_review (best_guess keeps the model's class);
  * `confidence: low` answers also become needs_review;
  * on any API/parse failure the rule classification is kept unchanged (rule name gets "+llm-failed",
    classified_by "rules-fallback", and every report format says so).

Backends (stdlib only, no new dependencies):
  * "openai": any OpenAI-compatible /chat/completions endpoint. Defaults point at Google's free Gemini API
    (https://generativelanguage.googleapis.com/v1beta/openai, key in GEMINI_API_KEY). Also works with a local
    Ollama (http://localhost:11434/v1, no key) or any other compatible server.
  * "anthropic": the Claude Messages API (key in ANTHROPIC_API_KEY).

Responses are cached on disk by sha256(model + prompt), so re-running a scan doesn't re-query.
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field, replace
from pathlib import Path

from pqc_sentinel import migration_rules as R

CLASSES = ["change_code", "upgrade_library", "blocked_protocol", "already_hybrid", "needs_review"]
PROMPT_VERSION = "llm-v4"

GEMINI_OPENAI_BASE = "https://generativelanguage.googleapis.com/v1beta/openai"


@dataclass
class LLMConfig:
    provider: str = "openai"                    # "openai" (OpenAI-compatible) | "anthropic"
    base_url: str = GEMINI_OPENAI_BASE
    model: str = "gemini-3.5-flash"
    api_key_env: str = "GEMINI_API_KEY"         # "" = no key (e.g. local Ollama)
    cache_dir: str = ".pqc-sentinel-llm-cache"  # "" = no cache
    min_interval: float = 0.0                   # seconds between requests (free tiers: ~6-7 s for 10 RPM)
    max_retries: int = 6
    max_calls: int = 0                          # 0 = no cap; else stop calling after this many new calls
    timeout: float = 400.0
    max_findings_per_call: int = 12
    temperature: float = 0.0
    dry_run: bool = False                       # build prompts, don't call (for sizing / tests)
    transport: object = None                    # test hook: callable(prompt_system, prompt_user) -> str
    stats: dict = field(default_factory=lambda: {"calls": 0, "cached": 0, "failed": 0, "prompt_chars": 0})


# ---------------------------------------------------------------- the rulebook, condensed for the model
GUIDE = """You classify uses of classical public-key cryptography (RSA, DSA, DH, ECDSA, ECDH, X25519/X448, \
Ed25519/Ed448) in a Python repository by the FIRST thing that has to change before that call site can use a \
post-quantum or hybrid algorithm (ML-KEM, ML-DSA), from the point of view of THIS repository's maintainers.

Classes:
- change_code: this repo's own code. Maintainers can ship a PQ/hybrid option themselves now.
- upgrade_library: a dependency that implements the protocol for this repo is what lacks PQ; the fix is a newer or \
different version of it, with at most a small config change here.
- blocked_protocol: a spec, or a party outside this repo's maintainers/users/operators, fixes the algorithm. Nothing \
here can move until they do.
- already_hybrid: the call only ever runs as the classical half of a hybrid with ML-KEM/ML-DSA (same branch).
- needs_review: you cannot tell from the context given. Then ask ONE short question a maintainer can answer.

Decision procedure, first match wins:
1. Hybrid half that always runs with ML-KEM/ML-DSA -> already_hybrid.
2. This repo (or the dependency doing this op) ALREADY offers a PQ/hybrid option for this same operation; the \
classical path stays for peers -> blocked_protocol.
3. Own protocol: the project defines the format AND ships both producer and consumer, and no independent \
implementation must interoperate -> change_code. NOT own protocol: being a client of someone else's service; \
implementing a spec with several independent implementations (SSH, TLS, JOSE, KMIP, SAML, DNSSEC, WAMP, Matrix...); \
a key format the project hands to third-party tools.
4. Fixed from outside: the spec has no usable PQ option, or the algorithm is decided by a party that is not this \
repo's maintainers, users or operators (an external IdP or cloud/SaaS API whose tokens or request signatures it \
dictates, browsers/WebPKI clients that must accept certificates, hardware tokens, TPMs, \
FIDO authenticators; consensus rules; public Sigstore) -> blocked_protocol. This beats step 5.
5. Inside a dependency: the repo hands the work to a library/tool that implements the protocol and that \
dependency lacks PQ (JOSE libraries without ML-DSA when this repo picks the algorithm, SSH via paramiko/libssh, \
OpenPGP via gpg/gpgv/python-gnupg, TLS keys installed through pyOpenSSL/Twisted) -> upgrade_library.
6. Otherwise -> change_code (the repo calls primitives and picks the type itself, or implements a spec that already \
has a PQ option and hasn't added it).

Tie-breakers: a repo that IS an implementation of a spec that already has a PQ option (JOSE, OpenPGP, \
SSH, TLS 1.3) and lacks it -> change_code, not blocked_protocol. Check the 'PQ already in this repo' section for \
step 2. A load/verify that only serves one feature gets that feature's class. Switching primitives inside the \
repo's own format is code work (change_code). For a LIBRARY, "who picks the algorithm" means which algorithms it \
offers its callers. Outside party AND missing library -> blocked_protocol.
Facts (late 2026): pyca/cryptography has ML-KEM and ML-DSA; PyJWT and Authlib have no ML-DSA; GnuPG has no PQ \
signatures (the PQC OpenPGP draft with ML-KEM/ML-DSA is approved; PGP implementations can add it); OpenSSH has ssh-mldsa44-ed25519 and mlkem768x25519 kex; JOSE JWS/JWK has ML-DSA registered (RFC 9964), \
so a repo that IS a JOSE/JWT library without ML-DSA can add it itself (change_code) while JWE key management \
(RSA-OAEP, ECDH-ES) has no PQ algorithm (blocked_protocol); \
DKIM defines only rsa-sha256 and ed25519-sha256.

Rules for your answer:
- Use ONLY the context given. Quote evidence VERBATIM (short exact substrings, max 200 chars) from the context and \
name where it came from ("path/to/file.py:LINE", "README", "docs/...:LINE", "pyproject"). Quotes that are not \
in the context are discarded and your answer is then treated as needs_review.
- If the deciding fact (who verifies, who decides, which spec) is not in the context, answer needs_review with your \
best guess in "best_guess" and one question in "question" (e.g. "Do you control the server that verifies these \
signatures?").
Reply with JSON only."""

SCHEMA = """{"findings": [{"id": "<finding id>", "class": "change_code|upgrade_library|blocked_protocol|\
already_hybrid|needs_review", "step": 1-6 or null, "decided_by": "<who/what decides the algorithm, few words>", \
"evidence": [{"source": "<where>", "quote": "<exact text>"}], "confidence": "high|medium|low", \
"best_guess": "<class, only for needs_review>", "question": "<one question, only for needs_review>"}]}"""


# ---------------------------------------------------------------- context gathering
def _read(path) -> str:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def find_project_root(path: str) -> str:
    p = Path(path).resolve()
    p = p if p.is_dir() else p.parent
    for d in [p, *p.parents]:
        if any((d / m).exists() for m in (".git", "pyproject.toml", "setup.py", "setup.cfg")):
            return str(d)
    return str(p)


def _readme(root: Path, limit=3500) -> str:
    for name in ("README.md", "README.rst", "README.txt", "README", "readme.md", "Readme.md", "README.markdown"):
        t = _read(root / name)
        if t:
            return t[:limit]
    return ""


def _description(root: Path) -> str:
    for name in ("pyproject.toml", "setup.cfg", "setup.py", "PKG-INFO"):
        t = _read(root / name)
        m = re.search(r"""^\s*(?:description|Summary)\s*[=:]\s*["']?([^\n"']{5,300})""", t, re.M | re.I)
        if m:
            return m.group(1).strip()
        m = re.search(r"""description\s*=\s*["']([^"']{5,300})["']""", t)
        if m:
            return m.group(1).strip()
    return ""


_DOC_EXT = (".md", ".rst", ".txt")


def _doc_hits(root: Path, terms, limit=14, max_files=400) -> list:
    terms = [t for t in dict.fromkeys(terms) if t and len(t) >= 4]
    if not terms:
        return []
    rx = re.compile("|".join(re.escape(t) for t in terms), re.I)
    hits, seen = [], 0
    cands = [p for p in root.rglob("*") if p.suffix.lower() in _DOC_EXT and p.is_file()
             and not any(part.startswith(".") or part in ("node_modules", "site-packages") for part in p.parts)]
    cands.sort(key=lambda p: (0 if "doc" in str(p).lower() else 1, len(p.parts), str(p)))
    for p in cands[:max_files]:
        seen += 1
        for i, line in enumerate(_read(p).splitlines(), 1):
            if rx.search(line) and len(line.strip()) > 20:
                hits.append(f"{p.relative_to(root).as_posix()}:{i}: {line.strip()[:240]}")
                if len(hits) >= limit:
                    return hits
    return hits


def _enclosing(tree, line):
    best = None
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            end = getattr(node, "end_lineno", node.lineno)
            if node.lineno <= line <= end and (best is None or node.lineno >= best.lineno):
                if not isinstance(node, ast.ClassDef) or best is None:
                    best = node
    return best


def _numbered(lines, a, b) -> str:
    return "\n".join(f"{n:5d}  {lines[n - 1]}" for n in range(max(1, a), min(len(lines), b) + 1))


def _callers(root: Path, names, files, limit=6) -> list:
    names = [n for n in dict.fromkeys(names) if n and len(n) > 3 and not n.startswith("__")]
    if not names:
        return []
    rx = re.compile(r"\b(" + "|".join(re.escape(n) for n in names) + r")\s*\(")
    out = []
    for f in files:
        for i, line in enumerate(_read(f).splitlines(), 1):
            if rx.search(line) and not re.match(r"\s*(async\s+)?def\s", line):
                try:
                    rel = Path(f).resolve().relative_to(root).as_posix()
                except ValueError:
                    rel = str(f)
                out.append(f"{rel}:{i}: {line.strip()[:200]}")
                if len(out) >= limit:
                    return out
    return out


_PQ_RX = re.compile(r"ml[-_]?dsa|ml[-_]?kem|mlkem|mldsa|dilithium|kyber|slh[-_]?dsa|sphincs|falcon|x25519mlkem", re.I)


def _pq_hits(root: Path, files, limit=8) -> list:
    """Lines in the repo's own code that mention a PQ algorithm (for guide step 2: PQ already offered)."""
    out = []
    for f in files:
        for i, line in enumerate(_read(f).splitlines(), 1):
            if _PQ_RX.search(line):
                try:
                    rel = Path(f).resolve().relative_to(root.resolve()).as_posix()
                except ValueError:
                    rel = str(f)
                out.append(f"{rel}:{i}: {line.strip()[:200]}")
                if len(out) >= limit:
                    return out
    return out


def build_context(group, root: str, project_files) -> tuple[str, dict]:
    """Context text for one file's findings, and {finding_id: finding}. group = [(fid, finding, rule_cls)]."""
    rootp = Path(root)
    path = group[0][1].file
    src = _read(path)
    lines = src.splitlines()
    try:
        tree = ast.parse(src)
    except SyntaxError:
        tree = None
    rel = Path(path).resolve().relative_to(rootp.resolve()).as_posix() if Path(path).resolve().is_relative_to(rootp.resolve()) else path
    parts = [f"# Repository: {rootp.name}"]
    desc = _description(rootp)
    if desc:
        parts.append(f"## pyproject/setup description\n{desc}")
    rd = _readme(rootp)
    if rd:
        parts.append(f"## README (start)\n{rd}")
    head_end = 0
    for i, l in enumerate(lines[:80], 1):
        if l.startswith(("import ", "from ")) or (i < 25):
            head_end = i
    parts.append(f"## {rel}: module start (docstring and imports)\n{_numbered(lines, 1, head_end)}")
    shown, funcs = set(), []
    for fid, f, rc in group:
        node = _enclosing(tree, f.line) if tree else None
        if node is not None:
            a, b = node.lineno, getattr(node, "end_lineno", node.lineno)
            funcs.append(node.name)
            if b - a > 90:
                a, b = max(node.lineno, f.line - 40), min(b, f.line + 40)
        else:
            a, b = f.line - 25, f.line + 25
        if (a, b) in shown:
            continue
        shown.add((a, b))
        parts.append(f"## {rel} lines {a}-{b}\n{_numbered(lines, a, b)}")
    callers = _callers(rootp, funcs, project_files)
    if callers:
        parts.append("## Where these functions are called (project-wide grep)\n" + "\n".join(callers))
    pq = _pq_hits(rootp, project_files)
    parts.append("## PQ already in this repo (grep for ML-KEM/ML-DSA/Kyber/Dilithium/SLH-DSA in its code)\n"
                 + ("\n".join(pq) if pq else "(no matches)"))
    terms = [Path(path).stem, *funcs] + [t for _, f, _ in group for t in (f.library or "").replace("/", " ").split()]
    terms += ["signature", "verify", "protocol", "spec", "RFC", "certificate"] if not funcs else []
    docs = _doc_hits(rootp, terms)
    if docs:
        parts.append("## Docs lines mentioning these names\n" + "\n".join(docs))
    fl = ["## Findings to classify"]
    for fid, f, rc in group:
        fl.append(f"- id {fid}: {rel}:{f.line} in {f.function or '<module>'}(): {f.algorithm.value} {f.operation} "
                  f"via {f.qualified_call} (library: {f.library or 'unknown'})")
    parts.append("\n".join(fl))
    return "\n\n".join(parts), {fid: f for fid, f, _ in group}


# ---------------------------------------------------------------- backends
class LLMError(Exception):
    pass


def _http_json(url, payload, headers, timeout):
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode())


def _call(cfg: LLMConfig, system: str, user: str) -> str:
    if cfg.transport is not None:
        return cfg.transport(system, user)
    key = os.environ.get(cfg.api_key_env, "") if cfg.api_key_env else ""
    if cfg.api_key_env and not key:
        raise LLMError(f"environment variable {cfg.api_key_env} is not set")
    if cfg.provider == "anthropic":
        url = cfg.base_url.rstrip("/") + "/v1/messages"
        headers = {"content-type": "application/json", "x-api-key": key, "anthropic-version": "2023-06-01"}
        payload = {"model": cfg.model, "max_tokens": 4096, "temperature": cfg.temperature, "system": system,
                   "messages": [{"role": "user", "content": user}]}
        data = _http_json(url, payload, headers, cfg.timeout)
        return "".join(b.get("text", "") for b in data.get("content", []) if b.get("type") == "text")
    url = cfg.base_url.rstrip("/") + "/chat/completions"
    headers = {"content-type": "application/json"}
    if key:
        headers["authorization"] = f"Bearer {key}"
    payload = {"model": cfg.model, "temperature": cfg.temperature,
               "response_format": {"type": "json_object"},
               "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]}
    data = _http_json(url, payload, headers, cfg.timeout)
    return data["choices"][0]["message"]["content"] or ""


_last_call = [0.0]


def complete(cfg: LLMConfig, system: str, user: str) -> str:
    """One model call with disk cache, pacing and retries on 429/5xx."""
    h = hashlib.sha256(f"{PROMPT_VERSION}\n{cfg.provider}\n{cfg.model}\n{system}\n{user}".encode()).hexdigest()
    cpath = Path(cfg.cache_dir) / f"{h}.json" if cfg.cache_dir else None
    if cpath and cpath.exists():
        cfg.stats["cached"] += 1
        return json.loads(cpath.read_text())["text"]
    cfg.stats["prompt_chars"] += len(system) + len(user)
    if cfg.dry_run:
        return ""
    if cfg.max_calls and cfg.stats["calls"] >= cfg.max_calls:
        raise LLMError("call budget reached (max_calls)")
    delay = 5.0
    for attempt in range(cfg.max_retries + 1):
        wait = cfg.min_interval - (time.time() - _last_call[0])
        if wait > 0:
            time.sleep(wait)
        _last_call[0] = time.time()
        try:
            text = _call(cfg, system, user)
            cfg.stats["calls"] += 1
            if cpath:
                cpath.parent.mkdir(parents=True, exist_ok=True)
                cpath.write_text(json.dumps({"model": cfg.model, "text": text}))
            return text
        except urllib.error.HTTPError as e:
            body = e.read().decode(errors="replace")[:600] if hasattr(e, "read") else ""
            if e.code == 429 and "per day" in body.lower():  # daily quota: retrying won't help
                raise LLMError(f"HTTP 429 daily quota: {body[:300]}") from e
            if e.code in (429, 500, 502, 503, 504) and attempt < cfg.max_retries:
                ra = e.headers.get("retry-after") if e.headers else None
                time.sleep(float(ra) if ra and ra.replace(".", "", 1).isdigit() else delay)
                delay = min(delay * 2, 120)
                continue
            raise LLMError(f"HTTP {e.code}: {body[:300]}") from e
        except (urllib.error.URLError, TimeoutError) as e:
            if attempt < cfg.max_retries:
                time.sleep(delay)
                delay = min(delay * 2, 120)
                continue
            raise LLMError(str(e)) from e
    raise LLMError("retries exhausted")


# ---------------------------------------------------------------- answer checking
def _norm(s: str) -> str:
    return re.sub(r"\s+", " ", s or "").strip().lower()


def parse_answer(text: str) -> dict:
    t = (text or "").strip()
    m = re.search(r"\{.*\}", t, re.S)
    if not m:
        raise LLMError("no JSON object in reply")
    data = json.loads(m.group(0))
    items = data.get("findings", data if isinstance(data, list) else [])
    return {str(it.get("id")): it for it in items if isinstance(it, dict)}


def verified_evidence(answer: dict, context: str) -> list:
    ctx = _norm(context)
    out = []
    for ev in answer.get("evidence") or []:
        if not isinstance(ev, dict):
            continue
        q = _norm(ev.get("quote", ""))
        # numbered context lines start with the line number; quotes usually don't, so match on content
        if len(q) >= 6 and q in ctx:
            out.append({"source": str(ev.get("source", ""))[:120], "quote": str(ev.get("quote", ""))[:240]})
    return out


def to_classification(answer: dict | None, context: str, rule_cls):
    """Turn one model answer into a Classification, applying the safety rails."""
    if not answer:
        return replace(rule_cls, rule=rule_cls.rule + "+llm-missing", classified_by="rules-fallback",
                       fallback_reason="the model's reply had no answer for this finding")
    cls = answer.get("class") if answer.get("class") in CLASSES else "needs_review"
    ev = verified_evidence(answer, context)
    conf = answer.get("confidence") if answer.get("confidence") in ("high", "medium", "low") else "low"
    guess = answer.get("best_guess") if answer.get("best_guess") in CLASSES[:-1] else ""
    question = str(answer.get("question") or "")[:300]
    rule = "llm"
    if cls != "needs_review" and not ev:
        guess, cls, rule = cls, "needs_review", "llm-unverified"
        question = question or "The model gave no evidence found in the code or docs. Who decides this algorithm?"
    elif cls != "needs_review" and conf == "low":
        guess, cls, rule = cls, "needs_review", "llm-low-confidence"
    if cls == "needs_review" and not question:
        question = R.QUESTIONS.get(rule_cls.rule, R.QUESTIONS["default"]).split("{")[0].strip() or \
            R.QUESTIONS["default"]
    decided = str(answer.get("decided_by") or "")[:160]
    step = answer.get("step")
    fix = {"change_code": "Your code picks the algorithm here; add ML-DSA/ML-KEM (or hybrid) yourself.",
           "upgrade_library": "A dependency implements this protocol; upgrade it or switch to one with PQ support.",
           "blocked_protocol": "Fixed outside this repo; track the spec or party that decides.",
           "already_hybrid": "Classical half of a hybrid; nothing to do.",
           "needs_review": "The model could not decide from the code and docs; answer the question."}[cls]
    if decided:
        fix += f" Decided by: {decided}."
    if step:
        fix += f" (guide step {step})"
    return replace(rule_cls, migration_class=cls, rule=rule, fix=fix,
                   ready=cls in ("change_code", "upgrade_library") and rule_cls.ready,
                   confidence=conf, best_guess=guess if cls == "needs_review" else "",
                   question=question if cls == "needs_review" else "", evidence=ev, classified_by="llm")


# ---------------------------------------------------------------- driver
def llm_classify(pairs, files, cfg: LLMConfig, root: str | None = None):
    """[(finding, Classification)] -> same list with LLM classifications. `files` = every scanned file."""
    if not pairs:
        return pairs
    by_root = {}
    for i, (f, c) in enumerate(pairs):
        r = root or find_project_root(f.file)
        by_root.setdefault(r, {}).setdefault(f.file, []).append((f"f{i}", f, c, i))
    out = list(pairs)
    for r, by_file in by_root.items():
        rfiles = [x for x in files if str(Path(x).resolve()).startswith(str(Path(r).resolve()))] or list(by_file)
        for path, items in by_file.items():
            for k in range(0, len(items), cfg.max_findings_per_call):
                chunk = items[k:k + cfg.max_findings_per_call]
                group = [(fid, f, c) for fid, f, c, _ in chunk]
                context, _ = build_context(group, r, rfiles)
                user = context + "\n\n## Answer format\n" + SCHEMA
                cfg.stats["prompts"] = cfg.stats.get("prompts", 0) + 1
                if cfg.dry_run:
                    complete(cfg, GUIDE, user)
                    continue
                try:
                    answers = parse_answer(complete(cfg, GUIDE, user))
                except (LLMError, json.JSONDecodeError, KeyError, IndexError, TypeError) as e:
                    cfg.stats["failed"] += 1
                    cfg.stats.setdefault("errors", []).append(str(e)[:200])
                    for fid, f, c, idx in chunk:
                        out[idx] = (f, replace(c, rule=c.rule + "+llm-failed", classified_by="rules-fallback",
                                               fallback_reason=f"LLM call failed: {str(e)[:120]}"))
                    continue
                for fid, f, c, idx in chunk:
                    out[idx] = (f, to_classification(answers.get(fid), context, c))
    return out
