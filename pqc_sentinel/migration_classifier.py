"""
Stage 3: tag each scanner finding with a migration class and a concrete remediation.

All decisions are data in migration_rules.py; this module only computes the signals
(imports, paths, source text, project flags) and walks the rules in order.

    from pqc_sentinel.migration_classifier import classify_findings
    result = scan_project(paths)
    for f, c in classify_findings(result.findings):
        print(f.file, f.line, c.migration_class, c.fix)
"""

import ast
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path, PurePosixPath

from pqc_sentinel import migration_rules as R
from pqc_sentinel import protocol_specs as S
from pqc_sentinel.protocol_attribution import Attributor
from pqc_sentinel.crypto_scanner import read_source


@dataclass
class Classification:
    migration_class: str
    rule: str
    fix: str
    ready: bool
    confidence: str
    contexts: list = field(default_factory=list)
    sources: list = field(default_factory=list)
    protocol: str = ""          # attributed protocol family, if any
    protocol_evidence: list = field(default_factory=list)
    best_guess: str = ""        # for needs_review: the class the next rule would give
    question: str = ""          # for needs_review: the one fact a person must supply
    evidence: list = field(default_factory=list)   # LLM mode: cited evidence [{"source", "quote"}]
    classified_by: str = "rules"  # rules | llm | rules-fallback (LLM mode, but the model gave no usable answer)
    fallback_reason: str = ""     # for rules-fallback: why the LLM answer is missing

    def to_dict(self):
        return {"migration_class": self.migration_class, "migration_rule": self.rule,
                "remediation": self.fix, "remediation_ready": self.ready,
                "classification_confidence": self.confidence, "contexts": self.contexts,
                "sources": self.sources, "protocol": self.protocol,
                "protocol_evidence": self.protocol_evidence, "best_guess": self.best_guess,
                "question": self.question, "evidence": self.evidence,
                "classified_by": self.classified_by, "fallback_reason": self.fallback_reason}


def _canon_lib(lib: str) -> str:
    return R.LIBRARY_ALIASES.get(lib, lib)


@dataclass
class _FileInfo:
    path: str
    text: str
    imports: set


def _imports_of(tree) -> set:
    out = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            out |= {a.name for a in n.names}
        elif isinstance(n, ast.ImportFrom) and n.module and not n.level:
            out.add(n.module)
            out |= {f"{n.module}.{a.name}" for a in n.names}
    return out


def _under(mods, prefixes) -> bool:
    return any(m == p or m.startswith(p + ".") for m in mods for p in prefixes)


class ProjectContext:
    """Per-file and per-project signals for the files the findings live in.

    `files` should be every file that was scanned (so project-wide signals see them all);
    files only named by findings are read on demand.
    """

    def __init__(self, files=()):
        self.files = {}
        self.attributor = Attributor(self.files)
        for p in files:
            self._load(str(p))

    def _load(self, path):
        if path not in self.files:
            try:
                text = read_source(path)
                imports = _imports_of(ast.parse(text))
            except Exception:
                text, imports = "", set()
            self.files[path] = _FileInfo(path, text, imports)
            self._project_cache = None
        return self.files[path]

    def set_findings(self, findings):
        """Round 10: remember which operations each file runs per library, for closed_loop()."""
        self._ops = {}
        self._project_ops = {}
        for f in findings:
            self._ops.setdefault((f.file, _canon_lib(f.library)), set()).add(f.operation)
            self._project_ops.setdefault(self.attributor._project_root(f.file), set()).add(f.operation)

    def closed_loop(self, finding) -> str:
        """Both halves of an operation pair (sign + verify, encrypt + decrypt) run in the same file
        through the same library: the code produces and consumes its own signatures/ciphertexts.
        With "no protocol or standard named" this is what a home-grown protocol run on both ends
        looks like, but also a library implementing both ends of someone else's protocol, so it
        only informs needs_review (see the rule). Returns the pairs found, or ""."""
        ops = getattr(self, "_ops", {}).get((finding.file, _canon_lib(finding.library)), set())
        return ", ".join(f"{a}+{b}" for a, b in R.LOOP_PAIRS if a in ops and b in ops)

    def consumer_in_repo(self, finding) -> str:
        """Round 12: the other side of what this finding produces runs somewhere in the same project
        (a signature it makes is verified, a key it generates is used to verify or encrypt). A key
        generated for an outside party (cloud-init's Azure transport certificate, which only the
        Azure fabric encrypts to) has no consumer in the repo. Returns the ops found, or ""."""
        want = R.CONSUMER_OPS.get(finding.operation, ())
        ops = getattr(self, "_project_ops", {}).get(self.attributor._project_root(finding.file), set())
        return "+".join(o for o in want if o in ops)

    def project(self):
        if getattr(self, "_project_cache", None) is None:
            imports = set().union(*(f.imports for f in self.files.values())) if self.files else set()
            flags = {k for k, rx in R.PROJECT_FLAGS.items()
                     if any(re.search(rx, f.text) for f in self.files.values())}
            self._project_cache = (imports, flags)
        return self._project_cache

    def scope_text(self, finding) -> str:
        """The enclosing function/class plus the module docstring (the module's own statement of
        what it is); module-level code gets the whole file."""
        fi = self._load(finding.file)
        local = self.attributor._scope_text(finding.file, finding.line)
        if not local:
            return fi.text
        try:
            doc = ast.get_docstring(ast.parse(fi.text)) or ""
        except Exception:
            doc = ""
        return doc + "\n" + local

    def _near_files(self, path):
        """Files in the directory of `path` or in one of its parent directories (round 9). A
        project-wide text signal used to reach every file: Twisted's SSH code (src/twisted/conch/ssh)
        made its TLS examples "ssh", and a Google URL in Authlib's docs made its own JOSE code
        "identity provider decides"."""
        d = PurePosixPath(path.replace("\\", "/")).parent
        ancestors = {d, *d.parents}
        return [f for p, f in self.files.items()
                if PurePosixPath(p.replace("\\", "/")).parent in ancestors]

    def contexts_for(self, finding, weak=None) -> list:
        """Contexts on for this finding. If `weak` is a set, the names of contexts that only text
        matches (file_text / project_text) turned on are added to it."""
        fi = self._load(finding.file)
        p_imports, _ = self.project()
        lib = _canon_lib(finding.library)
        scope = None
        on = []
        for name, sig in R.CONTEXTS.items():
            if "scope_text" in sig:
                scope = self.scope_text(finding) if scope is None else scope
                if _search(sig["scope_text"], scope):
                    on.append(name)
                    continue
            if (lib in sig.get("library", ()) or
                    _under(fi.imports, sig.get("file_import", ())) or
                    _under(p_imports, sig.get("project_import", ())) or
                    ("path" in sig and re.search(sig["path"], fi.path.replace("\\", "/")))):
                on.append(name)
            elif (("file_text" in sig and _search(sig["file_text"], fi.text)) or
                    ("project_text" in sig and any(_search(sig["project_text"], f.text)
                                                   for f in self._near_files(fi.path)))):
                on.append(name)
                if weak is not None:
                    weak.add(name)
        return on


@lru_cache(maxsize=None)
def _rx(pattern):
    return re.compile(pattern)


def _search(pattern, text):
    return _rx(pattern).search(text) is not None


def _matches(when, *, finding, lib, kind, contexts, flags, attr=None) -> bool:
    attr = attr or {}
    if "spec_status" in when and attr.get("spec_status") not in when["spec_status"]:
        return False
    if "spec_conflict" in when and bool(attr.get("spec_conflict")) != when["spec_conflict"]:
        return False
    if "interop" in when and bool(attr.get("interop")) != when["interop"]:
        return False
    if "unknown_dominant" in when and bool(attr.get("unknown_dominant")) != when["unknown_dominant"]:
        return False
    if "closed_loop" in when and bool(attr.get("closed_loop")) != when["closed_loop"]:
        return False
    if "own_system" in when and bool(attr.get("own_system")) != when["own_system"]:
        return False
    if "consumer_in_repo" in when and bool(attr.get("consumer_in_repo")) != when["consumer_in_repo"]:
        return False
    if "openpgp_producer" in when and bool(attr.get("openpgp_producer")) != when["openpgp_producer"]:
        return False
    if "hybrid" in when and bool(finding.hybrid) != when["hybrid"]:
        return False
    if "context" in when and not set(when["context"]) & set(contexts):
        return False
    if "context_all" in when and not set(when["context_all"]) <= set(contexts):
        return False
    if "not_context" in when and set(when["not_context"]) & set(contexts):
        return False
    if "library_in" in when and lib not in when["library_in"]:
        return False
    if "library_kind" in when:
        want = when["library_kind"]
        if kind not in (want if isinstance(want, list) else [want]):
            return False
    if "operation_in" in when and finding.operation not in when["operation_in"]:
        return False
    if "algorithm_in" in when and finding.algorithm.value not in when["algorithm_in"]:
        return False
    if "algorithm_not_in" in when and finding.algorithm.value in when["algorithm_not_in"]:
        return False
    if "project_flag" in when and not set(when["project_flag"]) <= flags:
        return False
    if "not_project_flag" in when and set(when["not_project_flag"]) & flags:
        return False
    return True


KEX_OPS = ("key_exchange", "encrypt", "decrypt")

# Families with hand rules -> the CONTEXTS name those rules test (for families borrowed from importers).
FAMILY_CONTEXT = {"ssh": "ssh", "jose": "jose", "webauthn": "webauthn", "webpush": "webpush",
                  "acme": "acme_webpki", "blockchain": "blockchain", "http_signatures": "http_signatures",
                  "openpgp": "openpgp"}


def _strong_interop(a) -> bool:
    """Generic evidence that the code implements an interoperable format/protocol the spec table
    doesn't know: it (or its package) cites an uncatalogued standard, or it has an algorithm
    identifier table plus one more independent signal (wire encoding, network code)."""
    if any(e.startswith(("cites", "package:")) for e in a.interop):
        return True                  # an uncatalogued standard, in the file or its package
    return any(e.startswith("algorithm table") for e in a.interop) and len(a.interop) >= 2


def _kind(lib, finding) -> str:
    if lib in R.PRIMITIVE_LIBS:
        return "primitive"
    if lib and getattr(finding, "evidence", "") != "fallback":
        return "protocol"
    if lib:
        return "unknown-lib"     # structural fallback: a package the registry doesn't model
    return "unknown"


def _contexts(finding, ctx: ProjectContext, lib):
    """(contexts, weak, attribution) for a finding: file/import/text contexts, then the attributed
    protocol family's hand-rule context."""
    weak = set()
    contexts = ctx.contexts_for(finding, weak)
    a = ctx.attributor.attribute(finding.file, finding.line, lib)
    if a.family:
        if a.family in FAMILY_CONTEXT:
            # Round 9: a hand-rule context that only a text match turned on yields to a different
            # hand-rule protocol the attribution found (PyJWT/Authlib JOSE code that parses
            # "ssh-rsa" public keys is JOSE, not SSH).
            mine = FAMILY_CONTEXT[a.family]
            contexts = [c for c in contexts
                        if not (c in weak and c in FAMILY_CONTEXT.values() and c != mine)]
        contexts = contexts + [f"spec:{a.family}"]
        cited = any(e.startswith(("cites", "enclosing code cites", "uses ", "imports ", "package cites")) for e in a.evidence)
        if a.family in FAMILY_CONTEXT and FAMILY_CONTEXT[a.family] not in contexts and (a.propagated or cited):
            # the family's hand rules decide (round 6: borrowed from importers; round 9: also the
            # file's own attribution when it cites the spec or uses its library, e.g. Authlib's
            # jose/rfc7518 key classes cite RFC 7517/7518; merely naming "JWK" is not enough)
            contexts = contexts + [FAMILY_CONTEXT[a.family]]
    return contexts, weak, a


def _openpgp_producers(findings, ctx: ProjectContext) -> set:
    """Round 13: project roots that make OpenPGP signatures or keys themselves with primitives
    (PGPy's key generation and signing). Such a project implements OpenPGP and can add the RFC 9980
    PQ composites; a project that only parses and verifies signatures someone made with GnuPG
    (securesystemslib's _gpg) waits for the signer's tool."""
    out = set()
    for f in findings:
        lib = _canon_lib(f.library)
        if f.operation not in ("sign", "keygen") or _kind(lib, f) != "primitive":
            continue
        root = ctx.attributor._project_root(f.file)
        if root not in out and "openpgp" in _contexts(f, ctx, lib)[0]:
            out.add(root)
    return out


def classify(finding, ctx: ProjectContext) -> Classification:
    lib = _canon_lib(finding.library)
    kind = _kind(lib, finding)
    contexts, weak, a = _contexts(finding, ctx, lib)
    _, flags = ctx.project()
    is_kex = finding.algorithm.value in R.KEX_ALGS or finding.operation in KEX_OPS
    if "kex_scope" in contexts and finding.operation == "load":
        is_kex = True    # round 8: a key loaded inside a key-wrap / key-agreement function is a kex key
    status = a.status(is_kex)
    attr = {"spec_status": status, "spec_conflict": bool(a.conflict),
            "interop": _strong_interop(a),
            "unknown_dominant": a.unknown_dominant,
            "closed_loop": ctx.closed_loop(finding),
            "own_system": ctx.attributor.own_system(finding.file),
            "consumer_in_repo": ctx.consumer_in_repo(finding),
            "openpgp_producer": ctx.attributor._project_root(finding.file) in getattr(ctx, "openpgp_producers", ())}
    if attr["interop"]:
        contexts = contexts + ["interop"]
    fam = S.SPEC_FAMILIES.get(a.family, {})
    fills = {"family": a.family or "", "conflict": a.conflict,
             "family_fix": fam.get("fix", {}).get(status, "") if isinstance(fam.get("fix"), dict) else "",
             "interop": "; ".join(a.interop), "loop": attr["closed_loop"], "own": attr["own_system"],
             "consumer": attr["consumer_in_repo"]}
    hit = guess = None
    for rule in R.RULES:
        if _matches(rule["when"], finding=finding, lib=lib, kind=kind, contexts=contexts, flags=flags, attr=attr):
            if hit is None:
                hit = rule
                if rule["class"] != "needs_review":
                    break
            elif rule["class"] != "needs_review":
                guess = rule
                break
    if hit is None:
        raise AssertionError("RULES must end with a catch-all rule")
    sources = []
    for fid in hit["facts"] + (fam.get("facts", []) if hit["id"].startswith("spec-") else []):
        sources += R.FACTS[fid]["sources"]
    return Classification(hit["class"], hit["id"], hit["fix"].format(**fills), hit["ready"], hit["confidence"],
                          contexts, list(dict.fromkeys(sources)), protocol=a.family or "",
                          protocol_evidence=a.evidence + (["also " + a.conflict] if a.conflict else []),
                          best_guess=guess["class"] if guess else "",
                          question=(R.QUESTIONS.get(hit["id"], R.QUESTIONS["default"]).format(**fills)
                                    if hit["class"] == "needs_review" else ""))


def classify_findings(findings, files=()):
    """[(finding, Classification)] for scanner findings. Pass the scanned file list as
    `files` so project-wide signals (imports, PQ already present) see every file."""
    ctx = ProjectContext(files or sorted({f.file for f in findings}))
    ctx.set_findings(findings)
    ctx.openpgp_producers = _openpgp_producers(findings, ctx)
    return [(f, classify(f, ctx)) for f in findings]
