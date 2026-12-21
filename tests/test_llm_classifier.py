"""Optional LLM classifier: safety rails, fallback and CLI wiring, with a fake model (no network)."""

import json
import re

from pqc_sentinel import llm_classifier as L
from pqc_sentinel.cli import main
from pqc_sentinel.report import build_report

PROJECT = {
    "README.md": "# tinysign\nA small tool that signs our release manifests and verifies them on our servers.\n",
    "pyproject.toml": '[project]\nname = "tinysign"\ndescription = "Sign and verify release manifests"\n',
    "tinysign/sign.py": (
        "from cryptography.hazmat.primitives.asymmetric import ec\n"
        "from cryptography.hazmat.primitives import hashes\n\n"
        "def make_key():\n"
        "    return ec.generate_private_key(ec.SECP256R1())\n\n"
        "def sign_manifest(key, data):\n"
        "    return key.sign(data, ec.ECDSA(hashes.SHA256()))\n"
    ),
}


def _project(tmp_path):
    for rel, text in PROJECT.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return tmp_path


def _fake(reply_for_id):
    """Transport that answers every finding id in the prompt with reply_for_id(id, prompt)."""
    seen = []

    def transport(system, user):
        seen.append(user)
        ids = re.findall(r"^- id (f\d+):", user, re.M)
        return json.dumps({"findings": [dict(reply_for_id(i, user), id=i) for i in ids]})
    transport.seen = seen
    return transport


def _cfg(transport, **kw):
    return L.LLMConfig(transport=transport, cache_dir="", **kw)


def test_verified_evidence_commits(tmp_path):
    root = _project(tmp_path)
    t = _fake(lambda i, u: {"class": "change_code", "confidence": "high", "step": 6,
                            "evidence": [{"source": "README.md", "quote": "signs our release manifests"}]})
    rep = build_report([str(root)], root=str(root), llm=_cfg(t))
    assert rep.entries and t.seen
    for e in rep.entries:
        assert e.migration_class == "change_code"
        assert e.cls.rule == "llm"
        assert e.cls.evidence[0]["quote"] == "signs our release manifests"


def test_invented_evidence_goes_to_needs_review(tmp_path):
    root = _project(tmp_path)
    t = _fake(lambda i, u: {"class": "blocked_protocol", "confidence": "high",
                            "evidence": [{"source": "README.md", "quote": "this text is nowhere in the repo"}]})
    rep = build_report([str(root)], root=str(root), llm=_cfg(t))
    for e in rep.entries:
        c = e.cls
        assert c.migration_class == "needs_review" and c.rule == "llm-unverified"
        assert c.best_guess == "blocked_protocol" and c.question


def test_low_confidence_abstains_and_keeps_question(tmp_path):
    root = _project(tmp_path)
    t = _fake(lambda i, u: {"class": "change_code", "confidence": "low", "question": "Who verifies these?",
                            "evidence": [{"source": "code", "quote": "def sign_manifest(key, data):"}]})
    rep = build_report([str(root)], root=str(root), llm=_cfg(t))
    for e in rep.entries:
        assert e.migration_class == "needs_review"
        assert e.cls.rule == "llm-low-confidence"
        assert e.cls.question == "Who verifies these?"


def test_model_failure_falls_back_to_rules(tmp_path):
    root = _project(tmp_path)
    rules = build_report([str(root)], root=str(root))

    def broken(system, user):
        return "sorry, no json here"
    cfg = _cfg(broken, max_retries=0)
    rep = build_report([str(root)], root=str(root), llm=cfg)
    assert [e.migration_class for e in rep.entries] == [e.migration_class for e in rules.entries]
    assert all(e.cls.rule.endswith("+llm-failed") for e in rep.entries)
    assert cfg.stats["failed"] >= 1


def test_missing_answer_keeps_rule_result(tmp_path):
    root = _project(tmp_path)

    def none(system, user):
        return json.dumps({"findings": []})
    rep = build_report([str(root)], root=str(root), llm=_cfg(none))
    assert all(e.cls.rule.endswith("+llm-missing") for e in rep.entries)


def test_prompt_contains_readme_and_code(tmp_path):
    root = _project(tmp_path)
    t = _fake(lambda i, u: {"class": "needs_review", "confidence": "low", "question": "q?"})
    build_report([str(root)], root=str(root), llm=_cfg(t))
    prompt = t.seen[0]
    assert "signs our release manifests" in prompt
    assert "key.sign(data, ec.ECDSA(hashes.SHA256()))" in prompt


def test_cache_reuses_answers(tmp_path):
    root = _project(tmp_path)
    t = _fake(lambda i, u: {"class": "needs_review", "confidence": "low", "question": "q?"})
    cfg = L.LLMConfig(transport=t, cache_dir=str(tmp_path / "cache"))
    build_report([str(root)], root=str(root), llm=cfg)
    n = len(t.seen)
    cfg2 = L.LLMConfig(transport=t, cache_dir=str(tmp_path / "cache"))
    build_report([str(root)], root=str(root), llm=cfg2)
    assert len(t.seen) == n and cfg2.stats["cached"] == n


def test_parse_answer_accepts_fenced_json():
    text = 'Here:\n```json\n{"findings": [{"id": "f0", "class": "change_code"}]}\n```'
    assert L.parse_answer(text)["f0"]["class"] == "change_code"


def test_cli_dry_run_needs_no_key(tmp_path, monkeypatch, capsys):
    root = _project(tmp_path)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    rc = main(["scan", str(root), "--root", str(root), "--llm-dry-run", "--llm-cache", "", "-q"])
    assert rc == 0
    assert "dry run" in capsys.readouterr().err


def test_cli_llm_without_key_is_an_error(tmp_path, monkeypatch, capsys):
    root = _project(tmp_path)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    rc = main(["scan", str(root), "--classifier", "llm", "-q"])
    assert rc == 2
    assert "GEMINI_API_KEY" in capsys.readouterr().err


def test_rule_needs_review_has_question():
    from pqc_sentinel import migration_rules as R
    assert R.QUESTIONS["default"]
    assert all(q.strip().endswith("?") for q in R.QUESTIONS.values())


def test_fallbacks_are_marked_in_every_output(tmp_path):
    from pqc_sentinel.reporters import markdown as md_out, sarif as sarif_out, text as text_out, cbom as cbom_out
    root = _project(tmp_path)

    def broken(system, user):
        return "sorry, no json here"
    rep = build_report([str(root)], root=str(root), llm=_cfg(broken, max_retries=0))
    assert rep.classifier == "llm" and rep.entries
    assert all(e.cls.classified_by == "rules-fallback" and e.cls.fallback_reason for e in rep.entries)
    d = rep.to_dict()
    assert d["summary"]["classifier"] == "llm"
    assert d["summary"]["llm_fallbacks_to_rules"] == len(rep.entries)
    assert all(f["classified_by"] == "rules-fallback" for f in d["findings"])
    assert "RULE FALLBACK" in text_out.render(rep)
    assert "rule fallback" in md_out.render(rep)
    sarif = sarif_out.render(rep)
    res = sarif["runs"][0]["results"]
    assert all(r["message"]["text"].startswith("[Rule fallback") for r in res)
    assert all(r["properties"]["classified_by"] == "rules-fallback" for r in res)
    assert "classified_by=rules-fallback" in json.dumps(cbom_out.render(rep))


def test_rules_mode_is_default_and_says_so(tmp_path):
    root = _project(tmp_path)
    rep = build_report([str(root)], root=str(root))
    d = rep.to_dict()
    assert d["summary"]["classifier"] == "rules" and d["summary"]["llm_fallbacks_to_rules"] is None
    assert all(f["classified_by"] == "rules" for f in d["findings"])
