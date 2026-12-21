"""SARIF 2.1.0 output for GitHub code scanning (and any other SARIF viewer).

One SARIF rule per migration rule, so alerts group by what you have to do. Levels:
change_code and upgrade_library are warnings (you can act), blocked_protocol and
needs_review are notes, already_hybrid is not reported. Only actionable classes carry
the "security" tag and a security-severity, so blocked items don't show up as
critical security alerts.
"""

from __future__ import annotations

from pathlib import Path

from pqc_sentinel import __version__
from pqc_sentinel import migration_rules as R

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
LEVEL = {"change_code": "warning", "upgrade_library": "warning",
         "blocked_protocol": "note", "needs_review": "note"}
ACTIONABLE = {"change_code", "upgrade_library"}


def _rule_id(rule: str) -> str:
    return f"pqc/{rule}"


def render(report) -> dict:
    entries = [e for e in report.entries if e.migration_class in LEVEL]
    rules, index = [], {}
    for e in entries:
        rid = _rule_id(e.cls.rule)
        if rid in index:
            r = rules[index[rid]]
            if e.migration_class in ACTIONABLE:
                r["properties"]["security-severity"] = str(max(float(r["properties"]["security-severity"]),
                                                               float(e.finding.severity)))
            continue
        cls = e.migration_class
        tags = ["cryptography", "post-quantum", cls] + (["security"] if cls in ACTIONABLE else [])
        props = {"tags": tags, "migration_class": cls, "precision": {"high": "high", "medium": "medium"}
                 .get(e.cls.confidence, "low")}
        if cls in ACTIONABLE:
            props["security-severity"] = f"{float(e.finding.severity):.1f}"
        help_text = e.cls.fix + ("\n\nSources:\n" + "\n".join(e.cls.sources) if e.cls.sources else "")
        index[rid] = len(rules)
        rules.append({
            "id": rid,
            "name": "".join(p.capitalize() for p in e.cls.rule.replace("_", "-").split("-")),
            "shortDescription": {"text": f"Quantum-vulnerable crypto: {R.CLASS_LABELS[cls]} ({e.cls.rule})"},
            "fullDescription": {"text": e.cls.fix},
            "help": {"text": help_text,
                     "markdown": f"**{R.CLASS_LABELS[cls].capitalize()}.** {e.cls.fix}"
                                 + ("\n\nSources:\n" + "\n".join(f"- <{s}>" for s in e.cls.sources)
                                    if e.cls.sources else "")},
            "defaultConfiguration": {"level": LEVEL[cls]},
            "properties": props,
        })

    results = []
    for e in entries:
        f = e.finding
        msg = (f"{f.algorithm.value} {f.operation} via {f.qualified_call}: {R.CLASS_LABELS[e.migration_class]}. "
               f"{e.cls.fix}")
        if e.migration_class == "needs_review":
            why = "; ".join(e.cls.protocol_evidence) or "no protocol evidence"
            msg += f" Why unsure: {why}."
            if e.cls.best_guess:
                msg += f" Best guess: {R.CLASS_LABELS[e.cls.best_guess]}."
            if e.cls.question:
                msg += f" Question for you: {e.cls.question}"
        if e.cls.classified_by == "rules-fallback":
            msg = (f"[Rule fallback: {e.cls.fallback_reason or 'the LLM gave no answer'}; this is the rule "
                   f"classifier's answer.] " + msg)
        region = {"startLine": max(f.line, 1), "startColumn": f.column + 1}
        if f.end_line and f.end_line > f.line:
            region["endLine"] = f.end_line
        res = {
            "ruleId": _rule_id(e.cls.rule),
            "ruleIndex": index[_rule_id(e.cls.rule)],
            "level": LEVEL[e.migration_class],
            "message": {"text": msg},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": e.path, "uriBaseId": "%SRCROOT%"},
                "region": region,
            }}],
            "partialFingerprints": {"pqcSentinelFinding/v1": e.fingerprint},
            "properties": {
                "algorithm": f.algorithm.value, "operation": f.operation, "severity": f.severity,
                "detection_confidence": f.confidence, "classification_confidence": e.cls.confidence,
                "library": f.library, "function": f.function, "migration_class": e.migration_class,
                "protocol": e.cls.protocol, "classified_by": e.cls.classified_by,
            },
        }
        if report.baseline_file:
            res["baselineState"] = "unchanged" if e.in_baseline else "new"
        results.append(res)

    notifications = [{"level": "warning", "message": {"text": f"Could not parse {err.get('file')}: {err.get('error')}"}}
                     for err in report.errors]
    run = {
        "tool": {"driver": {
            "name": "PQC Sentinel",
            "semanticVersion": __version__,
            "version": __version__,
            "rules": rules,
        }},
        "automationDetails": {"id": "pqc-sentinel/"},
        "originalUriBaseIds": {"%SRCROOT%": {"uri": Path(report.root).resolve().as_uri() + "/"}},
        "results": results,
        "invocations": [{"executionSuccessful": True, "toolExecutionNotifications": notifications}],
        "properties": {"rules_checked_on": R.CHECKED_ON, "files_scanned": report.files_scanned},
    }
    return {"$schema": SCHEMA, "version": "2.1.0", "runs": [run]}
