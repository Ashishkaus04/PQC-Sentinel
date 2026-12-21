"""
One report model shared by every output format (text, JSON, SARIF, CBOM).

    report = build_report(["src/"], root=".")
    report.entries            # [Entry], sorted by class, then severity
    report.counts_by_class()  # {"change_code": 12, ...}

Each Entry pairs a scanner Finding with its migration Classification and adds a
path relative to the project root plus a fingerprint that survives line shifts, so
CI can compare against a baseline from an earlier run.
"""

from __future__ import annotations

import hashlib
import json
import os
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from pqc_sentinel import __version__
from pqc_sentinel import migration_rules as R
from pqc_sentinel.crypto_scanner import scan_project
from pqc_sentinel.migration_classifier import classify_findings

CONF_RANK = {"low": 0, "medium": 1, "high": 2}
CLASS_ORDER = ["change_code", "upgrade_library", "blocked_protocol", "needs_review", "already_hybrid"]

# One sentence per class, for people reading the report for the first time.
CLASS_MEANING = {
    "change_code": "Your code picks the algorithm. You can move it to ML-KEM / ML-DSA (or a hybrid) yourself.",
    "upgrade_library": "A dependency picks the algorithm. Upgrade it, or turn on its post-quantum option.",
    "blocked_protocol": "A protocol, standard or peer fixes the algorithm. Track the standard; there is "
                        "little to change in this code today.",
    "needs_review": "The tool could not tell which protocol this belongs to. Read the evidence and decide.",
    "already_hybrid": "Classical half of a post-quantum hybrid. Nothing to do.",
}


@dataclass
class Entry:
    finding: object            # crypto_scanner.Finding
    cls: object                # migration_classifier.Classification
    path: str                  # relative to the report root, forward slashes
    fingerprint: str = ""
    in_baseline: bool = False

    @property
    def migration_class(self) -> str:
        return self.cls.migration_class

    def to_dict(self) -> dict:
        f = self.finding
        d = {
            "fingerprint": self.fingerprint,
            "file": self.path, "line": f.line, "end_line": f.end_line or f.line, "column": f.column,
            "algorithm": f.algorithm.value, "operation": f.operation, "category": f.category.value,
            "severity": f.severity, "confidence": f.confidence, "evidence": f.evidence,
            "library": f.library, "qualified_call": f.qualified_call, "function": f.function,
            "variable": f.variable, "status": f.status, "context_note": f.context_note,
            "in_baseline": self.in_baseline,
        }
        d.update(self.cls.to_dict())
        return d


@dataclass
class Report:
    root: str
    paths: list
    entries: list = field(default_factory=list)
    files_scanned: int = 0
    errors: list = field(default_factory=list)
    hidden_below_confidence: int = 0
    min_confidence: str = "low"
    baseline_file: str = ""
    classifier: str = "rules"     # rules | llm

    def fallback_entries(self):
        """LLM mode only: findings that kept the rule classifier's answer because the model gave none."""
        return [e for e in self.entries if e.cls.classified_by == "rules-fallback"]

    def counts_by_class(self, entries=None) -> Counter:
        return Counter(e.migration_class for e in (self.entries if entries is None else entries))

    def new_entries(self):
        return [e for e in self.entries if not e.in_baseline]

    def to_dict(self) -> dict:
        counts = self.counts_by_class()
        return {
            "tool": {"name": "pqc-sentinel", "version": __version__},
            "rules_checked_on": R.CHECKED_ON,
            "root": self.root,
            "paths": self.paths,
            "files_scanned": self.files_scanned,
            "summary": {
                "findings": len(self.entries),
                "files_with_findings": len({e.path for e in self.entries}),
                "by_class": {k: counts.get(k, 0) for k in CLASS_ORDER},
                "by_algorithm": dict(Counter(e.finding.algorithm.value for e in self.entries).most_common()),
                "new_vs_baseline": len(self.new_entries()) if self.baseline_file else None,
                "hidden_below_min_confidence": self.hidden_below_confidence,
                "min_confidence": self.min_confidence,
                "classifier": self.classifier,
                "llm_fallbacks_to_rules": len(self.fallback_entries()) if self.classifier == "llm" else None,
            },
            "findings": [e.to_dict() for e in self.entries],
            "errors": [dict(err, file=_rel(err.get("file", ""), self.root)) for err in self.errors],
        }


def _rel(path: str, root: str) -> str:
    """Path relative to root when it is inside root, else as given; always forward slashes."""
    try:
        p = Path(path).resolve()
        r = Path(root).resolve()
        rel = p.relative_to(r)
        return rel.as_posix()
    except (ValueError, OSError):
        return Path(path).as_posix()


def _fingerprints(entries):
    """Stable id per finding: file, enclosing function, call, algorithm, operation and the
    occurrence index among identical ones. Line numbers are left out on purpose, so
    unrelated edits above a finding don't make it look new."""
    seen = Counter()
    for e in sorted(entries, key=lambda e: (e.path, e.finding.line, e.finding.column)):
        f = e.finding
        key = "|".join([e.path, f.function, f.qualified_call, f.algorithm.value, f.operation])
        seen[key] += 1
        e.fingerprint = hashlib.sha256(f"{key}|{seen[key]}".encode()).hexdigest()[:24]


def load_baseline(path: str) -> set:
    """Fingerprints from an earlier `--json` report (or a plain JSON list of fingerprints)."""
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    if isinstance(data, list):
        return {str(x) for x in data}
    return {f["fingerprint"] for f in data.get("findings", []) if f.get("fingerprint")}


def build_report(paths, root=None, include_tests=True, min_confidence="low", baseline=None,
                 llm=None) -> Report:
    """`llm`: an llm_classifier.LLMConfig to re-classify findings with a model (optional, off by default)."""
    root = os.path.abspath(root or os.getcwd())
    result = scan_project(paths, include_tests=include_tests)
    kept = [f for f in result.findings if CONF_RANK[f.confidence] >= CONF_RANK[min_confidence]]
    pairs = classify_findings(kept, files=result.files)
    if llm is not None:
        from pqc_sentinel.llm_classifier import llm_classify
        pairs = llm_classify(pairs, result.files, llm)
    entries = [Entry(f, c, _rel(f.file, root)) for f, c in pairs]
    _fingerprints(entries)
    if baseline:
        known = load_baseline(baseline)
        for e in entries:
            e.in_baseline = e.fingerprint in known
    entries.sort(key=lambda e: (CLASS_ORDER.index(e.migration_class), -e.finding.severity,
                                e.path, e.finding.line, e.finding.column))
    return Report(root=root, paths=[str(p) for p in paths], entries=entries,
                  files_scanned=result.files_scanned, errors=result.errors,
                  hidden_below_confidence=len(result.findings) - len(kept),
                  min_confidence=min_confidence, baseline_file=baseline or "",
                  classifier="llm" if llm is not None and not getattr(llm, "dry_run", False) else "rules")
