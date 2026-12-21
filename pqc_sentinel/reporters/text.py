"""Human-readable report, grouped by migration class and then by remediation."""

from __future__ import annotations

import sys
import textwrap
from collections import Counter, OrderedDict

from pqc_sentinel import __version__
from pqc_sentinel import migration_rules as R
from pqc_sentinel.report import CLASS_MEANING, CLASS_ORDER

WIDTH = 100


def _wrap(text, indent):
    return textwrap.fill(text, WIDTH, initial_indent=indent, subsequent_indent=indent,
                         break_on_hyphens=False, break_long_words=False)


def render(report, show_remediation=True, show_hybrid_details=False) -> str:
    out = []
    w = out.append
    entries = report.entries
    counts = report.counts_by_class()

    w(f"PQC Sentinel {__version__}: quantum-vulnerable public-key crypto report")
    w(f"Root: {report.root}")
    w(f"Scanned {report.files_scanned} Python file(s)"
      + (f", {len(report.errors)} could not be parsed" if report.errors else "")
      + f". Library and standards facts checked on {R.CHECKED_ON}.")
    if report.hidden_below_confidence:
        w(f"{report.hidden_below_confidence} finding(s) below --min-confidence {report.min_confidence} hidden.")
    w("")

    if not entries:
        w("No classical public-key crypto found (RSA, DSA, DH, ECDSA/ECDH, X25519/X448, Ed25519/Ed448).")
        w("That only means none was seen: see docs/LIMITATIONS.md for what the scanner cannot see.")
        return "\n".join(out) + "\n"

    files = len({e.path for e in entries})
    w(f"SUMMARY: {len(entries)} finding(s) in {files} file(s)")
    if report.baseline_file:
        w(f"  {len(report.new_entries())} new since baseline {report.baseline_file}")
    for k in CLASS_ORDER:
        if counts.get(k):
            w(f"  {counts[k]:>5}  {R.CLASS_LABELS[k]}")
    algs = Counter(e.finding.algorithm.value for e in entries).most_common()
    w("  By algorithm: " + ", ".join(f"{a} {n}" for a, n in algs))
    w("  (ANY = a classical public-key algorithm the code only decides at runtime)")
    w(f"  Classifier: {report.classifier}")
    fb = report.fallback_entries()
    if report.classifier == "llm" and fb:
        w(f"  WARNING: {len(fb)} finding(s) kept the rule classifier's answer because the LLM call failed or "
          f"gave no answer (marked 'RULE FALLBACK' below)")

    for cls in CLASS_ORDER:
        rows = [e for e in entries if e.migration_class == cls]
        if not rows:
            continue
        w("")
        w("=" * WIDTH)
        w(f"{R.CLASS_LABELS[cls].upper()} ({len(rows)})")
        w(_wrap(CLASS_MEANING[cls], ""))
        w("=" * WIDTH)
        if cls == "already_hybrid" and not show_hybrid_details:
            for e in rows:
                f = e.finding
                w(f"  {e.path}:{f.line}  {f.algorithm.value} {f.operation}")
            continue

        groups = OrderedDict()
        for e in rows:
            groups.setdefault((e.cls.rule, e.cls.fix), []).append(e)
        for (rule, fix), group in groups.items():
            c = group[0].cls
            ready = "fix available now" if c.ready else "no drop-in fix yet"
            w("")
            w(f"[{rule}] {len(group)} finding(s), {ready}, classifier confidence {c.confidence}")
            if show_remediation:
                w(_wrap("What to do: " + fix, "  "))
                if c.sources:
                    w(_wrap("Sources: " + ", ".join(c.sources), "  "))
            for e in group:
                f = e.finding
                new = "  NEW" if report.baseline_file and not e.in_baseline else ""
                where = f" in {f.function}()" if f.function else ""
                w(f"  - {e.path}:{f.line}{where}{new}")
                w(f"      {f.algorithm.value} {f.operation}, severity {f.severity}, detection {f.confidence}: "
                  f"{f.qualified_call}")
                if cls == "needs_review":
                    why = "; ".join(e.cls.protocol_evidence) or "no protocol evidence in this file"
                    w(_wrap("why unsure: " + why, "      "))
                    if e.cls.best_guess:
                        w(f"      best guess: {R.CLASS_LABELS[e.cls.best_guess]}")
                    if e.cls.question:
                        w(_wrap("question for you: " + e.cls.question, "      "))
                if e.cls.classified_by == "rules-fallback":
                    w(_wrap("RULE FALLBACK: " + (e.cls.fallback_reason or "the LLM gave no answer")
                            + "; this is the rule classifier's answer", "      "))
                if e.cls.evidence:
                    for ev in e.cls.evidence[:3]:
                        w(_wrap(f"evidence ({ev.get('source', '?')}): \"{ev.get('quote', '')}\"", "      "))

    if report.errors:
        w("")

        w(f"Files that could not be parsed (not scanned). Parsing uses this Python ({sys.version.split()[0]}); "
          "if they use newer syntax, run pqc-sentinel with a newer Python:")
        for err in report.errors:
            w(f"  {err.get('file')}: {err.get('error')}")
    w("")
    w("Detection confidence: high = known library call or tracked key type; medium = argument evidence; "
      "low = heuristic (pow(), runtime JWT algorithm, unknown library).")
    return "\n".join(out) + "\n"
