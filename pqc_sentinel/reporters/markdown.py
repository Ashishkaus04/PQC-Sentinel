"""Markdown summary, sized for a GitHub job summary or a PR comment."""

from __future__ import annotations

from collections import Counter

from pqc_sentinel import __version__
from pqc_sentinel import migration_rules as R
from pqc_sentinel.report import CLASS_MEANING, CLASS_ORDER

MAX_ROWS_PER_CLASS = 40


def _cell(s) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")


def render(report, max_rows=MAX_ROWS_PER_CLASS) -> str:
    out = []
    w = out.append
    counts = report.counts_by_class()
    w(f"## PQC Sentinel {__version__}: quantum-vulnerable crypto")
    w("")
    w(f"{report.files_scanned} Python file(s) scanned, {len(report.entries)} finding(s) in "
      f"{len({e.path for e in report.entries})} file(s). Facts checked {R.CHECKED_ON}."
      + (f" {len(report.new_entries())} new since baseline." if report.baseline_file else ""))
    if not report.entries:
        w("")
        w("No classical public-key crypto found.")
        return "\n".join(out) + "\n"
    w("")
    w("| Migration class | Findings | What it means |")
    w("|---|---:|---|")
    for k in CLASS_ORDER:
        if counts.get(k):
            w(f"| {R.CLASS_LABELS[k]} | {counts[k]} | {_cell(CLASS_MEANING[k])} |")
    w("")
    algs = Counter(e.finding.algorithm.value for e in report.entries).most_common()
    w("Algorithms: " + ", ".join(f"{a} {n}" for a, n in algs))
    fb = report.fallback_entries()
    if report.classifier == "llm":
        w("")
        w("Classifier: LLM" + (f". **Warning: {len(fb)} finding(s) kept the rule classifier's answer because the "
                               f"LLM call failed or gave no answer** (marked *rule fallback*)." if fb else "."))
    for cls in CLASS_ORDER:
        rows = [e for e in report.entries if e.migration_class == cls]
        if not rows or cls == "already_hybrid":
            continue
        w("")
        w(f"<details><summary><b>{R.CLASS_LABELS[cls].capitalize()} ({len(rows)})</b></summary>")
        w("")
        w("| Location | Algorithm | Operation | Sev | Rule | Call |")
        w("|---|---|---|---:|---|---|")
        for e in rows[:max_rows]:
            f = e.finding
            new = " (new)" if report.baseline_file and not e.in_baseline else ""
            w(f"| `{_cell(e.path)}:{f.line}`{new} | {f.algorithm.value} | {f.operation} | {f.severity} | "
              f"{e.cls.rule}{' (*rule fallback*)' if e.cls.classified_by == 'rules-fallback' else ''} | "
              f"`{_cell(f.qualified_call)}` |")
        if len(rows) > max_rows:
            w(f"| ... {len(rows) - max_rows} more in the full report | | | | | |")
        w("")
        seen = set()
        for e in rows:
            if e.cls.rule in seen:
                continue
            seen.add(e.cls.rule)
            q = f" **Question for you:** {_cell(e.cls.question)}" if e.cls.question else ""
            w(f"- **{e.cls.rule}**: {_cell(e.cls.fix)}{q}")
        w("")
        w("</details>")
    return "\n".join(out) + "\n"
