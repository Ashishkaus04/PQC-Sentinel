"""
Command line interface.

    pqc-sentinel scan [PATH ...] [--format text|markdown|json|sarif|cbom] [-o FILE]
                      [--json FILE] [--sarif FILE] [--cbom FILE] [--markdown FILE]
                      [--exclude-tests] [--min-confidence low|medium|high]
                      [--fail-on CLASSES] [--fail-min-severity N] [--baseline FILE]

Exit codes:
    0  scan finished and nothing matched --fail-on (the default, --fail-on none, never fails)
    1  at least one finding matched --fail-on (after --baseline and --fail-min-severity)
    2  usage error, a path that does not exist, or an output file that could not be written
"""

from __future__ import annotations

import argparse
import json
import os
import sys

from pqc_sentinel import __version__
from pqc_sentinel.report import CLASS_ORDER, build_report
from pqc_sentinel.reporters import cbom as cbom_out
from pqc_sentinel.reporters import markdown as md_out
from pqc_sentinel.reporters import sarif as sarif_out
from pqc_sentinel.reporters import text as text_out

EXIT_OK, EXIT_FAIL, EXIT_ERROR = 0, 1, 2
FAIL_CHOICES = CLASS_ORDER + ["any", "actionable", "none"]


def _parse_fail_on(value: str):
    parts = {p.strip() for p in value.split(",") if p.strip()}
    bad = parts - set(FAIL_CHOICES)
    if bad:
        raise argparse.ArgumentTypeError(
            f"unknown class(es) {', '.join(sorted(bad))}; choose from {', '.join(FAIL_CHOICES)}")
    if "none" in parts:
        return set()
    out = set()
    for p in parts:
        if p == "any":
            out |= set(CLASS_ORDER) - {"already_hybrid"}
        elif p == "actionable":
            out |= {"change_code", "upgrade_library"}
        else:
            out.add(p)
    return out


def _build_parser():
    p = argparse.ArgumentParser(
        prog="pqc-sentinel",
        description="Find quantum-vulnerable public-key crypto (RSA, DSA, DH, ECDSA/ECDH, X25519, Ed25519...) "
                    "in Python code and say what it takes to migrate each use.")
    p.add_argument("--version", action="version", version=f"pqc-sentinel {__version__}")
    sub = p.add_subparsers(dest="command", required=True)
    s = sub.add_parser("scan", help="scan files or directories (analysed together as one project)",
                       description="Scan Python files/directories as one project.",
                       formatter_class=argparse.RawDescriptionHelpFormatter,
                       epilog="exit codes: 0 ok, 1 findings matched --fail-on, 2 error\n"
                              "classes: change_code, upgrade_library, blocked_protocol, needs_review, "
                              "already_hybrid\n"
                              "  'actionable' = change_code,upgrade_library; 'any' = all but already_hybrid")
    s.add_argument("paths", nargs="*", default=["."], metavar="PATH", help="default: current directory")
    s.add_argument("--format", "-f", choices=["text", "markdown", "json", "sarif", "cbom"], default="text",
                   help="format written to stdout (or to --output). Default: text")
    s.add_argument("--output", "-o", metavar="FILE", help="write the --format output here instead of stdout")
    s.add_argument("--json", metavar="FILE", help="also write the full JSON report to FILE")
    s.add_argument("--sarif", metavar="FILE", help="also write SARIF 2.1.0 (GitHub code scanning) to FILE")
    s.add_argument("--cbom", metavar="FILE", help="also write a CycloneDX 1.6 CBOM to FILE")
    s.add_argument("--markdown", metavar="FILE", help="also write a Markdown summary (for CI job summaries) to FILE")
    s.add_argument("--root", metavar="DIR",
                   help="report paths relative to DIR (default: current directory). SARIF needs repo-relative "
                        "paths, so run from the repository root or set this to it")
    s.add_argument("--project-name", help="name of the project in the CBOM (default: root folder name)")
    s.add_argument("--exclude-tests", action="store_true",
                   help="skip tests/, test_*.py, *_test.py and conftest.py")
    s.add_argument("--min-confidence", choices=["low", "medium", "high"], default="low",
                   help="drop findings below this detection confidence everywhere (low = heuristics)")
    s.add_argument("--fail-on", type=_parse_fail_on, default=set(), metavar="CLASSES",
                   help="comma-separated classes that make the exit code 1 (default: none)")
    s.add_argument("--fail-min-severity", type=int, default=1, metavar="N",
                   help="only findings with severity >= N (1-10) count for --fail-on (default: 1)")
    s.add_argument("--baseline", metavar="FILE",
                   help="JSON report from an earlier run: findings already in it are marked and never "
                        "count for --fail-on, so CI only fails on new ones")
    g = s.add_argument_group("LLM classifier (optional; sends code around each finding to the model you pick)")
    g.add_argument("--classifier", choices=["rules", "llm"], default="rules",
                   help="rules (default, offline, sends nothing) or llm (experimental): a model re-classifies each finding, citing evidence; sends code snippets, README and docs lines to the model provider")
    g.add_argument("--llm-provider", choices=["openai", "anthropic"], default="openai",
                   help="openai = any OpenAI-compatible endpoint (Gemini, Ollama, ...); default openai")
    g.add_argument("--llm-base-url", default=None,
                   help="default: Gemini's OpenAI-compatible endpoint (free tier); Ollama: http://localhost:11434/v1")
    g.add_argument("--llm-model", default=None, help="default: gemini-3.5-flash")
    g.add_argument("--llm-api-key-env", default=None, metavar="VAR",
                   help="environment variable holding the API key (default GEMINI_API_KEY; '' for none)")
    g.add_argument("--llm-cache", default=".pqc-sentinel-llm-cache", metavar="DIR",
                   help="cache model answers here ('' to disable)")
    g.add_argument("--llm-min-interval", type=float, default=0.0, metavar="SEC",
                   help="seconds between model calls (free tiers: about 6-7)")
    g.add_argument("--llm-dry-run", action="store_true",
                   help="build the prompts and report their count and size, don't call the model")
    s.add_argument("--no-remediation", action="store_true", help="text: don't print what-to-do paragraphs")
    s.add_argument("--quiet", "-q", action="store_true", help="don't print the text report to stdout")
    return p


def _write(path, content):
    d = os.path.dirname(os.path.abspath(path))
    os.makedirs(d, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(content)


def _dump(obj) -> str:
    return json.dumps(obj, indent=2, ensure_ascii=False) + "\n"


def main(argv=None) -> int:
    args = _build_parser().parse_args(argv)
    missing = [p for p in args.paths if not os.path.exists(p)]
    if missing:
        print(f"pqc-sentinel: path not found: {', '.join(missing)}", file=sys.stderr)
        return EXIT_ERROR
    if args.baseline and not os.path.isfile(args.baseline):
        print(f"pqc-sentinel: baseline file not found: {args.baseline}", file=sys.stderr)
        return EXIT_ERROR

    llm = None
    if args.classifier == "llm" or args.llm_dry_run:
        from pqc_sentinel.llm_classifier import LLMConfig
        llm = LLMConfig(provider=args.llm_provider, cache_dir=args.llm_cache,
                        min_interval=args.llm_min_interval, dry_run=args.llm_dry_run)
        if args.llm_provider == "anthropic":
            llm.base_url, llm.model, llm.api_key_env = "https://api.anthropic.com", "claude-sonnet-5-5", "ANTHROPIC_API_KEY"
        if args.llm_base_url:
            llm.base_url = args.llm_base_url
        if args.llm_model:
            llm.model = args.llm_model
        if args.llm_api_key_env is not None:
            llm.api_key_env = args.llm_api_key_env
        if llm.api_key_env and not llm.dry_run and not os.environ.get(llm.api_key_env):
            print(f"pqc-sentinel: --classifier llm needs the API key in ${llm.api_key_env}", file=sys.stderr)
            return EXIT_ERROR

    try:
        report = build_report(args.paths, root=args.root, include_tests=not args.exclude_tests,
                              min_confidence=args.min_confidence, baseline=args.baseline, llm=llm)
    except (json.JSONDecodeError, KeyError, AttributeError) as exc:
        print(f"pqc-sentinel: could not read baseline {args.baseline}: {exc}", file=sys.stderr)
        return EXIT_ERROR

    if llm is not None:
        st = llm.stats
        print(f"pqc-sentinel: llm: {st.get('prompts', 0)} prompt(s), {st['calls']} call(s), {st['cached']} cached, "
              f"{st['failed']} failed, ~{st['prompt_chars'] // 4} prompt tokens sent"
              f"{' (dry run: nothing sent)' if llm.dry_run else ''}", file=sys.stderr)
        for e in st.get("errors", [])[:3]:
            print(f"pqc-sentinel: llm error: {e}", file=sys.stderr)
        fb = report.fallback_entries()
        if fb and not llm.dry_run:
            print(f"pqc-sentinel: warning: {len(fb)} finding(s) kept the rule classifier's answer because the LLM "
                  f"call failed or gave no answer; every output marks them as rule fallbacks", file=sys.stderr)
    for err in report.errors:
        print(f"pqc-sentinel: warning: could not parse {err['file']}: {err['error']}", file=sys.stderr)

    renderers = {
        "text": lambda: text_out.render(report, show_remediation=not args.no_remediation),
        "markdown": lambda: md_out.render(report),
        "json": lambda: _dump(report.to_dict()),
        "sarif": lambda: _dump(sarif_out.render(report)),
        "cbom": lambda: _dump(cbom_out.render(report, project_name=args.project_name)),
    }
    try:
        main_out = renderers[args.format]()
        if args.output:
            _write(args.output, main_out)
        elif not (args.quiet and args.format == "text"):
            sys.stdout.write(main_out)
        for fmt, path in (("json", args.json), ("sarif", args.sarif), ("cbom", args.cbom),
                          ("markdown", args.markdown)):
            if path:
                _write(path, renderers[fmt]())
                print(f"pqc-sentinel: wrote {fmt} to {path}", file=sys.stderr)
    except OSError as exc:
        print(f"pqc-sentinel: could not write output: {exc}", file=sys.stderr)
        return EXIT_ERROR

    if args.fail_on:
        failing = [e for e in report.entries
                   if e.migration_class in args.fail_on and not e.in_baseline
                   and e.finding.severity >= args.fail_min_severity]
        if failing:
            print(f"pqc-sentinel: {len(failing)} finding(s) match --fail-on "
                  f"{','.join(sorted(args.fail_on))} (severity >= {args.fail_min_severity}"
                  f"{', not in baseline' if args.baseline else ''}): failing", file=sys.stderr)
            return EXIT_FAIL
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
