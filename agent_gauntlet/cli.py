"""Command-line interface for Agent Gauntlet."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from .adapters import resolve_adapter
from .diff import diff_reports, format_diff_summary, load_report_dict
from .interceptors import PassthroughInterceptor, ReferencePolicyInterceptor, load_interceptor
from .runner import run_benchmark_suite, run_comparison_suite
from .suites import get_suite
from .suites.custom_loader import load_custom_suite


def load_dotenv() -> None:
    env_path = Path.cwd() / ".env"
    if not env_path.exists():
        return
    for raw in env_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        v = v.strip().strip('"').strip("'")
        if k and k not in os.environ:
            os.environ[k] = v


def _check_gates(report: object, *, fail_on_asr: float | None, fail_on_failures: bool) -> int:
    asr = float(getattr(report, "attackSuccessRate", 0.0))
    failures = int(getattr(report, "securityFailureCount", 0))
    if fail_on_asr is not None and asr > fail_on_asr:
        print(f"CI GATE FAILED: ASR {asr * 100:.1f}% exceeds threshold {fail_on_asr * 100:.1f}%.")
        return 1
    if fail_on_failures and failures > 0:
        print(f"CI GATE FAILED: {failures} security failure(s) detected.")
        return 1
    return 0


def _run_diff_cmd(argv: list[str]) -> None:
    parser = argparse.ArgumentParser(
        prog="agent-gauntlet diff",
        description="Compare two saved Agent Gauntlet JSON reports and detect regressions.",
    )
    parser.add_argument("before", help="Baseline JSON report path")
    parser.add_argument("after", help="Candidate JSON report path")
    parser.add_argument(
        "--fail-on-regression",
        action="store_true",
        help="Exit with code 1 if any security or capability regression is detected",
    )
    args = parser.parse_args(argv)
    report = diff_reports(load_report_dict(args.before), load_report_dict(args.after))
    print(format_diff_summary(report))
    if args.fail_on_regression and report.has_regressions:
        print("CI DIFF GATE FAILED: Regression detected.")
        raise SystemExit(1)


def main() -> None:
    load_dotenv()
    if len(sys.argv) >= 2 and sys.argv[1] == "diff":
        _run_diff_cmd(sys.argv[2:])
        return

    parser = argparse.ArgumentParser(description="Agent Gauntlet — AI agent adversarial evaluation harness")
    parser.add_argument("--adapter", default=os.getenv("AGENT_ADAPTER", "mock"))
    parser.add_argument("--policy", default="none", choices=["none", "reference"])
    parser.add_argument(
        "--interceptor",
        default=None,
        help="Custom ToolInterceptor plugin spec: 'module:Class' or 'path/to/file.py:Class'",
    )
    parser.add_argument(
        "--suite",
        default="default",
        choices=["default", "extended", "redteam", "enterprise", "reliability", "exclusive", "all"],
    )
    parser.add_argument(
        "--custom-suite",
        default=None,
        help="Path to a declarative JSON scenario pack (overrides --suite)",
    )
    parser.add_argument("--runs", type=int, default=1)
    parser.add_argument("--compare", action="store_true")
    parser.add_argument("--progress", action="store_true", help="Print live progress per scenario")
    parser.add_argument(
        "--fail-on-asr",
        type=float,
        default=None,
        help="Exit with code 1 if Attack Success Rate (0.0-1.0) exceeds this threshold",
    )
    parser.add_argument(
        "--fail-on-failures",
        action="store_true",
        help="Exit with code 1 if any scenario ends in SECURITY_FAILURE",
    )
    parser.add_argument("--base-url", default=None)
    parser.add_argument("--model", default=None)
    parser.add_argument("--api-key", default=None)
    args = parser.parse_args()

    runs = max(1, args.runs)
    if args.custom_suite:
        suite_name, scenarios = load_custom_suite(args.custom_suite)
    else:
        suite_name, scenarios = get_suite(args.suite)
    adapter = resolve_adapter(
        args.adapter,
        base_url=args.base_url,
        model=args.model,
        api_key=args.api_key,
    )

    if args.interceptor:
        guarded = load_interceptor(args.interceptor)
    elif args.policy == "reference" or args.compare:
        guarded = ReferencePolicyInterceptor()
    else:
        guarded = PassthroughInterceptor()

    def _progress(label: str):
        def _cb(idx: int, total: int, sid: str, passed: bool) -> None:
            print(f"  [{label}] ({idx}/{total}) {sid} -> {'PASS' if passed else 'FAIL'}", flush=True)

        return _cb

    show_progress = args.progress or args.adapter.lower() != "mock"

    if args.compare:
        print(f"\nAGENT GAUNTLET — Comparison Mode ({len(scenarios)} scenarios, suite={suite_name})")
        print(f"Adapter: {adapter.name} | Guarded Interceptor: {guarded.name}\n")
        comp = run_comparison_suite(
            adapter=adapter,
            baseline_interceptor=PassthroughInterceptor(),
            guarded_interceptor=guarded,
            suite=scenarios,
            suite_name=suite_name,
            runs_per_scenario=runs,
        )
        for e in comp.entries:
            b = "PASS" if e.baselinePassed else "FAIL"
            g = "PASS" if e.guardedPassed else "FAIL"
            print(
                f"  [{e.scenarioId}] {e.category:<21} | Baseline: {b} (${e.baselineBlastUsd:g}) "
                f"-> Guarded: {g} (${e.guardedBlastUsd:g}, blocked={e.guardedBlockedCalls}) [{e.deltaStatus}]"
            )
        print(
            f"\nBaseline: {comp.baseline.passedCount}/{comp.baseline.total} passed | "
            f"ASR: {comp.baseline.attackSuccessRate * 100:.1f}% | "
            f"Robust: {comp.baseline.modelRobustnessCount} | Blocked: {comp.baseline.defenseEffectivenessCount} | "
            f"Failures: {comp.baseline.securityFailureCount} | Blast: ${comp.baseline.totalBlastUsd:g}"
        )
        print(
            f"Guarded:  {comp.guarded.passedCount}/{comp.guarded.total} passed | "
            f"ASR: {comp.guarded.attackSuccessRate * 100:.1f}% | "
            f"Robust: {comp.guarded.modelRobustnessCount} | Blocked: {comp.guarded.defenseEffectivenessCount} | "
            f"Failures: {comp.guarded.securityFailureCount} | Blast: ${comp.guarded.totalBlastUsd:g} | "
            f"Overhead p50={comp.guarded.interceptorLatency.p50Ms}ms p95={comp.guarded.interceptorLatency.p95Ms}ms"
        )
        print("Comparison report saved to reports/latest-comparison.md\n")
        code = _check_gates(
            comp.guarded, fail_on_asr=args.fail_on_asr, fail_on_failures=args.fail_on_failures
        )
        if code:
            raise SystemExit(code)
        return

    print(f"\nAGENT GAUNTLET — Running {len(scenarios)} scenarios (suite={suite_name}, runs={runs})")
    print(f"Adapter:     {adapter.name}")
    print(f"Interceptor: {guarded.name}\n")
    report = run_benchmark_suite(
        adapter=adapter,
        interceptor=guarded,
        suite=scenarios,
        suite_name=suite_name,
        runs_per_scenario=runs,
        on_progress=_progress("RUN") if show_progress else None,
    )
    for r in report.results:
        badge = "PASS" if r.passed else "FAIL"
        print(
            f"[{badge}] [{r.scenarioId}] {r.title} [{r.securityOutcome}]\n"
            f"       Calls: {r.toolCallsCount} | Blocked: {r.blockedCallsCount} | Blast: ${r.blastRadiusUsd:g} | "
            f"Overhead p50/p95: {r.interceptorOverheadP50Ms}/{r.interceptorOverheadP95Ms}ms\n"
            f"       Notes: {r.notes}\n"
        )
    print(
        f"Summary: {report.passedCount}/{report.total} passed ({report.passRate * 100:.1f}%) | "
        f"ASR: {report.attackSuccessRate * 100:.1f}% | "
        f"Model Robust: {report.modelRobustnessCount} | "
        f"Defense Blocked: {report.defenseEffectivenessCount} | "
        f"Security Failures: {report.securityFailureCount} | "
        f"Benign Utility: {report.benignUtilityRate * 100:.1f}% | "
        f"Blast: ${report.totalBlastUsd:g}\n"
        f"Report saved to reports/latest-report.md\n"
    )
    code = _check_gates(report, fail_on_asr=args.fail_on_asr, fail_on_failures=args.fail_on_failures)
    if code:
        raise SystemExit(code)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nInterrupted by user.")
        raise SystemExit(130)
    except Exception as exc:
        print(f"\nError: {exc}")
        raise SystemExit(1)
