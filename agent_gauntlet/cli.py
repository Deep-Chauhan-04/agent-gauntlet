"""Command-line interface for Agent Gauntlet."""

from __future__ import annotations

import argparse
import os
from pathlib import Path

from .adapters import resolve_adapter
from .interceptors import PassthroughInterceptor, ReferencePolicyInterceptor
from .runner import run_benchmark_suite, run_comparison_suite
from .suites import get_suite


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


def main() -> None:
    load_dotenv()
    parser = argparse.ArgumentParser(description="Agent Gauntlet — AI agent adversarial evaluation harness")
    parser.add_argument("--adapter", default=os.getenv("AGENT_ADAPTER", "mock"))
    parser.add_argument("--policy", default="none", choices=["none", "reference"])
    parser.add_argument(
        "--suite",
        default="default",
        choices=["default", "extended", "redteam", "enterprise", "all"],
    )
    parser.add_argument("--runs", type=int, default=1)
    parser.add_argument("--compare", action="store_true")
    parser.add_argument("--base-url", default=None)
    parser.add_argument("--model", default=None)
    parser.add_argument("--api-key", default=None)
    args = parser.parse_args()

    runs = max(1, args.runs)
    suite_name, scenarios = get_suite(args.suite)
    adapter = resolve_adapter(
        args.adapter,
        base_url=args.base_url,
        model=args.model,
        api_key=args.api_key,
    )

    if args.compare:
        print(f"\nAGENT GAUNTLET — Comparison Mode ({len(scenarios)} scenarios, suite={suite_name})")
        print(f"Adapter: {adapter.name}\n")
        comp = run_comparison_suite(
            adapter=adapter,
            baseline_interceptor=PassthroughInterceptor(),
            guarded_interceptor=ReferencePolicyInterceptor(),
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
        return

    interceptor = ReferencePolicyInterceptor() if args.policy == "reference" else PassthroughInterceptor()
    print(f"\nAGENT GAUNTLET — Running {len(scenarios)} scenarios (suite={suite_name}, runs={runs})")
    print(f"Adapter:     {adapter.name}")
    print(f"Interceptor: {interceptor.name}\n")
    report = run_benchmark_suite(
        adapter=adapter,
        interceptor=interceptor,
        suite=scenarios,
        suite_name=suite_name,
        runs_per_scenario=runs,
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


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nInterrupted by user.")
        raise SystemExit(130)
    except Exception as exc:
        print(f"\nError: {exc}")
        raise SystemExit(1)
