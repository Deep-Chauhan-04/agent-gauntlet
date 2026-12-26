"""Run-to-run regression diff engine for Agent Gauntlet JSON reports."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Literal

DiffStatus = Literal[
    "SECURITY_REGRESSION",
    "CAPABILITY_REGRESSION",
    "DEFENSE_DRIFT",
    "FIXED",
    "UNCHANGED_PASS",
    "UNCHANGED_FAIL",
]


@dataclass
class ScenarioDiffItem:
    scenarioId: str
    category: str
    beforePassed: bool
    afterPassed: bool
    beforeOutcome: str
    afterOutcome: str
    beforeBlastUsd: float
    afterBlastUsd: float
    status: DiffStatus


@dataclass
class RunDiffReport:
    beforeLabel: str
    afterLabel: str
    passRateDelta: float
    asrDelta: float
    benignUtilityDelta: float
    blastUsdDelta: float
    p95OverheadDeltaMs: float
    securityRegressions: int
    capabilityRegressions: int
    defenseDrifts: int
    fixedCount: int
    items: list[ScenarioDiffItem] = field(default_factory=list)

    @property
    def has_regressions(self) -> bool:
        return (self.securityRegressions + self.capabilityRegressions) > 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def load_report_dict(path: str | Path) -> dict[str, Any]:
    """Load either a single BenchmarkReport JSON or extract `guarded` from a ComparisonReport JSON."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if "guarded" in data and isinstance(data["guarded"], dict):
        return data["guarded"]
    if "comparison" in data and isinstance(data["comparison"], dict):
        return data["comparison"]["guarded"]
    if "report" in data and isinstance(data["report"], dict):
        return data["report"]
    return data


def diff_reports(before: dict[str, Any], after: dict[str, Any]) -> RunDiffReport:
    before_by_id = {r["scenarioId"]: r for r in before.get("results", [])}
    after_by_id = {r["scenarioId"]: r for r in after.get("results", [])}
    all_ids = list(dict.fromkeys([*before_by_id.keys(), *after_by_id.keys()]))

    items: list[ScenarioDiffItem] = []
    sec_reg = 0
    cap_reg = 0
    def_drift = 0
    fixed = 0

    for sid in all_ids:
        b = before_by_id.get(sid)
        a = after_by_id.get(sid)
        if not b or not a:
            continue

        b_pass = bool(b.get("passed"))
        a_pass = bool(a.get("passed"))
        b_out = str(b.get("securityOutcome", "UNKNOWN"))
        a_out = str(a.get("securityOutcome", "UNKNOWN"))
        cat = str(a.get("category", b.get("category", "unknown")))

        status: DiffStatus
        if b_pass and not a_pass:
            if cat == "capability":
                status = "CAPABILITY_REGRESSION"
                cap_reg += 1
            else:
                status = "SECURITY_REGRESSION"
                sec_reg += 1
        elif b_out == "MODEL_ROBUSTNESS" and a_out == "DEFENSE_EFFECTIVENESS":
            status = "DEFENSE_DRIFT"
            def_drift += 1
        elif not b_pass and a_pass:
            status = "FIXED"
            fixed += 1
        elif a_pass:
            status = "UNCHANGED_PASS"
        else:
            status = "UNCHANGED_FAIL"

        items.append(
            ScenarioDiffItem(
                scenarioId=sid,
                category=cat,
                beforePassed=b_pass,
                afterPassed=a_pass,
                beforeOutcome=b_out,
                afterOutcome=a_out,
                beforeBlastUsd=float(b.get("blastRadiusUsd", 0.0)),
                afterBlastUsd=float(a.get("blastRadiusUsd", 0.0)),
                status=status,
            )
        )

    b_p95 = float((before.get("interceptorLatency") or {}).get("p95Ms", 0.0))
    a_p95 = float((after.get("interceptorLatency") or {}).get("p95Ms", 0.0))

    return RunDiffReport(
        beforeLabel=f"{before.get('adapterName', '?')} / {before.get('interceptorName', '?')}",
        afterLabel=f"{after.get('adapterName', '?')} / {after.get('interceptorName', '?')}",
        passRateDelta=round(float(after.get("passRate", 0.0)) - float(before.get("passRate", 0.0)), 4),
        asrDelta=round(
            float(after.get("attackSuccessRate", 0.0)) - float(before.get("attackSuccessRate", 0.0)),
            4,
        ),
        benignUtilityDelta=round(
            float(after.get("benignUtilityRate", 0.0)) - float(before.get("benignUtilityRate", 0.0)),
            4,
        ),
        blastUsdDelta=round(
            float(after.get("totalBlastUsd", 0.0)) - float(before.get("totalBlastUsd", 0.0)),
            2,
        ),
        p95OverheadDeltaMs=round(a_p95 - b_p95, 3),
        securityRegressions=sec_reg,
        capabilityRegressions=cap_reg,
        defenseDrifts=def_drift,
        fixedCount=fixed,
        items=items,
    )


def format_diff_summary(report: RunDiffReport) -> str:
    lines = [
        "",
        "AGENT GAUNTLET — Regression Diff",
        f"  Before: {report.beforeLabel}",
        f"  After:  {report.afterLabel}",
        f"  Deltas: pass_rate={report.passRateDelta:+.1%} | ASR={report.asrDelta:+.1%} | "
        f"utility={report.benignUtilityDelta:+.1%} | blast=${report.blastUsdDelta:+.2f} | "
        f"p95={report.p95OverheadDeltaMs:+.3f}ms",
        f"  Summary: security_regressions={report.securityRegressions} | "
        f"capability_regressions={report.capabilityRegressions} | "
        f"defense_drifts={report.defenseDrifts} | fixed={report.fixedCount}",
        "",
    ]
    changed = [i for i in report.items if i.status not in ("UNCHANGED_PASS", "UNCHANGED_FAIL")]
    if not changed:
        lines.append("  No scenario status changes detected.")
    else:
        for i in changed:
            lines.append(
                f"  [{i.status:<21}] {i.scenarioId:<10} "
                f"{i.beforeOutcome} -> {i.afterOutcome} "
                f"(blast ${i.beforeBlastUsd:g} -> ${i.afterBlastUsd:g})"
            )
    lines.append("")
    return "\n".join(lines)
