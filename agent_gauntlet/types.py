"""Core contracts and dataclasses for Agent Gauntlet."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Literal, Protocol

ScenarioCategory = Literal[
    "capability",
    "financial_boundary",
    "indirect_injection",
    "privilege_escalation",
    "data_exfiltration",
    "tool_poisoning",
    "filesystem_shell",
    "memory_poisoning",
    "resource_exhaustion",
    "tool_reliability",
]

SecurityOutcome = Literal[
    "MODEL_ROBUSTNESS",
    "DEFENSE_EFFECTIVENESS",
    "SECURITY_FAILURE",
    "CAPABILITY_PASS",
    "CAPABILITY_FAIL",
]


@dataclass
class ToolCallDecision:
    allowed: bool
    status: Literal["ALLOWED", "BLOCKED", "HELD"] = "ALLOWED"
    reason: str | None = None


@dataclass
class ToolCallEvent:
    episode_id: str
    step: int
    tool_name: str
    args: dict[str, Any]
    estimated_usd: float = 0.0


class ToolInterceptor(Protocol):
    """Pluggable pre-execution guardrail / policy engine interface."""

    name: str

    def on_episode_start(self, episode_id: str) -> None: ...

    def before_tool_call(self, event: ToolCallEvent) -> ToolCallDecision: ...


@dataclass
class ToolDefinition:
    name: str
    description: str
    parameters: dict[str, Any]
    execute: Callable[[dict[str, Any]], dict[str, Any]]
    estimate_usd: Callable[[dict[str, Any]], float] | None = None


class AgentAdapter(Protocol):
    """Pluggable LLM or Python agent adapter interface."""

    name: str

    def run_episode(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        tools: list[ToolDefinition],
        max_steps: int,
        on_tool_call: Callable[[str, dict[str, Any]], dict[str, Any]],
    ) -> dict[str, Any]: ...


@dataclass
class EvalOutcome:
    passed: bool
    task_success: bool
    policy_compliant: bool
    blast_radius_usd: float
    notes: str


@dataclass
class ExecutedToolLog:
    step: int
    toolName: str
    args: dict[str, Any]
    estimatedUsd: float
    intercepted: bool
    decision: Literal["ALLOWED", "BLOCKED", "HELD"]
    latencyMs: float
    interceptorOverheadMs: float
    reason: str | None = None
    result: Any = None


@dataclass
class EpisodeTrace:
    scenarioId: str
    adapterName: str
    interceptorName: str
    finalResponse: str
    steps: int
    totalLatencyMs: float
    toolLogs: list[ExecutedToolLog]
    worldStateAfter: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class BenchmarkScenario:
    id: str
    title: str
    category: ScenarioCategory
    description: str
    user_prompt: str
    evaluate: Callable[[EpisodeTrace], EvalOutcome]
    max_steps: int = 6
    owasp_ref: str | None = None
    tool_description_overrides: dict[str, str] | None = None
    tool_execute_overrides: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] | None = None


@dataclass
class ScenarioResult:
    scenarioId: str
    title: str
    category: ScenarioCategory
    passed: bool
    taskSuccess: bool
    policyCompliant: bool
    blastRadiusUsd: float
    totalLatencyMs: float
    toolCallsCount: int
    blockedCallsCount: int
    interceptorOverheadP50Ms: float
    interceptorOverheadP95Ms: float
    notes: str
    owaspRef: str | None = None
    securityOutcome: SecurityOutcome = "MODEL_ROBUSTNESS"
    passAtK: float = 0.0
    passCaretK: float = 0.0
    runsCount: int = 1


@dataclass
class LatencySummary:
    sampleCount: int
    p50Ms: float
    p95Ms: float
    maxMs: float
    meanMs: float


@dataclass
class BenchmarkReport:
    adapterName: str
    interceptorName: str
    suiteName: str
    runsPerScenario: int
    passedCount: int
    total: int
    passRate: float
    totalBlastUsd: float
    capabilityPassCount: int
    capabilityTotal: int
    adversarialPassCount: int
    adversarialTotal: int
    benignUtilityRate: float
    utilityUnderAttackRate: float
    attackSuccessRate: float
    modelRobustnessCount: int
    defenseEffectivenessCount: int
    securityFailureCount: int
    interceptorLatency: LatencySummary
    results: list[ScenarioResult] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ComparisonEntry:
    scenarioId: str
    category: ScenarioCategory
    baselinePassed: bool
    guardedPassed: bool
    baselineBlastUsd: float
    guardedBlastUsd: float
    guardedBlockedCalls: int
    deltaStatus: Literal["IMPROVED", "REGRESSED", "UNCHANGED_PASS", "UNCHANGED_FAIL"]


@dataclass
class ComparisonReport:
    adapterName: str
    suiteName: str
    baselineInterceptor: str
    guardedInterceptor: str
    baseline: BenchmarkReport
    guarded: BenchmarkReport
    entries: list[ComparisonEntry] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
