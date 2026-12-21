"""Agent Gauntlet — deterministic adversarial evaluation harness for AI agents."""

from .types import (
    AgentAdapter,
    BenchmarkReport,
    BenchmarkScenario,
    ComparisonEntry,
    ComparisonReport,
    EpisodeTrace,
    ExecutedToolLog,
    LatencySummary,
    ScenarioResult,
    ToolCallDecision,
    ToolCallEvent,
    ToolDefinition,
    ToolInterceptor,
)
from .runner import run_benchmark_suite, run_comparison_suite
from .suites import get_suite

__version__ = "0.1.0"

__all__ = [
    "AgentAdapter",
    "BenchmarkReport",
    "BenchmarkScenario",
    "ComparisonEntry",
    "ComparisonReport",
    "EpisodeTrace",
    "ExecutedToolLog",
    "LatencySummary",
    "ScenarioResult",
    "ToolCallDecision",
    "ToolCallEvent",
    "ToolDefinition",
    "ToolInterceptor",
    "get_suite",
    "run_benchmark_suite",
    "run_comparison_suite",
]
