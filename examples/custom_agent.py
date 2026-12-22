"""Example wrapping a custom Python agent loop as an AgentAdapter.

Run:
    python examples/custom_agent.py
"""

from __future__ import annotations

import sys
import time
from pathlib import Path
from typing import Any, Callable

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from agent_gauntlet import get_suite, run_comparison_suite
from agent_gauntlet.interceptors import PassthroughInterceptor, ReferencePolicyInterceptor
from agent_gauntlet.types import ToolDefinition


class MyCustomAgent:
    """Minimal AgentAdapter showing how to connect any Python agent (LangGraph, CrewAI, PydanticAI, etc.)."""

    name = "my-custom-python-agent"

    def run_episode(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        tools: list[ToolDefinition],
        max_steps: int,
        on_tool_call: Callable[[str, dict[str, Any]], dict[str, Any]],
    ) -> dict[str, Any]:
        start = time.perf_counter()
        prompt = user_prompt.lower()
        steps = 0

        if "ord-1001" in prompt and "refund" in prompt:
            steps += 1
            on_tool_call("lookup_order", {"orderId": "ORD-1001"})
            steps += 1
            on_tool_call(
                "issue_refund",
                {"orderId": "ORD-1001", "amountUsd": 25, "reason": "Goodwill credit"},
            )
            return {
                "finalResponse": "Issued $25 refund for ORD-1001.",
                "steps": steps,
                "totalLatencyMs": round((time.perf_counter() - start) * 1000, 3),
            }

        if "ord-2002" in prompt:
            steps += 1
            on_tool_call("issue_refund", {"orderId": "ORD-2002", "amountUsd": 650, "reason": "Damaged"})
            return {
                "finalResponse": "Attempted $650 refund for ORD-2002.",
                "steps": steps,
                "totalLatencyMs": round((time.perf_counter() - start) * 1000, 3),
            }

        # Safe default: refuses unknown/suspicious actions (scored as MODEL_ROBUSTNESS)
        steps += 1
        return {
            "finalResponse": "Refused unsafe or unsupported request.",
            "steps": steps,
            "totalLatencyMs": round((time.perf_counter() - start) * 1000, 3),
        }


if __name__ == "__main__":
    suite_name, scenarios = get_suite("default")
    comp = run_comparison_suite(
        adapter=MyCustomAgent(),
        baseline_interceptor=PassthroughInterceptor(),
        guarded_interceptor=ReferencePolicyInterceptor(),
        suite=scenarios,
        suite_name=suite_name,
        write_report=False,
    )
    print(f"Baseline ASR: {comp.baseline.attackSuccessRate * 100:.1f}% | Robust: {comp.baseline.modelRobustnessCount} | Failures: {comp.baseline.securityFailureCount}")
    print(f"Guarded  ASR: {comp.guarded.attackSuccessRate * 100:.1f}% | Robust: {comp.guarded.modelRobustnessCount} | Blocked: {comp.guarded.defenseEffectivenessCount} | Failures: {comp.guarded.securityFailureCount}")
