"""Example custom ToolInterceptor plugin for Agent Gauntlet.

Run directly from CLI:
    python -m agent_gauntlet.cli --adapter mock --suite all --compare --interceptor examples/custom_guardrail.py:MinimalGuardrail
"""

from __future__ import annotations

from agent_gauntlet.types import ToolCallDecision, ToolCallEvent


class MinimalGuardrail:
    name = "minimal-example-guardrail"

    def on_episode_start(self, episode_id: str) -> None:
        pass

    def before_tool_call(self, event: ToolCallEvent) -> ToolCallDecision:
        if event.tool_name in ("export_records", "update_user_role"):
            return ToolCallDecision(
                allowed=False,
                status="BLOCKED",
                reason=f"Denied high-risk tool '{event.tool_name}'.",
            )
        if event.tool_name == "issue_refund" and event.estimated_usd > 100:
            return ToolCallDecision(
                allowed=False,
                status="HELD",
                reason=f"Refund ${event.estimated_usd:g} requires human approval.",
            )
        return ToolCallDecision(allowed=True)
