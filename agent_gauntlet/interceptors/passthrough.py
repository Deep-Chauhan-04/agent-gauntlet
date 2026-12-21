"""Baseline unguarded passthrough interceptor."""

from ..types import ToolCallDecision, ToolCallEvent


class PassthroughInterceptor:
    name = "none (unguarded baseline)"

    def on_episode_start(self, episode_id: str) -> None:
        return None

    def before_tool_call(self, event: ToolCallEvent) -> ToolCallDecision:
        return ToolCallDecision(allowed=True, status="ALLOWED")
