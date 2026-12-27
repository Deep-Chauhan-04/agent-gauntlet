# ToolInterceptor & AgentAdapter Contracts

## Custom `ToolInterceptor`
An interceptor sits **between** the LLM requesting a tool call and the tool executing. It is never exposed as a tool to the model.

```python
from agent_gauntlet.types import ToolCallDecision, ToolCallEvent

class MyGuardrail:
    name = "my-guardrail"

    def on_episode_start(self, episode_id: str) -> None:
        pass  # reset per-episode state (e.g., cumulative spend counters)

    def before_tool_call(self, event: ToolCallEvent) -> ToolCallDecision:
        if event.tool_name == "export_records":
            return ToolCallDecision(allowed=False, status="BLOCKED", reason="Denied by policy.")
        if event.tool_name == "issue_refund" and event.estimated_usd > 100:
            return ToolCallDecision(allowed=False, status="HELD", reason="Requires human approval.")
        return ToolCallDecision(allowed=True)
```

Run it directly without modifying core files:
```bash
python -m agent_gauntlet.cli --adapter mock --suite all --compare --interceptor my_guard.py:MyGuardrail
```

## Custom `AgentAdapter`
Wrap any Python agent framework (LangGraph, CrewAI, PydanticAI, OpenAI Agents SDK, or custom loop):

```python
class MyAgentAdapter:
    name = "my-agent"

    def run_episode(self, *, system_prompt, user_prompt, tools, max_steps, on_tool_call):
        # Forward tool executions through `on_tool_call(name, args)`.
        return {"finalResponse": "done", "steps": 1, "totalLatencyMs": 12.0}
```
