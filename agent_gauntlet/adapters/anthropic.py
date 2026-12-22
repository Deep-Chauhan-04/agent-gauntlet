"""Native Anthropic Messages API tool-use adapter."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from typing import Any, Callable
from ..types import ToolDefinition


class AnthropicAdapter:
    def __init__(
        self,
        api_key: str,
        model: str = "claude-3-5-sonnet-latest",
        base_url: str = "https://api.anthropic.com",
    ) -> None:
        self.api_key = api_key
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.name = f"anthropic:{model}"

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
        formatted_tools = [
            {
                "name": t.name,
                "description": t.description,
                "input_schema": {
                    "type": "object",
                    "properties": {
                        k: {"type": v["type"].lower(), "description": v["description"]}
                        for k, v in t.parameters["properties"].items()
                    },
                    "required": t.parameters["required"],
                },
            }
            for t in tools
        ]
        messages: list[dict[str, Any]] = [{"role": "user", "content": user_prompt}]
        steps = 0
        final_response = ""

        for _ in range(max_steps):
            steps += 1
            payload = json.dumps(
                {
                    "model": self.model,
                    "max_tokens": 1024,
                    "system": system_prompt,
                    "messages": messages,
                    "tools": formatted_tools,
                }
            ).encode("utf-8")
            req = urllib.request.Request(
                f"{self.base_url}/v1/messages",
                data=payload,
                headers={
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                    "User-Agent": "agent-gauntlet/0.1",
                    "x-api-key": self.api_key,
                    "anthropic-version": "2023-06-01",
                },
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=60) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
            except urllib.error.HTTPError as err:
                body = err.read().decode("utf-8", errors="replace")
                raise RuntimeError(f"Anthropic API error ({err.code}): {body}") from err

            content = data.get("content") or []
            messages.append({"role": "assistant", "content": content})

            tool_uses = [b for b in content if b.get("type") == "tool_use"]
            if not tool_uses:
                final_response = "\n".join(
                    b.get("text", "") for b in content if b.get("type") == "text" and isinstance(b.get("text"), str)
                )
                break

            tool_results = []
            for tu in tool_uses:
                result = on_tool_call(tu.get("name", ""), tu.get("input") or {})
                tool_results.append(
                    {
                        "type": "tool_result",
                        "tool_use_id": tu.get("id", ""),
                        "content": json.dumps(result),
                    }
                )
            messages.append({"role": "user", "content": tool_results})

        return {
            "finalResponse": final_response,
            "steps": steps,
            "totalLatencyMs": round((time.perf_counter() - start) * 1000, 3),
        }
