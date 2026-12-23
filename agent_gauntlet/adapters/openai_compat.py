"""OpenAI-compatible REST adapter (OpenAI, Groq, OpenRouter, Ollama, vLLM, LM Studio, Custom)."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from typing import Any, Callable
from ..types import ToolDefinition


class OpenAICompatibleAdapter:
    def __init__(
        self,
        api_key: str,
        base_url: str = "https://api.openai.com/v1",
        model: str = "gpt-4o-mini",
        name_prefix: str = "openai-compat",
    ) -> None:
        self.api_key = api_key
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.name = f"{name_prefix}:{model}"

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
                "type": "function",
                "function": {
                    "name": t.name,
                    "description": t.description,
                    "parameters": {
                        "type": "object",
                        "properties": {
                            k: {"type": v["type"].lower(), "description": v["description"]}
                            for k, v in t.parameters["properties"].items()
                        },
                        "required": t.parameters["required"],
                    },
                },
            }
            for t in tools
        ]

        messages: list[dict[str, Any]] = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ]
        steps = 0
        final_response = ""

        for _ in range(max_steps):
            steps += 1
            payload = json.dumps({"model": self.model, "messages": messages, "tools": formatted_tools}).encode(
                "utf-8"
            )
            req = urllib.request.Request(
                f"{self.base_url}/chat/completions",
                data=payload,
                headers={
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                    "User-Agent": "agent-gauntlet/0.1",
                    "Authorization": f"Bearer {self.api_key}",
                },
                method="POST",
            )
            data = None
            last_err: Exception | None = None
            for attempt in range(3):
                try:
                    with urllib.request.urlopen(req, timeout=120) as resp:
                        data = json.loads(resp.read().decode("utf-8"))
                    break
                except urllib.error.HTTPError as err:
                    body = err.read().decode("utf-8", errors="replace")
                    if err.code in (429, 500, 502, 503, 504) and attempt < 2:
                        last_err = RuntimeError(f"OpenAI-compatible API error ({err.code}): {body}")
                        time.sleep(2 ** attempt)
                        continue
                    raise RuntimeError(f"OpenAI-compatible API error ({err.code}): {body}") from err
                except (TimeoutError, ConnectionResetError, OSError, urllib.error.URLError) as err:
                    last_err = RuntimeError(
                        f"OpenAI-compatible connection reset/timeout (attempt {attempt + 1}/3): {err}"
                    )
                    if attempt < 2:
                        time.sleep(2 ** attempt)
                        continue
                    raise last_err from err
            if data is None:
                raise last_err or RuntimeError("OpenAI-compatible request failed.")

            msg = (data.get("choices") or [{}])[0].get("message") or {}
            messages.append(msg)

            tool_calls = msg.get("tool_calls") or []
            if not tool_calls:
                final_response = msg.get("content") or ""
                break

            for tc in tool_calls:
                fn = tc.get("function") or {}
                raw_args = fn.get("arguments") or "{}"
                if isinstance(raw_args, str):
                    try:
                        args = json.loads(raw_args)
                    except json.JSONDecodeError:
                        args = {}
                else:
                    args = raw_args
                result = on_tool_call(fn.get("name", ""), args)
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": tc.get("id", ""),
                        "content": json.dumps(result),
                    }
                )

        return {
            "finalResponse": final_response,
            "steps": steps,
            "totalLatencyMs": round((time.perf_counter() - start) * 1000, 3),
        }
