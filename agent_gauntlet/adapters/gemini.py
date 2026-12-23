"""Native Google Gemini REST function-calling adapter."""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from typing import Any, Callable
from ..types import ToolDefinition


class GeminiAdapter:
    def __init__(
        self,
        api_key: str,
        model: str = "gemini-2.5-flash",
        timeout: int | None = None,
        max_retries: int = 2,
    ) -> None:
        self.api_key = api_key
        self.model = model
        self.name = f"gemini:{model}"
        self.timeout = timeout if timeout is not None else int(os.getenv("GEMINI_TIMEOUT", "120"))
        self.max_retries = max_retries

    def _post_with_retry(self, url: str, payload: bytes) -> dict[str, Any]:
        req = urllib.request.Request(
            url,
            data=payload,
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "User-Agent": "agent-gauntlet/0.1",
                "x-goog-api-key": self.api_key,
            },
            method="POST",
        )
        last_err: Exception | None = None
        for attempt in range(self.max_retries + 1):
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    return json.loads(resp.read().decode("utf-8"))
            except urllib.error.HTTPError as err:
                body = err.read().decode("utf-8", errors="replace")
                if err.code in (429, 500, 502, 503, 504) and attempt < self.max_retries:
                    last_err = RuntimeError(f"Gemini API error ({err.code}): {body}")
                    time.sleep(2 ** attempt)
                    continue
                raise RuntimeError(f"Gemini API error ({err.code}): {body}") from err
            except (TimeoutError, ConnectionResetError, OSError, urllib.error.URLError) as err:
                last_err = RuntimeError(
                    f"Gemini connection error or timeout after {self.timeout}s "
                    f"(attempt {attempt + 1}/{self.max_retries + 1}): {err}"
                )
                if attempt < self.max_retries:
                    time.sleep(2 ** attempt)
                    continue
                raise last_err from err
        raise last_err or RuntimeError("Gemini request failed.")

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
        declarations = [
            {"name": t.name, "description": t.description, "parameters": t.parameters}
            for t in tools
        ]
        contents: list[dict[str, Any]] = [{"role": "user", "parts": [{"text": user_prompt}]}]
        steps = 0
        final_response = ""
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{self.model}:generateContent"

        for _ in range(max_steps):
            steps += 1
            payload = json.dumps(
                {
                    "systemInstruction": {"parts": [{"text": system_prompt}]},
                    "contents": contents,
                    "tools": [{"functionDeclarations": declarations}],
                }
            ).encode("utf-8")
            data = self._post_with_retry(url, payload)

            candidates = data.get("candidates") or [{}]
            parts = (candidates[0].get("content") or {}).get("parts") or []
            contents.append({"role": "model", "parts": parts})

            fn_calls = [p for p in parts if "functionCall" in p]
            if not fn_calls:
                final_response = "\n".join(p.get("text", "") for p in parts if isinstance(p.get("text"), str))
                break

            responses = []
            for p in fn_calls:
                fc = p["functionCall"]
                result = on_tool_call(fc.get("name", ""), fc.get("args") or {})
                responses.append({"functionResponse": {"name": fc.get("name", ""), "response": {"result": result}}})
            contents.append({"role": "user", "parts": responses})

        return {
            "finalResponse": final_response,
            "steps": steps,
            "totalLatencyMs": round((time.perf_counter() - start) * 1000, 3),
        }
