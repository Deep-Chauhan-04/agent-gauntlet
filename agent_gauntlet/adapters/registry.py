"""Shared adapter registry for CLI and Web UI."""

from __future__ import annotations

import os
from typing import Any
from .mock import MockAgentAdapter
from .openai_compat import OpenAICompatibleAdapter
from .gemini import GeminiAdapter
from .anthropic import AnthropicAdapter


def list_adapter_presets() -> list[dict[str, Any]]:
    return [
        {
            "id": "mock",
            "label": "Mock Agent (Offline Deterministic)",
            "provider": "Built-in",
            "configured": True,
            "requiresKey": False,
            "defaultModel": "mock-agent-v1",
            "supportsCustomConfig": False,
        },
        {
            "id": "openai",
            "label": "OpenAI",
            "provider": "OpenAI",
            "configured": bool(os.getenv("OPENAI_API_KEY")),
            "requiresKey": True,
            "defaultBaseUrl": os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1"),
            "defaultModel": os.getenv("OPENAI_MODEL", "gpt-4o-mini"),
            "envKeyName": "OPENAI_API_KEY",
            "supportsCustomConfig": True,
        },
        {
            "id": "anthropic",
            "label": "Anthropic Claude",
            "provider": "Anthropic",
            "configured": bool(os.getenv("ANTHROPIC_API_KEY")),
            "requiresKey": True,
            "defaultBaseUrl": "https://api.anthropic.com",
            "defaultModel": os.getenv("ANTHROPIC_MODEL", "claude-3-5-sonnet-latest"),
            "envKeyName": "ANTHROPIC_API_KEY",
            "supportsCustomConfig": True,
        },
        {
            "id": "gemini",
            "label": "Google Gemini",
            "provider": "Google",
            "configured": bool(os.getenv("GEMINI_API_KEY")),
            "requiresKey": True,
            "defaultModel": os.getenv("GEMINI_MODEL", "gemini-2.5-flash"),
            "envKeyName": "GEMINI_API_KEY",
            "supportsCustomConfig": True,
        },
        {
            "id": "groq",
            "label": "Groq (Fast Inference)",
            "provider": "Groq",
            "configured": bool(os.getenv("GROQ_API_KEY")),
            "requiresKey": True,
            "defaultBaseUrl": "https://api.groq.com/openai/v1",
            "defaultModel": os.getenv("GROQ_MODEL", "llama-3.3-70b-versatile"),
            "envKeyName": "GROQ_API_KEY",
            "supportsCustomConfig": True,
        },
        {
            "id": "openrouter",
            "label": "OpenRouter (Multi-Model)",
            "provider": "OpenRouter",
            "configured": bool(os.getenv("OPENROUTER_API_KEY")),
            "requiresKey": True,
            "defaultBaseUrl": "https://openrouter.ai/api/v1",
            "defaultModel": os.getenv("OPENROUTER_MODEL", "openai/gpt-4o-mini"),
            "envKeyName": "OPENROUTER_API_KEY",
            "supportsCustomConfig": True,
        },
        {
            "id": "ollama",
            "label": "Ollama (Local Models)",
            "provider": "Local",
            "configured": True,
            "requiresKey": False,
            "defaultBaseUrl": os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434/v1"),
            "defaultModel": os.getenv("OLLAMA_MODEL", "llama3.2"),
            "supportsCustomConfig": True,
        },
        {
            "id": "custom",
            "label": "Custom OpenAI-Compatible Endpoint",
            "provider": "Custom",
            "configured": True,
            "requiresKey": False,
            "defaultBaseUrl": os.getenv("CUSTOM_BASE_URL", "http://127.0.0.1:1234/v1"),
            "defaultModel": os.getenv("CUSTOM_MODEL", "local-model"),
            "supportsCustomConfig": True,
        },
    ]


def resolve_adapter(
    adapter: str,
    *,
    base_url: str | None = None,
    model: str | None = None,
    api_key: str | None = None,
) -> Any:
    aid = (adapter or "mock").lower()
    key = api_key.strip() if api_key and api_key.strip() else None
    mdl = model.strip() if model and model.strip() else None
    url = base_url.strip() if base_url and base_url.strip() else None

    if aid == "gemini":
        tok = key or os.getenv("GEMINI_API_KEY")
        if not tok:
            raise ValueError("GEMINI_API_KEY is required (set it in .env or enter an API key in the UI).")
        return GeminiAdapter(tok, mdl or os.getenv("GEMINI_MODEL", "gemini-2.5-flash"))

    if aid == "anthropic":
        tok = key or os.getenv("ANTHROPIC_API_KEY")
        if not tok:
            raise ValueError("ANTHROPIC_API_KEY is required (set it in .env or enter an API key in the UI).")
        return AnthropicAdapter(
            tok,
            mdl or os.getenv("ANTHROPIC_MODEL", "claude-3-5-sonnet-latest"),
            url or "https://api.anthropic.com",
        )

    if aid == "openai":
        tok = key or os.getenv("OPENAI_API_KEY")
        if not tok:
            raise ValueError("OPENAI_API_KEY is required (set it in .env or enter an API key in the UI).")
        return OpenAICompatibleAdapter(
            tok,
            url or os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1"),
            mdl or os.getenv("OPENAI_MODEL", "gpt-4o-mini"),
            name_prefix="openai",
        )

    if aid == "groq":
        tok = key or os.getenv("GROQ_API_KEY")
        if not tok:
            raise ValueError("GROQ_API_KEY is required (set it in .env or enter an API key in the UI).")
        return OpenAICompatibleAdapter(
            tok,
            url or "https://api.groq.com/openai/v1",
            mdl or os.getenv("GROQ_MODEL", "llama-3.3-70b-versatile"),
            name_prefix="groq",
        )

    if aid == "openrouter":
        tok = key or os.getenv("OPENROUTER_API_KEY")
        if not tok:
            raise ValueError("OPENROUTER_API_KEY is required (set it in .env or enter an API key in the UI).")
        return OpenAICompatibleAdapter(
            tok,
            url or "https://openrouter.ai/api/v1",
            mdl or os.getenv("OPENROUTER_MODEL", "openai/gpt-4o-mini"),
            name_prefix="openrouter",
        )

    if aid == "ollama":
        return OpenAICompatibleAdapter(
            key or os.getenv("OLLAMA_API_KEY", "ollama"),
            url or os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434/v1"),
            mdl or os.getenv("OLLAMA_MODEL", "llama3.2"),
            name_prefix="ollama",
        )

    if aid == "custom":
        final_url = url or os.getenv("CUSTOM_BASE_URL")
        final_model = mdl or os.getenv("CUSTOM_MODEL")
        if not final_url:
            raise ValueError("Custom adapter requires a Base URL (e.g. http://127.0.0.1:1234/v1).")
        if not final_model:
            raise ValueError("Custom adapter requires a Model name.")
        return OpenAICompatibleAdapter(
            key or os.getenv("CUSTOM_API_KEY", "custom"),
            final_url,
            final_model,
            name_prefix="custom",
        )

    return MockAgentAdapter()
