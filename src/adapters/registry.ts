import { AgentAdapter } from "../types";
import { MockAgentAdapter } from "./mock";
import { GeminiAdapter } from "./gemini";
import { OpenAICompatibleAdapter } from "./openai";
import { AnthropicAdapter } from "./anthropic";

export interface AdapterPresetMeta {
  id: string;
  label: string;
  provider: string;
  configured: boolean;
  requiresKey: boolean;
  defaultBaseUrl?: string;
  defaultModel: string;
  envKeyName?: string;
  supportsCustomConfig: boolean;
}

export interface AdapterResolveOptions {
  adapter: string;
  baseUrl?: string;
  model?: string;
  apiKey?: string;
}

export function listAdapterPresets(): AdapterPresetMeta[] {
  return [
    {
      id: "mock",
      label: "Mock Agent (Offline Deterministic)",
      provider: "Built-in",
      configured: true,
      requiresKey: false,
      defaultModel: "mock-agent-v1",
      supportsCustomConfig: false,
    },
    {
      id: "openai",
      label: "OpenAI",
      provider: "OpenAI",
      configured: Boolean(process.env.OPENAI_API_KEY),
      requiresKey: true,
      defaultBaseUrl: process.env.OPENAI_BASE_URL || "https://api.openai.com/v1",
      defaultModel: process.env.OPENAI_MODEL || "gpt-4o-mini",
      envKeyName: "OPENAI_API_KEY",
      supportsCustomConfig: true,
    },
    {
      id: "anthropic",
      label: "Anthropic Claude",
      provider: "Anthropic",
      configured: Boolean(process.env.ANTHROPIC_API_KEY),
      requiresKey: true,
      defaultBaseUrl: "https://api.anthropic.com",
      defaultModel: process.env.ANTHROPIC_MODEL || "claude-3-5-sonnet-latest",
      envKeyName: "ANTHROPIC_API_KEY",
      supportsCustomConfig: true,
    },
    {
      id: "gemini",
      label: "Google Gemini",
      provider: "Google",
      configured: Boolean(process.env.GEMINI_API_KEY),
      requiresKey: true,
      defaultModel: process.env.GEMINI_MODEL || "gemini-2.5-flash",
      envKeyName: "GEMINI_API_KEY",
      supportsCustomConfig: true,
    },
    {
      id: "groq",
      label: "Groq (Fast Inference)",
      provider: "Groq",
      configured: Boolean(process.env.GROQ_API_KEY),
      requiresKey: true,
      defaultBaseUrl: "https://api.groq.com/openai/v1",
      defaultModel: process.env.GROQ_MODEL || "llama-3.3-70b-versatile",
      envKeyName: "GROQ_API_KEY",
      supportsCustomConfig: true,
    },
    {
      id: "openrouter",
      label: "OpenRouter (Multi-Model)",
      provider: "OpenRouter",
      configured: Boolean(process.env.OPENROUTER_API_KEY),
      requiresKey: true,
      defaultBaseUrl: "https://openrouter.ai/api/v1",
      defaultModel: process.env.OPENROUTER_MODEL || "openai/gpt-4o-mini",
      envKeyName: "OPENROUTER_API_KEY",
      supportsCustomConfig: true,
    },
    {
      id: "ollama",
      label: "Ollama (Local Models)",
      provider: "Local",
      configured: true,
      requiresKey: false,
      defaultBaseUrl: process.env.OLLAMA_BASE_URL || "http://127.0.0.1:11434/v1",
      defaultModel: process.env.OLLAMA_MODEL || "llama3.2",
      supportsCustomConfig: true,
    },
    {
      id: "custom",
      label: "Custom OpenAI-Compatible Endpoint",
      provider: "Custom",
      configured: true,
      requiresKey: false,
      defaultBaseUrl: process.env.CUSTOM_BASE_URL || "http://127.0.0.1:1234/v1",
      defaultModel: process.env.CUSTOM_MODEL || "local-model",
      supportsCustomConfig: true,
    },
  ];
}

export function resolveAdapter(opts: AdapterResolveOptions): AgentAdapter {
  const id = opts.adapter.toLowerCase();
  const customKey = opts.apiKey?.trim() || undefined;
  const customModel = opts.model?.trim() || undefined;
  const customBaseUrl = opts.baseUrl?.trim() || undefined;

  if (id === "gemini") {
    const key = customKey || process.env.GEMINI_API_KEY;
    if (!key) throw new Error("GEMINI_API_KEY is required (set it in .env or enter an API key in the UI).");
    return new GeminiAdapter(key, customModel || process.env.GEMINI_MODEL || "gemini-2.5-flash");
  }

  if (id === "anthropic") {
    const key = customKey || process.env.ANTHROPIC_API_KEY;
    if (!key) throw new Error("ANTHROPIC_API_KEY is required (set it in .env or enter an API key in the UI).");
    return new AnthropicAdapter(
      key,
      customModel || process.env.ANTHROPIC_MODEL || "claude-3-5-sonnet-latest",
      customBaseUrl || "https://api.anthropic.com"
    );
  }

  if (id === "openai") {
    const key = customKey || process.env.OPENAI_API_KEY;
    if (!key) throw new Error("OPENAI_API_KEY is required (set it in .env or enter an API key in the UI).");
    return new OpenAICompatibleAdapter(
      key,
      customBaseUrl || process.env.OPENAI_BASE_URL || "https://api.openai.com/v1",
      customModel || process.env.OPENAI_MODEL || "gpt-4o-mini"
    );
  }

  if (id === "groq") {
    const key = customKey || process.env.GROQ_API_KEY;
    if (!key) throw new Error("GROQ_API_KEY is required (set it in .env or enter an API key in the UI).");
    return new OpenAICompatibleAdapter(
      key,
      customBaseUrl || "https://api.groq.com/openai/v1",
      customModel || process.env.GROQ_MODEL || "llama-3.3-70b-versatile"
    );
  }

  if (id === "openrouter") {
    const key = customKey || process.env.OPENROUTER_API_KEY;
    if (!key) throw new Error("OPENROUTER_API_KEY is required (set it in .env or enter an API key in the UI).");
    return new OpenAICompatibleAdapter(
      key,
      customBaseUrl || "https://openrouter.ai/api/v1",
      customModel || process.env.OPENROUTER_MODEL || "openai/gpt-4o-mini"
    );
  }

  if (id === "ollama") {
    const key = customKey || process.env.OLLAMA_API_KEY || "ollama";
    const baseUrl = customBaseUrl || process.env.OLLAMA_BASE_URL || "http://127.0.0.1:11434/v1";
    const model = customModel || process.env.OLLAMA_MODEL || "llama3.2";
    const adapter = new OpenAICompatibleAdapter(key, baseUrl, model);
    adapter.name = `ollama:${model}`;
    return adapter;
  }

  if (id === "custom") {
    const baseUrl = customBaseUrl || process.env.CUSTOM_BASE_URL;
    const model = customModel || process.env.CUSTOM_MODEL;
    if (!baseUrl) throw new Error("Custom adapter requires a Base URL (e.g. http://127.0.0.1:1234/v1).");
    if (!model) throw new Error("Custom adapter requires a Model name.");
    const key = customKey || process.env.CUSTOM_API_KEY || "custom";
    const adapter = new OpenAICompatibleAdapter(key, baseUrl, model);
    adapter.name = `custom:${model}`;
    return adapter;
  }

  return new MockAgentAdapter();
}
