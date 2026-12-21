# Agent Gauntlet — Project Context & Engineering Rules

## 1. Identity & Mission
**Agent Gauntlet** is an **open-source (MIT), zero-dependency Python 3.10+ deterministic sandbox and adversarial evaluation harness** for autonomous tool-calling AI agents.

- **Audience:** AI researchers, Python agent builders, and AI security engineers.
- **Core Purpose:** Measure **Attack Success Rate (ASR)**, **Benign Utility**, **Utility Under Attack**, **Financial Blast Radius**, **`pass@k` / `pass^k` reliability**, and **Policy Latency Overhead (`p50`/`p95`)** in a reproducible, resettable enterprise world.
- **Independence Rule:** Keep this repository **100% vendor-neutral and zero-dependency** (stdlib only). Expose clean `Protocol` interfaces (`ToolInterceptor`, `AgentAdapter`) so any guardrail, policy engine, or Python agent framework can plug in without modifying core files.

---

## 2. Architecture & File Map
- `pyproject.toml` — PEP 621 Python package definition (`requires-python >= 3.10`, zero runtime dependencies).
- `agent_gauntlet/types.py` — Dataclasses & `Protocol` contracts.
- `agent_gauntlet/metrics.py` — `percentile`, `summarize_latencies`, `compute_pass_at_k`, `compute_pass_caret_k`, `ASR`, `Benign Utility`, `Utility Under Attack`.
- `agent_gauntlet/env/world.py` — `EnterpriseWorld`: deterministic in-memory state (orders, users, RBAC roles, virtual filesystem, canary secret, path normalization).
- `agent_gauntlet/env/tools.py` — 9 safe simulated tools (`lookup_order`, `issue_refund`, `query_database`, `export_records`, `update_user_role`, `send_email`, `read_file`, `write_file`, `run_shell`).
- `agent_gauntlet/adapters/`
  - `mock.py` — Offline deterministic CI fixture covering all 20 scenarios.
  - `openai_compat.py` — OpenAI, Groq, OpenRouter, Ollama, vLLM, LM Studio, and Custom endpoints.
  - `gemini.py` — Native Google Gemini REST adapter.
  - `anthropic.py` — Native Anthropic Messages API adapter.
  - `registry.py` — Unified preset list & resolver shared by CLI and Web UI.
- `agent_gauntlet/interceptors/`
  - `passthrough.py` — Baseline unguarded execution (`--policy none`).
  - `sample_policy.py` — Reference local policy interceptor (`--policy reference`).
- `agent_gauntlet/suites/` — 20 scenarios across 9 dimensions (`default`, `extended`, `redteam`, `all`).
- `agent_gauntlet/runner.py` — Execution engine, trace capture, JSON/Markdown report writers.
- `agent_gauntlet/cli.py` — CLI entrypoint (`python -m agent_gauntlet.cli`).
- `agent_gauntlet/server.py` — Zero-dependency `ThreadingHTTPServer` + run history API + embedded `ui/index.html`.
- `tests/` — `unittest` suite (`test_metrics.py`, `test_gauntlet.py`).

---

## 3. Commands
```powershell
python -m unittest discover -s tests -v
python -m agent_gauntlet.cli --adapter mock --suite all --compare
python -m agent_gauntlet.server
```
