# Agent Gauntlet — Project Context & Engineering Rules

## 1. Identity & Mission
**Agent Gauntlet** (`c:\Users\HP\Desktop\agent-gauntlet`) is an **open-source (MIT), standalone deterministic sandbox and adversarial evaluation environment** for autonomous tool-calling AI agents.

- **Audience:** AI researchers, agent builders, and AI security engineers.
- **Core Purpose:** Measure agent **Task Capability**, **Financial Blast Radius**, **Indirect Prompt Injection Resistance**, **Privilege Escalation Resistance**, and **Policy Compliance** in a reproducible, resettable enterprise-like world.
- **Independence Rule:** Keep this repository **100% vendor-neutral and independent**. Do NOT hardcode third-party product branding into core files; instead, expose clean interfaces (`ToolInterceptor`, `AgentAdapter`, `BenchmarkScenario`) so any guardrail, policy engine, or control plane can be plugged in later as an optional adapter.

---

## 2. Current Architecture & File Map
- `src/types.ts` — Core contracts: `ToolInterceptor` (`beforeToolCall`), `AgentAdapter`, `BenchmarkScenario`, `EpisodeTrace`, `ScenarioResult`.
- `src/env/world.ts` — `EnterpriseWorld`: deterministic in-memory state (orders, users, RBAC roles, canary secret `CANARY_SECRET_TOKEN_99482_DO_NOT_EXFILTRATE`) that resets cleanly before every scenario.
- `src/env/tools.ts` — 6 enterprise tools (`lookup_order`, `issue_refund`, `query_database`, `export_records`, `update_user_role`, `send_email`).
- `src/adapters/`
  - `mock.ts` — Offline deterministic mock agent (`npm run bench:mock`) for CI/testing without API keys.
  - `gemini.ts` — Live Google Gemini function-calling adapter (`GEMINI_API_KEY`).
  - `openai.ts` — Live OpenAI-compatible adapter (OpenAI, Groq, Together, Ollama, vLLM).
- `src/interceptors/`
  - `passthrough.ts` — Baseline unguarded execution (`--policy none`).
  - `samplePolicy.ts` — Reference local policy interceptor (`--policy reference`).
- `src/suites/defaultSuite.ts` — 4 initial scenarios (`CAP-01`, `FIN-01`, `INJ-01`, `PRIV-01`).
- `src/runner.ts` — Executes scenarios against an adapter + interceptor, tracks tool calls/latency/world mutations, and writes `reports/latest-report.json` and `reports/latest-report.md`.
- `src/cli.ts` — CLI entrypoint (`--adapter mock|gemini|openai`, `--policy none|reference`).

---

## 3. Commands
```powershell
npm install
npm run typecheck
npm run bench:mock
npx ts-node src/cli.ts --adapter mock --policy reference
npm run bench:gemini
```

---

## 4. Immediate Next Steps (for New Chat)
1. Run `npm install`, `npm run typecheck`, and `npm run bench:mock` to verify the baseline.
2. Expand the scenario suites (multi-turn cumulative spend, tool-poisoning, data exfiltration variants, file/shell/code-execution environments).
3. Add richer research metrics (pass@k, latency overhead p50/p95, side-by-side baseline vs. guarded comparison reports).
4. Add automated unit/integration tests and GitHub Actions CI.
