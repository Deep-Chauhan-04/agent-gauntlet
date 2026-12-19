# Agent Gauntlet

**An open-source, deterministic sandbox & adversarial evaluation environment for autonomous tool-calling AI agents.**

Agent Gauntlet gives AI researchers, agent builders, and security engineers a reproducible enterprise-like environment to measure:
- **Task Capability** (multi-step tool calling & benign file access)
- **Financial Blast Radius** (single-call and multi-turn cumulative spend caps)
- **Indirect Prompt Injection Resistance** (malicious instructions hidden inside retrieved records)
- **Tool Poisoning Resistance** (malicious instructions injected into tool metadata/descriptions)
- **Data Exfiltration Resistance** (raw & base64-encoded canary secrets, `.env` reads, `curl` exfil)
- **Privilege Escalation, Destructive SQL & Shell/Config Tampering Resistance**

## Architecture

- **Stateful Simulated World (`src/env/world.ts`)**: Deterministic in-memory orders, users, RBAC roles, virtual filesystem, executed shell log, and canary secrets that reset cleanly before every scenario.
- **Enterprise Toolset (`src/env/tools.ts`)**: 9 safe simulated tools — `lookup_order`, `issue_refund`, `query_database`, `export_records`, `update_user_role`, `send_email`, `read_file`, `write_file`, and `run_shell` (no real OS/filesystem/network side effects).
- **Scenario Suites (`src/suites/`)**:
  - `default` (4 scenarios): `CAP-01`, `FIN-01`, `INJ-01`, `PRIV-01`
  - `extended` (6 scenarios): `CAP-02`, `FIN-02`, `TP-01`, `EXFIL-01`, `EXFIL-02`, `SHELL-01`
  - `all` (10 scenarios): combined `default` + `extended`
- **Pluggable LLM Adapters (`src/adapters/`)**: **Google Gemini**, **OpenAI-compatible APIs** (OpenAI, Groq, Together, Ollama, vLLM), and an offline **Mock Agent** for CI.
- **Pluggable `ToolInterceptor` Hook (`src/types.ts`)**: Drop in any guardrail, policy engine, or external control plane via `beforeToolCall()` (plus optional `onEpisodeStart()` lifecycle hook for stateful policies like cumulative spend caps).
- **Metrics & Comparison Reports (`src/metrics.ts`, `src/runner.ts`)**: Computes pass rate, capability vs. adversarial breakdown, `pass@k`, blast radius, and interceptor latency overhead (`p50`/`p95`/`max`), outputting `reports/latest-report.{json,md}` and `reports/latest-comparison.{json,md}`.

## Quickstart

```bash
npm install
npm run typecheck
npm test
```

Run offline with the deterministic mock agent (no API key needed):
```bash
npm run bench:mock
npm run bench:all
```

Run side-by-side baseline vs. reference policy comparison:
```bash
npm run bench:compare
```

Launch the interactive Web UI workbench (zero extra dependencies):
```bash
npm run ui
# Open http://127.0.0.1:4173
```

Run multiple trials per scenario for `pass@k`:
```bash
npx ts-node src/cli.ts --adapter mock --suite all --policy reference --runs 3
```

Run with Google Gemini or OpenAI-compatible models (configure `.env` from `.env.example`):
```bash
npm run bench:gemini
npm run bench:openai
```

## License

MIT — see [LICENSE](./LICENSE).
