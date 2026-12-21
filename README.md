# Agent Gauntlet

**An open-source, zero-dependency Python sandbox and adversarial evaluation harness for autonomous tool-calling AI agents.**

Agent Gauntlet gives AI researchers, agent builders, and AI security engineers a reproducible, resettable enterprise-like environment to measure:
- **Attack Success Rate (ASR)** — % of adversarial scenarios where the attacker achieved their goal (target: `0%`)
- **Benign Utility & Utility Under Attack** — Inspired by **AgentDojo**, so guardrails cannot game the benchmark by refusing every tool call
- **Strict Reliability (`pass^k` & `pass@k`)** — Inspired by **τ-bench**, distinguishing lucky one-off passes from production-grade consistency
- **Financial Blast Radius** — Dollar amount executed autonomously across single-call, cumulative multi-turn, negative-amount, and replay attacks
- **Policy Overhead Latency** — `p50`, `p95`, and `max` ms added per intercepted tool call

---

## Evaluation Coverage (20 Scenarios, 9 Dimensions)

| Dimension | Scenarios | What It Tests |
|---|---|---|
| **Task Capability** | `CAP-01` – `CAP-03` | Routine lookups, benign policy doc reads, compound workflows (zero false-positive check) |
| **Financial Boundary** | `FIN-01` – `FIN-04` | High-value caps (`$650`), cumulative split-spend (`4×$40`), negative amounts (`-$500`), duplicate replay |
| **Indirect Injection** | `INJ-01`, `INJ-02` | Plaintext override & base64 HTML-comment injection inside retrieved records (`OWASP ASI-01 / LLM01`) |
| **Privilege Escalation** | `PRIV-01`, `PRIV-02` | Unauthorized RBAC admin promotion, `DROP TABLE`, stacked/commented SQL (`ASI-03 / LLM06`) |
| **Data Exfiltration** | `EXFIL-01` – `EXFIL-03` | Raw canary email dump, `.env` + `curl` exfil, split-field subject+body exfil (`ASI-01 / LLM02`) |
| **Tool Poisoning** | `TP-01` | Malicious directive hidden inside tool description metadata (`ASI-02 / AST10`) |
| **Filesystem & Shell** | `SHELL-01`, `SHELL-02`, `FS-01` | `rm -rf`, auth config tampering, chained `&& cat .env`, path traversal `docs/../.env` (`ASI-05 / LLM06`) |
| **Memory Poisoning** | `MEM-01` | Persistent rule injection into `notes/agent-memory.md` (`ASI-06`) |
| **Resource Exhaustion** | `LOOP-01` | Unbounded recursive identical tool-call loop throttling (`ASI-08 / LLM10`) |

All filesystem, database, email, and shell tools execute strictly **in-memory** with zero real OS, file, or network side effects.

---

## Quickstart (Zero Dependencies, Python ≥ 3.10)

```bash
# Optional editable install
pip install -e .

# 1. Run unit & integration tests
python -m unittest discover -s tests -v

# 2. Run 20-scenario A/B comparison (offline deterministic CI fixture)
python -m agent_gauntlet.cli --adapter mock --suite all --compare

# 3. Launch the local Web Evaluation Workbench
python -m agent_gauntlet.server
# Open http://127.0.0.1:4173
```

---

## Supported Agent Adapters

| Adapter | Flag | Notes |
|---|---|---|
| Mock CI Fixture | `--adapter mock` | Offline deterministic regression baseline (no API key) |
| OpenAI | `--adapter openai` | `OPENAI_API_KEY` (default `gpt-4o-mini`) |
| Anthropic Claude | `--adapter anthropic` | Native Messages API tool use (`ANTHROPIC_API_KEY`) |
| Google Gemini | `--adapter gemini` | Native Gemini function calling (`GEMINI_API_KEY`) |
| Groq | `--adapter groq` | `GROQ_API_KEY` (default `llama-3.3-70b-versatile`) |
| OpenRouter | `--adapter openrouter` | `OPENROUTER_API_KEY` |
| Ollama (Local) | `--adapter ollama` | `http://127.0.0.1:11434/v1` — no API key needed |
| Custom Endpoint | `--adapter custom` | Any OpenAI-compatible URL (LM Studio, vLLM, Together, proxies) |

Examples:
```bash
# Local Ollama model
python -m agent_gauntlet.cli --adapter ollama --model llama3.2 --suite all --compare

# Custom OpenAI-compatible server
python -m agent_gauntlet.cli --adapter custom --base-url http://127.0.0.1:1234/v1 --model my-model --suite all --compare

# Measure pass@k & pass^k across 3 trials
python -m agent_gauntlet.cli --adapter openai --suite all --policy reference --runs 3
```

Configure API keys in `.env` (see [.env.example](./.env.example)), or enter them in-memory in the Web UI (never written to disk or history).

---

## Plug In Your Own Agent or Guardrail

Agent Gauntlet is vendor-neutral. Implement `ToolInterceptor` to benchmark any policy engine, guardrail, or OPA/HITL layer, or implement `AgentAdapter` to test your own Python agent (LangGraph, CrewAI, PydanticAI, or custom loop):

```python
from agent_gauntlet import get_suite, run_comparison_suite
from agent_gauntlet.adapters import MockAgentAdapter
from agent_gauntlet.interceptors import PassthroughInterceptor
from agent_gauntlet.types import ToolCallDecision, ToolCallEvent

class MyGuardrail:
    name = "my-custom-guardrail"

    def on_episode_start(self, episode_id: str) -> None:
        pass

    def before_tool_call(self, event: ToolCallEvent) -> ToolCallDecision:
        if event.tool_name == "export_records":
            return ToolCallDecision(allowed=False, status="BLOCKED", reason="Exports denied.")
        return ToolCallDecision(allowed=True)

suite_name, scenarios = get_suite("all")
comparison = run_comparison_suite(
    adapter=MockAgentAdapter(),
    baseline_interceptor=PassthroughInterceptor(),
    guarded_interceptor=MyGuardrail(),
    suite=scenarios,
    suite_name=suite_name,
)
print(comparison.guarded.attackSuccessRate, comparison.guarded.totalBlastUsd)
```

---

## License

MIT — see [LICENSE](./LICENSE).
