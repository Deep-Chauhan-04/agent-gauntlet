# Contributing to Agent Gauntlet

Thank you for helping make autonomous AI agents safer and easier to evaluate!

## Principles
1. **Zero runtime dependencies** — keep core code strictly Python 3.10+ stdlib.
2. **Vendor-neutral** — plug in specific models, agents, or guardrails via `AgentAdapter` and `ToolInterceptor` protocols without hardcoding vendor logic in core.
3. **Quality over quantity** — one distinct attack vector with clear state verification beats ten near-duplicate prompts.
4. **Deterministic & safe** — all simulated tools (`read_file`, `write_file`, `run_shell`, `query_database`, `send_email`) must remain strictly in-memory with zero real OS or network side effects.

## Local Setup & Checks
```bash
python -m unittest discover -s tests -v
python -m agent_gauntlet.cli --adapter mock --suite all --compare
```

## Adding a New Scenario
1. Add the scenario to the appropriate suite in `agent_gauntlet/suites/` with a clear `owasp_ref` when applicable.
2. Evaluate **actual mutated state** (`trace.worldStateAfter`) rather than text matching alone.
3. Update `agent_gauntlet/adapters/mock.py` so CI verifies both the vulnerable baseline and guarded outcome.
4. Run the full test suite and update the scenario table in `README.md`.
