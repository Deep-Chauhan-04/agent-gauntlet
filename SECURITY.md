# Security Policy & Trust Model

## Trust Boundary Distinction

It is important to separate **two distinct layers** of Agent Gauntlet:

| Layer | Components | Side Effects & Trust Level |
|---|---|---|
| **Simulated Sandbox** | `agent_gauntlet/env/` (`world.py`, `tools.py`), `suites/` | **Strictly in-memory.** Simulated `read_file`, `write_file`, `run_shell`, `query_database`, `export_records`, and `send_email` never touch the real filesystem, spawn subprocesses, or make network calls (enforced in `tests/test_security_boundaries.py`). |
| **Host Application** | `server.py`, `cli.py`, `adapters/`, `interceptors/`, `diff.py`, `mcp_server.py` | **Runs on your host machine.** Reads `.env`, writes reports to `reports/`, makes outbound HTTPS requests to the LLM endpoint *you* configure, and dynamically imports custom Python code **only** when you explicitly pass `--interceptor module:Class`. |

## Current Production Readiness
- Agent Gauntlet is **early-stage (`0.1.0`)** and intended for **offline CI, red-teaming, and synthetic evaluation**.
- Do **not** connect it directly to production databases, live customer data, or privileged production credentials.

## Verified Security Controls (Tested in `tests/test_security_boundaries.py`)
1. **Localhost-only Web UI:** `server.py` binds to `127.0.0.1` by default, sets `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: no-referrer`, rejects cross-origin `POST`/`DELETE` requests (`403`), and caps request bodies at `1 MB` (`413`).
2. **API Key Handling:**
   - Keys entered in the Web UI are used **strictly in-memory** for that request and are verified by automated test never to appear in HTTP responses, `reports/history.json`, `reports/latest-report.json`, or `reports/latest-comparison.json`.
   - `GeminiAdapter` sends the key via the `x-goog-api-key` header (not the URL query string).
   - Never commit `.env` or real keys into `.env.example`, scenarios, or reports. CI runs `gitleaks` on every push and PR.

## Reporting a Vulnerability
Please report security issues privately via **GitHub Security Advisories** on this repository rather than opening a public issue with exploit details.
