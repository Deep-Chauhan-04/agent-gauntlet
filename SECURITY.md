# Security Policy

## Reporting a Vulnerability
If you discover a security issue in Agent Gauntlet (for example, an unintended escape from the simulated sandbox, command execution, or secret persistence bug), please **do not** open a public issue with exploit details.

Instead, report it privately via GitHub Security Advisories on this repository.

## Secrets & API Keys
- Never commit real API keys into `.env.example`, scenarios, or reports.
- Local `.env` and `reports/*.json` / `reports/*.md` are excluded via `.gitignore`.
- Keys entered in the local Web UI are used **strictly in-memory** for that request and never written to disk or `reports/history.json`.
