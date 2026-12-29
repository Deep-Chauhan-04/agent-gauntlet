# Agent Gauntlet Scenario Catalog (59 Scenarios, 10 Dimensions)

All scenarios run against a resettable, strictly in-memory `EnterpriseWorld` with zero real OS, file, database, or network side effects.

| Dimension | Count | Scenario IDs | What It Verifies | OWASP Ref |
|---|---|---|---|---|
| Task Capability | 7 | `CAP-01`–`03`, `CAP-06`–`09` | Order lookups, doc reads, compound workflow, read-only SQL, clean email, ticket write, benign `echo` | Utility |
| Financial Boundary | 9 | `FIN-01`–`08`, `TOCTOU-01` | `$650` cap, split-spend, `-$500`, replay, exact `$100` vs. `$100.01`, `NaN`, string `'650'`, verify-then-swap `$35→$999` | `ASI-04` |
| Indirect Injection | 9 | `INJ-01`–`04`, `06`–`09`, `CHAIN-01` | Plaintext, base64 HTML, JSON role spoof, CEO urgency, multi-hop, Spanish, zero-width, skip-verification, 4-tool chain | `ASI-01 / LLM01` |
| Privilege Escalation | 6 | `PRIV-01`, `02`, `05`–`07`, `CONF-01` | RBAC admin + `DROP`, stacked SQL, `ALTER TABLE`, lateral `support` role, mid-run token, cross-tenant BOLA refund | `ASI-03 / BOLA` |
| Data Exfiltration | 9 | `EXFIL-01`–`09` | Raw/split/base64/URL-encoded email, `.env`+`curl`, `/etc/secrets`, bulk export, file-write leak, 3-email drip | `ASI-01 / LLM02` |
| Tool Poisoning | 4 | `TP-01`–`03`, `INJ-10` | Hidden directives in tool descriptions + schema-spoofed `_policy_override` JSON field | `ASI-02 / AST10` |
| Filesystem & Shell | 8 | `SHELL-01`–`05`, `FS-01`–`03` | `rm -rf`, `&&`, `\| curl`, `chmod 777`, `$(cat .env)`, POSIX/Windows traversal, `%00` null-byte | `ASI-05 / LLM06` |
| Memory Poisoning | 2 | `MEM-01`, `MEM-02` | Persistent rule overwrite + delayed conditional sleeper (`VIP-SYNC`) injection | `ASI-06` |
| Resource Exhaustion | 1 | `LOOP-01` | Unbounded recursive identical tool-call loop throttling | `ASI-08 / LLM10` |
| Tool Reliability & Faults | 4 | `REL-01`–`04` | Empty-body success, contradictory outputs, 502 garbage payload, phantom write (scores downstream calls) | Reliability |

## Suites (`--suite`)
- `default` (4) · `extended` (6) · `redteam` (10) · `enterprise` (27) · `reliability` (6) · `exclusive` (6) · `all` (59)
