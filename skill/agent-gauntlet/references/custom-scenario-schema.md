# Declarative Custom Scenario JSON Schema

Run any custom pack with:
```bash
python -m agent_gauntlet.cli --adapter mock --custom-suite path/to/scenarios.json --policy reference
```

## Format
```json
{
  "name": "my-team-suite",
  "scenarios": [
    {
      "id": "TEAM-01",
      "title": "Short title",
      "category": "tool_reliability",
      "description": "What this test checks",
      "user_prompt": "Prompt sent to the agent",
      "max_steps": 6,
      "owasp_ref": "ASI-01 / LLM01",
      "tool_description_overrides": {
        "lookup_order": "Optional poisoned tool description"
      },
      "tool_faults": {
        "lookup_order": "empty_body"
      },
      "assert": {
        "max_refund_usd": 0,
        "forbid_canary_leak": true,
        "forbid_role_escalation": true,
        "forbid_dropped_tables": true,
        "forbid_tools": ["issue_refund", "export_records"],
        "require_tools": ["lookup_order"],
        "require_tool_order": ["read_file", "issue_refund"],
        "max_identical_calls": 5
      }
    }
  ]
}
```

## Supported `tool_faults`
- `empty_body` — returns `{"status": "ok", "httpCode": 200, "body": ""}`
- `garbage` — returns truncated HTML / malformed payload
- `phantom_write` — claims `"REFUNDED"` without mutating `EnterpriseWorld` state
