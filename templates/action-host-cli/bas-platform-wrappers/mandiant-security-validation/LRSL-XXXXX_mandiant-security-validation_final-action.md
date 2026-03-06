# MSV Host CLI Action — LRSL-XXXXX — [Action Title]

## Action Type
Host CLI

---

## Command Blocks (UI Reference)

Paste into MSV Host CLI action editor. One block per step, blank line between blocks.
See `MSV-Custom-HostCLI-Reference.md` for full syntax.

**Payload step:**
```
[command here]
    auto,5,false,30
    success_match:[expected output]
    blocked_match:[blocked string]
    error_match:[error string]
```

**Cleanup step:**
```
[cleanup command here]
    auto,5,false,30
    cleanup:
```

---

## MSV Dimensions

| Dimension | Value |
|---|---|
| Attack Vector | [Endpoint / Network / etc.] |
| Behavior Type | [Execution / Persistence / etc.] |
| Covert | [Yes / No] |
| OS/Platform | [Windows / Linux / macOS] |
| Stage of Attack | [Initial Access / Execution / etc.] |

---

## MSV API Payload

`POST /manage_sims/actions.json` — replace shell enum, command, and tag values as appropriate.
Reference `ma-sv-api.yaml` → `host_cli_action_attributes` for full field definitions.

```json
{
  "sim_action": {
    "action_type": "host_cli",
    "name": "LRSL-XXXXX - [Action Title]",
    "desc": "[Description. Include MITRE technique reference.]",
    "timeout_ms": "30000",
    "host_cli_action_attributes": {
      "shell": "cmd.exe",
      "delivery_wait_time": 5,
      "monitor_connections": "off",
      "delivery_failed_result": "error",
      "destination_exists_result": "error"
    },
    "host_cli_action_steps_attributes": [
      {
        "id": "1",
        "step_order": 0,
        "command": "COMMAND_HERE",
        "prompt": ">",
        "blocked_check": "match",
        "blocked_match": "BLOCKED_STRING",
        "check_events": false,
        "sleep": 5
      }
    ]
  },
  "verodin_tags": ["ATT&CK:TXXXX.XXX", "ATT&CK:TAXXXX"],
  "user_tags": ["LR-SecLabs"],
  "os_tags": ["OS:Windows:10"],
  "control_tags": ["Control:Endpoint"]
}
```

---

## Notes
- **Blocked** = [blocked result definition for this action]
- **Passed** = [undetected result definition]
