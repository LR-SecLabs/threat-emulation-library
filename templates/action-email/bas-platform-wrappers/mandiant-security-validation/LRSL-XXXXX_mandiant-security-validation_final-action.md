# MSV Email Action — LRSL-XXXXX — [Action Title]

## Action Type
Email — requires Email Theater module. Configure Email Profile and Email Rule before use.

---

## Email Configuration (UI Reference)

| Field | Value |
|---|---|
| Subject | [Subject line] |
| Render Body As | Plain / HTML |
| Threat Level | Malicious |
| Blocking Logic | any |

## Email Body
```
[Email body text here]
```

## File Attachment

| Field | Value |
|---|---|
| Filename | LRSL-XXXXX-payload.[ext] |
| Source | Upload to MSV File Library before creating this action |
| MIME Type | [text/calendar / application/pdf / etc.] |
| Threat Level | Malicious |

## MSV Dimensions

| Dimension | Value |
|---|---|
| Attack Vector | Email |
| Behavior Type | Phishing |
| Covert | No |
| OS/Platform | M365 |
| Stage of Attack | Initial Access |

---

## MSV API Payload

`POST /manage_sims/actions.json` — replace `FILE_LIBRARY_ID_HERE` and email profile IDs with environment values.
Reference `ma-sv-api.yaml` for full field definitions.

```json
{
  "sim_action": {
    "action_type": "email",
    "name": "LRSL-XXXXX - [Action Title]",
    "desc": "[Description. Include MITRE technique reference.]",
    "email_action_attributes": {
      "subject": "[Subject line]",
      "body": "[Email body text]",
      "body_type": "plain",
      "from_email_profile_id": null,
      "to_email_profile_id": null
    },
    "file_dependencies": [
      {
        "file_transfer_library_id": "FILE_LIBRARY_ID_HERE",
        "threat_level": "malicious",
        "blocking_logic": "any"
      }
    ]
  },
  "verodin_tags": ["ATT&CK:TXXXX.XXX", "ATT&CK:TAXXXX"],
  "user_tags": ["LR-SecLabs"],
  "os_tags": [],
  "control_tags": ["Control:Email"]
}
```

---

## Notes
- **Blocked** = [blocked result definition]
- **Passed (gap)** = [gap result definition]
