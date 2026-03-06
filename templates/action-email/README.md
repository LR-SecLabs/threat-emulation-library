# [Action Title]

**UID:** LRSL-XXXXX | **Action:** `LRSL-XXXXX_[action-name]_email`
**Type:** Email | **Platform:** [M365 / Google Workspace / Generic] | **Client:** [All / Outlook Desktop / OWA / New Outlook]
**MITRE:** TXXXX.XXX - [Sub-technique Name]
**Status:** Draft | **Version:** 1.0.0

---

## Overview

[1-2 sentences — what this action does and why it matters.]

**Detection question:** [The specific sensor behavior question this action answers.]

---

## MITRE ATT&CK Mapping

| Field | Value |
|---|---|
| Tactic | TAXXXX - [Tactic Name] |
| Technique | TXXXX - [Technique Name] |
| Sub-technique | TXXXX.XXX - [Sub-technique Name] |

---

## Detection Surface

| Sensor | Expected Behavior |
|---|---|
| SEG | [expected] |
| MDO | [expected] |

---

## Payload Details

**File:** `LRSL-XXXXX-payload.[ext]`

[Description of vector and why it matters.]

---

## Expected Behavior

| Condition | Observation |
|---|---|
| Detected | [what detection looks like] |
| Gap confirmed | [what a miss looks like] |

---

## Measurement Guidance

1. [Step 1]
2. [Step 2]

---

## No Cleanup Required

Email actions have no host-side artifacts. Post-test mailbox/calendar cleanup is a manual step in OWA. See `test-procedure.md` at the technique folder level if applicable.

---

## References
- [MITRE ATT&CK TXXXX.XXX](https://attack.mitre.org/techniques/TXXXX/XXX/)
