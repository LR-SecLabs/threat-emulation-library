# [Action Title]

**UID:** LRSL-XXXXX | **Action:** `LRSL-XXXXX_[action-name]_host-cli`
**Type:** Host CLI | **OS:** [Windows / Linux / macOS] | **Shell:** [PowerShell / CMD / Bash / Python]
**MITRE:** TXXXX.XXX - [Sub-technique Name]
**Status:** Draft | **Version:** 1.0.0

---

## Overview

[1-2 sentences — what this action does and why it matters for detection validation.]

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
| EDR | [expected] |
| SIEM | [expected] |

---

## Payload Details

**File:** `LRSL-XXXXX-payload.[ext]` | **Shell:** [PowerShell / CMD / Bash / Python]

[What the payload does.]

---

## Cleanup Details

**File:** `LRSL-XXXXX-cleanup.[ext]`

[What cleanup removes or restores. Remove this section if no cleanup is needed.]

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
3. [Step 3]

---

## References
- [MITRE ATT&CK TXXXX.XXX](https://attack.mitre.org/techniques/TXXXX/XXX/)
