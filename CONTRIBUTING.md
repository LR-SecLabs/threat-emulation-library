# Contributing to threat-emulation-library

Thank you for your interest in this project. This document defines the technical
standards and conventions used throughout the library. All contributions — new
actions, template updates, tooling additions, or documentation improvements —
must conform to these standards before being merged.

---

## Table of Contents

- [Project Overview](#project-overview)
- [Repository Structure](#repository-structure)
- [Action UID System](#action-uid-system)
- [Action Folder Conventions](#action-folder-conventions)
- [File Naming Conventions](#file-naming-conventions)
- [meta.yaml Spec](#metayaml-spec)
- [CHANGELOG.md Format](#changelogmd-format)
- [README.md Requirements](#readmemd-requirements)
- [BAS Platform Wrappers](#bas-platform-wrappers)
- [Payload & Cleanup Script Headers](#payload--cleanup-script-headers)
- [Versioning](#versioning)
- [Submitting Changes](#submitting-changes)

---

## Project Overview

This library provides platform-agnostic threat emulation content organized by the
[MITRE ATT&CK](https://attack.mitre.org/) framework. The primary goal is **detection
validation** — confirming that security sensors alert on or block emulated techniques.

Content is designed to be BAS platform-agnostic at the core. Platform-specific
formatting (API payloads, UI field mappings) lives exclusively in
`bas-platform-wrappers/<platform>/` subdirectories within each action folder.

**Current supported platform:** Mandiant Security Validation (MSV)

---

## Repository Structure

```
threat-emulation-library/
├── content/
│   └── TA00XX-<tactic>/
│       └── T00XX-<technique>/
│           └── T00XX.XXX-<sub-technique>/     ← omit if technique has no sub-techniques
│               ├── LRSL-XXXXX_<action-name>_<action-type>/
│               └── test-procedure.md          ← optional; procedural/multi-step tests only
├── templates/
│   ├── action-host-cli/
│   ├── action-email/
│   ├── action-network/
│   └── action-cloud/
├── tools/
│   └── bas-platforms/
│       └── <platform>/
│           └── <tool-name>/
├── docs/
└── bas-platform-wrappers/
    └── mandiant-security-validation/
```

- `content/` — all emulation actions, organized by MITRE tactic → technique → sub-technique
- `templates/` — canonical starting templates for each action type; copy and populate for new actions
- `tools/` — automation scripts and utilities scoped by BAS platform
- `docs/` — pipeline documentation and reference material
- `bas-platform-wrappers/` — shared platform resources not scoped to a single action

---

## Action UID System

Every action is assigned a unique identifier at creation time.

**Format:** `LRSL-XXXXX` (zero-padded 5-digit integer, e.g. `LRSL-00001`)

**Rules:**
- UIDs are assigned sequentially and **never reused**, even if an action is deleted
- UIDs are unique across the entire library regardless of tactic, technique, or action type
- The UID is the first field in every `meta.yaml`
- The UID prefixes the action folder name and all payload/cleanup filenames

---

## Action Folder Conventions

### Naming

```
LRSL-XXXXX_<action-name>_<action-type>/
```

- All lowercase, words separated by hyphens
- `<action-name>` — brief descriptor of what the action does (e.g. `ics-phish-description-url`)
- `<action-type>` — one of: `host-cli` | `email` | `network` | `cloud`

**Examples:**
```
LRSL-00001_ics-phish-description-url_email/
LRSL-00012_lsass-dump-comsvcs-windows_host-cli/
```

### One Action = One Interpreter = One OS

Each action folder targets a single interpreter and OS combination. Variants (e.g.
PowerShell vs. Python for the same technique) live as **sibling folders** with their
own UIDs — they are not combined.

### Contents by Action Type

**host-cli:**
```
LRSL-XXXXX_<action-name>_host-cli/
├── meta.yaml
├── README.md
├── CHANGELOG.md
├── LRSL-XXXXX-payload.<ext>        ← ps1 | cmd | sh | py
├── LRSL-XXXXX-cleanup.<ext>        ← same interpreter as payload
└── bas-platform-wrappers/
    └── mandiant-security-validation/
        └── LRSL-XXXXX_mandiant-security-validation_final-action.md
```

**email:**
```
LRSL-XXXXX_<action-name>_email/
├── meta.yaml
├── README.md
├── CHANGELOG.md
├── LRSL-XXXXX-payload.ics
└── bas-platform-wrappers/
    └── mandiant-security-validation/
        └── LRSL-XXXXX_mandiant-security-validation_final-action.md
```
> Email actions have no cleanup file. Post-test calendar cleanup is a manual operator
> step documented in the action README and in `test-procedure.md` at the technique level.

**network:**
```
LRSL-XXXXX_<action-name>_network/
├── meta.yaml
├── README.md
├── CHANGELOG.md
├── LRSL-XXXXX-payload.<ext>
├── LRSL-XXXXX-cleanup.<ext>        ← omit if no cleanup is required
└── bas-platform-wrappers/
    └── mandiant-security-validation/
        └── LRSL-XXXXX_mandiant-security-validation_final-action.md
```

**cloud:**
```
LRSL-XXXXX_<action-name>_cloud/
├── meta.yaml
├── README.md
├── CHANGELOG.md
├── LRSL-XXXXX-payload.py
└── bas-platform-wrappers/
    └── mandiant-security-validation/
        └── LRSL-XXXXX_mandiant-security-validation_final-action.md
```

---

## File Naming Conventions

| File | Convention |
|---|---|
| Payload | `LRSL-XXXXX-payload.<ext>` |
| Cleanup | `LRSL-XXXXX-cleanup.<ext>` |
| MSV wrapper | `LRSL-XXXXX_mandiant-security-validation_final-action.md` |
| ICS payload | `LRSL-XXXXX-payload.ics` |

All filenames are lowercase with hyphens. No spaces.

---

## meta.yaml Spec

`meta.yaml` is required in every action folder. The schema varies by `action_type`.

```yaml
uid: LRSL-XXXXX
action_type: host-cli        # host-cli | email | network | cloud
title: "Short human-readable title"
status: draft                # draft | review | stable | deprecated

tactic:
  id: TAXXXX
  name: tactic-name

technique:
  id: TXXXX
  name: technique-name

sub_technique:               # omit if technique has no sub-technique
  id: TXXXX.XXX
  name: sub-technique-name

# host-cli only
os: windows                  # windows | linux | macos
shell: powershell            # powershell | cmd | bash | python

# email only
platform: m365               # m365 | google-workspace | generic
client: outlook-desktop      # outlook-desktop | owa | new-outlook | all

# cloud only
csp: aws                     # aws | azure | gcp | multi

mitre_tags:
  - TAXXXX
  - TXXXX
  - TXXXX.XXX

sensor_tags:
  - edr
  - siem
  # See sensor tag vocabulary in docs/

threat_actor_tags: []        # e.g. - APT29

custom_tags:
  - LR-SecLabs              # required on every action

version: 1.0.0
```

**Status values:**
- `draft` — in development, not yet tested
- `review` — complete, pending validation
- `stable` — tested and validated
- `deprecated` — no longer maintained

---

## CHANGELOG.md Format

Every action folder includes a `CHANGELOG.md` following
[Keep a Changelog](https://keepachangelog.com/en/1.0.0/) conventions and
[Semantic Versioning](https://semver.org/).

```markdown
## [1.0.0] — YYYY-MM-DD

### Added
- Initial release.
- ...
```

**Versioning rules:**
- `PATCH` (1.0.X) — bug fixes, typo corrections, minor clarifications
- `MINOR` (1.X.0) — new capability added, new platform wrapper added
- `MAJOR` (X.0.0) — breaking change to payload behavior or technique mapping

The `version` field in `meta.yaml` must always match the latest CHANGELOG version.

---

## README.md Requirements

Every action folder requires a `README.md` covering:

- **Purpose** — what technique/behavior this action emulates and why
- **MITRE Mapping** — tactic, technique, sub-technique with ATT&CK links
- **Payload Summary** — what the payload does, step by step
- **Cleanup** — how to revert any changes (or note if none required)
- **Detection Guidance** — what sensors should fire and what to look for
- **References** — threat intel sources, CVEs, public reporting

---

## BAS Platform Wrappers

Each action contains a `bas-platform-wrappers/<platform>/` subdirectory with a
`final-action.md` file. This file contains two sections:

1. **UI Reference Table** — field-by-field mapping for manual entry in the platform UI
2. **API Payload Block** — a JSON block conforming to the platform's REST API schema,
   enabling future automation scripts to consume these files directly

Platform-specific fields and enum values must conform to the platform's API specification.
For MSV, reference `ma-sv-api.yaml`.

Placeholder values that are environment-specific (e.g. File Library IDs, Actor IDs) must
use the token `<REPLACE>` and must **not** be populated with real values before committing.
If you have a local copy with real values filled in, name it `*.local.md` — it will be
excluded by `.gitignore`.

---

## Payload & Cleanup Script Headers

All payload and cleanup scripts must include a standard header block.

**PowerShell (`.ps1`):**
```powershell
# ============================================================
# [LRSL-XXXXX] Title
# ============================================================
# MITRE Tactic    : TAXXXX - Tactic Name
# MITRE Technique : TXXXX.XXX - Technique Name
# Description     : What this script does.
# Author          : LR-SecLabs
# Version         : 1.0.0
# ============================================================
```

Follow the same pattern for `.cmd`, `.sh`, and `.py` files using the appropriate
comment syntax. Cleanup scripts prepend `Cleanup - ` to the title line.

---

## Versioning

This library uses semantic versioning at the **action level** (each action versions
independently via its own `CHANGELOG.md` and `meta.yaml`). There is no single
repo-wide version number.

---

## Submitting Changes

1. Fork the repository and create a feature branch.
2. Follow all conventions documented here.
3. Ensure `meta.yaml` version matches the latest `CHANGELOG.md` entry.
4. Verify no credentials, real API keys, or environment-specific values are present.
5. Open a pull request with a clear description of what was added or changed.

> ⚠️ **Payload files containing weaponized or functional malicious code will not be
> accepted.** This library emulates behaviors for detection validation purposes.
> Payloads must be safe to execute in a controlled BAS environment.
