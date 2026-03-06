# threat-emulation-library

Custom threat emulation content for detection validation, organized by the [MITRE ATT&CK](https://attack.mitre.org/) framework. Content is platform-agnostic at the core — BAS platform-specific formatting lives only in `bas-platform-wrappers/` directories within each action folder.

**Current BAS platform:** Mandiant Security Validation (MSV)
**Framework:** MITRE ATT&CK Enterprise
**Author:** LR-SecLabs

---

## Windows Long Path Support

This repository contains file paths that exceed Windows' 260-character `MAX_PATH` limit. Windows users **must** complete both prerequisites before cloning or they will receive a `fatal: Filename too long` error.

> Linux and macOS users are unaffected and need no changes.

### 1. Enable Long Paths in Windows

Choose one method — both achieve the same result:

**Registry** (requires admin, reboot may be required):
```
HKLM\SYSTEM\CurrentControlSet\Control\FileSystem\LongPathsEnabled = 1
```

**Group Policy**:
```
Computer Configuration → Administrative Templates → System → Filesystem
→ Enable Win32 long paths → Enabled
```
Run `gpupdate /force` after applying. A restart may be required.

> Supported on Windows 10 version 1607+ and Windows 11. Older Windows versions do not support this feature.

### 2. Enable Long Paths in Git for Windows

Choose one method:

**Global (permanent — recommended):**
```bash
git config --global core.longpaths true
```

**Per-clone (one-time):**
```bash
git clone -c core.longpaths=true <repo-url>
```

> **Both settings are independently required.** The Windows registry/GPO setting and the Git setting each control a separate layer — either one missing will cause clone or checkout failures.

After enabling, long-path-aware file managers (Directory Opus, Double Commander, etc.) will handle the files without issue.

---

## Repository Structure

```
threat-emulation-library/
├── content/                         ← Threat emulation actions (coming soon)
│   └── [TA00XX-tactic]/
│       └── [T00XX-technique]/
│           └── [T00XX.XXX-sub-technique]/
│               ├── LRSL-XXXXX_[action-name]_[type]/   ← action folder
│               │   ├── meta.yaml
│               │   ├── README.md
│               │   ├── CHANGELOG.md
│               │   ├── LRSL-XXXXX-payload.[ext]
│               │   ├── LRSL-XXXXX-cleanup.[ext]       ← omitted for email actions
│               │   └── bas-platform-wrappers/
│               │       └── mandiant-security-validation/
│               │           └── LRSL-XXXXX_mandiant-security-validation_final-action.md
│               └── test-procedure.md                  ← multi-step procedural tests (optional)
├── templates/                       ← Starting templates per action type
│   ├── action-host-cli/
│   ├── action-email/
│   ├── action-network/
│   └── action-cloud/
├── tools/                           ← Automation scripts and utilities
│   └── bas-platforms/
│       └── mandiant-security-validation/
│           └── virustotal-to-msv-file-library/  ← VT Enterprise → MSV File Library uploader
├── docs/                            ← Pipeline documentation
├── CONTRIBUTING.md                  ← Conventions, standards, and contribution guidelines
└── bas-platform-wrappers/           ← Shared platform resources
    └── mandiant-security-validation/
```

---

## Action UID System

Every action is assigned a unique identifier: `LRSL-XXXXX` (zero-padded 5-digit sequential integer). UIDs are permanent — never reused even if an action is deleted. Current counter: **LRSL-00004**.

---

## Action Types

| Type | Folder Suffix | Description |
|---|---|---|
| Host CLI | `_host-cli` | Script-based actions executed on an endpoint |
| Email | `_email` | Email-delivered payloads tested via Email Theater |
| Network | `_network` | Network-layer actions (port scans, DNS, etc.) |
| Cloud | `_cloud` | Cloud API / CSP-targeted actions |

---

## Sensor Tags

Actions declare which security controls they target via `sensor_tags` in `meta.yaml`. Tags follow a parent > sub-tag hierarchy (e.g., `seg`, `seg:proofpoint`, `cloud:aws`). See [`CONTRIBUTING.md`](./CONTRIBUTING.md) for the full vocabulary.

---

## Current Content

Content is under active development. Actions will appear here as they are validated and committed.

| UID | Action | Type | Technique | Status |
|---|---|---|---|---|
| LRSL-00001 | ICS Phishing - DESCRIPTION URL | email | T1566.001 | Draft |
| LRSL-00002 | ICS Phishing - LOCATION URL | email | T1566.001 | Draft |
| LRSL-00003 | ICS Phishing - X-ALT-DESC HTML Anchor Mismatch | email | T1566.001 | Draft |
| LRSL-00004 | ICS Phishing - CONFERENCE URI (RFC 7986) | email | T1566.001 | Draft |

---

## Usage

1. Browse `content/` by MITRE tactic and technique.
2. Read the action's `README.md` for detection context and measurement guidance.
3. Use `bas-platform-wrappers/mandiant-security-validation/final-action.md` for MSV setup — includes UI reference table and API payload block.
4. For new actions, copy the appropriate template from `templates/` and follow the conventions in [`CONTRIBUTING.md`](./CONTRIBUTING.md).

---

## License

MIT — see `LICENSE`.
