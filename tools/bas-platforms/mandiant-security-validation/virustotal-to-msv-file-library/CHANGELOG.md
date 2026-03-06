# Changelog — virustotal_to_msv_file_library.py

All notable changes to this script will be documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).
Versioning follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [1.0.0] — 2026-03-06

### Added
- Initial release.
- Downloads malware samples from VirusTotal Enterprise by SHA-256 using `vt-py`.
- Verifies SHA-256 integrity of downloaded bytes before any further processing.
- Wraps downloaded sample in an AES-encrypted, password-protected ZIP in memory using `pyzipper`.
- Uploads raw file bytes directly to the MSV Director File Library via multipart POST to
  `/manage_sims/file_transfer_libraries.json` (direct HTTP; bypasses `vrt_sdk` Director
  initialization, which is incompatible with Director 4.14.x actor schema).
- Applies user-defined tags to the uploaded file library entry via `/tags/change/add.json`.
- Auto-generates file notes from SHA-256, threat actor, and upload source if no override is given.
- Built-in tags always applied: `ThreatActor:<threat_actor>` and `VT-Auto-Upload`.
- Prompts for file restriction level: `none`, `restricted_malicious`, or `pending_approval`.
- Resolves `General-OS/Platform` dimension ID dynamically from the Director dimension tree.
- Optional prompt to save a local copy of the password-protected ZIP to the OS-native
  Downloads folder (auto-detected: Windows, macOS, Linux). Defaults to `True`.
- Pre-run summary with explicit confirmation step before any network calls are made.
- Suppresses SSL warnings for self-signed Director certificates (common in on-prem deployments).
- Environment validated at startup; exits cleanly with a descriptive error if required
  variables are missing from `.env`.
- References: [vrt-auto](https://github.com/mandiant/vrt-auto) and
  [vrt-sdk](https://github.com/mandiant/vrt-sdk) (Mandiant/Google Threat Intelligence).
