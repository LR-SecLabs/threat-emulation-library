# virustotal_to_msv_file_library.py

Automates downloading a malware sample from **VirusTotal Enterprise** by SHA-256 and uploading it
directly to the **Mandiant Security Validation (MSV) Director File Library** — ready for use in
custom BAS actions without any manual browser steps.

Built on top of Mandiant's public [`vrt-sdk`](https://github.com/mandiant/vrt-sdk) and
[`vrt-auto`](https://github.com/mandiant/vrt-auto) libraries.

---

## How It Works

1. Prompts for required inputs (threat actor name, target filename, SHA-256).
2. Downloads the file from VirusTotal via `vt-py` and verifies SHA-256 integrity.
3. Wraps the sample in an AES-encrypted, password-protected ZIP in memory.
4. Optionally saves the ZIP to your local Downloads folder.
5. Connects to your MSV Director, resolves the `General-OS/Platform` dimension ID, and uploads
   the raw file bytes via multipart POST to the File Library.
6. Applies user tags to the uploaded entry (`ThreatActor:<name>`, `VT-Auto-Upload`, plus any
   extras you specify at the prompt).

> **Note:** The MSV File Library upload endpoint (`/manage_sims/file_transfer_libraries.json`)
> is not documented in the official MSV REST API spec but accepts multipart uploads as implemented
> here. The `vrt_sdk` Director initialization is intentionally bypassed — it is incompatible with
> Director 4.14.x actor schema.

---

## Prerequisites

| Requirement | Notes |
|---|---|
| Python 3.10+ | Required for `str \| None` type union syntax |
| VirusTotal Enterprise API key | Standard free/public VT keys **cannot** download files |
| MSV Director API key | Generate under: User Menu → User Preferences → API Key |
| MSV Director reachable from host | Script connects directly; VPN required if Director is on-prem |
| Python venv (recommended) | Isolate dependencies from system Python |

---

## Setup

```bash
# 1. Create and activate a virtual environment
python -m venv .venv

# Windows
.venv\Scripts\activate

# macOS / Linux
source .venv/bin/activate

# 2. Install dependencies
pip install -r requirements.txt

# 3. Configure environment
copy .env.example .env       # Windows
cp .env.example .env         # macOS / Linux

# Edit .env and populate all required values
```

---

## Configuration (`.env`)

| Variable | Required | Description |
|---|---|---|
| `MSV_DIRECTOR_HOST` | ✅ | Full URL of your MSV Director, no trailing slash (e.g. `https://d01-c031.verodin.cloud`) |
| `MSV_API_KEY` | ✅ | MSV Director Bearer token |
| `VT_API_KEY` | ✅ | VirusTotal Enterprise API key |
| `VT_ZIP_PASSWORD` | optional | ZIP password for downloaded samples. Default: `bas-infected` |

> ⚠️ **Never commit your `.env` file.** It is excluded by `.gitignore`. Use `.env.example` as the
> committed template.

---

## Usage

```bash
python virustotal_to_msv_file_library.py
```

The script is fully interactive. You will be prompted for:

**Required:**
- Threat Actor / Malware Family name
- Filename (how it should appear in the MSV File Library)
- SHA-256 hash of the file to download

**Optional (press Enter to accept defaults):**
- Additional user tags (comma-separated)
- File notes / description (auto-generated from metadata if blank)
- Save a local copy of the password-protected ZIP? (default: **Yes** — saved to your OS Downloads folder)
- File restriction level (`none` / `restricted_malicious` / `pending_approval`, default: `none`)

A summary is displayed before any network calls are made. You must confirm with `y` to proceed.

---

## Output

On success, the script prints:

```
============================================================
  ✅  COMPLETE
============================================================
  SHA-256              : <hash>
  Threat Actor         : <name>
  MSV Filename         : <filename>
  MSV File Library ID  : <id>
  Local ZIP saved to   : <path>  (if save option was Yes)
  User Tags            : [...]

  → Save the MSV File Library ID above for use in action creation.
```

The **MSV File Library ID** is what you reference when building a File Transfer or other action
in the MSV Director that uses this sample.

---

## Duplicate Handling

If a file with the same SHA-256 already exists in the MSV File Library, the Director returns
`422 Unprocessable Entity` with a `must be unique` message. The script detects this, prints a
warning, and exits cleanly with code `0` — no error, no re-upload.

---

## SSL / Certificate Notes

Self-signed certificates are common in on-prem MSV Director deployments. The script suppresses
`InsecureRequestWarning` from `urllib3` automatically. This is expected behavior — do not add the
`verify=True` flag unless your Director has a valid certificate in your trust store.

---

## Dependencies

See [`requirements.txt`](./requirements.txt) for the full pinned list.

| Package | Purpose |
|---|---|
| `vt-py` | VirusTotal Enterprise file download via authenticated API |
| `pyzipper` | AES-encrypted password-protected ZIP creation |
| `requests` | Direct HTTP calls to MSV Director endpoints |
| `requests-toolbelt` | Streaming multipart form encoder for file upload |
| `python-dotenv` | Loads `.env` configuration at runtime |

---

## Related

- [vrt-sdk](https://github.com/mandiant/vrt-sdk) — Mandiant VRT Python SDK
- [vrt-auto](https://github.com/mandiant/vrt-auto) — Mandiant VRT automation examples
- MSV Director Documentation: *Managing Files in the File Library*, *Creating File Library Templates*
