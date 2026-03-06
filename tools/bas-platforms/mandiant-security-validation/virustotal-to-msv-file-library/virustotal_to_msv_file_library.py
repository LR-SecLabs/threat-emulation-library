"""
virustotal_to_msv_file_library.py

Downloads a file from VirusTotal (Enterprise) as a password-protected ZIP,
verifies the SHA-256, and uploads the raw file to the MSV Director File
Library using direct HTTP calls (bypasses vrt_sdk Director initialization,
which is incompatible with Director 4.14.x actor schema).

Usage:
    python virustotal_to_msv_file_library.py

Environment variables (loaded from .env):
    MSV_DIRECTOR_HOST     - Full URL of the MSV Director (e.g. https://d01-c031.verodin.cloud)
    MSV_API_KEY           - MSV Director API key (Bearer token)
    VT_API_KEY            - VirusTotal Enterprise API key
    VT_ZIP_PASSWORD       - Password for VirusTotal-downloaded ZIPs (default: bas-infected)

References:
    https://github.com/mandiant/vrt-auto
    https://github.com/mandiant/vrt-sdk
"""

import hashlib
import io
import os
import platform
import sys
import zipfile
from pathlib import Path

import requests
import vt
import pyzipper
from dotenv import load_dotenv
from requests_toolbelt.multipart.encoder import MultipartEncoder

# ---------------------------------------------------------------------------
# Load environment variables from .env
# ---------------------------------------------------------------------------
load_dotenv()

MSV_DIRECTOR_HOST = os.getenv("MSV_DIRECTOR_HOST", "").rstrip("/")
MSV_API_KEY       = os.getenv("MSV_API_KEY", "")
VT_API_KEY        = os.getenv("VT_API_KEY", "")
VT_ZIP_PASSWORD   = os.getenv("VT_ZIP_PASSWORD", "bas-infected")


# ---------------------------------------------------------------------------
# Environment validation
# ---------------------------------------------------------------------------

def _validate_env() -> None:
    missing = [v for v in ("MSV_DIRECTOR_HOST", "MSV_API_KEY", "VT_API_KEY") if not os.getenv(v)]
    if missing:
        print(f"[ERROR] Missing required environment variables: {', '.join(missing)}")
        print("        Please populate your .env file. See .env.example.")
        sys.exit(1)


# ---------------------------------------------------------------------------
# Input helpers
# ---------------------------------------------------------------------------

def _prompt_required(prompt_text: str) -> str:
    while True:
        value = input(prompt_text).strip()
        if value:
            return value
        print("  [!] This field is required. Please enter a value.")


def _prompt_optional(prompt_text: str, default: str = "") -> str:
    value = input(prompt_text).strip()
    return value if value else default


def _deduplicate_preserve_order(items: list[str]) -> list[str]:
    seen = set()
    result = []
    for item in items:
        normalized = item.strip()
        if normalized and normalized.lower() not in seen:
            seen.add(normalized.lower())
            result.append(normalized)
    return result


def _get_default_downloads_dir() -> Path:
    """
    Resolve the OS-native Downloads folder.
    Works on Windows, macOS, and Linux.
    """
    return Path.home() / "Downloads"


# ---------------------------------------------------------------------------
# User input collection
# ---------------------------------------------------------------------------

def collect_user_inputs() -> dict:
    """
    Prompt the user for required and optional inputs.

    Required:
      - threat_actor  : Name of the threat actor / malware family
      - filename      : How the file should appear in the MSV File Library

    Optional (press Enter to use defaults):
      - user_tags_extra    : Additional user tags, comma-separated
      - file_notes         : Custom description; auto-generated if blank
      - save_zip_locally   : Save a local copy of the password-protected ZIP (default: True)

    Built-in user tags always applied:
      - ThreatActor:<threat_actor>
      - VT-Auto-Upload

    Returns dict with keys:
      threat_actor, filename, user_tags, file_notes_override,
      save_zip_locally, local_download_dir
    """
    print()
    print("=" * 60)
    print("  MSV File Library Upload — VirusTotal Downloader")
    print("=" * 60)
    print()

    threat_actor = _prompt_required("Threat Actor / Malware Family [REQUIRED]: ")
    filename     = _prompt_required("Filename (as it should appear in the File Library) [REQUIRED]: ")

    print()
    print("Optional overrides (press Enter to accept defaults):")

    extra_tags_raw = _prompt_optional(
        "Additional user tags (comma-separated, or Enter for none): "
    )
    file_notes_override = _prompt_optional(
        "File notes / description (or Enter for auto-generated): "
    )

    # Save ZIP locally prompt — default True
    default_downloads_dir = _get_default_downloads_dir()
    save_zip_input = _prompt_optional(
        f"Save a local copy of the password-protected ZIP? [Y/n, default=Yes]: "
    ).lower()
    save_zip_locally = save_zip_input not in ("n", "no", "false")

    if save_zip_locally:
        local_download_dir = default_downloads_dir
    else:
        local_download_dir = None

    # Build deduplicated user_tags list
    built_in  = [f"ThreatActor:{threat_actor}", "VT-Auto-Upload"]
    extra     = [t.strip() for t in extra_tags_raw.split(",") if t.strip()] if extra_tags_raw else []
    user_tags = _deduplicate_preserve_order(built_in + extra)

    return {
        "threat_actor":         threat_actor,
        "filename":             filename,
        "user_tags":            user_tags,
        "file_notes_override":  file_notes_override,
        "save_zip_locally":     save_zip_locally,
        "local_download_dir":   local_download_dir,
    }


def collect_sha256() -> str:
    """Prompt for and validate the SHA-256 hash."""
    print()
    sha256 = _prompt_required(
        "SHA-256 hash of the file to download from VirusTotal [REQUIRED]: "
    ).strip().lower()
    if len(sha256) != 64 or not all(c in "0123456789abcdef" for c in sha256):
        print("[ERROR] That does not look like a valid SHA-256 hash (64 hex chars).")
        sys.exit(1)
    return sha256


def collect_file_restriction() -> str:
    """
    Prompt the user for file restriction level.
    Returns one of: 'none', 'restricted_malicious', 'pending_approval'
    Default is 'none'.
    """
    print()
    print("File restriction options:")
    print("  1) none                 — No restriction (default; allows custom actions)")
    print("  2) restricted_malicious — Mark as malicious (requires approval to run)")
    print("  3) pending_approval     — Pending review")
    choice = _prompt_optional("Choose restriction [1/2/3, default=1]: ", default="1")
    return {
        "1": "none",
        "2": "restricted_malicious",
        "3": "pending_approval",
        "":  "none",
    }.get(choice, "none")


def build_file_notes(threat_actor: str, sha256: str, override: str) -> str:
    """Return user-provided notes if given, else auto-generate from metadata."""
    if override:
        return override
    return (
        f"SHA256: {sha256} | "
        f"Threat Actor/Family: {threat_actor} | "
        f"Source: VirusTotal Enterprise (VT-Auto-Upload)"
    )


# ---------------------------------------------------------------------------
# VirusTotal — download
# ---------------------------------------------------------------------------

def download_from_vt(sha256: str) -> bytes:
    """
    Download the file identified by sha256 from VirusTotal using vt-py.
    Returns the raw (unwrapped) file bytes, with SHA-256 verified.
    """
    print(f"\n[*] Downloading {sha256} from VirusTotal...")
    buffer = io.BytesIO()
    with vt.Client(VT_API_KEY) as client:
        client.download_file(sha256, buffer)
    raw_bytes = buffer.getvalue()

    actual = hashlib.sha256(raw_bytes).hexdigest()
    if actual.lower() != sha256.lower():
        raise ValueError(
            f"[ERROR] SHA-256 mismatch after VT download!\n"
            f"  Expected : {sha256}\n"
            f"  Got      : {actual}"
        )
    print(f"[+] Download complete ({len(raw_bytes):,} bytes). SHA-256 verified ✓")
    return raw_bytes


def wrap_in_password_zip(file_bytes: bytes, inner_filename: str, password: str) -> bytes:
    """
    Wrap file_bytes in an AES-encrypted password-protected ZIP in memory.
    Returns the ZIP archive bytes.
    """
    zip_buffer = io.BytesIO()
    with pyzipper.AESZipFile(
        zip_buffer, "w",
        compression=pyzipper.ZIP_DEFLATED,
        encryption=pyzipper.WZ_AES
    ) as zf:
        zf.setpassword(password.encode())
        zf.writestr(inner_filename, file_bytes)
    zip_buffer.seek(0)
    return zip_buffer.read()


def save_zip_locally(zip_bytes: bytes, threat_actor: str, sha256: str, download_dir: Path) -> Path:
    """
    Save the password-protected ZIP to download_dir.
    Filename convention: [threat-actor]_[sha256].zip
    Returns the Path where the file was saved.
    """
    safe_actor = threat_actor.replace(" ", "_").replace("/", "-")
    zip_filename = f"{safe_actor}_{sha256}.zip"
    download_dir.mkdir(parents=True, exist_ok=True)
    zip_path = download_dir / zip_filename
    zip_path.write_bytes(zip_bytes)
    print(f"[+] ZIP saved locally: {zip_path}")
    return zip_path


# ---------------------------------------------------------------------------
# MSV Director — direct HTTP (bypasses vrt_sdk Director init)
# ---------------------------------------------------------------------------

def _msv_headers(content_type: str | None = None) -> dict:
    headers = {"Authorization": f"Bearer {MSV_API_KEY}"}
    if content_type:
        headers["Content-Type"] = content_type
    return headers


def msv_get_os_dimension_id() -> int:
    """
    Fetch the dimension tree from the Director and return the ID for
    'General-OS/Platform'. This is required for the file upload payload.
    Exits if the dimension cannot be found.
    """
    url = f"{MSV_DIRECTOR_HOST}/manage_sims/actions/get_dimensions.json"
    resp = requests.get(url, headers=_msv_headers(), verify=False, timeout=30)
    resp.raise_for_status()
    for category in resp.json():
        for child in category.get("children", []):
            if child.get("name", "").lower() == "general-os/platform":
                return child["value"]
            for subchild in child.get("children", []):
                if subchild.get("name", "").lower() == "general-os/platform":
                    return subchild["value"]
    print("[ERROR] Could not find 'General-OS/Platform' dimension ID from Director.")
    sys.exit(1)


def msv_upload_file(
    file_bytes: bytes,
    filename: str,
    file_restrictions: str,
    file_notes: str,
    os_tree_id: int,
) -> int:
    """
    Upload file_bytes to the MSV Director File Library via multipart POST.

    Endpoint: POST /manage_sims/file_transfer_libraries.json
    Returns the new File Library ID (integer).
    """
    url = f"{MSV_DIRECTOR_HOST}/manage_sims/file_transfer_libraries.json"

    m = MultipartEncoder(
        fields={
            "file_transfer_library[file_upload]":        (filename, file_bytes, "application/octet-stream"),
            "file_transfer_library[file_restrictions]":  file_restrictions,
            "file_transfer_library[file_notes]":         file_notes,
            "file_transfer_library[os_tree_id]":         str(os_tree_id),
        }
    )

    resp = requests.post(
        url,
        data=m,
        headers=_msv_headers(content_type=m.content_type),
        verify=False,
        timeout=120,
    )

    if resp.status_code == 422:
        body = resp.text
        if "must be unique" in body:
            print(f"[!] A file with this SHA-256 already exists in the MSV File Library.")
            print(f"    Response: {body}")
            sys.exit(0)
        print(f"[ERROR] MSV upload returned 422 Unprocessable Entity:\n{body}")
        sys.exit(1)

    if resp.status_code not in (200, 201):
        print(f"[ERROR] MSV upload failed (HTTP {resp.status_code}):\n{resp.text[:400]}")
        sys.exit(1)

    file_id = resp.json()["id"]
    print(f"[+] File uploaded successfully. MSV File Library ID: {file_id}")
    return file_id


def msv_apply_tags(file_id: int, user_tags: list[str]) -> None:
    """
    Apply user tags to the uploaded file library entry.
    POST /tags/change/add.json with tag_context=user
    """
    url = f"{MSV_DIRECTOR_HOST}/tags/change/add.json"
    print(f"[*] Applying {len(user_tags)} user tag(s) to file ID {file_id}...")
    for tag in user_tags:
        resp = requests.post(
            url,
            data={"tag": tag},
            params={"type": "file_transfer_library", "id": file_id, "tag_context": "user"},
            headers=_msv_headers(),
            verify=False,
            timeout=30,
        )
        if resp.ok:
            print(f"    [+] Tag applied: {tag}")
        else:
            print(f"    [!] Warning: could not apply tag '{tag}' (HTTP {resp.status_code}): {resp.text[:100]}")


# ---------------------------------------------------------------------------
# Main workflow
# ---------------------------------------------------------------------------

def main() -> None:
    # 1. Validate environment
    _validate_env()

    # Suppress SSL warnings for self-signed Director certs (common on-prem)
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    # 2. Collect user inputs
    inputs      = collect_user_inputs()
    sha256      = collect_sha256()
    restriction = collect_file_restriction()
    file_notes  = build_file_notes(inputs["threat_actor"], sha256, inputs["file_notes_override"])

    save_zip_locally_flag = inputs["save_zip_locally"]
    local_download_dir    = inputs["local_download_dir"]

    # 3. Print summary and confirm
    print()
    print("=" * 60)
    print("  Summary — please review before continuing")
    print("=" * 60)
    print(f"  SHA-256              : {sha256}")
    print(f"  File Library Name    : {inputs['filename']}")
    print(f"  Threat Actor/Family  : {inputs['threat_actor']}")
    print(f"  File Restriction     : {restriction}")
    print(f"  User Tags            : {inputs['user_tags']}")
    print(f"  File Notes           : {file_notes}")
    print(f"  Save ZIP Locally     : {save_zip_locally_flag}")
    if save_zip_locally_flag:
        print(f"  Local Download Dir   : {local_download_dir}")
    print()
    confirm = input("Proceed? [y/N]: ").strip().lower()
    if confirm != "y":
        print("[!] Aborted by user.")
        sys.exit(0)

    # 4. Download from VT (raw bytes, SHA-256 verified)
    raw_bytes = download_from_vt(sha256)

    # 5. Wrap in password-protected ZIP
    print(f"[*] Wrapping in password-protected ZIP (password: {VT_ZIP_PASSWORD})...")
    zip_bytes = wrap_in_password_zip(raw_bytes, inputs["filename"], VT_ZIP_PASSWORD)
    print(f"[+] ZIP created ({len(zip_bytes):,} bytes).")

    # 6. Optionally save ZIP to disk
    if save_zip_locally_flag:
        save_zip_locally(zip_bytes, inputs["threat_actor"], sha256, local_download_dir)

    # 7. Get OS dimension ID from Director
    print(f"\n[*] Connecting to MSV Director at {MSV_DIRECTOR_HOST}...")
    os_tree_id = msv_get_os_dimension_id()
    print(f"[+] Resolved 'General-OS/Platform' dimension ID: {os_tree_id}")

    # 8. Upload raw file bytes to MSV File Library
    file_id = msv_upload_file(
        file_bytes        = raw_bytes,
        filename          = inputs["filename"],
        file_restrictions = restriction,
        file_notes        = file_notes,
        os_tree_id        = os_tree_id,
    )

    # 9. Apply user tags
    msv_apply_tags(file_id, inputs["user_tags"])

    # 10. Done
    print()
    print("=" * 60)
    print(f"  ✅  COMPLETE")
    print("=" * 60)
    print(f"  SHA-256              : {sha256}")
    print(f"  Threat Actor         : {inputs['threat_actor']}")
    print(f"  MSV Filename         : {inputs['filename']}")
    print(f"  MSV File Library ID  : {file_id}")
    if save_zip_locally_flag:
        safe_actor = inputs["threat_actor"].replace(" ", "_").replace("/", "-")
        print(f"  Local ZIP saved to   : {local_download_dir}/{safe_actor}_{sha256}.zip")
    print(f"  User Tags            : {inputs['user_tags']}")
    print()
    print("  → Save the MSV File Library ID above for use in action creation.")
    print()


if __name__ == "__main__":
    main()
