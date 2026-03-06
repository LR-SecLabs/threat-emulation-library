# tools/bas-platforms/mandiant-security-validation/

Tooling and automation scripts for the Mandiant Security Validation (MSV)
platform. Each subdirectory is a self-contained tool with its own README,
requirements, and configuration.

| Tool | Description |
|---|---|
| `virustotal-to-msv-file-library/` | Automated VirusTotal Enterprise download and MSV File Library upload |

---

All tools in this directory interact with the MSV Director API. Refer to each
tool's `.env.example` for required configuration and its `README.md` for
setup and usage instructions.
