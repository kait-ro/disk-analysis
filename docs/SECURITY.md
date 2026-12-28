# Security & Privacy Guarantees

## Strictly Read-Only Scope

- Disk X-Ray **never** deletes, moves, renames, chmods, or writes inside scanned target directories.
- The only disk writes are metadata JSON files inside the isolated snapshot store (`~/.local/share/disk-xray/snapshots`) and optional user-initiated local config (`~/.config/disk-xray/config.json`).
- When launched with `sudo` on Linux, the Python backend restores ownership of newly created snapshot/config files to `SUDO_USER` so the invoking user keeps full access.

## Network & Access Hardening

- **Loopback Default**: Defaults to `127.0.0.1` so the dashboard is not exposed on your LAN.
- **Host & Origin Verification**: The Python server enforces `Host` header validation against `127.0.0.1`/`localhost`; the Express router enforces matching `Origin` headers on state-changing requests.
- **Optional Bearer Token**: Setting `DISK_XRAY_AUTH_TOKEN` protects every `/api/*` endpoint using constant-time comparison. The browser client keeps any entered token strictly in memory (never written to `localStorage`).
- **Path Confinement**: Snapshot lookup/deletion enforces strict filename regex validation plus resolved directory prefix checks. Optional `DISK_XRAY_ALLOWED_ROOTS` restricts every scan/drill/query endpoint to an explicit directory allowlist.
- **No Shell Execution**: External read-only probes (`lsof`, `dpkg`, `pacman`, `rpm`, `xdg-open`) invoke fixed argument arrays without shell interpolation.
- **Safe Desktop Integration**: `/api/open` (`xdg-open`) is automatically disabled when running as `root`.
- **CSV Formula Neutralization**: Inspector CSV exports prefix cells starting with `=`, `+`, `-`, `@`, `\t`, or `\r` to prevent spreadsheet formula injection.

## Sensitive Data Protection

- **Metadata-Only by Default**: Standard scans read only filesystem metadata (`lstat` and directory names), never file contents.
- **Duplicate Finder Exclusions**: Even when the user explicitly opts into SHA-256 duplicate scanning, sensitive directories (`.ssh`, `.gnupg`, `.aws`, `.azure`, `.kube`, `.password-store`, `.pki`, `.netrc`, `.docker`, `keyrings`) and credential-like filenames (`.env*`, `id_rsa`, `id_ed25519`, `*.pem`, `*.key`, `*.p12`, `*.kdbx`, `cookies*`, `credentials.json`) are skipped automatically.
- **Deterministic Redaction Mode**: Toggle **Redact** in the UI or pass `--redact` / `?redact=1` to mask usernames, hostnames, sensitive subtrees, and custom regex patterns into consistent placeholders (`[redacted-1]`, `[redacted-2]`) before taking screenshots or exporting reports.
- **Zero AI / Zero Telemetry**: No external API keys are required or contacted.
