# Disk X-Ray

Universal, **strictly read-only** Linux disk forensics analyzer with a modular backend architecture (an Express TypeScript live server and a zero-dependency Python 3 package) and a high-density React dashboard.

Disk X-Ray never deletes, moves, or modifies files inside scanned directories, and never labels files as "junk" or "safe to delete." Instead, it exposes objective filesystem evidence—allocated blocks vs. apparent size, sparse gaps, hardlink deduplication, ownership, octal permissions, multi-timestamp age distributions, rolling growth deltas, broken symlinks, opt-in duplicate hashes, and package ownership hints—so you can judge what belongs on your disk.

Zero AI API calls. Zero external telemetry. Zero personal paths hardcoded in source.

## Highlights

- **Strictly Read-Only Traversal**: Uses `lstat` without following symlinks and exposes zero destructive endpoints on scanned paths.
- **Hardlink & Sparse Accuracy**: Deduplicates hardlinks by `(device, inode)` and compares allocated disk blocks (`blocks * 512`) against apparent file size (`size`) to surface sparse files immediately.
- **Universal Linux Host Discovery**: Auto-detects distro info, XDG directories, package managers (`apt`, `dpkg`, `dnf`, `rpm`, `pacman`, `flatpak`, `snap`, `nix`), and installed dev runtimes. Customize personal signals locally via `~/.config/disk-xray/config.json` (outside the repository).
- **Dual Visualizations**: Switch between a **Squarified Treemap** and a hierarchical **Icicle** view. Size by allocated bytes, apparent bytes, file/inode count, sparse gap, or recent growth (`1d`–`30d`). Color by growth velocity, last-modified age, entry kind, or depth.
- **Objective Forensics**: Flat subtree inspector with regex search, extension/min-size filters, hidden/sparse/hardlinked toggles, CSV/JSON export, opt-in two-stage SHA-256 duplicate finder, broken symlinks, empty directories, and `lsof +L1` deleted-but-open files.
- **Snapshots & Delta Diffing**: Save immutable metadata snapshots inside `~/.local/share/disk-xray/snapshots` and compare exact directory/signal byte changes over time.
- **Privacy Redaction Mode**: Deterministically mask usernames, hostnames, sensitive subtrees (`.ssh`, `.gnupg`, `.aws`, `.kube`, `.password-store`, keyrings), and credential filenames (`.env`, `*.pem`, `*.key`, `id_ed25519`) in both the UI and exported reports.


## Quick Start

### Option A: Express Live App + Frontend

```bash
cp .env.example .env
npm install
npm run dev
```

Open `http://127.0.0.1:3000`.

### Option B: Standalone Zero-Dependency Python 3 Package (Linux / `sudo`)

```bash
# Install editable (optional) or run directly via PYTHONPATH
PYTHONPATH=python python3 -m disk_xray --path ~

# Inspect system directories (/var, /usr, /timeshift) read-only as root
sudo PYTHONPATH=python python3 -m disk_xray --root

# Serve the pre-built React frontend directly from Python
npm run build
sudo PYTHONPATH=python python3 -m disk_xray --root --static-dir dist
```

Initialize your personal local profile (stored outside git at `~/.config/disk-xray/config.json`):

```bash
PYTHONPATH=python python3 -m disk_xray --init-config
```

### Connecting Express UI to a `sudo` Python Backend

Set `DISK_XRAY_BACKEND_URL=http://127.0.0.1:8787` in `.env` while running `sudo python3 -m disk_xray --root` in another terminal.

## Architecture

| Layer | Purpose | Runtime Dependencies |
| :--- | :--- | :--- |
| **React + Tailwind Dashboard** (`src/`) | Dark monochrome & crimson telemetry UI (8 focused views, slide-out forensic drawer, `Ctrl+K` command palette) | React, Vite, Tailwind, Lucide icons |
| **Express Live Backend** (`server.ts`, `server/`) | Serves the dashboard and live read-only API; can also proxy to a standalone Python daemon via `DISK_XRAY_BACKEND_URL` | Express, dotenv |
| **Modular Python 3 Package** (`python/disk_xray/`) | Standalone Linux CLI & threaded HTTP API implementing the exact same contract, safe under `sudo` | **Python 3 stdlib only (zero pip installs)** |

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/API.md](docs/API.md) for full details.

## Environment Variables

Copy `.env.example` to `.env` to configure server behavior. **No AI keys or external cloud tokens are used.**

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `DISK_XRAY_HOST` | `127.0.0.1` | Bind interface (keep loopback for local safety) |
| `PORT` / `DISK_XRAY_PORT` | `3000` / `8787` | HTTP server port |
| `DISK_XRAY_AUTH_TOKEN` | *(empty)* | Optional Bearer token required on `/api/*` |
| `DISK_XRAY_DEFAULT_PATH` | cwd / `~` | Initial scan directory |
| `DISK_XRAY_ALLOWED_ROOTS` | *(empty)* | Optional comma-separated absolute scan root allowlist |
| `DISK_XRAY_STATE_DIR` | `~/.local/share/disk-xray/snapshots` | Snapshot storage path |
| `DISK_XRAY_CONFIG_PATH` | `~/.config/disk-xray/config.json` | Optional local user profile |
| `DISK_XRAY_MAX_DEPTH` | `5` | Initial in-memory tree depth (`2..8`) |
| `DISK_XRAY_CROSS_FS` | `false` | Cross filesystem mount boundaries |
| `DISK_XRAY_REDACT_DEFAULT` | `false` | Enable privacy redaction mode on load |
| `DISK_XRAY_ALLOW_OPEN` | `true` | Allow `xdg-open` (always disabled as root) |
| `DISK_XRAY_BACKEND_URL` | *(empty)* | Optional URL to proxy Express `/api/*` to Python daemon |

## Keyboard Shortcuts

- `1`–`8`: Switch views (Overview, Map, Inspector, Growth, Signals, Hygiene, Snapshots, Privacy)
- `Ctrl+K` or `/`: Open command palette / jump to path
- `u` or `Backspace`: Navigate up to parent folder in Disk Map
- `r`: Rescan current target
- `Esc`: Close drawer or modal

## Running Tests

```bash
# TypeScript tests & type-check
npm test
npm run lint
npm run build

# Python stdlib tests
python3 -m unittest discover -s tests/python -v
```

## Security & Privacy

Read [docs/SECURITY.md](docs/SECURITY.md) for our threat model, path confinement rules, `sudo` ownership handling, redaction behavior, and reporting instructions.

## Contributing & License

Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md). Released under the [MIT License](LICENSE).
