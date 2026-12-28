# Changelog

## 2.0.0 — 2026-12-28

### Added
- Modular Express TypeScript live backend (`server/`) mirroring a zero-dependency Python 3 package (`python/disk_xray/`).
- Overhauled React + TypeScript + Tailwind v4 dashboard with dark monochrome and crimson telemetry aesthetic.
- Dual visualization canvas: Squarified Treemap and hierarchical Icicle breakdown with age/velocity/kind/depth color lenses.
- Flat subtree Inspector with regex filtering, extension/size/attribute filters, and CSV/JSON export.
- Slide-out forensic Detail Drawer with allocated vs. apparent/sparse breakdown, ownership/mode, `mtime`/`ctime`/`atime`, read-only package manager lookup (`dpkg`/`pacman`/`rpm`), and safely shell-quoted terminal commands.
- Opt-in two-stage read-only SHA-256 duplicate finder (automatically skipping sensitive credential paths).
- Broken symlink and empty directory hygiene reports, plus 6-bucket age distribution histogram.
- Universal Linux FHS/XDG/runtime auto-discovery and editable external profile (`~/.config/disk-xray/config.json`).
- Deterministic Privacy Redaction mode for UI views and exports.
- Strict `.env` configuration (zero AI keys), optional Bearer token auth, and automated TypeScript & Python tests.
- Open-source documentation (`README.md`, `docs/ARCHITECTURE.md`, `docs/API.md`, `docs/SECURITY.md`, `CONTRIBUTING.md`, MIT `LICENSE`, CI workflow).

### Removed
- Personal/machine-specific hardcoded hotspots and artifact names.
- Single-file embedded HTML/CSS/JS monolith inside Python.
- Browser-blocking `prompt()` / `alert()` dialogs.
