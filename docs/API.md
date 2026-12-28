# Local HTTP API Reference (v2.0)

Both the Express server (`server/routes.ts`) and Python package (`python/disk_xray/server.py`) implement the same REST contract.

All `/api/*` endpoints emit `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, and `Referrer-Policy: no-referrer`. When `DISK_XRAY_AUTH_TOKEN` is set, callers must pass `Authorization: Bearer <token>`. Pass `?redact=1` or header `X-Disk-Xray-Redact: 1` to mask sensitive paths, usernames, and hostnames.

## Endpoints

| Method | Path | Purpose |
| :--- | :--- | :--- |
| `GET` | `/api/status` | Live scan progress, counters, phase, and error state |
| `GET` | `/api/data` | Full latest scan payload (`tree`, `mounts`, `age_buckets`, `signals`, `artifacts`, `extensions`, `recent_files`, `recent_dirs`, `broken_symlinks`, `empty_dirs`, `top_sparse_files`, `deleted_open`, `host`) |
| `GET` | `/api/listdir?path=...&limit=...` | On-demand live directory listing (deep drill-down) |
| `GET` | `/api/expand?path=...` | Expand truncated remainder buckets (up to 2000 direct entries) |
| `GET` | `/api/subtree?q=...&regex=0&ext=...&min_bytes=...&sparse=0&hidden=0&hardlinked=0` | Filter indexed flat descendant files |
| `GET` | `/api/signals` | Universal auto-discovered FHS/XDG/runtime signals & artifacts |
| `GET` | `/api/hygiene` | Broken symlinks, empty directories, and sparse files |
| `GET` | `/api/duplicates` | Opt-in duplicate job status and hash groups |
| `POST` | `/api/duplicates/start` | Start two-stage SHA-256 duplicate scan (`{ path, min_bytes }`) |
| `POST` | `/api/duplicates/cancel` | Cancel running duplicate scan |
| `GET` | `/api/package-owner?path=...` | Read-only `dpkg`/`pacman`/`rpm` ownership query |
| `GET` | `/api/snapshots` | List saved metadata snapshots |
| `POST` | `/api/snapshot` | Save snapshot of latest scan (`{ label }`) |
| `DELETE` | `/api/snapshot/:id` | Delete a snapshot metadata file only (never scanned files) |
| `GET` | `/api/diff?a=...&b=...` | Compute byte deltas between snapshots or `__current__` |
| `GET` | `/api/config` | Active non-secret configuration summary & redaction rules |
| `POST` | `/api/config/init` | Create editable local user profile template |
| `GET` | `/api/export` | Download full (or redacted) scan JSON |
| `POST` | `/api/rescan` | Start a new read-only scan (`{ path, cross_fs, max_depth }`) |
| `POST` | `/api/cancel` | Cancel active scan |
| `POST` | `/api/open` | Open directory via `xdg-open` (disabled as root or when disallowed) |
