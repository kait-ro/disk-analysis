# Architecture Overview

Disk X-Ray splits presentation, traversal, privacy masking, and persistence into clean, single-responsibility modules sharing a single REST API contract (`api_version: "2.0"`).

## Components

```text
React + TypeScript Frontend (src/)
  ├── Sidebar, TopBar, CapacityStrip, CommandPalette
  ├── Overview, Disk Map (Treemap/Icicle), Inspector, Recent Growth
  ├── Storage Signals, Duplicates & Hygiene, Snapshots & Diff, Privacy
  └── Slide-out forensic DetailDrawer + Typed API Client
                │
                ▼  HTTP JSON (127.0.0.1)
    ┌───────────────────────┬──────────────────────────┐
    │ Express Backend (TS)  │ Python 3 Package (stdlib)│
    │ server/               │ python/disk_xray/        │
    │ · config              │ · config                 │
    │ · mounts              │ · mounts                 │
    │ · discovery           │ · discovery              │
    │ · scanner             │ · scanner                │
    │ · duplicates          │ · duplicates             │
    │ · redactor            │ · redactor               │
    │ · snapshots           │ · snapshots              │
    │ · routes (+ proxy)    │ · server + cli           │
    └───────────────────────┴──────────────────────────┘
                │
                ▼  Strictly Read-Only Traversal
        Linux Filesystem + Isolated Snapshot Store
```

## Key Design Decisions

1. **Allocated vs. Apparent Accounting**: Disk usage uses `st_blocks * 512` (real allocated blocks on disk) while retaining `st_size` (apparent length) so sparse VM images and databases stand out accurately.
2. **Hardlink Deduplication**: Tracks `(st_dev, st_ino)` for regular files with `st_nlink > 1` so hardlinked snapshots/stores are counted once and reported separately under `hardlinks_saved`.
3. **Bounded Memory + Live Drill-Down**: Full tree nodes are held in memory up to `max_depth` (default `5`) with top children preserved and truncated tails summarized in expandable `(+N other items)` buckets. Deeper or expanded folders load live via `/api/listdir` and `/api/expand`.
4. **Universal Discovery + Local Config**: Core definitions cover only standard Linux FHS/XDG paths and widely used package/runtime caches. Host-specific entries live exclusively outside the repository in `~/.config/disk-xray/config.json`.
5. **Opt-In Content Reads**: Initial scans are strictly metadata-only (`lstat`). SHA-256 content hashing only runs when the user explicitly starts the duplicate finder, and sensitive credential paths are skipped automatically.
