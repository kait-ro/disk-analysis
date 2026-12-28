"""Isolated snapshot store with strict path confinement and delta diff computation."""

from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any

from .config import AppConfig, chown_to_real_user

SAFE_SNAP_RE = re.compile(r"^[A-Za-z0-9_.-]+\.json$")


def resolve_safe_snapshot_path(state_dir: Path, snap_id: str) -> Path | None:
    if not SAFE_SNAP_RE.match(snap_id):
        return None
    base = state_dir.resolve()
    target = (base / snap_id).resolve()
    if not str(target).startswith(str(base) + "/"):
        return None
    return target


def save_snapshot(cfg: AppConfig, data: dict[str, Any], label: str = "") -> dict[str, Any]:
    cfg.state_dir.mkdir(parents=True, exist_ok=True)
    chown_to_real_user(cfg.state_dir.parent, cfg.real_uid, cfg.real_gid)
    chown_to_real_user(cfg.state_dir, cfg.real_uid, cfg.real_gid)

    ts = time.strftime("%Y%m%d-%H%M%S", time.localtime(data["generated_at"]))
    slug = re.sub(r"[^A-Za-z0-9_-]+", "-", label.strip())[:32].strip("-")
    snap_id = f"snap-{ts}-{slug}.json" if slug else f"snap-{ts}.json"
    out_path = resolve_safe_snapshot_path(cfg.state_dir, snap_id)
    if out_path is None:
        raise ValueError("Invalid snapshot filename")

    snap = {
        "id": snap_id,
        "label": label.strip() or f"Snapshot {ts}",
        "generated_at": data["generated_at"],
        "root_path": data["root_path"],
        "bytes_scanned": data["bytes_scanned"],
        "files_scanned": data["files_scanned"],
        "root_mount": data["root_mount"],
        "top_dirs_map": data["top_dirs_map"],
        "signals": {s["path"]: s["alloc"] for s in data.get("signals", [])},
        "signal_labels": {s["path"]: s["label"] for s in data.get("signals", [])},
    }
    out_path.write_text(json.dumps(snap, indent=2), encoding="utf-8")
    chown_to_real_user(out_path, cfg.real_uid, cfg.real_gid)
    return snap


def list_snapshots(state_dir: Path) -> list[dict[str, Any]]:
    state_dir.mkdir(parents=True, exist_ok=True)
    items: list[dict[str, Any]] = []
    for p in sorted(state_dir.glob("*.json"), reverse=True):
        if resolve_safe_snapshot_path(state_dir, p.name) is None:
            continue
        try:
            s = json.loads(p.read_text(encoding="utf-8"))
            rm = s.get("root_mount") or {}
            items.append({
                "id": p.name,
                "label": s.get("label", p.name),
                "generated_at": s.get("generated_at", 0),
                "root_path": s.get("root_path", ""),
                "bytes_scanned": s.get("bytes_scanned", 0),
                "files_scanned": s.get("files_scanned"),
                "used": rm.get("used"),
                "avail": rm.get("avail"),
            })
        except Exception:
            continue
    return items


def load_snapshot(state_dir: Path, snap_id: str, current_data: dict[str, Any] | None) -> dict[str, Any] | None:
    if snap_id == "__current__":
        if not current_data:
            return None
        return {
            "id": "__current__",
            "label": "Current live scan",
            "generated_at": current_data["generated_at"],
            "root_path": current_data["root_path"],
            "bytes_scanned": current_data["bytes_scanned"],
            "files_scanned": current_data["files_scanned"],
            "root_mount": current_data["root_mount"],
            "top_dirs_map": current_data["top_dirs_map"],
            "signals": {s["path"]: s["alloc"] for s in current_data.get("signals", [])},
            "signal_labels": {s["path"]: s["label"] for s in current_data.get("signals", [])},
        }
    p = resolve_safe_snapshot_path(state_dir, snap_id)
    if p is None or not p.is_file():
        return None
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return None


def delete_snapshot(state_dir: Path, snap_id: str) -> bool:
    p = resolve_safe_snapshot_path(state_dir, snap_id)
    if p is None or not p.is_file():
        return False
    p.unlink()
    return True


def compute_diff(snap_a: dict[str, Any], snap_b: dict[str, Any]) -> dict[str, Any]:
    dirs_a = snap_a.get("top_dirs_map", {})
    dirs_b = snap_b.get("top_dirs_map", {})
    dir_rows = []
    for k in set(dirs_a) | set(dirs_b):
        va, vb = int(dirs_a.get(k, 0)), int(dirs_b.get(k, 0))
        d = vb - va
        if d != 0:
            dir_rows.append({"path": k, "a": va, "b": vb, "delta": d})
    dir_rows.sort(key=lambda r: -abs(r["delta"]))

    sig_a = snap_a.get("signals", snap_a.get("hotspots", {}))
    sig_b = snap_b.get("signals", snap_b.get("hotspots", {}))
    labels = {}
    labels.update(snap_a.get("signal_labels", snap_a.get("hotspot_labels", {})))
    labels.update(snap_b.get("signal_labels", snap_b.get("hotspot_labels", {})))
    sig_rows = []
    for k in set(sig_a) | set(sig_b):
        va, vb = int(sig_a.get(k, 0)), int(sig_b.get(k, 0))
        d = vb - va
        if d != 0 or vb > 0:
            sig_rows.append({"path": k, "label": labels.get(k, k), "a": va, "b": vb, "delta": d})
    sig_rows.sort(key=lambda r: (-abs(r["delta"]), -r["b"]))

    ma = snap_a.get("root_mount") or {}
    mb = snap_b.get("root_mount") or {}
    ua, ub = ma.get("used"), mb.get("used")
    return {
        "a_meta": {"label": snap_a.get("label"), "generated_at": snap_a.get("generated_at"), "used": ua, "bytes_scanned": snap_a.get("bytes_scanned", 0)},
        "b_meta": {"label": snap_b.get("label"), "generated_at": snap_b.get("generated_at"), "used": ub, "bytes_scanned": snap_b.get("bytes_scanned", 0)},
        "used_delta": (ub - ua) if (ua is not None and ub is not None) else None,
        "scanned_delta": int(snap_b.get("bytes_scanned", 0)) - int(snap_a.get("bytes_scanned", 0)),
        "dirs": dir_rows[:100],
        "signals": sig_rows[:80],
    }
