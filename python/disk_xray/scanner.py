"""Strictly read-only Linux filesystem scanner (Python stdlib only)."""

from __future__ import annotations

import grp
import heapq
import os
import pwd
import shutil
import stat
import subprocess
import threading
import time
from typing import Any

from .config import DEFAULT_ARTIFACT_DIR_NAMES, AppConfig
from .discovery import build_signal_definitions, discover_host
from .mounts import get_mount_for_path, get_real_mounts, is_virtual_path

WINDOWS_DAYS = (1, 3, 7, 14, 30)
WINDOWS_SECS = tuple(d * 86400 for d in WINDOWS_DAYS)
AGE_LABELS = ("< 24h", "1–7d", "7–30d", "30–90d", "90d–1y", "> 1y")
AGE_MAX_SECS = (86400, 7 * 86400, 30 * 86400, 90 * 86400, 365 * 86400, float("inf"))


def alloc_bytes_of(st: os.stat_result) -> int:
    blocks = getattr(st, "st_blocks", None)
    if blocks is not None:
        return int(blocks) * 512
    return int(st.st_size)


def _owner_name(uid: int) -> str:
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


def _group_name(gid: int) -> str:
    try:
        return grp.getgrgid(gid).gr_name
    except KeyError:
        return str(gid)


def _age_bucket_index(age_sec: float) -> int:
    for idx, limit in enumerate(AGE_MAX_SECS):
        if age_sec <= limit:
            return idx
    return len(AGE_MAX_SECS) - 1


def quick_size(target: str, cross_fs: bool = False) -> dict[str, Any] | None:
    """Fast allocated-size probe with hardlink deduplication."""
    try:
        st0 = os.lstat(target)
    except OSError:
        return None
    if stat.S_ISREG(st0.st_mode):
        return {
            "alloc": alloc_bytes_of(st0),
            "app": st0.st_size,
            "files": 1,
            "unreadable": 0,
            "hardlinks_saved": 0,
        }
    if not stat.S_ISDIR(st0.st_mode):
        return None

    root_dev = st0.st_dev
    seen_inodes: set[tuple[int, int]] = set()
    alloc = app = files = unreadable = hl_saved = 0
    stack = [target]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    try:
                        st = entry.stat(follow_symlinks=False)
                    except OSError:
                        unreadable += 1
                        continue
                    if stat.S_ISLNK(st.st_mode):
                        continue
                    if stat.S_ISDIR(st.st_mode):
                        if is_virtual_path(entry.path):
                            continue
                        if not cross_fs and st.st_dev != root_dev:
                            continue
                        stack.append(entry.path)
                    elif stat.S_ISREG(st.st_mode):
                        a = alloc_bytes_of(st)
                        if st.st_nlink > 1:
                            key = (st.st_dev, st.st_ino)
                            if key in seen_inodes:
                                hl_saved += a
                                continue
                            seen_inodes.add(key)
                        alloc += a
                        app += st.st_size
                        files += 1
        except OSError:
            unreadable += 1
    return {
        "alloc": alloc,
        "app": app,
        "files": files,
        "unreadable": unreadable,
        "hardlinks_saved": hl_saved,
    }


def probe_deleted_open_files() -> list[dict[str, Any]]:
    if not shutil.which("lsof"):
        return []
    try:
        res = subprocess.run(["lsof", "-nP", "+L1"], capture_output=True, text=True, timeout=4, check=False)
        lines = res.stdout.strip().splitlines()
        if len(lines) <= 1:
            return []
        seen: dict[tuple[str, str], dict[str, Any]] = {}
        for line in lines[1:]:
            parts = line.split(None, 9)
            if len(parts) < 10 or not parts[6].isdigit():
                continue
            sz = int(parts[6])
            if sz < 5 * 1024 * 1024:
                continue
            key = (parts[1], parts[9])
            if key not in seen or sz > seen[key]["size"]:
                seen[key] = {"cmd": parts[0], "pid": parts[1], "user": parts[2], "size": sz, "name": parts[9]}
        return sorted(seen.values(), key=lambda x: -x["size"])[:30]
    except (OSError, subprocess.SubprocessError):
        return []


def _make_node(name: str, path: str, st: os.stat_result) -> dict[str, Any]:
    return {
        "name": name,
        "path": path,
        "is_dir": True,
        "kind": "dir",
        "alloc": 0,
        "app": 0,
        "files": 0,
        "dirs": 0,
        "uid": st.st_uid,
        "gid": st.st_gid,
        "owner": _owner_name(st.st_uid),
        "group": _group_name(st.st_gid),
        "mode": stat.filemode(st.st_mode),
        "mode_octal": oct(stat.S_IMODE(st.st_mode)).replace("0o", "0"),
        "nlink": st.st_nlink,
        "hidden": name.startswith(".") and name not in ("/", "."),
        "mtime_max": st.st_mtime,
        "ctime_max": st.st_ctime,
        "atime_max": st.st_atime,
        "recent_m": [0, 0, 0, 0, 0],
        "recent_c": [0, 0, 0, 0, 0],
        "recent_x": [0, 0, 0, 0, 0],
        "age_alloc": [0, 0, 0, 0, 0, 0],
        "age_files": [0, 0, 0, 0, 0, 0],
        "children": {},
        "direct_files": [],
    }


def _prune_node(node: dict[str, Any], max_children: int = 60) -> dict[str, Any]:
    items = [_prune_node(ch, max_children) for ch in node["children"].values()] + list(node["direct_files"])
    items.sort(key=lambda x: -x["alloc"])

    out_children: list[dict[str, Any]] = []
    other_alloc = other_app = other_files = other_dirs = trunc_cnt = 0
    other_rm = [0] * 5
    other_rc = [0] * 5
    other_rx = [0] * 5

    for idx, ch in enumerate(items):
        if idx < max_children:
            out_children.append(ch)
        else:
            trunc_cnt += 1
            other_alloc += ch["alloc"]
            other_app += ch["app"]
            other_files += ch["files"] if ch["is_dir"] else 1
            other_dirs += 1 if ch["is_dir"] else 0
            for i in range(5):
                other_rm[i] += ch["recent_m"][i]
                other_rc[i] += ch["recent_c"][i]
                other_rx[i] += ch["recent_x"][i]

    if trunc_cnt > 0:
        out_children.append({
            "name": f"(+{trunc_cnt} other items)",
            "path": node["path"],
            "is_dir": False,
            "kind": "bucket",
            "is_bucket": True,
            "truncated": True,
            "truncated_count": trunc_cnt,
            "alloc": other_alloc,
            "app": other_app,
            "sparse_delta": max(0, other_app - other_alloc),
            "files": other_files,
            "dirs": other_dirs,
            "mtime_max": 0.0,
            "ctime_max": 0.0,
            "recent_m": other_rm,
            "recent_c": other_rc,
            "recent_x": other_rx,
            "children": [],
        })

    return {
        **{k: v for k, v in node.items() if k not in ("children", "direct_files")},
        "sparse_delta": max(0, node["app"] - node["alloc"]),
        "children": out_children,
    }


def _extract_top_dirs(node: dict[str, Any], depth: int = 0, max_depth: int = 2, out: dict[str, int] | None = None) -> dict[str, int]:
    if out is None:
        out = {}
    out[node["path"]] = node["alloc"]
    if depth < max_depth:
        for ch in node["children"].values():
            _extract_top_dirs(ch, depth + 1, max_depth, out)
    return out


def _extract_recent_dirs(root: dict[str, Any]) -> list[dict[str, Any]]:
    flat: list[dict[str, Any]] = []

    def walk(n: dict[str, Any], depth: int) -> None:
        max_m = [0] * 5
        max_c = [0] * 5
        max_x = [0] * 5
        for ch in n["children"].values():
            for i in range(5):
                max_m[i] = max(max_m[i], ch["recent_m"][i])
                max_c[i] = max(max_c[i], ch["recent_c"][i])
                max_x[i] = max(max_x[i], ch["recent_x"][i])
            walk(ch, depth + 1)
        flat.append({
            "path": n["path"],
            "name": n["name"],
            "depth": depth,
            "alloc": n["alloc"],
            "files": n["files"],
            "recent_m": n["recent_m"],
            "recent_c": n["recent_c"],
            "recent_x": n["recent_x"],
            "leaf_m": [n["recent_m"][i] > 0 and max_m[i] < 0.9 * n["recent_m"][i] for i in range(5)],
            "leaf_c": [n["recent_c"][i] > 0 and max_c[i] < 0.9 * n["recent_c"][i] for i in range(5)],
            "leaf_x": [n["recent_x"][i] > 0 and max_x[i] < 0.9 * n["recent_x"][i] for i in range(5)],
        })

    walk(root, 0)
    return flat


class ScannerState:
    def __init__(self, cfg: AppConfig) -> None:
        self.cfg = cfg
        self.lock = threading.Lock()
        self.max_depth = cfg.max_depth
        self.cross_fs = cfg.cross_fs
        self._cancel_id = 0
        self.data: dict[str, Any] | None = None
        self.flat_files: list[dict[str, Any]] = []
        self.progress: dict[str, Any] = {
            "running": False,
            "done": False,
            "cancelled": False,
            "phase": "idle",
            "root_path": cfg.default_path,
            "files_scanned": 0,
            "dirs_scanned": 0,
            "bytes_scanned": 0,
            "current_path": "",
            "elapsed_s": 0.0,
            "error": None,
            "scan_id": 0,
        }

    def cancel_scan(self) -> None:
        with self.lock:
            self._cancel_id += 1
            self.progress["running"] = False
            self.progress["cancelled"] = True
            self.progress["phase"] = "cancelled"

    def start_scan(self, target_path: str, max_depth: int | None = None, cross_fs: bool | None = None) -> None:
        resolved = os.path.realpath(target_path)
        if not os.path.isdir(resolved):
            with self.lock:
                self.progress["running"] = False
                self.progress["error"] = f"Not a directory: {target_path}"
            return
        with self.lock:
            self._cancel_id += 1
            scan_id = self._cancel_id
            if max_depth is not None:
                self.max_depth = max(2, min(8, int(max_depth)))
            if cross_fs is not None:
                self.cross_fs = bool(cross_fs)
            self.progress = {
                "running": True,
                "done": False,
                "cancelled": False,
                "phase": "walking filesystem",
                "root_path": resolved,
                "files_scanned": 0,
                "dirs_scanned": 0,
                "bytes_scanned": 0,
                "current_path": resolved,
                "elapsed_s": 0.0,
                "error": None,
                "scan_id": scan_id,
            }
        t = threading.Thread(target=self.run_scan_sync, args=(scan_id, resolved, self.max_depth, self.cross_fs), daemon=True)
        t.start()

    def scan_sync(self, target_path: str, max_depth: int | None = None, cross_fs: bool | None = None) -> dict[str, Any] | None:
        resolved = os.path.realpath(target_path)
        if not os.path.isdir(resolved):
            return None
        with self.lock:
            self._cancel_id += 1
            scan_id = self._cancel_id
            if max_depth is not None:
                self.max_depth = max(2, min(8, int(max_depth)))
            if cross_fs is not None:
                self.cross_fs = bool(cross_fs)
        return self.run_scan_sync(scan_id, resolved, self.max_depth, self.cross_fs)

    def run_scan_sync(self, scan_id: int, root_path: str, max_depth: int, cross_fs: bool) -> dict[str, Any] | None:
        t0 = time.monotonic()
        now = time.time()
        cutoffs = tuple(now - s for s in WINDOWS_SECS)
        cutoff_30 = cutoffs[-1]

        try:
            root_st = os.stat(root_path)
        except OSError as exc:
            with self.lock:
                if self._cancel_id == scan_id:
                    self.progress["running"] = False
                    self.progress["error"] = str(exc)
            return None

        root_dev = root_st.st_dev
        root_name = "/" if root_path == "/" else (os.path.basename(root_path) or root_path)
        root_node = _make_node(root_name, root_path, root_st)
        node_index: dict[str, dict[str, Any]] = {root_path: root_node}

        artifact_names = {
            str(x).lower() for x in (self.cfg.local_config.get("artifact_dir_names") or DEFAULT_ARTIFACT_DIR_NAMES)
        }
        ignore_globs = [str(g).lower() for g in self.cfg.local_config.get("ignore_globs", [])]

        seen_inodes: set[tuple[int, int]] = set()
        ext_totals: dict[str, list[int]] = {}
        age_buckets = [
            {"label": lbl, "min_days": 0 if i == 0 else (1, 7, 30, 90, 365)[i - 1], "max_days": None if i == 5 else (1, 7, 30, 90, 365)[i], "alloc": 0, "files": 0}
            for i, lbl in enumerate(AGE_LABELS)
        ]

        seq = 0
        top_files_heap: list[tuple[int, int, dict[str, Any]]] = []
        top_sparse_heap: list[tuple[int, int, dict[str, Any]]] = []
        rec_m_heap: list[tuple[int, int, dict[str, Any]]] = []
        rec_c_heap: list[tuple[int, int, dict[str, Any]]] = []
        rec_x_heap: list[tuple[int, int, dict[str, Any]]] = []
        flat_files: list[dict[str, Any]] = []
        broken_symlinks: list[dict[str, Any]] = []
        empty_dirs: list[dict[str, Any]] = []
        unreadable_samples: list[str] = []
        artifact_ancestors: dict[str, dict[str, Any]] = {}

        hl_saved = unreadable_count = files_scanned = dirs_scanned = symlinks_scanned = 0
        broken_count = empty_count = sparse_count = sparse_extra = hidden_count = hidden_alloc = bytes_scanned = 0
        last_update = t0

        def push_heap(heap: list[tuple[int, int, dict[str, Any]]], limit: int, size: int, item: dict[str, Any]) -> None:
            nonlocal seq
            if size <= 0:
                return
            if len(heap) < limit:
                seq += 1
                heapq.heappush(heap, (size, seq, item))
            elif size > heap[0][0]:
                seq += 1
                heapq.heapreplace(heap, (size, seq, item))

        stack: list[tuple[str, int, tuple[dict[str, Any], ...], tuple[str, ...]]] = [(root_path, 0, (root_node,), ())]
        while stack:
            if self._cancel_id != scan_id:
                return None
            cur_dir, depth, ancestors, active_arts = stack.pop()
            dirs_scanned += 1
            for a in ancestors:
                a["dirs"] += 1

            now_m = time.monotonic()
            if now_m - last_update > 0.25:
                with self.lock:
                    if self._cancel_id != scan_id:
                        return None
                    self.progress.update({
                        "files_scanned": files_scanned,
                        "dirs_scanned": dirs_scanned,
                        "bytes_scanned": bytes_scanned,
                        "current_path": cur_dir,
                        "elapsed_s": round(now_m - t0, 2),
                    })
                last_update = now_m

            try:
                entries = list(os.scandir(cur_dir))
            except OSError:
                unreadable_count += 1
                if len(unreadable_samples) < 60:
                    unreadable_samples.append(cur_dir)
                continue

            if not entries and cur_dir != root_path:
                empty_count += 1
                if len(empty_dirs) < 150:
                    try:
                        dst = os.lstat(cur_dir)
                        empty_dirs.append({"path": cur_dir, "mtime": dst.st_mtime, "hidden": os.path.basename(cur_dir).startswith(".")})
                    except OSError:
                        pass

            cur_node = ancestors[-1] if depth <= max_depth else None
            direct_candidates: list[dict[str, Any]] = []

            for entry in entries:
                ename = entry.name
                epath = entry.path
                if any(g == ename.lower() or g in epath.lower() for g in ignore_globs):
                    continue
                try:
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    unreadable_count += 1
                    if len(unreadable_samples) < 60:
                        unreadable_samples.append(epath)
                    continue

                mode = st.st_mode
                if stat.S_ISLNK(mode):
                    symlinks_scanned += 1
                    try:
                        target = os.readlink(epath)
                        abs_target = target if os.path.isabs(target) else os.path.normpath(os.path.join(cur_dir, target))
                        broken = not os.path.exists(abs_target)
                        if broken:
                            broken_count += 1
                            if len(broken_symlinks) < 150:
                                broken_symlinks.append({"path": epath, "target": target, "mtime": st.st_mtime})
                        if cur_node is not None:
                            direct_candidates.append({
                                "name": ename, "path": epath, "is_dir": False, "kind": "symlink",
                                "alloc": 0, "app": st.st_size, "sparse_delta": 0, "files": 1, "dirs": 0,
                                "uid": st.st_uid, "gid": st.st_gid, "owner": _owner_name(st.st_uid), "group": _group_name(st.st_gid),
                                "mode": stat.filemode(mode), "mode_octal": oct(stat.S_IMODE(mode)).replace("0o", "0"),
                                "hidden": ename.startswith("."), "symlink_target": target, "broken_symlink": broken,
                                "mtime_max": st.st_mtime, "ctime_max": st.st_ctime, "atime_max": st.st_atime,
                                "recent_m": [0] * 5, "recent_c": [0] * 5, "recent_x": [0] * 5, "children": [],
                            })
                    except OSError:
                        pass
                    continue

                if stat.S_ISDIR(mode):
                    if is_virtual_path(epath):
                        continue
                    if not cross_fs and st.st_dev != root_dev:
                        continue
                    if depth < max_depth and cur_node is not None:
                        child = _make_node(ename, epath, st)
                        cur_node["children"][epath] = child
                        node_index[epath] = child
                        next_anc = ancestors + (child,)
                    else:
                        next_anc = ancestors

                    lname = ename.lower()
                    next_arts = active_arts
                    if lname in artifact_names and not any(artifact_ancestors[ap]["name"].lower() == lname for ap in active_arts):
                        artifact_ancestors[epath] = {"name": ename, "path": epath, "alloc": 0, "files": 0}
                        next_arts = active_arts + (epath,)
                    stack.append((epath, depth + 1, next_anc, next_arts))
                    continue

                if stat.S_ISREG(mode):
                    alloc = alloc_bytes_of(st)
                    if st.st_nlink > 1:
                        key = (st.st_dev, st.st_ino)
                        if key in seen_inodes:
                            hl_saved += alloc
                            continue
                        seen_inodes.add(key)

                    app = st.st_size
                    sparse_delta = (app - alloc) if (app > alloc + 65536 and app > 1024 * 1024) else 0
                    if sparse_delta > 0:
                        sparse_count += 1
                        sparse_extra += sparse_delta

                    hidden = ename.startswith(".")
                    if hidden:
                        hidden_count += 1
                        hidden_alloc += alloc

                    mt, ct, at = st.st_mtime, st.st_ctime, st.st_atime
                    xt = mt if mt >= ct else ct
                    age_idx = _age_bucket_index(max(0.0, now - xt))

                    files_scanned += 1
                    bytes_scanned += alloc
                    age_buckets[age_idx]["alloc"] += alloc
                    age_buckets[age_idx]["files"] += 1

                    dot_idx = ename.rfind(".")
                    ext = ename[dot_idx:].lower() if (0 < dot_idx < len(ename) - 1) else "<no ext>"
                    if len(ext) > 12:
                        ext = "<long ext>"
                    bucket = ext_totals.setdefault(ext, [0, 0, 0])
                    bucket[0] += alloc
                    bucket[1] += app
                    bucket[2] += 1

                    m_flags = [mt >= c for c in cutoffs] if mt >= cutoff_30 else None
                    c_flags = [ct >= c for c in cutoffs] if ct >= cutoff_30 else None
                    x_flags = [xt >= c for c in cutoffs] if xt >= cutoff_30 else None

                    for a in ancestors:
                        a["alloc"] += alloc
                        a["app"] += app
                        a["files"] += 1
                        a["mtime_max"] = max(a["mtime_max"], mt)
                        a["ctime_max"] = max(a["ctime_max"], ct)
                        a["atime_max"] = max(a["atime_max"], at)
                        a["age_alloc"][age_idx] += alloc
                        a["age_files"][age_idx] += 1
                        if m_flags:
                            for i in range(5):
                                if m_flags[i]:
                                    a["recent_m"][i] += alloc
                        if c_flags:
                            for i in range(5):
                                if c_flags[i]:
                                    a["recent_c"][i] += alloc
                        if x_flags:
                            for i in range(5):
                                if x_flags[i]:
                                    a["recent_x"][i] += alloc

                    for ap in active_arts:
                        artifact_ancestors[ap]["alloc"] += alloc
                        artifact_ancestors[ap]["files"] += 1

                    finfo = {
                        "path": epath, "name": ename, "kind": "file",
                        "alloc": alloc, "app": app, "sparse_delta": max(0, app - alloc),
                        "mtime": mt, "ctime": ct, "atime": at,
                        "uid": st.st_uid, "gid": st.st_gid, "owner": _owner_name(st.st_uid), "group": _group_name(st.st_gid),
                        "mode": stat.filemode(mode), "mode_octal": oct(stat.S_IMODE(mode)).replace("0o", "0"),
                        "nlink": st.st_nlink, "hidden": hidden, "ext": ext, "depth": depth,
                    }
                    if len(flat_files) < 4000:
                        flat_files.append(finfo)

                    push_heap(top_files_heap, 200, alloc, finfo)
                    if sparse_delta > 0:
                        push_heap(top_sparse_heap, 100, sparse_delta, finfo)
                    if m_flags:
                        push_heap(rec_m_heap, 200, alloc, finfo)
                    if c_flags:
                        push_heap(rec_c_heap, 200, alloc, finfo)
                    if x_flags:
                        push_heap(rec_x_heap, 200, alloc, finfo)

                    if cur_node is not None:
                        direct_candidates.append({
                            "name": ename, "path": epath, "is_dir": False, "kind": "file",
                            "alloc": alloc, "app": app, "sparse_delta": max(0, app - alloc),
                            "files": 1, "dirs": 0, "uid": st.st_uid, "gid": st.st_gid,
                            "owner": finfo["owner"], "group": finfo["group"],
                            "mode": finfo["mode"], "mode_octal": finfo["mode_octal"],
                            "nlink": st.st_nlink, "hidden": hidden,
                            "mtime_max": mt, "ctime_max": ct, "atime_max": at,
                            "recent_m": [alloc if m_flags and m_flags[i] else 0 for i in range(5)],
                            "recent_c": [alloc if c_flags and c_flags[i] else 0 for i in range(5)],
                            "recent_x": [alloc if x_flags and x_flags[i] else 0 for i in range(5)],
                            "children": [],
                        })

            if cur_node is not None and direct_candidates:
                direct_candidates.sort(key=lambda x: -x["alloc"])
                kept = direct_candidates[:45]
                tail = direct_candidates[45:]
                if tail:
                    kept.append({
                        "name": f"(+{len(tail)} other files)", "path": cur_dir, "is_dir": False,
                        "kind": "bucket", "is_bucket": True, "truncated": True, "truncated_count": len(tail),
                        "alloc": sum(x["alloc"] for x in tail), "app": sum(x["app"] for x in tail),
                        "sparse_delta": sum(max(0, x["app"] - x["alloc"]) for x in tail),
                        "files": len(tail), "dirs": 0, "mtime_max": 0.0, "ctime_max": 0.0,
                        "recent_m": [sum(x["recent_m"][i] for x in tail) for i in range(5)],
                        "recent_c": [sum(x["recent_c"][i] for x in tail) for i in range(5)],
                        "recent_x": [sum(x["recent_x"][i] for x in tail) for i in range(5)],
                        "children": [],
                    })
                cur_node["direct_files"] = kept

        if self._cancel_id != scan_id:
            return None

        signals: list[dict[str, Any]] = []
        for sdef in build_signal_definitions(self.cfg):
            spath = sdef["path"]
            if not os.path.exists(spath):
                continue
            rpath = os.path.realpath(spath)
            if rpath in node_index:
                nd = node_index[rpath]
                signals.append({
                    **sdef, "alloc": nd["alloc"], "app": nd["app"], "files": nd["files"],
                    "recent_7d": nd["recent_x"][2], "unreadable": 0, "hardlinks_saved": 0, "source": "config" if sdef["source"] == "config" else "scan",
                })
            else:
                q = quick_size(spath, cross_fs=cross_fs)
                if q and (q["alloc"] > 0 or q["unreadable"] > 0):
                    signals.append({**sdef, **q, "recent_7d": None})
        signals.sort(key=lambda x: -x["alloc"])

        artifacts = sorted([v for v in artifact_ancestors.values() if v["alloc"] >= 1024 * 1024], key=lambda x: -x["alloc"])[:40]
        extensions = sorted([{"ext": k, "alloc": v[0], "app": v[1], "files": v[2]} for k, v in ext_totals.items()], key=lambda x: -x["alloc"])[:50]
        mounts = get_real_mounts()
        elapsed = round(time.monotonic() - t0, 2)
        flat_files.sort(key=lambda x: -x["alloc"])

        payload: dict[str, Any] = {
            "api_version": "2.0",
            "backend": "python",
            "generated_at": time.time(),
            "root_path": root_path,
            "is_root_user": self.cfg.is_root_user,
            "cross_fs": cross_fs,
            "max_depth": max_depth,
            "elapsed_s": elapsed,
            "files_scanned": files_scanned,
            "dirs_scanned": dirs_scanned,
            "symlinks_scanned": symlinks_scanned,
            "broken_symlinks_count": broken_count,
            "empty_dirs_count": empty_count,
            "sparse_files_count": sparse_count,
            "sparse_apparent_extra": sparse_extra,
            "hidden_files_count": hidden_count,
            "hidden_alloc": hidden_alloc,
            "bytes_scanned": root_node["alloc"],
            "apparent_scanned": root_node["app"],
            "hardlinks_saved": hl_saved,
            "unreadable_count": unreadable_count,
            "unreadable_samples": unreadable_samples,
            "mounts": mounts,
            "root_mount": get_mount_for_path(root_path, mounts),
            "tree": _prune_node(root_node, 60),
            "top_files": [x[2] for x in sorted(top_files_heap, key=lambda x: -x[0])],
            "top_sparse_files": [x[2] for x in sorted(top_sparse_heap, key=lambda x: -x[0])],
            "recent_files": {
                "m": [x[2] for x in sorted(rec_m_heap, key=lambda x: -x[0])],
                "c": [x[2] for x in sorted(rec_c_heap, key=lambda x: -x[0])],
                "x": [x[2] for x in sorted(rec_x_heap, key=lambda x: -x[0])],
            },
            "recent_dirs": _extract_recent_dirs(root_node),
            "age_buckets": age_buckets,
            "signals": signals,
            "artifacts": artifacts,
            "extensions": extensions,
            "deleted_open": probe_deleted_open_files(),
            "broken_symlinks": broken_symlinks,
            "empty_dirs": empty_dirs,
            "top_dirs_map": _extract_top_dirs(root_node, 0, 2),
            "windows_days": list(WINDOWS_DAYS),
            "host": discover_host(self.cfg),
            "redaction_active": False,
            "redaction_rules_count": 0,
        }

        with self.lock:
            if self._cancel_id != scan_id:
                return None
            self.data = payload
            self.flat_files = flat_files
            self.progress.update({
                "running": False, "done": True, "cancelled": False, "phase": "complete",
                "files_scanned": files_scanned, "dirs_scanned": dirs_scanned,
                "bytes_scanned": root_node["alloc"], "elapsed_s": elapsed,
            })
        return payload


def live_list_dir(target: str, cross_fs: bool = False, limit: int = 500) -> dict[str, Any]:
    resolved = os.path.realpath(target)
    if not os.path.isdir(resolved):
        return {"error": f"Not a directory: {target}"}
    now = time.time()
    cutoffs = tuple(now - s for s in WINDOWS_SECS)
    children: list[dict[str, Any]] = []
    tot_alloc = tot_app = tot_files = tot_dirs = 0
    try:
        with os.scandir(resolved) as it:
            for entry in it:
                try:
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                if stat.S_ISLNK(st.st_mode):
                    continue
                if stat.S_ISDIR(st.st_mode):
                    if is_virtual_path(entry.path):
                        continue
                    q = quick_size(entry.path, cross_fs=cross_fs)
                    if not q:
                        continue
                    children.append({
                        "name": entry.name, "path": entry.path, "is_dir": True, "kind": "dir",
                        "alloc": q["alloc"], "app": q["app"], "sparse_delta": max(0, q["app"] - q["alloc"]),
                        "files": q["files"], "dirs": 0, "owner": _owner_name(st.st_uid), "group": _group_name(st.st_gid),
                        "mode": stat.filemode(st.st_mode), "mode_octal": oct(stat.S_IMODE(st.st_mode)).replace("0o", "0"),
                        "hidden": entry.name.startswith("."),
                        "mtime_max": st.st_mtime, "ctime_max": st.st_ctime, "atime_max": st.st_atime,
                        "recent_m": [0] * 5, "recent_c": [0] * 5, "recent_x": [0] * 5, "children": [],
                    })
                    tot_alloc += q["alloc"]
                    tot_app += q["app"]
                    tot_files += q["files"]
                    tot_dirs += 1
                elif stat.S_ISREG(st.st_mode):
                    a = alloc_bytes_of(st)
                    mt, ct = st.st_mtime, st.st_ctime
                    xt = mt if mt >= ct else ct
                    children.append({
                        "name": entry.name, "path": entry.path, "is_dir": False, "kind": "file",
                        "alloc": a, "app": st.st_size, "sparse_delta": max(0, st.st_size - a),
                        "files": 1, "dirs": 0, "owner": _owner_name(st.st_uid), "group": _group_name(st.st_gid),
                        "mode": stat.filemode(st.st_mode), "mode_octal": oct(stat.S_IMODE(st.st_mode)).replace("0o", "0"),
                        "nlink": st.st_nlink, "hidden": entry.name.startswith("."),
                        "mtime_max": mt, "ctime_max": ct, "atime_max": st.st_atime,
                        "recent_m": [a if mt >= c else 0 for c in cutoffs],
                        "recent_c": [a if ct >= c else 0 for c in cutoffs],
                        "recent_x": [a if xt >= c else 0 for c in cutoffs],
                        "children": [],
                    })
                    tot_alloc += a
                    tot_app += st.st_size
                    tot_files += 1
    except OSError as exc:
        return {"error": str(exc)}
    children.sort(key=lambda x: -x["alloc"])
    return {
        "name": os.path.basename(resolved) or resolved, "path": resolved, "is_dir": True, "kind": "dir", "live": True,
        "alloc": tot_alloc, "app": tot_app, "sparse_delta": max(0, tot_app - tot_alloc),
        "files": tot_files, "dirs": tot_dirs, "mtime_max": 0.0, "ctime_max": 0.0,
        "recent_m": [0] * 5, "recent_c": [0] * 5, "recent_x": [0] * 5,
        "children": children[:max(10, min(2000, limit))],
    }
