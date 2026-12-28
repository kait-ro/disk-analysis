#!/usr/bin/env python3
"""
disk_xray.py — Single-file Linux disk analyzer & local web dashboard.
Zero external dependencies (Python 3 stdlib only).

Usage:
  python3 disk_xray.py              # Scan ~ (opens browser on 127.0.0.1)
  sudo python3 disk_xray.py --root  # Scan / to catch /timeshift, /var, /usr/share/ollama
  python3 disk_xray.py --path /home # Scan a specific mount or folder
"""

import argparse
import heapq
import http.server
import json
import os
import pwd
import re
import shutil
import socketserver
import stat
import subprocess
import sys
import threading
import time
import urllib.parse
import webbrowser
from pathlib import Path

VIRTUAL_FS_TYPES = {
    "proc", "sysfs", "devtmpfs", "devpts", "tmpfs", "cgroup", "cgroup2",
    "squashfs", "overlay", "fuse.portal", "nsfs", "tracefs", "debugfs",
    "securityfs", "pstore", "bpf", "mqueue", "hugetlbfs", "configfs",
    "fusectl", "autofs", "rpc_pipefs", "efivarfs", "binfmt_misc",
    "ramfs", "fuse.gvfsd-fuse",
}

VIRTUAL_PREFIXES = ("/proc", "/sys", "/dev", "/run", "/snap")
WINDOWS_DAYS = (1, 3, 7, 14, 30)
WINDOWS_SECS = tuple(d * 86400 for d in WINDOWS_DAYS)
ARTIFACT_DIR_NAMES = {
    ".venv", "venv", "node_modules", "target", "__pycache__",
    ".git", ".conda", "voxy", "dist", "build",
}
SAFE_SNAP_RE = re.compile(r"^[A-Za-z0-9_.-]+\.json$")


def resolve_user_home():
    sudo_user = os.environ.get("SUDO_USER")
    if sudo_user:
        try:
            pw = pwd.getpwnam(sudo_user)
            return pw.pw_dir, pw.pw_uid, pw.pw_gid
        except KeyError:
            pass
    home = os.path.expanduser("~")
    return home, os.getuid(), os.getgid()


USER_HOME, REAL_UID, REAL_GID = resolve_user_home()
STATE_DIR = Path(USER_HOME) / ".local" / "share" / "disk_xray" / "snapshots"


def ensure_state_dir():
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    if os.geteuid() == 0 and os.environ.get("SUDO_USER"):
        try:
            os.chown(STATE_DIR.parent, REAL_UID, REAL_GID)
            os.chown(STATE_DIR, REAL_UID, REAL_GID)
        except OSError:
            pass


def alloc_bytes_of(st):
    blocks = getattr(st, "st_blocks", None)
    if blocks is not None:
        return blocks * 512
    return st.st_size


def is_virtual_path(path):
    for p in VIRTUAL_PREFIXES:
        if path == p or path.startswith(p + "/"):
            return True
    return False


def get_real_mounts():
    mounts = []
    seen_targets = set()
    try:
        with open("/proc/mounts", "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                parts = line.split()
                if len(parts) < 3:
                    continue
                dev, mnt, fstype = parts[0], parts[1], parts[2]
                mnt = mnt.replace("\\040", " ").replace("\\011", "\t")
                if fstype in VIRTUAL_FS_TYPES or is_virtual_path(mnt):
                    continue
                if mnt.startswith("/boot/efi") or mnt.startswith("/media/"):
                    pass
                if not dev.startswith("/dev/") and fstype not in ("btrfs", "zfs", "ext4", "xfs", "f2fs", "ntfs3", "vfat", "fuseblk"):
                    continue
                if mnt in seen_targets:
                    continue
                seen_targets.add(mnt)
                try:
                    sv = os.statvfs(mnt)
                    total = sv.f_blocks * sv.f_frsize
                    if total <= 0:
                        continue
                    free_all = sv.f_bfree * sv.f_frsize
                    avail = sv.f_bavail * sv.f_frsize
                    mounts.append({
                        "mount": mnt,
                        "device": dev,
                        "fstype": fstype,
                        "total": total,
                        "used": total - free_all,
                        "avail": avail,
                        "reserved": max(0, free_all - avail),
                    })
                except OSError:
                    continue
    except OSError:
        pass
    if not mounts:
        try:
            u = shutil.disk_usage("/")
            mounts.append({
                "mount": "/",
                "device": "root",
                "fstype": "unknown",
                "total": u.total,
                "used": u.used,
                "avail": u.free,
                "reserved": 0,
            })
        except OSError:
            pass
    mounts.sort(key=lambda m: (0 if m["mount"] == "/" else 1, -m["total"]))
    return mounts


def get_mount_for_path(path):
    path = os.path.realpath(path)
    best = None
    for m in get_real_mounts():
        mp = m["mount"]
        if path == mp or path.startswith(mp.rstrip("/") + "/") or mp == "/":
            if best is None or len(mp) > len(best["mount"]):
                best = m
    return best


def hotspot_definitions(home):
    return [
        # System / Linux Mint
        ("Timeshift Snapshots", "/timeshift", "System / Linux Mint", "sudo timeshift --list"),
        ("APT Package Cache", "/var/cache/apt/archives", "System / Linux Mint", "sudo apt clean"),
        ("Systemd Journal Logs", "/var/log/journal", "System / Linux Mint", "sudo journalctl --disk-usage && echo 'Clean: sudo journalctl --vacuum-time=7d'"),
        ("System Logs (/var/log)", "/var/log", "System / Linux Mint", "sudo du -sh /var/log/* | sort -hr | head -n 15"),
        ("System Flatpak", "/var/lib/flatpak", "System / Linux Mint", "flatpak list --app --columns=name,size && echo 'Unused: flatpak uninstall --unused'"),
        ("Docker Data", "/var/lib/docker", "System / Linux Mint", "sudo docker system df"),
        ("Snap Data", "/var/lib/snapd", "System / Linux Mint", "du -sh /var/lib/snapd/snaps/* 2>/dev/null | sort -hr"),
        ("Swapfile", "/swapfile", "System / Linux Mint", "swapon --show"),
        ("Temp (/tmp)", "/tmp", "System / Linux Mint", "du -sh /tmp/* 2>/dev/null | sort -hr | head -n 15"),
        # AI / ML & Caches
        ("Ollama System Models", "/usr/share/ollama/.ollama/models", "AI / ML & Caches", "ollama list"),
        ("Ollama User Models", f"{home}/.ollama/models", "AI / ML & Caches", "ollama list"),
        ("uv Wheel Cache", f"{home}/.cache/uv", "AI / ML & Caches", "uv cache dir && du -sh ~/.cache/uv/* 2>/dev/null | sort -hr"),
        ("uv Python Installs", f"{home}/.local/share/uv", "AI / ML & Caches", "du -sh ~/.local/share/uv/* 2>/dev/null | sort -hr"),
        ("pip Cache", f"{home}/.cache/pip", "AI / ML & Caches", "du -sh ~/.cache/pip && echo 'Clean: pip cache purge'"),
        ("HuggingFace Cache", f"{home}/.cache/huggingface", "AI / ML & Caches", "du -sh ~/.cache/huggingface/hub/* 2>/dev/null | sort -hr"),
        ("PyTorch Hub Cache", f"{home}/.cache/torch", "AI / ML & Caches", "du -sh ~/.cache/torch/* 2>/dev/null | sort -hr"),
        ("whisper.cpp", f"{home}/whisper.cpp", "AI / ML & Caches", "ls -lh ~/whisper.cpp/models 2>/dev/null"),
        ("whisper.cpp (Projects)", f"{home}/Projects/whisper.cpp", "AI / ML & Caches", "ls -lh ~/Projects/whisper.cpp/models 2>/dev/null"),
        ("LocalAI (ket)", f"{home}/Projects/LocalAI", "AI / ML & Caches", "du -sh ~/Projects/LocalAI/* 2>/dev/null | sort -hr"),
        ("Conda (.conda)", f"{home}/.conda", "AI / ML & Caches", "conda env list"),
        ("Miniconda", f"{home}/miniconda3", "AI / ML & Caches", "du -sh ~/miniconda3/envs/* 2>/dev/null | sort -hr"),
        # Dev Toolchains
        ("Cargo Cache", f"{home}/.cargo", "Dev Toolchains", "du -sh ~/.cargo/* 2>/dev/null | sort -hr"),
        ("Rustup Toolchains", f"{home}/.rustup", "Dev Toolchains", "rustup toolchain list"),
        ("npm Cache", f"{home}/.npm", "Dev Toolchains", "du -sh ~/.npm/* 2>/dev/null | sort -hr"),
        ("pnpm Store", f"{home}/.local/share/pnpm", "Dev Toolchains", "pnpm store status"),
        ("OpenCode Data", f"{home}/.local/share/opencode", "Dev Toolchains", "du -sh ~/.local/share/opencode/* 2>/dev/null | sort -hr"),
        ("OpenCode Cache", f"{home}/.cache/opencode", "Dev Toolchains", "du -sh ~/.cache/opencode/* 2>/dev/null | sort -hr"),
        ("Playwright Browsers", f"{home}/.cache/ms-playwright", "Dev Toolchains", "du -sh ~/.cache/ms-playwright/* 2>/dev/null | sort -hr"),
        # Games & Media
        ("Steam (.local/share)", f"{home}/.local/share/Steam", "Games & Media", "du -sh ~/.local/share/Steam/steamapps/common/* 2>/dev/null | sort -hr"),
        ("Steam (~/.steam)", f"{home}/.steam", "Games & Media", "find ~/.steam -maxdepth 2 -ls 2>/dev/null"),
        ("Steam (Flatpak)", f"{home}/.var/app/com.valvesoftware.Steam", "Games & Media", "du -sh ~/.var/app/com.valvesoftware.Steam/* 2>/dev/null | sort -hr"),
        ("Minecraft (~/.minecraft)", f"{home}/.minecraft", "Games & Media", "du -sh ~/.minecraft/* 2>/dev/null | sort -hr"),
        ("PrismLauncher", f"{home}/.local/share/PrismLauncher", "Games & Media", "du -sh ~/.local/share/PrismLauncher/instances/* 2>/dev/null | sort -hr"),
        ("PrismLauncher (Flatpak)", f"{home}/.var/app/org.prismlauncher.PrismLauncher", "Games & Media", "du -sh ~/.var/app/org.prismlauncher.PrismLauncher/* 2>/dev/null | sort -hr"),
        ("ModrinthApp", f"{home}/.local/share/ModrinthApp", "Games & Media", "du -sh ~/.local/share/ModrinthApp/* 2>/dev/null | sort -hr"),
        ("Factorio", f"{home}/.factorio", "Games & Media", "du -sh ~/.factorio/* 2>/dev/null | sort -hr"),
        ("Mindustry", f"{home}/.local/share/Mindustry", "Games & Media", "du -sh ~/.local/share/Mindustry/* 2>/dev/null | sort -hr"),
        # Desktop / User
        ("User Flatpak", f"{home}/.local/share/flatpak", "Desktop / User", "flatpak list --user --columns=name,size"),
        ("Trash Bin", f"{home}/.local/share/Trash", "Desktop / User", "du -sh ~/.local/share/Trash/files/* 2>/dev/null | sort -hr | head -n 15"),
        ("Firefox Cache", f"{home}/.cache/mozilla", "Desktop / User", "du -sh ~/.cache/mozilla/firefox/* 2>/dev/null | sort -hr"),
        ("Firefox Profiles", f"{home}/.mozilla", "Desktop / User", "du -sh ~/.mozilla/firefox/* 2>/dev/null | sort -hr"),
        ("All User Caches (~/.cache)", f"{home}/.cache", "Desktop / User", "du -sh ~/.cache/* 2>/dev/null | sort -hr | head -n 20"),
        ("Downloads", f"{home}/Downloads", "Desktop / User", "ls -lhS ~/Downloads | head -n 20"),
        ("Documents (Vault / PDFs)", f"{home}/Documents", "Desktop / User", "du -sh ~/Documents/* 2>/dev/null | sort -hr"),
        ("Projects", f"{home}/Projects", "Desktop / User", "du -sh ~/Projects/* 2>/dev/null | sort -hr | head -n 20"),
    ]


def quick_size(target, cross_fs=False):
    """Fast local allocated-size probe with hardlink dedup."""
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
            "is_file": True,
        }
    if not stat.S_ISDIR(st0.st_mode):
        return None

    root_dev = st0.st_dev
    seen_inodes = set()
    alloc = 0
    app = 0
    files = 0
    unreadable = 0
    hl_saved = 0
    stack = [target]
    while stack:
        d = stack.pop()
        try:
            with os.scandir(d) as it:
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
        except PermissionError:
            unreadable += 1
        except OSError:
            unreadable += 1
    return {
        "alloc": alloc,
        "app": app,
        "files": files,
        "unreadable": unreadable,
        "hardlinks_saved": hl_saved,
        "is_file": False,
    }


def probe_ollama_models():
    if not shutil.which("ollama"):
        return []
    try:
        res = subprocess.run(
            ["ollama", "list"],
            capture_output=True, text=True, timeout=4, check=False,
        )
        if res.returncode != 0 or not res.stdout.strip():
            return []
        lines = res.stdout.strip().splitlines()
        models = []
        for line in lines[1:]:
            parts = re.split(r"\s{2,}", line.strip())
            if len(parts) >= 3:
                models.append({
                    "name": parts[0],
                    "id": parts[1],
                    "size": parts[2],
                    "modified": parts[3] if len(parts) > 3 else "",
                })
        return models
    except Exception:
        return []


def probe_deleted_open_files():
    if not shutil.which("lsof"):
        return []
    try:
        res = subprocess.run(
            ["lsof", "-nP", "+L1"],
            capture_output=True, text=True, timeout=5, check=False,
        )
        lines = res.stdout.strip().splitlines()
        if len(lines) <= 1:
            return []
        seen = {}
        for line in lines[1:]:
            parts = line.split(None, 9)
            if len(parts) < 10:
                continue
            cmd, pid, user, size_str, name = parts[0], parts[1], parts[2], parts[6], parts[9]
            if not size_str.isdigit():
                continue
            sz = int(size_str)
            if sz < 5 * 1024 * 1024:  # >= 5 MiB only
                continue
            key = (pid, name)
            if key not in seen or sz > seen[key]["size"]:
                seen[key] = {
                    "cmd": cmd,
                    "pid": pid,
                    "user": user,
                    "size": sz,
                    "name": name,
                }
        out = sorted(seen.values(), key=lambda x: -x["size"])
        return out[:25]
    except Exception:
        return []


def make_node(name, path, is_dir=True):
    return {
        "name": name,
        "path": path,
        "is_dir": is_dir,
        "alloc": 0,
        "app": 0,
        "files": 0,
        "dirs": 0,
        "mtime_max": 0.0,
        "ctime_max": 0.0,
        "recent_m": [0, 0, 0, 0, 0],
        "recent_c": [0, 0, 0, 0, 0],
        "recent_x": [0, 0, 0, 0, 0],
        "children": {},
        "direct_files": [],
    }


def prune_node_for_json(node, max_children=60):
    out_children = []
    other_alloc = 0
    other_app = 0
    other_files = 0
    other_rm = [0, 0, 0, 0, 0]
    other_rc = [0, 0, 0, 0, 0]
    other_rx = [0, 0, 0, 0, 0]

    # Combine subdirectories + kept direct files
    dir_items = list(node["children"].values())
    file_items = node["direct_files"]
    all_items = dir_items + file_items
    all_items.sort(key=lambda x: -x["alloc"])

    for idx, ch in enumerate(all_items):
        if idx < max_children:
            if ch["is_dir"]:
                out_children.append(prune_node_for_json(ch, max_children))
            else:
                out_children.append(ch)
        else:
            other_alloc += ch["alloc"]
            other_app += ch["app"]
            other_files += ch["files"] if ch["is_dir"] else 1
            for i in range(5):
                other_rm[i] += ch["recent_m"][i]
                other_rc[i] += ch["recent_c"][i]
                other_rx[i] += ch["recent_x"][i]

    if other_alloc > 0 or other_files > 0:
        out_children.append({
            "name": f"(other {other_files} items)",
            "path": node["path"],
            "is_dir": False,
            "is_bucket": True,
            "alloc": other_alloc,
            "app": other_app,
            "files": other_files,
            "dirs": 0,
            "mtime_max": 0.0,
            "ctime_max": 0.0,
            "recent_m": other_rm,
            "recent_c": other_rc,
            "recent_x": other_rx,
            "children": [],
        })

    return {
        "name": node["name"],
        "path": node["path"],
        "is_dir": True,
        "alloc": node["alloc"],
        "app": node["app"],
        "files": node["files"],
        "dirs": node["dirs"],
        "mtime_max": node["mtime_max"],
        "ctime_max": node["ctime_max"],
        "recent_m": node["recent_m"],
        "recent_c": node["recent_c"],
        "recent_x": node["recent_x"],
        "children": out_children,
    }


def extract_top_dirs(node, depth=0, max_depth=2, out=None):
    if out is None:
        out = {}
    if not node["is_dir"]:
        return out
    out[node["path"]] = node["alloc"]
    if depth < max_depth:
        for ch in node["children"].values():
            extract_top_dirs(ch, depth + 1, max_depth, out)
    return out


def extract_recent_dir_lists(node):
    """Flatten kept dirs and flag non-redundant leaf-most growing dirs."""
    flat = []

    def walk(n, depth):
        if not n["is_dir"]:
            return
        max_child_m = [0] * 5
        max_child_c = [0] * 5
        max_child_x = [0] * 5
        for ch in n["children"].values():
            for i in range(5):
                if ch["recent_m"][i] > max_child_m[i]:
                    max_child_m[i] = ch["recent_m"][i]
                if ch["recent_c"][i] > max_child_c[i]:
                    max_child_c[i] = ch["recent_c"][i]
                if ch["recent_x"][i] > max_child_x[i]:
                    max_child_x[i] = ch["recent_x"][i]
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
            "leaf_m": [n["recent_m"][i] > 0 and max_child_m[i] < 0.90 * n["recent_m"][i] for i in range(5)],
            "leaf_c": [n["recent_c"][i] > 0 and max_child_c[i] < 0.90 * n["recent_c"][i] for i in range(5)],
            "leaf_x": [n["recent_x"][i] > 0 and max_child_x[i] < 0.90 * n["recent_x"][i] for i in range(5)],
        })

    walk(node, 0)
    return flat


class ScannerState:
    def __init__(self, initial_path, max_depth=5, cross_fs=False):
        self.lock = threading.Lock()
        self.progress = {
            "running": False,
            "done": False,
            "phase": "idle",
            "root_path": initial_path,
            "files_scanned": 0,
            "dirs_scanned": 0,
            "bytes_scanned": 0,
            "current_path": "",
            "elapsed_s": 0.0,
            "error": None,
            "scan_id": 0,
        }
        self.data = None
        self.node_index = {}
        self.max_depth = max_depth
        self.cross_fs = cross_fs
        self._cancel_id = 0

    def start_scan(self, path, max_depth=None, cross_fs=None):
        path = os.path.realpath(path)
        if not os.path.isdir(path):
            with self.lock:
                self.progress["error"] = f"Not a directory: {path}"
                self.progress["running"] = False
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
                "phase": "walking filesystem",
                "root_path": path,
                "files_scanned": 0,
                "dirs_scanned": 0,
                "bytes_scanned": 0,
                "current_path": path,
                "elapsed_s": 0.0,
                "error": None,
                "scan_id": scan_id,
            }
        t = threading.Thread(
            target=self._run_scan,
            args=(scan_id, path, self.max_depth, self.cross_fs),
            daemon=True,
        )
        t.start()

    def _run_scan(self, scan_id, root_path, max_depth, cross_fs):
        t0 = time.monotonic()
        now = time.time()
        cutoffs = tuple(now - s for s in WINDOWS_SECS)
        cutoff_30 = cutoffs[-1]

        try:
            root_st = os.stat(root_path)
        except OSError as e:
            with self.lock:
                if self._cancel_id == scan_id:
                    self.progress["running"] = False
                    self.progress["error"] = str(e)
            return

        root_dev = root_st.st_dev
        root_name = root_path if root_path == "/" else os.path.basename(root_path) or root_path
        root_node = make_node(root_name, root_path, True)
        node_index = {root_path: root_node}

        seen_inodes = set()
        hl_saved = 0
        unreadable_count = 0
        unreadable_samples = []
        ext_totals = {}

        # Min-heaps: (size, seq, dict)
        seq = 0
        top_files_heap = []
        rec_m_heap = []
        rec_c_heap = []
        rec_x_heap = []

        # Artifact tracker: dir_path -> {"name", "path", "alloc", "files"}
        artifact_ancestors = {}
        artifact_sizes = {}

        files_scanned = 0
        dirs_scanned = 0
        bytes_scanned = 0
        last_update = t0

        def push_heap(heap, limit, size, item):
            nonlocal seq
            if size <= 0:
                return
            if len(heap) < limit:
                seq += 1
                heapq.heappush(heap, (size, seq, item))
            elif size > heap[0][0]:
                seq += 1
                heapq.heapreplace(heap, (size, seq, item))

        # Stack items: (dir_path, depth, ancestors_tuple, active_artifacts_tuple)
        stack = [(root_path, 0, (root_node,), ())]

        while stack:
            if self._cancel_id != scan_id:
                return
            cur_dir, depth, ancestors, active_arts = stack.pop()
            dirs_scanned += 1
            for a in ancestors:
                a["dirs"] += 1

            now_m = time.monotonic()
            if now_m - last_update > 0.25:
                with self.lock:
                    if self._cancel_id != scan_id:
                        return
                    self.progress["files_scanned"] = files_scanned
                    self.progress["dirs_scanned"] = dirs_scanned
                    self.progress["bytes_scanned"] = bytes_scanned
                    self.progress["current_path"] = cur_dir
                    self.progress["elapsed_s"] = round(now_m - t0, 2)
                last_update = now_m

            try:
                it = os.scandir(cur_dir)
            except OSError:
                unreadable_count += 1
                if len(unreadable_samples) < 40:
                    unreadable_samples.append(cur_dir)
                continue

            cur_node = ancestors[-1] if depth <= max_depth else None
            direct_file_candidates = []

            with it:
                for entry in it:
                    try:
                        st = entry.stat(follow_symlinks=False)
                    except OSError:
                        unreadable_count += 1
                        if len(unreadable_samples) < 40:
                            unreadable_samples.append(entry.path)
                        continue

                    mode = st.st_mode
                    if stat.S_ISLNK(mode):
                        continue

                    epath = entry.path
                    if stat.S_ISDIR(mode):
                        if is_virtual_path(epath):
                            continue
                        if not cross_fs and st.st_dev != root_dev:
                            continue
                        if depth < max_depth:
                            child = make_node(entry.name, epath, True)
                            cur_node["children"][epath] = child
                            node_index[epath] = child
                            next_anc = ancestors + (child,)
                        else:
                            next_anc = ancestors

                        # Track known heavy artifact folders (only outermost match per type)
                        lname = entry.name.lower()
                        next_arts = active_arts
                        if lname in ARTIFACT_DIR_NAMES and not any(
                            artifact_ancestors[ap]["name"].lower() == lname for ap in active_arts
                        ):
                            artifact_ancestors[epath] = {
                                "name": entry.name,
                                "path": epath,
                                "alloc": 0,
                                "files": 0,
                            }
                            next_arts = active_arts + (epath,)
                        stack.append((epath, depth + 1, next_anc, next_arts))
                    elif stat.S_ISREG(mode):
                        alloc = alloc_bytes_of(st)
                        if st.st_nlink > 1:
                            key = (st.st_dev, st.st_ino)
                            if key in seen_inodes:
                                hl_saved += alloc
                                continue
                            seen_inodes.add(key)

                        app = st.st_size
                        mt = st.st_mtime
                        ct = st.st_ctime
                        xt = mt if mt >= ct else ct

                        files_scanned += 1
                        bytes_scanned += alloc

                        # Extension bucket
                        dot_idx = entry.name.rfind(".")
                        if 0 < dot_idx < len(entry.name) - 1:
                            ext = entry.name[dot_idx:].lower()
                            if len(ext) > 12:
                                ext = "<other>"
                        else:
                            ext = "<no ext>"
                        prev = ext_totals.get(ext)
                        if prev is None:
                            ext_totals[ext] = [alloc, 1]
                        else:
                            prev[0] += alloc
                            prev[1] += 1

                        # Propagate to ancestors
                        m_flags = [mt >= c for c in cutoffs] if mt >= cutoff_30 else None
                        c_flags = [ct >= c for c in cutoffs] if ct >= cutoff_30 else None
                        x_flags = [xt >= c for c in cutoffs] if xt >= cutoff_30 else None

                        for a in ancestors:
                            a["alloc"] += alloc
                            a["app"] += app
                            a["files"] += 1
                            if mt > a["mtime_max"]:
                                a["mtime_max"] = mt
                            if ct > a["ctime_max"]:
                                a["ctime_max"] = ct
                            if m_flags:
                                rm = a["recent_m"]
                                for i in range(5):
                                    if m_flags[i]:
                                        rm[i] += alloc
                            if c_flags:
                                rc = a["recent_c"]
                                for i in range(5):
                                    if c_flags[i]:
                                        rc[i] += alloc
                            if x_flags:
                                rx = a["recent_x"]
                                for i in range(5):
                                    if x_flags[i]:
                                        rx[i] += alloc

                        # Artifact tracking
                        for ap in active_arts:
                            info = artifact_ancestors[ap]
                            info["alloc"] += alloc
                            info["files"] += 1

                        # Keep direct file entries for kept tree nodes
                        if cur_node is not None:
                            direct_file_candidates.append((alloc, entry.name, epath, app, mt, ct, m_flags, c_flags, x_flags))

                        # Global heaps
                        finfo = None
                        if len(top_files_heap) < 150 or alloc > top_files_heap[0][0]:
                            finfo = {"path": epath, "name": entry.name, "alloc": alloc, "app": app, "mtime": mt, "ctime": ct}
                            push_heap(top_files_heap, 150, alloc, finfo)
                        if m_flags and (len(rec_m_heap) < 200 or alloc > rec_m_heap[0][0]):
                            if finfo is None:
                                finfo = {"path": epath, "name": entry.name, "alloc": alloc, "app": app, "mtime": mt, "ctime": ct}
                            push_heap(rec_m_heap, 200, alloc, finfo)
                        if c_flags and (len(rec_c_heap) < 200 or alloc > rec_c_heap[0][0]):
                            if finfo is None:
                                finfo = {"path": epath, "name": entry.name, "alloc": alloc, "app": app, "mtime": mt, "ctime": ct}
                            push_heap(rec_c_heap, 200, alloc, finfo)
                        if x_flags and (len(rec_x_heap) < 200 or alloc > rec_x_heap[0][0]):
                            if finfo is None:
                                finfo = {"path": epath, "name": entry.name, "alloc": alloc, "app": app, "mtime": mt, "ctime": ct}
                            push_heap(rec_x_heap, 200, alloc, finfo)

            if cur_node is not None and direct_file_candidates:
                direct_file_candidates.sort(key=lambda x: -x[0])
                kept = []
                tail_alloc = tail_app = tail_cnt = 0
                tail_rm = [0, 0, 0, 0, 0]
                tail_rc = [0, 0, 0, 0, 0]
                tail_rx = [0, 0, 0, 0, 0]
                for idx, item in enumerate(direct_file_candidates):
                    alloc, name, epath, app, mt, ct, mf, cf, xf = item
                    if idx < 40:
                        kept.append({
                            "name": name,
                            "path": epath,
                            "is_dir": False,
                            "alloc": alloc,
                            "app": app,
                            "files": 1,
                            "dirs": 0,
                            "mtime_max": mt,
                            "ctime_max": ct,
                            "recent_m": [alloc if mf and mf[i] else 0 for i in range(5)],
                            "recent_c": [alloc if cf and cf[i] else 0 for i in range(5)],
                            "recent_x": [alloc if xf and xf[i] else 0 for i in range(5)],
                            "children": [],
                        })
                    else:
                        tail_alloc += alloc
                        tail_app += app
                        tail_cnt += 1
                        if mf:
                            for i in range(5):
                                if mf[i]:
                                    tail_rm[i] += alloc
                        if cf:
                            for i in range(5):
                                if cf[i]:
                                    tail_rc[i] += alloc
                        if xf:
                            for i in range(5):
                                if xf[i]:
                                    tail_rx[i] += alloc
                if tail_cnt > 0:
                    kept.append({
                        "name": f"(other {tail_cnt} files here)",
                        "path": cur_dir,
                        "is_dir": False,
                        "is_bucket": True,
                        "alloc": tail_alloc,
                        "app": tail_app,
                        "files": tail_cnt,
                        "dirs": 0,
                        "mtime_max": 0.0,
                        "ctime_max": 0.0,
                        "recent_m": tail_rm,
                        "recent_c": tail_rc,
                        "recent_x": tail_rx,
                        "children": [],
                    })
                cur_node["direct_files"] = kept

        if self._cancel_id != scan_id:
            return

        # Phase 2: hotspots & diagnostics
        with self.lock:
            self.progress["phase"] = "probing hotspots & diagnostics"
            self.progress["files_scanned"] = files_scanned
            self.progress["dirs_scanned"] = dirs_scanned
            self.progress["bytes_scanned"] = bytes_scanned
            self.progress["elapsed_s"] = round(time.monotonic() - t0, 2)

        hotspots = []
        for label, hpath, cat, cmd in hotspot_definitions(USER_HOME):
            if not os.path.exists(hpath):
                continue
            rpath = os.path.realpath(hpath)
            if rpath in node_index:
                nd = node_index[rpath]
                hotspots.append({
                    "label": label,
                    "path": hpath,
                    "category": cat,
                    "alloc": nd["alloc"],
                    "app": nd["app"],
                    "files": nd["files"],
                    "recent_7d": nd["recent_x"][2],
                    "unreadable": 0,
                    "hardlinks_saved": 0,
                    "cmd": cmd,
                    "source": "scan",
                })
            else:
                q = quick_size(hpath, cross_fs=cross_fs)
                if q is not None and (q["alloc"] > 0 or q["unreadable"] > 0):
                    hotspots.append({
                        "label": label,
                        "path": hpath,
                        "category": cat,
                        "alloc": q["alloc"],
                        "app": q["app"],
                        "files": q["files"],
                        "recent_7d": None,
                        "unreadable": q["unreadable"],
                        "hardlinks_saved": q["hardlinks_saved"],
                        "cmd": cmd,
                        "source": "probe",
                    })
        hotspots.sort(key=lambda h: -h["alloc"])

        artifacts = sorted(
            [v for v in artifact_ancestors.values() if v["alloc"] >= 50 * 1024 * 1024],
            key=lambda x: -x["alloc"],
        )[:25]

        ext_list = sorted(
            [{"ext": k, "alloc": v[0], "files": v[1]} for k, v in ext_totals.items()],
            key=lambda x: -x["alloc"],
        )[:40]

        ollama_models = probe_ollama_models()
        deleted_open = probe_deleted_open_files()
        mounts = get_real_mounts()
        root_mount = get_mount_for_path(root_path)
        top_dirs_map = extract_top_dirs(root_node, 0, 2)
        recent_dirs = extract_recent_dir_lists(root_node)

        elapsed = round(time.monotonic() - t0, 2)
        tree_json = prune_node_for_json(root_node, max_children=60)

        payload = {
            "generated_at": time.time(),
            "root_path": root_path,
            "is_root_user": os.geteuid() == 0,
            "cross_fs": cross_fs,
            "max_depth": max_depth,
            "elapsed_s": elapsed,
            "files_scanned": files_scanned,
            "dirs_scanned": dirs_scanned,
            "bytes_scanned": root_node["alloc"],
            "apparent_scanned": root_node["app"],
            "hardlinks_saved": hl_saved,
            "unreadable_count": unreadable_count,
            "unreadable_samples": unreadable_samples,
            "mounts": mounts,
            "root_mount": root_mount,
            "tree": tree_json,
            "top_files": [x[2] for x in sorted(top_files_heap, key=lambda x: -x[0])],
            "recent_files": {
                "m": [x[2] for x in sorted(rec_m_heap, key=lambda x: -x[0])],
                "c": [x[2] for x in sorted(rec_c_heap, key=lambda x: -x[0])],
                "x": [x[2] for x in sorted(rec_x_heap, key=lambda x: -x[0])],
            },
            "recent_dirs": recent_dirs,
            "hotspots": hotspots,
            "artifacts": artifacts,
            "extensions": ext_list,
            "ollama_models": ollama_models,
            "deleted_open": deleted_open,
            "top_dirs_map": top_dirs_map,
            "windows_days": list(WINDOWS_DAYS),
        }

        with self.lock:
            if self._cancel_id != scan_id:
                return
            self.data = payload
            self.node_index = node_index
            self.progress["running"] = False
            self.progress["done"] = True
            self.progress["phase"] = "complete"
            self.progress["files_scanned"] = files_scanned
            self.progress["dirs_scanned"] = dirs_scanned
            self.progress["bytes_scanned"] = root_node["alloc"]
            self.progress["elapsed_s"] = elapsed


def live_list_dir(target, cross_fs=False):
    """On-demand drill-down for folders deeper than max_depth."""
    if not os.path.isdir(target):
        return {"error": f"Not a directory: {target}"}
    now = time.time()
    cutoffs = tuple(now - s for s in WINDOWS_SECS)
    children = []
    tot_alloc = tot_app = tot_files = tot_dirs = 0
    try:
        with os.scandir(target) as it:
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
                    if q is None:
                        continue
                    children.append({
                        "name": entry.name,
                        "path": entry.path,
                        "is_dir": True,
                        "alloc": q["alloc"],
                        "app": q["app"],
                        "files": q["files"],
                        "dirs": 0,
                        "mtime_max": st.st_mtime,
                        "ctime_max": st.st_ctime,
                        "recent_m": [0, 0, 0, 0, 0],
                        "recent_c": [0, 0, 0, 0, 0],
                        "recent_x": [0, 0, 0, 0, 0],
                        "children": [],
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
                        "name": entry.name,
                        "path": entry.path,
                        "is_dir": False,
                        "alloc": a,
                        "app": st.st_size,
                        "files": 1,
                        "dirs": 0,
                        "mtime_max": mt,
                        "ctime_max": ct,
                        "recent_m": [a if mt >= c else 0 for c in cutoffs],
                        "recent_c": [a if ct >= c else 0 for c in cutoffs],
                        "recent_x": [a if xt >= c else 0 for c in cutoffs],
                        "children": [],
                    })
                    tot_alloc += a
                    tot_app += st.st_size
                    tot_files += 1
    except OSError as e:
        return {"error": str(e)}

    children.sort(key=lambda x: -x["alloc"])
    return {
        "name": os.path.basename(target) or target,
        "path": target,
        "is_dir": True,
        "live": True,
        "alloc": tot_alloc,
        "app": tot_app,
        "files": tot_files,
        "dirs": tot_dirs,
        "mtime_max": 0.0,
        "ctime_max": 0.0,
        "recent_m": [0, 0, 0, 0, 0],
        "recent_c": [0, 0, 0, 0, 0],
        "recent_x": [0, 0, 0, 0, 0],
        "children": children[:120],
    }


def save_snapshot_file(data, label=""):
    ensure_state_dir()
    ts = time.strftime("%Y%m%d-%H%M%S", time.localtime(data["generated_at"]))
    slug = re.sub(r"[^A-Za-z0-9_-]+", "-", label.strip())[:32].strip("-")
    fname = f"snap-{ts}-{slug}.json" if slug else f"snap-{ts}.json"
    out_path = STATE_DIR / fname
    snap = {
        "id": fname,
        "label": label.strip() or f"Snapshot {ts}",
        "generated_at": data["generated_at"],
        "root_path": data["root_path"],
        "bytes_scanned": data["bytes_scanned"],
        "files_scanned": data["files_scanned"],
        "root_mount": data["root_mount"],
        "top_dirs_map": data["top_dirs_map"],
        "hotspots": {h["path"]: h["alloc"] for h in data["hotspots"]},
        "hotspot_labels": {h["path"]: h["label"] for h in data["hotspots"]},
    }
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(snap, f)
    if os.geteuid() == 0 and os.environ.get("SUDO_USER"):
        try:
            os.chown(out_path, REAL_UID, REAL_GID)
        except OSError:
            pass
    return snap


def list_snapshots():
    ensure_state_dir()
    items = []
    for p in sorted(STATE_DIR.glob("*.json"), reverse=True):
        if not SAFE_SNAP_RE.match(p.name):
            continue
        try:
            with open(p, "r", encoding="utf-8") as f:
                s = json.load(f)
            items.append({
                "id": p.name,
                "label": s.get("label", p.name),
                "generated_at": s.get("generated_at", 0),
                "root_path": s.get("root_path", ""),
                "bytes_scanned": s.get("bytes_scanned", 0),
                "used": (s.get("root_mount") or {}).get("used"),
                "avail": (s.get("root_mount") or {}).get("avail"),
            })
        except Exception:
            continue
    return items


def load_snapshot(snap_id, current_data):
    if snap_id == "__current__":
        if not current_data:
            return None
        return {
            "id": "__current__",
            "label": "Current Scan",
            "generated_at": current_data["generated_at"],
            "root_path": current_data["root_path"],
            "bytes_scanned": current_data["bytes_scanned"],
            "root_mount": current_data["root_mount"],
            "top_dirs_map": current_data["top_dirs_map"],
            "hotspots": {h["path"]: h["alloc"] for h in current_data["hotspots"]},
            "hotspot_labels": {h["path"]: h["label"] for h in current_data["hotspots"]},
        }
    if not SAFE_SNAP_RE.match(snap_id):
        return None
    p = STATE_DIR / snap_id
    if not p.is_file():
        return None
    with open(p, "r", encoding="utf-8") as f:
        return json.load(f)


def compute_diff(snap_a, snap_b):
    dirs_a = snap_a.get("top_dirs_map", {})
    dirs_b = snap_b.get("top_dirs_map", {})
    dir_rows = []
    for k in set(dirs_a) | set(dirs_b):
        va = dirs_a.get(k, 0)
        vb = dirs_b.get(k, 0)
        d = vb - va
        if d != 0:
            dir_rows.append({"path": k, "a": va, "b": vb, "delta": d})
    dir_rows.sort(key=lambda r: -abs(r["delta"]))

    hs_a = snap_a.get("hotspots", {})
    hs_b = snap_b.get("hotspots", {})
    labels = {}
    labels.update(snap_a.get("hotspot_labels", {}))
    labels.update(snap_b.get("hotspot_labels", {}))
    hs_rows = []
    for k in set(hs_a) | set(hs_b):
        va = hs_a.get(k, 0)
        vb = hs_b.get(k, 0)
        d = vb - va
        if d != 0 or vb > 0:
            hs_rows.append({"label": labels.get(k, k), "path": k, "a": va, "b": vb, "delta": d})
    hs_rows.sort(key=lambda r: (-abs(r["delta"]), -r["b"]))

    ma = snap_a.get("root_mount") or {}
    mb = snap_b.get("root_mount") or {}
    return {
        "a_meta": {"label": snap_a.get("label"), "generated_at": snap_a.get("generated_at"), "used": ma.get("used"), "bytes_scanned": snap_a.get("bytes_scanned")},
        "b_meta": {"label": snap_b.get("label"), "generated_at": snap_b.get("generated_at"), "used": mb.get("used"), "bytes_scanned": snap_b.get("bytes_scanned")},
        "used_delta": (mb.get("used", 0) - ma.get("used", 0)) if (ma.get("used") is not None and mb.get("used") is not None) else None,
        "scanned_delta": snap_b.get("bytes_scanned", 0) - snap_a.get("bytes_scanned", 0),
        "dirs": dir_rows[:80],
        "hotspots": hs_rows[:60],
    }


HTML_PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>DISK X-RAY</title>
<style>
  :root {
    --bg: #0a0a0c;
    --surface: #131316;
    --surface-2: #1e1e22;
    --border: #2b2b33;
    --text: #e6e6ec;
    --muted: #9393a2;
    --accent: #d71921;
    --accent-dim: rgba(215, 25, 33, 0.16);
    --accent-mid: rgba(215, 25, 33, 0.45);
    --ok: #3ea36a;
    --warn: #e0a03a;
    --mono: ui-monospace, "JetBrains Mono", "Fira Code", "Cascadia Mono", Menlo, Consolas, monospace;
    --sans: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
  }
  * { box-sizing: border-box; }
  html, body {
    margin: 0; padding: 0;
    background: var(--bg); color: var(--text);
    font-family: var(--sans); font-size: 13px;
    line-height: 1.45;
  }
  a { color: var(--text); }
  button, select, input {
    font-family: inherit; font-size: 12px;
    color: var(--text); background: var(--surface-2);
    border: 1px solid var(--border); border-radius: 6px;
    padding: 5px 10px; outline: none;
  }
  button { cursor: pointer; transition: border-color .12s, background .12s; }
  button:hover:not(:disabled) { border-color: var(--accent); background: #26262c; }
  button:disabled { opacity: .45; cursor: not-allowed; }
  button.primary { background: var(--accent); border-color: var(--accent); color: #fff; font-weight: 600; }
  button.primary:hover:not(:disabled) { background: #b8151c; }
  button.active { border-color: var(--accent); background: var(--accent-dim); color: #fff; }
  input:focus, select:focus { border-color: var(--accent); }

  .wrap { max-width: 1480px; margin: 0 auto; padding: 14px 18px 40px; }

  header {
    display: flex; flex-wrap: wrap; align-items: center; gap: 10px 14px;
    padding: 10px 14px; background: var(--surface);
    border: 1px solid var(--border); border-radius: 8px;
    margin-bottom: 12px;
  }
  .brand {
    display: flex; align-items: center; gap: 8px;
    font-family: var(--mono); font-weight: 700; font-size: 14px; letter-spacing: .08em;
    margin-right: 6px;
  }
  .dot {
    width: 9px; height: 9px; border-radius: 50%;
    background: var(--accent); box-shadow: 0 0 8px var(--accent);
  }
  .dot.idle { background: var(--ok); box-shadow: none; }
  .dot.scanning { animation: pulse 1s infinite alternate; }
  @keyframes pulse { from { opacity: .35; } to { opacity: 1; } }

  .target-bar { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; flex: 1; min-width: 260px; }
  .target-bar input[type="text"] { font-family: var(--mono); flex: 1; min-width: 160px; }
  .header-actions { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; }

  .gauge-panel {
    background: var(--surface); border: 1px solid var(--border);
    border-radius: 8px; padding: 10px 14px; margin-bottom: 12px;
  }
  .gauge-stats {
    display: flex; flex-wrap: wrap; align-items: baseline; justify-content: space-between;
    gap: 8px 18px; margin-bottom: 8px;
  }
  .stats-left { display: flex; flex-wrap: wrap; gap: 14px; font-family: var(--mono); font-size: 12px; }
  .stat-val { color: #fff; font-weight: 600; }
  .stat-lbl { color: var(--muted); }
  .stat-warn { color: var(--warn); cursor: pointer; text-decoration: underline dotted; }
  .bar-track {
    height: 10px; background: var(--surface-2); border-radius: 5px;
    overflow: hidden; display: flex; border: 1px solid var(--border);
  }
  .bar-used { background: var(--accent); height: 100%; transition: width .3s; }
  .bar-rsv { background: #5a5a66; height: 100%; transition: width .3s; }

  .tabs {
    display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 12px;
    border-bottom: 1px solid var(--border); padding-bottom: 8px;
  }
  .tab {
    font-family: var(--mono); font-size: 12px;
    background: transparent; border: 1px solid transparent;
    padding: 6px 12px; border-radius: 6px; color: var(--muted);
  }
  .tab:hover { color: var(--text); border-color: var(--border); background: var(--surface); }
  .tab.active {
    color: #fff; background: var(--accent-dim); border-color: var(--accent);
  }
  .kbd {
    display: inline-block; font-family: var(--mono); font-size: 10px;
    padding: 0 4px; border: 1px solid var(--border); border-radius: 3px;
    color: var(--muted); margin-right: 4px;
  }

  .panel {
    background: var(--surface); border: 1px solid var(--border);
    border-radius: 8px; padding: 12px 14px; margin-bottom: 12px;
  }
  .panel-head {
    display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
    gap: 8px 12px; margin-bottom: 10px;
  }
  .panel-title { font-family: var(--mono); font-size: 12px; font-weight: 700; letter-spacing: .06em; text-transform: uppercase; color: var(--text); }
  .controls { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; }

  .breadcrumbs {
    display: flex; flex-wrap: wrap; align-items: center; gap: 3px;
    font-family: var(--mono); font-size: 12px;
  }
  .crumb {
    background: var(--surface-2); border: 1px solid var(--border);
    border-radius: 4px; padding: 2px 7px; cursor: pointer;
  }
  .crumb:hover { border-color: var(--accent); }
  .crumb.current { border-color: var(--accent); background: var(--accent-dim); color: #fff; }
  .sep { color: var(--muted); padding: 0 2px; }

  #treemap {
    position: relative; width: 100%; height: 420px; min-height: 300px;
    background: #0d0d10; border: 1px solid var(--border); border-radius: 6px;
    overflow: hidden; margin-bottom: 12px;
  }
  .tile {
    position: absolute; overflow: hidden;
    border: 1px solid #0a0a0c; border-radius: 3px;
    padding: 5px 7px; cursor: pointer;
    transition: filter .1s, border-color .1s;
    display: flex; flex-direction: column; justify-content: flex-start;
  }
  .tile:hover { filter: brightness(1.18); border-color: #fff; z-index: 4; }
  .tile-name {
    font-family: var(--mono); font-size: 11px; font-weight: 600; color: #f4f4f8;
    white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
    text-shadow: 0 1px 2px rgba(0,0,0,.75);
  }
  .tile-size {
    font-family: var(--mono); font-size: 10px; color: rgba(255,255,255,.82);
    white-space: nowrap; text-shadow: 0 1px 2px rgba(0,0,0,.75);
  }

  #tooltip {
    position: fixed; pointer-events: none; z-index: 9999; display: none;
    background: #141418; border: 1px solid var(--accent);
    border-radius: 6px; padding: 8px 10px; max-width: 440px;
    font-family: var(--mono); font-size: 11px; color: var(--text);
    box-shadow: 0 8px 24px rgba(0,0,0,.65);
  }
  #tooltip .tt-path { color: #fff; font-weight: 600; word-break: break-all; margin-bottom: 4px; }
  #tooltip .tt-row { display: flex; justify-content: space-between; gap: 16px; color: var(--muted); }
  #tooltip .tt-row span:last-child { color: var(--text); }

  table { width: 100%; border-collapse: collapse; font-family: var(--mono); font-size: 12px; }
  th {
    text-align: left; color: var(--muted); font-weight: 600; font-size: 11px;
    text-transform: uppercase; letter-spacing: .04em;
    padding: 7px 8px; border-bottom: 1px solid var(--border);
    cursor: pointer; user-select: none; white-space: nowrap;
  }
  th:hover { color: #fff; }
  th.num, td.num { text-align: right; white-space: nowrap; }
  td { padding: 6px 8px; border-bottom: 1px solid #1d1d22; vertical-align: middle; }
  tr:hover td { background: rgba(255,255,255,.03); }
  .name-cell { max-width: 460px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .name-link { cursor: pointer; color: #f0f0f5; }
  .name-link:hover { color: #fff; text-decoration: underline; }
  .tag {
    display: inline-block; font-size: 9px; padding: 1px 5px; border-radius: 3px;
    border: 1px solid var(--border); color: var(--muted); margin-right: 6px;
    vertical-align: middle; text-transform: uppercase;
  }
  .tag.dir { border-color: #464652; color: #d0d0dc; }
  .tag.hot { border-color: var(--accent); color: #ff6b71; background: var(--accent-dim); }
  .share-bar {
    display: inline-block; width: 64px; height: 6px; background: var(--surface-2);
    border-radius: 3px; overflow: hidden; vertical-align: middle; margin-right: 6px;
  }
  .share-fill { height: 100%; background: var(--accent); }
  .share-fill.muted { background: #6b6b78; }

  .grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(460px, 1fr)); gap: 12px; }
  .hotspot-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(330px, 1fr)); gap: 10px; }
  .hcard {
    background: var(--surface-2); border: 1px solid var(--border);
    border-radius: 6px; padding: 10px 12px;
    display: flex; flex-direction: column; gap: 5px;
  }
  .hcard.big { border-color: rgba(215, 25, 33, 0.55); }
  .hcard-top { display: flex; justify-content: space-between; align-items: baseline; gap: 8px; }
  .hcard-title { font-weight: 600; color: #fff; font-size: 13px; }
  .hcard-size { font-family: var(--mono); font-weight: 700; color: #fff; font-size: 13px; white-space: nowrap; }
  .hcard-path { font-family: var(--mono); font-size: 11px; color: var(--muted); word-break: break-all; }
  .hcard-cmd {
    font-family: var(--mono); font-size: 11px; color: #c8c8d4;
    background: #0d0d10; border: 1px solid var(--border); border-radius: 4px;
    padding: 4px 6px; display: flex; justify-content: space-between; align-items: center; gap: 6px;
  }
  .hcard-cmd code { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }

  .progress-box {
    background: var(--surface); border: 1px solid var(--border); border-radius: 8px;
    padding: 28px 24px; text-align: center; margin: 32px auto; max-width: 640px;
  }
  .progress-box h2 { font-family: var(--mono); font-size: 15px; margin: 0 0 8px; letter-spacing: .06em; }
  .prog-path {
    font-family: var(--mono); font-size: 11px; color: var(--muted);
    white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
    margin-top: 10px;
  }
  .hidden { display: none !important; }
  .delta-pos { color: #ff5c63; font-weight: 600; }
  .delta-neg { color: var(--ok); font-weight: 600; }
  .cat-heading {
    font-family: var(--mono); font-size: 11px; color: var(--muted);
    text-transform: uppercase; letter-spacing: .08em; margin: 14px 0 6px;
    border-bottom: 1px solid var(--border); padding-bottom: 3px;
  }
  .empty { color: var(--muted); font-family: var(--mono); padding: 18px 8px; text-align: center; }
  .mini-btn { padding: 2px 6px; font-size: 10px; font-family: var(--mono); }
  .toast {
    position: fixed; bottom: 18px; right: 18px; z-index: 99999;
    background: #141418; border: 1px solid var(--accent); color: #fff;
    font-family: var(--mono); font-size: 12px; padding: 8px 14px;
    border-radius: 6px; opacity: 0; pointer-events: none; transition: opacity .2s;
  }
  .toast.show { opacity: 1; }
  footer {
    margin-top: 14px; font-family: var(--mono); font-size: 11px; color: var(--muted);
    display: flex; flex-wrap: wrap; justify-content: space-between; gap: 8px;
  }
  .modal-bg {
    position: fixed; inset: 0; background: rgba(0,0,0,.72); z-index: 9998;
    display: flex; align-items: center; justify-content: center; padding: 20px;
  }
  .modal {
    background: var(--surface); border: 1px solid var(--border); border-radius: 8px;
    max-width: 720px; width: 100%; max-height: 80vh; overflow: auto; padding: 16px;
  }
  .modal pre {
    background: #0a0a0c; border: 1px solid var(--border); border-radius: 6px;
    padding: 10px; overflow: auto; font-family: var(--mono); font-size: 11px;
    color: #d6d6e0; margin: 10px 0 0;
  }
  label.chk { display: inline-flex; align-items: center; gap: 5px; font-size: 12px; color: var(--muted); cursor: pointer; }
  .scroll-x { overflow-x: auto; }
  @media (max-width: 720px) {
    .grid-2 { grid-template-columns: 1fr; }
    #treemap { height: 320px; }
  }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand"><span id="statusDot" class="dot scanning"></span>DISK X-RAY</div>
    <div class="target-bar">
      <select id="mountSelect" title="Jump to mount"></select>
      <input id="targetInput" type="text" placeholder="/home/user or /">
      <label class="chk" title="Include nested mounts when scanning /"><input id="crossFsChk" type="checkbox">cross-fs</label>
      <button id="scanBtn" class="primary">Scan</button>
    </div>
    <div class="header-actions">
      <button id="unitBtn" title="Toggle GiB (1024) vs GB (1000)">GiB</button>
      <button id="snapBtn">Save Snapshot</button>
      <button id="exportBtn">Export JSON</button>
      <button id="rescanBtn" title="Rescan (r)">Rescan</button>
    </div>
  </header>

  <div id="gaugePanel" class="gauge-panel hidden">
    <div class="gauge-stats">
      <div class="stats-left" id="statsLeft"></div>
      <div class="stats-left" id="statsRight"></div>
    </div>
    <div class="bar-track">
      <div id="barUsed" class="bar-used" style="width:0%"></div>
      <div id="barRsv" class="bar-rsv" style="width:0%"></div>
    </div>
  </div>

  <div id="progressBox" class="progress-box">
    <h2>SCANNING FILESYSTEM...</h2>
    <div id="progStats" style="font-family:var(--mono);color:var(--text);">Starting...</div>
    <div id="progPath" class="prog-path"></div>
  </div>

  <div id="mainApp" class="hidden">
    <nav class="tabs">
      <button class="tab active" data-tab="map"><span class="kbd">1</span>Map</button>
      <button class="tab" data-tab="recent"><span class="kbd">2</span>Recent Growth</button>
      <button class="tab" data-tab="hotspots"><span class="kbd">3</span>Hotspots & Culprits</button>
      <button class="tab" data-tab="types"><span class="kbd">4</span>Types & Giants</button>
      <button class="tab" data-tab="diff"><span class="kbd">5</span>Snapshots & Diff</button>
    </nav>

    <!-- TAB 1: MAP -->
    <section id="tab-map">
      <div class="panel">
        <div class="panel-head">
          <div class="breadcrumbs" id="breadcrumbs"></div>
          <div class="controls">
            <button id="upBtn" title="Parent folder (u)">↑ Up</button>
            <button id="copyDirBtn">Copy Path</button>
            <button id="openDirBtn" title="Open in file manager">Open</button>
            <select id="metricSelect" title="Treemap sizing metric">
              <option value="alloc">Size: Allocated (blocks)</option>
              <option value="app">Size: Apparent (bytes)</option>
              <option value="recent_x">Recent: max(mtime, ctime)</option>
              <option value="recent_m">Recent: mtime only</option>
              <option value="recent_c">Recent: ctime only</option>
            </select>
            <select id="mapWindowSelect" class="hidden">
              <option value="0">1 day</option>
              <option value="1">3 days</option>
              <option value="2" selected>7 days</option>
              <option value="3">14 days</option>
              <option value="4">30 days</option>
            </select>
          </div>
        </div>
        <div id="treemap"></div>
        <div class="panel-head" style="margin-bottom:6px;">
          <div class="panel-title" id="tableTitle">Contents</div>
          <div class="controls">
            <input id="mapFilter" type="text" placeholder="Filter items (/)">
          </div>
        </div>
        <div class="scroll-x">
          <table>
            <thead>
              <tr>
                <th data-sort="name">Name</th>
                <th class="num" data-sort="alloc">Allocated</th>
                <th class="num" data-sort="app">Apparent</th>
                <th class="num" data-sort="share">Share</th>
                <th class="num" data-sort="files">Files</th>
                <th class="num" data-sort="recent">7d Delta</th>
                <th class="num" data-sort="mtime">Modified</th>
                <th class="num">Actions</th>
              </tr>
            </thead>
            <tbody id="mapTbody"></tbody>
          </table>
        </div>
      </div>
    </section>

    <!-- TAB 2: RECENT GROWTH -->
    <section id="tab-recent" class="hidden">
      <div class="panel">
        <div class="panel-head">
          <div class="panel-title">What Grew Over the Past Few Days?</div>
          <div class="controls">
            <select id="recWindow">
              <option value="0">Last 1 day</option>
              <option value="1">Last 3 days</option>
              <option value="2" selected>Last 7 days</option>
              <option value="3">Last 14 days</option>
              <option value="4">Last 30 days</option>
            </select>
            <select id="recMode">
              <option value="x">max(mtime, ctime) — catches unpacks & moves</option>
              <option value="m">mtime only — content writes</option>
              <option value="c">ctime only — inode changes</option>
            </select>
            <label class="chk"><input id="leafOnlyChk" type="checkbox" checked>collapse ancestors</label>
          </div>
        </div>
        <div style="color:var(--muted);font-size:11px;margin-bottom:10px;font-family:var(--mono);">
          Note: tar/pip/apt unpacks can keep older mtimes while updating ctime; moving/chmodding a file also updates ctime. Switch modes if one looks noisy.
        </div>
        <div class="grid-2">
          <div>
            <div class="cat-heading" style="margin-top:0;">Top Growing Directories</div>
            <div class="scroll-x">
              <table>
                <thead><tr><th>Directory</th><th class="num">Recent Bytes</th><th class="num">Total</th><th class="num">Action</th></tr></thead>
                <tbody id="recDirsBody"></tbody>
              </table>
            </div>
          </div>
          <div>
            <div class="cat-heading" style="margin-top:0;">Largest Recent Files</div>
            <div class="scroll-x">
              <table>
                <thead><tr><th>File</th><th class="num">Size</th><th class="num">Age</th><th class="num">Action</th></tr></thead>
                <tbody id="recFilesBody"></tbody>
              </table>
            </div>
          </div>
        </div>
      </div>
    </section>

    <!-- TAB 3: HOTSPOTS -->
    <section id="tab-hotspots" class="hidden">
      <div class="panel">
        <div class="panel-head">
          <div class="panel-title">Known Linux Mint, AI/ML, Dev & Gaming Hotspots</div>
          <div class="controls" id="hotspotNote" style="color:var(--muted);font-family:var(--mono);font-size:11px;"></div>
        </div>
        <div id="hotspotContainer"></div>
      </div>

      <div class="grid-2">
        <div class="panel">
          <div class="panel-head"><div class="panel-title">Largest Venvs / node_modules / target / .git / voxy</div></div>
          <div class="scroll-x">
            <table>
              <thead><tr><th>Path</th><th class="num">Size</th><th class="num">Files</th><th class="num">Action</th></tr></thead>
              <tbody id="artifactsBody"></tbody>
            </table>
          </div>
        </div>
        <div class="panel">
          <div class="panel-head"><div class="panel-title">Ollama Models & Deleted-Open Files</div></div>
          <div id="ollamaBlock"></div>
          <div id="deletedOpenBlock" style="margin-top:14px;"></div>
        </div>
      </div>
    </section>

    <!-- TAB 4: TYPES & GIANTS -->
    <section id="tab-types" class="hidden">
      <div class="grid-2">
        <div class="panel">
          <div class="panel-head"><div class="panel-title">Breakdown by File Extension</div></div>
          <div class="scroll-x">
            <table>
              <thead><tr><th>Ext</th><th class="num">Allocated</th><th class="num">Share</th><th class="num">Count</th></tr></thead>
              <tbody id="extBody"></tbody>
            </table>
          </div>
        </div>
        <div class="panel">
          <div class="panel-head">
            <div class="panel-title">Top 150 Largest Individual Files</div>
            <input id="giantFilter" type="text" placeholder="Filter giants...">
          </div>
          <div class="scroll-x">
            <table>
              <thead><tr><th>File</th><th class="num">Allocated</th><th class="num">Modified</th><th class="num">Action</th></tr></thead>
              <tbody id="giantBody"></tbody>
            </table>
          </div>
        </div>
      </div>
    </section>

    <!-- TAB 5: SNAPSHOTS & DIFF -->
    <section id="tab-diff" class="hidden">
      <div class="panel">
        <div class="panel-head">
          <div class="panel-title">Snapshot Comparison (Track Future Space Drops)</div>
          <div class="controls">
            <select id="snapA"></select>
            <span style="color:var(--muted);font-family:var(--mono);">→</span>
            <select id="snapB"></select>
            <button id="runDiffBtn" class="primary">Compare</button>
          </div>
        </div>
        <div id="diffSummary" style="font-family:var(--mono);font-size:12px;margin-bottom:10px;color:var(--muted);"></div>
        <div class="grid-2">
          <div>
            <div class="cat-heading" style="margin-top:0;">Directory Deltas</div>
            <div class="scroll-x">
              <table>
                <thead><tr><th>Path</th><th class="num">Before</th><th class="num">After</th><th class="num">Delta</th></tr></thead>
                <tbody id="diffDirsBody"></tbody>
              </table>
            </div>
          </div>
          <div>
            <div class="cat-heading" style="margin-top:0;">Hotspot Deltas</div>
            <div class="scroll-x">
              <table>
                <thead><tr><th>Hotspot</th><th class="num">Before</th><th class="num">After</th><th class="num">Delta</th></tr></thead>
                <tbody id="diffHsBody"></tbody>
              </table>
            </div>
          </div>
        </div>
      </div>
    </section>

    <footer>
      <div id="footerInfo"></div>
      <div>Keys: 1–5 tabs · / filter · u parent · r rescan · Esc clear</div>
    </footer>
  </div>
</div>

<div id="tooltip"></div>
<div id="toast" class="toast"></div>
<div id="modalBg" class="modal-bg hidden">
  <div class="modal">
    <div class="panel-head" style="margin-bottom:6px;">
      <div id="modalTitle" class="panel-title">Info</div>
      <button id="modalClose">Close</button>
    </div>
    <div id="modalBody"></div>
  </div>
</div>

<script>
(() => {
  const DAYS = [1, 3, 7, 14, 30];
  let DATA = null;
  let CURRENT_NODE = null;
  let NODE_STACK = [];
  let BASE_UNIT = 1024; // 1024 = GiB, 1000 = GB
  let SORT_KEY = "alloc";
  let SORT_DIR = -1;
  let ACTIVE_TAB = "map";
  let POLL_TIMER = null;
  let LAST_TREEMAP_RECTS = [];

  const $ = (id) => document.getElementById(id);

  function fmtBytes(b, signed = false) {
    if (b === null || b === undefined || isNaN(b)) return "—";
    const sign = b < 0 ? "-" : (signed && b > 0 ? "+" : "");
    let v = Math.abs(b);
    const units = BASE_UNIT === 1024 ? ["B", "KiB", "MiB", "GiB", "TiB"] : ["B", "KB", "MB", "GB", "TB"];
    let i = 0;
    while (v >= BASE_UNIT && i < units.length - 1) { v /= BASE_UNIT; i++; }
    return sign + (i === 0 ? Math.round(v) : v.toFixed(v >= 100 ? 0 : (v >= 10 ? 1 : 2))) + " " + units[i];
  }

  function fmtTime(ts) {
    if (!ts) return "—";
    const d = new Date(ts * 1000);
    const pad = (n) => String(n).padStart(2, "0");
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
  }

  function fmtAge(ts) {
    if (!ts) return "—";
    const sec = Math.max(0, Date.now() / 1000 - ts);
    if (sec < 3600) return Math.round(sec / 60) + "m ago";
    if (sec < 86400) return (sec / 3600).toFixed(1) + "h ago";
    return (sec / 86400).toFixed(1) + "d ago";
  }

  function esc(s) {
    return String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }

  function toast(msg) {
    const t = $("toast");
    t.textContent = msg;
    t.classList.add("show");
    clearTimeout(toast._tid);
    toast._tid = setTimeout(() => t.classList.remove("show"), 1600);
  }

  function copyText(txt, label = "Copied") {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(txt).then(() => toast(label)).catch(() => fallbackCopy(txt, label));
    } else {
      fallbackCopy(txt, label);
    }
  }

  function fallbackCopy(txt, label) {
    const ta = document.createElement("textarea");
    ta.value = txt;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand("copy"); toast(label); } catch { toast("Copy failed"); }
    ta.remove();
  }

  function showModal(title, htmlContent) {
    $("modalTitle").textContent = title;
    $("modalBody").innerHTML = htmlContent;
    $("modalBg").classList.remove("hidden");
  }

  function shellQuote(p) {
    return "'" + String(p).replace(/'/g, "'\\''") + "'";
  }

  function findNodeByPath(node, path) {
    if (!node) return null;
    if (node.path === path) return node;
    if (!node.children) return null;
    for (const ch of node.children) {
      if (ch.is_dir && (path === ch.path || path.startsWith(ch.path.replace(/\/$/, "") + "/"))) {
        const hit = findNodeByPath(ch, path);
        if (hit) return hit;
      }
    }
    return null;
  }

  function nodeMetricValue(item) {
    const metric = $("metricSelect").value;
    if (metric === "alloc") return item.alloc || 0;
    if (metric === "app") return item.app || 0;
    const wi = parseInt($("mapWindowSelect").value, 10) || 2;
    if (metric === "recent_m") return (item.recent_m || [])[wi] || 0;
    if (metric === "recent_c") return (item.recent_c || [])[wi] || 0;
    return (item.recent_x || [])[wi] || 0;
  }

  function tileColor(ratio, isDir, hasRecent) {
    // Monochrome & crimson ramp
    if (hasRecent) {
      const l = 22 + Math.min(26, ratio * 38);
      return `hsl(357, ${Math.round(52 + ratio * 30)}%, ${Math.round(l)}%)`;
    }
    if (isDir) {
      const l = 16 + Math.min(22, ratio * 28);
      return `rgb(${Math.round(l * 2.55 + 6)}, ${Math.round(l * 2.45)}, ${Math.round(l * 2.55 + 8)})`;
    }
    const l = 14 + Math.min(18, ratio * 22);
    return `rgb(${Math.round(l * 2.15 + 10)}, ${Math.round(l * 2.0)}, ${Math.round(l * 2.0 + 4)})`;
  }

  // Squarified treemap layout (Bruls, Huizing, van Wijk)
  function squarify(items, x, y, w, h) {
    const positive = items.filter((it) => it.value > 0).sort((a, b) => b.value - a.value);
    const total = positive.reduce((s, it) => s + it.value, 0);
    if (!positive.length || total <= 0 || w <= 0 || h <= 0) return [];

    // Cap to top 45 tiles + remainder bucket
    let list = positive;
    if (positive.length > 45) {
      const head = positive.slice(0, 44);
      const tailSum = positive.slice(44).reduce((s, it) => s + it.value, 0);
      head.push({
        item: {
          name: `(other ${positive.length - 44} items)`,
          path: CURRENT_NODE ? CURRENT_NODE.path : "/",
          is_dir: false, is_bucket: true,
          alloc: tailSum, app: tailSum, files: positive.length - 44,
          recent_x: [0,0,0,0,0], recent_m: [0,0,0,0,0], recent_c: [0,0,0,0,0],
        },
        value: tailSum,
      });
      list = head;
    }

    const scale = (w * h) / total;
    const scaled = list.map((it) => ({ item: it.item, area: it.value * scale, raw: it.value }));
    const rects = [];

    function worstAspect(row, side) {
      if (!row.length || side <= 0) return Infinity;
      let sum = 0, mx = 0, mn = Infinity;
      for (const r of row) {
        sum += r.area;
        if (r.area > mx) mx = r.area;
        if (r.area < mn) mn = r.area;
      }
      const s2 = side * side;
      const sum2 = sum * sum;
      if (sum2 <= 0 || mn <= 0) return Infinity;
      return Math.max((s2 * mx) / sum2, sum2 / (s2 * mn));
    }

    let rx = x, ry = y, rw = w, rh = h;
    let row = [];

    function layoutRow(r) {
      const areaSum = r.reduce((s, it) => s + it.area, 0);
      if (rw >= rh) {
        const colW = rh > 0 ? areaSum / rh : 0;
        let cy = ry;
        for (const it of r) {
          const ch = colW > 0 ? it.area / colW : 0;
          rects.push({ x: rx, y: cy, w: colW, h: ch, item: it.item, value: it.raw });
          cy += ch;
        }
        rx += colW;
        rw = Math.max(0, rw - colW);
      } else {
        const rowH = rw > 0 ? areaSum / rw : 0;
        let cx = rx;
        for (const it of r) {
          const cw = rowH > 0 ? it.area / rowH : 0;
          rects.push({ x: cx, y: ry, w: cw, h: rowH, item: it.item, value: it.raw });
          cx += cw;
        }
        ry += rowH;
        rh = Math.max(0, rh - rowH);
      }
    }

    for (const item of scaled) {
      const side = Math.min(rw, rh);
      if (!row.length) {
        row.push(item);
      } else if (worstAspect(row.concat(item), side) <= worstAspect(row, side)) {
        row.push(item);
      } else {
        layoutRow(row);
        row = [item];
      }
    }
    if (row.length) layoutRow(row);
    return rects;
  }

  function renderHeaderAndGauge() {
    if (!DATA) return;
    const ms = $("mountSelect");
    ms.innerHTML = "";
    for (const m of DATA.mounts || []) {
      const opt = document.createElement("option");
      opt.value = m.mount;
      opt.textContent = `${m.mount} (${fmtBytes(m.used)} / ${fmtBytes(m.total)})`;
      ms.appendChild(opt);
    }
    const homeOpt = document.createElement("option");
    homeOpt.value = DATA.root_path;
    homeOpt.textContent = `Current: ${DATA.root_path}`;
    ms.insertBefore(homeOpt, ms.firstChild);
    ms.value = DATA.root_path;
    $("targetInput").value = DATA.root_path;
    $("crossFsChk").checked = !!DATA.cross_fs;
    $("openDirBtn").disabled = !!DATA.is_root_user;
    $("openDirBtn").title = DATA.is_root_user ? "Disabled when running with sudo" : "Open in file manager";

    const rm = DATA.root_mount;
    $("gaugePanel").classList.remove("hidden");
    const left = [];
    if (rm) {
      const pct = rm.total > 0 ? (rm.used / rm.total) * 100 : 0;
      const rPct = rm.total > 0 ? (rm.reserved / rm.total) * 100 : 0;
      $("barUsed").style.width = Math.min(100, pct).toFixed(2) + "%";
      $("barRsv").style.width = Math.min(100 - pct, rPct).toFixed(2) + "%";
      left.push(`<span><span class="stat-lbl">Mount </span><span class="stat-val">${esc(rm.mount)}</span></span>`);
      left.push(`<span><span class="stat-lbl">Used </span><span class="stat-val">${fmtBytes(rm.used)}</span> <span class="stat-lbl">(${pct.toFixed(1)}%)</span></span>`);
      left.push(`<span><span class="stat-lbl">Avail </span><span class="stat-val">${fmtBytes(rm.avail)}</span></span>`);
      if (rm.reserved > 0) left.push(`<span><span class="stat-lbl">Reserved </span><span class="stat-val">${fmtBytes(rm.reserved)}</span></span>`);
      left.push(`<span><span class="stat-lbl">Total </span><span class="stat-val">${fmtBytes(rm.total)}</span></span>`);
    }
    $("statsLeft").innerHTML = left.join("");

    const right = [
      `<span><span class="stat-lbl">Scanned </span><span class="stat-val">${fmtBytes(DATA.bytes_scanned)}</span></span>`,
      `<span><span class="stat-lbl">Files </span><span class="stat-val">${DATA.files_scanned.toLocaleString()}</span></span>`,
    ];
    if (DATA.hardlinks_saved > 0) {
      right.push(`<span><span class="stat-lbl">Hardlink-shared </span><span class="stat-val">${fmtBytes(DATA.hardlinks_saved)}</span></span>`);
    }
    if (DATA.unreadable_count > 0) {
      right.push(`<span id="unreadableLink" class="stat-warn">${DATA.unreadable_count} unreadable</span>`);
    }
    $("statsRight").innerHTML = right.join("");
    const ul = $("unreadableLink");
    if (ul) {
      ul.onclick = () => {
        const tip = DATA.is_root_user
          ? "Some kernel/special files refused read access."
          : "Run with sudo to inspect /timeshift, /var/lib/docker, /usr/share/ollama, etc.:\n\nsudo python3 disk_xray.py --root";
        showModal(`Skipped Unreadable Entries (${DATA.unreadable_count})`,
          `<div style="font-family:var(--mono);font-size:12px;color:var(--muted);white-space:pre-wrap;">${esc(tip)}</div>` +
          `<pre>${esc((DATA.unreadable_samples || []).join("\n") || "(none sampled)")}</pre>`);
      };
    }

    $("footerInfo").textContent =
      `Scanned ${DATA.root_path} in ${DATA.elapsed_s}s at ${fmtTime(DATA.generated_at)} · ` +
      `${DATA.dirs_scanned.toLocaleString()} dirs · depth ${DATA.max_depth}` +
      (DATA.is_root_user ? " · running as root" : "");
  }

  function renderBreadcrumbs() {
    const bc = $("breadcrumbs");
    bc.innerHTML = "";
    if (!CURRENT_NODE || !DATA) return;
    NODE_STACK.forEach((n, idx) => {
      if (idx > 0) {
        const sp = document.createElement("span");
        sp.className = "sep";
        sp.textContent = "›";
        bc.appendChild(sp);
      }
      const btn = document.createElement("span");
      btn.className = "crumb" + (idx === NODE_STACK.length - 1 ? " current" : "");
      btn.textContent = idx === 0 ? n.path : n.name;
      btn.onclick = () => {
        NODE_STACK = NODE_STACK.slice(0, idx + 1);
        CURRENT_NODE = n;
        renderMap();
      };
      bc.appendChild(btn);
    });
    $("upBtn").disabled = NODE_STACK.length <= 1;
  }

  async function drillInto(child) {
    if (!child || !child.is_dir) return;
    // Check if present in in-memory tree
    const mem = findNodeByPath(DATA.tree, child.path);
    if (mem && mem.children && mem.children.length >= 0 && !child.live) {
      // If node exists in memory and either has children or is empty at depth < max_depth
      CURRENT_NODE = mem;
      NODE_STACK.push(mem);
      $("mapFilter").value = "";
      renderMap();
      return;
    }
    // Deeper than max_depth -> live single-level scan
    toast("Loading subfolder...");
    try {
      const r = await fetch(`/api/listdir?path=${encodeURIComponent(child.path)}`);
      const j = await r.json();
      if (j.error) { toast(j.error); return; }
      CURRENT_NODE = j;
      NODE_STACK.push(j);
      $("mapFilter").value = "";
      renderMap();
    } catch (e) {
      toast("Failed to read directory");
    }
  }

  function goUp() {
    if (NODE_STACK.length <= 1) return;
    NODE_STACK.pop();
    CURRENT_NODE = NODE_STACK[NODE_STACK.length - 1];
    $("mapFilter").value = "";
    renderMap();
  }

  function renderTreemap() {
    const el = $("treemap");
    el.innerHTML = "";
    if (!CURRENT_NODE) return;
    const rect = el.getBoundingClientRect();
    if (rect.width < 10 || rect.height < 10) return;

    const filter = $("mapFilter").value.trim().toLowerCase();
    const children = (CURRENT_NODE.children || []).filter((c) => !filter || c.name.toLowerCase().includes(filter));
    const metric = $("metricSelect").value;
    const isRecentMode = metric.startsWith("recent_");
    const pairs = children.map((item) => ({ item, value: nodeMetricValue(item) })).filter((p) => p.value > 0);
    if (!pairs.length) {
      el.innerHTML = `<div class="empty" style="padding-top:160px;">No allocated data for this filter / metric.</div>`;
      return;
    }
    const maxVal = Math.max(...pairs.map((p) => p.value));
    const totalVal = pairs.reduce((s, p) => s + p.value, 0);
    const rects = squarify(pairs, 0, 0, rect.width, rect.height);
    LAST_TREEMAP_RECTS = rects;

    const frag = document.createDocumentFragment();
    const tt = $("tooltip");

    for (const r of rects) {
      if (r.w < 2 || r.h < 2) continue;
      const d = document.createElement("div");
      d.className = "tile";
      const it = r.item;
      const ratio = maxVal > 0 ? Math.pow(r.value / maxVal, 0.5) : 0;
      const rec7 = (it.recent_x || [])[2] || 0;
      const hotRecent = isRecentMode || (it.alloc > 0 && rec7 >= 0.4 * it.alloc && rec7 >= 200 * 1024 * 1024);
      d.style.left = r.x + "px";
      d.style.top = r.y + "px";
      d.style.width = Math.max(1, r.w) + "px";
      d.style.height = Math.max(1, r.h) + "px";
      d.style.background = tileColor(ratio, it.is_dir, hotRecent);

      if (r.w >= 54 && r.h >= 22) {
        const nm = document.createElement("div");
        nm.className = "tile-name";
        nm.textContent = (it.is_dir ? "▸ " : "") + it.name;
        d.appendChild(nm);
      }
      if (r.w >= 54 && r.h >= 38) {
        const sz = document.createElement("div");
        sz.className = "tile-size";
        const pct = totalVal > 0 ? ((r.value / totalVal) * 100).toFixed(1) : "0.0";
        sz.textContent = `${fmtBytes(r.value)} (${pct}%)`;
        d.appendChild(sz);
      }

      d.addEventListener("mousemove", (ev) => {
        const pct = totalVal > 0 ? ((r.value / totalVal) * 100).toFixed(1) : "0.0";
        tt.style.display = "block";
        const tx = Math.min(window.innerWidth - 460, ev.clientX + 14);
        const ty = Math.min(window.innerHeight - 150, ev.clientY + 14);
        tt.style.left = Math.max(8, tx) + "px";
        tt.style.top = Math.max(8, ty) + "px";
        tt.innerHTML =
          `<div class="tt-path">${esc(it.is_bucket ? it.name : it.path)}</div>` +
          `<div class="tt-row"><span>Allocated</span><span>${fmtBytes(it.alloc)} (${pct}%)</span></div>` +
          `<div class="tt-row"><span>Apparent</span><span>${fmtBytes(it.app)}</span></div>` +
          `<div class="tt-row"><span>Files</span><span>${(it.files || 0).toLocaleString()}</span></div>` +
          `<div class="tt-row"><span>7d Growth (max m/c)</span><span>${fmtBytes((it.recent_x || [])[2] || 0)}</span></div>` +
          (it.is_dir ? `<div style="margin-top:4px;color:var(--accent);">Click to inspect</div>` : "");
      });
      d.addEventListener("mouseleave", () => { tt.style.display = "none"; });
      d.addEventListener("click", () => {
        tt.style.display = "none";
        if (it.is_dir) drillInto(it);
        else if (!it.is_bucket) copyText(it.path, "Path copied");
      });
      frag.appendChild(d);
    }
    el.appendChild(frag);
  }

  function renderMapTable() {
    const tbody = $("mapTbody");
    tbody.innerHTML = "";
    if (!CURRENT_NODE) return;
    const filter = $("mapFilter").value.trim().toLowerCase();
    const total = CURRENT_NODE.alloc || 0;
    let rows = (CURRENT_NODE.children || []).filter((c) => !filter || c.name.toLowerCase().includes(filter));

    rows = rows.slice().sort((a, b) => {
      let va, vb;
      if (SORT_KEY === "name") { va = a.name.toLowerCase(); vb = b.name.toLowerCase(); return va < vb ? -SORT_DIR : (va > vb ? SORT_DIR : 0); }
      if (SORT_KEY === "app") { va = a.app; vb = b.app; }
      else if (SORT_KEY === "files") { va = a.files || 0; vb = b.files || 0; }
      else if (SORT_KEY === "recent") { va = (a.recent_x || [])[2] || 0; vb = (b.recent_x || [])[2] || 0; }
      else if (SORT_KEY === "mtime") { va = a.mtime_max || 0; vb = b.mtime_max || 0; }
      else { va = a.alloc || 0; vb = b.alloc || 0; }
      return (va - vb) * SORT_DIR;
    });

    $("tableTitle").textContent = `${CURRENT_NODE.path} — ${rows.length} entries (${fmtBytes(total)})`;
    if (!rows.length) {
      tbody.innerHTML = `<tr><td colspan="8" class="empty">Empty directory or no matches.</td></tr>`;
      return;
    }

    const frag = document.createDocumentFragment();
    for (const it of rows) {
      const tr = document.createElement("tr");
      const pct = total > 0 ? (it.alloc / total) * 100 : 0;
      const rec7 = (it.recent_x || [])[2] || 0;
      const tdName = document.createElement("td");
      tdName.className = "name-cell";
      const tag = document.createElement("span");
      tag.className = "tag" + (it.is_dir ? " dir" : "");
      tag.textContent = it.is_bucket ? "SUM" : (it.is_dir ? "DIR" : "FILE");
      tdName.appendChild(tag);
      const nm = document.createElement("span");
      nm.textContent = it.name;
      nm.title = it.path;
      if (it.is_dir) {
        nm.className = "name-link";
        nm.onclick = () => drillInto(it);
      }
      tdName.appendChild(nm);

      const tdAct = document.createElement("td");
      tdAct.className = "num";
      if (!it.is_bucket) {
        const b1 = document.createElement("button");
        b1.className = "mini-btn";
        b1.textContent = "Path";
        b1.onclick = () => copyText(it.path, "Path copied");
        const b2 = document.createElement("button");
        b2.className = "mini-btn";
        b2.style.marginLeft = "4px";
        b2.textContent = "du";
        b2.title = "Copy safe du inspection command";
        b2.onclick = () => copyText(it.is_dir ? `du -sh ${shellQuote(it.path)}/* 2>/dev/null | sort -hr | head -n 20` : `ls -lh ${shellQuote(it.path)}`, "Command copied");
        tdAct.appendChild(b1);
        tdAct.appendChild(b2);
      }

      tr.appendChild(tdName);
      tr.insertAdjacentHTML("beforeend",
        `<td class="num">${fmtBytes(it.alloc)}</td>` +
        `<td class="num" style="color:var(--muted);">${fmtBytes(it.app)}</td>` +
        `<td class="num"><span class="share-bar"><span class="share-fill${pct < 5 ? " muted" : ""}" style="display:block;width:${Math.min(100, pct).toFixed(1)}%"></span></span>${pct.toFixed(1)}%</td>` +
        `<td class="num" style="color:var(--muted);">${(it.files || 0).toLocaleString()}</td>` +
        `<td class="num" style="color:${rec7 > 100*1024*1024 ? "#ff6b71" : "var(--muted)"};">${rec7 > 0 ? fmtBytes(rec7) : "—"}</td>` +
        `<td class="num" style="color:var(--muted);">${fmtTime(it.mtime_max)}</td>`
      );
      tr.appendChild(tdAct);
      frag.appendChild(tr);
    }
    tbody.appendChild(frag);
  }

  function renderMap() {
    $("mapWindowSelect").classList.toggle("hidden", !$("metricSelect").value.startsWith("recent_"));
    renderBreadcrumbs();
    renderTreemap();
    renderMapTable();
  }

  function renderRecent() {
    if (!DATA) return;
    const wi = parseInt($("recWindow").value, 10);
    const mode = $("recMode").value; // x, m, c
    const leafOnly = $("leafOnlyChk").checked;
    const rkey = "recent_" + mode;
    const lkey = "leaf_" + mode;
    const cutoff = DATA.generated_at - DAYS[wi] * 86400;

    // Directories
    const dBody = $("recDirsBody");
    dBody.innerHTML = "";
    let dirs = (DATA.recent_dirs || []).filter((d) => (d[rkey][wi] || 0) > 0 && (!leafOnly || d[lkey][wi]));
    dirs.sort((a, b) => (b[rkey][wi] || 0) - (a[rkey][wi] || 0));
    dirs = dirs.slice(0, 60);
    if (!dirs.length) {
      dBody.innerHTML = `<tr><td colspan="4" class="empty">No directories matched this window.</td></tr>`;
    } else {
      for (const d of dirs) {
        const tr = document.createElement("tr");
        const tdP = document.createElement("td");
        tdP.className = "name-cell";
        const sp = document.createElement("span");
        sp.className = "name-link";
        sp.textContent = d.path;
        sp.title = d.path;
        sp.onclick = () => {
          const hit = findNodeByPath(DATA.tree, d.path);
          if (hit) {
            switchTab("map");
            const parts = [];
            let cur = DATA.tree;
            parts.push(cur);
            while (cur && cur.path !== hit.path) {
              const next = (cur.children || []).find((c) => c.is_dir && (hit.path === c.path || hit.path.startsWith(c.path.replace(/\/$/, "") + "/")));
              if (!next) break;
              parts.push(next);
              cur = next;
            }
            NODE_STACK = parts;
            CURRENT_NODE = hit;
            renderMap();
          } else {
            copyText(d.path, "Path copied");
          }
        };
        tdP.appendChild(sp);

        const tdA = document.createElement("td");
        tdA.className = "num";
        const b = document.createElement("button");
        b.className = "mini-btn";
        b.textContent = "Copy";
        b.onclick = () => copyText(d.path, "Path copied");
        tdA.appendChild(b);

        tr.appendChild(tdP);
        tr.insertAdjacentHTML("beforeend",
          `<td class="num" style="color:#ff6b71;font-weight:600;">${fmtBytes(d[rkey][wi])}</td>` +
          `<td class="num" style="color:var(--muted);">${fmtBytes(d.alloc)}</td>`
        );
        tr.appendChild(tdA);
        dBody.appendChild(tr);
      }
    }

    // Files
    const fBody = $("recFilesBody");
    fBody.innerHTML = "";
    const tsField = mode === "m" ? "mtime" : (mode === "c" ? "ctime" : null);
    let files = (DATA.recent_files[mode] || []).filter((f) => {
      const ts = tsField ? f[tsField] : Math.max(f.mtime, f.ctime);
      return ts >= cutoff;
    });
    files = files.slice(0, 80);
    if (!files.length) {
      fBody.innerHTML = `<tr><td colspan="4" class="empty">No large recent files in this window.</td></tr>`;
    } else {
      for (const f of files) {
        const ts = tsField ? f[tsField] : Math.max(f.mtime, f.ctime);
        const tr = document.createElement("tr");
        const tdP = document.createElement("td");
        tdP.className = "name-cell";
        tdP.title = `${f.path}\nmtime: ${fmtTime(f.mtime)}\nctime: ${fmtTime(f.ctime)}`;
        tdP.textContent = f.path;
        const tdA = document.createElement("td");
        tdA.className = "num";
        const b = document.createElement("button");
        b.className = "mini-btn";
        b.textContent = "Copy";
        b.onclick = () => copyText(f.path, "Path copied");
        tdA.appendChild(b);

        tr.appendChild(tdP);
        tr.insertAdjacentHTML("beforeend",
          `<td class="num">${fmtBytes(f.alloc)}</td>` +
          `<td class="num" style="color:var(--muted);">${fmtAge(ts)}</td>`
        );
        tr.appendChild(tdA);
        fBody.appendChild(tr);
      }
    }
  }

  function renderHotspots() {
    if (!DATA) return;
    const container = $("hotspotContainer");
    container.innerHTML = "";
    $("hotspotNote").textContent = DATA.is_root_user ? "root scan active" : "run with sudo for full /timeshift & /var access";
    const byCat = {};
    for (const h of DATA.hotspots || []) {
      (byCat[h.category] ||= []).push(h);
    }
    const order = ["System / Linux Mint", "AI / ML & Caches", "Dev Toolchains", "Games & Media", "Desktop / User"];
    const total = Math.max(1, (DATA.root_mount && DATA.root_mount.used) || DATA.bytes_scanned || 1);

    for (const cat of order) {
      const list = byCat[cat];
      if (!list || !list.length) continue;
      const hd = document.createElement("div");
      hd.className = "cat-heading";
      hd.textContent = cat;
      container.appendChild(hd);

      const grid = document.createElement("div");
      grid.className = "hotspot-grid";
      for (const h of list) {
        const card = document.createElement("div");
        const isBig = h.alloc >= 2 * 1024 * 1024 * 1024;
        card.className = "hcard" + (isBig ? " big" : "");
        const pct = Math.min(100, (h.alloc / total) * 100);

        let meta = `${h.files.toLocaleString()} files`;
        if (h.recent_7d) meta += ` · ${fmtBytes(h.recent_7d)} in 7d`;
        if (h.hardlinks_saved > 0) meta += ` · ${fmtBytes(h.hardlinks_saved)} hardlink-shared`;
        if (h.unreadable > 0) meta += ` · ${h.unreadable} unreadable (try sudo)`;

        card.innerHTML =
          `<div class="hcard-top"><span class="hcard-title">${esc(h.label)}</span><span class="hcard-size">${fmtBytes(h.alloc)}</span></div>` +
          `<div class="share-bar" style="width:100%;height:5px;margin:2px 0;"><span class="share-fill${isBig ? "" : " muted"}" style="display:block;width:${pct.toFixed(1)}%"></span></div>` +
          `<div class="hcard-path">${esc(h.path)}</div>` +
          `<div style="font-family:var(--mono);font-size:10px;color:var(--muted);">${esc(meta)}</div>`;
        const cmdBox = document.createElement("div");
        cmdBox.className = "hcard-cmd";
        const code = document.createElement("code");
        code.textContent = h.cmd;
        code.title = h.cmd;
        const cbtn = document.createElement("button");
        cbtn.className = "mini-btn";
        cbtn.textContent = "Copy";
        cbtn.onclick = () => copyText(h.cmd, "Command copied");
        cmdBox.appendChild(code);
        cmdBox.appendChild(cbtn);
        card.appendChild(cmdBox);
        grid.appendChild(card);
      }
      container.appendChild(grid);
    }

    // Artifacts
    const ab = $("artifactsBody");
    ab.innerHTML = "";
    const arts = DATA.artifacts || [];
    if (!arts.length) {
      ab.innerHTML = `<tr><td colspan="4" class="empty">No artifact folders ≥ 50 MiB found.</td></tr>`;
    } else {
      for (const a of arts) {
        const tr = document.createElement("tr");
        const tdP = document.createElement("td");
        tdP.className = "name-cell";
        tdP.title = a.path;
        tdP.innerHTML = `<span class="tag hot">${esc(a.name)}</span>`;
        const sp = document.createElement("span");
        sp.textContent = a.path;
        tdP.appendChild(sp);

        const tdAct = document.createElement("td");
        tdAct.className = "num";
        const btn = document.createElement("button");
        btn.className = "mini-btn";
        btn.textContent = "Copy";
        btn.onclick = () => copyText(a.path, "Path copied");
        tdAct.appendChild(btn);

        tr.appendChild(tdP);
        tr.insertAdjacentHTML("beforeend", `<td class="num">${fmtBytes(a.alloc)}</td><td class="num" style="color:var(--muted);">${a.files.toLocaleString()}</td>`);
        tr.appendChild(tdAct);
        ab.appendChild(tr);
      }
    }

    // Ollama
    const ob = $("ollamaBlock");
    if (DATA.ollama_models && DATA.ollama_models.length) {
      ob.innerHTML = `<div class="cat-heading" style="margin-top:0;">Ollama Models (ollama list)</div>` +
        `<table><thead><tr><th>Model</th><th class="num">Size</th><th class="num">Modified</th></tr></thead><tbody>` +
        DATA.ollama_models.map((m) => `<tr><td>${esc(m.name)}</td><td class="num">${esc(m.size)}</td><td class="num" style="color:var(--muted);">${esc(m.modified)}</td></tr>`).join("") +
        `</tbody></table>`;
    } else {
      ob.innerHTML = `<div class="cat-heading" style="margin-top:0;">Ollama Models</div><div class="empty" style="padding:8px;">None reported (ollama not running or not installed).</div>`;
    }

    // Deleted open
    const db = $("deletedOpenBlock");
    if (DATA.deleted_open && DATA.deleted_open.length) {
      db.innerHTML = `<div class="cat-heading">Deleted Files Still Held Open (lsof +L1)</div>` +
        `<table><thead><tr><th>Process</th><th class="num">Size</th><th>Path</th></tr></thead><tbody>` +
        DATA.deleted_open.map((d) => `<tr><td>${esc(d.cmd)} (${esc(d.pid)})</td><td class="num" style="color:#ff6b71;">${fmtBytes(d.size)}</td><td class="name-cell" title="${esc(d.name)}">${esc(d.name)}</td></tr>`).join("") +
        `</tbody></table>`;
    } else {
      db.innerHTML = `<div class="cat-heading">Deleted Files Still Held Open</div><div class="empty" style="padding:8px;">No large unlinked-open files detected${DATA.is_root_user ? "" : " (current user scope)"}.</div>`;
    }
  }

  function renderTypesAndGiants() {
    if (!DATA) return;
    const eb = $("extBody");
    eb.innerHTML = "";
    const total = Math.max(1, DATA.bytes_scanned);
    for (const e of DATA.extensions || []) {
      const pct = (e.alloc / total) * 100;
      eb.insertAdjacentHTML("beforeend",
        `<tr><td>${esc(e.ext)}</td><td class="num">${fmtBytes(e.alloc)}</td>` +
        `<td class="num"><span class="share-bar"><span class="share-fill${pct < 5 ? " muted" : ""}" style="display:block;width:${Math.min(100, pct).toFixed(1)}%"></span></span>${pct.toFixed(1)}%</td>` +
        `<td class="num" style="color:var(--muted);">${e.files.toLocaleString()}</td></tr>`
      );
    }
    renderGiants();
  }

  function renderGiants() {
    if (!DATA) return;
    const q = $("giantFilter").value.trim().toLowerCase();
    const gb = $("giantBody");
    gb.innerHTML = "";
    const list = (DATA.top_files || []).filter((f) => !q || f.path.toLowerCase().includes(q));
    if (!list.length) {
      gb.innerHTML = `<tr><td colspan="4" class="empty">No matches.</td></tr>`;
      return;
    }
    for (const f of list) {
      const tr = document.createElement("tr");
      const tdP = document.createElement("td");
      tdP.className = "name-cell";
      tdP.title = f.path;
      tdP.textContent = f.path;
      const tdA = document.createElement("td");
      tdA.className = "num";
      const b = document.createElement("button");
      b.className = "mini-btn";
      b.textContent = "Copy";
      b.onclick = () => copyText(f.path, "Path copied");
      tdA.appendChild(b);

      tr.appendChild(tdP);
      tr.insertAdjacentHTML("beforeend", `<td class="num">${fmtBytes(f.alloc)}</td><td class="num" style="color:var(--muted);">${fmtTime(f.mtime)}</td>`);
      tr.appendChild(tdA);
      gb.appendChild(tr);
    }
  }

  async function refreshSnapshots() {
    const r = await fetch("/api/snapshots");
    const snaps = await r.json();
    const sa = $("snapA"), sb = $("snapB");
    sa.innerHTML = ""; sb.innerHTML = "";
    const addOpt = (sel, val, label) => {
      const o = document.createElement("option");
      o.value = val; o.textContent = label;
      sel.appendChild(o);
    };
    addOpt(sb, "__current__", "Current live scan");
    for (const s of snaps) {
      const lbl = `${s.label} (${fmtTime(s.generated_at)} · ${fmtBytes(s.used ?? s.bytes_scanned)})`;
      addOpt(sa, s.id, lbl);
      addOpt(sb, s.id, lbl);
    }
    if (!snaps.length) {
      addOpt(sa, "", "(Save a snapshot first)");
      $("diffSummary").textContent = "Click 'Save Snapshot' in the top bar. Next time disk space drops, come back here to see the exact byte diff.";
      $("diffDirsBody").innerHTML = "";
      $("diffHsBody").innerHTML = "";
    } else {
      $("diffSummary").textContent = `${snaps.length} saved snapshot(s) in ~/.local/share/disk_xray/snapshots/`;
    }
  }

  async function runDiff() {
    const a = $("snapA").value, b = $("snapB").value;
    if (!a || !b) { toast("Save at least one snapshot first"); return; }
    const r = await fetch(`/api/diff?a=${encodeURIComponent(a)}&b=${encodeURIComponent(b)}`);
    const d = await r.json();
    if (d.error) { toast(d.error); return; }

    let sum = `Comparing "${d.a_meta.label}" → "${d.b_meta.label}" · Scanned delta: ${fmtBytes(d.scanned_delta, true)}`;
    if (d.used_delta !== null) sum += ` · Mount Used delta: ${fmtBytes(d.used_delta, true)}`;
    $("diffSummary").textContent = sum;

    const fill = (tbody, rows, labelFn) => {
      tbody.innerHTML = "";
      if (!rows.length) { tbody.innerHTML = `<tr><td colspan="4" class="empty">No differences.</td></tr>`; return; }
      for (const r of rows) {
        const cls = r.delta > 0 ? "delta-pos" : (r.delta < 0 ? "delta-neg" : "");
        tbody.insertAdjacentHTML("beforeend",
          `<tr><td class="name-cell" title="${esc(r.path)}">${esc(labelFn(r))}</td>` +
          `<td class="num" style="color:var(--muted);">${fmtBytes(r.a)}</td>` +
          `<td class="num" style="color:var(--muted);">${fmtBytes(r.b)}</td>` +
          `<td class="num ${cls}">${fmtBytes(r.delta, true)}</td></tr>`
        );
      }
    };
    fill($("diffDirsBody"), d.dirs, (r) => r.path);
    fill($("diffHsBody"), d.hotspots, (r) => r.label);
  }

  function switchTab(tab) {
    ACTIVE_TAB = tab;
    document.querySelectorAll(".tab").forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
    ["map", "recent", "hotspots", "types", "diff"].forEach((t) => {
      $("tab-" + t).classList.toggle("hidden", t !== tab);
    });
    if (tab === "map") requestAnimationFrame(renderTreemap);
    if (tab === "diff") refreshSnapshots();
  }

  async function loadData() {
    const r = await fetch("/api/data");
    if (!r.ok) return;
    DATA = await r.json();
    CURRENT_NODE = DATA.tree;
    NODE_STACK = [DATA.tree];
    $("progressBox").classList.add("hidden");
    $("mainApp").classList.remove("hidden");
    $("statusDot").className = "dot idle";
    renderHeaderAndGauge();
    renderMap();
    renderRecent();
    renderHotspots();
    renderTypesAndGiants();
  }

  async function pollStatus() {
    try {
      const r = await fetch("/api/status");
      const st = await r.json();
      if (st.error) {
        $("statusDot").className = "dot";
        $("progressBox").classList.remove("hidden");
        $("progStats").textContent = "Error: " + st.error;
        clearInterval(POLL_TIMER); POLL_TIMER = null;
        return;
      }
      if (st.running) {
        $("statusDot").className = "dot scanning";
        $("progressBox").classList.remove("hidden");
        $("mainApp").classList.add("hidden");
        $("progStats").textContent =
          `${st.phase} · ${st.files_scanned.toLocaleString()} files · ${st.dirs_scanned.toLocaleString()} dirs · ${fmtBytes(st.bytes_scanned)} · ${st.elapsed_s}s`;
        $("progPath").textContent = st.current_path || "";
      } else if (st.done) {
        clearInterval(POLL_TIMER); POLL_TIMER = null;
        await loadData();
      }
    } catch { /* retry */ }
  }

  async function startScan(path, crossFs) {
    $("progressBox").classList.remove("hidden");
    $("mainApp").classList.add("hidden");
    $("statusDot").className = "dot scanning";
    $("progStats").textContent = "Starting scan...";
    const r = await fetch("/api/rescan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ path, cross_fs: !!crossFs }),
    });
    const j = await r.json();
    if (j.error) { toast(j.error); return; }
    if (POLL_TIMER) clearInterval(POLL_TIMER);
    POLL_TIMER = setInterval(pollStatus, 300);
    pollStatus();
  }

  // Events
  document.querySelectorAll(".tab").forEach((b) => b.onclick = () => switchTab(b.dataset.tab));
  $("scanBtn").onclick = () => startScan($("targetInput").value.trim(), $("crossFsChk").checked);
  $("rescanBtn").onclick = () => startScan(DATA ? DATA.root_path : $("targetInput").value.trim(), $("crossFsChk").checked);
  $("mountSelect").onchange = () => { $("targetInput").value = $("mountSelect").value; };
  $("unitBtn").onclick = () => {
    BASE_UNIT = BASE_UNIT === 1024 ? 1000 : 1024;
    $("unitBtn").textContent = BASE_UNIT === 1024 ? "GiB" : "GB";
    if (DATA) { renderHeaderAndGauge(); renderMap(); renderRecent(); renderHotspots(); renderTypesAndGiants(); }
  };
  $("snapBtn").onclick = async () => {
    if (!DATA) return;
    const label = prompt("Optional snapshot label (e.g. 'before cleanup'):", "");
    if (label === null) return;
    const r = await fetch("/api/snapshot", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ label }),
    });
    const j = await r.json();
    if (j.error) toast(j.error);
    else { toast("Snapshot saved: " + j.id); if (ACTIVE_TAB === "diff") refreshSnapshots(); }
  };
  $("exportBtn").onclick = () => {
    if (!DATA) return;
    const blob = new Blob([JSON.stringify(DATA, null, 2)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `disk-xray-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(a.href);
  };
  $("upBtn").onclick = goUp;
  $("copyDirBtn").onclick = () => CURRENT_NODE && copyText(CURRENT_NODE.path, "Path copied");
  $("openDirBtn").onclick = async () => {
    if (!CURRENT_NODE) return;
    const r = await fetch("/api/open", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ path: CURRENT_NODE.path }),
    });
    const j = await r.json();
    if (j.error) toast(j.error); else toast("Opened folder");
  };
  $("metricSelect").onchange = renderMap;
  $("mapWindowSelect").onchange = renderMap;
  $("mapFilter").oninput = renderMap;
  $("recWindow").onchange = renderRecent;
  $("recMode").onchange = renderRecent;
  $("leafOnlyChk").onchange = renderRecent;
  $("giantFilter").oninput = renderGiants;
  $("runDiffBtn").onclick = runDiff;
  $("modalClose").onclick = () => $("modalBg").classList.add("hidden");
  $("modalBg").onclick = (e) => { if (e.target === $("modalBg")) $("modalBg").classList.add("hidden"); };

  document.querySelectorAll("th[data-sort]").forEach((th) => {
    th.onclick = () => {
      const k = th.dataset.sort;
      if (SORT_KEY === k) SORT_DIR *= -1;
      else { SORT_KEY = k; SORT_DIR = k === "name" ? 1 : -1; }
      renderMapTable();
    };
  });

  // Keyboard shortcuts (Vimium-friendly)
  document.addEventListener("keydown", (e) => {
    const inInput = ["INPUT", "TEXTAREA", "SELECT"].includes(document.activeElement.tagName);
    if (e.key === "Escape") {
      if (!$("modalBg").classList.contains("hidden")) { $("modalBg").classList.add("hidden"); return; }
      if (inInput) { document.activeElement.value = ""; document.activeElement.blur(); renderMap(); renderGiants(); return; }
      return;
    }
    if (inInput) return;
    if (e.key === "1") switchTab("map");
    else if (e.key === "2") switchTab("recent");
    else if (e.key === "3") switchTab("hotspots");
    else if (e.key === "4") switchTab("types");
    else if (e.key === "5") switchTab("diff");
    else if (e.key === "u" || e.key === "Backspace") { if (ACTIVE_TAB === "map") { e.preventDefault(); goUp(); } }
    else if (e.key === "r") startScan(DATA ? DATA.root_path : $("targetInput").value.trim(), $("crossFsChk").checked);
    else if (e.key === "/") {
      e.preventDefault();
      if (ACTIVE_TAB === "types") $("giantFilter").focus();
      else { switchTab("map"); $("mapFilter").focus(); }
    }
  });

  // Responsive reflow (great for i3 window resizing)
  let resizeTid = null;
  new ResizeObserver(() => {
    clearTimeout(resizeTid);
    resizeTid = setTimeout(() => { if (ACTIVE_TAB === "map" && DATA) renderTreemap(); }, 60);
  }).observe($("treemap"));

  // Boot
  POLL_TIMER = setInterval(pollStatus, 300);
  pollStatus();
})();
</script>
</body>
</html>
"""


def make_handler(state):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return  # keep terminal clean

        def _check_host(self):
            host = (self.headers.get("Host") or "").split(":")[0].lower()
            if host not in ("127.0.0.1", "localhost", ""):
                self.send_error(403, "Forbidden Host")
                return False
            return True

        def _send_json(self, obj, status=200):
            body = json.dumps(obj).encode("utf-8")
            try:
                self.send_response(status)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

        def _send_html(self, html_str):
            body = html_str.encode("utf-8")
            try:
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

        def _read_json_body(self):
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                return None
            if length < 0 or length > 64 * 1024:
                return None
            raw = self.rfile.read(length) if length else b"{}"
            try:
                return json.loads(raw.decode("utf-8"))
            except Exception:
                return None

        def do_GET(self):
            if not self._check_host():
                return
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query)

            if parsed.path == "/":
                self._send_html(HTML_PAGE)
            elif parsed.path == "/api/status":
                with state.lock:
                    self._send_json(dict(state.progress))
            elif parsed.path == "/api/data":
                with state.lock:
                    if state.data is None:
                        self._send_json({"error": "No scan data yet"}, 404)
                        return
                    data_ref = state.data
                self._send_json(data_ref)
            elif parsed.path == "/api/listdir":
                target = (qs.get("path") or [""])[0]
                if not target or not os.path.isabs(target):
                    self._send_json({"error": "Invalid path"}, 400)
                    return
                rpath = os.path.realpath(target)
                with state.lock:
                    cross_fs = state.cross_fs
                self._send_json(live_list_dir(rpath, cross_fs=cross_fs))
            elif parsed.path == "/api/snapshots":
                self._send_json(list_snapshots())
            elif parsed.path == "/api/diff":
                a = (qs.get("a") or [""])[0]
                b = (qs.get("b") or [""])[0]
                with state.lock:
                    cur = state.data
                sa = load_snapshot(a, cur)
                sb = load_snapshot(b, cur)
                if not sa or not sb:
                    self._send_json({"error": "Snapshot not found"}, 404)
                    return
                self._send_json(compute_diff(sa, sb))
            else:
                self.send_error(404, "Not Found")

        def do_POST(self):
            if not self._check_host():
                return
            parsed = urllib.parse.urlparse(self.path)
            body = self._read_json_body()
            if body is None:
                self._send_json({"error": "Invalid JSON body"}, 400)
                return

            if parsed.path == "/api/rescan":
                target = str(body.get("path") or "").strip()
                if not target or not os.path.isdir(target):
                    self._send_json({"error": f"Invalid directory: {target}"}, 400)
                    return
                cross_fs = bool(body.get("cross_fs", False))
                state.start_scan(target, cross_fs=cross_fs)
                self._send_json({"ok": True})
            elif parsed.path == "/api/snapshot":
                with state.lock:
                    cur = state.data
                if not cur:
                    self._send_json({"error": "Wait for scan to finish"}, 400)
                    return
                snap = save_snapshot_file(cur, str(body.get("label", "")))
                self._send_json({"ok": True, "id": snap["id"]})
            elif parsed.path == "/api/open":
                if os.geteuid() == 0:
                    self._send_json({"error": "Disabled when running with sudo"}, 403)
                    return
                target = str(body.get("path") or "")
                if not target or not os.path.isdir(target):
                    self._send_json({"error": "Not a directory"}, 400)
                    return
                try:
                    subprocess.Popen(
                        ["xdg-open", target],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        start_new_session=True,
                    )
                    self._send_json({"ok": True})
                except OSError as e:
                    self._send_json({"error": str(e)}, 500)
            else:
                self.send_error(404, "Not Found")

    return Handler


class ReusableThreadingServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def main():
    parser = argparse.ArgumentParser(description="Single-file Linux disk analyzer & local web UI")
    parser.add_argument("--path", default=None, help="Directory to scan (defaults to ~, or / with --root or sudo)")
    parser.add_argument("--root", action="store_true", help="Scan / (same as --path /)")
    parser.add_argument("--cross-fs", action="store_true", help="Cross filesystem boundaries (e.g. if /home is a separate partition)")
    parser.add_argument("--depth", type=int, default=5, help="In-memory tree depth before on-demand drilling (default: 5)")
    parser.add_argument("--port", type=int, default=8787, help="Port on 127.0.0.1 (auto-fallback if busy)")
    parser.add_argument("--no-open", action="store_true", help="Do not auto-open browser")
    args = parser.parse_args()

    if args.path:
        target = args.path
    elif args.root or os.geteuid() == 0:
        target = "/"
    else:
        target = USER_HOME

    target = os.path.realpath(target)
    if not os.path.isdir(target):
        print(f"Error: {target} is not a directory", file=sys.stderr)
        sys.exit(1)

    state = ScannerState(target, max_depth=args.depth, cross_fs=args.cross_fs)
    handler = make_handler(state)

    try:
        server = ReusableThreadingServer(("127.0.0.1", args.port), handler)
    except OSError:
        server = ReusableThreadingServer(("127.0.0.1", 0), handler)

    port = server.server_address[1]
    url = f"http://127.0.0.1:{port}/"
    print(f"DISK X-RAY running at {url}")
    print(f"Scanning: {target}  (Ctrl+C to stop)")

    state.start_scan(target, max_depth=args.depth, cross_fs=args.cross_fs)

    if not args.no_open:
        threading.Timer(0.4, lambda: webbrowser.open(url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()

