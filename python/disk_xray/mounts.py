"""Real Linux mount enumeration and virtual filesystem filtering."""

from __future__ import annotations

import os
import shutil
from typing import Any

VIRTUAL_FS_TYPES = {
    "proc", "sysfs", "devtmpfs", "devpts", "tmpfs", "cgroup", "cgroup2",
    "squashfs", "overlay", "fuse.portal", "nsfs", "tracefs", "debugfs",
    "securityfs", "pstore", "bpf", "mqueue", "hugetlbfs", "configfs",
    "fusectl", "autofs", "rpc_pipefs", "efivarfs", "binfmt_misc",
    "ramfs", "fuse.gvfsd-fuse", "fuse.lxcfs",
}

VIRTUAL_PREFIXES = ("/proc", "/sys", "/dev", "/run", "/snap")
REAL_FS_TYPES = ("btrfs", "zfs", "ext4", "ext3", "ext2", "xfs", "f2fs", "ntfs3", "vfat", "fuseblk", "exfat")


def is_virtual_path(target: str) -> bool:
    for prefix in VIRTUAL_PREFIXES:
        if target == prefix or target.startswith(prefix + "/"):
            return True
    return False


def get_real_mounts() -> list[dict[str, Any]]:
    mounts: list[dict[str, Any]] = []
    seen: set[str] = set()
    try:
        with open("/proc/mounts", "r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) < 3:
                    continue
                dev, mnt, fstype = parts[0], parts[1], parts[2]
                mnt = mnt.replace("\\040", " ").replace("\\011", "\t").replace("\\012", "\n").replace("\\134", "\\")
                if fstype in VIRTUAL_FS_TYPES or is_virtual_path(mnt):
                    continue
                if not dev.startswith("/dev/") and fstype not in REAL_FS_TYPES:
                    continue
                if mnt in seen:
                    continue
                seen.add(mnt)
                try:
                    sv = os.statvfs(mnt)
                    total = sv.f_blocks * sv.f_frsize
                    if total <= 0:
                        continue
                    free_all = sv.f_bfree * sv.f_frsize
                    avail = sv.f_bavail * sv.f_frsize
                    inodes_total = sv.f_files if sv.f_files > 0 else None
                    inodes_avail = sv.f_ffree if sv.f_files > 0 else None
                    mounts.append({
                        "mount": mnt,
                        "device": dev,
                        "fstype": fstype,
                        "total": total,
                        "used": max(0, total - free_all),
                        "avail": max(0, avail),
                        "reserved": max(0, free_all - avail),
                        "inodes_total": inodes_total,
                        "inodes_avail": inodes_avail,
                        "inodes_used": (inodes_total - inodes_avail) if (inodes_total is not None and inodes_avail is not None) else None,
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


def get_mount_for_path(target: str, mounts: list[dict[str, Any]] | None = None) -> dict[str, Any] | None:
    resolved = os.path.realpath(target)
    best: dict[str, Any] | None = None
    for m in mounts if mounts is not None else get_real_mounts():
        mp = m["mount"]
        if resolved == mp or mp == "/" or resolved.startswith(mp.rstrip("/") + "/"):
            if best is None or len(mp) > len(best["mount"]):
                best = m
    return best
