"""Opt-in two-stage read-only SHA-256 duplicate finder."""

from __future__ import annotations

import hashlib
import os
import stat
import threading
import time
from typing import Any

from .mounts import is_virtual_path
from .redactor import PrivacyRedactor

PARTIAL_CHUNK = 64 * 1024


def _hash_partial(file_path: str, size: int) -> str:
    h = hashlib.sha256()
    with open(file_path, "rb") as fh:
        h.update(fh.read(min(PARTIAL_CHUNK, size)))
        if size > PARTIAL_CHUNK:
            fh.seek(max(0, size - PARTIAL_CHUNK))
            h.update(fh.read(PARTIAL_CHUNK))
    return h.hexdigest()


def _hash_full(file_path: str) -> str:
    h = hashlib.sha256()
    with open(file_path, "rb") as fh:
        while True:
            chunk = fh.read(256 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


class DuplicateScanner:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self._cancel_id = 0
        self.status: dict[str, Any] = {
            "running": False,
            "done": False,
            "cancelled": False,
            "phase": "idle",
            "root_path": "",
            "min_bytes": 1024 * 1024,
            "candidates_found": 0,
            "files_hashed": 0,
            "groups_found": 0,
            "reclaimable_total": 0,
            "skipped_sensitive": 0,
            "skipped_unreadable": 0,
            "elapsed_s": 0.0,
            "error": None,
            "groups": [],
        }

    def cancel(self) -> None:
        with self.lock:
            self._cancel_id += 1
            self.status["running"] = False
            self.status["cancelled"] = True
            self.status["phase"] = "cancelled"

    def start(self, root_path: str, min_bytes: int, redactor: PrivacyRedactor, cross_fs: bool = False) -> None:
        with self.lock:
            self._cancel_id += 1
            job_id = self._cancel_id
            safe_min = max(1024, int(min_bytes))
            self.status = {
                "running": True, "done": False, "cancelled": False,
                "phase": "grouping by exact size", "root_path": root_path, "min_bytes": safe_min,
                "candidates_found": 0, "files_hashed": 0, "groups_found": 0,
                "reclaimable_total": 0, "skipped_sensitive": 0, "skipped_unreadable": 0,
                "elapsed_s": 0.0, "error": None, "groups": [],
            }
        threading.Thread(target=self.run_sync, args=(job_id, root_path, safe_min, redactor, cross_fs), daemon=True).start()

    def find_sync(self, root_path: str, min_bytes: int, redactor: PrivacyRedactor, cross_fs: bool = False) -> list[dict[str, Any]]:
        with self.lock:
            self._cancel_id += 1
            job_id = self._cancel_id
            safe_min = max(1024, int(min_bytes))
            self.status.update({
                "running": True, "done": False, "cancelled": False,
                "phase": "grouping by exact size", "root_path": root_path, "min_bytes": safe_min,
            })
        return self.run_sync(job_id, root_path, safe_min, redactor, cross_fs)

    def run_sync(self, job_id: int, root_path: str, min_bytes: int, redactor: PrivacyRedactor, cross_fs: bool = False) -> list[dict[str, Any]]:
        t0 = time.monotonic()
        try:
            root_dev = os.stat(root_path).st_dev
            seen_inodes: set[tuple[int, int]] = set()
            size_buckets: dict[int, list[str]] = {}
            stack = [root_path]
            skipped_sensitive = skipped_unreadable = 0

            while stack:
                if self._cancel_id != job_id:
                    return []
                cur = stack.pop()
                try:
                    with os.scandir(cur) as it:
                        for entry in it:
                            try:
                                st = entry.stat(follow_symlinks=False)
                            except OSError:
                                skipped_unreadable += 1
                                continue
                            if stat.S_ISLNK(st.st_mode):
                                continue
                            if stat.S_ISDIR(st.st_mode):
                                if is_virtual_path(entry.path):
                                    continue
                                if not cross_fs and st.st_dev != root_dev:
                                    continue
                                stack.append(entry.path)
                            elif stat.S_ISREG(st.st_mode) and st.st_size >= min_bytes:
                                if redactor.is_sensitive_path(entry.path):
                                    skipped_sensitive += 1
                                    continue
                                if st.st_nlink > 1:
                                    key = (st.st_dev, st.st_ino)
                                    if key in seen_inodes:
                                        continue
                                    seen_inodes.add(key)
                                size_buckets.setdefault(st.st_size, []).append(entry.path)
                except OSError:
                    skipped_unreadable += 1

            candidates = [(sz, paths) for sz, paths in size_buckets.items() if len(paths) > 1]
            hashed = 0
            partial_buckets: dict[tuple[int, str], list[str]] = {}
            for sz, paths in candidates:
                if self._cancel_id != job_id:
                    return []
                for p in paths:
                    try:
                        ph = _hash_partial(p, sz)
                        hashed += 1
                        partial_buckets.setdefault((sz, ph), []).append(p)
                    except OSError:
                        skipped_unreadable += 1

            full_buckets: dict[tuple[int, str], list[str]] = {}
            for (sz, _ph), paths in partial_buckets.items():
                if len(paths) < 2:
                    continue
                if self._cancel_id != job_id:
                    return []
                for p in paths:
                    try:
                        fh = _hash_full(p)
                        hashed += 1
                        full_buckets.setdefault((sz, fh), []).append(p)
                    except OSError:
                        skipped_unreadable += 1

            groups: list[dict[str, Any]] = []
            reclaimable_total = 0
            for (sz, fh), paths in full_buckets.items():
                if len(paths) < 2:
                    continue
                rec = sz * (len(paths) - 1)
                reclaimable_total += rec
                groups.append({"hash": fh[:16], "size": sz, "count": len(paths), "reclaimable": rec, "paths": sorted(paths)})
            groups.sort(key=lambda g: -g["reclaimable"])

            with self.lock:
                self.status.update({
                    "running": False, "done": True, "phase": "complete",
                    "candidates_found": sum(len(p) for _, p in candidates),
                    "files_hashed": hashed, "groups_found": len(groups),
                    "reclaimable_total": reclaimable_total,
                    "skipped_sensitive": skipped_sensitive,
                    "skipped_unreadable": skipped_unreadable,
                    "elapsed_s": round(time.monotonic() - t0, 2),
                    "groups": groups[:150],
                })
            return groups
        except Exception as exc:
            with self.lock:
                if self._cancel_id == job_id:
                    self.status["running"] = False
                    self.status["error"] = str(exc)
            return []
