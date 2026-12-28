"""Unit tests for the zero-dependency modular disk_xray Python 3 package."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "python"))

from disk_xray.config import AppConfig, init_local_config, is_within_allowed_roots
from disk_xray.duplicates import DuplicateScanner
from disk_xray.redactor import PrivacyRedactor
from disk_xray.scanner import ScannerState
from disk_xray.snapshots import compute_diff, delete_snapshot, resolve_safe_snapshot_path, save_snapshot


def make_test_config(tmp: Path) -> AppConfig:
    return AppConfig(
        host="127.0.0.1",
        port=8787,
        auth_token="",
        default_path=str(tmp),
        allowed_roots=[str(tmp)],
        state_dir=tmp / "snapshots",
        config_path=tmp / "config.json",
        max_depth=5,
        cross_fs=False,
        redact_default=False,
        allow_open=False,
        user_home="/home/alice",
        real_uid=os.getuid(),
        real_gid=os.getgid(),
        is_root_user=False,
    )


class TestDiskXray(unittest.TestCase):
    def test_hardlink_dedup_hygiene_and_hidden(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "empty_dir").mkdir()
            sub = root / "sub"
            sub.mkdir()

            f1 = sub / "primary.bin"
            f1.write_bytes(b"A" * 8192)
            f2 = sub / "hardlink.bin"
            os.link(f1, f2)

            hidden = root / ".secret_dotfile"
            hidden.write_bytes(b"B" * 2048)

            broken = root / "dangling"
            os.symlink(str(root / "does_not_exist"), broken)

            cfg = make_test_config(root)
            scanner = ScannerState(cfg)
            payload = scanner.scan_sync(str(root), max_depth=5, cross_fs=False)
            self.assertIsNotNone(payload)
            assert payload is not None
            self.assertEqual(payload["files_scanned"], 2)  # primary + hidden (hardlink deduped)
            self.assertGreater(payload["hardlinks_saved"], 0)
            self.assertEqual(payload["broken_symlinks_count"], 1)
            self.assertEqual(payload["empty_dirs_count"], 1)
            self.assertEqual(payload["hidden_files_count"], 1)

    def test_duplicate_finder_skips_sensitive_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            content = b"X" * 4096
            (root / "a.dat").write_bytes(content)
            (root / "b.dat").write_bytes(content)
            ssh = root / ".ssh"
            ssh.mkdir()
            (ssh / "key_copy").write_bytes(content)

            redactor = PrivacyRedactor(home_dir="/home/alice", username="alice", hostname="box")
            dup = DuplicateScanner()
            groups = dup.find_sync(str(root), 1024, redactor, False)
            self.assertEqual(len(groups), 1)
            self.assertEqual(groups[0]["count"], 2)
            self.assertEqual(dup.status["skipped_sensitive"], 1)

    def test_redactor_is_deterministic_and_masks_user(self) -> None:
        red = PrivacyRedactor(home_dir="/home/alice", username="alice", hostname="laptop-01")
        p1 = red.redact_string("/home/alice/.gnupg/private-keys")
        p2 = red.redact_string("/home/alice/.gnupg/private-keys")
        self.assertEqual(p1, p2)
        self.assertNotIn("alice", p1)
        self.assertNotIn("private-keys", p1)
        self.assertTrue(red.is_sensitive_path("/home/alice/.env"))

    def test_snapshot_path_confinement_and_diff(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = make_test_config(root)
            self.assertIsNone(resolve_safe_snapshot_path(cfg.state_dir, "../escape.json"))
            self.assertIsNone(resolve_safe_snapshot_path(cfg.state_dir, "nested/escape.json"))
            self.assertFalse(is_within_allowed_roots("/etc/passwd", cfg.allowed_roots))

            base = {
                "generated_at": 1700000000.0,
                "root_path": str(root),
                "bytes_scanned": 1000,
                "files_scanned": 2,
                "root_mount": {"used": 5000, "avail": 5000},
                "top_dirs_map": {str(root): 1000},
                "signals": [{"path": "/var/log", "label": "Logs", "alloc": 200}],
            }
            s1 = save_snapshot(cfg, base, "before")
            s2 = save_snapshot(cfg, {**base, "generated_at": 1700000600.0, "bytes_scanned": 1800, "root_mount": {"used": 5800, "avail": 4200}, "top_dirs_map": {str(root): 1800}}, "after")
            diff = compute_diff(s1, s2)
            self.assertEqual(diff["scanned_delta"], 800)
            self.assertEqual(diff["used_delta"], 800)
            self.assertTrue(delete_snapshot(cfg.state_dir, s1["id"]))
            self.assertTrue(delete_snapshot(cfg.state_dir, s2["id"]))

    def test_init_local_config_is_idempotent(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = make_test_config(Path(td))
            first = init_local_config(cfg)
            second = init_local_config(cfg)
            self.assertTrue(first["created"])
            self.assertFalse(second["created"])


if __name__ == "__main__":
    unittest.main()
