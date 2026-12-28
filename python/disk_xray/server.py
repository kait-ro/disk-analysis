"""Threaded localhost HTTP API server matching the Express Disk X-Ray contract."""

from __future__ import annotations

import hmac
import http.server
import json
import mimetypes
import os
import re
import socketserver
import subprocess
import urllib.parse
from pathlib import Path
from typing import Any

from .config import DEFAULT_ARTIFACT_DIR_NAMES, AppConfig, init_local_config, is_within_allowed_roots, load_local_config
from .discovery import lookup_package_owner
from .duplicates import DuplicateScanner
from .redactor import PrivacyRedactor
from .scanner import ScannerState, live_list_dir
from .snapshots import compute_diff, delete_snapshot, list_snapshots, load_snapshot, save_snapshot


def make_handler(cfg: AppConfig, state: ScannerState, static_dir: Path | None = None) -> type[http.server.BaseHTTPRequestHandler]:
    duplicates = DuplicateScanner()

    def make_redactor() -> PrivacyRedactor:
        return PrivacyRedactor(
            home_dir=cfg.user_home,
            extra_patterns=list(cfg.local_config.get("redaction_patterns", [])),
        )

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _check_host(self) -> bool:
            host = (self.headers.get("Host") or "").split(":")[0].lower()
            if host not in ("127.0.0.1", "localhost", ""):
                self.send_error(403, "Forbidden Host")
                return False
            return True

        def _check_auth(self) -> bool:
            if not cfg.auth_token:
                return True
            header = self.headers.get("Authorization") or ""
            if not header.lower().startswith("bearer "):
                self._send_json({"error": "Unauthorized"}, 401)
                return False
            token = header.split(" ", 1)[1].strip()
            if not hmac.compare_digest(token, cfg.auth_token):
                self._send_json({"error": "Unauthorized"}, 401)
                return False
            return True

        def _wants_redact(self, qs: dict[str, list[str]]) -> bool:
            raw = (qs.get("redact") or [""])[0].lower()
            if raw in ("1", "true"):
                return True
            if raw in ("0", "false"):
                return False
            hdr = (self.headers.get("X-Disk-Xray-Redact") or "").lower()
            if hdr in ("1", "true"):
                return True
            if hdr in ("0", "false"):
                return False
            return cfg.redact_default

        def _send_json(self, payload: Any, status: int = 200, extra_headers: dict[str, str] | None = None) -> None:
            body = json.dumps(payload).encode("utf-8")
            try:
                self.send_response(status)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Referrer-Policy", "no-referrer")
                if extra_headers:
                    for k, v in extra_headers.items():
                        self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

        def _read_json(self) -> dict[str, Any] | None:
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                return None
            if length < 0 or length > 128 * 1024:
                return None
            raw = self.rfile.read(length) if length else b"{}"
            try:
                parsed = json.loads(raw.decode("utf-8"))
                return parsed if isinstance(parsed, dict) else None
            except Exception:
                return None

        def _serve_static(self, rel_path: str) -> None:
            if not static_dir or not static_dir.is_dir():
                self._send_json({"service": "disk-xray", "api_version": "2.0", "status": "ok"})
                return
            clean = rel_path.lstrip("/") or "index.html"
            candidate = (static_dir / clean).resolve()
            if not str(candidate).startswith(str(static_dir.resolve()) + "/") or not candidate.is_file():
                candidate = static_dir / "index.html"
            if not candidate.is_file():
                self.send_error(404, "Not Found")
                return
            ctype, _ = mimetypes.guess_type(str(candidate))
            body = candidate.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", ctype or "application/octet-stream")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            if not self._check_host():
                return
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            if not parsed.path.startswith("/api/"):
                self._serve_static(parsed.path)
                return
            if not self._check_auth():
                return
            redact = self._wants_redact(qs)
            redactor = make_redactor()

            if parsed.path == "/api/status":
                with state.lock:
                    snap = dict(state.progress)
                if redact:
                    snap["root_path"] = redactor.redact_string(snap["root_path"])
                    snap["current_path"] = redactor.redact_string(snap["current_path"])
                self._send_json(snap)
            elif parsed.path == "/api/data":
                with state.lock:
                    cur = state.data
                if not cur:
                    self._send_json({"error": "No scan data yet"}, 404)
                    return
                if redact:
                    masked = redactor.redact_deep(cur)
                    masked["redaction_active"] = True
                    masked["redaction_rules_count"] = redactor.rule_count
                    self._send_json(masked)
                else:
                    self._send_json(cur)
            elif parsed.path in ("/api/listdir", "/api/expand"):
                target = (qs.get("path") or [""])[0]
                if not target or not os.path.isabs(target):
                    self._send_json({"error": "Absolute path required"}, 400)
                    return
                if not is_within_allowed_roots(target, cfg.allowed_roots):
                    self._send_json({"error": "Path outside DISK_XRAY_ALLOWED_ROOTS"}, 403)
                    return
                limit = 2000 if parsed.path == "/api/expand" else int((qs.get("limit") or ["500"])[0] or 500)
                res = live_list_dir(target, cross_fs=state.cross_fs, limit=limit)
                if "error" in res:
                    self._send_json(res, 400)
                else:
                    self._send_json(redactor.redact_deep(res) if redact else res)
            elif parsed.path == "/api/subtree":
                with state.lock:
                    cur = state.data
                    files = list(state.flat_files)
                if not cur:
                    self._send_json({"error": "No scan data yet"}, 404)
                    return
                q = (qs.get("q") or [""])[0].strip()
                use_rx = (qs.get("regex") or ["0"])[0].lower() in ("1", "true")
                ext = (qs.get("ext") or [""])[0].strip().lower()
                min_b = int((qs.get("min_bytes") or ["0"])[0] or 0)
                sparse_only = (qs.get("sparse") or ["0"])[0].lower() in ("1", "true")
                hidden_only = (qs.get("hidden") or ["0"])[0].lower() in ("1", "true")
                hl_only = (qs.get("hardlinked") or ["0"])[0].lower() in ("1", "true")
                limit = max(10, min(1000, int((qs.get("limit") or ["300"])[0] or 300)))
                rx = None
                if q and use_rx:
                    try:
                        rx = re.compile(q, re.IGNORECASE)
                    except re.error:
                        self._send_json({"error": "Invalid regular expression"}, 400)
                        return
                matched = []
                ql = q.lower()
                for f in files:
                    if min_b and f["alloc"] < min_b and f["app"] < min_b:
                        continue
                    if ext and f.get("ext", "").lower() != ext:
                        continue
                    if sparse_only and f.get("sparse_delta", 0) <= 65536:
                        continue
                    if hidden_only and not f.get("hidden"):
                        continue
                    if hl_only and f.get("nlink", 1) <= 1:
                        continue
                    if q:
                        if rx and not rx.search(f["path"]):
                            continue
                        if not rx and ql not in f["path"].lower():
                            continue
                    matched.append(f)
                out = {"root_path": cur["root_path"], "total_matched": len(matched), "truncated": len(matched) > limit, "items": matched[:limit]}
                self._send_json(redactor.redact_deep(out) if redact else out)
            elif parsed.path == "/api/duplicates":
                with duplicates.lock:
                    st = dict(duplicates.status)
                self._send_json(redactor.redact_deep(st) if redact else st)
            elif parsed.path == "/api/package-owner":
                target = (qs.get("path") or [""])[0]
                if not target or not os.path.isabs(target):
                    self._send_json({"error": "Absolute path required"}, 400)
                    return
                if not is_within_allowed_roots(target, cfg.allowed_roots):
                    self._send_json({"error": "Path outside DISK_XRAY_ALLOWED_ROOTS"}, 403)
                    return
                res = lookup_package_owner(target)
                self._send_json(redactor.redact_deep(res) if redact else res)
            elif parsed.path == "/api/snapshots":
                items = list_snapshots(cfg.state_dir)
                self._send_json(redactor.redact_deep(items) if redact else items)
            elif parsed.path == "/api/diff":
                a = (qs.get("a") or [""])[0]
                b = (qs.get("b") or [""])[0]
                with state.lock:
                    cur = state.data
                sa = load_snapshot(cfg.state_dir, a, cur)
                sb = load_snapshot(cfg.state_dir, b, cur)
                if not sa or not sb:
                    self._send_json({"error": "Snapshot not found"}, 404)
                    return
                diff = compute_diff(sa, sb)
                self._send_json(redactor.redact_deep(diff) if redact else diff)
            elif parsed.path == "/api/config":
                local_cfg, exists = load_local_config(cfg.config_path)
                cfg.local_config = local_cfg
                cfg.config_exists = exists
                self._send_json({
                    "backend": "python",
                    "auth_required": bool(cfg.auth_token),
                    "allow_open": cfg.allow_open,
                    "is_root_user": cfg.is_root_user,
                    "default_path": redactor.redact_string(cfg.default_path) if redact else cfg.default_path,
                    "allowed_roots": [redactor.redact_string(r) for r in cfg.allowed_roots] if redact else cfg.allowed_roots,
                    "state_dir": redactor.redact_string(str(cfg.state_dir)) if redact else str(cfg.state_dir),
                    "config_path": redactor.redact_string(str(cfg.config_path)) if redact else str(cfg.config_path),
                    "config_exists": exists,
                    "max_depth": state.max_depth,
                    "cross_fs": state.cross_fs,
                    "redact_default": cfg.redact_default,
                    "proxy_active": False,
                    "redaction_patterns": redactor.pattern_summary(),
                    "artifact_dir_names": local_cfg.get("artifact_dir_names", DEFAULT_ARTIFACT_DIR_NAMES),
                    "ignore_globs": local_cfg.get("ignore_globs", []),
                    "custom_signals": local_cfg.get("custom_signals", []),
                    "env_keys_reference": [],
                })
            elif parsed.path == "/api/export":
                with state.lock:
                    cur = state.data
                if not cur:
                    self._send_json({"error": "No scan data yet"}, 404)
                    return
                out = redactor.redact_deep(cur) if redact else cur
                self._send_json(out, extra_headers={"Content-Disposition": 'attachment; filename="disk-xray-export.json"'})
            else:
                self.send_error(404, "Not Found")

        def do_POST(self) -> None:
            if not self._check_host() or not self._check_auth():
                return
            parsed = urllib.parse.urlparse(self.path)
            body = self._read_json()
            if body is None:
                self._send_json({"error": "Invalid JSON body"}, 400)
                return

            if parsed.path == "/api/rescan":
                target = str(body.get("path") or cfg.default_path).strip()
                if not os.path.isdir(target):
                    self._send_json({"error": f"Invalid directory: {target}"}, 400)
                    return
                if not is_within_allowed_roots(target, cfg.allowed_roots):
                    self._send_json({"error": "Path outside DISK_XRAY_ALLOWED_ROOTS"}, 403)
                    return
                state.start_scan(target, max_depth=body.get("max_depth"), cross_fs=body.get("cross_fs"))
                self._send_json({"ok": True})
            elif parsed.path == "/api/cancel":
                state.cancel_scan()
                self._send_json({"ok": True})
            elif parsed.path == "/api/duplicates/start":
                target = str(body.get("path") or (state.data or {}).get("root_path") or cfg.default_path).strip()
                if not os.path.isdir(target):
                    self._send_json({"error": "Valid directory required"}, 400)
                    return
                if not is_within_allowed_roots(target, cfg.allowed_roots):
                    self._send_json({"error": "Path outside DISK_XRAY_ALLOWED_ROOTS"}, 403)
                    return
                min_bytes = int(body.get("min_bytes") or 1024 * 1024)
                duplicates.start(target, min_bytes, make_redactor(), state.cross_fs)
                self._send_json({"ok": True})
            elif parsed.path == "/api/duplicates/cancel":
                duplicates.cancel()
                self._send_json({"ok": True})
            elif parsed.path == "/api/snapshot":
                with state.lock:
                    cur = state.data
                if not cur:
                    self._send_json({"error": "Wait for scan to finish"}, 400)
                    return
                snap = save_snapshot(cfg, cur, str(body.get("label", ""))[:80])
                self._send_json({"ok": True, "id": snap["id"], "label": snap["label"]})
            elif parsed.path == "/api/config/init":
                res = init_local_config(cfg)
                local_cfg, exists = load_local_config(cfg.config_path)
                cfg.local_config = local_cfg
                cfg.config_exists = exists
                self._send_json(res)
            elif parsed.path == "/api/open":
                if not cfg.allow_open or cfg.is_root_user:
                    self._send_json({"error": "Disabled in root mode or by config"}, 403)
                    return
                target = str(body.get("path") or "")
                if not os.path.isdir(target) or not is_within_allowed_roots(target, cfg.allowed_roots):
                    self._send_json({"error": "Invalid directory"}, 400)
                    return
                subprocess.Popen(["xdg-open", target], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
                self._send_json({"ok": True})
            else:
                self.send_error(404, "Not Found")

        def do_DELETE(self) -> None:
            if not self._check_host() or not self._check_auth():
                return
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path.startswith("/api/snapshot/"):
                snap_id = parsed.path[len("/api/snapshot/"):]
                if delete_snapshot(cfg.state_dir, snap_id):
                    self._send_json({"ok": True})
                else:
                    self._send_json({"error": "Snapshot not found"}, 404)
            else:
                self.send_error(404, "Not Found")

    return Handler


class ReusableThreadingServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True
