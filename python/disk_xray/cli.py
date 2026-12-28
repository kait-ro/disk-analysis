"""Command-line entry point for the modular Disk X-Ray Python package."""

from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import webbrowser
from pathlib import Path

from .config import init_local_config, load_config
from .redactor import PrivacyRedactor
from .scanner import ScannerState
from .server import ReusableThreadingServer, make_handler


def main(argv: list[str] | None = None) -> None:
    cfg = load_config()
    parser = argparse.ArgumentParser(
        prog="disk-xray",
        description="Universal, strictly read-only Linux disk forensics analyzer (zero runtime dependencies).",
    )
    parser.add_argument("--path", default=None, help="Directory to scan (defaults to ~, or / with --root or sudo)")
    parser.add_argument("--root", action="store_true", help="Scan / (same as --path /)")
    parser.add_argument("--cross-fs", action="store_true", help="Cross filesystem boundaries during scan")
    parser.add_argument("--depth", type=int, default=cfg.max_depth, help="In-memory tree depth before live drilling (2..8)")
    parser.add_argument("--port", type=int, default=cfg.port, help="Port on 127.0.0.1 (auto-fallback if busy)")
    parser.add_argument("--redact", action="store_true", help="Enable deterministic privacy redaction by default")
    parser.add_argument("--init-config", action="store_true", help="Create editable local config template and exit")
    parser.add_argument("--export", default=None, help="Run a one-shot read-only scan and write JSON to this path")
    parser.add_argument("--static-dir", default=None, help="Optional built frontend dist/ directory to serve")
    parser.add_argument("--no-open", action="store_true", help="Do not auto-open browser")
    args = parser.parse_args(argv)

    if args.init_config:
        res = init_local_config(cfg)
        print(f"{res['message']} ({res['path']})")
        return

    if args.redact:
        cfg.redact_default = True

    if args.path:
        target = args.path
    elif args.root:
        target = "/"
    else:
        target = cfg.default_path

    target = os.path.realpath(target)
    if not os.path.isdir(target):
        print(f"Error: {target} is not a directory", file=sys.stderr)
        sys.exit(1)

    state = ScannerState(cfg)
    if args.export:
        payload = state.scan_sync(target, max_depth=max(2, min(8, args.depth)), cross_fs=args.cross_fs or cfg.cross_fs)
        if not payload:
            print("Scan failed.", file=sys.stderr)
            sys.exit(1)
        if cfg.redact_default:
            payload = PrivacyRedactor(home_dir=cfg.user_home, extra_patterns=cfg.local_config.get("redaction_patterns", [])).redact_deep(payload)
            payload["redaction_active"] = True
        Path(args.export).write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(f"Exported scan JSON to {args.export}")
        return

    static_dir = Path(args.static_dir).resolve() if args.static_dir else None
    handler = make_handler(cfg, state, static_dir=static_dir)

    try:
        server = ReusableThreadingServer((cfg.host, args.port), handler)
    except OSError:
        server = ReusableThreadingServer((cfg.host, 0), handler)

    port = server.server_address[1]
    url = f"http://{cfg.host}:{port}/"
    print(f"Disk X-Ray (Python API v2.0) listening at {url}")
    print(f"Scanning read-only: {target}  (Ctrl+C to stop)")

    state.start_scan(target, max_depth=args.depth, cross_fs=args.cross_fs or cfg.cross_fs)
    if not args.no_open and static_dir:
        threading.Timer(0.4, lambda: webbrowser.open(url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()
