"""Strict environment variable & local user profile loader (stdlib only)."""

from __future__ import annotations

import json
import os
import pwd
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

DEFAULT_ARTIFACT_DIR_NAMES = [
    ".venv",
    "venv",
    "node_modules",
    "target",
    "__pycache__",
    ".git",
    ".conda",
    "dist",
    "build",
    ".next",
    ".cache",
    ".gradle",
    "vendor",
]


def resolve_user_home() -> tuple[str, int, int]:
    """Resolve the invoking user's home/uid/gid even when launched via sudo."""
    sudo_user = os.environ.get("SUDO_USER")
    if sudo_user:
        try:
            pw = pwd.getpwnam(sudo_user)
            return pw.pw_dir, pw.pw_uid, pw.pw_gid
        except KeyError:
            pass
    return os.path.expanduser("~"), os.getuid(), os.getgid()


def _parse_bool(raw: str | None, fallback: bool) -> bool:
    if raw is None or not raw.strip():
        return fallback
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _parse_int_clamped(raw: str | None, fallback: int, lo: int, hi: int) -> int:
    try:
        val = int(raw or "")
    except ValueError:
        return fallback
    return max(lo, min(hi, val))


def chown_to_real_user(target: Path, real_uid: int, real_gid: int) -> None:
    if os.geteuid() == 0 and os.environ.get("SUDO_USER"):
        try:
            os.chown(target, real_uid, real_gid)
        except OSError:
            pass


@dataclass
class AppConfig:
    host: str
    port: int
    auth_token: str
    default_path: str
    allowed_roots: list[str]
    state_dir: Path
    config_path: Path
    max_depth: int
    cross_fs: bool
    redact_default: bool
    allow_open: bool
    user_home: str
    real_uid: int
    real_gid: int
    is_root_user: bool
    local_config: dict[str, Any] = field(default_factory=dict)
    config_exists: bool = False


def load_local_config(config_path: Path) -> tuple[dict[str, Any], bool]:
    if not config_path.is_file():
        return {}, False
    try:
        data = json.loads(config_path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return data, True
    except Exception:
        pass
    return {}, True


def load_config() -> AppConfig:
    user_home, real_uid, real_gid = resolve_user_home()
    is_root = os.geteuid() == 0

    cfg_override = os.environ.get("DISK_XRAY_CONFIG_PATH", "").strip()
    config_path = Path(cfg_override).resolve() if cfg_override else Path(user_home) / ".config" / "disk-xray" / "config.json"
    local_cfg, cfg_exists = load_local_config(config_path)

    state_override = os.environ.get("DISK_XRAY_STATE_DIR", "").strip()
    state_dir = Path(state_override).resolve() if state_override else Path(user_home) / ".local" / "share" / "disk-xray" / "snapshots"

    roots_raw = os.environ.get("DISK_XRAY_ALLOWED_ROOTS", "")
    allowed_roots = [os.path.realpath(p.strip()) for p in roots_raw.split(",") if p.strip()]

    default_raw = os.environ.get("DISK_XRAY_DEFAULT_PATH", "").strip()
    if default_raw and os.path.isdir(default_raw):
        default_path = os.path.realpath(default_raw)
    elif is_root:
        default_path = "/"
    else:
        default_path = os.path.realpath(user_home)

    host = os.environ.get("DISK_XRAY_HOST", "127.0.0.1").strip() or "127.0.0.1"
    port = _parse_int_clamped(os.environ.get("DISK_XRAY_PORT"), 8787, 1, 65535)
    max_depth = _parse_int_clamped(
        os.environ.get("DISK_XRAY_MAX_DEPTH"),
        int(local_cfg.get("max_depth", 5)) if isinstance(local_cfg.get("max_depth"), int) else 5,
        2,
        8,
    )
    cross_fs = _parse_bool(os.environ.get("DISK_XRAY_CROSS_FS"), bool(local_cfg.get("cross_fs", False)))
    redact_default = _parse_bool(os.environ.get("DISK_XRAY_REDACT_DEFAULT"), bool(local_cfg.get("redact_default", False)))
    allow_open = (not is_root) and _parse_bool(os.environ.get("DISK_XRAY_ALLOW_OPEN"), True)

    return AppConfig(
        host=host,
        port=port,
        auth_token=os.environ.get("DISK_XRAY_AUTH_TOKEN", "").strip(),
        default_path=default_path,
        allowed_roots=allowed_roots,
        state_dir=state_dir,
        config_path=config_path,
        max_depth=max_depth,
        cross_fs=cross_fs,
        redact_default=redact_default,
        allow_open=allow_open,
        user_home=user_home,
        real_uid=real_uid,
        real_gid=real_gid,
        is_root_user=is_root,
        local_config=local_cfg,
        config_exists=cfg_exists,
    )


def is_within_allowed_roots(target: str, allowed_roots: list[str]) -> bool:
    if not allowed_roots:
        return True
    resolved = os.path.realpath(target)
    for root in allowed_roots:
        prefix = root if root.endswith(os.sep) else root + os.sep
        if resolved == root or resolved.startswith(prefix):
            return True
    return False


def init_local_config(cfg: AppConfig) -> dict[str, Any]:
    if cfg.config_path.exists():
        return {"ok": True, "path": str(cfg.config_path), "created": False, "message": "Local profile already exists."}
    cfg.config_path.parent.mkdir(parents=True, exist_ok=True)
    template = {
        "_comment": "Disk X-Ray local profile (kept outside git repo).",
        "max_depth": cfg.max_depth,
        "cross_fs": cfg.cross_fs,
        "redact_default": False,
        "artifact_dir_names": DEFAULT_ARTIFACT_DIR_NAMES,
        "ignore_globs": [],
        "redaction_patterns": [],
        "custom_signals": [],
    }
    cfg.config_path.write_text(json.dumps(template, indent=2) + "\n", encoding="utf-8")
    chown_to_real_user(cfg.config_path.parent, cfg.real_uid, cfg.real_gid)
    chown_to_real_user(cfg.config_path, cfg.real_uid, cfg.real_gid)
    return {"ok": True, "path": str(cfg.config_path), "created": True, "message": "Initialized local profile template."}
