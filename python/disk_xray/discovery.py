"""Universal Linux host auto-discovery and read-only package ownership probes."""

from __future__ import annotations

import os
import platform
import shutil
import socket
import subprocess
from typing import Any

from .config import AppConfig


def read_os_release() -> str:
    try:
        with open("/etc/os-release", "r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                if line.startswith("PRETTY_NAME="):
                    return line.split("=", 1)[1].strip().strip('"')
    except OSError:
        pass
    return f"{platform.system()} {platform.release()}"


def xdg_dirs(home: str) -> dict[str, str]:
    return {
        "cache": os.path.realpath(os.environ.get("XDG_CACHE_HOME") or os.path.join(home, ".cache")),
        "data": os.path.realpath(os.environ.get("XDG_DATA_HOME") or os.path.join(home, ".local", "share")),
        "config": os.path.realpath(os.environ.get("XDG_CONFIG_HOME") or os.path.join(home, ".config")),
        "state": os.path.realpath(os.environ.get("XDG_STATE_HOME") or os.path.join(home, ".local", "state")),
    }


def discover_host(cfg: AppConfig) -> dict[str, Any]:
    pkg_managers = [b for b in ("apt", "dpkg", "dnf", "rpm", "pacman", "zypper", "apk", "flatpak", "snap", "nix") if shutil.which(b)]
    runtimes = [b for b in ("node", "npm", "pnpm", "yarn", "bun", "python3", "pip", "uv", "cargo", "rustc", "go", "docker", "podman", "conda", "ollama") if shutil.which(b)]
    host = socket.gethostname()
    masked = (host[:2] + "•" * max(3, min(6, len(host) - 2))) if host else "host"
    return {
        "distro": read_os_release(),
        "kernel": platform.release(),
        "arch": platform.machine(),
        "hostname_redacted": masked,
        "home_path": cfg.user_home,
        "package_managers": pkg_managers,
        "detected_runtimes": runtimes,
        "xdg_dirs": xdg_dirs(cfg.user_home),
        "config_path": str(cfg.config_path),
        "config_exists": cfg.config_exists,
    }


def build_signal_definitions(cfg: AppConfig) -> list[dict[str, str]]:
    """Universal FHS/XDG + runtime signal definitions (zero personal paths)."""
    home = cfg.user_home
    xdg = xdg_dirs(home)
    defs = [
        {"label": "System Logs", "path": "/var/log", "category": "System", "cmd": "du -sh /var/log/* 2>/dev/null | sort -hr | head -n 15", "source": "probe", "discovered_by": "FHS"},
        {"label": "Systemd Journal", "path": "/var/log/journal", "category": "System", "cmd": "journalctl --disk-usage", "source": "probe", "discovered_by": "FHS"},
        {"label": "Temporary Files (/tmp)", "path": "/tmp", "category": "System", "cmd": "du -sh /tmp/* 2>/dev/null | sort -hr | head -n 15", "source": "probe", "discovered_by": "FHS"},
        {"label": "Variable Cache (/var/cache)", "path": "/var/cache", "category": "System", "cmd": "du -sh /var/cache/* 2>/dev/null | sort -hr | head -n 15", "source": "probe", "discovered_by": "FHS"},
        {"label": "APT Archives", "path": "/var/cache/apt/archives", "category": "Package Managers", "cmd": "du -sh /var/cache/apt/archives", "source": "probe", "discovered_by": "apt"},
        {"label": "Pacman Package Cache", "path": "/var/cache/pacman/pkg", "category": "Package Managers", "cmd": "du -sh /var/cache/pacman/pkg", "source": "probe", "discovered_by": "pacman"},
        {"label": "DNF Cache", "path": "/var/cache/dnf", "category": "Package Managers", "cmd": "du -sh /var/cache/dnf", "source": "probe", "discovered_by": "dnf"},
        {"label": "System Flatpak", "path": "/var/lib/flatpak", "category": "Package Managers", "cmd": "flatpak list --columns=name,size", "source": "probe", "discovered_by": "flatpak"},
        {"label": "Snap Packages", "path": "/var/lib/snapd", "category": "Package Managers", "cmd": "du -sh /var/lib/snapd/snaps/* 2>/dev/null | sort -hr", "source": "probe", "discovered_by": "snap"},
        {"label": "Nix Store", "path": "/nix/store", "category": "Package Managers", "cmd": "du -sh /nix/store", "source": "probe", "discovered_by": "nix"},
        {"label": "Container Storage (Docker)", "path": "/var/lib/docker", "category": "Containers & VMs", "cmd": "docker system df", "source": "probe", "discovered_by": "docker"},
        {"label": "Container Storage (Podman)", "path": "/var/lib/containers", "category": "Containers & VMs", "cmd": "podman system df", "source": "probe", "discovered_by": "podman"},
        {"label": "Swap File", "path": "/swapfile", "category": "System", "cmd": "swapon --show", "source": "probe", "discovered_by": "FHS"},
        {"label": "Boot Partition (/boot)", "path": "/boot", "category": "System", "cmd": "ls -lh /boot", "source": "probe", "discovered_by": "FHS"},
        {"label": "User Cache (XDG_CACHE_HOME)", "path": xdg["cache"], "category": "User XDG", "cmd": "du -sh ~/.cache/* 2>/dev/null | sort -hr | head -n 20", "source": "probe", "discovered_by": "XDG"},
        {"label": "User Data (XDG_DATA_HOME)", "path": xdg["data"], "category": "User XDG", "cmd": "du -sh ~/.local/share/* 2>/dev/null | sort -hr | head -n 20", "source": "probe", "discovered_by": "XDG"},
        {"label": "User Flatpak", "path": os.path.join(xdg["data"], "flatpak"), "category": "Package Managers", "cmd": "flatpak list --user --columns=name,size", "source": "probe", "discovered_by": "flatpak"},
        {"label": "Trash Bin", "path": os.path.join(xdg["data"], "Trash"), "category": "User XDG", "cmd": "du -sh ~/.local/share/Trash/files/* 2>/dev/null | sort -hr", "source": "probe", "discovered_by": "XDG"},
        {"label": "Downloads", "path": os.path.join(home, "Downloads"), "category": "User XDG", "cmd": "ls -lhS ~/Downloads | head -n 20", "source": "probe", "discovered_by": "XDG"},
        {"label": "npm Cache", "path": os.path.join(home, ".npm"), "category": "Dev Toolchains", "cmd": "du -sh ~/.npm/* 2>/dev/null | sort -hr", "source": "probe", "discovered_by": "npm"},
        {"label": "pnpm Store", "path": os.path.join(xdg["data"], "pnpm"), "category": "Dev Toolchains", "cmd": "pnpm store status", "source": "probe", "discovered_by": "pnpm"},
        {"label": "pip Cache", "path": os.path.join(xdg["cache"], "pip"), "category": "Dev Toolchains", "cmd": "du -sh ~/.cache/pip", "source": "probe", "discovered_by": "pip"},
        {"label": "uv Cache", "path": os.path.join(xdg["cache"], "uv"), "category": "Dev Toolchains", "cmd": "du -sh ~/.cache/uv/* 2>/dev/null | sort -hr", "source": "probe", "discovered_by": "uv"},
        {"label": "Cargo Cache", "path": os.path.join(home, ".cargo"), "category": "Dev Toolchains", "cmd": "du -sh ~/.cargo/* 2>/dev/null | sort -hr", "source": "probe", "discovered_by": "cargo"},
        {"label": "Rustup Toolchains", "path": os.path.join(home, ".rustup"), "category": "Dev Toolchains", "cmd": "rustup toolchain list", "source": "probe", "discovered_by": "rustup"},
        {"label": "Go Module Cache", "path": os.path.join(home, "go", "pkg"), "category": "Dev Toolchains", "cmd": "go env GOMODCACHE", "source": "probe", "discovered_by": "go"},
        {"label": "HuggingFace Cache", "path": os.path.join(xdg["cache"], "huggingface"), "category": "ML & Models", "cmd": "du -sh ~/.cache/huggingface/hub/* 2>/dev/null | sort -hr", "source": "probe", "discovered_by": "cache"},
        {"label": "Ollama User Models", "path": os.path.join(home, ".ollama", "models"), "category": "ML & Models", "cmd": "ollama list", "source": "probe", "discovered_by": "ollama"},
        {"label": "Ollama System Models", "path": "/usr/share/ollama/.ollama/models", "category": "ML & Models", "cmd": "ollama list", "source": "probe", "discovered_by": "ollama"},
        {"label": "Playwright Browsers", "path": os.path.join(xdg["cache"], "ms-playwright"), "category": "Dev Toolchains", "cmd": "du -sh ~/.cache/ms-playwright/* 2>/dev/null | sort -hr", "source": "probe", "discovered_by": "cache"},
        {"label": "Conda Envs", "path": os.path.join(home, ".conda"), "category": "Dev Toolchains", "cmd": "conda env list", "source": "probe", "discovered_by": "conda"},
        {"label": "User Container Storage", "path": os.path.join(xdg["data"], "containers"), "category": "Containers & VMs", "cmd": "podman system df", "source": "probe", "discovered_by": "podman"},
    ]
    for item in cfg.local_config.get("custom_signals", []):
        if isinstance(item, dict) and item.get("label") and item.get("path") and os.path.isabs(str(item["path"])):
            p = str(item["path"])
            defs.append({
                "label": str(item["label"])[:80],
                "path": p,
                "category": str(item.get("category") or "Custom Local Config")[:60],
                "cmd": str(item.get("cmd") or f"du -sh '{p}'"),
                "source": "config",
                "discovered_by": "local config",
            })
    return defs


def lookup_package_owner(target_path: str) -> dict[str, Any]:
    resolved = os.path.realpath(target_path)
    probes = [
        ("dpkg", ["dpkg", "-S", resolved], lambda out: out.split(":", 1)[0].strip() if ":" in out else None),
        ("pacman", ["pacman", "-Qo", resolved], lambda out: out.strip() or None),
        ("rpm", ["rpm", "-qf", resolved], lambda out: None if "not owned" in out else (out.strip() or None)),
    ]
    for manager, cmd, parser in probes:
        if not shutil.which(manager):
            continue
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=3, check=False)
            if res.returncode == 0 and res.stdout.strip():
                line = res.stdout.strip().splitlines()[0]
                pkg = parser(line)
                if pkg:
                    return {
                        "path": resolved,
                        "managed": True,
                        "manager": manager,
                        "package_name": pkg,
                        "detail": line,
                    }
        except (OSError, subprocess.SubprocessError):
            continue
    return {
        "path": resolved,
        "managed": False,
        "manager": None,
        "package_name": None,
        "detail": "Not matched to any installed system package database (dpkg/pacman/rpm).",
    }
