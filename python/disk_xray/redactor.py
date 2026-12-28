"""Deterministic privacy redactor for paths, usernames, hostnames, and exports."""

from __future__ import annotations

import getpass
import os
import re
import socket
from typing import Any

DEFAULT_SENSITIVE_SEGMENTS = (
    ".ssh",
    ".gnupg",
    ".aws",
    ".azure",
    ".kube",
    ".password-store",
    ".pki",
    ".netrc",
    ".docker",
    "keyrings",
)

DEFAULT_SENSITIVE_FILE_PATTERNS = (
    re.compile(r"^\.env(\..+)?$", re.IGNORECASE),
    re.compile(r"id_rsa|id_ed25519|id_ecdsa", re.IGNORECASE),
    re.compile(r"\.(pem|key|p12|kdbx)$", re.IGNORECASE),
    re.compile(r"cookies(\.sqlite)?$", re.IGNORECASE),
    re.compile(r"credentials\.json$", re.IGNORECASE),
)

_REDACT_KEYS = {
    "path", "root_path", "target", "name", "cmd",
    "home_path", "config_path", "state_dir",
}


class PrivacyRedactor:
    def __init__(
        self,
        home_dir: str | None = None,
        username: str | None = None,
        hostname: str | None = None,
        extra_patterns: list[str] | None = None,
    ) -> None:
        self.home_dir = (home_dir or os.path.expanduser("~")).rstrip("/")
        if username is None:
            try:
                username = os.environ.get("SUDO_USER") or getpass.getuser()
            except Exception:
                username = ""
        self.username = username
        self.hostname = hostname if hostname is not None else socket.gethostname()
        self.extra_regexes: list[re.Pattern[str]] = []
        for pat in extra_patterns or []:
            try:
                self.extra_regexes.append(re.compile(pat, re.IGNORECASE))
            except re.error:
                continue
        self._tokens: dict[str, str] = {}
        self._next_id = 1

    @property
    def rule_count(self) -> int:
        return len(DEFAULT_SENSITIVE_SEGMENTS) + len(DEFAULT_SENSITIVE_FILE_PATTERNS) + len(self.extra_regexes)

    def pattern_summary(self) -> list[str]:
        return [
            "Home directory user segment (/home/<user> -> /home/user)",
            "Local hostname replacement",
            *[f"Sensitive subtree: */{seg}/*" for seg in DEFAULT_SENSITIVE_SEGMENTS],
            "Credential & key filenames (.env, id_rsa, id_ed25519, *.pem, *.key, *.kdbx, cookies)",
            *[f"Custom pattern: /{rx.pattern}/" for rx in self.extra_regexes],
        ]

    def is_sensitive_path(self, raw_path: str) -> bool:
        if not raw_path:
            return False
        parts = raw_path.split(os.sep)
        if any(seg in DEFAULT_SENSITIVE_SEGMENTS for seg in parts):
            return True
        base = os.path.basename(raw_path)
        if any(rx.search(base) for rx in DEFAULT_SENSITIVE_FILE_PATTERNS):
            return True
        return any(rx.search(raw_path) for rx in self.extra_regexes)

    def _placeholder(self, key: str) -> str:
        if key not in self._tokens:
            self._tokens[key] = f"[redacted-{self._next_id}]"
            self._next_id += 1
        return self._tokens[key]

    def redact_string(self, text: str) -> str:
        if not text:
            return text
        out = text
        if self.home_dir and self.home_dir != "/" and out.startswith(self.home_dir):
            out = "/home/user" + out[len(self.home_dir):]
        out = re.sub(r"^/home/[^/]+", "/home/user", out)

        if self.username and self.username not in ("root", "user"):
            out = re.sub(rf"\b{re.escape(self.username)}\b", "user", out)
        if self.hostname and self.hostname != "localhost":
            out = re.sub(rf"\b{re.escape(self.hostname)}\b", "host", out)

        for seg in DEFAULT_SENSITIVE_SEGMENTS:
            marker = f"/{seg}/"
            idx = out.find(marker)
            if idx != -1:
                prefix = out[: idx + len(marker)]
                tail = out[idx + len(marker):]
                if tail:
                    out = prefix + self._placeholder(f"{seg}:{tail}")

        base = os.path.basename(out)
        if any(rx.search(base) for rx in DEFAULT_SENSITIVE_FILE_PATTERNS):
            parent = os.path.dirname(out)
            tok = self._placeholder(f"file:{base}")
            out = tok if parent in ("", ".") else f"{parent}/{tok}"

        for rx in self.extra_regexes:
            out = rx.sub(lambda m: self._placeholder(f"custom:{m.group(0)}"), out)

        return out

    def redact_deep(self, obj: Any) -> Any:
        if obj is None or isinstance(obj, (bool, int, float)):
            return obj
        if isinstance(obj, str):
            return self.redact_string(obj)
        if isinstance(obj, list):
            return [self.redact_deep(x) for x in obj]
        if isinstance(obj, dict):
            out: dict[str, Any] = {}
            for k, v in obj.items():
                if k in _REDACT_KEYS and isinstance(v, str):
                    out[k] = self.redact_string(v)
                elif k in ("owner", "user") and isinstance(v, str):
                    out[k] = v if v == "root" else "user"
                elif k == "top_dirs_map" and isinstance(v, dict):
                    out[k] = {self.redact_string(dk): dv for dk, dv in v.items()}
                elif k == "unreadable_samples" and isinstance(v, list):
                    out[k] = [self.redact_string(s) if isinstance(s, str) else s for s in v]
                else:
                    out[k] = self.redact_deep(v)
            return out
        return obj
