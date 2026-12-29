"""All configuration comes from environment variables. See .env.example."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent


def _flag(name: str, default: bool) -> bool:
    value = os.environ.get(name)
    return default if value is None or value == "" else value.strip().lower() in ("1", "true", "yes", "on")


def _path(name: str, default: Path) -> Path:
    return Path(os.environ.get(name) or default).expanduser().resolve()


def _number(name: str, default: int, low: int, high: int) -> int:
    raw = os.environ.get(name) or str(default)
    if not raw.isdigit() or not low <= int(raw) <= high:
        raise SystemExit(f"{name} must be a whole number from {low} to {high}, got {raw!r}")
    return int(raw)


@dataclass(frozen=True)
class Settings:
    host: str = field(default_factory=lambda: os.environ.get("CLOUDSHIELD_HOST") or "127.0.0.1")
    port: int = field(default_factory=lambda: _number("CLOUDSHIELD_PORT", 7500, 1, 65535))
    data_dir: Path = field(default_factory=lambda: _path("CLOUDSHIELD_DATA_DIR", ROOT / "data"))
    policy_dir: Path = field(default_factory=lambda: _path("CLOUDSHIELD_POLICY_DIR", ROOT / "policies"))
    static_dir: Path = field(default_factory=lambda: _path("CLOUDSHIELD_STATIC_DIR", ROOT / "frontend" / "dist"))
    iac_scanner: Path = field(default_factory=lambda: _path("CLOUDSHIELD_IAC_SCANNER", ROOT / "bin" / "cloudshield-iac"))
    demo: bool = field(default_factory=lambda: _flag("CLOUDSHIELD_DEMO", True))
    # Live collectors use the SDKs' normal credential lookup, so they stay off until somebody asks for them.
    live: bool = field(default_factory=lambda: _flag("CLOUDSHIELD_ENABLE_LIVE", False))
    scan_interval_minutes: int = field(default_factory=lambda: _number("CLOUDSHIELD_SCAN_INTERVAL_MINUTES", 0, 0, 10080))
    session_hours: int = field(default_factory=lambda: _number("CLOUDSHIELD_SESSION_HOURS", 12, 1, 720))
    secure_cookie: bool = field(default_factory=lambda: _flag("CLOUDSHIELD_SECURE_COOKIE", False))
    admin_username: str = field(default_factory=lambda: os.environ.get("CLOUDSHIELD_ADMIN_USERNAME") or "admin")
    admin_password: str | None = field(default_factory=lambda: os.environ.get("CLOUDSHIELD_ADMIN_PASSWORD") or None)
    aws_endpoint_url: str | None = field(default_factory=lambda: os.environ.get("CLOUDSHIELD_AWS_ENDPOINT_URL") or None)
    sentinelx_url: str | None = field(default_factory=lambda: (os.environ.get("SENTINELX_URL") or "").rstrip("/") or None)
    sentinelx_token: str | None = field(default_factory=lambda: os.environ.get("SENTINELX_TOKEN") or None)

    @property
    def database(self) -> Path:
        return self.data_dir / "cloudshield.db"
