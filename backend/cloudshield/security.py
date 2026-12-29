"""Passwords, sessions and role checks."""

from __future__ import annotations

import hashlib
import secrets
import threading
import time
from collections import defaultdict
from datetime import timedelta
from typing import Any

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

from .db import Database, stamp, utcnow

ROLES = {"viewer": 0, "analyst": 1, "admin": 2}
MIN_PASSWORD = 12
_hasher = PasswordHasher()
_DUMMY = _hasher.hash("timing-equaliser")


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(stored: str | None, password: str) -> bool:
    """Spends the same effort for unknown users, so response time does not reveal which names exist."""
    try:
        return _hasher.verify(stored or _DUMMY, password) and stored is not None
    except (VerificationError, InvalidHashError):
        return False


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class Sessions:
    """Random tokens in a cookie; only their hash is stored, so a stolen database cannot be replayed."""

    def __init__(self, db: Database, hours: int):
        self.db = db
        self.hours = hours

    def create(self, user_id: int) -> str:
        token = secrets.token_urlsafe(32)
        now = utcnow()
        self.db.run("DELETE FROM sessions WHERE expires_at < ?", stamp(now))
        self.db.run("INSERT INTO sessions VALUES (?,?,?,?)", _digest(token), user_id, stamp(now), stamp(now + timedelta(hours=self.hours)))
        return token

    def user(self, token: str | None) -> dict[str, Any] | None:
        if not token:
            return None
        return self.db.one(
            "SELECT u.id, u.username, u.role FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ? AND s.expires_at > ? AND u.disabled = 0",
            _digest(token), stamp(),
        )

    def revoke(self, token: str) -> None:
        self.db.run("DELETE FROM sessions WHERE token_hash = ?", _digest(token))

    def revoke_user(self, user_id: int, keep: str | None = None) -> None:
        self.db.run("DELETE FROM sessions WHERE user_id = ? AND token_hash != ?", user_id, _digest(keep) if keep else "")


class LoginThrottle:
    """Blocks a name or address for a while after repeated failures. In memory: one process serves the app."""

    def __init__(self, limit: int = 8, window: float = 300):
        self.limit = limit
        self.window = window
        self._failures: dict[str, list[float]] = defaultdict(list)
        self._lock = threading.Lock()

    def blocked(self, *keys: str) -> bool:
        now = time.monotonic()
        with self._lock:
            for key in keys:
                recent = [t for t in self._failures.get(key, []) if now - t < self.window]
                if recent:
                    self._failures[key] = recent
                else:
                    self._failures.pop(key, None)
                if len(recent) >= self.limit:
                    return True
        return False

    def failed(self, *keys: str) -> None:
        with self._lock:
            for key in keys:
                self._failures[key].append(time.monotonic())

    def succeeded(self, *keys: str) -> None:
        with self._lock:
            for key in keys:
                self._failures.pop(key, None)


def bootstrap_admin(db: Database, username: str, password: str | None) -> str | None:
    """Creates the first administrator. Returns a generated password that has to be shown once."""
    if db.value("SELECT COUNT(*) FROM users"):
        return None
    if password and len(password) < MIN_PASSWORD:
        raise SystemExit(f"CLOUDSHIELD_ADMIN_PASSWORD must have at least {MIN_PASSWORD} characters")
    chosen = password or secrets.token_urlsafe(15)
    db.run("INSERT INTO users (username, password_hash, role, created_at) VALUES (?,?,'admin',?)", username, hash_password(chosen), stamp())
    return None if password else chosen
