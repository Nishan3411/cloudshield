from __future__ import annotations

import logging
from collections.abc import Callable
from typing import Any, Protocol

from ..model import Snapshot, is_unknown, unknown

log = logging.getLogger("cloudshield.collector")


class CollectorError(RuntimeError):
    """The scan cannot go on, for example because the credentials were rejected."""


class Collector(Protocol):
    def collect(self) -> Snapshot: ...


class Reader:
    """Runs single reads and turns refusals into explicit unknowns, recorded for the scan report."""

    def __init__(self, describe_error: Callable[[Exception], tuple[str, str]]):
        self.errors: list[dict[str, str]] = []
        self.complete = True
        self._describe = describe_error

    def read(self, what: str, fn: Callable[[], Any], absent: dict[str, Any] | None = None) -> Any:
        """absent maps "this is simply not configured" error codes to the value they mean."""
        try:
            return fn()
        except Exception as exc:
            from .readonly import MutationBlocked

            if isinstance(exc, MutationBlocked):
                raise
            code, message = self._describe(exc)
            if absent and code in absent:
                return absent[code]
            log.warning("%s failed: %s", what, code)
            self.errors.append({"call": what, "code": code, "message": message[:300]})
            return unknown(f"{code}: {what}")

    def listing(self, what: str, fn: Callable[[], Any]) -> list[Any]:
        """Like read, for calls that enumerate resources. A refusal marks the snapshot incomplete."""
        got = self.read(what, fn)
        if is_unknown(got):
            self.complete = False
            return []
        return list(got)
