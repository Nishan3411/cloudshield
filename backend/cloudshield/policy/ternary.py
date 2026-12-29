"""Kleene three-valued logic.

Posture tools are regularly run with less access than they would like. A missing permission
must not turn into a pass (false assurance) or a fail (noise), so checks can answer UNKNOWN.
"""

from __future__ import annotations

from collections.abc import Iterable
from enum import IntEnum


class Tri(IntEnum):
    FALSE = 0
    UNKNOWN = 1
    TRUE = 2

    @classmethod
    def of(cls, value: bool) -> Tri:
        return cls.TRUE if value else cls.FALSE

    def negate(self) -> Tri:
        return Tri(2 - self.value)


def all_of(values: Iterable[Tri]) -> Tri:
    return min(values, default=Tri.TRUE)


def any_of(values: Iterable[Tri]) -> Tri:
    return max(values, default=Tri.FALSE)
