"""Relations between IAM wildcard patterns.

An audit question is usually about a set ("can Alice read anything in this bucket?") rather than
one string, so matching a pattern against a literal is not enough. Two relations are needed:

* intersects(a, b): some string matches both. An Allow that intersects the question grants something.
* covers(a, b): every string matching b also matches a. Only then does a Deny remove everything asked about.
"""

from __future__ import annotations

import re
from functools import lru_cache


@lru_cache(maxsize=65536)
def _compiled(pattern: str) -> re.Pattern[str]:
    return re.compile("".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in pattern) + r"\Z", re.DOTALL)


def _literal(pattern: str) -> bool:
    return "*" not in pattern and "?" not in pattern


@lru_cache(maxsize=65536)
def _prefix(pattern: str) -> str:
    """The literal text before the first wildcard."""
    return re.split(r"[*?]", pattern, maxsplit=1)[0]


@lru_cache(maxsize=262144)
def intersects(a: str, b: str) -> bool:
    if a == b or a == "*" or b == "*":
        return True
    pa, pb = _prefix(a), _prefix(b)
    shared = min(len(pa), len(pb))
    if pa[:shared] != pb[:shared]:
        return False  # settles nearly every pair in a real account without the state search below
    if _literal(b):
        return _compiled(a).match(b) is not None
    if _literal(a):
        return _compiled(b).match(a) is not None
    return _product(a, b, _intersect_step)


@lru_cache(maxsize=262144)
def covers(a: str, b: str) -> bool:
    if a == b or a == "*":
        return True
    if not b.startswith(_prefix(a)):
        return False
    if _literal(b):
        return _compiled(a).match(b) is not None
    if _literal(a):
        return False
    return _product(a, b, _cover_step)


def _product(a: str, b: str, step) -> bool:
    """Explores the product of both patterns. At most len(a) * len(b) states."""
    seen, stack = {(0, 0)}, [(0, 0)]
    while stack:
        i, j = stack.pop()
        if i == len(a) and j == len(b):
            return True
        for state in step(a, b, i, j):
            if state not in seen:
                seen.add(state)
                stack.append(state)
    return False


def _intersect_step(a: str, b: str, i: int, j: int):
    ca = a[i] if i < len(a) else None
    cb = b[j] if j < len(b) else None
    if ca == "*":
        yield i + 1, j
        if cb is not None:
            yield i, j + 1
    if cb == "*":
        yield i, j + 1
        if ca is not None:
            yield i + 1, j
    if ca and cb and ca != "*" and cb != "*" and (ca == cb or "?" in (ca, cb)):
        yield i + 1, j + 1


def _cover_step(a: str, b: str, i: int, j: int):
    # Wildcards in b are opaque symbols: only a "*" in a can absorb a "*" in b.
    ca = a[i] if i < len(a) else None
    cb = b[j] if j < len(b) else None
    if ca == "*":
        yield i + 1, j
        if cb is not None:
            yield i, j + 1
    elif cb is not None and cb != "*" and (ca == "?" or ca == cb):
        yield i + 1, j + 1
