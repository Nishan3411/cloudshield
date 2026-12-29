"""The security score.

    score = 100 x pass_rate x (1 - 0.3 x worst_path / 100)

pass_rate is the severity-weighted share of checks that passed. Unknown and not-applicable results are left
out and reported as coverage instead. The second factor pulls the score down while a serious attack path is
open, because a high pass rate means little if the one failure leads straight to customer data.

Fixing a check or closing a path can never lower the score (tests/test_risk.py checks this with random input).
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from typing import Any

WEIGHTS = {"critical": 10, "high": 5, "medium": 2, "low": 1}
PATH_PENALTY = 0.3


def security_score(results: Iterable[tuple[str, str]], worst_path: float = 0.0) -> dict[str, Any]:
    """results: (severity, outcome) with outcome pass | fail | unknown | suppressed | not_applicable."""
    passed = failed = 0
    counts: Counter[str] = Counter()
    for severity, outcome in results:
        counts[outcome] += 1
        if outcome == "pass":
            passed += WEIGHTS[severity]
        elif outcome == "fail":
            failed += WEIGHTS[severity]
    total = passed + failed
    rate = passed / total if total else 1.0
    evaluated = counts["pass"] + counts["fail"] + counts["suppressed"]
    considered = evaluated + counts["unknown"]
    return {
        "score": round(100 * rate * (1 - PATH_PENALTY * worst_path / 100), 1) if total else None,
        "pass_rate": round(rate, 4),
        "worst_path": worst_path,
        "coverage": round(evaluated / considered, 4) if considered else None,
        "counts": dict(counts),
    }
