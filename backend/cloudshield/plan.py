"""What would happen if these findings were fixed? Runs the scan engine in memory and stores nothing.

A preview needs the changed configuration, and only the demo inventory has functions that describe the change
(demo.FIXES). Findings in real accounts are therefore refused, not estimated.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime
from typing import Any

from .db import Database, stamp, utcnow
from .demo import FIXES, demo_snapshot
from .exceptions import active_exceptions, matching
from .queries import Queries
from .risk.score import security_score
from .scanner import Scanner, analyse, fingerprint

MAX_FIXES = 100
SUGGESTIONS = 5


class NoPreview(ValueError):
    """The finding cannot be previewed. The message says why."""


class Planner:
    def __init__(self, db: Database, queries: Queries, scanner: Scanner):
        self.db, self.queries, self.scanner = db, queries, scanner

    def fixes(self) -> list[dict[str, Any]]:
        """Simulated fixes that are in place, with the finding they belong to."""
        rows = self.db.all(
            """SELECT d.uid, d.policy, d.applied_at AS at, r.account, r.name, r.type, r.provider FROM demo_fixes d JOIN resources r ON r.uid = d.uid
               JOIN accounts a ON a.id = r.account AND a.mode = 'demo' ORDER BY d.applied_at DESC, d.policy""")
        for row in rows:
            row["title"], row["finding"] = self.queries.title(row["policy"]), fingerprint(row["account"], row["uid"], row["policy"])
            row["scanned"] = self.db.value("SELECT status FROM findings WHERE id = ?", row["finding"]) == "resolved"
        return rows

    def resolve(self, findings: list[str]) -> list[tuple[str, str]]:
        """Finding ids to (resource, policy), or NoPreview."""
        out = []
        for fid in dict.fromkeys(findings):
            row = self.db.one("SELECT f.uid, f.policy, a.mode FROM findings f JOIN accounts a ON a.id = f.account WHERE f.id = ?", fid)
            if row is None:
                raise NoPreview(f"No finding has the id {fid}")
            if row["mode"] != "demo":
                raise NoPreview("Only the demo can be previewed. CloudShield cannot know how a real resource would be changed.")
            if row["policy"] not in FIXES:
                raise NoPreview(f"No simulated fix exists for {row['policy']}")
            out.append((row["uid"], row["policy"]))
        return out

    def preview(self, findings: list[str], suggest: bool = True) -> dict[str, Any]:
        chosen, now = self.resolve(findings), utcnow()
        in_place = [(r["uid"], r["policy"]) for r in self.db.all("SELECT uid, policy FROM demo_fixes")]
        before = self._state(in_place, now)
        after = self._state(in_place + chosen, now) if chosen else before
        old, new = {p["id"]: p for p in before["paths"]}, {p["id"]: p for p in after["paths"]}
        result = {
            "before": _public(before), "after": _public(after),
            "resolved": sorted(before["failing"].keys() - after["failing"].keys()),
            "opened": sorted(after["failing"].keys() - before["failing"].keys()),
            "paths_broken": [p for i, p in old.items() if i not in new],
            # A path can stay open and become less likely, or be replaced by another way in.
            "paths_left": after["paths"],
        }
        if suggest:
            result["next"] = self._suggest(in_place + chosen, after, now)
        return result

    def _suggest(self, applied: list[tuple[str, str]], base: dict[str, Any], now: datetime) -> list[dict[str, Any]]:
        """The single fixes that would raise the score most from here. Each one is a full run of the engine."""
        options = []
        for fid, (uid, policy, name, severity) in base["failing"].items():
            if policy not in FIXES or (uid, policy) in applied:
                continue
            state = self._state([*applied, (uid, policy)], now)
            options.append({
                "finding": fid, "policy": policy, "title": self.queries.title(policy), "name": name, "severity": severity,
                "gain": round((state["score"] or 0) - (base["score"] or 0), 1), "paths": len(base["paths"]) - len(state["paths"]),
            })
        return sorted(options, key=lambda o: (-o["gain"], -o["paths"], o["title"], o["name"]))[:SUGGESTIONS]

    def _state(self, fixes: list[tuple[str, str]], now: datetime) -> dict[str, Any]:
        resources = []
        for account in self.db.all("SELECT id, provider, mode FROM accounts ORDER BY id"):
            if account["mode"] == "demo":
                resources += [(account["id"], r) for r in demo_snapshot(account["provider"], fixes=fixes).resources]
        # Real accounts keep the state of their last scan.
        live = {r["id"] for r in self.db.all("SELECT id FROM accounts WHERE mode != 'demo'")}
        if live:
            resources += [(a, r) for a, r in self.queries.current_resources() if a in live]
        analysis = analyse(resources, self.scanner.policies, self.scanner.techniques, now)
        exceptions = active_exceptions(self.db, stamp(now))
        results, failing = [], {}
        for account, r, policy, outcome, _ in analysis.outcomes:
            if outcome == "fail":
                if matching(exceptions, policy.id, r.uid):
                    outcome = "suppressed"
                else:
                    failing[fingerprint(account, r.uid, policy.id)] = (r.uid, policy.id, r.name, policy.severity)
            results.append((policy.severity, outcome))
        worst = analysis.paths[0]["score"] if analysis.paths else 0.0
        summary = security_score(results, worst)
        return {"score": summary["score"], "pass_rate": summary["pass_rate"], "worst_path": worst, "paths": analysis.paths, "failing": failing, "open": dict(Counter(f[3] for f in failing.values()))}


def _public(state: dict[str, Any]) -> dict[str, Any]:
    return {k: state[k] for k in ("score", "pass_rate", "worst_path", "open")} | {"attack_paths": len(state["paths"]), "findings": len(state["failing"])}
