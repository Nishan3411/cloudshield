"""Runs a scan: collect, evaluate, compare with the previous state, store everything in one transaction."""

from __future__ import annotations

import hashlib
import json
import logging
import threading
import time
from collections import Counter, defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from .analysis.access import access_matrix, build_iam_model
from .analysis.derive import facts_for
from .analysis.escalation import EscalationAnalyzer, load_techniques, paths_to_admin
from .collectors.base import CollectorError
from .db import Database, stamp, utcnow
from .exceptions import active_exceptions, matching
from .graph.builder import GraphBuilder
from .graph.store import Edge, GraphStore, Node
from .model import Resource, Snapshot
from .policy.loader import Policy
from .risk.paths import choke_points, find_attack_paths
from .risk.score import security_score

log = logging.getLogger("cloudshield.scan")
KEEP_DETAIL = 10  # graphs and path lists of older scans are dropped; scores and history stay


class ScanBusy(RuntimeError):
    pass


@dataclass(slots=True)
class Analysis:
    outcomes: list[tuple[int, Resource, Policy, str, list[dict[str, Any]]]]
    nodes: list[Node]
    edges: list[Edge]
    paths: list[dict[str, Any]]
    escalation: list[dict[str, Any]]
    matrix: list[dict[str, Any]]
    admins: list[str]
    incomplete: list[str]
    timings: dict[str, int] = field(default_factory=dict)


def analyse(resources: list[tuple[int, Resource]], policies: tuple[Policy, ...], techniques: tuple[dict[str, Any], ...], now: datetime) -> Analysis:
    """The pure part of a scan: no database, no network."""
    timings, started = {}, time.perf_counter()

    def lap(name: str) -> None:
        nonlocal started
        timings[name] = round((time.perf_counter() - started) * 1000)
        started = time.perf_counter()

    by_type: dict[str, list[Policy]] = defaultdict(list)
    for policy in policies:
        by_type[policy.resource].append(policy)
    outcomes = []
    for account, r in resources:
        checks = by_type.get(r.type)
        if checks:
            facts = facts_for(r, now)
            outcomes += [(account, r, p, *p.evaluate(facts)) for p in checks]
    lap("policies")
    flat = [r for _, r in resources]
    iam = build_iam_model(flat)
    matrix = access_matrix(iam, flat)
    lap("access")
    steps = EscalationAnalyzer(iam, flat, techniques).edges()
    escalation = paths_to_admin(iam, steps)
    lap("escalation")
    nodes, edges = GraphBuilder(flat, iam, steps, matrix, now).build()
    paths = find_attack_paths(nodes, edges)
    lap("graph")
    return Analysis(outcomes, nodes, edges, paths, escalation, matrix, sorted(iam.admins), sorted(set(iam.incomplete)), timings)


def fingerprint(account: int, uid: str, policy: str) -> str:
    return hashlib.sha256(f"{account}\0{uid}\0{policy}".encode()).hexdigest()[:20]


class Scanner:
    def __init__(self, db: Database, graph: GraphStore, policies: tuple[Policy, ...], techniques_path: Any, collect: Callable[[dict[str, Any]], Snapshot], on_finished: Callable[[int], None] | None = None):
        self.db = db
        self.graph = graph
        self.policies = policies
        self.techniques = load_techniques(techniques_path)
        self.collect = collect
        self.on_finished = on_finished
        self._running = threading.Lock()
        self.db.run("UPDATE scans SET status = 'interrupted', finished_at = ? WHERE status = 'running'", stamp())

    @property
    def busy(self) -> bool:
        return self._running.locked()

    def start(self, username: str) -> int:
        """Starts a scan in the background and returns its number."""
        if not self._running.acquire(blocking=False):
            raise ScanBusy("A scan is already running")
        try:
            scan = self._create(username)
            threading.Thread(target=self._run_and_release, args=(scan,), name=f"scan-{scan}", daemon=True).start()
        except BaseException:
            self._running.release()
            raise
        return scan

    def run(self, username: str, *, now: datetime | None = None, demo_timeline: bool = False, collect: Callable | None = None) -> int:
        """Runs a scan in the calling thread."""
        with self._running:
            scan = self._create(username, now, demo_timeline)
            self._execute(scan, now, collect)
        return scan

    def wait(self, timeout: float) -> bool:
        if self._running.acquire(timeout=timeout):
            self._running.release()
            return True
        return False

    def _create(self, username: str, now: datetime | None = None, demo_timeline: bool = False) -> int:
        return self.db.run("INSERT INTO scans (started_at, status, started_by, demo_timeline) VALUES (?, 'running', ?, ?)", stamp(now), username, int(demo_timeline))

    def _run_and_release(self, scan: int) -> None:
        try:
            self._execute(scan)
        finally:
            self._running.release()

    def _execute(self, scan: int, now: datetime | None = None, collect: Callable | None = None) -> None:
        started = time.perf_counter()
        try:
            self._scan(scan, now or utcnow(), started, collect or self.collect)
        except Exception as exc:
            log.exception("scan %s failed", scan)
            self.db.run("UPDATE scans SET status = 'failed', finished_at = ?, summary = ? WHERE id = ?", stamp(now), json.dumps({"error": f"{type(exc).__name__}: {exc}"[:500]}), scan)
            return
        if self.on_finished:
            self.on_finished(scan)

    def _scan(self, scan: int, now: datetime, started: float, collect: Callable[[dict[str, Any]], Snapshot]) -> None:
        accounts = self.db.all("SELECT * FROM accounts ORDER BY id")
        snapshots: dict[int, Snapshot] = {}
        reports = []
        for account in accounts:
            account["options"] = json.loads(account["options"])
            report = {"account": account["id"], "name": account["name"], "provider": account["provider"], "mode": account["mode"]}
            try:
                snapshot = snapshots[account["id"]] = collect(account)
                reports.append({**report, "status": "complete" if not snapshot.errors else "partial", "resources": len(snapshot.resources), "errors": snapshot.errors[:50], "error_count": len(snapshot.errors)})
            except CollectorError as exc:
                reports.append({**report, "status": "failed", "resources": 0, "errors": [{"call": "connect", "code": "CollectorError", "message": str(exc)}], "error_count": 1})
        if accounts and not snapshots:
            raise CollectorError("; ".join(r["errors"][0]["message"] for r in reports))
        collected = time.perf_counter()

        resources = {(a, r.uid): r for a, s in snapshots.items() for r in s.resources}
        # What could not be seen this time keeps its last known state instead of vanishing.
        for row in self.db.all("SELECT * FROM resources WHERE deleted_scan IS NULL"):
            key = (row["account"], row["uid"])
            snapshot = snapshots.get(row["account"])
            if key not in resources and (snapshot is None or not snapshot.complete):
                resources[key] = Resource(row["uid"], row["provider"], row["type"], row["name"], row["account_id"], row["region"], json.loads(row["config"]), json.loads(row["tags"]))
        result = analyse([(a, r) for (a, _), r in resources.items()], self.policies, self.techniques, now)
        analysed = time.perf_counter()

        self.graph.replace(str(scan), result.nodes, result.edges)  # before the scan is marked finished, so readers find it
        with self.db.transaction() as db:
            changes = self._store_inventory(db, scan, resources)
            results, events = self._store_findings(db, scan, stamp(now), result, set(resources))
            worst = result.paths[0]["score"] if result.paths else 0.0
            summary = security_score(results, worst)
            open_by_severity = Counter(severity for severity, outcome in results if outcome == "fail")
            summary |= {
                "accounts": reports, "resources": len(resources), "attack_paths": len(result.paths), "open": dict(open_by_severity),
                "resource_changes": changes, "finding_changes": events, "incomplete_principals": result.incomplete,
                "timings_ms": {"collect": round((collected - started) * 1000), **result.timings, "analyse": round((analysed - collected) * 1000)},
            }
            for kind, body in (("attack_paths", result.paths), ("choke_points", choke_points(result.paths)), ("escalation", result.escalation), ("access", result.matrix), ("admins", result.admins)):
                db.execute("INSERT INTO scan_artifacts VALUES (?,?,?)", (scan, kind, json.dumps(body)))
            old = [str(r[0]) for r in db.execute("SELECT DISTINCT scan FROM scan_artifacts ORDER BY scan DESC LIMIT -1 OFFSET ?", (KEEP_DETAIL,))]
            db.executemany("DELETE FROM scan_artifacts WHERE scan = ?", [(s,) for s in old])
            for table in ("graph_nodes", "graph_edges"):
                db.executemany(f"DELETE FROM {table} WHERE graph_id = ?", [(s,) for s in old])
            status = "complete" if all(r["status"] == "complete" for r in reports) else "partial"
            self._finish(db, scan, status, now, started, summary)
        log.info("scan %s %s: %s resources, score %s", scan, status, len(resources), summary["score"])

    def _finish(self, db: Any, scan: int, status: str, now: datetime, started: float, summary: dict[str, Any]) -> None:
        db.execute("UPDATE scans SET status = ?, finished_at = ?, duration_ms = ?, score = ?, summary = ? WHERE id = ?", (status, stamp(now), round((time.perf_counter() - started) * 1000), summary["score"], json.dumps(summary), scan))

    def _store_inventory(self, db: Any, scan: int, resources: dict[tuple[int, str], Resource]) -> dict[str, int]:
        known = {(r["account"], r["uid"]): (r["hash"], r["deleted_scan"], r["config"], r["tags"]) for r in db.execute("SELECT account, uid, hash, deleted_scan, config, tags FROM resources")}
        counts: Counter[str] = Counter()
        versions, upserts, seen = [], [], []
        for (account, uid), r in resources.items():
            digest, before = r.content_hash(), known.get((account, uid))
            if before and before[0] == digest and before[1] is None:
                seen.append((scan, account, uid))
                continue
            change = "modified" if before and before[1] is None else "created"
            counts[change] += 1
            config, tags = json.dumps(r.config, sort_keys=True), json.dumps(r.tags, sort_keys=True)
            versions.append((account, uid, scan, change, config, tags))
            upserts.append((account, uid, r.provider, r.type, r.name, r.account_id, r.region, config, tags, digest, scan, scan))
        gone = [(a, u) for (a, u), (_, deleted, _, _) in known.items() if deleted is None and (a, u) not in resources]
        counts["deleted"] = len(gone)
        versions += [(a, u, scan, "deleted", known[a, u][2], known[a, u][3]) for a, u in gone]
        db.executemany("UPDATE resources SET last_scan = ? WHERE account = ? AND uid = ?", seen)
        db.executemany(
            """INSERT INTO resources (account, uid, provider, type, name, account_id, region, config, tags, hash, first_scan, last_scan) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT (account, uid) DO UPDATE SET name = excluded.name, region = excluded.region, config = excluded.config, tags = excluded.tags,
               hash = excluded.hash, last_scan = excluded.last_scan, deleted_scan = NULL""",
            upserts,
        )
        db.executemany("UPDATE resources SET deleted_scan = ? WHERE account = ? AND uid = ?", [(scan, a, u) for a, u in gone])
        db.executemany("INSERT INTO resource_versions (account, uid, scan, change, config, tags) VALUES (?,?,?,?,?,?)", versions)
        return {k: counts[k] for k in ("created", "modified", "deleted")}

    def _store_findings(self, db: Any, scan: int, at: str, result: Analysis, present: set[tuple[int, str]]) -> tuple[list[tuple[str, str]], dict[str, int]]:
        exceptions = active_exceptions(self.db, at)
        known = {r["id"]: r["status"] for r in db.execute("SELECT id, status FROM findings")}
        results: list[tuple[str, str]] = []
        tally: dict[str, Counter[str]] = defaultdict(Counter)
        opened, reopened, still, events, passing, inconclusive = [], [], [], [], set(), set()
        for account, r, policy, outcome, evidence in result.outcomes:
            fid = fingerprint(account, r.uid, policy.id)
            if outcome == "fail":
                body = json.dumps(evidence)[:20000]
                if fid not in known:
                    opened.append((fid, account, r.uid, policy.id, policy.severity, body, scan, scan, at))
                    events.append((fid, scan, at, "opened", None))
                elif known[fid] == "resolved":
                    reopened.append((body, policy.severity, scan, at, fid))
                    events.append((fid, scan, at, "reopened", None))
                else:
                    still.append((body, policy.severity, scan, fid))
                if matching(exceptions, policy.id, r.uid):
                    outcome = "suppressed"
            elif outcome == "unknown":
                inconclusive.add(fid)
            else:
                passing.add(fid)
            results.append((policy.severity, outcome))
            tally[policy.id][outcome] += 1
        resolved = []
        for row in db.execute("SELECT id, account, uid FROM findings WHERE status = 'open' AND last_scan < ?", (scan,)):
            if row["id"] in passing:
                resolved.append((row["id"], "The check passes now"))
            elif (row["account"], row["uid"]) not in present:
                resolved.append((row["id"], "The resource no longer exists"))
            # Unknown is not a fix: the finding stays open until a scan can see the setting again.
        updated = {row[-1] for row in still} | {row[-1] for row in reopened}
        resolved = [(fid, why) for fid, why in resolved if fid not in updated]
        events += [(fid, scan, at, "resolved", why) for fid, why in resolved]
        db.executemany("INSERT INTO findings (id, account, uid, policy, severity, status, evidence, first_scan, last_scan, opened_at) VALUES (?,?,?,?,?,'open',?,?,?,?)", opened)
        db.executemany("UPDATE findings SET status = 'open', evidence = ?, severity = ?, last_scan = ?, opened_at = ?, resolved_at = NULL, reopened = reopened + 1 WHERE id = ?", reopened)
        db.executemany("UPDATE findings SET evidence = ?, severity = ?, last_scan = ? WHERE id = ?", still)
        db.executemany("UPDATE findings SET status = 'resolved', resolved_at = ? WHERE id = ?", [(at, fid) for fid, _ in resolved])
        db.executemany("INSERT INTO finding_events (finding, scan, at, event, reason) VALUES (?,?,?,?,?)", events)
        db.executemany("INSERT INTO scan_policies VALUES (?,?,?,?,?,?,?)", [(scan, p, c["pass"], c["fail"], c["suppressed"], c["unknown"], c["not_applicable"]) for p, c in tally.items()])
        return results, {"opened": len(opened), "reopened": len(reopened), "resolved": len(resolved)}
