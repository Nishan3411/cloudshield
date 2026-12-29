"""Read models for the API and the reports."""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from datetime import datetime
from typing import Any

from .analysis.derive import facts_for
from .analysis.sensitivity import classify, is_data_store
from .db import Database, loads, utcnow
from .diff import diff
from .exceptions import active_exceptions, matching
from .model import Resource
from .policy.loader import Policy

SEVERITY_ORDER = "CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END"


def like(text: str) -> str:
    return "%" + text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


class Queries:
    def __init__(self, db: Database, policies: tuple[Policy, ...]):
        self.db = db
        self.policies = {p.id: p for p in policies}

    # --- scans -------------------------------------------------------------------------------------------

    def latest_scan(self) -> dict[str, Any] | None:
        row = self.db.one("SELECT * FROM scans WHERE status IN ('complete','partial') ORDER BY id DESC LIMIT 1")
        return loads(row, "summary") if row else None

    def scans(self, limit: int = 50) -> list[dict[str, Any]]:
        out = []
        for row in self.db.all("SELECT * FROM scans ORDER BY id DESC LIMIT ?", limit):
            summary = json.loads(row.pop("summary"))
            row |= {k: summary.get(k) for k in ("resources", "open", "counts", "attack_paths", "worst_path", "coverage", "finding_changes", "resource_changes", "error")}
            row["demo_timeline"] = bool(row["demo_timeline"])
            out.append(row)
        return out

    def artifact(self, kind: str, scan: int | None = None) -> Any:
        if scan is None:
            latest = self.latest_scan()
            scan = latest["id"] if latest else None
        body = self.db.value("SELECT body FROM scan_artifacts WHERE scan = ? AND kind = ?", scan, kind)
        return json.loads(body) if body else []

    def drift(self, scan: int) -> dict[str, Any]:
        """What changed in this scan compared with the state before it."""
        changes = []
        for row in self.db.all(
            """SELECT v.account, v.uid, v.change, v.config, v.tags, r.name, r.type, r.provider,
                 (SELECT p.id FROM resource_versions p WHERE p.account = v.account AND p.uid = v.uid AND p.scan < v.scan ORDER BY p.scan DESC, p.id DESC LIMIT 1) AS previous
               FROM resource_versions v JOIN resources r ON r.account = v.account AND r.uid = v.uid WHERE v.scan = ? ORDER BY v.change, r.type, r.name LIMIT 500""", scan):
            fields = []
            if row["change"] == "modified" and row["previous"]:
                before = self.db.one("SELECT config, tags FROM resource_versions WHERE id = ?", row["previous"])
                fields = diff({"config": json.loads(before["config"]), "tags": json.loads(before["tags"])}, {"config": json.loads(row["config"]), "tags": json.loads(row["tags"])})
            changes.append({k: row[k] for k in ("account", "uid", "change", "name", "type", "provider")} | {"fields": [f | {"path": f["path"].removeprefix("config.")} for f in fields]})
        events = self.db.all(
            """SELECT e.event, e.reason, f.id, f.policy, f.severity, f.uid, r.name, r.type FROM finding_events e JOIN findings f ON f.id = e.finding
               JOIN resources r ON r.account = f.account AND r.uid = f.uid WHERE e.scan = ? ORDER BY e.event, """ + SEVERITY_ORDER + " LIMIT 500", scan)
        for e in events:
            e["title"] = self.title(e["policy"])
        current = self.db.one("SELECT id, score, started_at FROM scans WHERE id = ?", scan)
        previous = self.db.one("SELECT id, score, started_at FROM scans WHERE id < ? AND status IN ('complete','partial') ORDER BY id DESC LIMIT 1", scan)
        return {"scan": current, "previous": previous, "resources": changes, "findings": events}

    def title(self, policy: str) -> str:
        return self.policies[policy].title if policy in self.policies else policy

    # --- resources ---------------------------------------------------------------------------------------

    def current_resources(self, *types: str) -> list[tuple[int, Resource]]:
        where = f" AND type IN ({','.join('?' * len(types))})" if types else ""
        rows = self.db.all("SELECT * FROM resources WHERE deleted_scan IS NULL" + where + " ORDER BY type, name", *types)
        return [(r["account"], Resource(r["uid"], r["provider"], r["type"], r["name"], r["account_id"], r["region"], json.loads(r["config"]), json.loads(r["tags"]))) for r in rows]

    def resources(self, *, provider: str = "", kind: str = "", text: str = "", deleted: bool = False, limit: int = 100, offset: int = 0) -> dict[str, Any]:
        clauses, args = ["deleted_scan IS " + ("NOT NULL" if deleted else "NULL")], []
        for column, value in (("provider", provider), ("type", kind)):
            if value:
                clauses.append(f"r.{column} = ?")
                args.append(value)
        if text:
            clauses.append("(r.name LIKE ? ESCAPE '\\' OR r.uid LIKE ? ESCAPE '\\' OR r.tags LIKE ? ESCAPE '\\')")
            args += [like(text)] * 3
        where = " AND ".join(clauses)
        rows = self.db.all(
            f"""SELECT r.account, r.uid, r.provider, r.type, r.name, r.account_id, r.region, r.tags, r.first_scan, r.last_scan, r.deleted_scan,
                  (SELECT COUNT(*) FROM findings f WHERE f.account = r.account AND f.uid = r.uid AND f.status = 'open') AS open_findings,
                  (SELECT COUNT(*) FROM resource_versions v WHERE v.account = r.account AND v.uid = r.uid) AS versions
                FROM resources r WHERE {where} ORDER BY open_findings DESC, r.type, r.name LIMIT ? OFFSET ?""", *args, limit, offset)
        types = self.db.all("SELECT provider, type, COUNT(*) AS count FROM resources WHERE deleted_scan IS NULL GROUP BY provider, type ORDER BY provider, type")
        return {"total": self.db.value(f"SELECT COUNT(*) FROM resources r WHERE {where}", *args), "items": [loads(r, "tags") for r in rows], "types": types}

    def resource(self, account: int, uid: str) -> dict[str, Any] | None:
        row = self.db.one("SELECT * FROM resources WHERE account = ? AND uid = ?", account, uid)
        if row is None:
            return None
        loads(row, "config", "tags")
        r = Resource(uid, row["provider"], row["type"], row["name"], row["account_id"], row["region"], row["config"], row["tags"])
        facts = facts_for(r, utcnow())
        row["derived"] = {k: v for k, v in facts.items() if k not in r.config}
        if is_data_store(r):
            s = classify(r)
            row["sensitivity"] = {"level": s.level, "reason": s.reason}
        row["checks"] = [{"policy": p.id, "title": p.title, "severity": p.severity, "outcome": p.evaluate(facts)[0]} for p in self.policies.values() if p.resource == r.type]
        history, before = [], None
        for v in self.db.all("SELECT v.scan, v.change, v.config, v.tags, s.started_at FROM resource_versions v JOIN scans s ON s.id = v.scan WHERE v.account = ? AND v.uid = ? ORDER BY v.id", account, uid):
            now = {"config": json.loads(v["config"]), "tags": json.loads(v["tags"])}
            fields = diff(before, now) if before and v["change"] == "modified" else []
            history.append({"scan": v["scan"], "at": v["started_at"], "change": v["change"], "fields": [f | {"path": f["path"].removeprefix("config.")} for f in fields]})
            before = now
        row["history"] = history[::-1]
        row["findings"] = [f for f in self.findings(limit=200, uid=uid, account=account)["items"]]
        return row

    # --- findings ----------------------------------------------------------------------------------------

    def findings(self, *, status: str = "", severity: str = "", provider: str = "", category: str = "", policy: str = "", text: str = "", uid: str = "", account: int | None = None, limit: int = 100, offset: int = 0) -> dict[str, Any]:
        """status: open, suppressed or resolved. Suppression is decided when reading, so an expired exception has no effect at once."""
        clauses, args = ["1 = 1"], []
        for column, value in (("f.severity", severity), ("r.provider", provider), ("f.policy", policy), ("f.uid", uid), ("f.account", account)):
            if value not in ("", None):
                clauses.append(f"{column} = ?")
                args.append(value)
        if status:
            clauses.append("f.status = ?")
            args.append("resolved" if status == "resolved" else "open")
        if text:
            clauses.append("(r.name LIKE ? ESCAPE '\\' OR f.uid LIKE ? ESCAPE '\\' OR f.policy LIKE ? ESCAPE '\\')")
            args += [like(text)] * 3
        rows = self.db.all(
            f"""SELECT f.id, f.account, f.uid, f.policy, f.severity, f.status, f.opened_at, f.resolved_at, f.reopened, f.first_scan, f.last_scan,
                  r.name, r.type, r.provider, r.region, r.account_id
                FROM findings f JOIN resources r ON r.account = f.account AND r.uid = f.uid
                WHERE {' AND '.join(clauses)} ORDER BY f.status, {SEVERITY_ORDER}, f.opened_at DESC, f.id""", *args)
        exceptions, items = active_exceptions(self.db), []
        for row in rows:
            p = self.policies.get(row["policy"])
            if row["status"] == "open" and (match := matching(exceptions, row["policy"], row["uid"])):
                row["status"], row["exception"] = "suppressed", {k: match[k] for k in ("id", "reason", "expires_at", "created_by")}
            row["title"], row["category"] = self.title(row["policy"]), p.category if p else ""
            if (not status or row["status"] == status) and (not category or row["category"] == category):
                items.append(row)
        return {"total": len(items), "by_severity": Counter(i["severity"] for i in items), "items": items[offset:offset + limit]}

    def finding(self, fid: str) -> dict[str, Any] | None:
        base = self.db.one("SELECT account, uid, evidence FROM findings WHERE id = ?", fid)
        if base is None:
            return None
        row = next(f for f in self.findings(uid=base["uid"], account=base["account"], limit=1000)["items"] if f["id"] == fid)
        row["evidence"] = json.loads(base["evidence"])
        p = self.policies.get(row["policy"])
        row["policy_detail"] = p.public_dict() if p else None
        row["events"] = self.db.all("SELECT scan, at, event, reason FROM finding_events WHERE finding = ? ORDER BY id DESC", fid)
        row["mode"] = self.db.value("SELECT mode FROM accounts WHERE id = ?", row["account"])
        row["attack_paths"] = [p for p in self.artifact("attack_paths") if base["uid"] in p["nodes"]][:5]
        return row

    # --- pages -------------------------------------------------------------------------------------------

    def overview(self) -> dict[str, Any]:
        latest = self.latest_scan()
        trend = [
            {"scan": r["id"], "at": r["started_at"], "score": r["score"], "demo_timeline": bool(r["demo_timeline"]), "open": json.loads(r["summary"]).get("open", {})}
            for r in self.db.all("SELECT id, started_at, score, demo_timeline, summary FROM scans WHERE status IN ('complete','partial') ORDER BY id DESC LIMIT 60")
        ][::-1]
        current = self.findings(limit=100000)
        open_items = [f for f in current["items"] if f["status"] == "open"]
        categories: dict[str, Counter[str]] = defaultdict(Counter)
        for f in open_items:
            categories[f["category"]][f["severity"]] += 1
        return {
            "scan": latest, "trend": trend,
            "open": Counter(f["severity"] for f in open_items),
            "suppressed": sum(f["status"] == "suppressed" for f in current["items"]),
            "categories": {k: dict(v) for k, v in sorted(categories.items())},
            "providers": self.db.all("SELECT provider, COUNT(*) AS resources FROM resources WHERE deleted_scan IS NULL GROUP BY provider"),
            "top_findings": open_items[:6],
            "attack_paths": self.artifact("attack_paths")[:4],
            "choke_points": self.artifact("choke_points")[:4],
            "drift": self.drift(latest["id"]) if latest else None,
            "exceptions_expiring": [e for e in active_exceptions(self.db) if (_days_left(e["expires_at"])) <= 14],
        }

    def storage(self) -> list[dict[str, Any]]:
        now, out = utcnow(), []
        for account, r in self.current_resources("aws.s3.bucket", "azure.storage.account", "gcp.storage.bucket"):
            facts, s = facts_for(r, now), classify(r)
            c, exposure = r.config, facts.get("exposure", {})
            item = {"account": account, "uid": r.uid, "name": r.name, "provider": r.provider, "type": r.type, "region": r.region, "tags": r.tags, "exposure": exposure, "sensitivity": s.level, "sensitivity_reason": s.reason}
            if r.provider == "aws":
                item |= {"encryption": (c.get("encryption") or {}).get("algorithm"), "versioning": (c.get("versioning") or {}).get("status") == "Enabled", "logging": (c.get("logging") or {}).get("enabled"), "tls_only": facts.get("requires_tls"), "guard": all(v is True for v in exposure["effective_block"].values())}
            elif r.provider == "azure":
                item |= {"encryption": "Microsoft-managed", "versioning": (c.get("soft_delete_days") or 0) > 0 if isinstance(c.get("soft_delete_days"), int) else None, "logging": None, "tls_only": c.get("https_only"), "guard": c.get("allow_blob_public_access") is False}
            else:
                item |= {"encryption": c.get("kms_key") or "Google-managed", "versioning": c.get("versioning"), "logging": c.get("logging"), "tls_only": None, "guard": c.get("public_access_prevention") == "enforced"}
            out.append(item)
        return sorted(out, key=lambda i: (i["exposure"].get("public") is not True, -i["sensitivity"], i["name"]))

    def compliance(self, scan: int | None = None) -> list[dict[str, Any]]:
        latest = self.latest_scan()
        scan = scan or (latest["id"] if latest else None)
        counts = {r["policy"]: r for r in self.db.all("SELECT * FROM scan_policies WHERE scan = ?", scan)}
        out = []
        for p in self.policies.values():
            c = counts.get(p.id, {})
            numbers = {k: c.get(k, 0) for k in ("passed", "failed", "suppressed", "unknown", "not_applicable")}
            status = "fail" if numbers["failed"] else "accepted" if numbers["suppressed"] else "unknown" if numbers["unknown"] else "pass" if numbers["passed"] else "no_resources"
            out.append(p.public_dict() | numbers | {"status": status})
        return out


def _days_left(expires_at: str) -> float:
    return (datetime.fromisoformat(expires_at.replace("Z", "+00:00")) - utcnow()).total_seconds() / 86400
