"""Optional delivery of finding events to SentinelX. Off unless SENTINELX_URL is set in the environment.

Events are written to an outbox table first and removed after a 2xx answer, so an outage of the receiver
delays events instead of losing them. Delivery is at least once.
"""

from __future__ import annotations

import json
import logging
import threading
from typing import Any

import httpx

from .db import Database, stamp
from .policy.loader import Policy

log = logging.getLogger("cloudshield.forward")
BATCH = 200
MAX_OUTBOX = 50000


class Forwarder:
    def __init__(self, db: Database, policies: tuple[Policy, ...], url: str | None, token: str | None, client: httpx.Client | None = None):
        self.db = db
        self.policies = {p.id: p for p in policies}
        self.url = url
        self.token = token
        self.client = client or httpx.Client(timeout=10, follow_redirects=False)
        self._sending = threading.Lock()

    @property
    def enabled(self) -> bool:
        return self.url is not None

    def enqueue_scan(self, scan: int) -> int:
        if not self.enabled:
            return 0
        rows = self.db.all(
            """SELECT e.at, e.event, e.reason, f.id, f.uid, f.policy, f.severity, r.name, r.type, r.provider, r.account_id, r.region
               FROM finding_events e JOIN findings f ON f.id = e.finding JOIN resources r ON r.account = f.account AND r.uid = f.uid
               WHERE e.scan = ? ORDER BY e.id""", scan)
        bodies = [(json.dumps(self._event(row, scan)), stamp()) for row in rows]
        with self.db.transaction() as db:
            db.executemany("INSERT INTO outbox (body, created_at) VALUES (?,?)", bodies)
            db.execute("DELETE FROM outbox WHERE id <= (SELECT MAX(id) FROM outbox) - ?", (MAX_OUTBOX,))
        return len(bodies)

    def _event(self, row: dict[str, Any], scan: int) -> dict[str, Any]:
        policy = self.policies.get(row["policy"])
        title = policy.title if policy else row["policy"]
        return {
            "timestamp": row["at"], "source": "cloudshield", "host": row["name"], "user": "", "action": f"finding_{row['event']}",
            "outcome": "success" if row["event"] == "resolved" else "failure", "severity": row["severity"], "src_ip": "",
            "message": f"{title}: {row['name']}" + (f" ({row['reason']})" if row["reason"] else ""),
            "attributes": {"finding_id": row["id"], "policy_id": row["policy"], "resource": row["uid"], "resource_type": row["type"], "provider": row["provider"], "account_id": row["account_id"], "region": row["region"], "scan": scan},
        }

    def flush(self) -> int:
        """Sends what is waiting. Stops at the first failure and leaves the rest for the next scan."""
        if not self.enabled or not self._sending.acquire(blocking=False):
            return 0
        sent = 0
        try:
            while rows := self.db.all("SELECT id, body FROM outbox ORDER BY id LIMIT ?", BATCH):
                ids = [(r["id"],) for r in rows]
                error = self._post([json.loads(r["body"]) for r in rows])
                with self.db.transaction() as db:
                    if error is None:
                        db.executemany("DELETE FROM outbox WHERE id = ?", ids)
                    else:
                        db.executemany("UPDATE outbox SET attempts = attempts + 1, last_error = ? WHERE id = ?", [(error, i) for (i,) in ids])
                if error:
                    log.warning("SentinelX delivery failed: %s", error)
                    break
                sent += len(rows)
        finally:
            self._sending.release()
        return sent

    def _post(self, events: list[dict[str, Any]]) -> str | None:
        headers = {"Authorization": f"Bearer {self.token}"} if self.token else {}
        try:
            response = self.client.post(f"{self.url}/api/v1/ingest/events", json=events, headers=headers)
        except httpx.HTTPError as exc:
            return type(exc).__name__
        return None if response.is_success else f"HTTP {response.status_code}"

    def scan_finished(self, scan: int) -> None:
        if self.enabled:
            self.enqueue_scan(scan)
            self.flush()

    def status(self) -> dict[str, Any]:
        row = self.db.one("SELECT COUNT(*) AS waiting, MAX(last_error) AS last_error FROM outbox")
        return {"enabled": self.enabled, **(row or {})}
