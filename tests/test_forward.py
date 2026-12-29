"""Delivery to SentinelX, against a small HTTP server that stands in for it."""

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from cloudshield.db import Database, stamp
from cloudshield.forward import Forwarder
from cloudshield.policy.loader import load_policies
from conftest import POLICIES

FIELDS = {"timestamp", "source", "host", "user", "action", "outcome", "severity", "src_ip", "message", "attributes"}


@pytest.fixture
def receiver():
    calls, answers = [], []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            calls.append((self.path, self.headers.get("Authorization"), json.loads(body)))
            self.send_response(answers.pop(0) if answers else 202)
            self.end_headers()

        def log_message(self, *_):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}", calls, answers
    server.shutdown()
    server.server_close()


@pytest.fixture
def db(tmp_path):
    db = Database(tmp_path / "x.db")
    now = stamp()
    db.run("INSERT INTO accounts (provider, name, mode, created_at) VALUES ('aws','a','demo',?)", now)
    db.run("INSERT INTO resources VALUES (1,'arn:aws:s3:::docs','aws','aws.s3.bucket','docs','111122223333','eu-west-1','{}','{}','h',1,1,NULL)")
    db.run("INSERT INTO findings (id, account, uid, policy, severity, status, evidence, first_scan, last_scan, opened_at) VALUES ('f1',1,'arn:aws:s3:::docs','CS-AWS-S3-001','critical','open','[]',1,1,?)", now)
    db.run("INSERT INTO finding_events (finding, scan, at, event) VALUES ('f1',1,?,'opened')", now)
    return db


def test_events_have_the_agreed_shape(db, receiver):
    url, calls, _ = receiver
    Forwarder(db, load_policies(POLICIES), url, "test-token").scan_finished(1)
    ((path, authorization, events),) = calls
    assert (path, authorization) == ("/api/v1/ingest/events", "Bearer test-token")
    assert set(events[0]) == FIELDS
    assert events[0]["action"] == "finding_opened" and events[0]["severity"] == "critical" and events[0]["host"] == "docs"
    assert events[0]["attributes"]["policy_id"] == "CS-AWS-S3-001"
    assert db.value("SELECT COUNT(*) FROM outbox") == 0


def test_an_outage_delays_events_instead_of_losing_them(db, receiver):
    url, calls, answers = receiver
    answers.append(503)
    f = Forwarder(db, load_policies(POLICIES), url, "test-token")
    f.scan_finished(1)
    assert f.status() == {"enabled": True, "waiting": 1, "last_error": "HTTP 503"}
    assert f.flush() == 1
    assert calls[0][2] == calls[1][2]
    assert f.status()["waiting"] == 0


def test_unreachable_receiver_does_not_raise(db):
    f = Forwarder(db, load_policies(POLICIES), "http://127.0.0.1:9", None)
    f.scan_finished(1)
    assert f.status()["last_error"] == "ConnectError"


def test_off_by_default(db):
    f = Forwarder(db, load_policies(POLICIES), None, None)
    f.scan_finished(1)
    assert db.value("SELECT COUNT(*) FROM outbox") == 0 and f.status()["enabled"] is False
