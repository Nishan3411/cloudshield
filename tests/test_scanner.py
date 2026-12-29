"""The life of a finding across scans, with a hand-driven collector."""

import copy
from datetime import timedelta

import pytest

from cloudshield.collectors.base import CollectorError
from cloudshield.db import Database, stamp
from cloudshield.graph.store import SqliteGraphStore
from cloudshield.model import Resource, Snapshot, unknown
from cloudshield.policy.loader import load_policies
from cloudshield.queries import Queries
from cloudshield.scanner import ScanBusy, Scanner
from conftest import NOW, POLICIES

BUCKET = "arn:aws:s3:::docs"
BLOCK = {"block_public_acls": True, "ignore_public_acls": True, "block_public_policy": True, "restrict_public_buckets": True}
PUBLIC = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": BUCKET + "/*"}]}
PUBLIC_READ = "CS-AWS-S3-001"


def bucket(**config):
    base = {"acl": [], "policy": None, "public_access_block": None, "account_public_access_block": None, "encryption": {"algorithm": "aws:kms"}, "versioning": {"status": "Enabled"}, "logging": {"enabled": True}}
    return Resource(BUCKET, "aws", "aws.s3.bucket", "docs", "111122223333", "eu-west-1", {**base, **config}, {"classification": "confidential"})


class World:
    """Stands in for a cloud account: set .resources, then scan."""

    def __init__(self, path):
        self.db = Database(path / "test.db")
        self.policies = load_policies(POLICIES)
        self.resources, self.errors, self.complete, self.down = [bucket(policy=PUBLIC)], [], True, False
        self.db.run("INSERT INTO accounts (provider, name, mode, created_at) VALUES ('aws', 'test', 'live', ?)", stamp(NOW))
        self.scanner = Scanner(self.db, SqliteGraphStore(self.db.connect), self.policies, POLICIES / "aws_escalation.yaml", self.collect)
        self.queries = Queries(self.db, self.policies)
        self.day = 0

    def collect(self, _account):
        if self.down:
            raise CollectorError("could not connect")
        return Snapshot("111122223333", "aws", copy.deepcopy(self.resources), list(self.errors), self.complete)

    def scan(self):
        self.day += 1
        self.scanner.run("tester", now=NOW + timedelta(days=self.day))
        return self.db.one("SELECT * FROM scans ORDER BY id DESC LIMIT 1")

    def status(self, policy=PUBLIC_READ):
        return self.db.value("SELECT status FROM findings WHERE policy = ? AND uid = ?", policy, BUCKET)

    def events(self, policy=PUBLIC_READ):
        return [(e["event"], e["reason"]) for e in self.db.all("SELECT e.event, e.reason FROM finding_events e JOIN findings f ON f.id = e.finding WHERE f.policy = ? ORDER BY e.id", policy)]


@pytest.fixture
def world(tmp_path):
    return World(tmp_path)


def test_opened_resolved_reopened(world):
    first = world.scan()
    assert first["status"] == "complete"
    assert world.status() == "open"
    world.scan()
    assert world.events() == [("opened", None)], "a second scan of the same state adds no event"
    world.resources = [bucket(policy=PUBLIC, public_access_block=BLOCK)]
    fixed = world.scan()
    assert world.status() == "resolved"
    assert fixed["score"] > first["score"]
    world.resources = [bucket(policy=PUBLIC)]
    world.scan()
    assert world.events() == [("opened", None), ("resolved", "The check passes now"), ("reopened", None)]
    assert world.db.value("SELECT reopened FROM findings WHERE policy = ?", PUBLIC_READ) == 1


def test_an_unreadable_setting_does_not_resolve_the_finding(world):
    world.scan()
    world.resources, world.errors = [bucket(policy=unknown("AccessDenied: s3:GetBucketPolicy"))], [{"call": "s3:GetBucketPolicy", "code": "AccessDenied", "message": "no"}]
    assert world.scan()["status"] == "partial"
    assert world.status() == "open"


def test_a_failed_listing_does_not_delete_the_inventory(world):
    world.scan()
    world.resources, world.complete = [], False
    world.scan()
    assert world.status() == "open"
    assert world.db.value("SELECT COUNT(*) FROM resources WHERE deleted_scan IS NULL") == 1


def test_a_deleted_resource_resolves_its_findings_and_keeps_its_history(world):
    world.scan()
    world.resources = []
    world.scan()
    assert world.events()[-1] == ("resolved", "The resource no longer exists")
    row = world.queries.resource(1, BUCKET)
    assert [h["change"] for h in row["history"]] == ["deleted", "created"]
    world.resources = [bucket()]
    world.scan()
    assert [h["change"] for h in world.queries.resource(1, BUCKET)["history"]] == ["created", "deleted", "created"]


def test_connection_failure_fails_the_scan_and_changes_nothing(world):
    world.scan()
    world.down = True
    assert world.scan()["status"] == "failed"
    assert world.status() == "open"
    assert world.queries.latest_scan()["id"] == 1, "views keep showing the last good scan"


def test_one_account_down_keeps_the_state_of_the_other(world):
    world.scan()
    world.db.run("INSERT INTO accounts (provider, name, mode, created_at) VALUES ('aws', 'second', 'live', ?)", stamp(NOW))
    works = world.collect
    other = Resource("arn:aws:s3:::other", "aws", "aws.s3.bucket", "other", "444455556666", config=bucket().config)
    world.scanner.collect = lambda a: works(a) if a["id"] == 1 else Snapshot("444455556666", "aws", [other])
    assert world.scan()["status"] == "complete"

    def second_only(account):
        if account["id"] == 1:
            raise CollectorError("expired role")
        return Snapshot("444455556666", "aws", [other])

    world.scanner.collect = second_only
    assert world.scan()["status"] == "partial"
    assert world.status() == "open"
    assert world.db.value("SELECT COUNT(*) FROM resources WHERE deleted_scan IS NULL") == 2


def test_drift_names_the_setting_that_changed(world):
    world.scan()
    world.resources = [bucket(policy=PUBLIC, versioning={"status": "Suspended"})]
    world.scan()
    (change,) = world.queries.drift(2)["resources"]
    assert change["change"] == "modified"
    assert change["fields"] == [{"path": "versioning.status", "before": "Enabled", "after": "Suspended"}]


def exception(world, days, pattern=BUCKET):
    world.db.run("INSERT INTO exceptions (policy, resource_pattern, reason, created_by, created_at, expires_at) VALUES (?,?,?,?,?,?)", PUBLIC_READ, pattern, "public by design", "t", stamp(NOW), stamp(NOW + timedelta(days=days)))


def test_an_exception_leaves_the_score_and_comes_back_when_it_expires(world):
    exception(world, days=1.5)
    covered = world.scan()  # day 1
    assert world.status() == "open", "suppression is a view on a finding, not a state change"
    expired = world.scan()  # day 2
    assert covered["score"] > expired["score"]


def test_exception_for_another_resource_does_not_apply(world):
    exception(world, days=300, pattern="arn:aws:s3:::other*")
    a = world.scan()["score"]
    exception(world, days=300, pattern="arn:aws:s3:::do?s")
    assert world.scan()["score"] > a


def test_only_one_scan_runs_at_a_time(world):
    import threading

    gate, entered = threading.Event(), threading.Event()

    def slow(account):
        entered.set()
        gate.wait(10)
        return world.collect(account)

    world.scanner.collect = slow
    world.scanner.start("a")
    assert entered.wait(5)
    with pytest.raises(ScanBusy):
        world.scanner.start("b")
    gate.set()
    assert world.scanner.wait(10)
    assert world.db.value("SELECT status FROM scans") == "complete"


def test_a_scan_cut_off_by_a_crash_is_marked_on_start(world):
    world.db.run("INSERT INTO scans (started_at, status, started_by) VALUES (?, 'running', 'x')", stamp(NOW))
    Scanner(world.db, SqliteGraphStore(world.db.connect), world.policies, POLICIES / "aws_escalation.yaml", world.collect)
    assert world.db.value("SELECT status FROM scans") == "interrupted"


def test_an_error_while_storing_leaves_no_half_written_scan(world, monkeypatch):
    world.scan()
    world.resources = [bucket(policy=PUBLIC, public_access_block=BLOCK)]
    monkeypatch.setattr(world.scanner, "_finish", lambda *_: 1 / 0)
    assert world.scan()["status"] == "failed"
    assert world.status() == "open", "the resolved state was rolled back"
    assert len(world.queries.resource(1, BUCKET)["history"]) == 1


def test_old_detail_is_dropped_but_scores_stay(world, monkeypatch):
    monkeypatch.setattr("cloudshield.scanner.KEEP_DETAIL", 2)
    for _ in range(4):
        world.scan()
    assert world.db.value("SELECT COUNT(DISTINCT scan) FROM scan_artifacts") == 2
    assert world.db.value("SELECT COUNT(DISTINCT graph_id) FROM graph_nodes") == 2
    assert world.db.value("SELECT COUNT(score) FROM scans") == 4


def test_a_database_from_a_newer_version_is_refused(tmp_path):
    db = Database(tmp_path / "x.db")
    db.connect().execute("PRAGMA user_version = 99")
    with pytest.raises(SystemExit, match="newer CloudShield"):
        Database(tmp_path / "x.db")
