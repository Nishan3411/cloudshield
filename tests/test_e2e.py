"""End to end: the real server as a separate process, spoken to over HTTP.

Two journeys are covered. The demo journey uses the shipped inventory. The AWS journey points the real
collector at a moto server, which imitates the AWS API locally. No real cloud account is involved.
"""

import json
import os
import re
import signal
import socket
import subprocess
import sys
import time

import httpx
import pytest

import clouds
from conftest import ROOT

PASSWORD = "end-to-end-password"


def free_port():
    """The first free port of this project's range."""
    for port in range(7510, 7550):
        with socket.socket() as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.bind(("127.0.0.1", port))
                return port
            except OSError:
                continue
    pytest.fail("no free port between 7510 and 7549")


class Server:
    def __init__(self, data_dir, **env):
        self.port = free_port()
        self.log = open(data_dir / "server.log", "a+")  # noqa: SIM115
        self.process = subprocess.Popen(
            [sys.executable, "-m", "cloudshield"], cwd=ROOT / "backend", stdout=self.log, stderr=subprocess.STDOUT,
            env={**os.environ, "CLOUDSHIELD_PORT": str(self.port), "CLOUDSHIELD_DATA_DIR": str(data_dir), "CLOUDSHIELD_ADMIN_PASSWORD": PASSWORD, "SENTINELX_URL": "", **env},
        )
        self.http = httpx.Client(base_url=f"http://127.0.0.1:{self.port}", headers={"X-CloudShield": "1"}, timeout=30)
        deadline = time.monotonic() + 60
        while True:
            try:
                if self.http.get("/healthz").json()["status"] == "ok":
                    return
            except httpx.TransportError:
                pass
            if self.process.poll() is not None or time.monotonic() > deadline:
                self.stop()
                pytest.fail("the server did not start:\n" + self.output())
            time.sleep(0.1)

    def output(self):
        self.log.flush()
        self.log.seek(0)
        return self.log.read()

    def login(self, password=PASSWORD):
        assert self.http.post("/api/v1/auth/login", json={"username": "admin", "password": password}).status_code == 200
        return self

    def get(self, path, **params):
        r = self.http.get("/api/v1" + path, params=params)
        assert r.status_code == 200, r.text
        return r.json()

    def scan(self):
        started = self.http.post("/api/v1/scans")
        assert started.status_code == 202, started.text
        uid, deadline = started.json()["id"], time.monotonic() + 90
        while time.monotonic() < deadline:
            row = self.get(f"/scans/{uid}")
            if row["status"] != "running":
                return row
            time.sleep(0.1)
        pytest.fail("the scan did not finish")

    def stop(self):
        """Asks politely with SIGTERM and returns how long that took."""
        started = time.monotonic()
        if self.process.poll() is None:
            self.process.send_signal(signal.SIGTERM)
            try:
                self.process.wait(30)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
                pytest.fail("the server ignored SIGTERM")
        self.http.close()
        return time.monotonic() - started


@pytest.fixture
def start(tmp_path):
    servers = []

    def run(**env):
        servers.append(Server(tmp_path, **env))
        return servers[-1]

    yield run
    for s in servers:
        s.stop()
        s.log.close()


def public_bucket(server, name):
    (item,) = server.get("/findings", policy="CS-AWS-S3-001", q=name)["items"]
    return item


def test_demo_scan_fix_rescan(start):
    server = start().login()
    before = server.scan()
    assert before["status"] == "complete"

    # The public bucket is flagged and tops the list of attack paths.
    finding = public_bucket(server, "halden-customer-documents")
    assert (finding["status"], finding["severity"]) == ("open", "critical")
    assert server.get("/attack-paths")["paths"][0]["target"] == finding["uid"]

    # The remediation is shown as text. Nothing is executed.
    detail = server.get(f"/findings/{finding['id']}")
    assert "put-public-access-block" in detail["policy_detail"]["remediation"]["cli"]
    assert "aws_s3_bucket_public_access_block" in detail["policy_detail"]["remediation"]["terraform"]

    # The configuration is fixed (here: in the demo inventory) and scanned again.
    assert server.http.post(f"/api/v1/findings/{finding['id']}/simulate-fix").status_code == 200
    assert public_bucket(server, "halden-customer-documents")["status"] == "open", "only a scan resolves a finding"
    after = server.scan()

    assert public_bucket(server, "halden-customer-documents")["status"] == "resolved"
    assert after["score"] > before["score"]
    assert finding["uid"] not in {p["target"] for p in server.get("/attack-paths")["paths"] if len(p["steps"]) == 1}
    drift = server.get(f"/scans/{after['id']}/drift")
    assert finding["uid"] in {r["uid"] for r in drift["resources"]}
    assert any(e["event"] == "resolved" and e["policy"] == "CS-AWS-S3-001" for e in drift["findings"])


def test_state_survives_a_restart_and_sigterm_is_graceful(start):
    first = start().login()
    scan = first.scan()
    token = first.http.cookies["cloudshield_session"]
    assert first.stop() < 10

    second = start(CLOUDSHIELD_ADMIN_PASSWORD="another-password-entirely")
    second.http.cookies.set("cloudshield_session", token)
    assert second.get("/me")["username"] == "admin", "the session is still valid"
    assert second.get("/overview")["scan"]["id"] == scan["id"]
    assert second.get("/overview")["scan"]["score"] == scan["score"]
    second.login(PASSWORD)  # the variable only sets the first password, it never overwrites one


def test_sigterm_during_a_scan_leaves_a_usable_database(start):
    first = start().login()
    first.http.post("/api/v1/scans")
    first.stop()
    second = start().login()
    assert not second.get("/scans")["running"]
    assert all(s["status"] in ("complete", "interrupted") for s in second.get("/scans")["items"])
    assert second.scan()["status"] == "complete"


def test_first_password_is_generated_and_printed_once(start):
    first = start(CLOUDSHIELD_ADMIN_PASSWORD="")
    password = re.search(r"with password (\S+)", first.output())[1]
    assert len(password) >= 16
    first.login(password)
    first.stop()
    second = start(CLOUDSHIELD_ADMIN_PASSWORD="")
    assert second.output().count("with password") == 1, "the log holds the first start only"
    second.login(password)


@pytest.fixture
def aws():
    """A moto server in its own process."""
    port = free_port()
    process = subprocess.Popen([sys.executable, "-m", "moto.server", "-H", "127.0.0.1", "-p", str(port)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    url = f"http://127.0.0.1:{port}"
    try:
        for _ in range(300):
            try:
                httpx.get(url + "/moto-api/", timeout=2)
                break
            except httpx.TransportError:
                time.sleep(0.1)
        clouds.seed_aws(url)
        yield url
    finally:
        process.terminate()
        process.wait(15)


def test_aws_collection_against_moto(aws, start, tmp_path):
    server = start(CLOUDSHIELD_DEMO="false", CLOUDSHIELD_ENABLE_LIVE="true", CLOUDSHIELD_AWS_ENDPOINT_URL=aws).login()
    assert server.http.post("/api/v1/accounts", json={"provider": "aws", "name": "moto", "options": {"regions": ["eu-west-1"]}}).status_code == 201
    before = server.scan()
    assert before["status"] == "complete", json.dumps(before["summary"]["accounts"])
    finding = public_bucket(server, "acme-customer-contracts")
    assert finding["status"] == "open"
    assert server.get(f"/findings/{finding['id']}")["can_simulate_fix"] is False
    assert server.http.post(f"/api/v1/findings/{finding['id']}/simulate-fix").status_code == 409, "real accounts are never changed"
    routes = {tuple(n.rsplit(":", 1)[-1].rsplit("/", 1)[-1] for n in p["nodes"][1:]) for p in server.get("/attack-paths")["paths"]}
    assert any(len(r) == 3 and r[1:] == ("web", "acme-customer-contracts") for r in routes), f"internet -> instance -> role -> bucket not in {routes}"

    clouds.fix_public_bucket(aws)
    after = server.scan()
    assert public_bucket(server, "acme-customer-contracts")["status"] == "resolved"
    assert after["score"] > before["score"]
    # Values a scanner has no business keeping are not in the database.
    raw = b"".join(p.read_bytes() for p in tmp_path.glob("cloudshield.db*"))
    assert b"acme-customer-contracts" in raw
    assert b"value-must-not-be-stored" not in raw and b"never-read-by-the-collector" not in raw
