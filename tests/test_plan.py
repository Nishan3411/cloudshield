"""The remediation plan: its preview has to be what a real scan finds afterwards."""

import time

import pytest
from fastapi.testclient import TestClient

from cloudshield.api.app import create_app
from cloudshield.demo import DOCUMENTS
from test_api import HEADERS, PASSWORD, settings


@pytest.fixture
def client(tmp_path):
    with TestClient(create_app(settings(tmp_path)), headers=HEADERS) as c:
        assert c.post("/api/v1/auth/login", json={"username": "admin", "password": PASSWORD}).status_code == 200
        yield c


def scan(c):
    assert c.post("/api/v1/scans").status_code == 202
    for _ in range(200):
        if not c.get("/api/v1/scans", params={"limit": 1}).json()["running"]:
            return c.get("/api/v1/overview").json()["scan"]
        time.sleep(0.02)
    raise AssertionError("the scan did not finish")


def available(c, *policies):
    return [f["id"] for f in c.get("/api/v1/plan").json()["available"] if not policies or f["policy"] in policies]


@pytest.mark.parametrize("policies", [("CS-AWS-S3-001",), ("CS-AWS-EC2-001", "CS-AZ-NET-002", "CS-GCP-NET-001"), ()])
def test_the_preview_matches_a_scan_after_the_fix(client, policies):
    chosen = available(client, *policies)
    plan = client.post("/api/v1/plan/preview", json={"findings": chosen}).json()
    assert plan["before"]["score"] == scan(client)["score"]
    assert client.post("/api/v1/plan/apply", json={"findings": chosen}).json() == {"applied": len(chosen)}
    after = scan(client)
    assert plan["after"]["score"] == after["score"] > plan["before"]["score"]
    assert plan["after"]["open"] == after["summary"]["open"]
    assert plan["after"]["attack_paths"] == after["summary"]["attack_paths"]
    assert [p["id"] for p in plan["paths_left"]] == [p["id"] for p in client.get("/api/v1/attack-paths").json()["paths"]]
    assert set(chosen) <= set(plan["resolved"])


def test_a_preview_stores_nothing(client):
    before = client.get("/api/v1/plan").json()
    client.post("/api/v1/plan/preview", json={"findings": available(client)[:5]})
    assert client.get("/api/v1/plan").json() == before
    assert before["in_place"] == []


def test_suggestions_are_worth_what_they_say(client):
    plan = client.post("/api/v1/plan/preview", json={"findings": []}).json()
    assert plan["before"] == plan["after"] and plan["resolved"] == [] and plan["paths_broken"] == []
    first = plan["next"][0]
    assert [n["gain"] for n in plan["next"]] == sorted((n["gain"] for n in plan["next"]), reverse=True)
    again = client.post("/api/v1/plan/preview", json={"findings": [first["finding"]]}).json()
    assert round(again["after"]["score"] - plan["before"]["score"], 1) == first["gain"] > 0
    assert first["finding"] not in [n["finding"] for n in again["next"]]


def test_a_fix_can_be_undone(client):
    [fid] = [f["id"] for f in client.get("/api/v1/plan").json()["available"] if f["uid"] == DOCUMENTS and f["policy"] == "CS-AWS-S3-001"]
    assert client.delete(f"/api/v1/findings/{fid}/simulate-fix").status_code == 404
    client.post("/api/v1/plan/apply", json={"findings": [fid]})
    [fix] = client.get("/api/v1/plan").json()["in_place"]
    assert (fix["finding"], fix["scanned"]) == (fid, False)
    assert fid not in available(client)
    scan(client)
    assert client.get("/api/v1/plan").json()["in_place"][0]["scanned"] is True
    assert client.delete(f"/api/v1/findings/{fid}/simulate-fix").status_code == 200
    scan(client)
    assert client.get(f"/api/v1/findings/{fid}").json()["status"] == "open"


def test_real_accounts_and_unknown_findings_are_refused(client):
    fid = available(client)[0]
    assert client.post("/api/v1/plan/preview", json={"findings": ["nope"]}).status_code == 409
    client.app.state.core.db.run("UPDATE accounts SET mode = 'live'")
    for path in ("preview", "apply"):
        answer = client.post(f"/api/v1/plan/{path}", json={"findings": [fid]})
        assert answer.status_code == 409 and "Only the demo" in answer.json()["detail"]
    assert client.get("/api/v1/plan").json()["available"] == []


def test_a_check_shows_its_rule_and_its_resources(client):
    check = client.get("/api/v1/policies/CS-AWS-S3-001").json()
    assert check["check"]["all"][0]["path"] == "exposure.public_read" and set(check["examples"]) == {"pass", "fail"}
    outcomes = {r["name"]: r for r in check["resources"]}
    assert outcomes["halden-customer-documents"]["outcome"] == "fail" and outcomes["halden-customer-documents"]["finding"]
    assert outcomes["halden-website-assets"]["outcome"] == "suppressed"
    assert outcomes["halden-payroll-exports"]["outcome"] == "pass"
    assert client.get("/api/v1/policies/nope").status_code == 404
    assert len(client.get("/api/v1/techniques").json()) == 21


def test_older_graphs_can_be_opened(client):
    now, then = client.get("/api/v1/graph").json(), client.get("/api/v1/graph", params={"scan": 1}).json()
    assert then["total"] < now["total"] and all(n["worst"] is None for n in then["nodes"])
    old = client.get("/api/v1/attack-paths", params={"scan": 1}).json()["paths"]
    assert old and old != client.get("/api/v1/attack-paths").json()["paths"]
    assert all(p["target_label"] != "haldenlake" for p in old), "the analytics machine had no public address then"
    assert client.get("/api/v1/graph", params={"scan": 999}).status_code == 404
