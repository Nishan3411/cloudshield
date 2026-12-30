"""The HTTP API in process: sessions, roles, limits and the views on top of the demo data."""

import csv
import io
import re

import pytest
from fastapi.testclient import TestClient

from cloudshield.api.app import create_app
from cloudshield.demo import DOCUMENTS
from cloudshield.settings import Settings
from conftest import POLICIES, ROOT

PASSWORD = "correct horse battery"
HEADERS = {"X-CloudShield": "1"}


def settings(path, **extra):
    return Settings(data_dir=path, policy_dir=POLICIES, static_dir=path / "no-frontend", iac_scanner=ROOT / "bin/cloudshield-iac", admin_password=PASSWORD, **extra)


@pytest.fixture(scope="module")
def app(tmp_path_factory):
    app = create_app(settings(tmp_path_factory.mktemp("api")))
    with TestClient(app, headers=HEADERS) as admin:
        assert admin.post("/api/v1/auth/login", json={"username": "admin", "password": PASSWORD}).status_code == 200
        for role in ("viewer", "analyst"):
            assert admin.post("/api/v1/users", json={"username": role, "password": PASSWORD, "role": role}).status_code == 201
    return app


def client(app, username=None):
    c = TestClient(app, headers=HEADERS)
    if username:
        assert c.post("/api/v1/auth/login", json={"username": username, "password": PASSWORD}).status_code == 200
    return c


@pytest.fixture
def admin(app):
    return client(app, "admin")


def documents_finding(c):
    items = c.get("/api/v1/findings", params={"policy": "CS-AWS-S3-001", "q": "customer-documents"}).json()["items"]
    return items[0]


# --- who may do what ---------------------------------------------------------------------------------------

OPEN = {("GET", "/healthz"), ("POST", "/api/v1/auth/login")}


def routes(app):
    for path, methods in app.openapi()["paths"].items():
        for method in methods:
            yield method.upper(), path


def test_every_endpoint_but_two_needs_a_session(app):
    c = client(app)
    seen = 0
    for method, path in routes(app):
        if (method, path) in OPEN:
            continue
        url = path.replace("{uid}", "1").replace("{scan}", "1").replace("{fid}", "x").replace("{kind}", "csv")
        assert c.request(method, url, json={}).status_code == 401, f"{method} {path}"
        seen += 1
    assert seen > 25


ANALYST_ONLY = [("POST", "/api/v1/scans", None), ("POST", "/api/v1/demo/reset", None), ("POST", "/api/v1/findings/x/simulate-fix", None), ("DELETE", "/api/v1/findings/x/simulate-fix", None), ("POST", "/api/v1/plan/apply", {"findings": []}), ("POST", "/api/v1/iac/scan", {"files": {"a.tf": ""}}), ("POST", "/api/v1/exceptions", {}), ("DELETE", "/api/v1/exceptions/1", None)]
ADMIN_ONLY = [("GET", "/api/v1/users", None), ("POST", "/api/v1/users", {}), ("PATCH", "/api/v1/users/1", {}), ("GET", "/api/v1/audit", None), ("POST", "/api/v1/accounts", {}), ("DELETE", "/api/v1/accounts/1", None)]


@pytest.mark.parametrize(("method", "path", "body"), ANALYST_ONLY + ADMIN_ONLY)
def test_viewer_cannot_change_anything(app, method, path, body):
    assert client(app, "viewer").request(method, path, json=body).status_code == 403


@pytest.mark.parametrize(("method", "path", "body"), ADMIN_ONLY)
def test_analyst_cannot_administer(app, method, path, body):
    assert client(app, "analyst").request(method, path, json=body).status_code == 403


def test_requests_from_other_sites_are_refused(app):
    c = client(app, "admin")
    del c.headers["X-CloudShield"]
    assert c.post("/api/v1/scans").status_code == 403
    assert c.get("/api/v1/overview").status_code == 200


def test_cookie_flags_and_security_headers(app, tmp_path):
    r = client(app).post("/api/v1/auth/login", json={"username": "admin", "password": PASSWORD})
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie and "secure" not in cookie
    assert r.headers["content-security-policy"].startswith("default-src 'self'")
    assert r.headers["x-frame-options"] == "DENY"
    with TestClient(create_app(settings(tmp_path, secure_cookie=True, demo=False)), headers=HEADERS) as c:
        assert "secure" in c.post("/api/v1/auth/login", json={"username": "admin", "password": PASSWORD}).headers["set-cookie"].lower()


def test_logout_ends_the_session(app):
    c = client(app, "viewer")
    token = c.cookies["cloudshield_session"]
    c.post("/api/v1/auth/logout")
    assert client(app).get("/api/v1/me", headers={"Cookie": f"cloudshield_session={token}"}).status_code == 401


def test_session_tokens_and_passwords_are_not_stored_in_clear(app):
    c = client(app, "viewer")
    db = app.state.core.db
    assert not db.all("SELECT * FROM sessions WHERE token_hash = ?", c.cookies["cloudshield_session"])
    assert all(r["password_hash"].startswith("$argon2id$") for r in db.all("SELECT password_hash FROM users"))


def test_password_change_disable_and_demotion_take_effect_at_once(app, admin):
    uid = admin.post("/api/v1/users", json={"username": "temp", "password": PASSWORD, "role": "admin"}).json()["id"]
    c, other = client(app, "temp"), client(app, "temp")
    assert c.post("/api/v1/me/password", json={"current": "wrong", "new": PASSWORD + " 2"}).status_code == 400
    assert c.post("/api/v1/me/password", json={"current": PASSWORD, "new": "short"}).status_code == 422
    assert c.post("/api/v1/me/password", json={"current": PASSWORD, "new": " " + PASSWORD + " "}).status_code == 200
    assert c.get("/api/v1/me").status_code == 200
    assert other.get("/api/v1/me").status_code == 401, "other sessions end"
    login = {"username": "temp", "password": PASSWORD}
    assert client(app).post("/api/v1/auth/login", json=login).status_code == 401, "spaces are part of the password"
    assert admin.patch(f"/api/v1/users/{uid}", json={"role": "viewer"}).status_code == 200
    assert c.get("/api/v1/users").status_code == 403
    assert admin.patch(f"/api/v1/users/{uid}", json={"disabled": True}).status_code == 200
    assert c.get("/api/v1/me").status_code == 401


def test_admin_cannot_lock_themselves_out(admin):
    me = next(u for u in admin.get("/api/v1/users").json() if u["username"] == "admin")
    for change in ({"disabled": True}, {"role": "viewer"}):
        assert admin.patch(f"/api/v1/users/{me['id']}", json=change).status_code == 400


def test_repeated_wrong_passwords_are_throttled(tmp_path):
    with TestClient(create_app(settings(tmp_path, demo=False)), headers=HEADERS) as c:
        codes = [c.post("/api/v1/auth/login", json={"username": "admin", "password": "wrong"}).status_code for _ in range(30)]
        assert codes[0] == 401 and codes[-1] == 429
        assert c.post("/api/v1/auth/login", json={"username": "admin", "password": PASSWORD}).status_code == 429


# --- input limits ------------------------------------------------------------------------------------------


def test_oversized_and_unknown_input(admin):
    assert admin.post("/api/v1/iac/scan", content=b"x" * 3_100_000, headers={"Content-Type": "application/json"}).status_code == 413
    assert admin.post("/api/v1/scans", content=iter([b"a"]), headers={"Transfer-Encoding": "chunked"}).status_code == 413
    assert admin.post("/api/v1/exceptions", json={"policy": "CS-AWS-S3-001", "resource_pattern": "x", "reason": "long enough", "days": 5, "extra": 1}).status_code == 422
    assert admin.get("/api/v1/resources", params={"limit": 100000}).status_code == 422
    assert admin.get("/api/v1/nope").status_code == 404


def test_search_text_is_data_not_sql(admin):
    for text in ("' OR 1=1 --", "%", "_", "\\"):
        r = admin.get("/api/v1/resources", params={"q": text})
        assert r.status_code == 200
        assert r.json()["total"] < admin.get("/api/v1/resources").json()["total"]


# --- views -------------------------------------------------------------------------------------------------


def test_demo_is_labelled(admin):
    me = admin.get("/api/v1/me").json()
    assert me["demo"] is True and "not a real company" in me["demo_label"]
    assert all(a["mode"] == "demo" and "(demo)" in a["name"] for a in admin.get("/api/v1/accounts").json())


def test_overview_has_a_trend_and_drift(admin):
    o = admin.get("/api/v1/overview").json()
    assert len(o["trend"]) >= 5 and all(t["score"] is not None for t in o["trend"])
    assert o["drift"]["previous"]["id"] == o["scan"]["id"] - 1
    assert o["attack_paths"][0]["target"] == DOCUMENTS


def test_finding_detail_explains_itself(admin):
    f = admin.get(f"/api/v1/findings/{documents_finding(admin)['id']}").json()
    assert f["severity"] == "critical" and f["can_simulate_fix"]
    assert f["policy_detail"]["remediation"]["cli"] and f["policy_detail"]["remediation"]["terraform"]
    assert f["evidence"] and f["attack_paths"]
    assert admin.get("/api/v1/findings/nope").status_code == 404


def test_filters_agree_with_the_totals(admin):
    everything = admin.get("/api/v1/findings", params={"status": "open", "limit": 500}).json()
    assert everything["total"] == sum(admin.get("/api/v1/findings", params={"status": "open", "severity": s}).json()["total"] for s in ("critical", "high", "medium", "low"))
    page = admin.get("/api/v1/findings", params={"status": "open", "limit": 10, "offset": 10}).json()["items"]
    assert page == everything["items"][10:20]


def test_resource_history_shows_the_block_being_switched_off(admin):
    account = documents_finding(admin)["account"]
    r = admin.get("/api/v1/resource", params={"account": account, "uid": DOCUMENTS}).json()
    assert r["sensitivity"]["level"] >= 0.8
    changed = [f["path"] for h in r["history"] for f in h["fields"]]
    assert any(p.startswith("public_access_block") for p in changed)


def test_storage_lists_public_sensitive_buckets_first(admin):
    first = admin.get("/api/v1/storage").json()[0]
    assert first["uid"] == DOCUMENTS and first["exposure"]["public"] is True


def test_iam_questions(admin):
    iam = admin.get("/api/v1/iam").json()
    assert iam["escalation"] and iam["access"] and iam["admins"]
    row = next(r for r in iam["access"] if r["access"].get("read") == "allowed" and r["resource"].startswith("arn:aws:s3") and not r["public"])
    ask = {"principal": row["principal"], "action": "s3:GetObject", "resource": row["resource"] + "/file.pdf"}
    answer = admin.post("/api/v1/iam/evaluate", json=ask).json()
    assert answer["decision"] == "allowed" and answer["reasons"]
    assert admin.post("/api/v1/iam/evaluate", json=ask | {"principal": "arn:aws:iam::1:user/none"}).status_code == 404
    assert admin.post("/api/v1/iam/evaluate", json=ask | {"action": "drop table"}).status_code == 422


def test_graph_is_connected_and_can_be_focused(admin):
    whole = admin.get("/api/v1/graph").json()
    ids = {n["id"] for n in whole["nodes"]}
    assert all(e["src"] in ids and e["dst"] in ids for e in whole["edges"])
    near = admin.get("/api/v1/graph", params={"root": DOCUMENTS, "depth": 1}).json()
    assert DOCUMENTS in {n["id"] for n in near["nodes"]} and 1 < len(near["nodes"]) < len(ids)
    assert len(admin.get("/api/v1/graph", params={"limit": 10}).json()["nodes"]) <= 10
    assert admin.get("/api/v1/graph", params={"root": "arn:none"}).status_code == 404


# --- exceptions --------------------------------------------------------------------------------------------


def test_exception_hides_a_finding_until_it_is_revoked(admin):
    f = documents_finding(admin)
    body = {"policy": f["policy"], "resource_pattern": f["uid"], "reason": "accepted for this test", "days": 5}
    uid = admin.post("/api/v1/exceptions", json=body).json()["id"]
    assert documents_finding(admin)["status"] == "suppressed"
    assert admin.delete(f"/api/v1/exceptions/{uid}").status_code == 200
    assert documents_finding(admin)["status"] == "open"
    assert admin.delete(f"/api/v1/exceptions/{uid}").status_code == 404


@pytest.mark.parametrize("change", [{"reason": "short"}, {"days": 0}, {"days": 9999}, {"resource_pattern": "*"}, {"resource_pattern": "**?"}, {"policy": "CS-NOPE"}])
def test_exceptions_must_be_specific_reasoned_and_limited(admin, change):
    good = {"policy": "CS-AWS-S3-001", "resource_pattern": DOCUMENTS, "reason": "accepted for this test", "days": 5}
    assert admin.post("/api/v1/exceptions", json=good | change).status_code == 422


# --- live accounts are off by default ----------------------------------------------------------------------


def test_live_accounts_need_the_switch(admin):
    assert admin.post("/api/v1/accounts", json={"provider": "aws", "name": "x", "options": {"regions": ["eu-west-1"]}}).status_code == 409


def test_account_options_take_references_but_never_keys(tmp_path):
    with TestClient(create_app(settings(tmp_path, live=True, demo=False)), headers=HEADERS) as c:
        c.post("/api/v1/auth/login", json={"username": "admin", "password": PASSWORD})
        add = lambda provider, options: c.post("/api/v1/accounts", json={"provider": provider, "name": "x", "options": options}).status_code  # noqa: E731
        assert add("aws", {"regions": ["eu-west-1"], "role_arn": "arn:aws:iam::111122223333:role/audit"}) == 201
        assert add("aws", {"regions": ["eu-west-1"], "secret_access_key": "x"}) == 422
        assert add("aws", {"regions": []}) == 422
        assert add("aws", {"regions": ["eu-west-1"], "profile": "../../x"}) == 422
        assert add("azure", {"subscription_id": "nope"}) == 422
        assert add("gcp", {"project_id": "halden-ml-demo"}) == 201


# --- reports -----------------------------------------------------------------------------------------------


def test_reports(admin):
    from pypdf import PdfReader

    policies = admin.get("/api/v1/policies").json()
    page = admin.get("/api/v1/reports/compliance.html").text
    rows = list(csv.reader(io.StringIO(admin.get("/api/v1/reports/compliance.csv").text)))
    pdf = "\n".join(p.extract_text() for p in PdfReader(io.BytesIO(admin.get("/api/v1/reports/compliance.pdf").content)).pages)
    for p in policies:
        assert p["id"] in page and p["id"] in pdf
    current = [f for f in admin.get("/api/v1/findings", params={"limit": 500}).json()["items"] if f["status"] != "resolved"]
    assert [(r[0], r[6], r[10]) for r in rows[1:]] == [(f["policy"], f["uid"], f["status"]) for f in current], "one row per finding that still counts"
    for text in (page, pdf):
        assert "demonstration data" in text
    assert "<script" not in page


def test_report_escapes_what_it_prints(app, admin):
    db = app.state.core.db
    db.run("UPDATE resources SET name = ? WHERE uid = ?", "<img src=x onerror=alert(1)>", DOCUMENTS)
    try:
        page = admin.get("/api/v1/reports/compliance.html").text
        assert "<img" not in page and "&lt;img src=x" in page
    finally:
        db.run("UPDATE resources SET name = 'halden-customer-documents' WHERE uid = ?", DOCUMENTS)


def test_spreadsheet_formulas_are_defused():
    from cloudshield.reports import _cell

    assert not str(_cell("=HYPERLINK(1)")).startswith("=")


# --- Terraform upload --------------------------------------------------------------------------------------


@pytest.fixture
def scanner_binary():
    if not (ROOT / "bin/cloudshield-iac").is_file():
        pytest.fail("build the scanner first: make scanner")


def test_terraform_upload(admin, scanner_binary):
    code = (ROOT / "demo/terraform/insecure/main.tf").read_text()
    r = admin.post("/api/v1/iac/scan", json={"files": {"infra/main.tf": code}}).json()
    worst = r["findings"][0]
    assert (worst["policy"], worst["location"]["file"]) == ("CS-AWS-S3-001", "infra/main.tf")
    sarif = admin.post("/api/v1/iac/scan", json={"files": {"main.tf": code}, "format": "sarif"}).json()
    assert sarif["version"] == "2.1.0"


@pytest.mark.parametrize("name", ["../evil.tf", "/etc/x.tf", "a/../../b.tf", ".terraform/x.tf", "x.sh", "", "a\\..\\..\\b.tf"])
def test_upload_names_cannot_leave_the_folder(admin, scanner_binary, name):
    assert admin.post("/api/v1/iac/scan", json={"files": {name: ""}}).status_code == 422


def test_broken_terraform_gives_a_readable_error(admin, scanner_binary):
    r = admin.post("/api/v1/iac/scan", json={"files": {"main.tf": "resource {"}})
    assert r.status_code == 422 and "main.tf" in r.json()["detail"]
    assert "/private" not in r.json()["detail"] and "/tmp" not in r.json()["detail"]


def test_env_example_lists_every_setting():
    read = set(re.findall(r'"((?:CLOUDSHIELD|SENTINELX)_[A-Z_]+)"', (ROOT / "backend/cloudshield/settings.py").read_text()))
    listed = set(re.findall(r"^([A-Z_]+)=", (ROOT / ".env.example").read_text(), re.M))
    assert len(read) > 10
    assert listed - {"FORWARDED_ALLOW_IPS"} == read
