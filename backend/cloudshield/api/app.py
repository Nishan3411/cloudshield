"""HTTP API and static frontend, one process."""

from __future__ import annotations

import json
import logging
import threading
from contextlib import asynccontextmanager
from datetime import timedelta
from typing import Annotated, Any, Literal

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator

from .. import __version__
from ..analysis.access import build_iam_model
from ..analysis.derive import facts_for
from ..analysis.iam_eval import evaluate_access, parse_policy
from ..collect import make_collect, validate_options
from ..db import Database, loads, stamp, utcnow
from ..demo import FIXES, LABEL, seed_demo
from ..exceptions import MAX_DAYS
from ..forward import Forwarder
from ..graph.store import SqliteGraphStore
from ..iac import IacError, scan_files
from ..plan import MAX_FIXES, NoPreview, Planner
from ..policy.loader import load_policies
from ..queries import Queries
from ..reports import report_data, to_csv, to_html, to_pdf
from ..scanner import ScanBusy, Scanner
from ..security import MIN_PASSWORD, ROLES, LoginThrottle, Sessions, bootstrap_admin, hash_password, verify_password
from ..settings import Settings

log = logging.getLogger("cloudshield.api")
COOKIE = "cloudshield_session"
MAX_BODY = 3_000_000


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


# Spaces around a password are part of it, unlike around a name.
Password = Annotated[str, StringConstraints(min_length=MIN_PASSWORD, max_length=200, strip_whitespace=False)]
GivenPassword = Annotated[str, StringConstraints(max_length=200, strip_whitespace=False)]
Username = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._@-]{1,63}$")]
Role = Literal["viewer", "analyst", "admin"]


class Login(Input):
    username: Annotated[str, Field(max_length=64)]
    password: GivenPassword


class PasswordChange(Input):
    current: GivenPassword
    new: Password


class NewUser(Input):
    username: Username
    password: Password
    role: Role


class UserChange(Input):
    role: Role | None = None
    disabled: bool | None = None
    password: Password | None = None


class NewAccount(Input):
    provider: Literal["aws", "azure", "gcp"]
    name: Annotated[str, Field(min_length=1, max_length=80)]
    options: dict[str, Any] = {}


class NewException(Input):
    policy: Annotated[str, Field(max_length=40)]
    resource_pattern: Annotated[str, Field(min_length=1, max_length=500)]
    reason: Annotated[str, Field(min_length=10, max_length=500)]
    days: Annotated[int, Field(ge=1, le=MAX_DAYS)]


class AccessQuestion(Input):
    principal: Annotated[str, Field(max_length=2048)]
    action: Annotated[str, Field(pattern=r"^[A-Za-z0-9-]{1,64}:[A-Za-z0-9]{1,128}$")]
    resource: Annotated[str, Field(min_length=1, max_length=2048)]
    context: dict[Annotated[str, Field(max_length=128)], Annotated[str, Field(max_length=500)]] = {}

    @field_validator("context")
    @classmethod
    def few_keys(cls, value: dict[str, str]) -> dict[str, str]:
        if len(value) > 20:
            raise ValueError("at most 20 context keys")
        return value


class Plan(Input):
    findings: Annotated[list[Annotated[str, Field(max_length=40)]], Field(max_length=MAX_FIXES)]


class IacUpload(Input):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=False)
    files: dict[str, str]
    format: Literal["json", "sarif"] = "json"


class App:
    """Wires the parts together. Kept apart from FastAPI so that tests can reach the pieces."""

    def __init__(self, settings: Settings):
        self.settings = settings
        self.db = Database(settings.database)
        self.graph = SqliteGraphStore(self.db.connect)
        self.policies = load_policies(settings.policy_dir)
        self.queries = Queries(self.db, self.policies)
        self.forwarder = Forwarder(self.db, self.policies, settings.sentinelx_url, settings.sentinelx_token)
        self.scanner = Scanner(self.db, self.graph, self.policies, settings.policy_dir / "aws_escalation.yaml", make_collect(self.db, settings), self.forwarder.scan_finished)
        self.planner = Planner(self.db, self.queries, self.scanner)
        self.sessions = Sessions(self.db, settings.session_hours)
        self.throttle = LoginThrottle()
        self.new_password = bootstrap_admin(self.db, settings.admin_username, settings.admin_password)
        if settings.demo:
            seed_demo(self.db, self.scanner)
        self._stop = threading.Event()
        self._ticker: threading.Thread | None = None

    def start(self) -> None:
        if self.settings.scan_interval_minutes:
            self._ticker = threading.Thread(target=self._tick, name="scheduler", daemon=True)
            self._ticker.start()

    def _tick(self) -> None:
        while not self._stop.wait(self.settings.scan_interval_minutes * 60):
            try:
                self.scanner.start("schedule")
            except ScanBusy:
                log.info("scheduled scan skipped, one is still running")

    def stop(self) -> None:
        """A running scan gets a moment to finish. If it cannot, its transaction never commits and it is marked interrupted on start."""
        self._stop.set()
        if not self.scanner.wait(20):
            log.warning("stopping while a scan is still running")


def current_user(request: Request) -> dict[str, Any]:
    user = request.app.state.core.sessions.user(request.cookies.get(COOKIE))
    if user is None:
        raise HTTPException(401, "Sign in first")
    return user


def require(role: str):
    def check(user: Annotated[dict[str, Any], Depends(current_user)]) -> dict[str, Any]:
        if ROLES[user["role"]] < ROLES[role]:
            raise HTTPException(403, f"This needs the {role} role")
        return user

    return check


Viewer = Annotated[dict[str, Any], Depends(require("viewer"))]
Analyst = Annotated[dict[str, Any], Depends(require("analyst"))]
Admin = Annotated[dict[str, Any], Depends(require("admin"))]


def create_app(settings: Settings | None = None) -> FastAPI:
    core = App(settings or Settings())

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        core.start()
        yield
        core.stop()

    app = FastAPI(title="CloudShield", version=__version__, lifespan=lifespan, docs_url=None, openapi_url="/api/openapi.json", redoc_url=None)
    app.state.core = core
    db, queries = core.db, core.queries

    @app.middleware("http")
    async def guard(request: Request, call_next):
        length = request.headers.get("content-length", "0")
        if not length.isdigit() or int(length) > MAX_BODY or request.headers.get("transfer-encoding"):
            return JSONResponse({"detail": "Request body is too large or has no length"}, 413)
        if request.method not in ("GET", "HEAD", "OPTIONS") and request.headers.get("x-cloudshield") != "1":
            # Browsers do not let other sites add this header without a CORS grant, and none is given.
            return JSONResponse({"detail": "Missing X-CloudShield header"}, 403)
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        if request.url.path.startswith("/api/docs"):
            return response  # Swagger UI loads its script from a CDN
        response.headers.setdefault("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        if request.url.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    # --- health and session ------------------------------------------------------------------------------

    @app.get("/healthz")
    def healthz() -> dict[str, Any]:
        db.value("SELECT 1")
        return {"status": "ok", "version": __version__}

    @app.post("/api/v1/auth/login")
    def login(body: Login, request: Request, response: Response) -> dict[str, Any]:
        keys = (f"user:{body.username.lower()}", f"address:{request.client.host if request.client else ''}")
        if core.throttle.blocked(*keys):
            raise HTTPException(429, "Too many failed attempts. Try again in five minutes.")
        user = db.one("SELECT * FROM users WHERE username = ? AND disabled = 0", body.username)
        if not verify_password(user["password_hash"] if user else None, body.password) or user is None:
            core.throttle.failed(*keys)
            db.audit(body.username, "login_failed")
            raise HTTPException(401, "Wrong username or password")
        core.throttle.succeeded(*keys)
        token = core.sessions.create(user["id"])
        response.set_cookie(COOKIE, token, max_age=core.settings.session_hours * 3600, httponly=True, samesite="strict", secure=core.settings.secure_cookie)
        db.audit(user["username"], "login")
        return {"username": user["username"], "role": user["role"]}

    @app.post("/api/v1/auth/logout")
    def logout(request: Request, response: Response, user: Viewer) -> dict[str, bool]:
        core.sessions.revoke(request.cookies[COOKIE])
        response.delete_cookie(COOKIE)
        db.audit(user["username"], "logout")
        return {"ok": True}

    @app.get("/api/v1/me")
    def me(user: Viewer) -> dict[str, Any]:
        has_demo = bool(db.value("SELECT COUNT(*) FROM accounts WHERE mode = 'demo'"))
        return {"username": user["username"], "role": user["role"], "version": __version__, "demo": has_demo, "demo_label": LABEL if has_demo else None, "live": core.settings.live, "policies": len(core.policies)}

    @app.post("/api/v1/me/password")
    def change_password(body: PasswordChange, request: Request, user: Viewer) -> dict[str, bool]:
        stored = db.value("SELECT password_hash FROM users WHERE id = ?", user["id"])
        if not verify_password(stored, body.current):
            raise HTTPException(400, "The current password is wrong")
        db.run("UPDATE users SET password_hash = ? WHERE id = ?", hash_password(body.new), user["id"])
        core.sessions.revoke_user(user["id"], keep=request.cookies[COOKIE])
        db.audit(user["username"], "password_changed")
        return {"ok": True}

    # --- users and audit ---------------------------------------------------------------------------------

    @app.get("/api/v1/users")
    def users(_: Admin) -> list[dict[str, Any]]:
        return db.all("SELECT id, username, role, disabled, created_at FROM users ORDER BY username")

    @app.post("/api/v1/users", status_code=201)
    def add_user(body: NewUser, user: Admin) -> dict[str, Any]:
        if db.value("SELECT 1 FROM users WHERE username = ?", body.username):
            raise HTTPException(409, "That username is taken")
        uid = db.run("INSERT INTO users (username, password_hash, role, created_at) VALUES (?,?,?,?)", body.username, hash_password(body.password), body.role, stamp())
        db.audit(user["username"], "user_created", f"{body.username} as {body.role}")
        return {"id": uid, "username": body.username, "role": body.role}

    @app.patch("/api/v1/users/{uid}")
    def change_user(uid: int, body: UserChange, user: Admin) -> dict[str, bool]:
        target = db.one("SELECT * FROM users WHERE id = ?", uid)
        if target is None:
            raise HTTPException(404, "No such user")
        if uid == user["id"] and (body.disabled or body.role not in (None, "admin")):
            raise HTTPException(400, "You cannot remove your own administrator access")
        if body.role:
            db.run("UPDATE users SET role = ? WHERE id = ?", body.role, uid)
        if body.disabled is not None:
            db.run("UPDATE users SET disabled = ? WHERE id = ?", int(body.disabled), uid)
        if body.password:
            db.run("UPDATE users SET password_hash = ? WHERE id = ?", hash_password(body.password), uid)
        if body.password or body.disabled:
            core.sessions.revoke_user(uid)
        db.audit(user["username"], "user_changed", f"{target['username']}: {', '.join(body.model_fields_set)}")
        return {"ok": True}

    @app.get("/api/v1/audit")
    def audit(_: Admin, limit: Annotated[int, Query(ge=1, le=500)] = 100) -> list[dict[str, Any]]:
        return db.all("SELECT at, username, action, detail FROM audit_log ORDER BY id DESC LIMIT ?", limit)

    # --- cloud accounts ----------------------------------------------------------------------------------

    @app.get("/api/v1/accounts")
    def accounts(_: Viewer) -> list[dict[str, Any]]:
        rows = db.all("SELECT a.*, (SELECT COUNT(*) FROM resources r WHERE r.account = a.id AND r.deleted_scan IS NULL) AS resources FROM accounts a ORDER BY id")
        return [loads(r, "options") for r in rows]

    @app.post("/api/v1/accounts", status_code=201)
    def add_account(body: NewAccount, user: Admin) -> dict[str, Any]:
        if not core.settings.live:
            raise HTTPException(409, "Live collection is off. Start CloudShield with CLOUDSHIELD_ENABLE_LIVE=true first.")
        try:
            options = validate_options(body.provider, body.options)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        uid = db.run("INSERT INTO accounts (provider, name, mode, options, created_at) VALUES (?,?,'live',?,?)", body.provider, body.name, json.dumps(options), stamp())
        db.audit(user["username"], "account_added", f"{body.provider} {body.name}")
        return {"id": uid}

    @app.delete("/api/v1/accounts/{uid}")
    def remove_account(uid: int, user: Admin) -> dict[str, bool]:
        name = db.value("SELECT name FROM accounts WHERE id = ?", uid)
        if name is None:
            raise HTTPException(404, "No such account")
        if core.scanner.busy:
            raise HTTPException(409, "Wait for the running scan to finish")
        db.run("DELETE FROM accounts WHERE id = ?", uid)
        db.audit(user["username"], "account_removed", name)
        return {"ok": True}

    # --- scans -------------------------------------------------------------------------------------------

    @app.get("/api/v1/scans")
    def scans(_: Viewer, limit: Annotated[int, Query(ge=1, le=200)] = 50) -> dict[str, Any]:
        return {"running": core.scanner.busy, "items": queries.scans(limit)}

    @app.post("/api/v1/scans", status_code=202)
    def start_scan(user: Analyst) -> dict[str, int]:
        if not db.value("SELECT COUNT(*) FROM accounts"):
            raise HTTPException(409, "Connect an account first")
        try:
            scan = core.scanner.start(user["username"])
        except ScanBusy as exc:
            raise HTTPException(409, str(exc)) from exc
        db.audit(user["username"], "scan_started", str(scan))
        return {"id": scan}

    @app.get("/api/v1/scans/{scan}")
    def scan_detail(scan: int, _: Viewer) -> dict[str, Any]:
        row = db.one("SELECT * FROM scans WHERE id = ?", scan)
        if row is None:
            raise HTTPException(404, "No such scan")
        return loads(row, "summary")

    @app.get("/api/v1/scans/{scan}/drift")
    def drift(scan: int, _: Viewer) -> dict[str, Any]:
        if not db.value("SELECT 1 FROM scans WHERE id = ?", scan):
            raise HTTPException(404, "No such scan")
        return queries.drift(scan)

    # --- views -------------------------------------------------------------------------------------------

    @app.get("/api/v1/overview")
    def overview(_: Viewer) -> dict[str, Any]:
        return queries.overview()

    @app.get("/api/v1/resources")
    def resources(_: Viewer, provider: str = "", type: str = "", q: str = "", deleted: bool = False, limit: Annotated[int, Query(ge=1, le=500)] = 100, offset: Annotated[int, Query(ge=0)] = 0) -> dict[str, Any]:
        return queries.resources(provider=provider, kind=type, text=q[:200], deleted=deleted, limit=limit, offset=offset)

    @app.get("/api/v1/resource")
    def resource(_: Viewer, account: int, uid: str) -> dict[str, Any]:
        row = queries.resource(account, uid)
        if row is None:
            raise HTTPException(404, "No such resource")
        return row

    @app.get("/api/v1/findings")
    def findings(_: Viewer, status: Literal["", "open", "suppressed", "resolved"] = "", severity: str = "", provider: str = "", category: str = "", policy: str = "", q: str = "", limit: Annotated[int, Query(ge=1, le=500)] = 100, offset: Annotated[int, Query(ge=0)] = 0) -> dict[str, Any]:
        return queries.findings(status=status, severity=severity, provider=provider, category=category, policy=policy, text=q[:200], limit=limit, offset=offset)

    @app.get("/api/v1/findings/{fid}")
    def finding(fid: str, _: Viewer) -> dict[str, Any]:
        row = queries.finding(fid)
        if row is None:
            raise HTTPException(404, "No such finding")
        row["can_simulate_fix"] = row["mode"] == "demo" and row["policy"] in FIXES and row["status"] != "resolved"
        return row

    @app.post("/api/v1/findings/{fid}/simulate-fix")
    def simulate_fix(fid: str, user: Analyst) -> dict[str, Any]:
        """Changes the invented demo inventory. There is no counterpart for real accounts."""
        row = db.one("SELECT f.uid, f.policy, a.mode FROM findings f JOIN accounts a ON a.id = f.account WHERE f.id = ?", fid)
        if row is None:
            raise HTTPException(404, "No such finding")
        if row["mode"] != "demo":
            raise HTTPException(409, "CloudShield is read-only. Apply the remediation yourself, then scan again.")
        if row["policy"] not in FIXES:
            raise HTTPException(409, "No simulated fix exists for this check")
        db.run("INSERT OR REPLACE INTO demo_fixes VALUES (?,?,?)", row["uid"], row["policy"], stamp())
        db.audit(user["username"], "demo_fix_simulated", f"{row['policy']} on {row['uid']}")
        return {"ok": True, "note": "Changed in the demo environment only. Run a scan to see the effect."}

    @app.post("/api/v1/demo/reset")
    def reset_demo(user: Analyst) -> dict[str, bool]:
        db.run("DELETE FROM demo_fixes")
        db.audit(user["username"], "demo_reset")
        return {"ok": True}

    @app.delete("/api/v1/findings/{fid}/simulate-fix")
    def undo_fix(fid: str, user: Analyst) -> dict[str, bool]:
        row = db.one("SELECT uid, policy FROM findings WHERE id = ?", fid)
        if row is None or not db.value("SELECT 1 FROM demo_fixes WHERE uid = ? AND policy = ?", row["uid"], row["policy"]):
            raise HTTPException(404, "No simulated fix is in place for this finding")
        db.run("DELETE FROM demo_fixes WHERE uid = ? AND policy = ?", row["uid"], row["policy"])
        db.audit(user["username"], "demo_fix_undone", f"{row['policy']} on {row['uid']}")
        return {"ok": True}

    # --- remediation plan --------------------------------------------------------------------------------

    @app.get("/api/v1/plan")
    def plan_state(_: Viewer) -> dict[str, Any]:
        """Which findings can be simulated, and which simulated fixes are in place."""
        fixes = core.planner.fixes()
        in_place = {f["finding"] for f in fixes}
        demo = {r["id"] for r in db.all("SELECT id FROM accounts WHERE mode = 'demo'")}
        items = [f for f in queries.findings(status="open", limit=100000)["items"] if f["account"] in demo and f["policy"] in FIXES and f["id"] not in in_place]
        return {"available": items, "in_place": fixes}

    @app.post("/api/v1/plan/preview")
    def plan_preview(body: Plan, _: Viewer) -> dict[str, Any]:
        """Runs the engine in memory on the demo inventory with these findings fixed. Stores nothing."""
        try:
            return core.planner.preview(body.findings)
        except NoPreview as exc:
            raise HTTPException(409, str(exc)) from exc

    @app.post("/api/v1/plan/apply")
    def plan_apply(body: Plan, user: Analyst) -> dict[str, int]:
        """Changes the invented demo inventory. There is no counterpart for real accounts."""
        try:
            chosen = core.planner.resolve(body.findings)
        except NoPreview as exc:
            raise HTTPException(409, str(exc)) from exc
        for uid, policy in chosen:
            db.run("INSERT OR REPLACE INTO demo_fixes VALUES (?,?,?)", uid, policy, stamp())
            db.audit(user["username"], "demo_fix_simulated", f"{policy} on {uid}")
        return {"applied": len(chosen)}

    @app.get("/api/v1/storage")
    def storage(_: Viewer) -> list[dict[str, Any]]:
        return queries.storage()

    @app.get("/api/v1/iam")
    def iam(_: Viewer) -> dict[str, Any]:
        latest = queries.latest_scan()
        principals = [
            {"arn": r.uid, "name": r.name, "kind": r.type.rsplit(".", 1)[1], "account": a, "mfa": r.config.get("mfa_enabled"), "console": r.config.get("console_access"), "groups": r.config.get("groups", []), "boundary": r.config.get("permissions_boundary")}
            for a, r in queries.current_resources("aws.iam.user", "aws.iam.role")
        ]
        stores = [{"uid": r.uid, "name": r.name, "type": r.type} for _, r in queries.current_resources("aws.s3.bucket", "aws.secretsmanager.secret", "aws.rds.instance")]
        return {"principals": principals, "resources": stores, "access": queries.artifact("access"), "escalation": queries.artifact("escalation"), "admins": queries.artifact("admins"), "incomplete": latest["summary"].get("incomplete_principals", []) if latest else []}

    @app.post("/api/v1/iam/evaluate")
    def evaluate(body: AccessQuestion, _: Viewer) -> dict[str, Any]:
        inventory = [r for _, r in queries.current_resources("aws.iam.user", "aws.iam.role", "aws.iam.group", "aws.iam.policy")]
        principal = build_iam_model(inventory).principals.get(body.principal)
        if principal is None:
            raise HTTPException(404, "That principal is not in the inventory")
        # Match the bucket for an object ARN, and the resource itself otherwise.
        base = body.resource.split("/")[0] if body.resource.startswith("arn:aws:s3:::") else body.resource
        owner = db.one("SELECT config, account_id, type FROM resources WHERE uid = ? AND deleted_scan IS NULL", base)
        policy, account = [], None
        required = body.action.lower() == "sts:assumerole"
        if owner:
            config = json.loads(owner["config"])
            document = config.get("trust_policy") if owner["type"] == "aws.iam.role" else config.get("policy")
            if document and "$unknown" not in document and (owner["type"] != "aws.iam.role" or required):
                policy, account = parse_policy(document, "trust policy" if required else "resource policy"), owner["account_id"]
        result = evaluate_access(principal, body.action, body.resource, resource_policy=policy, resource_account=account, context=body.context, resource_policy_required=required)
        return {"decision": result.decision.label, "reasons": result.reasons, "notes": result.notes, "resource_in_inventory": owner is not None}

    @app.get("/api/v1/graph")
    def graph(_: Viewer, root: str = "", depth: Annotated[int, Query(ge=1, le=6)] = 2, provider: str = "", scan: int | None = None, limit: Annotated[int, Query(ge=10, le=1000)] = 300) -> dict[str, Any]:
        latest = queries.latest_scan()
        if latest is None:
            return {"nodes": [], "edges": [], "total": 0}
        gid = str(scan or latest["id"])
        everything = core.graph.nodes(gid)
        if not everything:
            raise HTTPException(404, "The graph of that scan is not kept. Only the last ten scans have one.")
        if root:
            if core.graph.node(gid, root) is None:
                raise HTTPException(404, "That resource is not in the graph")
            nodes, edges = core.graph.subgraph(gid, [root], depth, limit)
        else:
            nodes = [n for n in everything if not provider or n.id == "internet" or n.attrs.get("provider") == provider]
            # When it does not all fit, show what the internet can reach first.
            if len(nodes) > limit:
                wanted = {n.id for n in core.graph.subgraph(gid, ["internet"], 4, limit)[0]}
                nodes = [n for n in nodes if n.id in wanted]
            keep = {n.id for n in nodes}
            edges = [e for e in core.graph.edges(gid) if e.src in keep and e.dst in keep]
        worst: dict[str, str] = {}
        rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        # An older graph has no severities: the findings table only knows the present.
        for f in queries.findings(status="open", limit=100000)["items"] if gid == str(latest["id"]) else []:
            if rank[f["severity"]] < rank.get(worst.get(f["uid"], ""), 9):
                worst[f["uid"]] = f["severity"]
        accounts_by_uid = {r["uid"]: r["account"] for r in db.all("SELECT uid, account FROM resources WHERE deleted_scan IS NULL")}
        return {
            "total": len(everything),
            "nodes": [{"id": n.id, "kind": n.kind, "label": n.label, "layer": n.layer, "attrs": n.attrs, "worst": worst.get(n.id), "account": accounts_by_uid.get(n.id)} for n in nodes],
            "edges": [{"src": e.src, "dst": e.dst, "kind": e.kind, "likelihood": e.likelihood, "attrs": e.attrs} for e in edges],
        }

    @app.get("/api/v1/attack-paths")
    def attack_paths(_: Viewer, scan: int | None = None) -> dict[str, Any]:
        return {"paths": queries.artifact("attack_paths", scan), "choke_points": queries.artifact("choke_points", scan)}

    @app.get("/api/v1/policies")
    def policies(_: Viewer) -> list[dict[str, Any]]:
        return queries.compliance()

    @app.get("/api/v1/policies/{pid}")
    def policy(pid: str, _: Viewer) -> dict[str, Any]:
        """One check with its rule, its two examples and every resource it applies to."""
        p = queries.policies.get(pid)
        if p is None:
            raise HTTPException(404, "No such policy")
        open_ids = {f["uid"]: (f["id"], f["status"]) for f in queries.findings(policy=pid, limit=100000)["items"] if f["status"] != "resolved"}
        now, resources = utcnow(), []
        for account, r in queries.current_resources(p.resource):
            outcome = p.evaluate(facts_for(r, now))[0]
            finding, state = open_ids.get(r.uid, (None, None))
            resources.append({"account": account, "uid": r.uid, "name": r.name, "region": r.region, "outcome": "suppressed" if outcome == "fail" and state == "suppressed" else outcome, "finding": finding})
        return p.public_dict() | {"check": p.check, "when": p.when, "examples": {k: p.tests[k] for k in ("pass", "fail")}, "resources": resources}

    @app.get("/api/v1/techniques")
    def techniques(_: Viewer) -> list[dict[str, Any]]:
        """The privilege escalation techniques the engine knows."""
        return [{"id": t["id"], "title": t["title"], "actions": t["actions"]} for t in core.scanner.techniques]

    # --- IaC ---------------------------------------------------------------------------------------------

    @app.post("/api/v1/iac/scan")
    def iac(body: IacUpload, user: Analyst) -> Any:
        try:
            result = scan_files(core.settings.iac_scanner, core.settings.policy_dir, body.files, body.format)
        except FileNotFoundError as exc:
            raise HTTPException(503, str(exc)) from exc
        except IacError as exc:
            raise HTTPException(422, str(exc)) from exc
        db.audit(user["username"], "iac_scanned", f"{len(body.files)} files")
        return result

    # --- exceptions --------------------------------------------------------------------------------------

    @app.get("/api/v1/exceptions")
    def exceptions(_: Viewer) -> list[dict[str, Any]]:
        now = stamp()
        rows = db.all("SELECT * FROM exceptions ORDER BY id DESC")
        for r in rows:
            r["status"] = "revoked" if r["revoked_at"] else "expired" if r["expires_at"] <= now else "active"
            r["title"] = queries.title(r["policy"])
        return rows

    @app.post("/api/v1/exceptions", status_code=201)
    def add_exception(body: NewException, user: Analyst) -> dict[str, int]:
        if body.policy not in queries.policies:
            raise HTTPException(422, "No such policy")
        if not body.resource_pattern.strip("*?"):
            raise HTTPException(422, "Name a resource. An exception for everything would switch the check off.")
        now = utcnow()
        uid = db.run("INSERT INTO exceptions (policy, resource_pattern, reason, created_by, created_at, expires_at) VALUES (?,?,?,?,?,?)", body.policy, body.resource_pattern, body.reason, user["username"], stamp(now), stamp(now + timedelta(days=body.days)))
        db.audit(user["username"], "exception_created", f"{body.policy} for {body.resource_pattern}, {body.days} days")
        return {"id": uid}

    @app.delete("/api/v1/exceptions/{uid}")
    def revoke_exception(uid: int, user: Analyst) -> dict[str, bool]:
        if not db.value("SELECT 1 FROM exceptions WHERE id = ? AND revoked_at IS NULL", uid):
            raise HTTPException(404, "No such active exception")
        db.run("UPDATE exceptions SET revoked_at = ?, revoked_by = ? WHERE id = ?", stamp(), user["username"], uid)
        db.audit(user["username"], "exception_revoked", str(uid))
        return {"ok": True}

    # --- reports and integrations ------------------------------------------------------------------------

    @app.get("/api/v1/reports/compliance.{kind}")
    def report(kind: Literal["html", "csv", "pdf"], user: Viewer) -> Response:
        try:
            data = report_data(queries)
        except LookupError as exc:
            raise HTTPException(409, str(exc)) from exc
        body, mime = {"html": (to_html, "text/html; charset=utf-8"), "csv": (to_csv, "text/csv; charset=utf-8"), "pdf": (to_pdf, "application/pdf")}[kind]
        db.audit(user["username"], "report_created", kind)
        return Response(body(data), media_type=mime, headers={"Content-Disposition": f'attachment; filename="cloudshield-scan-{data["scan"]["id"]}.{kind}"'})

    @app.get("/api/v1/forwarding")
    def forwarding(_: Viewer) -> dict[str, Any]:
        return core.forwarder.status()

    # --- frontend ----------------------------------------------------------------------------------------

    static = core.settings.static_dir

    @app.api_route("/api/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"], include_in_schema=False)
    def unknown_api(path: str) -> None:
        raise HTTPException(404, "No such endpoint")

    @app.get("/{path:path}", include_in_schema=False)
    def frontend(path: str) -> Response:
        if not (static / "index.html").is_file():
            return JSONResponse({"detail": "The web interface is not built. Run: make frontend"}, 503)
        target = (static / path).resolve()
        if path and target.is_file() and target.is_relative_to(static):
            return FileResponse(target, headers={"Cache-Control": "public, max-age=31536000, immutable"} if path.startswith("assets/") else {"Cache-Control": "no-cache"})
        return FileResponse(static / "index.html", headers={"Cache-Control": "no-cache"})

    return app
