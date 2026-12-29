"""Versioned FastAPI interface for scoped AutoTops incident operations.

Run with uvicorn ai_work.ai_pipeline.api:create_app --factory. No cluster
credentials, execution routes, public signup, or implicit default account.
"""
import json
import logging
import os
import re
import sqlite3
from pathlib import Path as FilePath
from typing import Annotated, Literal
from urllib.parse import parse_qsl

from fastapi import Depends, FastAPI, Path, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictStr, field_validator

from .api_store import ApiProblem, PASSWORD_MAX
from .approval_store import TOKEN, _matches
from .incident_store import IncidentStore, STATES, default_db_path

LOG = logging.getLogger("autotops.api")
MAX_BODY = 16 * 1024
DASHBOARD_DIR = FilePath(__file__).resolve().parent / "dashboard"
DASHBOARD_CSP = (b"default-src 'none'; script-src 'self'; style-src 'self'; "
                 b"connect-src 'self'; img-src 'self'; base-uri 'none'; "
                 b"form-action 'self'; frame-ancestors 'none'; object-src 'none'")
DASHBOARD_ASSETS = {"styles.css": "text/css", "app.js": "text/javascript",
                    "api-client.js": "text/javascript",
                    "topology.js": "text/javascript"}
HOST = re.compile(r"[a-zA-Z0-9](?:[a-zA-Z0-9.-]{0,251}[a-zA-Z0-9])?")
BEARER = HTTPBearer(auto_error=False, description="Short-lived AutoTops opaque access token")
IncidentId = Annotated[str, Path(pattern=r"^INC-[A-Za-z0-9-]{1,124}$", max_length=128)]
State = Literal[STATES]  # enumerated in the OpenAPI schema
Role = Literal["viewer", "reviewer", "admin"]


class BoundaryMiddleware:
    """Fail closed on insecure transport/Host, cap actual request bytes, no caching."""
    def __init__(self, app, *, hosts, allow_loopback_http):
        self.app = app
        self.hosts = frozenset(host.lower() for host in hosts)
        self.allow_loopback_http = allow_loopback_http

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        started = False
        async def secure_send(message):
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
                fixed = {
                    b"cache-control": b"no-store", b"x-content-type-options": b"nosniff",
                    b"x-frame-options": b"DENY", b"referrer-policy": b"no-referrer",
                    b"content-security-policy": b"default-src 'none'; frame-ancestors 'none'",
                }
                if scope.get("path") in ("/", "/dashboard") and message["status"] == 200:
                    fixed[b"content-security-policy"] = DASHBOARD_CSP
                if scope.get("scheme") == "https":
                    fixed[b"strict-transport-security"] = b"max-age=31536000"
                message = dict(message, headers=[(k,v) for k,v in message.get("headers",[]) if k.lower() not in fixed] + list(fixed.items()))
            await send(message)
        async def reject(status, code):
            await JSONResponse({"detail": code}, status_code=status)(scope, receive, secure_send)

        headers = {}
        for key, value in scope.get("headers", []):
            headers.setdefault(key.lower(), []).append(value)
        host = headers.get(b"host", [])
        if len(host) != 1:
            return await reject(400, "invalid_host")
        try:
            host_value = host[0].decode("ascii").lower()
            parts = host_value.rsplit(":", 1)
            hostname = parts[0]
            if len(parts) == 2 and (not parts[1].isdigit() or len(parts[1]) > 5 or not 1 <= int(parts[1]) <= 65535):
                return await reject(400, "invalid_host")
            if not HOST.fullmatch(hostname) or hostname not in self.hosts:
                return await reject(400, "invalid_host")
        except (UnicodeError, ValueError):
            return await reject(400, "invalid_host")
        peer = (scope.get("client") or ("",0))[0]
        if scope.get("scheme") != "https" and not (
                self.allow_loopback_http and peer in ("127.0.0.1", "::1")
                and hostname in ("localhost", "127.0.0.1")):
            return await reject(400, "https_required")
        if len(headers.get(b"authorization", [])) > 1 or len(headers.get(b"content-type", [])) > 1:
            return await reject(400, "duplicate_header")
        lengths = headers.get(b"content-length", [])
        if len(lengths)>1 or (lengths and (not lengths[0].isdigit() or len(lengths[0])>10)):
            return await reject(400, "invalid_content_length")
        if lengths and int(lengths[0]) > MAX_BODY:
            return await reject(413, "request_too_large")
        if headers.get(b"content-encoding", []) not in ([], [b"identity"]):
            return await reject(415, "unsupported_content_encoding")
        body = bytearray()
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            if message["type"] != "http.request":
                return await reject(400, "invalid_request")
            chunk = message.get("body", b"")
            if len(body) + len(chunk) > MAX_BODY:
                return await reject(413, "request_too_large")
            body.extend(chunk)
            if not message.get("more_body", False):
                break
        if lengths and len(body) != int(lengths[0]):
            return await reject(400, "invalid_content_length")
        raw_query = scope.get("query_string", b"")
        if len(raw_query) > 2048:
            return await reject(414, "query_too_large")
        if raw_query:
            try:
                pairs = parse_qsl(raw_query.decode("ascii"), keep_blank_values=True, max_num_fields=16, strict_parsing=True)
                if len(pairs) != len({key for key, _ in pairs}):
                    return await reject(422, "validation_failed")
            except (UnicodeError, ValueError):
                return await reject(422, "validation_failed")
        if scope.get("method") == "POST" and raw_query:
            return await reject(422, "validation_failed")
        if body and (scope.get("method") != "POST" or scope.get("path") == "/api/v1/auth/logout"):
            return await reject(400, "unexpected_body")
        if body:
            content_type = headers.get(b"content-type", [b""])[0].split(b";", 1)[0].strip().lower()
            if content_type != b"application/json":
                return await reject(415, "json_required")
            def unique_pairs(pairs):
                result = {}
                for key, value in pairs:
                    if key in result:
                        raise ValueError("Duplicate JSON key")
                    result[key] = value
                return result
            def reject_constant(_):
                raise ValueError("Non-finite JSON")
            try:
                parsed = json.loads(body.decode("utf-8"), object_pairs_hook=unique_pairs, parse_constant=reject_constant)
                if not isinstance(parsed, dict):
                    raise ValueError("JSON object required")
            except (UnicodeError, ValueError, RecursionError):
                return await reject(422, "validation_failed")
        replayed = False
        async def replay():
            nonlocal replayed
            if not replayed:
                replayed = True
                return {"type": "http.request", "body": bytes(body), "more_body": False}
            return await receive()
        try:
            await self.app(scope, replay, secure_send)
        except Exception as exc:
            # No raw requests, response bodies, SQL or exception text in logs.
            LOG.error("API operation failed (%s)", type(exc).__name__)
            if started:
                raise RuntimeError("API response interrupted") from None
            await reject(503 if isinstance(exc, sqlite3.Error) else 500, "service_unavailable" if isinstance(exc, sqlite3.Error) else "internal_error")


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)


class Login(Input):
    username: StrictStr = Field(pattern=r"^[a-z0-9][a-z0-9_.-]{2,47}$", min_length=3, max_length=48)
    password: StrictStr = Field(min_length=1, max_length=PASSWORD_MAX, repr=False, json_schema_extra={"format":"password", "writeOnly":True})


class Decision(Input):
    proposal_digest: StrictStr = Field(pattern=r"^[a-f0-9]{64}$", min_length=64, max_length=64)
    reason: StrictStr = Field(min_length=1, max_length=500, repr=False)
    reviewed_full_evidence: StrictBool = False

    @field_validator("reason")
    @classmethod
    def nonblank(cls, value):
        if not value.strip():
            raise ValueError("Empty reason")
        return value.strip()


class SafetyStop(Input):
    reason: StrictStr = Field(min_length=1, max_length=200, repr=False)
    @field_validator("reason")
    @classmethod
    def nonblank(cls, value):
        if not value.strip():
            raise ValueError("Empty reason")
        return value.strip()


class IncidentQuery(BaseModel):
    model_config = ConfigDict(extra="forbid")
    state: State | None = None
    limit: int = Field(default=50, ge=1, le=100)
    after: str | None = Field(default=None, pattern=r"^INC-[A-Za-z0-9-]{1,124}$", max_length=128)


class AuditQuery(BaseModel):
    model_config = ConfigDict(extra="forbid")
    limit: int = Field(default=50, ge=1, le=100)
    before: int | None = Field(default=None, ge=1, le=2**63-1)


class LimitQuery(BaseModel):
    model_config = ConfigDict(extra="forbid")
    limit: int = Field(default=50, ge=1, le=100)


class TokenView(BaseModel):
    access_token: str
    token_type: Literal["bearer"]
    expires_in: int


class UserView(BaseModel):
    username: str
    role: Role
    namespace: str
    service: str
    created_at: float
    disabled_at: float | None


class ReviewView(BaseModel):
    proposal_digest: str
    opened_at: float
    review_expires_at: float
    decision: Literal["APPROVED", "REJECTED"] | None
    decided_at: float | None
    approval_expires_at: float | None


class ExecutionView(BaseModel):
    status: str
    claimed_at: float
    dispatch_at: float | None
    completed_at: float | None
    outcome_code: str | None
    released_at: float | None


class RecoveryView(BaseModel):
    status: str
    deadline: float
    next_check_at: float | None
    attempts: int
    healthy_streak: int
    last_code: str | None
    completed_at: float | None


class IncidentView(BaseModel):
    incident_id: str
    namespace: str
    service: str
    failure_type: str
    severity: str
    state: State
    created_at: float
    updated_at: float
    attempts: int
    review: ReviewView | None
    execution: ExecutionView | None
    recovery: RecoveryView | None
    workload_hold_active: bool


class ProposalView(BaseModel):
    action: str
    risk: str
    target: str
    policy_reason: str
    confidence: float
    approval_required: bool
    full_evidence_review_required: bool


class IncidentDetail(IncidentView):
    evidence: dict
    proposal: ProposalView | None


class TopologyView(BaseModel):
    namespace: str
    service: str
    status: Literal["not_configured", "unavailable", "stale", "live"]
    checked_at: float
    last_attempt_at: float | None
    last_outcome: str | None
    snapshot: dict | None
    incident_overlay: dict


class OverviewView(BaseModel):
    total: int
    state_counts: dict[str, int]
    severity_counts: dict[str, int]
    active_holds: int


class IncidentPage(BaseModel):
    items: list[IncidentView]
    next_cursor: str | None


class DecisionView(BaseModel):
    incident_id: str
    proposal_digest: str
    decision: Literal["APPROVED", "REJECTED"]
    decided_at: float
    approval_expires_at: float | None


class ExecutionStatus(BaseModel):
    incident_id: str
    state: State
    execution: ExecutionView | None
    workload_hold_active: bool


class RecoveryStatus(BaseModel):
    incident_id: str
    state: State
    recovery: RecoveryView | None
    workload_hold_active: bool


class AuditPage(BaseModel):
    items: list[dict]
    next_cursor: int | None


def access_token(credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(BEARER)]):
    if credentials is None or credentials.scheme.lower() != "bearer" or not _matches(TOKEN, credentials.credentials):
        raise ApiProblem(401, "authentication_required")
    return credentials.credentials


Access = Annotated[str, Depends(access_token)]


def create_app(*, store=None, hosts=None, allow_loopback_http=None):
    store = IncidentStore(default_db_path()) if store is None else store
    hosts = os.getenv("AUTOTOPS_API_HOSTS", "localhost,127.0.0.1").split(",") if hosts is None else hosts
    hosts = [h.strip().lower() for h in hosts]
    if not hosts or any(not HOST.fullmatch(h) for h in hosts):
        raise ValueError("Configure exact allowed hostnames, no wildcards.")
    if allow_loopback_http is None:
        raw = os.getenv("AUTOTOPS_API_ALLOW_LOOPBACK_HTTP", "0")
        if raw not in ("0", "1"):
            raise ValueError("AUTOTOPS_API_ALLOW_LOOPBACK_HTTP must be 0 or 1.")
        allow_loopback_http = raw == "1"
    if type(allow_loopback_http) is not bool:
        raise ValueError("Invalid transport configuration.")

    app = FastAPI(title="AutoTops API", version="1.0", docs_url=None, redoc_url=None,
                  openapi_url="/openapi.json", debug=False)
    app.add_middleware(BoundaryMiddleware, hosts=hosts, allow_loopback_http=allow_loopback_http)

    @app.exception_handler(ApiProblem)
    async def api_error(request: Request, exc: ApiProblem):
        headers = {"WWW-Authenticate":"Bearer"} if exc.status == 401 else {"Retry-After":"300"} if exc.status == 429 else None
        return JSONResponse({"detail":exc.code}, status_code=exc.status, headers=headers)

    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError):
        # Pydantic errors may contain the full submitted password or reason.
        return JSONResponse({"detail":"validation_failed"}, status_code=422)

    @app.exception_handler(sqlite3.Error)
    async def database_error(request: Request, exc: sqlite3.Error):
        LOG.warning("API database unavailable")
        return JSONResponse({"detail":"service_unavailable"}, status_code=503)

    @app.get("/", include_in_schema=False)
    @app.get("/dashboard", include_in_schema=False)
    def dashboard():
        return FileResponse(DASHBOARD_DIR / "index.html", media_type="text/html")

    @app.get("/dashboard/assets/{asset}", include_in_schema=False)
    def dashboard_asset(asset: str):
        if asset not in DASHBOARD_ASSETS:
            raise ApiProblem(404, "asset_not_found")
        return FileResponse(DASHBOARD_DIR / asset, media_type=DASHBOARD_ASSETS[asset])

    @app.get("/api/v1/topology", response_model=TopologyView, tags=["topology"])
    def topology(token: Access, request: Request):
        if request.query_params:
            raise ApiProblem(422, "validation_failed")
        return store.api_topology(token)

    @app.get("/api/v1/overview", response_model=OverviewView, tags=["incidents"])
    def overview(token: Access):
        return store.api_overview(token)

    @app.get("/health", tags=["system"])
    def health():
        return {"status":"ok"}

    @app.get("/ready", tags=["system"])
    def ready():
        with store._connection() as conn:
            conn.execute("SELECT username FROM api_users LIMIT 1").fetchone()
        return {"status":"ready"}

    @app.post("/api/v1/auth/login", response_model=TokenView, tags=["auth"])
    def login(body: Login):
        return store.api_login(body.username, body.password)

    @app.get("/api/v1/auth/me", response_model=UserView, tags=["auth"])
    def me(token: Access):
        return store.api_me(token)

    @app.post("/api/v1/auth/logout", status_code=204, tags=["auth"])
    def logout(token: Access):
        store.api_logout(token)
        return Response(status_code=204)

    @app.get("/api/v1/incidents", response_model=IncidentPage, tags=["incidents"])
    def incidents(token: Access, query: Annotated[IncidentQuery, Query()]):
        return store.api_list_incidents(token, state=query.state, limit=query.limit, after=query.after)

    @app.get("/api/v1/incidents/{incident_id}", response_model=IncidentDetail, tags=["incidents"])
    def incident(incident_id: IncidentId, token: Access):
        return store.api_incident(token, incident_id)

    @app.get("/api/v1/incidents/{incident_id}/history", response_model=AuditPage, tags=["incidents"])
    def history(incident_id: IncidentId, token: Access, query: Annotated[AuditQuery, Query()]):
        return store.api_history(token, incident_id, limit=query.limit, before=query.before)

    @app.post("/api/v1/incidents/{incident_id}/approve", response_model=DecisionView, tags=["review"])
    def approve(incident_id: IncidentId, body: Decision, token: Access):
        return store.api_decide(token, incident_id, expected_digest=body.proposal_digest,
                                decision="APPROVED", reason=body.reason, reviewed=body.reviewed_full_evidence)

    @app.post("/api/v1/incidents/{incident_id}/reject", response_model=DecisionView, tags=["review"])
    def reject(incident_id: IncidentId, body: Decision, token: Access):
        return store.api_decide(token, incident_id, expected_digest=body.proposal_digest,
                                decision="REJECTED", reason=body.reason, reviewed=body.reviewed_full_evidence)

    @app.post("/api/v1/incidents/{incident_id}/escalate", tags=["incidents"])
    def escalate(incident_id: IncidentId, body: SafetyStop, token: Access):
        return store.api_escalate(token, incident_id, body.reason)

    @app.get("/api/v1/incidents/{incident_id}/execution", response_model=ExecutionStatus, tags=["execution"])
    def execution(incident_id: IncidentId, token: Access):
        return store.api_status(token, incident_id, "execution")

    @app.get("/api/v1/incidents/{incident_id}/recovery", response_model=RecoveryStatus, tags=["recovery"])
    def recovery(incident_id: IncidentId, token: Access):
        return store.api_status(token, incident_id, "recovery")

    @app.get("/api/v1/audit", response_model=AuditPage, tags=["audit"])
    def audit(token: Access, query: Annotated[AuditQuery, Query()]):
        return store.api_audit(token, limit=query.limit, before=query.before)

    @app.get("/api/v1/incidents/{incident_id}/audit", tags=["audit"])
    def incident_audit(incident_id: IncidentId, token: Access, query: Annotated[LimitQuery, Query()]):
        return store.api_incident_audit(token, incident_id, limit=query.limit)

    return app
