"""FastAPI ASGI security integration and durable account/approval tests."""
import json
import sqlite3
import subprocess
import sys
import os
import socket
import time
import requests
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient
from argon2 import PasswordHasher

from ai_work.ai_pipeline.api import create_app, MAX_BODY
from ai_work.ai_pipeline.api_store import (
    ACCOUNT_ATTEMPTS, ACCOUNT_WINDOW, GLOBAL_ATTEMPTS, SESSION_SECONDS, ApiProblem, _digest,
)
from ai_work.ai_pipeline.approval_store import ReviewConflict, ReviewerAuthorizationError
from ai_work.ai_pipeline.execution_store import ExecutionDenied
from ai_work.ai_pipeline.incident_store import IncidentStore
from ai_work.ai_pipeline.tests.test_persistent_approvals import prepare, snapshot
from ai_work.ai_pipeline.tests.test_controlled_execution import (
    prepare as prepare_execution, snapshot as execution_snapshot, fake_cluster, claim, run, ID, SCOPE, UID,
)
from ai_work.ai_pipeline.tests.test_recovery_monitoring import complete

PW = "synthetic-test-password-123"
SECRET = "SYNTHETIC-SECRET-NEVER-EXPOSE"
ROOT = "/api/v1"
I = "INC-REVIEW"
OTHER = "INC-OUTSIDE"


def auth(token):
    return {"Authorization": "Bearer " + token}


@pytest.fixture(scope="module")
def seed(tmp_path_factory):
    path = tmp_path_factory.mktemp("api-seed")/"seed.sqlite3"
    store = IncidentStore(path, clock=lambda:100)
    incident = snapshot()
    incident["evidence"]["logs"] = [SECRET]
    incident["evidence"]["kubernetes_events"] = [{"message": SECRET}]
    record = prepare(store, incident)
    prepare(store, snapshot("INC-SECOND"))
    prepare(store, snapshot(OTHER, namespace="testing", service="demo-api"))
    prepare(store, snapshot("INC-DIFFSERVICE", service="other-api"))
    tokens = {}
    for name, role, namespace, service in (
        ("alice","reviewer","default","demo-api"), ("viewer","viewer","default","demo-api"),
        ("admin","admin","default","demo-api"), ("other","reviewer","testing","demo-api"),
        ("otheradmin","admin","testing","demo-api"), ("different","viewer","default","other-api"),
    ):
        store.create_api_user(name,PW,role=role,namespace=namespace,service=service)
        tokens[name] = store.api_login(name,PW)["access_token"]
    return path,tokens,record["review"]["proposal_digest"]


@pytest.fixture
def api(tmp_path, seed):
    old,tokens,digest = seed
    path = tmp_path/"isolated.sqlite3"
    with sqlite3.connect(old) as source, sqlite3.connect(path) as target:
        source.backup(target)
    clock=[100]
    store=IncidentStore(path,clock=lambda:clock[0])
    app=create_app(store=store,hosts=["api.test"])
    with TestClient(app,base_url="https://api.test") as client:
        yield store,clock,client,tokens,digest


def decision(digest, **kw):
    return dict(proposal_digest=digest, reason="Reviewed the complete trusted evidence.", reviewed_full_evidence=True, **kw)


def test_schema_and_no_default_registration(api):
    store,_,c,tokens,_=api
    r=c.get("/openapi.json")
    assert r.status_code==200 and "HTTPBearer" in r.json()["components"]["securitySchemes"]
    paths=r.json()["paths"]
    assert paths[ROOT+"/incidents"]["get"]["security"] and paths[ROOT+"/incidents/{incident_id}/approve"]["post"]["security"]
    assert c.get("/docs").status_code==404
    assert c.post(ROOT+"/auth/register",json={"username":"intruder","password":PW}).status_code==404
    assert c.post(ROOT+"/incidents",headers=auth(tokens["admin"]),json={}).status_code==405
    assert c.get("/health").json()=={"status":"ok"} and c.get("/ready").json()=={"status":"ready"}
    assert "password_hash" not in json.dumps(store.list_api_users())


def test_login_argon2id_hash_and_opaque_session_persistence(api):
    store,clock,c,tokens,_=api
    r=c.post(ROOT+"/auth/login",json={"username":"alice","password":PW})
    assert r.status_code==200
    issued=r.json()["access_token"]
    assert issued!=tokens["alice"] and r.json()["expires_in"]==3600
    with sqlite3.connect(store.path) as conn:
        encoded=conn.execute("SELECT password_hash FROM api_users WHERE username='alice'").fetchone()[0]
        assert encoded.startswith("$argon2id$") and PasswordHasher().verify(encoded,PW)
        values=conn.execute("SELECT token_hash FROM api_sessions WHERE username='alice'").fetchall()
        assert (_digest(issued),) in values and (issued,) not in values
    reopened=IncidentStore(store.path,clock=lambda:clock[0])
    assert reopened.api_me(issued)["username"]=="alice"
    assert PW not in r.text


@pytest.mark.parametrize("username,password", [("alice","wrong"),("notregistered","wrong"),("notregistered",PW)])
def test_wrong_login_is_generic_and_does_not_echo(api,username,password):
    _,_,c,_,_=api
    r=c.post(ROOT+"/auth/login",json={"username":username,"password":password})
    assert r.status_code==401 and r.json()=={"detail":"invalid_credentials"}
    assert r.headers["www-authenticate"]=="Bearer"
    assert username not in r.text and password not in r.text


def test_logout_revokes_only_session_and_expiry_is_exact(api):
    store,clock,c,tokens,_=api
    a=c.post(ROOT+"/auth/login",json={"username":"alice","password":PW}).json()["access_token"]
    assert c.post(ROOT+"/auth/logout",headers=auth(a)).status_code==204
    assert c.get(ROOT+"/auth/me",headers=auth(a)).status_code==401
    assert c.get(ROOT+"/auth/me",headers=auth(tokens["alice"])).status_code==200
    clock[0]+=SESSION_SECONDS
    assert c.get(ROOT+"/auth/me",headers=auth(tokens["alice"])).status_code==401
    assert IncidentStore(store.path,clock=lambda:clock[0]).local_api_audit()[0]["event"]=="logout"


def test_login_bucket_limits_persist_after_restart_and_expire(api):
    store,clock,c,_,_=api
    for _ in range(ACCOUNT_ATTEMPTS-1):
        assert c.post(ROOT+"/auth/login",json={"username":"alice","password":"incorrect"}).status_code==401
    blocked=c.post(ROOT+"/auth/login",json={"username":"alice","password":PW})
    assert blocked.status_code==429 and "retry-after" in blocked.headers
    reopened=IncidentStore(store.path,clock=lambda:clock[0])
    with pytest.raises(ApiProblem,match="login_rate_limited"):
        reopened.api_login("alice",PW)
    clock[0]+=ACCOUNT_WINDOW
    assert reopened.api_login("alice",PW)["access_token"]


def test_global_login_budget_includes_unknown_users_and_bounds_buckets(api,monkeypatch):
    store,_,c,_,_=api
    # Keep this test cheap; the separate real hashing tests above verify Argon2.
    monkeypatch.setattr("ai_work.ai_pipeline.api_store._verify_password",lambda *_:False)
    for idx in range(GLOBAL_ATTEMPTS-6):
        response=c.post(ROOT+"/auth/login",json={"username":f"unknown{idx:03d}","password":"wrong"})
        assert response.status_code==401
    assert c.post(ROOT+"/auth/login",json={"username":"newunknown","password":"wrong"}).status_code==429
    with sqlite3.connect(store.path) as conn:
        assert conn.execute("SELECT COUNT(*) FROM api_login_buckets").fetchone()[0] <= 4097
        assert conn.execute("SELECT COUNT(*) FROM api_audit WHERE username IS NULL").fetchone()[0]==GLOBAL_ATTEMPTS-6


@pytest.mark.parametrize("endpoint", ["/auth/me","/incidents",f"/incidents/{I}",f"/incidents/{I}/history",
                                      f"/incidents/{I}/execution",f"/incidents/{I}/recovery",f"/incidents/{I}/audit","/audit"])
def test_protected_routes_require_auth(api,endpoint):
    _,_,c,_,_=api
    for headers in ({},{"Authorization":"Basic abc"},auth("x"*43)):
        r=c.get(ROOT+endpoint,headers=headers)
        assert r.status_code==401 and r.headers["www-authenticate"]=="Bearer"


@pytest.mark.parametrize("endpoint", ["/approve","/reject","/escalate"])
def test_mutation_requires_auth(api,endpoint):
    _,_,c,_,digest=api
    body={"reason":"stop"} if endpoint=="/escalate" else decision(digest)
    assert c.post(ROOT+f"/incidents/{I}"+endpoint,json=body).status_code==401


def test_scope_filters_before_pagination_and_validates_query(api):
    _,_,c,tokens,_=api
    h=auth(tokens["viewer"])
    first=c.get(ROOT+"/incidents?limit=1",headers=h).json()
    assert first["items"][0]["incident_id"]==I and first["next_cursor"]==I
    second=c.get(ROOT+"/incidents",params={"limit":1,"after":first["next_cursor"]},headers=h).json()
    assert [r["incident_id"] for r in second["items"]]==["INC-SECOND"] and second["next_cursor"] is None
    assert c.get(ROOT+"/incidents?state=RESOLVED",headers=h).json()["items"]==[]
    assert c.get(ROOT+"/incidents?state=AWAITING_HUMAN_APPROVAL",headers=h).status_code==200
    assert c.get(ROOT+"/incidents?namespace=testing",headers=h).status_code==422
    for query in ("limit=0","limit=101","state=INVALID","after=garbage","limit=NaN"):
        assert c.get(ROOT+"/incidents?"+query,headers=h).status_code==422
    assert {x["incident_id"] for x in c.get(ROOT+"/incidents",headers=auth(tokens["other"])).json()["items"]}=={OTHER}
    assert {x["incident_id"] for x in c.get(ROOT+"/incidents",headers=auth(tokens["different"])).json()["items"]}=={"INC-DIFFSERVICE"}


@pytest.mark.parametrize("suffix", ["","/history","/execution","/recovery","/audit"])
def test_cross_workload_object_access_is_indistinguishable_from_missing(api,suffix):
    _,_,c,tokens,_=api
    h=auth(tokens["admin"])
    for iid in (OTHER,"INC-DIFFSERVICE","INC-NOTFOUND"):
        r=c.get(ROOT+f"/incidents/{iid}"+suffix,headers=h)
        assert r.status_code==404 and r.json()=={"detail":"incident_not_found"}


@pytest.mark.parametrize("side", ["approve","reject"])
def test_cross_workload_decision_denied_without_review_attempt(api,side):
    store,_,c,tokens,digest=api
    r=c.post(ROOT+f"/incidents/{OTHER}/{side}",headers=auth(tokens["alice"]),json=decision(digest))
    assert r.status_code==404
    assert store.get(OTHER)["state"]=="AWAITING_HUMAN_APPROVAL" and store.review_attempts(OTHER)==[]
    event=store.local_api_audit()[0]
    assert event["incident_id"] is None and event["outcome"]=="incident_not_found"


@pytest.mark.parametrize("user", ["viewer","admin"])
@pytest.mark.parametrize("side", ["approve","reject"])
def test_role_cannot_submit_review(api,user,side):
    store,_,c,tokens,digest=api
    assert c.post(ROOT+f"/incidents/{I}/{side}",headers=auth(tokens[user]),json=decision(digest)).status_code==403
    assert store.get(I)["state"]=="AWAITING_HUMAN_APPROVAL"


@pytest.mark.parametrize("user", ["viewer","alice"])
def test_audit_and_manual_safety_stop_admin_only(api,user):
    _,_,c,tokens,_=api
    h=auth(tokens[user])
    assert c.get(ROOT+"/audit",headers=h).status_code==403
    assert c.get(ROOT+f"/incidents/{I}/audit",headers=h).status_code==403
    assert c.post(ROOT+f"/incidents/{I}/escalate",headers=h,json={"reason":"test"}).status_code==403


def test_review_approval_and_session_cannot_impersonate_legacy_reviewer(api):
    store,clock,c,tokens,digest=api
    token=tokens["alice"]
    h=auth(token)
    r=c.post(ROOT+f"/incidents/{I}/approve",headers=h,json=decision(digest))
    assert r.status_code==200 and r.json()["decision"]=="APPROVED"
    record=store.get(I)
    assert record["state"]=="APPROVED" and record["execution"] is None
    assert store.active_approval(I,digest)["reviewer_id"]==record["review"]["reviewer_id"]
    with pytest.raises(ReviewerAuthorizationError):
        store.review_for(I,reviewer_id=record["review"]["reviewer_id"],token=token)
    assert c.post(ROOT+f"/incidents/{I}/reject",headers=h,json=decision(digest)).status_code==409
    assert store.review_attempts(I)[-1]["outcome"]=="APPROVED"
    assert c.get(ROOT+f"/incidents/{I}",headers=h).json()["review"]["decision"]=="APPROVED"
    c.post(ROOT+"/auth/logout",headers=h)
    assert IncidentStore(store.path,clock=lambda:clock[0]).active_approval(I,digest)


def test_reject_terminal_and_digest_mismatch_no_transition(api):
    store,_,c,tokens,digest=api
    h=auth(tokens["alice"])
    assert c.post(ROOT+f"/incidents/{I}/reject",headers=h,json=decision("0"*64)).status_code==409
    assert store.get(I)["state"]=="AWAITING_HUMAN_APPROVAL"
    body={"proposal_digest":digest,"reason":"insufficient evidence"}
    assert c.post(ROOT+f"/incidents/{I}/reject",headers=h,json=body).json()["decision"]=="REJECTED"
    assert c.post(ROOT+f"/incidents/{I}/approve",headers=h,json=decision(digest)).status_code==409


def test_expired_review_returns_conflict_and_persisted_expiry(api):
    store,clock,c,tokens,digest=api
    clock[0]+=SESSION_SECONDS
    h=auth(store.api_login("alice",PW)["access_token"])
    assert c.post(ROOT+f"/incidents/{I}/approve",headers=h,json=decision(digest)).status_code==409
    assert store.get(I)["state"]=="APPROVAL_EXPIRED"


def test_disable_account_clears_sessions_and_revokes_approval(api):
    store,clock,c,tokens,digest=api
    assert c.post(ROOT+f"/incidents/{I}/approve",headers=auth(tokens["alice"]),json=decision(digest)).status_code==200
    store.disable_api_user("alice")
    assert c.get(ROOT+"/auth/me",headers=auth(tokens["alice"])).status_code==401
    assert c.post(ROOT+"/auth/login",json={"username":"alice","password":PW}).status_code==401
    assert store.get(I)["state"]=="ESCALATED"
    with pytest.raises(ReviewConflict):
        store.active_approval(I,digest)
    with pytest.raises(ApiProblem,match="account_exists"):
        store.create_api_user("alice",PW,role="reviewer",namespace="default",service="demo-api")


def test_disable_after_execution_arm_invalidates_dispatch(api):
    store,_,c,tokens,_=api
    digest=prepare_execution(store,approve=False)
    assert c.post(ROOT+f"/incidents/{ID}/approve",headers=auth(tokens["alice"]),json=decision(digest)).status_code==200
    execution=claim(store,digest)
    plan=fake_cluster().preflight(execution.target)
    assert store.record_dry_run(execution.target,plan=plan,claim=execution)
    store.arm_execution(execution,plan)
    store.disable_api_user("alice")
    assert store.dispatch_ready(execution) is False
    record=store.get(ID)
    assert record["execution"]["status"]=="UNKNOWN" and record["recovery"]["status"]=="PENDING"


def test_concurrent_api_decisions_one_wins(api):
    store,_,c,tokens,digest=api
    def do(side):
        # Separate TestClients share the persistent DB, not authentication state.
        with TestClient(create_app(store=store,hosts=["api.test"]),base_url="https://api.test") as client:
            return client.post(ROOT+f"/incidents/{I}/{side}",headers=auth(tokens["alice"]),json=decision(digest)).status_code
    with ThreadPoolExecutor(2) as pool:
        results=list(pool.map(do,["approve","reject"]))
    assert sorted(results)==[200,409]
    assert store.get(I)["state"] in ("APPROVED","REJECTED")


def test_admin_safety_stop_does_not_release_or_mutate_execution(api):
    store,_,c,tokens,digest=api
    h=auth(tokens["admin"])
    assert c.post(ROOT+f"/incidents/{I}/escalate",headers=h,json={"reason":"manual safety stop"}).json()["state"]=="ESCALATED"
    assert c.post(ROOT+f"/incidents/{I}/escalate",headers=h,json={"reason":"again"}).status_code==409
    assert c.post(ROOT+f"/incidents/{I}/approve",headers=auth(tokens["alice"]),json=decision(digest)).status_code==409
    assert store.get(I)["execution"] is None
    exe_digest=prepare_execution(store)
    assert run(store,exe_digest,fake_cluster(),True)["status"]=="SUBMITTED"
    assert c.post(ROOT+f"/incidents/{ID}/escalate",headers=h,json={"reason":"stop"}).status_code==409
    assert store.get(ID)["execution"]["released_at"] is None


def test_execution_and_recovery_status_are_authoritative_and_read_only(api):
    store,clock,c,tokens,_=api
    digest=prepare_execution(store)
    adapter=fake_cluster()
    assert run(store,digest,adapter,True)["status"]=="SUBMITTED"
    h=auth(tokens["viewer"])
    ex=c.get(ROOT+f"/incidents/{ID}/execution",headers=h).json()
    assert ex["execution"]["status"]=="SUBMITTED" and ex["workload_hold_active"]
    assert c.get(ROOT+f"/incidents/{ID}/recovery",headers=h).json()["recovery"]["status"]=="PENDING"
    complete(store,clock)
    result=c.get(ROOT+f"/incidents/{ID}/recovery",headers=h).json()
    assert result["state"]=="RESOLVED" and result["recovery"]["status"]=="VERIFIED" and not result["workload_hold_active"]
    assert c.get(ROOT+f"/incidents/{ID}/execution",headers=h).json()["execution"]["status"]=="SUBMITTED"
    assert c.post(ROOT+f"/incidents/{ID}/execute",headers=auth(tokens["admin"]),json={}).status_code==404
    assert c.post(ROOT+f"/incidents/{ID}/unlock",headers=auth(tokens["admin"]),json={}).status_code==404
    assert adapter.core.create_namespaced_pod_eviction.call_count==2


def test_audit_scope_and_redacted_views(api):
    store,_,c,tokens,digest=api
    h=auth(tokens["alice"])
    # Notes may contain secrets and are deliberately not exposed over HTTP.
    body=decision(digest)
    body["reason"]=SECRET
    assert c.post(ROOT+f"/incidents/{I}/approve",headers=h,json=body).status_code==200
    details=c.get(ROOT+f"/incidents/{I}",headers=h)
    assert details.status_code==200 and details.json()["evidence"]["raw_evidence_omitted"]
    admin=auth(tokens["admin"])
    outputs=[details,c.get(ROOT+f"/incidents/{I}/history",headers=admin),c.get(ROOT+f"/incidents/{I}/audit",headers=admin),
             c.get(ROOT+"/audit",headers=admin),c.get(ROOT+"/auth/me",headers=admin)]
    for r in outputs:
        assert r.status_code==200
        for forbidden in (SECRET,PW,"password_hash","token_hash","root_cause",tokens["alice"],tokens["admin"]):
            assert forbidden not in r.text
    events=outputs[3].json()["items"]
    assert all(e["namespace"]=="default" and e["service"]=="demo-api" for e in events)
    assert any(e["event"]=="review_approved" for e in events)
    outside=c.get(ROOT+"/audit",headers=auth(tokens["otheradmin"])).json()["items"]
    assert all(e["namespace"]=="testing" for e in outside)
    assert not any(e["username"]=="alice" for e in outside)


@pytest.mark.parametrize("bad", ["extra","wrong_digest","nonbool","missing_ack","blank","overlong","token_in_reason","duplicate_key"])
def test_review_input_validation_rejects_without_mutation(api,bad):
    store,_,c,tokens,digest=api
    body=decision(digest)
    if bad=="extra":body["role"]="admin"
    elif bad=="wrong_digest":body["proposal_digest"]="nothex"
    elif bad=="nonbool":body["reviewed_full_evidence"]=1
    elif bad=="missing_ack":del body["reviewed_full_evidence"]
    elif bad=="blank":body["reason"]="   "
    elif bad=="overlong":body["reason"]="z"*501
    elif bad=="token_in_reason":body["reason"]=tokens["alice"]
    h=auth(tokens["alice"])
    if bad=="duplicate_key":
        r=c.post(ROOT+f"/incidents/{I}/approve",headers={**h,"Content-Type":"application/json"},
                 content=json.dumps(body)[:-1]+',"reviewed_full_evidence":false}')
    else:r=c.post(ROOT+f"/incidents/{I}/approve",headers=h,json=body)
    assert r.status_code==422
    assert tokens["alice"] not in r.text and store.get(I)["state"]=="AWAITING_HUMAN_APPROVAL"


def test_http_boundary_secure_host_scheme_and_headers(api):
    store,_,c,_,_=api
    for path in ("/health","/openapi.json",ROOT+"/incidents",ROOT+"/missing"):
        r=c.get(path)
        assert r.headers["cache-control"]=="no-store" and r.headers["x-content-type-options"]=="nosniff"
        assert r.headers["x-frame-options"]=="DENY" and "strict-transport-security" in r.headers
    assert c.get("/health",headers={"Host":"evil.test"}).status_code==400
    with TestClient(create_app(store=store,hosts=["api.test"]),base_url="http://api.test") as insecure:
        r=insecure.get("/health",headers={"X-Forwarded-Proto":"https"})
        assert r.status_code==400 and r.json()["detail"]=="https_required"
    with TestClient(create_app(store=store,hosts=["localhost"],allow_loopback_http=True),
                    base_url="http://localhost",client=("127.0.0.1",40000)) as dev:
        assert dev.get("/health").status_code==200
    with TestClient(create_app(store=store,hosts=["localhost"],allow_loopback_http=True),
                    base_url="http://localhost",client=("192.0.2.50",40000)) as remote:
        assert remote.get("/health").status_code==400


@pytest.mark.parametrize("body,headers,status", [
    (b"x"*(MAX_BODY+1),{"Content-Type":"application/json"},413),
    (b"not-json",{"Content-Type":"application/json"},422),
    (b"{}",{"Content-Type":"text/plain"},415),
    (b'{"username":"alice","password":"secret","unknown":1}',{"Content-Type":"application/json"},422),
    (b'{"username":"alice","password":"secret","password":"second"}',{"Content-Type":"application/json"},422),
    (b'{"username":"alice","password":NaN}',{"Content-Type":"application/json"},422),
    (b"[]",{"Content-Type":"application/json"},422),
    (b"{}",{"Content-Type":"application/json","Content-Encoding":"gzip"},415),
])
def test_body_limit_json_and_credential_error_redaction(api,body,headers,status):
    _,_,c,_,_=api
    r=c.post(ROOT+"/auth/login",content=body,headers=headers)
    assert r.status_code==status
    assert "secret" not in r.text and "second" not in r.text


def test_chunked_request_is_bounded_even_without_content_length(api):
    _,_,c,_,_=api
    r=c.post(ROOT+"/auth/login",headers={"Content-Type":"application/json"},
             content=iter([b"x"*9000,b"x"*9000]))
    assert r.status_code==413


def test_no_query_credentials_duplicate_auth_or_cors(api):
    _,_,c,tokens,_=api
    assert c.post(ROOT+"/auth/login?password=oops",json={"username":"alice","password":PW}).status_code==422
    assert c.get(ROOT+"/auth/me",headers=[("Authorization","Bearer "+tokens["alice"]),("Authorization","Bearer "+tokens["viewer"])]).status_code==400
    r=c.options(ROOT+"/incidents",headers={"Origin":"https://evil.test","Access-Control-Request-Method":"GET","Access-Control-Request-Headers":"authorization"})
    assert "access-control-allow-origin" not in r.headers


def test_cli_local_provision_hidden_stdin_and_disable(tmp_path):
    path=tmp_path/"new.sqlite3"
    args=[sys.executable,"-m","ai_work.ai_pipeline.manage_api_users","--db",str(path)]
    r=subprocess.run(args+["create","newuser","--role","viewer","--namespace","default","--service","demo-api","--password-stdin"],
                     input=PW+"\n",text=True,capture_output=True,timeout=20)
    assert r.returncode==0 and PW not in r.stdout+r.stderr
    assert json.loads(r.stdout)["username"]=="newuser"
    d=subprocess.run(args+["disable","newuser"],capture_output=True,timeout=20)
    assert d.returncode==0
    assert IncidentStore(path).list_api_users()[0]["disabled_at"] is not None


def test_schema_v6_migration_preserves_prior_records(api):
    store,clock,c,tokens,_=api
    # Simulate a v6 database without API-linked users before original review,
    # execution and recovery rows are touched by migration.
    with sqlite3.connect(store.path) as conn:
        for table in ("api_audit","api_login_buckets","api_sessions","api_users"):
            conn.execute(f"DROP TABLE {table}")
        conn.execute("DROP INDEX api_incident_scope")
        conn.execute("DROP TABLE topology_snapshots")
        conn.execute("PRAGMA user_version=6")
    old_record_before=store.get(I)
    upgraded=IncidentStore(store.path,clock=lambda:clock[0])
    assert upgraded.get(I)==old_record_before and upgraded.list_api_users()==[]
    with sqlite3.connect(store.path) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()==(8,)
        assert conn.execute("PRAGMA foreign_key_check").fetchall()==[]


def test_session_limit_evicts_oldest_without_revoking_other_users(api):
    store,clock,c,tokens,_=api
    issued=[tokens["alice"]]
    for _ in range(5):
        clock[0]+=ACCOUNT_WINDOW
        issued.append(store.api_login("alice", PW)["access_token"])
    assert c.get(ROOT+"/auth/me",headers=auth(issued[0])).status_code==401
    assert c.get(ROOT+"/auth/me",headers=auth(issued[-1])).status_code==200
    assert c.get(ROOT+"/auth/me",headers=auth(tokens["viewer"])).status_code==200
    with sqlite3.connect(store.path) as conn:
        assert conn.execute("SELECT COUNT(*) FROM api_sessions WHERE username='alice'").fetchone()[0]==5


def test_linked_legacy_revocation_denies_api_review(api):
    store,_,c,tokens,digest=api
    with sqlite3.connect(store.path) as conn:
        reviewer_id=conn.execute("SELECT reviewer_id FROM api_users WHERE username='alice'").fetchone()[0]
    store.revoke_reviewer(reviewer_id,"local safety stop")
    assert c.post(ROOT+f"/incidents/{I}/approve",headers=auth(tokens["alice"]),json=decision(digest)).status_code==403
    assert store.get(I)["state"]=="AWAITING_HUMAN_APPROVAL"


def test_query_duplicates_and_database_outage_are_generic(api,monkeypatch):
    store,_,c,tokens,_=api
    h=auth(tokens["viewer"])
    assert c.get(ROOT+"/incidents?limit=1&limit=100",headers=h).status_code==422
    assert c.get(ROOT+"/incidents?after="+"x"*2049,headers=h).status_code==414
    def unavailable(*args,**kwargs):
        raise sqlite3.OperationalError(SECRET)
    monkeypatch.setattr(store,"api_list_incidents",unavailable)
    response=c.get(ROOT+"/incidents",headers=h)
    assert response.status_code==503 and SECRET not in response.text


def test_real_uvicorn_loopback_http_smoke(tmp_path):
    path=tmp_path/"http.db"
    store=IncidentStore(path)
    store.create_api_user("demo",PW,role="viewer",namespace="default",service="demo-api")
    prepare(store)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        port=sock.getsockname()[1]
    env=dict(os.environ, AUTOTOPS_DB_PATH=str(path), AUTOTOPS_API_ALLOW_LOOPBACK_HTTP="1",
             AUTOTOPS_API_HOSTS="127.0.0.1")
    session=requests.Session()
    session.trust_env=False
    url=f"http://127.0.0.1:{port}"
    proc=subprocess.Popen([sys.executable,"-m","uvicorn","ai_work.ai_pipeline.api:create_app","--factory",
                           "--host","127.0.0.1","--port",str(port),"--no-proxy-headers","--no-access-log"],
                          stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env)
    try:
        deadline=time.monotonic()+15
        while time.monotonic()<deadline:
            if proc.poll() is not None:
                pytest.fail("Uvicorn exited before readiness")
            try:
                if session.get(url+"/ready",timeout=.5).status_code==200:
                    break
            except requests.RequestException:
                time.sleep(.1)
        else:
            pytest.fail("Uvicorn did not become ready")
        login=session.post(url+ROOT+"/auth/login",json={"username":"demo","password":PW},timeout=5)
        assert login.status_code==200
        token=login.json()["access_token"]
        response=session.get(url+ROOT+"/incidents",headers=auth(token),timeout=5)
        assert response.status_code==200 and response.json()["items"][0]["incident_id"]==I
        assert session.post(url+ROOT+"/auth/logout",headers=auth(token),timeout=5).status_code==204
        assert session.get(url+ROOT+"/incidents",headers=auth(token),timeout=5).status_code==401
    finally:
        proc.terminate()
        try:
            stdout,stderr=proc.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            stdout,stderr=proc.communicate()
        session.close()
    assert PW.encode() not in stdout+stderr and token.encode() not in stdout+stderr
