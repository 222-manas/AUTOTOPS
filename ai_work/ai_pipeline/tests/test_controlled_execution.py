"""Offline end-to-end execution guard tests using a simulated Kubernetes API."""
import copy
import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier
from types import SimpleNamespace as NS
from unittest.mock import Mock

import pytest
import yaml
from kubernetes.client.exceptions import ApiException

from ai_work.ai_pipeline.execute_remediation import run_remediation
from ai_work.ai_pipeline.execution_store import ExecutionDenied, CLAIM_SECONDS, DISPATCH_SECONDS
from ai_work.ai_pipeline.fixer.kubernetes_remediation import KubernetesRemediation, OPT_IN
from ai_work.ai_pipeline.fixer.proposal import RemediationProposal
from ai_work.ai_pipeline.incident_store import IncidentStore
from ai_work.ai_pipeline.runner import process_incident_data
from observability.watcher.incident import create_incident

ID = "INC-EXEC"
UID = "failing-pod-uid"
SCOPE = {"namespace": "default", "service": "demo-api", "cluster": "local-test"}


def snapshot(incident_id=ID, pod_uid=UID):
    return create_incident(incident_id, "demo-api", "default", "CrashLoopBackOff", "HIGH", {
        "pod_status": {"name": "demo-api-rs-bad", "uid": pod_uid, "phase": "Running",
                       "containers": [{"name": "app", "waiting_reason": "CrashLoopBackOff",
                                       "restart_count": 5}]},
        "affected_container": "app", "collection_errors": [],
        "metrics": {"restart_count": 5}, "kubernetes_events": [], "logs": ["synthetic"],
    })


def prepare(store, incident=None, restart=True, approve=True):
    incident = incident or snapshot()
    iid = incident["incident_id"]
    store.ingest(incident)
    claim = store.claim_analysis(iid)
    result = process_incident_data(claim.incident)
    if restart:
        result["diagnosis"] = {
            "incident_id": iid, "root_cause": "Synthetic repeated failure; cause unknown.",
            "evidence": ["/pod_status/containers/0/waiting_reason", "/pod_status/containers/0/restart_count"],
            "confidence": 0.95, "recommended_action": "restart",
        }
        result["proposal"] = RemediationProposal().create(incident, result["diagnosis"])
    store.finish_analysis(iid, claim.token, result, diagnoser="ollama" if restart else "mock")
    digest = store.get(iid)["review"]["proposal_digest"]
    if approve:
        token = store.create_reviewer("reviewer-" + iid, "default", "demo-api")
        store.decide_review(iid, reviewer_id="reviewer-" + iid, token=token,
                            expected_digest=digest, decision="APPROVED", reason="Synthetic review")
    return digest


def meta(name, uid, rv="1", generation=1, labels=None, owners=None):
    return NS(name=name, uid=uid, resource_version=rv, generation=generation,
              namespace="default", labels=labels or {}, owner_references=owners or [],
              deletion_timestamp=None)


def owner(kind, name, uid):
    return NS(kind=kind, name=name, uid=uid, api_version="apps/v1", controller=True)


def ready_pod(bad=False):
    labels = {"app": "demo-api", OPT_IN: "true", "pod-template-hash": "hash"}
    md = meta("demo-api-rs-bad" if bad else "demo-api-rs-good", UID if bad else "healthy-uid",
              labels=labels, owners=[owner("ReplicaSet", "demo-api-rs", "rs-uid")])
    status = NS(name="app", ready=not bad, restart_count=5 if bad else 0,
                state=NS(waiting=NS(reason="CrashLoopBackOff") if bad else None))
    return NS(metadata=md, spec=NS(containers=[NS(name="app")]),
              status=NS(phase="Running", container_statuses=[status],
                        conditions=[NS(type="Ready", status="False" if bad else "True")]))


def response(status=200):
    return NS(status=status, close=Mock(), release_conn=Mock())


def fake_cluster():
    core, apps, policy = Mock(), Mock(), Mock()
    bad, good = ready_pod(True), ready_pod(False)
    core.read_namespaced_pod.return_value = bad
    core.list_namespaced_pod.return_value = NS(items=[bad, good], metadata=NS(_continue=None))
    core.read_namespaced_service.return_value = NS(metadata=meta("demo-api", "svc-uid"),
                                                   spec=NS(selector={"app": "demo-api"}))
    labels = {"app": "demo-api", OPT_IN: "true"}
    apps.read_namespaced_replica_set.return_value = NS(
        metadata=meta("demo-api-rs", "rs-uid", owners=[owner("Deployment", "demo-api", "dep-uid")]),
        spec=NS(replicas=2, selector=NS(match_labels={"app": "demo-api", "pod-template-hash": "hash"},
                                      match_expressions=[])),
        status=NS(observed_generation=1, replicas=2, ready_replicas=1))
    apps.read_namespaced_deployment.return_value = NS(
        metadata=meta("demo-api", "dep-uid", labels=labels),
        spec=NS(replicas=2, paused=False, template=NS(metadata=NS(labels=labels)),
                selector=NS(match_labels={"app": "demo-api"}, match_expressions=[])),
        status=NS(observed_generation=1, updated_replicas=2, replicas=2, available_replicas=1))
    policy.list_namespaced_pod_disruption_budget.return_value = NS(
        metadata=NS(_continue=None), items=[
            NS(metadata=meta("demo-api-budget", "pdb-uid"),
               spec=NS(selector=NS(match_labels={"app": "demo-api"}, match_expressions=[]),
                       min_available=1, max_unavailable=None),
               status=NS(observed_generation=1, expected_pods=2, current_healthy=1, desired_healthy=1))])
    core.create_namespaced_pod_eviction.side_effect = lambda *a, **kw: response()
    return KubernetesRemediation(core, apps, policy)


@pytest.fixture
def approved(tmp_path):
    clock = [100]
    store = IncidentStore(tmp_path / "db.sqlite3", clock=lambda: clock[0])
    digest = prepare(store)
    return store, clock, digest, fake_cluster()


def run(store, digest, adapter, execute=False, **overrides):
    scope = dict(SCOPE, **overrides)
    return run_remediation(store, adapter, ID, digest, execute=execute,
                           confirm_uid=UID if execute else None, **scope)


def claim(store, digest, **overrides):
    args = dict(SCOPE, confirm_uid=UID)
    args.update(overrides)
    return store.claim_execution(ID, digest, **args)


def test_default_is_server_dry_run_without_consuming_approval(approved):
    store, _, digest, adapter = approved
    result = run(store, digest, adapter)
    assert result["status"] == "DRY_RUN_ACCEPTED"
    assert result["execution_performed"] is False
    assert store.get(ID)["state"] == "APPROVED"
    assert store.get(ID)["execution"] is None
    args, kwargs = adapter.core.create_namespaced_pod_eviction.call_args
    assert args[:2] == ("demo-api-rs-bad", "default")
    body = args[2]
    assert body.delete_options.preconditions.uid == UID
    assert body.delete_options.preconditions.resource_version == "1"
    assert body.delete_options.dry_run == ["All"] and kwargs["dry_run"] == "All"
    assert body.delete_options.grace_period_seconds is None
    assert adapter.core.create_namespaced_pod_eviction.call_count == 1
    assert store.execution_history(ID)[-1]["event"] == "dry_run_accepted"


def test_live_once_after_server_dry_run_and_fresh_check(approved):
    store, clock, digest, adapter = approved
    result = run(store, digest, adapter, True)
    assert result["status"] == "SUBMITTED"
    assert result["plan"]["deployment_uid"] == "dep-uid"
    assert store.get(ID)["state"] == "EXECUTION_SUBMITTED"
    assert store.get(ID)["analysis_result"]["execution_performed"] is False
    calls = adapter.core.create_namespaced_pod_eviction.call_args_list
    assert len(calls) == 2 and calls[0].kwargs["dry_run"] == "All"
    assert "dry_run" not in calls[1].kwargs and calls[1].args[2].delete_options.dry_run is None
    assert calls[1].args[2].delete_options.preconditions.uid == UID
    assert adapter.core.read_namespaced_pod.call_count == 2
    assert "token_hash" not in result
    reopened = IncidentStore(store.path, clock=lambda: clock[0])
    with pytest.raises(ExecutionDenied):
        run(reopened, digest, adapter, True)
    assert len(adapter.core.create_namespaced_pod_eviction.call_args_list) == 2
    assert reopened.get(ID)["execution"]["status"] == "SUBMITTED"


@pytest.mark.parametrize("condition", [
    "changed_uid", "wrong_service", "not_opted_in", "already_recovered", "wrong_container",
    "terminating_pod", "wrong_owner", "rs_changed", "dep_changed", "single_replica", "rollout",
    "unhealthy_sibling", "extra_pod", "no_pdb", "pdb_unready", "bad_pdb", "truncated_list",
])
def test_live_safeguards_refuse_before_any_eviction(approved, condition):
    store, _, digest, adapter = approved
    pod = adapter.core.read_namespaced_pod.return_value
    dep = adapter.apps.read_namespaced_deployment.return_value
    rs = adapter.apps.read_namespaced_replica_set.return_value
    pod_list = adapter.core.list_namespaced_pod.return_value
    budgets = adapter.policy.list_namespaced_pod_disruption_budget.return_value
    if condition == "changed_uid":
        pod.metadata.uid = "replacement-uid"
    elif condition == "wrong_service":
        adapter.core.read_namespaced_service.return_value.spec.selector = {"app": "different"}
    elif condition == "not_opted_in":
        dep.metadata.labels.pop(OPT_IN)
    elif condition == "already_recovered":
        pod.status.container_statuses[0].state.waiting = None
    elif condition == "wrong_container":
        pod.status.container_statuses[0].name = "sidecar"
    elif condition == "terminating_pod":
        pod.metadata.deletion_timestamp = "now"
    elif condition == "wrong_owner":
        pod.metadata.owner_references = []
    elif condition == "rs_changed":
        rs.metadata.uid = "new-rs"
    elif condition == "dep_changed":
        dep.metadata.uid = "new-dep"
    elif condition == "single_replica":
        dep.spec.replicas = 1
    elif condition == "rollout":
        dep.status.updated_replicas = 1
    elif condition == "unhealthy_sibling":
        pod_list.items[1].status.conditions[0].status = "False"
    elif condition == "extra_pod":
        pod_list.items.append(copy.deepcopy(pod_list.items[1]))
    elif condition == "no_pdb":
        budgets.items = []
    elif condition == "pdb_unready":
        budgets.items[0].status.current_healthy = 0
    elif condition == "bad_pdb":
        budgets.items[0].spec.min_available = 0
    elif condition == "truncated_list":
        pod_list.metadata._continue = "next-page"
    result = run(store, digest, adapter, True)
    assert result["status"] == "BLOCKED"
    assert store.get(ID)["state"] == "EXECUTION_BLOCKED"
    adapter.core.create_namespaced_pod_eviction.assert_not_called()


def test_server_dry_run_refusal_never_dispatches(approved):
    store, _, digest, adapter = approved
    adapter.core.create_namespaced_pod_eviction.side_effect = ApiException(status=429, reason="PDB")
    result = run(store, digest, adapter, True)
    assert result["status"] == "BLOCKED"
    assert adapter.core.create_namespaced_pod_eviction.call_count == 1
    assert adapter.core.create_namespaced_pod_eviction.call_args.kwargs["dry_run"] == "All"


def test_default_dry_run_denial_does_not_claim(approved):
    store, _, digest, adapter = approved
    adapter.core.create_namespaced_pod_eviction.side_effect = ApiException(status=403)
    assert run(store, digest, adapter)["status"] == "DRY_RUN_BLOCKED"
    assert store.get(ID)["state"] == "APPROVED"
    assert store.get(ID)["execution"] is None


def test_changed_baseline_after_dry_run_stops_real_request(approved):
    store, _, digest, adapter = approved
    def changed(*args, **kwargs):
        adapter.apps.read_namespaced_deployment.return_value.metadata.resource_version = "new-version"
        return response()
    adapter.core.create_namespaced_pod_eviction.side_effect = changed
    assert run(store, digest, adapter, True)["status"] == "BLOCKED"
    assert adapter.core.create_namespaced_pod_eviction.call_count == 1


@pytest.mark.parametrize("kind", ["revocation", "expiry"])
def test_approval_rechecked_after_dry_run(approved, kind):
    store, clock, digest, adapter = approved
    def change(*args, **kwargs):
        if kind == "revocation":
            store.revoke_reviewer("reviewer-" + ID, "revoked mid-preflight")
        else:
            clock[0] += 901
        return response()
    adapter.core.create_namespaced_pod_eviction.side_effect = change
    # Expired claim can already have been reconciled; no replay.
    try:
        run(store, digest, adapter, True)
    except ExecutionDenied:
        pass
    assert adapter.core.create_namespaced_pod_eviction.call_count == 1
    assert store.get(ID)["state"] in ("ESCALATED", "APPROVAL_EXPIRED")
    assert store.get(ID)["execution"]["status"] == "BLOCKED"


@pytest.mark.parametrize("status,expected", [(403, "FAILED"), (409, "FAILED"), (429, "FAILED"), (500, "UNKNOWN")])
def test_real_eviction_error_is_terminal_and_not_retried(approved, status, expected):
    store, _, digest, adapter = approved
    adapter.core.create_namespaced_pod_eviction.side_effect = [response(), ApiException(status=status)]
    result = run(store, digest, adapter, True)
    assert result["status"] == expected
    assert store.get(ID)["state"] == "EXECUTION_" + expected
    with pytest.raises(ExecutionDenied):
        run(store, digest, adapter, True)
    assert adapter.core.create_namespaced_pod_eviction.call_count == 2


def test_lost_response_is_unknown_and_holds_workload(approved):
    store, _, digest, adapter = approved
    adapter.core.create_namespaced_pod_eviction.side_effect = [response(), TimeoutError("secret response")]
    assert run(store, digest, adapter, True)["status"] == "UNKNOWN"
    other = snapshot("INC-OTHER", "second-uid")
    other_digest = prepare(store, other)
    with pytest.raises(ExecutionDenied):
        store.claim_execution("INC-OTHER", other_digest, confirm_uid="second-uid", **SCOPE)
    assert "secret response" not in json.dumps(store.execution_history(ID))


def test_concurrent_claim_only_one_wins(approved):
    store, clock, digest, _ = approved
    barrier = Barrier(2)
    def attempt():
        other = IncidentStore(store.path, clock=lambda: clock[0])
        barrier.wait(timeout=10)
        try:
            claim(other, digest)
            return "CLAIMED"
        except ExecutionDenied:
            return "DENIED"
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: attempt(), range(2)))
    assert sorted(results) == ["CLAIMED", "DENIED"]


def test_duplicate_pod_uid_across_incidents_is_blocked_even_after_preflight_failure(approved):
    store, _, digest, _ = approved
    first = claim(store, digest)
    store.finish_execution(first, "BLOCKED", "PreflightDenied")
    other_digest = prepare(store, snapshot("INC-DUP"))
    with pytest.raises(ExecutionDenied):
        store.claim_execution("INC-DUP", other_digest, confirm_uid=UID, **SCOPE)


def test_claim_cannot_arm_without_matching_persisted_dry_run(approved):
    store, _, digest, adapter = approved
    c = claim(store, digest)
    plan = adapter.preflight(c.target)
    with pytest.raises(ExecutionDenied):
        store.arm_execution(c, plan)
    assert store.record_dry_run(c.target, plan=plan, claim=c)
    altered = dict(plan, pod_resource_version="new")
    with pytest.raises(ExecutionDenied):
        store.arm_execution(c, altered)
    store.arm_execution(c, plan)
    assert store.get(ID)["state"] == "EXECUTING"


def test_abandoned_preflight_claim_expires_blocked(approved):
    store, clock, digest, _ = approved
    c = claim(store, digest)
    clock[0] += CLAIM_SECONDS
    reopened = IncidentStore(store.path, clock=lambda: clock[0])
    assert reopened.get(ID)["execution"]["status"] == "BLOCKED"
    with pytest.raises(ExecutionDenied):
        reopened.finish_execution(c, "BLOCKED", "Stale")
    assert reopened.get(ID)["state"] == "EXECUTION_BLOCKED"


def test_abandoned_armed_claim_expires_unknown_and_never_replays(approved):
    store, clock, digest, adapter = approved
    c = claim(store, digest)
    plan = adapter.preflight(c.target)
    assert store.record_dry_run(c.target, plan=plan, claim=c)
    store.arm_execution(c, plan)
    clock[0] += DISPATCH_SECONDS
    reopened = IncidentStore(store.path, clock=lambda: clock[0])
    assert reopened.claim_next_analysis() is None
    assert reopened.get(ID)["state"] == "EXECUTION_UNKNOWN"
    with pytest.raises(ExecutionDenied):
        reopened.finish_execution(c, "SUBMITTED", "LateResponse")
    with pytest.raises(ExecutionDenied):
        claim(reopened, digest)


@pytest.mark.parametrize("condition", ["wrong_scope", "wrong_digest", "wrong_uid", "approval_near_expiry"])
def test_claim_denied_for_invalid_authorization(approved, condition):
    store, clock, digest, _ = approved
    overrides = {}
    if condition == "wrong_scope":
        overrides["service"] = "other"
    elif condition == "wrong_digest":
        digest = "0" * 64
    elif condition == "wrong_uid":
        overrides["confirm_uid"] = "another"
    elif condition == "approval_near_expiry":
        clock[0] += 890
    with pytest.raises(ExecutionDenied):
        claim(store, digest, **overrides)
    assert store.get(ID)["execution"] is None


@pytest.mark.parametrize("restart,approve", [(False, True), (True, False)])
def test_investigation_or_unapproved_incident_is_not_executable(tmp_path, restart, approve):
    store = IncidentStore(tmp_path / "db.sqlite3", clock=lambda: 100)
    digest = prepare(store, restart=restart, approve=approve)
    with pytest.raises(ExecutionDenied):
        claim(store, digest)


def test_rbac_is_namespaced_minimal_and_no_direct_delete():
    root = Path(__file__).resolve().parents[3]
    resources = list(yaml.safe_load_all((root / "k8s" / "remediation-rbac.yaml").read_text()))
    role = next(x for x in resources if x["kind"] == "Role")
    assert all(x["kind"] in ("Role", "RoleBinding", "ServiceAccount") for x in resources)
    mutating = [(rule["resources"], rule["verbs"]) for rule in role["rules"] if "create" in rule["verbs"]]
    assert mutating == [(["pods/eviction"], ["create"])]
    assert all(not set(rule["verbs"]) & {"delete", "update", "patch", "*"} for rule in role["rules"])
    assert all("secrets" not in rule["resources"] and "*" not in rule["resources"] for rule in role["rules"])


def test_v4_migration_preserves_approved_review_and_can_claim(approved):
    store, clock, digest, _ = approved
    previous = store.get(ID)
    with sqlite3.connect(store.path) as conn:
        for table in ("api_audit", "api_login_buckets", "api_sessions", "api_users"):
            conn.execute(f"DROP TABLE {table}")
        conn.execute("DROP INDEX api_incident_scope")
        conn.execute("DROP TABLE recovery_events")
        conn.execute("DROP TABLE recoveries")
        conn.execute("DROP TABLE execution_events")
        conn.execute("DROP TABLE executions")
        conn.execute("DROP TABLE topology_snapshots")
        conn.execute("PRAGMA user_version=4")
    migrated = IncidentStore(store.path, clock=lambda: clock[0])
    assert migrated.get(ID) == previous
    assert claim(migrated, digest).target.pod_uid == UID
    with sqlite3.connect(store.path) as conn:
        assert conn.execute("PRAGMA user_version").fetchone() == (8,)
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []


@pytest.mark.parametrize("condition", ["revoked_after_arm", "lease_expired_after_arm"])
def test_last_dispatch_check_blocks_stale_armed_execution(approved, monkeypatch, condition):
    store, clock, digest, adapter = approved
    original = store.arm_execution
    def arm_and_interrupt(c, plan):
        result = original(c, plan)
        if condition == "revoked_after_arm":
            store.revoke_reviewer("reviewer-" + ID, "revoked just before dispatch")
        else:
            clock[0] += DISPATCH_SECONDS
        return result
    monkeypatch.setattr(store, "arm_execution", arm_and_interrupt)
    result = run(store, digest, adapter, True)
    assert result["status"] == "UNKNOWN"
    assert adapter.core.create_namespaced_pod_eviction.call_count == 1
    assert store.get(ID)["state"] == "EXECUTION_UNKNOWN"


def test_real_kubernetes_client_builds_eviction_subresource_and_dry_run_query(approved):
    from kubernetes import client
    store, _, digest, adapter = approved
    target = store.execution_target(ID, digest, **SCOPE)
    plan = adapter.preflight(target)
    api_client = Mock(spec=client.ApiClient())
    api_client.call_api.return_value = response()
    real_core = client.CoreV1Api(api_client)
    real_adapter = KubernetesRemediation(real_core, adapter.apps, adapter.policy)
    real_adapter.evict(plan, dry_run=True)
    args, kwargs = api_client.call_api.call_args
    assert args[0] == "/api/v1/namespaces/{namespace}/pods/{name}/eviction"
    assert args[1] == "POST"
    assert kwargs["body"].delete_options.preconditions.uid == UID
    assert kwargs["body"].delete_options.dry_run == ["All"]


def test_connect_requires_verified_tls_and_disables_retries(monkeypatch):
    from ai_work.ai_pipeline.fixer import kubernetes_remediation as kr
    def insecure(*args, **kwargs):
        config = kwargs["client_configuration"]
        config.host = "http://not-secure.example"
        config.verify_ssl = False
    monkeypatch.setattr(kr.config, "load_kube_config", insecure)
    with pytest.raises(kr.SafeguardDenied):
        kr.KubernetesRemediation.connect(context="test")
    def secure(*args, **kwargs):
        config = kwargs["client_configuration"]
        config.host = "https://example.invalid"
        config.verify_ssl = True
    monkeypatch.setattr(kr.config, "load_kube_config", secure)
    factory = Mock(return_value=Mock())
    monkeypatch.setattr(kr.client, "ApiClient", factory)
    kr.KubernetesRemediation.connect(context="test")
    cfg = factory.call_args.args[0]
    assert cfg.retries.total == 0 and cfg.retries.redirect == 0
    assert cfg.verify_ssl is True
    with pytest.raises(ValueError):
        kr.KubernetesRemediation.connect()


def test_cli_requires_explicit_live_uid_confirmation(capsys):
    from ai_work.ai_pipeline.execute_remediation import main
    with pytest.raises(SystemExit) as error:
        main([ID, "--digest", "d" * 64, "--namespace", "default", "--service", "demo-api",
              "--context", "local-test", "--execute"])
    assert error.value.code == 2
    assert "--confirm-pod-uid" in capsys.readouterr().err
