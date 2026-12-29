"""Offline recovery lifecycle, read-only API/PromQL and fail-closed regression tests."""
import copy
import datetime
import json
import sqlite3
import subprocess
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from threading import Barrier
from unittest.mock import Mock

import pytest
import yaml
from kubernetes.client.exceptions import ApiException

from ai_work.ai_pipeline.execution_store import ExecutionDenied, DISPATCH_SECONDS
from ai_work.ai_pipeline.fixer.kubernetes_remediation import SafeguardDenied
from ai_work.ai_pipeline.incident_store import IncidentStore
from ai_work.ai_pipeline.recovery_probe import KubernetesRecovery, PrometheusRecovery, observe
from ai_work.ai_pipeline.recovery_store import RECOVERY_SECONDS, CHECK_SECONDS, LEASE_SECONDS
from ai_work.ai_pipeline.recovery_worker import RecoveryWorker, run_recovery_task
from ai_work.ai_pipeline.tests.test_controlled_execution import (
    approved, ID, UID, SCOPE, claim, prepare, run, snapshot, response,
)
from types import SimpleNamespace as NS

CLUSTER = SCOPE["cluster"]


@pytest.fixture
def submitted(approved):
    store, clock, digest, adapter = approved
    assert run(store, digest, adapter, True)["status"] == "SUBMITTED"
    return store, clock, digest, adapter


def healthy(claim, now):
    pods = [{"name": "demo-api-rs-good", "uid": "healthy-uid", "created_at": 50, "restarts": {"app": 0}},
            {"name": "demo-api-rs-new", "uid": "replacement-uid", "created_at": claim.dispatch_at + 1,
             "restarts": {"app": 0}}]
    return {"pods": pods, "observed_at": now, "evaluated_at": now,
            "prometheus": [{"pod": p["name"], "sample_at": now - 2, "requests": 10, "successful": 10} for p in pods]}


def complete(store, clock):
    clock[0] = 170
    for i in range(3):
        c = store.claim_next_recovery(cluster=CLUSTER)
        assert c is not None
        result = store.finish_recovery(c, observation=healthy(c, clock[0]))
        assert result == ("VERIFIED" if i == 2 else "PENDING")
        if i != 2:
            clock[0] += CHECK_SECONDS


def test_submitted_schedules_persistent_monitor_and_releases_only_workload_hold(submitted):
    store, clock, digest, adapter = submitted
    before = store.get(ID)
    assert before["recovery"]["status"] == "PENDING"
    assert before["recovery"]["deadline"] == 100 + RECOVERY_SECONDS
    assert before["execution"]["released_at"] is None
    other_digest = prepare(store, snapshot("INC-NEXT", "new-failure-uid"))
    with pytest.raises(ExecutionDenied):
        store.claim_execution("INC-NEXT", other_digest, confirm_uid="new-failure-uid", **SCOPE)
    complete(store, clock)
    reopened = IncidentStore(store.path, clock=lambda: clock[0])
    after = reopened.get(ID)
    assert after["state"] == "RESOLVED"
    assert after["execution"]["status"] == "SUBMITTED"
    assert after["execution"]["released_at"] == clock[0]
    assert after["recovery"]["healthy_streak"] == 3
    assert after["review"] == before["review"] and after["analysis_result"] == before["analysis_result"]
    assert after["incident"]["status"] == "OPEN"  # immutable original snapshot
    assert len([x for x in reopened.recovery_history(ID) if x["event"] == "observed"]) == 3
    assert reopened.history(ID)[-1]["to_state"] == "RESOLVED"
    assert reopened.list(state="RESOLVED")[0]["recovery_status"] == "VERIFIED"
    with pytest.raises(ExecutionDenied):
        claim(reopened, digest)
    duplicate = prepare(reopened, snapshot("INC-DUP"))
    with pytest.raises(ExecutionDenied):
        reopened.claim_execution("INC-DUP", duplicate, confirm_uid=UID, **SCOPE)
    assert reopened.claim_execution("INC-NEXT", other_digest, confirm_uid="new-failure-uid", **SCOPE)
    assert adapter.core.create_namespaced_pod_eviction.call_count == 2


def test_unknown_dispatch_is_verified_without_rewriting_unknown_outcome(approved):
    store, clock, digest, adapter = approved
    adapter.core.create_namespaced_pod_eviction.side_effect = [response(), TimeoutError()]
    assert run(store, digest, adapter, True)["status"] == "UNKNOWN"
    complete(store, clock)
    record = store.get(ID)
    assert record["state"] == "RESOLVED" and record["execution"]["status"] == "UNKNOWN"
    assert record["execution"]["released_at"] is not None
    assert adapter.core.create_namespaced_pod_eviction.call_count == 2


def test_abandoned_dispatch_schedules_recovery_without_replay(approved):
    store, clock, digest, adapter = approved
    c = claim(store, digest)
    plan = adapter.preflight(c.target)
    store.record_dry_run(c.target, plan=plan, claim=c)
    store.arm_execution(c, plan)
    clock[0] += DISPATCH_SECONDS
    reopened = IncidentStore(store.path, clock=lambda: clock[0])
    assert reopened.get(ID)["execution"]["status"] == "UNKNOWN"
    assert reopened.get(ID)["recovery"]["deadline"] == 100 + RECOVERY_SECONDS
    assert reopened.claim_next_recovery(cluster=CLUSTER)
    adapter.core.create_namespaced_pod_eviction.assert_not_called()


@pytest.mark.parametrize("mode", ["preview", "blocked", "failed"])
def test_no_recovery_for_non_submitted_execution(approved, mode):
    store, _, digest, adapter = approved
    if mode == "preview":
        assert run(store, digest, adapter)["status"] == "DRY_RUN_ACCEPTED"
    else:
        adapter.core.create_namespaced_pod_eviction.side_effect = ([ApiException(status=429)] if mode == "blocked"
                                                                 else [response(), ApiException(status=429)])
        assert run(store, digest, adapter, True)["status"] == mode.upper()
    assert store.get(ID)["recovery"] is None


def test_timeout_escalates_and_preserves_hold_after_restart(submitted):
    store, clock, _, _ = submitted
    c = store.claim_next_recovery(cluster=CLUSTER)
    clock[0] = c.dispatch_at + RECOVERY_SECONDS
    reopened = IncidentStore(store.path, clock=lambda: clock[0])
    assert reopened.claim_next_recovery(cluster=CLUSTER) is None
    record = reopened.get(ID)
    assert record["state"] == "RECOVERY_ESCALATED"
    assert record["recovery"]["status"] == "ESCALATED" and record["execution"]["released_at"] is None
    assert reopened.finish_recovery(c, observation=healthy(c, clock[0])) == "STALE"
    assert reopened.recovery_history(ID)[-1]["event"] == "escalated"
    digest = prepare(reopened, snapshot("INC-NEXT", "new-failure-uid"))
    with pytest.raises(ExecutionDenied):
        reopened.claim_execution("INC-NEXT", digest, confirm_uid="new-failure-uid", **SCOPE)


def test_lease_reclaim_resets_streak_and_rejects_old_worker(submitted):
    store, clock, _, _ = submitted
    clock[0] = 170
    c1 = store.claim_next_recovery(cluster=CLUSTER)
    store.finish_recovery(c1, observation=healthy(c1, clock[0]))
    clock[0] += CHECK_SECONDS
    c2 = store.claim_next_recovery(cluster=CLUSTER)
    clock[0] += LEASE_SECONDS
    reopened = IncidentStore(store.path, clock=lambda: clock[0])
    c3 = reopened.claim_next_recovery(cluster=CLUSTER)
    assert c2.token != c3.token
    assert reopened.finish_recovery(c2, observation=healthy(c2, clock[0])) == "STALE"
    assert reopened.finish_recovery(c3, observation=healthy(c3, clock[0])) == "PENDING"
    assert reopened.get(ID)["recovery"]["healthy_streak"] == 1


def test_concurrent_recovery_claim_one_winner_and_context_bound(submitted):
    store, clock, _, _ = submitted
    assert store.claim_next_recovery(cluster="wrong") is None
    barrier = Barrier(2)
    def attempt():
        other = IncidentStore(store.path, clock=lambda: clock[0])
        barrier.wait(timeout=5)
        return other.claim_next_recovery(cluster=CLUSTER)
    with ThreadPoolExecutor(max_workers=2) as pool:
        a,b = pool.map(lambda _: attempt(), range(2))
    assert sum(x is not None for x in (a,b)) == 1


def test_stale_claim_cannot_forge_plan_or_token(submitted):
    store, clock, _, _ = submitted
    clock[0] = 170
    c = store.claim_next_recovery(cluster=CLUSTER)
    for forged in (replace(c, token="forged"), replace(c, plan=dict(c.plan, service="other")),
                   replace(c, cluster="another"), replace(c, dispatch_at=0)):
        assert store.finish_recovery(forged, observation=healthy(c, clock[0])) == "STALE"
    assert store.finish_recovery(c, observation=healthy(c, clock[0])) == "PENDING"


@pytest.mark.parametrize("bad", ["old_uid", "old_name", "lost_sibling", "duplicate", "nonfresh_replacement",
                                 "replacement_restart", "missing_metric", "old_sample", "future_sample",
                                 "zero_traffic", "low_success", "nan", "wrong_pod", "before_claim", "future_observation", "traffic_window_before_creation", "future_evaluation"])
def test_invalid_evidence_never_releases_hold(submitted, bad):
    store, clock, _, _ = submitted
    clock[0] = 170
    c = store.claim_next_recovery(cluster=CLUSTER)
    obs = healthy(c, clock[0])
    if bad == "old_uid": obs["pods"][1]["uid"] = UID
    elif bad == "old_name": obs["pods"][1]["name"] = c.plan["pod_name"]
    elif bad == "lost_sibling": obs["pods"][0]["uid"] = "lost"
    elif bad == "duplicate": obs["pods"][1]["uid"] = obs["pods"][0]["uid"]
    elif bad == "nonfresh_replacement": obs["pods"][1]["created_at"] = 99
    elif bad == "replacement_restart": obs["pods"][1]["restarts"]["app"] = 1
    elif bad == "missing_metric": obs["prometheus"].pop()
    elif bad == "old_sample": obs["prometheus"][0]["sample_at"] = 120
    elif bad == "future_sample": obs["prometheus"][0]["sample_at"] = 171
    elif bad == "zero_traffic": obs["prometheus"][0]["requests"] = 0
    elif bad == "low_success": obs["prometheus"][0]["successful"] = 5
    elif bad == "nan": obs["prometheus"][0]["successful"] = float("nan")
    elif bad == "wrong_pod": obs["prometheus"][0]["pod"] = "wrong"
    elif bad == "before_claim": obs["observed_at"] = 169
    elif bad == "future_observation": obs["observed_at"] = 171
    elif bad == "traffic_window_before_creation": obs["pods"][1]["created_at"] = 160
    elif bad == "future_evaluation": obs["evaluated_at"] = 171
    assert store.finish_recovery(c, observation=obs) == "PENDING"
    r = store.get(ID)
    assert r["recovery"]["healthy_streak"] == 0 and r["execution"]["released_at"] is None
    assert r["recovery"]["last_code"] == "ObservationInvalid"


@pytest.mark.parametrize("condition", ["failed_check", "reused_samples", "changed_restarts", "gap"])
def test_streak_cannot_accumulate_nonconsecutive_health(submitted, condition):
    store, clock, _, _ = submitted
    clock[0] = 170
    c = store.claim_next_recovery(cluster=CLUSTER)
    obs = healthy(c, clock[0])
    store.finish_recovery(c, observation=obs)
    clock[0] += 100 if condition == "gap" else CHECK_SECONDS
    c = store.claim_next_recovery(cluster=CLUSTER)
    second = healthy(c, clock[0])
    if condition == "failed_check":
        store.finish_recovery(c, code="TargetDown")
    else:
        if condition == "reused_samples": second["prometheus"] = obs["prometheus"]
        elif condition == "changed_restarts": second["pods"][0]["restarts"]["app"] = 1
        store.finish_recovery(c, observation=second)
    assert store.get(ID)["recovery"]["healthy_streak"] <= 1


def recovered_adapter(adapter):
    core, apps = adapter.core, adapter.apps
    core.read_namespaced_pod.side_effect = ApiException(status=404)
    dep = apps.read_namespaced_deployment.return_value
    dep.status.available_replicas = 2
    rs = apps.read_namespaced_replica_set.return_value
    rs.status.ready_replicas = 2
    sibling = copy.deepcopy(core.list_namespaced_pod.return_value.items[1])
    replacement = copy.deepcopy(sibling)
    replacement.metadata.name = "demo-api-rs-new"
    replacement.metadata.uid = "replacement-uid"
    for pod, created in ((sibling, 50), (replacement, 101)):
        pod.metadata.creation_timestamp = datetime.datetime.fromtimestamp(created, datetime.timezone.utc)
        pod.status.container_statuses[0].state.running = NS()
    core.list_namespaced_pod.return_value.items = [replacement, sibling]
    return KubernetesRecovery(core, apps)


def test_kubernetes_and_prometheus_joint_observation(submitted):
    store, clock, _, adapter = submitted
    c = store.claim_next_recovery(cluster=CLUSTER)
    clock[0] = 170
    k8s = recovered_adapter(adapter)
    prom = Mock()
    expected = healthy(c, clock[0])
    prom.inspect.return_value = expected["prometheus"]
    assert observe(c.plan, c.dispatch_at, c.claimed_at, k8s, prom, clock=lambda: clock[0]) == expected
    assert adapter.core.create_namespaced_pod_eviction.call_count == 2  # only initial remediation


@pytest.mark.parametrize("condition", ["old_exists", "old_forbidden", "selector", "service_uid", "generation",
                                      "unready", "new_uid_wrong", "old_replacement", "rs_uid", "not_running",
                                      "list_partial", "sibling_lost", "restart", "extra", "changed_owner"])
def test_kubernetes_recovery_fails_closed(submitted, condition):
    store, _, _, adapter = submitted
    c = store.claim_next_recovery(cluster=CLUSTER)
    k8s = recovered_adapter(adapter)
    core, apps = k8s.core, k8s.apps
    pods = core.list_namespaced_pod.return_value.items
    if condition == "old_exists": core.read_namespaced_pod.side_effect = None
    elif condition == "old_forbidden": core.read_namespaced_pod.side_effect = ApiException(status=403)
    elif condition == "selector": core.read_namespaced_service.return_value.spec.selector = {"app": "wrong"}
    elif condition == "service_uid": core.read_namespaced_service.return_value.metadata.uid = "wrong"
    elif condition == "generation": apps.read_namespaced_deployment.return_value.metadata.generation += 1
    elif condition == "unready": pods[0].status.conditions[0].status = "False"
    elif condition == "new_uid_wrong": pods[0].metadata.uid = UID
    elif condition == "old_replacement": pods[0].metadata.creation_timestamp = datetime.datetime.fromtimestamp(99, datetime.timezone.utc)
    elif condition == "rs_uid": apps.read_namespaced_replica_set.return_value.metadata.uid = "wrong"
    elif condition == "not_running": pods[0].status.container_statuses[0].state.running = None
    elif condition == "list_partial": core.list_namespaced_pod.return_value.metadata._continue = "page"
    elif condition == "sibling_lost": pods[1].metadata.uid = "lost"
    elif condition == "restart": pods[0].status.container_statuses[0].restart_count = 1
    elif condition == "extra": pods.append(copy.deepcopy(pods[0]))
    elif condition == "changed_owner": pods[0].metadata.owner_references[0].uid = "different"
    with pytest.raises((SafeguardDenied, ApiException)):
        k8s.inspect(c.plan, c.dispatch_at)


def test_bracketed_reads_reject_midcheck_change(submitted):
    store, clock, _, _ = submitted
    clock[0] = 170
    c = store.claim_next_recovery(cluster=CLUSTER)
    obs = healthy(c, clock[0])
    altered = copy.deepcopy(obs["pods"])
    altered[0]["restarts"]["app"] = 1
    k8s, prom = Mock(), Mock()
    k8s.inspect.side_effect = [obs["pods"], altered]
    prom.inspect.return_value = obs["prometheus"]
    with pytest.raises(SafeguardDenied, match="WorkloadChanged"):
        observe(c.plan, c.dispatch_at, c.claimed_at, k8s, prom, clock=lambda:clock[0])


def prom_response(vector, status=200, **extra):
    value = Mock()
    value.status_code = status
    payload = {"status": "success", "data": {"resultType": "vector", "result": vector}, **extra}
    value.iter_content.return_value = [json.dumps(payload).encode()]
    ctx = Mock()
    ctx.__enter__ = Mock(return_value=value)
    ctx.__exit__ = Mock(return_value=False)
    return ctx


def prom_vectors(pods, ts):
    vectors = []
    for index, value in enumerate(["1", str(ts-2), "12", "11", str(ts-2), str(ts-2)]):
        vec = []
        for p in pods:
            metric = {"namespace": "default", "service": "demo-api", "pod": p["name"]}
            if index < 2: metric.update(job="demo-api", instance=p["name"] + ":5000")
            vec.append({"metric": metric, "value": [ts, value]})
        vectors.append(vec)
    return vectors


def test_prometheus_queries_fresh_scoped_up_traffic_and_source_timestamps(submitted):
    store, clock, _, _ = submitted
    clock[0] = 170
    c = store.claim_next_recovery(cluster=CLUSTER)
    pods = healthy(c, clock[0])["pods"]
    session = Mock()
    session.get.side_effect = [prom_response(v) for v in prom_vectors(pods, clock[0])]
    prom = PrometheusRecovery("http://localhost:9090", session=session)
    result = prom.inspect(c.plan, pods, c.dispatch_at, clock[0])
    assert all(x["requests"] == 12 and x["successful"] == 11 and x["sample_at"] == 168 for x in result)
    calls = session.get.call_args_list
    assert len(calls) == 6
    for call in calls:
        assert call.kwargs["allow_redirects"] is False and call.kwargs["params"]["time"] == 170
        assert 'namespace="default",service="demo-api",job="demo-api"' in call.kwargs["params"]["query"]
    assert "increase(" in calls[2].kwargs["params"]["query"] and "[60s]" in calls[2].kwargs["params"]["query"]


@pytest.mark.parametrize("condition", ["down", "stale", "missing", "duplicate", "wrong_scope", "wrong_job",
                                      "wrong_eval", "nan", "zero", "ratio", "warnings", "redirect", "old_counter"])
def test_prometheus_untrustworthy_data_denied(submitted, condition):
    store, clock, _, _ = submitted
    clock[0] = 170
    c = store.claim_next_recovery(cluster=CLUSTER)
    pods = healthy(c, clock[0])["pods"]
    vectors = prom_vectors(pods, clock[0])
    if condition == "down": vectors[0][0]["value"][1] = "0"
    elif condition == "stale": vectors[1][0]["value"][1] = "120"
    elif condition == "missing": vectors[0].pop()
    elif condition == "duplicate": vectors[0][1] = vectors[0][0]
    elif condition == "wrong_scope": vectors[0][0]["metric"]["namespace"] = "wrong"
    elif condition == "wrong_job": vectors[0][0]["metric"]["job"] = "wrong"
    elif condition == "wrong_eval": vectors[0][0]["value"][0] = 169
    elif condition == "nan": vectors[2][0]["value"][1] = "NaN"
    elif condition == "zero": vectors[2][0]["value"][1] = "0"
    elif condition == "ratio": vectors[3][0]["value"][1] = "1"
    elif condition == "old_counter": vectors[4][0]["value"][1] = "125"
    replies = [prom_response(v) for v in vectors]
    if condition == "warnings": replies[0] = prom_response(vectors[0], warnings=["partial"])
    elif condition == "redirect": replies[0] = prom_response(vectors[0], status=302)
    session = Mock()
    session.get.side_effect = replies
    with pytest.raises(SafeguardDenied):
        PrometheusRecovery("http://localhost:9090", session=session).inspect(c.plan, pods, c.dispatch_at, clock[0])


@pytest.mark.parametrize("url", ["http://remote.example", "ftp://localhost", "https://user:pass@example.com", "https://example.com/?secret=1"])
def test_prometheus_endpoint_rejects_unsafe_config(url):
    with pytest.raises(ValueError):
        PrometheusRecovery(url)


def test_worker_retries_after_timeout_and_resumes_with_healthy_observations(submitted):
    store, clock, _, _ = submitted
    clock[0] = 170
    task = Mock(side_effect=subprocess.TimeoutExpired("task", 75))
    worker = RecoveryWorker(store, context=CLUSTER, processor=task)
    assert worker.run_once() == "PENDING"
    assert store.get(ID)["recovery"]["last_code"] == "RecoveryTaskTimeout"
    assert worker.run_once() is None
    clock[0] += CHECK_SECONDS
    resumed = RecoveryWorker(IncidentStore(store.path, clock=lambda: clock[0]), context=CLUSTER,
                             processor=lambda c, **kw: {"observation": healthy(c, clock[0])})
    for i in range(3):
        assert resumed.run_once() == ("VERIFIED" if i == 2 else "PENDING")
        clock[0] += CHECK_SECONDS


def test_recovery_rbac_has_no_mutations():
    resources = list(yaml.safe_load_all((Path(__file__).resolve().parents[3] / "k8s/recovery-rbac.yaml").read_text()))
    role = next(r for r in resources if r["kind"] == "Role")
    assert all(set(x["verbs"]) <= {"get","list"} for x in role["rules"])
    assert all(not set(x["resources"]) & {"pods/eviction","secrets","*"} for x in role["rules"])
    assert resources[0]["automountServiceAccountToken"] is False


def test_schema_v5_upgrade_preserves_execution_approval_and_deadline(submitted):
    store, clock, _, _ = submitted
    prior = store.get(ID)
    with sqlite3.connect(store.path) as conn:
        for table in ("api_audit", "api_login_buckets", "api_sessions", "api_users"):
            conn.execute(f"DROP TABLE {table}")
        conn.execute("DROP INDEX api_incident_scope")
        conn.execute("DROP TABLE recovery_events")
        conn.execute("DROP TABLE recoveries")
        conn.execute("DROP INDEX one_workload_execution")
        conn.execute("ALTER TABLE executions DROP COLUMN released_at")
        conn.execute("CREATE UNIQUE INDEX one_workload_execution ON executions(namespace,service) WHERE status IN ('CLAIMED','DISPATCHING','SUBMITTED','UNKNOWN')")
        conn.execute("DROP TABLE topology_snapshots")
        conn.execute("PRAGMA user_version=5")
    clock[0] = 150
    upgraded = IncidentStore(store.path, clock=lambda: clock[0])
    record = upgraded.get(ID)
    assert record["review"] == prior["review"] and record["execution"] == prior["execution"]
    assert record["recovery"]["deadline"] == 100 + RECOVERY_SECONDS
    with sqlite3.connect(store.path) as conn:
        assert conn.execute("PRAGMA user_version").fetchone() == (8,)
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []


def test_recovery_probe_waits_for_entire_post_replacement_traffic_window(submitted):
    store, clock, _, _ = submitted
    clock[0] = 170
    c = store.claim_next_recovery(cluster=CLUSTER)
    pods = healthy(c, clock[0])["pods"]
    pods[1]["created_at"] = 150
    session = Mock()
    with pytest.raises(SafeguardDenied, match="WaitingForPostDispatchTraffic"):
        PrometheusRecovery("http://localhost:9090", session=session).inspect(c.plan, pods, c.dispatch_at, clock[0])
    session.get.assert_not_called()


def test_task_passes_only_observation_input_to_bounded_child(submitted, monkeypatch):
    store, _, _, _ = submitted
    c = store.claim_next_recovery(cluster=CLUSTER)
    mocked = Mock(return_value=NS(returncode=0, stdout='{"code":"PodNotReady"}'))
    monkeypatch.setattr(subprocess, "run", mocked)
    result = run_recovery_task(c, context=CLUSTER, in_cluster=False, prom_url="http://localhost:9090", timeout=25)
    assert result == {"code": "PodNotReady"}
    kw = mocked.call_args.kwargs
    assert kw["timeout"] == 25 and c.token not in kw["input"]
    assert json.loads(kw["input"])["plan"] == c.plan


def test_recovery_worker_cli_once_without_due_work(tmp_path):
    import sys
    db = tmp_path / "empty.db"
    result = subprocess.run([sys.executable, "-m", "ai_work.ai_pipeline.recovery_worker",
                             "--db", str(db), "--context", CLUSTER, "--once"],
                            capture_output=True, timeout=15)
    assert result.returncode == 0
    assert IncidentStore(db).list() == []


def test_recovery_timeout_reconciles_even_without_worker(submitted):
    store, clock, _, _ = submitted
    clock[0] = 100 + RECOVERY_SECONDS
    assert store.list(state="RECOVERY_ESCALATED")[0]["incident_id"] == ID
    assert store.get(ID)["execution"]["released_at"] is None
    assert store.expire_recoveries() == 0
