import json
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from observability.watcher import rules
from observability.watcher.collectors import k8s, prom
from observability.watcher.incident import create_incident, next_incident_id, write_incident
from observability.watcher.main import Watcher
from observability.watcher.settings import Settings, Target


def pod(uid, *, container="app", waiting=None, oom=False, restart=0, last_oom=None, current_oom=None):
    return SimpleNamespace(
        metadata=SimpleNamespace(uid=uid, name=f"pod-{uid}"),
        status={"uid": uid, "name": f"pod-{uid}", "phase": "Running", "containers": [{
            "name": container, "restart_count": restart, "waiting_reason": waiting,
            "last_terminated_reason": "OOMKilled" if oom or last_oom else None,
            "last_terminated_at": last_oom,
            "terminated_reason": "OOMKilled" if current_oom else None,
            "terminated_at": current_oom,
        }]},
    )


class FakeKube:
    def __init__(self, workloads):
        self.workloads = workloads

    def get_pods(self, namespace, service):
        value = self.workloads[(namespace, service)]
        if isinstance(value, Exception):
            raise value
        return value

    def pod_status(self, pod):
        return pod.status

    def get_events(self, namespace, pod_name, *, uid):
        return [{"reason": "BackOff", "message": f"event for {uid}"}]

    def get_logs(self, namespace, pod_name, *, container, prefer_previous):
        return [f"log for {container}"]


def read_incidents(path):
    return [json.loads(file.read_text()) for file in path.glob("INC-*.json")]


def make_watcher(tmp_path, workloads, monkeypatch):
    monkeypatch.setattr(rules.prom, "query", lambda q: None)
    targets = tuple(Target(*key) for key in workloads)
    return Watcher(Settings(targets, tmp_path), collector=FakeKube(workloads), clock=lambda: 0)


def test_second_replica_and_multiple_namespaces(tmp_path, monkeypatch):
    workloads = {
        ("default", "demo-api"): [pod("healthy"), pod("bad", waiting="CrashLoopBackOff")],
        ("testing", "demo-api"): [pod("other", waiting="CrashLoopBackOff")],
        ("testing", "worker"): [pod("worker", oom=True)],
    }
    watcher = make_watcher(tmp_path, workloads, monkeypatch)
    assert watcher.run_once() == 3
    incidents = read_incidents(tmp_path)
    assert {(i["namespace"], i["service"], i["evidence"]["pod_status"]["uid"]) for i in incidents} == {
        ("default", "demo-api", "bad"), ("testing", "demo-api", "other"),
        ("testing", "worker", "worker"),
    }
    assert watcher.run_once() == 0


def test_different_containers_in_same_pod(tmp_path, monkeypatch):
    p = pod("same", container="app", waiting="CrashLoopBackOff")
    p.status["containers"] += pod("same", container="sidecar", waiting="CrashLoopBackOff").status["containers"]
    watcher = make_watcher(tmp_path, {("default", "demo-api"): [p]}, monkeypatch)
    assert watcher.run_once() == 2
    assert {i["evidence"]["affected_container"] for i in read_incidents(tmp_path)} == {"app", "sidecar"}


def test_crash_reappears_after_healthy_poll(tmp_path, monkeypatch):
    key = ("default", "demo-api")
    workloads = {key: [pod("a", waiting="CrashLoopBackOff")]}
    watcher = make_watcher(tmp_path, workloads, monkeypatch)
    assert watcher.run_once() == 1
    workloads[key] = [pod("a")]
    assert watcher.run_once() == 0
    workloads[key] = [pod("a", waiting="CrashLoopBackOff")]
    assert watcher.run_once() == 1


def test_oom_is_one_incident_per_termination_even_after_cooldown(tmp_path, monkeypatch):
    key = ("default", "demo-api")
    workloads = {key: [pod("a", current_oom="2026-12-28T10:00:00Z")]}
    watcher = make_watcher(tmp_path, workloads, monkeypatch)
    assert watcher.run_once() == 1
    workloads[key] = [pod("a", restart=1, last_oom="2026-12-28T10:00:00Z")]
    watcher.clock = lambda: 9999
    assert watcher.run_once() == 0
    workloads[key] = [pod("a", restart=2, last_oom="2026-12-28T11:00:00Z")]
    assert watcher.run_once() == 1


def test_new_pod_uid_does_not_inherit_old_dedup_state(tmp_path, monkeypatch):
    key = ("default", "demo-api")
    workloads = {key: [pod("old", waiting="CrashLoopBackOff")]}
    watcher = make_watcher(tmp_path, workloads, monkeypatch)
    assert watcher.run_once() == 1
    workloads[key] = [pod("new", waiting="CrashLoopBackOff")]
    assert watcher.run_once() == 1
    assert watcher.store.signal_count() == 1


def test_collector_failure_does_not_hide_other_service(tmp_path, monkeypatch):
    workloads = {("default", "broken"): RuntimeError("offline"),
                 ("default", "worker"): [pod("a", waiting="CrashLoopBackOff")]}
    watcher = make_watcher(tmp_path, workloads, monkeypatch)
    assert watcher.run_once() == 1
    assert read_incidents(tmp_path)[0]["service"] == "worker"


def test_missing_logs_and_events_still_publish_incident(tmp_path, monkeypatch):
    watcher = make_watcher(tmp_path, {("default", "demo-api"): [pod("a", oom=True)]}, monkeypatch)
    watcher.collector.get_logs = Mock(side_effect=RuntimeError("log unavailable"))
    watcher.collector.get_events = Mock(side_effect=RuntimeError("events unavailable"))
    assert watcher.run_once() == 1
    evidence = read_incidents(tmp_path)[0]["evidence"]
    assert evidence["logs"] == []
    assert evidence["kubernetes_events"] == []
    assert set(evidence["collection_errors"]) == {"events:RuntimeError", "logs:RuntimeError"}


def test_failed_incident_write_retries_on_next_poll(tmp_path, monkeypatch):
    watcher = make_watcher(tmp_path, {("default", "demo-api"): [pod("a", waiting="CrashLoopBackOff")]}, monkeypatch)
    original = watcher._publish
    watcher._publish = Mock(side_effect=OSError("disk full"))
    assert watcher.run_once() == 0
    watcher._publish = original
    assert watcher.run_once() == 1


def test_prometheus_outage_does_not_prevent_pod_detection(tmp_path, monkeypatch):
    watcher = make_watcher(tmp_path, {("default", "demo-api"): [pod("a", oom=True)]}, monkeypatch)
    monkeypatch.setattr(rules.prom, "query", Mock(side_effect=RuntimeError("offline")))
    assert watcher.run_once() == 1


def test_http_error_ratio_and_queries_are_workload_scoped(monkeypatch):
    query = Mock(side_effect=[20.0, 100.0])
    monkeypatch.setattr(rules.prom, "query", query)
    severity, metrics = rules.check_5xx("testing", "worker")
    assert severity == "HIGH"
    assert metrics["http_5xx_ratio"] == 0.2
    assert all('namespace="testing",service="worker"' in args[0]
               for args, kwargs in query.call_args_list)


def test_high_volume_low_error_ratio_does_not_alert(monkeypatch):
    monkeypatch.setattr(rules.prom, "query", Mock(side_effect=[20.0, 100000.0]))
    assert rules.check_5xx()[0] is None


@pytest.mark.parametrize("values", [(None, 100), (3, None), (float("nan"), 100), (20, 10), (-1, 100)])
def test_invalid_or_missing_metrics_are_unknown(monkeypatch, values):
    monkeypatch.setattr(rules.prom, "query", Mock(side_effect=values))
    severity, metrics = rules.check_5xx()
    assert severity is None
    assert metrics["telemetry_available"] is False
    assert metrics["http_5xx_ratio"] is None


def test_http_incident_is_per_service_not_per_pod(tmp_path, monkeypatch):
    workloads = {("default", "demo-api"): [pod("a"), pod("b")], ("default", "worker"): [pod("c")]}
    watcher = make_watcher(tmp_path, workloads, monkeypatch)
    monkeypatch.setattr(rules.prom, "query", lambda q: (
        100 if 'status=~' not in q else (20 if 'service="demo-api"' in q else 0)
    ))
    assert watcher.run_once() == 1
    incident = read_incidents(tmp_path)[0]
    assert incident["service"] == "demo-api"
    assert incident["evidence"]["pod_status"]["observed_pod_count"] == 2
    assert len(incident["evidence"]["logs"]) == 2
    assert watcher.run_once() == 0


def test_unknown_http_state_does_not_clear_cooldown(tmp_path, monkeypatch):
    watcher = make_watcher(tmp_path, {("default", "demo-api"): [pod("a")]}, monkeypatch)
    query = Mock(side_effect=[10, 50, None, None, 10, 50, 0, 50, 10, 50])
    monkeypatch.setattr(rules.prom, "query", query)
    assert [watcher.run_once() for _ in range(5)] == [1, 0, 0, 0, 1]


def test_settings_default_and_multi_target(tmp_path):
    assert Settings.from_env({}).targets == (Target("default", "demo-api"),)
    env = {"WATCH_TARGETS": '[{"namespace":"default","service":"demo-api"},{"namespace":"test","service":"worker"}]',
           "INCIDENT_DIR": str(tmp_path), "ERRORS_5XX_RATIO": "0.05"}
    assert Settings.from_env(env).targets == (Target("default", "demo-api"), Target("test", "worker"))
    assert Settings.from_env(env).error_ratio == 0.05


@pytest.mark.parametrize("env", [
    {"WATCH_TARGETS": "[]"}, {"WATCH_TARGETS": "{}"},
    {"WATCH_TARGETS": '[{"namespace":"default","service":"bad\"}" }]' },
    {"WATCH_TARGETS": '[{"namespace":"default","service":"app"},{"namespace":"default","service":"app"}]'},
    {"INTERVAL": "0"}, {"ERRORS_5XX_RATIO": "NaN"}, {"ERRORS_5XX_RATIO": "2"},
])
def test_invalid_settings_fail_closed(env):
    with pytest.raises(ValueError):
        Settings.from_env(env)


def test_unique_ids_and_atomic_file_publication(tmp_path):
    out = tmp_path / "nested" / "incidents"
    evidence = {"pod_status": {}, "kubernetes_events": [], "metrics": {}, "logs": []}
    first = create_incident(next_incident_id(), "demo-api", "default", "OOMKilled", "HIGH", evidence)
    path = write_incident(out, first)
    assert json.loads(path.read_text()) == first
    path.unlink()
    second = create_incident(next_incident_id(), "demo-api", "default", "OOMKilled", "HIGH", evidence)
    assert first["incident_id"] != second["incident_id"]
    write_incident(out, second)
    with pytest.raises(FileExistsError):
        write_incident(out, second)
    assert not list(out.glob("*.tmp"))


def test_import_and_status_parsing_do_not_require_cluster(monkeypatch):
    monkeypatch.setattr(k8s.config, "load_incluster_config", Mock(side_effect=AssertionError("network access")))
    fake = SimpleNamespace(metadata=SimpleNamespace(name="p", uid="u"),
                           status=SimpleNamespace(phase="Pending", init_container_statuses=None,
                                                  container_statuses=None))
    assert k8s.pod_status(fake)["containers"] == []


def test_kubernetes_collector_includes_all_statuses_and_termination_time():
    from datetime import datetime, timezone
    terminal = SimpleNamespace(reason="OOMKilled", finished_at=datetime(2026, 12, 28, tzinfo=timezone.utc), exit_code=137)
    cs = SimpleNamespace(name="init", ready=False, restart_count=0,
                         state=SimpleNamespace(waiting=None, terminated=terminal), last_state=None)
    fake = SimpleNamespace(metadata=SimpleNamespace(name="p", uid="u"),
                           status=SimpleNamespace(phase="Pending", init_container_statuses=[cs], container_statuses=[]))
    status = k8s.pod_status(fake)
    assert status["containers"][0]["terminated_reason"] == "OOMKilled"
    assert rules.check_oom(status) == "HIGH"


def test_prometheus_empty_vector_is_unknown(monkeypatch):
    response = Mock()
    response.json.return_value = {"status": "success", "data": {"resultType": "vector", "result": []}}
    monkeypatch.setattr(prom.requests, "get", Mock(return_value=response))
    assert prom.query("sum(up)") is None


def test_prometheus_multiple_series_rejected(monkeypatch):
    response = Mock()
    response.json.return_value = {"status": "success", "data": {"resultType": "vector", "result": [
        {"value": [1, "3"]}, {"value": [1, "4"]},
    ]}}
    monkeypatch.setattr(prom.requests, "get", Mock(return_value=response))
    with pytest.raises(ValueError):
        prom.query("up")



def test_emitted_incident_is_consumable_by_existing_ai_pipeline(tmp_path, monkeypatch):
    from ai_work.ai_pipeline.runner import process_incident
    watcher = make_watcher(tmp_path, {("default", "demo-api"): [pod("a", waiting="CrashLoopBackOff")]}, monkeypatch)
    assert watcher.run_once() == 1
    path = next(tmp_path.glob("INC-*.json"))
    result = process_incident(str(path), "mock")
    assert result["incident"]["evidence"]["affected_container"] == "app"
    assert result["status"] == "AWAITING_HUMAN_APPROVAL"
    assert result["execution_performed"] is False


def test_http_metric_detection_when_kubernetes_unavailable(tmp_path, monkeypatch):
    watcher = make_watcher(tmp_path, {("default", "demo-api"): RuntimeError("offline")}, monkeypatch)
    monkeypatch.setattr(rules.prom, "query", Mock(side_effect=[10, 20]))
    assert watcher.run_once() == 1
    evidence = read_incidents(tmp_path)[0]["evidence"]
    assert evidence["collection_errors"] == ["pod_collection_failed"]
    assert evidence["metrics"]["http_5xx_ratio"] == 0.5


def test_previous_logs_are_container_specific(monkeypatch):
    api = Mock()
    api.read_namespaced_pod_log.return_value = "application failed"
    monkeypatch.setattr(k8s, "get_api", lambda: api)
    assert k8s.get_logs("default", "pod-a", container="sidecar", prefer_previous=True) == ["application failed"]
    args, kwargs = api.read_namespaced_pod_log.call_args
    assert args == ("pod-a", "default")
    assert kwargs["container"] == "sidecar"
    assert kwargs["previous"] is True


def test_watcher_restart_preserves_dedup_and_durable_incident(tmp_path, monkeypatch):
    key = ("default", "demo-api")
    workloads = {key: [pod("a", waiting="CrashLoopBackOff")]}
    first = make_watcher(tmp_path, workloads, monkeypatch)
    assert first.run_once() == 1
    second = make_watcher(tmp_path, workloads, monkeypatch)
    assert second.run_once() == 0
    assert len(second.store.list()) == 1
    incident_id = second.store.list()[0]["incident_id"]
    assert second.store.get(incident_id)["incident"] == read_incidents(tmp_path)[0]
    workloads[key] = [pod("a")]
    assert second.run_once() == 0
    third = make_watcher(tmp_path, workloads, monkeypatch)
    workloads[key] = [pod("a", waiting="CrashLoopBackOff")]
    assert third.run_once() == 1
    assert len(third.store.list()) == 2


def test_watcher_restart_preserves_oom_marker(tmp_path, monkeypatch):
    key = ("default", "demo-api")
    workloads = {key: [pod("a", current_oom="2026-12-28T10:00:00Z")]}
    assert make_watcher(tmp_path, workloads, monkeypatch).run_once() == 1
    workloads[key] = [pod("a", restart=1, last_oom="2026-12-28T10:00:00Z")]
    assert make_watcher(tmp_path, workloads, monkeypatch).run_once() == 0
    workloads[key] = [pod("a", restart=2, last_oom="2026-12-28T11:00:00Z")]
    assert make_watcher(tmp_path, workloads, monkeypatch).run_once() == 1


def test_watcher_persistent_http_signal_survives_restart_and_unknown_data(tmp_path, monkeypatch):
    key = ("default", "demo-api")
    workloads = {key: [pod("a")]}
    first = make_watcher(tmp_path, workloads, monkeypatch)
    monkeypatch.setattr(rules.prom, "query", Mock(side_effect=[10, 50]))
    assert first.run_once() == 1
    second = make_watcher(tmp_path, workloads, monkeypatch)
    monkeypatch.setattr(rules.prom, "query", Mock(side_effect=[None, None, 10, 50]))
    assert second.run_once() == 0
    assert second.run_once() == 0
    assert len(second.store.list()) == 1


def test_watcher_publishes_durable_incident_when_export_fails(tmp_path, monkeypatch):
    from ai_work.ai_pipeline import incident_exports
    workloads = {("default", "demo-api"): [pod("a", oom=True)]}
    first = make_watcher(tmp_path, workloads, monkeypatch)
    original = incident_exports.write_incident
    monkeypatch.setattr(incident_exports, "write_incident", Mock(side_effect=OSError("disk full")))
    assert first.run_once() == 1
    assert read_incidents(tmp_path) == []
    assert len(first.store.pending_exports()) == 1
    monkeypatch.setattr(incident_exports, "write_incident", original)
    restarted = make_watcher(tmp_path, workloads, monkeypatch)
    assert restarted.run_once() == 0
    assert len(read_incidents(tmp_path)) == 1
    assert restarted.store.pending_exports() == []


def test_automatic_worker_consumes_watcher_database_even_without_json(tmp_path, monkeypatch):
    from ai_work.ai_pipeline import incident_exports
    from ai_work.ai_pipeline.analysis_worker import AnalysisWorker
    from ai_work.ai_pipeline.incident_store import IncidentStore

    monkeypatch.setattr(incident_exports, "write_incident", Mock(side_effect=OSError("disk full")))
    watcher = make_watcher(tmp_path, {
        ("default", "demo-api"): [pod("crash", waiting="CrashLoopBackOff")],
        ("testing", "worker"): [pod("oom", oom=True)],
    }, monkeypatch)
    assert watcher.run_once() == 2
    assert read_incidents(tmp_path) == []
    # Separate store/connection, real subprocess AI pipeline, no operator import.
    store = IncidentStore(watcher.store.path)
    worker = AnalysisWorker(store)
    assert worker.run_once() == "AWAITING_HUMAN_APPROVAL"
    assert worker.run_once() == "AWAITING_HUMAN_APPROVAL"
    assert worker.run_once() is None
    assert len(store.pending_exports()) == 2
    for summary in store.list():
        record = store.get(summary["incident_id"])
        assert record["attempts"] == 1
        assert record["analysis_result"]["execution_performed"] is False
        assert record["analysis_result"]["proposal"]["status"] == "PROPOSED"
        assert record["analysis_result"]["proposal"]["action"] == "investigate"
        assert record["analysis_result"]["policy_version"] == "remediation-v1"
    assert watcher.run_once() == 0
