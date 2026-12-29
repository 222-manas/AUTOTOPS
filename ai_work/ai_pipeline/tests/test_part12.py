"""Offline lab acceptance. All Kubernetes, Docker, Prometheus and Ollama calls simulated."""
import copy
import json
import re
from types import SimpleNamespace as Obj
from unittest.mock import Mock, patch

import pytest
import yaml

from lab import control, workload
from observability.watcher.main import Watcher
from observability.watcher.settings import Settings, Target
from ai_work.ai_pipeline.analysis_worker import AnalysisWorker
from ai_work.ai_pipeline.execute_remediation import run_remediation
from ai_work.ai_pipeline.execution_store import ExecutionDenied
from ai_work.ai_pipeline.incident_store import IncidentStore
from ai_work.ai_pipeline.recovery_probe import PrometheusRecovery
from ai_work.ai_pipeline.runner import process_incident_data
from ai_work.ai_pipeline.tests.test_controlled_execution import fake_cluster, UID, snapshot
from ai_work.ai_pipeline.tests.test_recovery_monitoring import prom_response, prom_vectors
from ai_work.ai_pipeline.tests.test_topology import synthetic_topology, point, PromResponse
from ai_work.ai_pipeline.topology_probe import TopologyPrometheus

NAME = "autotops-lab-012345abcdef"


@pytest.fixture
def lab(tmp_path, monkeypatch):
    monkeypatch.setattr(control, "ROOT", tmp_path)
    monkeypatch.setattr(control, "run", Mock(side_effect=AssertionError("external command")))
    (tmp_path / "admin.yaml").write_text("isolated")
    (tmp_path / "identity.json").write_text(json.dumps(dict(name=NAME, node="a"*64, config=control.digest())))
    return tmp_path


def test_no_ambient_context_or_arbitrary_target(lab):
    args = control.command(NAME, "get", "pod")
    assert args[:7] == ["kubectl", "--kubeconfig", str(lab / "admin.yaml"), "--context",
                        "kind-" + NAME, "-n", "autotops-lab"]
    for name in ("MP076", "default", "kind-autotops", "--all", NAME + "/../other"):
        with pytest.raises(RuntimeError):
            control.node_id(name)
    with patch("builtins.input", return_value="yes"), pytest.raises(RuntimeError):
        control.create()
    control.run.assert_not_called()


@pytest.mark.parametrize("changed", ["node", "config"])
def test_reject_changed_cluster(lab, changed):
    identity = json.loads((lab / "identity.json").read_text())
    identity[changed] = "b"*64
    with patch.object(control, "node_id", return_value="a"*64), pytest.raises(RuntimeError):
        control.check_identity(identity)


def test_cleanup_only_owned_cluster_and_retain_db(lab, monkeypatch):
    db = lab / NAME / "lab.sqlite3"
    db.parent.mkdir()
    db.write_bytes(b"history")
    monkeypatch.setattr(control.sys, "argv", ["control", "cleanup"])
    for key in ("DOCKER_HOST", "DOCKER_CONTEXT"):
        monkeypatch.delenv(key, raising=False)
    for key in ("KUBECONFIG", "KIND_EXPERIMENTAL_PROVIDER"):
        monkeypatch.setenv(key, "test")
    control.run.side_effect = None
    control.run.return_value = "unix:///var/run/docker.sock"
    with patch.object(control, "node_id", return_value="a"*64):
        with patch("builtins.input", return_value="DELETE MP076"), pytest.raises(RuntimeError):
            control.main()
        assert control.run.call_count == 1
        with patch("builtins.input", return_value="DELETE " + NAME):
            control.main()
    assert control.run.call_args.args == ("kind", "delete", "cluster", "--name", NAME,
                                          "--kubeconfig", str(lab / "admin.yaml"))
    assert db.read_bytes() == b"history"


@pytest.mark.parametrize("mode", ["oom", "crash"])
def test_inject_once_only_confirmed_lab_pod(lab, mode):
    graph = synthetic_topology(300)
    p = graph["pods"][int(mode == "oom")]
    pod = dict(metadata=dict(namespace=control.NS, uid=p["uid"],
                             labels={"autotops-lab": "isolated", "app": control.SERVICE}),
               spec=dict(containers=[dict(name="app", resources={"limits": {"memory": "64Mi"}})]),
               status={"containerStatuses": [{"ready": True, "restartCount": p["restarts"]}]})
    receipt = lab / "pending.json"
    control.run.side_effect = None
    with (patch.object(control, "snapshot", return_value=graph),
          patch.object(control, "node_id", return_value="a"*64),
          patch("builtins.input", return_value=mode.upper() + " " + NAME)):
        control.run.return_value = json.dumps(pod).replace(p["uid"], "wrong")
        with pytest.raises(RuntimeError):
            control.inject(NAME, mode, None, receipt)
        assert not receipt.exists()
        control.run.return_value = json.dumps(pod)
        control.inject(NAME, mode, None, receipt)
        with pytest.raises(RuntimeError):
            control.inject(NAME, mode, None, receipt)
    assert control.run.call_args.args[7:] == ("exec", p["name"], "-c", "app", "--", "python",
                                              "-B", "/code/workload.py", mode)
    assert control.run.call_count == 3


def test_fault_expiry_and_one_shot_oom_without_allocation(tmp_path, monkeypatch):
    flag = tmp_path / "fault"
    monkeypatch.setattr(workload, "FLAG", flag)
    flag.write_text('{"mode":"crash","until":0}')
    workload.fault()
    assert not flag.exists()
    flag.write_text('{"mode":"crash","until":9999999999}')
    with pytest.raises(SystemExit, match="42"):
        workload.fault()
    flag.write_text('{"mode":"oom","until":9999999999}')
    with patch.object(workload, "bytearray", create=True) as alloc, patch.object(workload.time, "sleep"):
        workload.fault()
        workload.fault()
        alloc.assert_called_once_with(96 * 1024 * 1024)
    assert not flag.exists()


def test_discovery_scope_resources_and_rbac():
    docs = list(yaml.safe_load_all((control.HERE / "resources.yaml").read_text()))
    for doc in docs:
        if doc["kind"] == "Role":
            for rule in doc["rules"]:
                assert set(rule["verbs"]) <= {"get", "list", "watch"}
        assert doc["kind"] not in ("ClusterRole", "ClusterRoleBinding")
    app = next(d for d in docs if d["kind"] == "Deployment" and d["metadata"]["name"] == control.SERVICE)
    spec = app["spec"]["template"]["spec"]
    assert not spec["automountServiceAccountToken"] and app["spec"]["replicas"] == 2
    assert spec["containers"][0]["resources"]["limits"]["memory"] == "64Mi"
    assert "remediation-enabled" not in str(app)
    job, = yaml.safe_load((control.HERE / "prometheus.yml").read_text())["scrape_configs"]
    assert job["job_name"] == control.SERVICE and job["honor_labels"] is False
    assert job["kubernetes_sd_configs"] == [{"role": "pod", "namespaces": {"names": [control.NS]}}]
    keep, *labels = job["relabel_configs"]
    assert {r["target_label"] for r in labels} == {"namespace", "service", "pod", "pod_uid"}
    good = "autotops-lab;fault-api;isolated;app;metrics;8080;Running;ReplicaSet;fault-api-abc"
    assert re.fullmatch(keep["regex"], good)
    for i in range(len(keep["source_labels"])):
        parts = good.split(";")
        parts[i] = "foreign"
        assert not re.fullmatch(keep["regex"], ";".join(parts))


@pytest.mark.parametrize("mode", ["crash", "oom"])
def test_watcher_diagnosis_policy_and_dry_run(tmp_path, mode):
    store = IncidentStore(tmp_path / "test.db")
    collector = Mock()
    status = snapshot()["evidence"]["pod_status"]
    reason = "waiting_reason"
    if mode == "oom":
        reason = "last_terminated_reason"
        status["containers"][0].pop("waiting_reason")
        status["containers"][0].update(last_terminated_reason="OOMKilled", last_terminated_at="test")
    collector.get_pods.return_value = [Obj(metadata=Obj(uid=UID))]
    collector.pod_status.return_value = status
    collector.get_events.return_value = collector.get_logs.return_value = []
    settings = Settings((Target(control.NS, control.SERVICE),), tmp_path)
    with patch("observability.watcher.rules.prom.query", side_effect=[0, 12]):
        assert Watcher(settings, collector=collector, store=store).run_once() == 1
    iid = store.list()[0]["incident_id"]
    model = dict(incident_id=iid, root_cause="Investigate the reported container failure.",
                 confidence=.95, recommended_action="restart",
                 evidence=["/pod_status/containers/0/" + reason, "/pod_status/containers/0/restart_count"])
    with patch("ai_work.ai_pipeline.diagnoser.ollama.requests.post") as post:
        post.return_value.json.return_value = {"response": json.dumps(model)}
        worker = AnalysisWorker(store, diagnoser="ollama", processor=lambda i, d, t: process_incident_data(i, d))
        assert worker.run_once() == "AWAITING_HUMAN_APPROVAL"
    receipt = dict(uid=UID, started=0, mode=mode)
    assert control.diagnosis(store, receipt) == iid
    with pytest.raises(RuntimeError):
        control.diagnosis(store, dict(receipt, uid="foreign"))
    record = store.get(iid)
    proposal = record["analysis_result"]["proposal"]
    assert proposal["action"] == ("investigate" if mode == "oom" else "restart")
    digest = record["review"]["proposal_digest"]
    token = store.create_reviewer("operator", control.NS, control.SERVICE)
    store.decide_review(iid, reviewer_id="operator", token=token, expected_digest=digest,
                        decision="APPROVED", reason="Reviewed synthetic evidence")
    adapter = fake_cluster()

    def dry_run():
        return run_remediation(store, adapter, iid, digest, namespace=control.NS, service=control.SERVICE,
                               cluster="kind-" + NAME)

    if mode == "oom":
        with pytest.raises(ExecutionDenied):
            dry_run()
    else:
        assert dry_run()["status"] == "DRY_RUN_BLOCKED"  # foreign simulated namespace
    adapter.core.create_namespaced_pod_eviction.assert_not_called()
    assert store.get(iid)["execution"] is None


@pytest.mark.parametrize("bad_index", [None, 0, 2, 5])
def test_uid_bound_recovery_metrics(bad_index):
    pods = [{"name": "demo-api-pod", "uid": UID, "created_at": 1}]
    vectors = prom_vectors(pods, 300)
    for i, v in enumerate(vectors):
        v[0]["metric"]["pod_uid"] = UID if i != bad_index else "replaced"
    session = Mock()
    session.get.side_effect = [prom_response(v) for v in vectors]
    prom = PrometheusRecovery(control.PROM, session=session)
    plan = dict(namespace="default", service="demo-api")
    if bad_index is not None:
        with pytest.raises(ValueError, match="PrometheusPodIdentityMismatch"):
            prom.inspect(plan, pods, 100, 300, require_uid=True)
    else:
        assert prom.inspect(plan, pods, 100, 300, require_uid=True)[0]["successful"] == 11


def test_reused_name_cannot_supply_topology_metrics():
    wrong = point()
    wrong["metric"]["pod_uid"] = "other"
    session = Mock()
    session.get.return_value = PromResponse([wrong])
    with pytest.raises(ValueError):
        TopologyPrometheus(control.PROM, session=session)._vector(
            "fixed", 300, "default", "demo-api", {"demo-api-pod": {"uid": UID}})


@pytest.mark.parametrize("change", [None, "restarts", "uid"])
def test_three_stable_lab_observations(change):
    graph = synthetic_topology(300)
    graphs = [copy.deepcopy(graph) for _ in range(3)]
    if change:
        graphs[-1]["pods"][1][change] = 7 if change == "restarts" else "changed"
    receipt = dict(uid="uid-review", restarts=0, started=100, deployment="dep-uid")
    with (patch.object(control, "diagnosis", return_value="INC-TEST"),
          patch.object(control, "snapshot", side_effect=graphs),
          patch.object(control.time, "sleep"), patch.object(control, "PrometheusRecovery") as prom):
        prom.return_value.inspect.side_effect = [
            [{"sample_at": t}] * len(graph["pods"]) for t in (299, 314, 329)]
        if change:
            with pytest.raises(RuntimeError, match="identity"):
                control.verify(None, NAME, receipt)
        else:
            control.verify(None, NAME, receipt)
            assert prom.return_value.inspect.call_count == 3


def test_simulated_approved_crash_dry_run_is_repeatable(tmp_path):
    from ai_work.ai_pipeline.tests.test_controlled_execution import ID, prepare, run
    path = tmp_path / "isolated.db"
    digest = prepare(IncidentStore(path))
    adapter = fake_cluster()
    for _ in range(2):
        store = IncidentStore(path)
        assert run(store, digest, adapter)["status"] == "DRY_RUN_ACCEPTED"
        assert store.get(ID)["execution"] is None
        assert store.get(ID)["recovery"] is None
    calls = adapter.core.create_namespaced_pod_eviction.call_args_list
    assert len(calls) == 2
    for call in calls:
        assert call.kwargs["dry_run"] == "All"
        assert call.args[2].delete_options.dry_run == ["All"]
        assert call.args[2].delete_options.preconditions.uid == UID


def test_demo_prometheus_discovery_matches_deployment():
    root = control.HERE.parent / "k8s"
    dep, service = yaml.safe_load_all((root / "deployment.yaml").read_text())
    app = service["spec"]["selector"]["app"]
    pod = dep["spec"]["template"]
    container = pod["spec"]["containers"][0]
    port = str(container["ports"][0]["containerPort"])
    job = yaml.safe_load((root / "prometheus.yml").read_text())["scrape_configs"][1]
    assert job["job_name"] == app and "static_configs" not in job
    values = ["default", pod["metadata"]["labels"]["app"], container["name"], port,
              "Running", "ReplicaSet", app + "-abc123"]
    assert re.fullmatch(job["relabel_configs"][0]["regex"], ";".join(values))
    account, role, binding, prometheus, _ = yaml.safe_load_all((root / "prometheus.yaml").read_text())
    assert account["metadata"]["name"] == prometheus["spec"]["template"]["spec"]["serviceAccountName"]
    assert binding["roleRef"]["name"] == role["metadata"]["name"]
    assert role["rules"] == [{"apiGroups": [""], "resources": ["pods"], "verbs": ["get", "list", "watch"]}]


def test_monitor_uses_scoped_token_and_private_storage(lab, monkeypatch):
    (lab / "admin.yaml").write_text(yaml.safe_dump({
        "contexts": [{"context": {"user": "administrator"}}],
        "users": [{"name": "administrator", "user": {"client-key-data": "secret"}}]}))
    control.run.side_effect = None
    control.run.return_value = "temporary-token"
    for key in ("KUBECONFIG", "INCIDENT_DIR", "AUTOTOPS_DB_PATH", "INTERVAL", "COOLDOWN"):
        monkeypatch.setenv(key, "ambient")

    def supervise(args, stop):
        assert args.context == "kind-" + NAME and args.port == 18000
        assert control.os.environ["AUTOTOPS_DB_PATH"] == str(lab / NAME / "lab.sqlite3")
        assert control.os.environ["KUBECONFIG"] == str(lab / "observer.yaml")
        reader = yaml.safe_load((lab / "observer.yaml").read_text())
        assert reader["users"] == [{"name": "observer", "user": {"token": "temporary-token"}}]
        assert reader["contexts"][0]["context"]["user"] == "observer"
        raise KeyboardInterrupt

    with (patch.object(control, "Thread"), patch("subprocess.Popen") as forward,
          patch("http.client.HTTPConnection") as http,
          patch("ai_work.ai_pipeline.startup.supervise", side_effect=supervise) as start):
        http.return_value.getresponse.return_value.status = 200
        forward.return_value.poll.return_value = None
        control.monitor(NAME)
        start.assert_called_once()
        forward.return_value.terminate.assert_called_once()
        assert not (lab / "observer.yaml").exists()
