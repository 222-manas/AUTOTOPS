"""One real SQLite lifecycle. Only external infrastructure and time are simulated."""
import json
from unittest.mock import Mock, patch

import pytest
from fastapi.testclient import TestClient

from observability.watcher.main import Watcher
from observability.watcher.settings import Settings, Target
from ai_work.ai_pipeline.analysis_worker import AnalysisWorker
from ai_work.ai_pipeline.api import create_app
from ai_work.ai_pipeline.execute_remediation import run_remediation
from ai_work.ai_pipeline.execution_store import ExecutionDenied
from ai_work.ai_pipeline.incident_store import IncidentStore
from ai_work.ai_pipeline.recovery_probe import PrometheusRecovery, observe
from ai_work.ai_pipeline.recovery_store import CHECK_SECONDS
from ai_work.ai_pipeline.recovery_worker import RecoveryWorker
from ai_work.ai_pipeline.runner import process_incident_data
from ai_work.ai_pipeline.topology_probe import TopologyPrometheus, collect
from ai_work.ai_pipeline.topology_worker import TopologyWorker
from ai_work.ai_pipeline.tests.test_controlled_execution import UID, SCOPE, fake_cluster, response, snapshot
from ai_work.ai_pipeline.tests.test_recovery_monitoring import recovered_adapter, prom_response, prom_vectors
from ai_work.ai_pipeline.tests.test_secure_api import PW, ROOT, auth, decision
from ai_work.ai_pipeline.tests.test_topology import adapter, point, PromResponse

PROM = "http://127.0.0.1:9090"


def diagnose(incident, name, timeout):
    model = {"incident_id": incident["incident_id"], "root_cause": "Repeated container failures.",
             "evidence": ["/pod_status/containers/0/waiting_reason", "/pod_status/containers/0/restart_count"],
             "confidence": 0.95, "recommended_action": "restart"}
    with patch("ai_work.ai_pipeline.diagnoser.ollama.requests.post") as post:
        post.return_value.json.return_value = {"response": json.dumps(model)}
        result = process_incident_data(incident, name)
        post.assert_called_once()
        return result


@pytest.mark.parametrize("outcome", ["SUBMITTED", "UNKNOWN"])
def test_detection_to_resolution(tmp_path, adapter, outcome):
    now = 100

    def reopen():
        return IncidentStore(tmp_path / "incident.sqlite3", clock=lambda: now)

    collector = Mock()
    collector.get_pods.return_value = adapter.core.list_namespaced_pod.return_value.items[:1]
    collector.pod_status.return_value = snapshot()["evidence"]["pod_status"]
    collector.get_events.return_value = []
    collector.get_logs.return_value = ["private-log-marker"]
    settings = Settings((Target("default", "demo-api"),), tmp_path)
    with patch("observability.watcher.rules.prom.query", side_effect=[0, 12, 0, 12]):
        for expected in (1, 0):
            assert Watcher(settings, collector=collector, store=reopen()).run_once() == expected
    iid = reopen().list()[0]["incident_id"]
    worker = AnalysisWorker(reopen(), diagnoser="ollama", processor=diagnose)
    assert worker.run_once() == "AWAITING_HUMAN_APPROVAL"
    assert worker.run_once() is None

    def graph(namespace, service, **kwargs):
        session = Mock()
        session.get.side_effect = [
            PromResponse([point(pod="demo-api-rs-bad", at=now, value=value)])
            for value in ("0", "99", "1", "99", "0", "99", "1", "99", "100", "99")]
        return collect(namespace, service, kwargs["context"], adapter,
                       TopologyPrometheus(PROM, session=session), clock=lambda: now)

    assert TopologyWorker(reopen(), "default", "demo-api", context=SCOPE["cluster"],
                          processor=graph, prom_url=PROM).run_once() == "ok"
    url = ROOT + "/incidents/" + iid
    cluster = fake_cluster()
    eviction = cluster.core.create_namespaced_pod_eviction

    def execute():
        return run_remediation(reopen(), cluster, iid, digest, confirm_uid=UID, execute=True, **SCOPE)

    def client():
        return TestClient(create_app(store=reopen(), hosts=["api.test"]), base_url="https://api.test")

    with client() as c:
        assert c.get("/dashboard").status_code == 200
        assert c.get(url).status_code == 401
        headers = {}
        for role in ("viewer", "reviewer", "admin"):
            reopen().create_api_user(role, PW, role=role, namespace="default", service="demo-api")
            login = c.post(ROOT + "/auth/login", json={"username": role, "password": PW})
            headers[role] = auth(login.json()["access_token"])
        view = c.get(ROOT + "/topology", headers=headers["viewer"]).json()
        assert view["incident_overlay"]["pod:" + UID]["count"] == 1
        pod = next(p for p in view["snapshot"]["pods"] if p["uid"] == UID)
        assert pod["metrics"]["scrape_up"] == 0
        details = c.get(url, headers=headers["reviewer"])
        assert "private-log-marker" not in details.text
        digest = details.json()["review"]["proposal_digest"]
        with pytest.raises(ExecutionDenied):
            execute()
        for role, code in (("viewer", 403), ("reviewer", 200), ("reviewer", 409)):
            assert c.post(url + "/approve", headers=headers[role], json=decision(digest)).status_code == code
        eviction.assert_not_called()
    if outcome == "UNKNOWN":
        eviction.side_effect = [response(), TimeoutError()]
    assert execute()["status"] == outcome
    with pytest.raises(ExecutionDenied):
        execute()
    k8s = recovered_adapter(cluster)

    def verify(claim, **kwargs):
        pods = k8s.inspect(claim.plan, claim.dispatch_at)
        session = Mock()
        session.get.side_effect = [prom_response(v) for v in prom_vectors(pods, now)]
        prom = PrometheusRecovery(PROM, session=session)
        return {"observation": observe(claim.plan, claim.dispatch_at, claim.claimed_at,
                                       k8s, prom, clock=lambda: now)}

    now = 170
    for state in ("PENDING", "PENDING", "VERIFIED"):
        recovery = RecoveryWorker(reopen(), context=SCOPE["cluster"], processor=verify)
        assert recovery.run_once() == state
        assert (reopen().get(iid)["execution"]["released_at"] is not None) == (state == "VERIFIED")
        now += CHECK_SECONDS
    with pytest.raises(ExecutionDenied):
        execute()
    assert eviction.call_count == 2  # one dry run, one dispatch
    with client() as c:
        assert c.get(url, headers=headers["viewer"]).json()["state"] == "RESOLVED"
        assert c.get(ROOT + "/audit", headers=headers["viewer"]).status_code == 403
        audit = c.get(ROOT + "/audit", headers=headers["admin"]).json()["items"]
        assert any(e["event"] == "review_approved" and e["incident_id"] == iid for e in audit)
        assert "pod:" + UID not in c.get(ROOT + "/topology", headers=headers["viewer"]).json()["incident_overlay"]
