"""Offline topology integration: real persistent/API boundaries, synthetic K8s and Prometheus."""
import copy
import datetime
import json
import sqlite3
import subprocess
from unittest.mock import Mock

import pytest
import yaml

from ai_work.ai_pipeline.incident_store import IncidentStore
from ai_work.ai_pipeline.topology_probe import KubernetesTopology, TopologyPrometheus, collect
from ai_work.ai_pipeline.topology_store import METRICS, STALE_SECONDS, validate_snapshot
from ai_work.ai_pipeline.topology_worker import TopologyWorker
from ai_work.ai_pipeline.tests.test_controlled_execution import fake_cluster
from ai_work.ai_pipeline.tests.test_secure_api import api, seed, auth
from observability.watcher.incident import create_incident


def synthetic_topology(at, namespace="default", service="demo-api", cluster="kind-autotops"):
    return {"namespace": namespace,"service": service,"cluster":cluster,"observed_at":at,
            "service_resource":{"uid":"svc-uid","name":service,"health":"degraded"},
            "deployment":{"uid":"dep-uid","name":service,"health":"degraded","desired":3,"ready":2},
            "replica_sets":[{"uid":"rs-uid","name":service+"-rs","health":"degraded","desired":3,"ready":2}],
            "pods":[
                {"uid":uid,"name":service+"-"+name,"replicaset_uid":"rs-uid","node":node,
                 "health":health,"phase":"Running","ready":1 if health=="healthy" else 0,
                 "containers":1,"restarts":5 if health=="failed" else 0,"created_at":max(1,at-200),
                 "metrics":{"scrape_up":int(health=="healthy"),"http_rps":15.4 if health=="healthy" else None,
                            "http_5xx_rps":None,"cpu_cores":.12,"memory_bytes":85000000}}
                for uid,name,node,health in (("uid-review","pod","worker-a","failed"),
                                             ("uid-good","good","worker-a","healthy"),
                                             ("uid-new","new","worker-b","healthy"))],
            "prometheus_status":"partial"}


@pytest.fixture
def adapter():
    previous=fake_cluster()
    for ix,pod in enumerate(previous.core.list_namespaced_pod.return_value.items):
        pod.metadata.creation_timestamp=datetime.datetime.fromtimestamp(10,datetime.timezone.utc)
        pod.spec.node_name="worker-"+str(ix)
        pod.spec.containers[0].env=[{"name":"private","value":"secret-not-for-browser"}]
        pod.status.container_statuses[0].state.terminated=None
    previous.apps.read_namespaced_deployment.return_value.status.ready_replicas=1
    return KubernetesTopology(previous.core,previous.apps)


def test_collector_proves_ownership_and_uses_only_scoped_reads(adapter):
    graph=collect("default","demo-api","kind-autotops",adapter,clock=lambda:100)
    assert graph["prometheus_status"]=="disabled"
    assert graph["service_resource"]["health"]=="degraded"
    assert {p["health"] for p in graph["pods"]}=={"failed","healthy"}
    assert all(p["replicaset_uid"]=="rs-uid" for p in graph["pods"])
    assert {p["node"] for p in graph["pods"]}=={"worker-0","worker-1"}
    assert "secret-not-for-browser" not in json.dumps(graph)
    assert {c[0] for c in adapter.core.mock_calls}=={"read_namespaced_service","list_namespaced_pod"}
    assert {c[0] for c in adapter.apps.mock_calls}=={"read_namespaced_deployment","read_namespaced_replica_set"}
    assert adapter.core.list_namespaced_pod.call_args.kwargs["label_selector"]=="app=demo-api"


@pytest.mark.parametrize("problem",["namespace","selector","owner","deployment","continuation","duplicate","foreign_label","too_many"])
def test_invalid_or_incomplete_kubernetes_graph_fails_closed(adapter,problem):
    response=adapter.core.list_namespaced_pod.return_value
    pod=response.items[0]
    if problem=="namespace": pod.metadata.namespace="private"
    elif problem=="selector": adapter.core.read_namespaced_service.return_value.spec.selector={"secret":"private"}
    elif problem=="owner": pod.metadata.owner_references[0].uid="foreign-rs"
    elif problem=="deployment": adapter.apps.read_namespaced_replica_set.return_value.metadata.owner_references[0].uid="foreign-dep"
    elif problem=="continuation": response.metadata._continue="next-page"
    elif problem=="duplicate": response.items.append(pod)
    elif problem=="foreign_label": pod.metadata.labels["app"]="other"
    else: response.items*=81
    with pytest.raises(ValueError):
        collect("default","demo-api","kind-autotops",adapter,clock=lambda:100)


class PromResponse:
    status_code=200
    def __init__(self, vector):
        self.vector=vector
    def __enter__(self):return self
    def __exit__(self,*_):pass
    def iter_content(self,**_):
        yield json.dumps({"status":"success","data":{"resultType":"vector","result":self.vector}}).encode()


def point(namespace="default",service="demo-api",pod="demo-api-pod",value="1",at=300):
    return {"metric":{"namespace":namespace,"service":service,"pod":pod},"value":[at,value]}


@pytest.mark.parametrize("series",[[point(namespace="private")],[point(service="other")],[point(pod="foreign")],
                                   [point(value="NaN")],[point(at=200)],[point(),point()]])
def test_prometheus_refuses_wrong_scope_duplicate_and_bad_samples(series):
    session=Mock();session.get.return_value=PromResponse(series)
    client=TopologyPrometheus("https://prometheus.local",session=session)
    with pytest.raises(ValueError):
        client._vector("fixed_query",300,"default","demo-api",{"demo-api-pod"})
    assert session.get.call_args.kwargs["allow_redirects"] is False
    assert session.trust_env is False


@pytest.mark.parametrize("url",["http://10.0.0.1:9090","https://user:pw@example.com","file:///tmp/file","https://prom.local/?q=x"])
def test_prometheus_rejects_unsafe_endpoints(url):
    with pytest.raises(ValueError):TopologyPrometheus(url)


def test_metrics_are_fresh_nullable_and_query_scope_is_fixed():
    graph=synthetic_topology(300)
    for p in graph["pods"]:p["metrics"]=dict.fromkeys(METRICS)
    prom=TopologyPrometheus("http://127.0.0.1:9090")
    def vector(query,at,namespace,service,names,workload=True):
        assert 'namespace="default"' in query and 'pod=~' in query
        assert all(name.replace("-","\\-") in query.replace("\\\\","\\") for name in names)
        if workload:assert 'service="demo-api"' in query
        # One fresh pod; one stale pod; one absent series.
        if "timestamp(" in query:return {"demo-api-pod":290,"demo-api-good":200}
        return {"demo-api-pod":1,"demo-api-good":1}
    prom._vector=Mock(side_effect=vector)
    status=prom.inspect(graph,300)
    assert status=="partial"
    assert all(v==1 for v in graph["pods"][0]["metrics"].values())
    assert all(v is None for v in graph["pods"][1]["metrics"].values())
    assert all(v is None for v in graph["pods"][2]["metrics"].values())
    assert prom._vector.call_count==10


@pytest.mark.parametrize("field",["extra","duplicate","foreign","nan","scope","future","bad_uid"])
def test_snapshot_validation_rejects_untrusted_content(field):
    data=synthetic_topology(300)
    if field=="extra":data["pods"][0]["secret"]="password"
    elif field=="duplicate":data["pods"].append(copy.deepcopy(data["pods"][0]))
    elif field=="foreign":data["pods"][0]["replicaset_uid"]="foreign"
    elif field=="nan":data["pods"][0]["metrics"]["cpu_cores"]=float("nan")
    elif field=="scope":data["namespace"]="other"
    elif field=="future":data["pods"][0]["created_at"]=301
    else:data["pods"][0]["uid"]="<script>"
    with pytest.raises(ValueError):validate_snapshot(data,"default","demo-api","kind-autotops")


def test_topology_api_scope_uid_overlay_and_revocation(api):
    store,clock,c,tokens,_=api
    path="/api/v1/topology"
    assert c.get(path).status_code==401
    assert c.get(path,headers=auth(tokens["viewer"])).json()["status"]=="not_configured"
    graph=synthetic_topology(100)
    store.publish_topology("default","demo-api","kind-autotops",99,snapshot=graph)
    # Same pod NAME but obsolete UID must not attach to a replacement.
    store.ingest(create_incident("INC-OLD","demo-api","default","CrashLoopBackOff","HIGH",
        {"pod_status":{"name":"demo-api-new","uid":"deleted-uid"},"kubernetes_events":[],"metrics":{},"logs":[]}))
    store.ingest(create_incident("INC-HTTP","demo-api","default","HighHTTP5xxRate","HIGH",{"pod_status":{},"kubernetes_events":[],"metrics":{},"logs":[]}))
    for name in ("viewer","alice","admin"):
        response=c.get(path,headers=auth(tokens[name]))
        assert response.status_code==200
        data=response.json()
        assert data["status"]=="live" and data["snapshot"]==graph
        assert data["incident_overlay"]["pod:uid-review"]["count"]==2
        assert "pod:uid-new" not in data["incident_overlay"]
        assert data["incident_overlay"]["service"]["count"]==1
        assert data["incident_overlay"]["unmatched"]["count"]==1
        assert "INC-OUTSIDE" not in response.text
    assert c.get(path,headers=auth(tokens["other"])).json()["snapshot"] is None
    assert c.get(path,headers=auth(tokens["different"])).json()["snapshot"] is None
    assert c.get(path+"?namespace=testing",headers=auth(tokens["viewer"])).status_code==422
    assert c.post(path,headers=auth(tokens["admin"]),json={}).status_code==405
    store.disable_api_user("viewer")
    assert c.get(path,headers=auth(tokens["viewer"])).status_code==401


def test_persistence_stale_and_failed_attempt_fencing(api):
    store,clock,c,tokens,_=api
    h=auth(tokens["viewer"]);path="/api/v1/topology"
    graph=synthetic_topology(100)
    assert store.publish_topology("default","demo-api","kind-autotops",99,snapshot=graph)
    assert not store.publish_topology("default","demo-api","kind-autotops",98,failure="collection_failed")
    clock[0]+=1
    assert store.publish_topology("default","demo-api","kind-autotops",101,failure="collection_timeout")
    assert c.get(path,headers=h).json()["status"]=="stale"
    assert c.get(path,headers=h).json()["snapshot"]==graph
    with pytest.raises(ValueError):store.publish_topology("default","demo-api","other-cluster",101,failure="collection_failed")
    clock[0]+=2
    new=synthetic_topology(clock[0])
    assert store.publish_topology("default","demo-api","kind-autotops",clock[0],snapshot=new)
    reopened=IncidentStore(store.path,clock=lambda:clock[0])
    assert reopened.api_topology(tokens["viewer"])["status"]=="live"
    clock[0]+=STALE_SECONDS+1
    assert reopened.api_topology(tokens["viewer"])["status"]=="stale"


def test_topology_worker_retry_and_no_fake_snapshot(tmp_path):
    clock=[300]
    store=IncidentStore(tmp_path/"worker.sqlite",clock=lambda:clock[0])
    processor=Mock(side_effect=[subprocess.TimeoutExpired("task",40),synthetic_topology(301)])
    worker=TopologyWorker(store,"default","demo-api",context="kind-autotops",processor=processor)
    assert worker.run_once()=="collection_timeout"
    with store._connection() as conn:
        assert conn.execute("SELECT payload FROM topology_snapshots").fetchone()[0] is None
    clock[0]=301
    assert worker.run_once()=="ok"
    assert processor.call_args.kwargs["context"]=="kind-autotops"
    with store._connection() as conn:assert conn.execute("SELECT outcome FROM topology_snapshots").fetchone()[0]=="ok"


def test_v7_to_v8_preserves_accounts_and_incident_history(api):
    store,clock,_,tokens,_=api
    before=store.get("INC-REVIEW")
    with sqlite3.connect(store.path) as conn:
        conn.execute("DROP TABLE topology_snapshots")
        conn.execute("PRAGMA user_version=7")
    reopened=IncidentStore(store.path,clock=lambda:clock[0])
    assert reopened.get("INC-REVIEW")==before
    assert reopened.api_me(tokens["viewer"])["username"]=="viewer"
    assert reopened.api_topology(tokens["viewer"])["status"]=="not_configured"
    with sqlite3.connect(store.path) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()==(8,)
        assert conn.execute("PRAGMA foreign_key_check").fetchall()==[]


def test_rbac_is_namespace_only_read_only():
    from pathlib import Path
    path=Path(__file__).resolve().parents[3]/"k8s"/"topology-rbac.yaml"
    docs=list(yaml.safe_load_all(path.read_text()))
    assert {d["kind"] for d in docs}=={"Role","RoleBinding","ServiceAccount"}
    role=next(d for d in docs if d["kind"]=="Role")
    assert role["metadata"]["namespace"]=="default"
    assert {v for r in role["rules"] for v in r["verbs"]}=={"get","list"}
    assert {v for r in role["rules"] for v in r["resources"]}=={"pods","services","deployments","replicasets"}
    assert all(r["resourceNames"]==["demo-api"] for r in role["rules"] if r["resources"] in (["deployments"],["services"]))
