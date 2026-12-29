"""Read-only Kubernetes topology for one explicitly configured workload.

The collector never lists cluster Nodes, reads Secrets/logs, or changes
resources. Returned identifiers are verified against namespace, selector,
and controller UIDs. No raw Kubernetes objects are persisted.
"""
import datetime
import json
import math
import re
import time
from urllib.parse import urlsplit

import requests

from .recovery_probe import KubernetesRecovery
from .topology_store import (MAX_PODS, MAX_REPLICASETS, METRICS, PHASES,
                             checked, identifier, integer, numeric, scoped, validate_snapshot)

REQUEST_TIMEOUT = (3, 5)
MAX_METRICS_BYTES = 1_000_000
METRIC_MAX_AGE = 45
BAD_WAIT = {"CrashLoopBackOff", "ImagePullBackOff", "ErrImagePull", "CreateContainerConfigError",
            "CreateContainerError", "RunContainerError", "InvalidImageName"}


def metadata(obj, namespace, name=None):
    m = obj.metadata
    checked(m.namespace == namespace and identifier(m.name) and identifier(m.uid)
            and (name is None or m.name == name))
    return m


def controller(obj, kind):
    owners = [o for o in (obj.metadata.owner_references or []) if o.controller is True]
    checked(len(owners) == 1 and owners[0].api_version == "apps/v1" and owners[0].kind == kind
            and identifier(owners[0].name) and identifier(owners[0].uid))
    return owners[0]


def replica_health(obj, meta):
    desired, ready = obj.spec.replicas, obj.status.ready_replicas
    if ready is None and integer(desired):
        ready = 0
    if not integer(desired) or not integer(ready):
        return "unknown", desired if integer(desired) else None, ready if integer(ready) else None
    if obj.status.observed_generation != meta.generation or meta.deletion_timestamp is not None:
        return "pending", desired, ready
    return ("healthy" if ready == desired and desired > 0 else "pending" if desired == 0
            else "degraded" if ready > 0 else "failed"), desired, ready


def replica_resource(obj, meta):
    health, desired, ready = replica_health(obj, meta)
    return {"uid": meta.uid, "name": meta.name, "health": health, "desired": desired, "ready": ready}


def pod_projection(obj, meta, owner):
    status = obj.status
    phase = status.phase if status.phase in PHASES else "Unknown"
    expected = {c.name for c in (obj.spec.containers or [])}
    statuses = status.container_statuses or []
    checked(0 < len(expected) <= 100 and len(statuses) <= 100
            and len(statuses) == len({c.name for c in statuses})
            and all(c.name in expected and integer(c.restart_count) for c in statuses))
    restarts = sum(c.restart_count for c in statuses)
    checked(integer(restarts))
    ready = sum(c.ready is True for c in statuses)
    ready_condition = any(c.type == "Ready" and c.status == "True" for c in (status.conditions or []))
    failed = any(c.state is not None and (
        (c.state.waiting is not None and c.state.waiting.reason in BAD_WAIT)
        or (c.state.terminated is not None and c.state.terminated.exit_code != 0))
        for c in statuses)
    if meta.deletion_timestamp is not None:
        health = "pending"
    elif phase == "Failed" or failed:
        health = "failed"
    elif phase == "Running" and ready_condition and ready == len(expected):
        health = "healthy"
    elif phase == "Running":
        health = "degraded"
    elif phase == "Pending":
        health = "pending"
    else:
        health = "unknown"
    created = meta.creation_timestamp
    checked(isinstance(created, datetime.datetime) and created.tzinfo is not None)
    node = obj.spec.node_name
    checked(node is None or identifier(node))
    return {"uid": meta.uid, "name": meta.name, "replicaset_uid": owner.uid,
            "node": node, "health": health, "phase": phase, "ready": ready, "containers": len(expected),
            "restarts": restarts, "created_at": created.timestamp(), "metrics": dict.fromkeys(METRICS)}


class KubernetesTopology:
    def __init__(self, core, apps):
        self.core, self.apps = core, apps

    @classmethod
    def connect(cls, *, context=None, in_cluster=False):
        # Existing verified-TLS, no redirect/retry, explicit identity setup.
        adapter = KubernetesRecovery.connect(context=context, in_cluster=in_cluster)
        return cls(adapter.core, adapter.apps)

    def inspect(self, namespace, service, cluster):
        scoped(namespace, service, cluster)
        kw = {"_request_timeout": REQUEST_TIMEOUT}
        svc = self.core.read_namespaced_service(service, namespace, **kw)
        sm = metadata(svc, namespace, service)
        checked(svc.spec.selector == {"app": service})
        dep = self.apps.read_namespaced_deployment(service, namespace, **kw)
        dm = metadata(dep, namespace, service)
        checked(dep.spec.selector.match_labels == {"app": service} and not dep.spec.selector.match_expressions)
        deployment = replica_resource(dep, dm)
        response = self.core.list_namespaced_pod(namespace, label_selector=f"app={service}", limit=MAX_PODS, **kw)
        checked(not getattr(response.metadata, "_continue", None) and len(response.items) <= MAX_PODS)
        replica_sets = {}
        pods = []
        # Only ReplicaSets controlling actual selected pods; no namespace-wide
        # ReplicaSet list or other resource types.
        for pod in response.items:
            pm = metadata(pod, namespace)
            labels = pm.labels or {}
            checked(labels.get("app") == service)
            owner = controller(pod, "ReplicaSet")
            if owner.uid not in replica_sets:
                checked(len(replica_sets) < MAX_REPLICASETS)
                rs = self.apps.read_namespaced_replica_set(owner.name, namespace, **kw)
                rm = metadata(rs, namespace, owner.name)
                checked(rm.uid == owner.uid)
                parent = controller(rs, "Deployment")
                checked(parent.name == dm.name and parent.uid == dm.uid)
                selector = rs.spec.selector
                checked(selector.match_labels and selector.match_labels.get("app") == service
                        and not selector.match_expressions)
                replica_sets[owner.uid] = (replica_resource(rs, rm), selector.match_labels)
            projection, selector = replica_sets[owner.uid]
            checked(owner.name == projection["name"] and all(labels.get(k) == v for k, v in selector.items()))
            pods.append(pod_projection(pod, pm, owner))
        ready_pods = sum(p["health"] == "healthy" for p in pods)
        health = ("pending" if sm.deletion_timestamp is not None else
                  "healthy" if pods and ready_pods == len(pods) else
                  "degraded" if ready_pods else "failed" if pods else "pending")
        return {"namespace": namespace, "service": service, "cluster": cluster,
                "service_resource": {"uid": sm.uid, "name": sm.name, "health": health},
                "deployment": deployment, "replica_sets": sorted((v[0] for v in replica_sets.values()), key=lambda r: r["name"]),
                "pods": sorted(pods, key=lambda p: p["name"])}


class TopologyPrometheus:
    """Fixed instant-vector queries; only scoped verified pod identities.

    Metrics are observational and nullable. Prometheus is operator-bound to
    the same single cluster; never use these metrics as a remediation gate.
    """
    def __init__(self, url, *, session=None):
        parts = urlsplit(url)
        checked(parts.scheme in ("http", "https") and bool(parts.hostname)
                and parts.username is None and parts.password is None and not parts.query and not parts.fragment
                and (parts.scheme == "https" or parts.hostname in ("localhost", "127.0.0.1", "::1")))
        self.url = url.rstrip("/") + "/api/v1/query"
        self.session = session or requests.Session()
        self.session.trust_env = False

    def _vector(self, query, at, namespace, service, names, *, workload=True):
        with self.session.get(self.url, params={"query": query, "time": at}, timeout=REQUEST_TIMEOUT,
                              allow_redirects=False, stream=True) as response:
            checked(response.status_code == 200)
            body = bytearray()
            for part in response.iter_content(chunk_size=65536):
                body.extend(part)
                checked(len(body) <= MAX_METRICS_BYTES)
        data = json.loads(body)
        checked(data.get("status") == "success" and not data.get("warnings") and not data.get("infos"))
        vector = data["data"]
        checked(vector["resultType"] == "vector" and isinstance(vector["result"], list)
                and len(vector["result"]) <= len(names))
        results = {}
        for item in vector["result"]:
            labels, point = item["metric"], item["value"]
            pod = labels.get("pod")
            checked(labels.get("namespace") == namespace and pod in names and pod not in results
                    and (not workload or labels.get("service") == service)
                    and isinstance(point, list) and len(point) == 2
                    and type(point[0]) in (float, int) and abs(point[0] - at) <= .01 and isinstance(point[1], str))
            if workload and "pod_uid" in labels:
                checked(isinstance(names, dict) and labels["pod_uid"] == names[pod]["uid"])
            val = float(point[1])
            checked(numeric(val))
            results[pod] = val
        return results

    def inspect(self, graph, at):
        n, service = graph["namespace"], graph["service"]
        pods = {p["name"]: p for p in graph["pods"]}
        if not pods:
            return "partial"
        # Explicit namespace and exact escaped alternatives from verified K8s
        # names. No user-supplied query fragments.
        pod_re = "(" + "|".join(re.escape(p) for p in pods) + ")"
        common = f'namespace={json.dumps(n)},pod=~{json.dumps(pod_re)}'
        workload = common + f',service={json.dumps(service)},job={json.dumps(service)}'
        cadvisor = common + ',job="kubelet",metrics_path="/metrics/cadvisor",container!="",container!="POD"'
        def metric(name, selector):
            return name + "{" + selector + "}"
        http = metric("http_requests_total", workload + ',status=~"[1-5][0-9][0-9]"')
        errors = metric("http_requests_total", workload + ',status=~"5[0-9][0-9]"')
        cpu = metric("container_cpu_usage_seconds_total", cadvisor)
        mem = metric("container_memory_working_set_bytes", cadvisor)
        up = metric("up", workload)
        wgroup, cgroup = "by (namespace,service,pod,pod_uid)", "by (namespace,pod)"
        pairs = (
            ("scrape_up", up, f"timestamp({up})", True, 0),
            ("http_rps", f"sum {wgroup} (rate({http}[2m]))", f"min {wgroup} (timestamp({http}))", True, 120),
            ("http_5xx_rps", f"sum {wgroup} (rate({errors}[2m]))", f"min {wgroup} (timestamp({errors}))", True, 120),
            ("cpu_cores", f"sum {cgroup} (rate({cpu}[2m]))", f"min {cgroup} (timestamp({cpu}))", False, 120),
            ("memory_bytes", f"sum {cgroup} ({mem})", f"min {cgroup} (timestamp({mem}))", False, 0),
        )
        valid = 0
        for key, query, freshness, is_workload, window in pairs:
            try:
                values = self._vector(query, at, n, service, pods, workload=is_workload)
                times = self._vector(freshness, at, n, service, pods, workload=is_workload)
            except (requests.RequestException, ValueError, OverflowError, KeyError, TypeError, AttributeError):
                # An unavailable endpoint or malformed group is not green/zero.
                continue
            for name, value in values.items():
                t = times.get(name)
                created = pods[name]["created_at"]
                if (t is not None and max(at - METRIC_MAX_AGE, created) <= t <= at
                        and created <= at - window and (key != "scrape_up" or value in (0, 1))):
                    pods[name]["metrics"][key] = value
                    valid += 1
        return ("available" if valid == len(pods) * len(METRICS) else "partial" if valid else "unavailable")


def collect(namespace, service, cluster, kubernetes, prometheus=None, *, clock=time.time):
    graph = kubernetes.inspect(namespace, service, cluster)
    at = clock()
    graph["prometheus_status"] = prometheus.inspect(graph, at) if prometheus else "disabled"
    graph["observed_at"] = at  # Kubernetes observation timestamp, never refreshed by delayed metrics
    validate_snapshot(graph, namespace, service, cluster)
    return graph
