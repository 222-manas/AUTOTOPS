"""Read-only recovery verification against a bound Kubernetes+Prometheus target."""
import datetime
import json
import math
import time
from urllib.parse import urlsplit

import requests
from kubernetes import client, config
from kubernetes.client.exceptions import ApiException
from urllib3.util.retry import Retry

from .fixer.kubernetes_remediation import (
    MAX_PODS, OPT_IN, REQUEST_TIMEOUT, SafeguardDenied, _complete_list, _controller,
    _identity, _ready, _require, _selector_matches,
)
from .recovery_store import TRAFFIC_WINDOW, MAX_SAMPLE_AGE, valid_observation


class KubernetesRecovery:
    """No mutation methods or eviction permission are needed by this adapter."""
    def __init__(self, core, apps):
        self.core, self.apps = core, apps

    @classmethod
    def connect(cls, *, context=None, in_cluster=False):
        if bool(context) == bool(in_cluster):
            raise ValueError("Choose explicit cluster context or in-cluster identity.")
        cfg = client.Configuration()
        if in_cluster:
            config.load_incluster_config(client_configuration=cfg)
        else:
            config.load_kube_config(context=context, client_configuration=cfg)
        _require(cfg.verify_ssl is True and cfg.host.startswith("https://"), "TLSVerificationRequired")
        cfg.debug = False
        cfg.retries = Retry(total=0, connect=0, read=0, redirect=0, status=0, other=0)
        api_client = client.ApiClient(cfg)
        return cls(client.CoreV1Api(api_client), client.AppsV1Api(api_client))

    def inspect(self, plan, dispatch_at):
        n, service = plan["namespace"], plan["service"]
        timeout = {"_request_timeout": REQUEST_TIMEOUT}
        # Selector absence is insufficient: a pod might have been relabelled.
        try:
            self.core.read_namespaced_pod(plan["pod_name"], n, **timeout)
        except ApiException as exc:
            if exc.status != 404:
                raise
        else:
            raise SafeguardDenied("OriginalPodStillExists")
        svc = self.core.read_namespaced_service(service, n, **timeout)
        _identity(svc, n, service, plan["service_uid"])
        _require(svc.spec.selector == {"app": service}, "ServiceSelectorMismatch")
        dep = self.apps.read_namespaced_deployment(service, n, **timeout)
        dm = _identity(dep, n, service, plan["deployment_uid"])
        desired = plan["desired_replicas"]
        ds = dep.status
        _require(dm.generation == plan["deployment_generation"]
                 and dep.spec.replicas == desired and not dep.spec.paused
                 and (dm.labels or {}).get(OPT_IN) == "true"
                 and (dep.spec.template.metadata.labels or {}).get(OPT_IN) == "true"
                 and dep.spec.selector.match_labels == {"app": service} and not dep.spec.selector.match_expressions
                 and ds.observed_generation == dm.generation
                 and ds.updated_replicas == ds.replicas == ds.available_replicas == desired,
                 "DeploymentNotRecoveredOrChanged")
        items = _complete_list(self.core.list_namespaced_pod(
            n, label_selector=f"app={service}", limit=MAX_PODS, **timeout))
        _require(len(items) == desired, "UnexpectedServicePodCount")
        owners = [_controller(pod, "ReplicaSet") for pod in items]
        _require(all(o.uid == plan["replicaset_uid"] and o.name == owners[0].name for o in owners),
                 "ReplicaSetChanged")
        rs = self.apps.read_namespaced_replica_set(owners[0].name, n, **timeout)
        rm = _identity(rs, n, owners[0].name, plan["replicaset_uid"])
        owner = _controller(rs, "Deployment")
        _require(owner.uid == dm.uid and owner.name == dm.name, "DeploymentOwnerChanged")
        rss = rs.status
        _require(rs.spec.replicas == desired and rss.observed_generation == rm.generation
                 and rss.replicas == rss.ready_replicas == desired, "ReplicaSetNotRecovered")
        pods = []
        for pod in items:
            pm = _identity(pod, n)
            labels = pm.labels or {}
            _require(labels.get("app") == service and labels.get(OPT_IN) == "true"
                     and _selector_matches(rs.spec.selector, labels) and _ready(pod), "PodNotReady")
            statuses = pod.status.container_statuses
            _require(len(statuses) == len({s.name for s in statuses})
                     and all(type(s.restart_count) is int and s.restart_count >= 0
                             and s.state is not None and s.state.running is not None
                             for s in statuses), "ContainerNotRunning")
            _require(isinstance(pm.creation_timestamp, datetime.datetime)
                     and pm.creation_timestamp.tzinfo is not None, "PodCreationTimeMissing")
            created = pm.creation_timestamp.timestamp()
            restarts = {s.name: s.restart_count for s in statuses}
            _require(plan["container"] in restarts, "AffectedContainerMissing")
            if pm.uid not in plan["healthy_sibling_uids"]:
                _require(created >= dispatch_at and not any(restarts.values()), "ReplacementNotFreshOrRestarting")
            pods.append({"name": pm.name, "uid": pm.uid, "created_at": created, "restarts": restarts})
        uids = {p["uid"] for p in pods}
        siblings = set(plan["healthy_sibling_uids"])
        _require(len(uids) == desired and len({p["name"] for p in pods}) == desired
                 and plan["pod_uid"] not in uids and plan["pod_name"] not in {p["name"] for p in pods}
                 and siblings <= uids and len(uids - siblings) == 1, "ReplacementIdentityUnverified")
        return sorted(pods, key=lambda p: p["name"])


class PrometheusRecovery:
    """Scoped, fresh per-pod scrape and HTTP counter evidence; no ad hoc queries."""
    def __init__(self, url, *, session=None):
        parts = urlsplit(url)
        if (parts.scheme not in ("http", "https") or not parts.hostname or parts.username is not None
                or parts.password is not None or parts.query or parts.fragment
                or (parts.scheme == "http" and parts.hostname not in ("localhost", "127.0.0.1", "::1"))):
            raise ValueError("Use verified HTTPS Prometheus or an explicit local HTTP endpoint (no URL credentials).")
        self.url = url.rstrip("/") + "/api/v1/query"
        self.session = session or requests.Session()
        self.session.trust_env = False

    def _vector(self, query, evaluate_at, namespace, service, names, *, aggregate=False):
        with self.session.get(self.url, params={"query": query, "time": evaluate_at},
                              timeout=(3, 5), allow_redirects=False, stream=True) as response:
            _require(response.status_code == 200, "PrometheusHTTPError")
            # Bounded response and no untrusted response bodies in logs.
            data = bytearray()
            for chunk in response.iter_content(chunk_size=65536):
                data.extend(chunk)
                _require(len(data) <= 2_000_000, "PrometheusResponseTooLarge")
            payload = json.loads(data)
        _require(payload.get("status") == "success" and not payload.get("warnings") and not payload.get("infos"),
                 "PrometheusQueryUncertain")
        result = payload["data"]
        _require(result["resultType"] == "vector" and isinstance(result["result"], list)
                 and len(result["result"]) == len(names), "PrometheusSeriesMissingOrDuplicate")
        values = {}
        labels = {}
        for sample in result["result"]:
            metric = sample["metric"]
            pod = metric.get("pod")
            _require(metric.get("namespace") == namespace and metric.get("service") == service
                     and pod in names and pod not in values
                     and (aggregate or metric.get("job") == service), "PrometheusScopeMismatch")
            point = sample["value"]
            _require(isinstance(point, list) and len(point) == 2
                     and type(point[0]) in (int, float) and abs(point[0] - evaluate_at) <= 0.01
                     and isinstance(point[1], str), "PrometheusEvaluationTimeMismatch")
            val = float(point[1])
            _require(math.isfinite(val), "PrometheusNonFiniteValue")
            values[pod] = val
            labels[pod] = {k: v for k, v in metric.items() if k != "__name__"}
        return values, labels

    def inspect(self, plan, pods, dispatch_at, evaluate_at, *, require_uid=False):
        _require(evaluate_at - max(dispatch_at, *(p["created_at"] for p in pods)) >= TRAFFIC_WINDOW,
                 "WaitingForPostDispatchTraffic")
        n, service = plan["namespace"], plan["service"]
        names = {p["name"] for p in pods}
        # Names come from Kubernetes and the persisted, validated target. JSON
        # quoting keeps these literal matchers even if a label is malformed.
        selector = f'namespace={json.dumps(n)},service={json.dumps(service)},job={json.dumps(service)}'
        up = "up{" + selector + "}"
        all_http = 'http_requests_total{' + selector + ',status=~"[1-5][0-9][0-9]"}'
        ok_http = 'http_requests_total{' + selector + ',status=~"2[0-9][0-9]"}'
        grouping = "by (namespace,service,pod,pod_uid)"
        def vector(query, aggregate=False):
            values, labels = self._vector(query, evaluate_at, n, service, names, aggregate=aggregate)
            for pod in pods:
                metric = labels[pod["name"]]
                if require_uid or "pod_uid" in metric:
                    _require(metric.get("pod_uid") == pod["uid"], "PrometheusPodIdentityMismatch")
            return values, labels
        health, health_labels = vector(up)
        scrape, scrape_labels = vector(f"timestamp({up})")
        _require(health_labels == scrape_labels and all(v == 1 for v in health.values()), "PrometheusTargetDownOrChanged")
        total, _ = vector(f"sum {grouping} (increase({all_http}[{TRAFFIC_WINDOW}s]))", True)
        success, _ = vector(f"sum {grouping} (increase({ok_http}[{TRAFFIC_WINDOW}s]))", True)
        freshness, _ = vector(f"min {grouping} (timestamp({all_http}))", True)
        fresh_success, _ = vector(f"min {grouping} (timestamp({ok_http}))", True)
        result = []
        for pod in sorted(names):
            sample_at = min(scrape[pod], freshness[pod], fresh_success[pod])
            _require(all(evaluate_at - MAX_SAMPLE_AGE < x <= evaluate_at
                         for x in (scrape[pod], freshness[pod], fresh_success[pod]))
                     and evaluate_at - sample_at < MAX_SAMPLE_AGE
                     and 1 <= success[pod] <= total[pod] <= 1e12
                     and success[pod] / total[pod] >= .90, "PrometheusTrafficUnhealthyOrStale")
            result.append({"pod": pod, "sample_at": sample_at, "requests": total[pod], "successful": success[pod]})
        return result


def observe(plan, dispatch_at, claimed_at, kubernetes, prometheus, *, clock=time.time):
    """Bracket telemetry with two matching Kubernetes reads."""
    first = kubernetes.inspect(plan, dispatch_at)
    evaluate_at = clock()
    metrics = prometheus.inspect(plan, first, dispatch_at, evaluate_at)
    second = kubernetes.inspect(plan, dispatch_at)
    _require(first == second, "WorkloadChangedDuringRecoveryCheck")
    now = clock()
    observation = {"pods": second, "prometheus": metrics, "observed_at": now, "evaluated_at": evaluate_at}
    _require(valid_observation(plan, dispatch_at, claimed_at, now, observation), "ObservationInvalid")
    return observation
