"""Narrow, opt-in Kubernetes remediation: graceful eviction of one failing pod.

No arbitrary commands, deployment patches, scaling, force deletion or rollback.
API calls are explicit and only the orchestration module invokes a real eviction.
"""
from kubernetes import client, config
from urllib3.util.retry import Retry

REQUEST_TIMEOUT = (3, 5)
OPT_IN = "autotops.io/remediation-enabled"
MAX_PODS = 100


class SafeguardDenied(ValueError):
    """A stable operational code, never an API response body."""
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def _require(condition, code):
    if not condition:
        raise SafeguardDenied(code)


def _identity(obj, namespace, name=None, uid=None):
    meta = obj.metadata
    _require(meta.namespace == namespace and isinstance(meta.uid, str) and bool(meta.uid)
             and isinstance(meta.resource_version, str) and bool(meta.resource_version)
             and (name is None or meta.name == name) and (uid is None or meta.uid == uid)
             and meta.deletion_timestamp is None, "ResourceIdentityChanged")
    return meta


def _controller(obj, kind):
    owners = [o for o in (obj.metadata.owner_references or []) if o.controller is True]
    _require(len(owners) == 1 and owners[0].kind == kind and owners[0].api_version == "apps/v1"
             and bool(owners[0].name) and bool(owners[0].uid), "UnknownWorkloadOwner")
    return owners[0]


def _selector_matches(selector, labels):
    return (selector is not None and bool(selector.match_labels)
            and not selector.match_expressions
            and all(labels.get(k) == v for k, v in selector.match_labels.items()))


def _complete_list(response):
    _require(not getattr(response.metadata, "_continue", None), "IncompleteResourceList")
    return response.items


def _ready(pod):
    statuses = pod.status.container_statuses or []
    spec_names = {c.name for c in (pod.spec.containers or [])}
    return (pod.metadata.deletion_timestamp is None and pod.status.phase == "Running"
            and any(c.type == "Ready" and c.status == "True" for c in (pod.status.conditions or []))
            and bool(spec_names) and {c.name for c in statuses} == spec_names
            and all(c.ready is True for c in statuses))


class KubernetesRemediation:
    def __init__(self, core, apps, policy):
        self.core, self.apps, self.policy = core, apps, policy

    @classmethod
    def connect(cls, *, context=None, in_cluster=False):
        if bool(context) == bool(in_cluster):
            raise ValueError("Choose an explicit kubeconfig context or in-cluster identity.")
        cfg = client.Configuration()
        if in_cluster:
            config.load_incluster_config(client_configuration=cfg)
        else:
            config.load_kube_config(context=context, client_configuration=cfg)
        _require(cfg.verify_ssl is True and cfg.host.startswith("https://"), "TLSVerificationRequired")
        cfg.debug = False
        # Never retry or follow redirects for a potentially mutating request.
        cfg.retries = Retry(total=0, connect=0, read=0, redirect=0, status=0, other=0)
        api_client = client.ApiClient(cfg)
        return cls(client.CoreV1Api(api_client), client.AppsV1Api(api_client), client.PolicyV1Api(api_client))

    def preflight(self, target):
        """Read and bind the whole approved target; fail closed on missing data."""
        n, service = target.namespace, target.service
        timeout = {"_request_timeout": REQUEST_TIMEOUT}
        pod = self.core.read_namespaced_pod(target.pod_name, n, **timeout)
        pm = _identity(pod, n, target.pod_name, target.pod_uid)
        labels = pm.labels or {}
        _require(labels.get("app") == service and labels.get(OPT_IN) == "true"
                 and pod.status.phase == "Running", "PodNotOptedInOrRunning")
        names = [c.name for c in (pod.spec.containers or [])]
        statuses = [c for c in (pod.status.container_statuses or []) if c.name == target.container]
        _require(names.count(target.container) == 1 and len(statuses) == 1,
                 "AffectedContainerNotFound")
        status = statuses[0]
        waiting = status.state.waiting if status.state else None
        _require(status.ready is False and waiting is not None and waiting.reason == "CrashLoopBackOff"
                 and type(status.restart_count) is int and status.restart_count >= target.restart_count,
                 "FailureNoLongerMatches")
        service_obj = self.core.read_namespaced_service(service, n, **timeout)
        sm = _identity(service_obj, n, service)
        _require(service_obj.spec.selector == {"app": service}, "ServiceSelectorMismatch")
        rs_owner = _controller(pod, "ReplicaSet")
        rs = self.apps.read_namespaced_replica_set(rs_owner.name, n, **timeout)
        rm = _identity(rs, n, rs_owner.name, rs_owner.uid)
        _require(_selector_matches(rs.spec.selector, labels), "ReplicaSetSelectorMismatch")
        dep_owner = _controller(rs, "Deployment")
        # Reviewer scope is the service; this initial adapter requires the
        # Deployment to have exactly the same name, not an arbitrary owner.
        _require(dep_owner.name == service, "DeploymentScopeMismatch")
        dep = self.apps.read_namespaced_deployment(service, n, **timeout)
        dm = _identity(dep, n, service, dep_owner.uid)
        _require((dm.labels or {}).get(OPT_IN) == "true" and
                 (dep.spec.template.metadata.labels or {}).get(OPT_IN) == "true" and
                 (dep.spec.template.metadata.labels or {}).get("app") == service and
                 dep.spec.selector.match_labels == {"app": service} and not dep.spec.selector.match_expressions,
                 "DeploymentNotOptedIn")
        desired = dep.spec.replicas
        ds, rss = dep.status, rs.status
        _require(type(desired) is int and 2 <= desired <= MAX_PODS and not dep.spec.paused
                 and type(dm.generation) is int and ds.observed_generation == dm.generation
                 and ds.updated_replicas == desired and ds.replicas == desired
                 and type(ds.available_replicas) is int and ds.available_replicas >= desired - 1
                 and rs.spec.replicas == desired and type(rm.generation) is int
                 and rss.observed_generation == rm.generation
                 and rss.replicas == desired and type(rss.ready_replicas) is int
                 and rss.ready_replicas >= desired - 1, "UnsafeReplicaCountOrRollout")
        pods = _complete_list(self.core.list_namespaced_pod(
            n, label_selector=f"app={service}", limit=MAX_PODS, **timeout))
        _require(len(pods) == desired, "UnexpectedServicePodCount")
        siblings = []
        found = 0
        seen_uids = set()
        for item in pods:
            im = _identity(item, n)
            owner = _controller(item, "ReplicaSet")
            _require(owner.uid == rm.uid and owner.name == rm.name
                     and (im.labels or {}).get("app") == service
                     and (im.labels or {}).get(OPT_IN) == "true"
                     and im.uid not in seen_uids, "UnexpectedServicePodOwner")
            seen_uids.add(im.uid)
            if im.uid == target.pod_uid:
                _require(im.name == pm.name and im.resource_version == pm.resource_version,
                         "PodChangedDuringPreflight")
                found += 1
            elif _ready(item):
                siblings.append(im.uid)
        _require(found == 1 and len(siblings) == desired - 1, "InsufficientHealthySiblings")

        budgets = _complete_list(self.policy.list_namespaced_pod_disruption_budget(n, limit=MAX_PODS, **timeout))
        matching = [b for b in budgets if b.spec.selector is not None
                    and b.spec.selector.match_labels == {"app": service} and not b.spec.selector.match_expressions]
        _require(len(matching) == 1, "RequiredDisruptionBudgetMissing")
        budget = matching[0]
        bm = _identity(budget, n)
        bs = budget.status
        minimum = budget.spec.min_available
        _require(type(minimum) is int and 1 <= minimum <= desired - 1
                 and budget.spec.max_unavailable is None
                 and type(bm.generation) is int and bs.observed_generation == bm.generation
                 and bs.expected_pods == desired and type(bs.current_healthy) is int
                 and bs.current_healthy >= minimum and type(bs.desired_healthy) is int
                 and bs.desired_healthy >= minimum, "DisruptionBudgetNotReady")
        # A server-side dry-run and real admission check still determine actual
        # eviction permission, including other budgets/admission policies.
        return {
            "cluster": target.cluster, "namespace": n, "service": service,
            "pod_name": pm.name, "pod_uid": pm.uid, "pod_resource_version": pm.resource_version,
            "container": target.container, "service_uid": sm.uid, "service_resource_version": sm.resource_version,
            "replicaset_uid": rm.uid, "replicaset_resource_version": rm.resource_version,
            "deployment_uid": dm.uid, "deployment_resource_version": dm.resource_version,
            "deployment_generation": dm.generation, "desired_replicas": desired,
            "healthy_siblings": len(siblings), "healthy_sibling_uids": sorted(siblings),
            "pdb_uid": bm.uid, "pdb_resource_version": bm.resource_version, "pdb_min_available": minimum,
            "observed_restart_count": status.restart_count,
        }

    def evict(self, plan, *, dry_run=True):
        """One exact UID/resourceVersion-preconditioned, graceful eviction."""
        opts = client.V1DeleteOptions(
            preconditions=client.V1Preconditions(uid=plan["pod_uid"], resource_version=plan["pod_resource_version"]),
            dry_run=["All"] if dry_run else None,
        )
        body = client.V1Eviction(api_version="policy/v1", kind="Eviction",
                                 metadata=client.V1ObjectMeta(name=plan["pod_name"], namespace=plan["namespace"]),
                                 delete_options=opts)
        kwargs = {"dry_run": "All"} if dry_run else {}
        response = self.core.create_namespaced_pod_eviction(
            plan["pod_name"], plan["namespace"], body, _request_timeout=REQUEST_TIMEOUT,
            _preload_content=False, **kwargs)
        # The API returns a Status; do not deserialize it as an Eviction or
        # treat an unexpected response as proof of recovery.
        try:
            _require(type(response.status) is int and 200 <= response.status <= 299, "UnexpectedEvictionResponse")
        finally:
            response.close()
            response.release_conn()
