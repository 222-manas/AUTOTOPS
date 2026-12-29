"""Read-only Kubernetes collector; credentials are loaded lazily at runtime."""
import os
import re
from functools import lru_cache

from kubernetes import client, config
from kubernetes.client.exceptions import ApiException

REQUEST_TIMEOUT = (5, 10)
ANSI = re.compile(r"\x1b\[[0-9;]*m")


@lru_cache(maxsize=1)
def get_api():
    if "AUTOTOPS_WATCH_CONTEXT" in os.environ:
        context = os.environ["AUTOTOPS_WATCH_CONTEXT"]
        if not context.strip():
            raise ValueError("Empty Kubernetes context")
        from ai_work.ai_pipeline.recovery_probe import KubernetesRecovery
        return KubernetesRecovery.connect(context=context).core
    try:
        config.load_incluster_config()
    except config.ConfigException:
        config.load_kube_config()
    return client.CoreV1Api()


def get_pods(namespace, app_label):
    return get_api().list_namespaced_pod(
        namespace, label_selector=f"app={app_label}", _request_timeout=REQUEST_TIMEOUT,
    ).items


def _iso(value):
    return value.isoformat() if value is not None else None


def pod_status(pod):
    containers = []
    for cs in (pod.status.init_container_statuses or []) + (pod.status.container_statuses or []):
        waiting = cs.state.waiting if cs.state else None
        terminated = cs.state.terminated if cs.state else None
        last = cs.last_state.terminated if cs.last_state else None
        containers.append({
            "name": cs.name,
            "ready": cs.ready,
            "restart_count": cs.restart_count,
            "waiting_reason": waiting.reason if waiting else None,
            "terminated_reason": terminated.reason if terminated else None,
            "terminated_at": _iso(terminated.finished_at) if terminated else None,
            "last_terminated_reason": last.reason if last else None,
            "last_terminated_at": _iso(last.finished_at) if last else None,
            "last_exit_code": last.exit_code if last else None,
        })
    return {
        "name": pod.metadata.name,
        "uid": str(pod.metadata.uid),
        "phase": pod.status.phase,
        "containers": containers,
    }


def get_events(namespace, pod_name, *, uid=None, limit=10):
    selector = f"involvedObject.uid={uid}" if uid else f"involvedObject.name={pod_name}"
    events = get_api().list_namespaced_event(
        namespace, field_selector=selector, _request_timeout=REQUEST_TIMEOUT,
    ).items

    def when(event):
        timestamp = event.last_timestamp or event.event_time or event.metadata.creation_timestamp
        return timestamp.timestamp() if timestamp else 0

    events.sort(key=when, reverse=True)
    return [
        {"type": e.type, "reason": e.reason, "message": e.message, "count": e.count}
        for e in events[:limit]
    ]


def get_logs(namespace, pod_name, *, container=None, prefer_previous=False, lines=30):
    noise = ("GET /health", "GET /metrics")
    order = (True, False) if prefer_previous else (False, True)
    last_error = None
    successful_read = False
    for previous in order:
        try:
            text = get_api().read_namespaced_pod_log(
                pod_name, namespace, container=container, tail_lines=300,
                limit_bytes=65536, previous=previous, _request_timeout=REQUEST_TIMEOUT,
            )
            successful_read = True
            text = ANSI.sub("", text)
            useful = [line[:1024] for line in text.splitlines()
                      if line.strip() and not any(n in line for n in noise)]
            if useful:
                return useful[-lines:]
        except ApiException as exc:
            last_error = exc
            # Missing previous container logs is common. Never conceal auth failures.
            if exc.status not in (400, 404):
                raise
    if not successful_read and last_error is not None:
        raise last_error
    return []
