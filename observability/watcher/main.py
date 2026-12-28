"""Monitor explicitly configured workloads; never change cluster state."""
import logging
import time

if __package__:
    from . import rules
    from .collectors import k8s
    from .incident import create_incident, next_incident_id, write_incident
    from .settings import Settings
else:
    import rules
    from collectors import k8s
    from incident import create_incident, next_incident_id, write_incident
    from settings import Settings

LOG = logging.getLogger("autotops.watcher")


class Watcher:
    def __init__(self, settings, *, collector=k8s, clock=time.monotonic):
        self.settings = settings
        self.collector = collector
        self.clock = clock
        self.reported = {}
        self.oom_seen = {}

    def _collect(self, target, status, container, *, prefer_previous=False):
        """Keep detection evidence even if supplementary sources are unavailable."""
        evidence = {"kubernetes_events": [], "logs": [], "collection_errors": []}
        name, uid = status["name"], status["uid"]
        try:
            evidence["kubernetes_events"] = self.collector.get_events(
                target.namespace, name, uid=uid,
            )
        except Exception as exc:
            evidence["collection_errors"].append(f"events:{type(exc).__name__}")
        try:
            evidence["logs"] = self.collector.get_logs(
                target.namespace, name, container=container, prefer_previous=prefer_previous,
            )
        except Exception as exc:
            evidence["collection_errors"].append(f"logs:{type(exc).__name__}")
        return evidence

    def _publish(self, target, kind, severity, evidence):
        incident = create_incident(
            next_incident_id(), target.service, target.namespace, kind, severity, evidence,
        )
        path = write_incident(self.settings.out_dir, incident)
        LOG.info("Incident %s %s %s/%s -> %s", incident["incident_id"], kind,
                 target.namespace, target.service, path.name)

    def _ready(self, key):
        last = self.reported.get(key)
        return last is None or self.clock() - last >= self.settings.cooldown

    def _pod_signals(self, target, status):
        emitted = 0
        for container in status["containers"]:
            name = container["name"]
            identity = (target, status["uid"], name)
            crash_key = (*identity, "CrashLoopBackOff")
            if rules.check_crashloop({"containers": [container]}):
                if self._ready(crash_key):
                    evidence = self._collect(target, status, name, prefer_previous=True)
                    evidence.update(pod_status=status, metrics={"restart_count": container["restart_count"]},
                                    affected_container=name)
                    self._publish(target, "CrashLoopBackOff", "HIGH", evidence)
                    self.reported[crash_key] = self.clock()
                    emitted += 1
            else:
                self.reported.pop(crash_key, None)

            marker = rules.oom_event(container)
            if marker is not None and self.oom_seen.get(identity) != marker:
                evidence = self._collect(
                    target, status, name,
                    prefer_previous=container.get("terminated_reason") != "OOMKilled",
                )
                evidence.update(pod_status=status, metrics={"restart_count": container["restart_count"]},
                                affected_container=name)
                self._publish(target, "OOMKilled", "HIGH", evidence)
                self.oom_seen[identity] = marker
                emitted += 1
        return emitted

    def _http_signal(self, target, statuses, pod_collection_failed):
        key = (target, "HighHTTP5xxRate")
        severity, metrics = rules.check_5xx(
            target.namespace, target.service, min_errors=self.settings.min_errors,
            error_ratio=self.settings.error_ratio,
        )
        if not metrics["telemetry_available"]:
            LOG.warning("Missing HTTP telemetry for %s/%s", target.namespace, target.service)
            return 0  # Unknown is not recovery; preserve the existing cooldown.
        if severity is None:
            self.reported.pop(key, None)
            return 0
        if not self._ready(key):
            return 0

        evidence = {
            "pod_status": {"pods": statuses[:20], "observed_pod_count": len(statuses)},
            "kubernetes_events": [], "logs": [], "metrics": metrics, "collection_errors": [],
        }
        if pod_collection_failed:
            evidence["collection_errors"].append("pod_collection_failed")
        # Bound supplementary evidence and preserve its source. HTTP metrics are service-wide.
        for status in statuses[:5]:
            for container in status["containers"][:2]:
                collected = self._collect(target, status, container["name"])
                source = f"{status['name']}/{container['name']}"
                evidence["logs"].extend(f"{source}: {line}" for line in collected["logs"])
                evidence["kubernetes_events"].extend(
                    dict(event, pod=status["name"]) for event in collected["kubernetes_events"]
                )
                evidence["collection_errors"].extend(
                    f"{source}:{error}" for error in collected["collection_errors"]
                )
        if len(evidence["logs"]) > 60:
            evidence["logs"] = evidence["logs"][:60]
            evidence["collection_errors"].append("logs_truncated")
        self._publish(target, "HighHTTP5xxRate", severity, evidence)
        self.reported[key] = self.clock()
        return 1

    def run_once(self):
        emitted = 0
        for target in self.settings.targets:
            statuses = []
            pod_collection_failed = False
            try:
                pods = self.collector.get_pods(target.namespace, target.service)
            except Exception as exc:
                pod_collection_failed = True
                LOG.warning("Pod list failed for %s/%s (%s)", target.namespace, target.service,
                            type(exc).__name__)
            else:
                live_uids = {str(pod.metadata.uid) for pod in pods}
                # Bound in-memory state to currently monitored pod UIDs. Never prune on list failure.
                for cache in (self.reported, self.oom_seen):
                    for key in list(cache):
                        if len(key) >= 3 and key[0] == target and key[1] not in live_uids:
                            del cache[key]
                for pod in pods:
                    try:
                        status = self.collector.pod_status(pod)
                        statuses.append(status)
                        emitted += self._pod_signals(target, status)
                    except Exception as exc:
                        pod_collection_failed = True
                        LOG.warning("Pod processing failed for %s/%s (%s)", target.namespace,
                                    target.service, type(exc).__name__)
            # Continue through Prometheus and remaining targets even if Kubernetes failed.
            try:
                emitted += self._http_signal(target, statuses, pod_collection_failed)
            except Exception as exc:
                LOG.warning("HTTP check failed for %s/%s (%s)", target.namespace,
                            target.service, type(exc).__name__)
        return emitted


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    settings = Settings.from_env()
    watcher = Watcher(settings)
    settings.out_dir.mkdir(parents=True, exist_ok=True)
    LOG.info("Watcher started for %d target(s), interval=%ss", len(settings.targets), settings.interval)
    while True:
        watcher.run_once()
        time.sleep(settings.interval)


if __name__ == "__main__":
    main()
