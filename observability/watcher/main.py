"""Monitor explicitly configured workloads; never change cluster state."""
import logging
import sys
import time
from pathlib import Path

if __package__:
    from . import rules
    from .collectors import k8s
    from .incident import create_incident, next_incident_id
    from .settings import Settings
else:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    import rules
    from collectors import k8s
    from incident import create_incident, next_incident_id
    from settings import Settings

from ai_work.ai_pipeline.incident_exports import flush_exports
from ai_work.ai_pipeline.incident_store import IncidentStore, SignalKey

LOG = logging.getLogger("autotops.watcher")


class Watcher:
    def __init__(self, settings, *, collector=k8s, clock=time.time, store=None):
        self.settings = settings
        self.collector = collector
        self.clock = clock
        self.store = store if store is not None else IncidentStore(
            settings.db_path or settings.out_dir / "autotops.sqlite3",
            clock=lambda: self.clock(),
        )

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

    def _publish(self, target, key, severity, evidence, *, marker=None):
        incident = create_incident(
            next_incident_id(), target.service, target.namespace, key.failure_type, severity, evidence,
        )
        if not self.store.record_detection(incident, key, marker=marker, cooldown=self.settings.cooldown):
            return False
        LOG.info("Incident %s %s %s/%s persisted", incident["incident_id"], key.failure_type,
                 target.namespace, target.service)
        return True

    def _pod_signals(self, target, status):
        emitted = 0
        for container in status["containers"]:
            name = container["name"]
            crash_key = SignalKey(target.namespace, target.service, "CrashLoopBackOff", status["uid"], name)
            if rules.check_crashloop({"containers": [container]}):
                if self.store.signal_due(crash_key, cooldown=self.settings.cooldown):
                    evidence = self._collect(target, status, name, prefer_previous=True)
                    evidence.update(pod_status=status, metrics={"restart_count": container["restart_count"]},
                                    affected_container=name)
                    emitted += self._publish(target, crash_key, "HIGH", evidence)
            else:
                self.store.clear_signal(crash_key)

            marker = rules.oom_event(container)
            oom_key = SignalKey(target.namespace, target.service, "OOMKilled", status["uid"], name)
            if marker is not None and self.store.signal_due(
                oom_key, marker=marker, cooldown=self.settings.cooldown,
            ):
                evidence = self._collect(
                    target, status, name,
                    prefer_previous=container.get("terminated_reason") != "OOMKilled",
                )
                evidence.update(pod_status=status, metrics={"restart_count": container["restart_count"]},
                                affected_container=name)
                emitted += self._publish(target, oom_key, "HIGH", evidence, marker=marker)
        return emitted

    def _http_signal(self, target, statuses, pod_collection_failed):
        key = SignalKey(target.namespace, target.service, "HighHTTP5xxRate")
        severity, metrics = rules.check_5xx(
            target.namespace, target.service, min_errors=self.settings.min_errors,
            error_ratio=self.settings.error_ratio,
        )
        if not metrics["telemetry_available"]:
            LOG.warning("Missing HTTP telemetry for %s/%s", target.namespace, target.service)
            return 0  # Unknown is not recovery; preserve the existing cooldown.
        if severity is None:
            self.store.clear_signal(key)
            return 0
        if not self.store.signal_due(key, cooldown=self.settings.cooldown):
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
        return int(self._publish(target, key, severity, evidence))

    def run_once(self):
        flush_exports(self.store, self.settings.out_dir)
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
                # Only prune signals after a successful pod list, not on telemetry failure.
                self.store.prune_pods(target.namespace, target.service, live_uids)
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
        flush_exports(self.store, self.settings.out_dir)
        return emitted


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    settings = Settings.from_env()
    watcher = Watcher(settings)
    settings.out_dir.mkdir(parents=True, exist_ok=True)
    LOG.info("Watcher started for %d target(s), interval=%ss", len(settings.targets), settings.interval)
    while True:
        try:
            watcher.run_once()
        except Exception as exc:
            LOG.error("Watcher cycle failed (%s); will retry", type(exc).__name__)
        time.sleep(settings.interval)


if __name__ == "__main__":
    main()
