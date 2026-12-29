"""Publish topology snapshots from a separate namespace-scoped read-only process."""
import argparse
import json
import logging
import signal
import subprocess
import sys
from threading import Event

from .incident_store import IncidentStore, default_db_path
from .topology_probe import KubernetesTopology, TopologyPrometheus, collect
from .topology_store import MAX_SNAPSHOT_BYTES, scoped

LOG = logging.getLogger("autotops.topology")
TASK_SECONDS = 40
POLL_SECONDS = 10


def run_task(namespace, service, *, context, in_cluster, prom_url, timeout=TASK_SECONDS):
    request = {"namespace": namespace, "service": service, "context": context,
               "in_cluster": in_cluster, "prom_url": prom_url}
    result = subprocess.run([sys.executable, "-m", "ai_work.ai_pipeline.topology_worker", "--task"],
                            input=json.dumps(request), text=True, encoding="utf-8",
                            capture_output=True, timeout=timeout, check=False)
    if result.returncode or len(result.stdout.encode()) > MAX_SNAPSHOT_BYTES:
        raise ValueError("Collection failed.")
    return json.loads(result.stdout)


class TopologyWorker:
    def __init__(self, store, namespace, service, *, context=None, in_cluster=False,
                 prom_url=None, processor=run_task):
        if bool(context) == bool(in_cluster):
            raise ValueError("Choose an explicit Kubernetes context or in-cluster identity.")
        cluster = context or "in-cluster"
        scoped(namespace, service, cluster)
        if prom_url:
            TopologyPrometheus(prom_url)
        self.store, self.namespace, self.service, self.cluster = store, namespace, service, cluster
        self.context, self.in_cluster, self.prom_url, self.processor = context, in_cluster, prom_url, processor

    def run_once(self):
        started = self.store.clock()
        failure = None
        try:
            snapshot = self.processor(self.namespace, self.service, context=self.context,
                                      in_cluster=self.in_cluster, prom_url=self.prom_url)
        except subprocess.TimeoutExpired:
            snapshot, failure = None, "collection_timeout"
        except Exception:
            snapshot, failure = None, "collection_failed"
        try:
            if failure is None:
                self.store.publish_topology(self.namespace, self.service, self.cluster, started, snapshot=snapshot)
                return "ok"
        except (ValueError, TypeError, KeyError):
            failure = "invalid_snapshot"
        self.store.publish_topology(self.namespace, self.service, self.cluster, started, failure=failure)
        return failure

    def run_forever(self, stop):
        while not stop.is_set():
            try:
                result = self.run_once()
                if result != "ok":
                    LOG.warning("Topology collection: %s", result)
            except Exception:
                LOG.warning("Topology publish failed; will retry.")
            stop.wait(POLL_SECONDS)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--task", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--db", default=str(default_db_path()))
    parser.add_argument("--namespace")
    parser.add_argument("--service")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--context")
    group.add_argument("--in-cluster", action="store_true")
    parser.add_argument("--prom-url")
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    try:
        if args.task:
            config = json.load(sys.stdin)
            namespace, service = config["namespace"], config["service"]
            context, in_cluster, url = config["context"], config["in_cluster"], config["prom_url"]
            cluster = context or "in-cluster"
            scoped(namespace, service, cluster)
            kubernetes = KubernetesTopology.connect(context=context, in_cluster=in_cluster)
            prometheus = TopologyPrometheus(url) if url else None
            output = collect(namespace, service, cluster, kubernetes, prometheus)
            print(json.dumps(output, allow_nan=False, separators=(",", ":")))
            return 0
        worker = TopologyWorker(IncidentStore(args.db), args.namespace, args.service, context=args.context,
                                in_cluster=args.in_cluster, prom_url=args.prom_url)
        if args.once:
            return 0 if worker.run_once() == "ok" else 1
        stop = Event()
        for sig in (signal.SIGINT, signal.SIGTERM):
            signal.signal(sig, lambda *_: stop.set())
        worker.run_forever(stop)
        return 0
    except Exception:
        LOG.error("Topology operation failed.")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
