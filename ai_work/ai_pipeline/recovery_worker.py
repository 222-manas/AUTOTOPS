"""Automatic, persistent, read-only recovery worker; never remediates workloads."""
import argparse
import json
import logging
import os
import signal
import sqlite3
import subprocess
import sys
from threading import Event

from .incident_store import IncidentStore, default_db_path
from .recovery_probe import PrometheusRecovery
from .execution_store import CLUSTER_ID, SAFE_CODE

LOG = logging.getLogger("autotops.recovery_worker")
TASK_TIMEOUT = 75


def run_recovery_task(claim, *, context, in_cluster, prom_url, timeout):
    task = {"plan": claim.plan, "dispatch_at": claim.dispatch_at, "claimed_at": claim.claimed_at,
            "context": context, "in_cluster": in_cluster, "prom_url": prom_url}
    # No secret or claim token in child input. Hard deadline, including hanging
    # network reads. Do not log raw subprocess output or response bodies.
    result = subprocess.run([sys.executable, "-m", "ai_work.ai_pipeline.recovery_task"],
                            input=json.dumps(task), text=True, encoding="utf-8",
                            capture_output=True, timeout=timeout, check=False)
    if result.returncode or len(result.stdout) > 300000:
        return {"code": "RecoveryTaskFailed"}
    output = json.loads(result.stdout)
    if not isinstance(output, dict) or set(output) not in ({"observation"}, {"code"}):
        return {"code": "RecoveryTaskFailed"}
    return output


class RecoveryWorker:
    def __init__(self, store, *, context=None, in_cluster=False, prom_url="http://localhost:9090",
                 processor=run_recovery_task):
        if bool(context) == bool(in_cluster) or (context and not CLUSTER_ID.fullmatch(context)):
            raise ValueError("Choose the exact execution cluster context or in-cluster identity.")
        PrometheusRecovery(prom_url)  # validate endpoint before claiming
        self.store, self.context, self.in_cluster = store, context, in_cluster
        self.cluster, self.prom_url = context or "in-cluster", prom_url
        self.processor = processor

    def run_once(self):
        claim = self.store.claim_next_recovery(cluster=self.cluster)
        if claim is None:
            return None
        try:
            remaining = claim.expires_at - self.store.clock()
            if remaining <= 0:
                result = {"code": "RecoveryLeaseExpired"}
            else:
                result = self.processor(claim, context=self.context, in_cluster=self.in_cluster,
                                        prom_url=self.prom_url, timeout=min(TASK_TIMEOUT, remaining))
            if not isinstance(result, dict) or set(result) not in ({"observation"}, {"code"}):
                result = {"code": "RecoveryTaskFailed"}
        except subprocess.TimeoutExpired:
            result = {"code": "RecoveryTaskTimeout"}
        except Exception as exc:
            result = {"code": type(exc).__name__}
        code = result.get("code", "Healthy")
        if not isinstance(code, str) or not SAFE_CODE.fullmatch(code):
            code = "RecoveryTaskFailed"
        outcome = self.store.finish_recovery(claim, code=code, observation=result.get("observation"))
        LOG.info("Recovery %s for %s (%s)", outcome, claim.incident_id, code)
        return outcome

    def run_forever(self, stop):
        while not stop.is_set():
            try:
                outcome = self.run_once()
            except sqlite3.OperationalError:
                LOG.warning("Recovery database unavailable; retrying")
                outcome = None
            if outcome in (None, "STALE"):
                stop.wait(2)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", default=str(default_db_path()))
    cluster = parser.add_mutually_exclusive_group(required=True)
    cluster.add_argument("--context")
    cluster.add_argument("--in-cluster", action="store_true")
    parser.add_argument("--prom-url", default=os.getenv("PROM_URL", "http://localhost:9090"))
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    try:
        worker = RecoveryWorker(IncidentStore(args.db), context=args.context, in_cluster=args.in_cluster,
                                prom_url=args.prom_url)
        stop = Event()
        for sig in (signal.SIGINT, signal.SIGTERM):
            signal.signal(sig, lambda *_: stop.set())
        if args.once:
            worker.run_once()
        else:
            worker.run_forever(stop)
        return 0
    except Exception as exc:
        LOG.error("Recovery worker stopped (%s)", type(exc).__name__)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
