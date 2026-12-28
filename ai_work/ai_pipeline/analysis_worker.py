"""Consume durable Watcher incidents without blocking detection or executing fixes."""
import argparse
import json
import logging
import math
import re
import signal
import sqlite3
import subprocess
import sys
from threading import Event

from ai_work.ai_pipeline.incident_store import IncidentStore, LifecycleError, RetryPolicy, default_db_path

LOG = logging.getLogger("autotops.analysis_worker")


class AnalysisTaskError(RuntimeError):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def run_analysis_task(incident, diagnoser, timeout):
    """Run the AI pipeline in a child with a wall-clock deadline (no DB or approval operations)."""
    result = subprocess.run(
        [sys.executable, "-m", "ai_work.ai_pipeline.analysis_task", diagnoser],
        input=json.dumps(incident, allow_nan=False), text=True, encoding="utf-8",
        capture_output=True, timeout=timeout, check=False,
    )
    if result.returncode:
        code = result.stderr.strip()
        # Only propagate the child's short exception-class code, never arbitrary output.
        raise AnalysisTaskError(code if re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,79}", code)
                                else "AnalysisTaskFailed")
    return json.loads(result.stdout)


class AnalysisWorker:
    def __init__(self, store, *, diagnoser="mock", policy=RetryPolicy(), poll_interval=2,
                 lease_seconds=300, attempt_timeout=150, processor=run_analysis_task):
        if diagnoser not in ("mock", "ollama"):
            raise ValueError("Unsupported diagnoser.")
        if (not math.isfinite(poll_interval) or not 0 < poll_interval <= 3600
                or not math.isfinite(attempt_timeout) or attempt_timeout <= 0
                or not math.isfinite(lease_seconds) or lease_seconds <= attempt_timeout + 10):
            raise ValueError("Use a positive poll interval and timeout; lease must exceed timeout by >10 seconds.")
        self.store = store
        self.diagnoser = diagnoser
        self.policy = policy
        self.poll_interval = poll_interval
        self.lease_seconds = lease_seconds
        self.attempt_timeout = attempt_timeout
        self.processor = processor

    def run_once(self):
        """Attempt at most one incident; return the persisted state, STALE, or None if idle."""
        claim = self.store.claim_next_analysis(lease_seconds=self.lease_seconds, policy=self.policy)
        if claim is None:
            return None
        incident_id = claim.incident["incident_id"]
        try:
            result = self.processor(claim.incident, self.diagnoser, self.attempt_timeout)
            self.store.finish_analysis(incident_id, claim.token, result, diagnoser=self.diagnoser)
        except LifecycleError:
            LOG.warning("Discarded stale analysis for %s", incident_id)
            return "STALE"
        except sqlite3.Error:
            # Don't pretend a storage failure is an AI failure. The lease expires
            # and a future worker recovers the incident if persistence was interrupted.
            raise
        except Exception as exc:
            reason = exc.code if isinstance(exc, AnalysisTaskError) else type(exc).__name__
            try:
                state = self.store.fail_analysis(incident_id, claim.token, reason, policy=self.policy)
            except LifecycleError:
                LOG.warning("Discarded stale failure for %s", incident_id)
                return "STALE"
            LOG.warning("Analysis %s for %s (%s)", state, incident_id, reason)
            return state
        LOG.info("Analysis awaiting human approval for %s", incident_id)
        return "AWAITING_HUMAN_APPROVAL"

    def run_forever(self, stop):
        while not stop.is_set():
            try:
                outcome = self.run_once()
            except sqlite3.OperationalError:
                LOG.warning("Incident database unavailable; retrying after polling interval")
                outcome = None
            if outcome is None or outcome == "STALE":
                stop.wait(self.poll_interval)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", default=str(default_db_path()))
    parser.add_argument("--diagnoser", choices=("mock", "ollama"), required=True,
                        help="Choose explicitly: synthetic mock results or local Ollama.")
    parser.add_argument("--max-attempts", type=int, default=3)
    parser.add_argument("--base-backoff", type=float, default=5)
    parser.add_argument("--max-backoff", type=float, default=60)
    parser.add_argument("--poll-interval", type=float, default=2)
    parser.add_argument("--lease-seconds", type=float, default=300)
    parser.add_argument("--attempt-timeout", type=float, default=150)
    parser.add_argument("--once", action="store_true", help="Attempt at most one due incident, then exit.")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    try:
        policy = RetryPolicy(args.max_attempts, args.base_backoff, args.max_backoff)
        stop = Event()
        worker = AnalysisWorker(
            IncidentStore(args.db), diagnoser=args.diagnoser, policy=policy,
            poll_interval=args.poll_interval, lease_seconds=args.lease_seconds,
            attempt_timeout=args.attempt_timeout,
        )
        # Finish the currently claimed task (bounded by its deadline) before exit.
        for sig in (signal.SIGINT, signal.SIGTERM):
            signal.signal(sig, lambda *_: stop.set())
        LOG.info("Analysis worker started (%s; no automatic execution)", args.diagnoser)
        if args.once:
            return 0 if worker.run_once() in (None, "AWAITING_HUMAN_APPROVAL") else 1
        worker.run_forever(stop)
        return 0
    except Exception as exc:
        LOG.error("Analysis worker stopped (%s)", type(exc).__name__)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
