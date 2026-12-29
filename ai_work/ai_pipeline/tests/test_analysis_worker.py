import json
import sqlite3
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier, Event
from unittest.mock import Mock

import pytest

from ai_work.ai_pipeline.analysis_worker import AnalysisWorker, run_analysis_task
from ai_work.ai_pipeline.incident_store import IncidentStore, LifecycleError, RetryPolicy, SignalKey
from ai_work.ai_pipeline.runner import process_incident_data
from observability.watcher.incident import create_incident


def snapshot(incident_id="INC-001"):
    return create_incident(incident_id, "demo-api", "default", "CrashLoopBackOff", "HIGH",
                           {"pod_status": {"uid": "uid-a"}, "kubernetes_events": [],
                            "metrics": {}, "logs": ["test failure"], "affected_container": "main"})


class Clock:
    now = 100

    def __call__(self):
        return self.now


@pytest.fixture
def queue(tmp_path):
    clock = Clock()
    store = IncidentStore(tmp_path / "queue.sqlite3", clock=clock)
    store.ingest(snapshot())
    return store, clock


def mock_pipeline(incident, diagnoser, timeout):
    return process_incident_data(incident, diagnoser)


def worker(store, **kwargs):
    return AnalysisWorker(store, processor=kwargs.pop("processor", mock_pipeline), **kwargs)


def test_success_is_persistent_and_never_reprocessed(queue):
    store, clock = queue
    assert worker(store).run_once() == "AWAITING_HUMAN_APPROVAL"
    restarted = IncidentStore(store.path, clock=clock)
    record = restarted.get("INC-001")
    assert record["attempts"] == 1
    assert record["analysis_result"]["proposal"]["status"] == "PROPOSED"
    assert record["analysis_result"]["execution_performed"] is False
    assert record["next_attempt_at"] is None
    assert record["last_analysis_error"] is None
    assert worker(restarted).run_once() is None


def test_persisted_exponential_retry_and_exhaustion(queue):
    store, clock = queue
    policy = RetryPolicy(4, 5, 8)
    fn = Mock(side_effect=RuntimeError("sensitive evidence"))
    assert worker(store, policy=policy, processor=fn).run_once() == "ANALYSIS_FAILED"
    record = store.get("INC-001")
    assert record["next_attempt_at"] == 105
    assert record["last_analysis_error"] == "RuntimeError"
    assert "sensitive" not in json.dumps(store.history("INC-001"))
    clock.now = 104
    restarted = IncidentStore(store.path, clock=clock)
    w = worker(restarted, policy=policy, processor=fn)
    assert w.run_once() is None
    clock.now = 105
    assert w.run_once() == "ANALYSIS_FAILED"
    assert restarted.get("INC-001")["next_attempt_at"] == 113
    clock.now = 113
    assert w.run_once() == "ANALYSIS_FAILED"
    assert restarted.get("INC-001")["next_attempt_at"] == 121
    clock.now = 121
    assert w.run_once() == "ESCALATED"
    assert w.run_once() is None
    assert fn.call_count == 4
    assert restarted.get("INC-001")["next_attempt_at"] is None
    assert restarted.history("INC-001")[-1]["detail"]["event"] == "attempts_exhausted"


def test_retry_succeeds_while_other_incident_can_advance(queue):
    store, clock = queue
    store.ingest(snapshot("INC-002"))
    assert worker(store, processor=Mock(side_effect=TimeoutError())).run_once() == "ANALYSIS_FAILED"
    w = worker(store)
    assert w.run_once() == "AWAITING_HUMAN_APPROVAL"
    assert store.get("INC-002")["state"] == "AWAITING_HUMAN_APPROVAL"
    assert w.run_once() is None
    clock.now = 105
    assert w.run_once() == "AWAITING_HUMAN_APPROVAL"
    assert store.get("INC-001")["attempts"] == 2
    assert store.get("INC-001")["last_analysis_error"] is None


def test_expired_claim_recovered_after_restart_and_stale_results_rejected(queue):
    store, clock = queue
    old = store.claim_next_analysis(lease_seconds=20)
    restarted = IncidentStore(store.path, clock=clock)
    clock.now = 119
    assert worker(restarted).run_once() is None
    clock.now = 120
    assert worker(restarted).run_once() is None
    assert restarted.get("INC-001")["next_attempt_at"] == 125
    assert restarted.get("INC-001")["last_analysis_error"] == "LeaseExpired"
    clock.now = 125
    new = restarted.claim_next_analysis()
    assert new.token != old.token
    result = process_incident_data(old.incident)
    with pytest.raises(LifecycleError):
        store.finish_analysis("INC-001", old.token, result)
    with pytest.raises(LifecycleError):
        store.fail_analysis("INC-001", old.token, "stale")
    restarted.finish_analysis("INC-001", new.token, result)
    assert restarted.get("INC-001")["attempts"] == 2


def test_crash_on_last_attempt_escalates_without_retry(queue):
    store, clock = queue
    policy = RetryPolicy(1)
    store.claim_next_analysis(lease_seconds=10, policy=policy)
    clock.now = 111
    restarted = IncidentStore(store.path, clock=clock)
    assert worker(restarted, policy=policy).run_once() is None
    record = restarted.get("INC-001")
    assert record["state"] == "ESCALATED"
    assert record["attempts"] == 1
    assert record["last_analysis_error"] == "LeaseExpired"


def test_legacy_manual_failures_respect_automatic_budget(queue):
    store, _ = queue
    claim = store.claim_analysis("INC-001")
    store.fail_analysis("INC-001", claim.token, "ManualFailure")
    assert worker(store, policy=RetryPolicy(1)).run_once() is None
    assert store.get("INC-001")["state"] == "ESCALATED"


def test_atomic_concurrent_claim_across_connections(queue):
    store, clock = queue
    barrier = Barrier(6)

    def claim():
        other = IncidentStore(store.path, clock=clock)
        barrier.wait(timeout=10)
        return other.claim_next_analysis()

    with ThreadPoolExecutor(max_workers=6) as pool:
        claims = list(pool.map(lambda _: claim(), range(6)))
    assert sum(c is not None for c in claims) == 1
    assert store.get("INC-001")["attempts"] == 1


def test_invalid_or_executed_proposal_never_advances(queue):
    store, _ = queue
    result = process_incident_data(snapshot())
    result["execution_performed"] = True
    assert worker(store, processor=Mock(return_value=result)).run_once() == "ANALYSIS_FAILED"
    assert store.get("INC-001")["analysis_result"] is None


def test_stale_worker_cannot_record_success(queue):
    store, clock = queue

    def slow(incident, diagnoser, timeout):
        clock.now += 301
        return mock_pipeline(incident, diagnoser, timeout)

    assert worker(store, processor=slow).run_once() == "STALE"
    assert store.get("INC-001")["state"] == "ANALYZING"
    assert store.get("INC-001")["analysis_result"] is None


def test_subprocess_deadline_is_enforced_and_retried(queue):
    store, _ = queue
    with pytest.raises(subprocess.TimeoutExpired):
        run_analysis_task(snapshot(), "mock", timeout=0.001)
    w = AnalysisWorker(store, attempt_timeout=0.001)
    assert w.run_once() == "ANALYSIS_FAILED"
    assert store.get("INC-001")["last_analysis_error"] == "TimeoutExpired"


def test_stop_event_prevents_new_claim(queue):
    store, _ = queue
    stop = Event()
    stop.set()
    worker(store).run_forever(stop)
    assert store.get("INC-001")["state"] == "DETECTED"


def test_background_loop_recovers_from_transient_db_error(queue):
    store, _ = queue
    stop = Event()
    w = worker(store, poll_interval=0.001)
    original = w.run_once
    calls = Mock(side_effect=[sqlite3.OperationalError("busy"), "AWAITING_HUMAN_APPROVAL", None])

    def tick():
        outcome = calls()
        if outcome is None:
            stop.set()
        elif outcome == "AWAITING_HUMAN_APPROVAL":
            assert original() == outcome
        return outcome

    w.run_once = tick
    w.run_forever(stop)
    assert calls.call_count == 3
    assert store.get("INC-001")["state"] == "AWAITING_HUMAN_APPROVAL"


@pytest.mark.parametrize("kwargs", [
    {"max_attempts": 0}, {"max_attempts": 101}, {"max_attempts": True},
    {"base_backoff": 0}, {"max_backoff": float("inf")}, {"base_backoff": 10, "max_backoff": 5},
])
def test_invalid_retry_policy(kwargs):
    with pytest.raises(ValueError):
        RetryPolicy(**kwargs)


@pytest.mark.parametrize("kwargs", [
    {"lease_seconds": 150}, {"attempt_timeout": 0}, {"poll_interval": float("nan")},
    {"diagnoser": "unknown"},
])
def test_invalid_worker_settings(queue, kwargs):
    with pytest.raises(ValueError):
        worker(queue[0], **kwargs)


def test_cli_real_child_process_and_restart(queue):
    store, _ = queue
    command = [sys.executable, "-m", "ai_work.ai_pipeline.analysis_worker",
               "--db", str(store.path), "--diagnoser", "mock", "--once"]
    for _ in range(2):
        result = subprocess.run(command, capture_output=True, timeout=20)
        assert result.returncode == 0, result.stderr
    assert store.get("INC-001")["state"] == "AWAITING_HUMAN_APPROVAL"
    assert store.get("INC-001")["attempts"] == 1


def test_upgrade_v1_keeps_incidents_signal_history_and_active_lease(tmp_path):
    # Re-create the v1 schema by removing only the two v2 columns and new index.
    clock = Clock()
    path = tmp_path / "upgrade.sqlite3"
    store = IncidentStore(path, clock=clock)
    signal = SignalKey("default", "demo-api", "CrashLoopBackOff", "uid-a", "main")
    assert store.record_detection(snapshot(), signal)
    claim = store.claim_analysis("INC-001")
    history = store.history("INC-001")
    with sqlite3.connect(path) as conn:
        conn.execute("DROP INDEX api_incident_scope")
        for table in ("api_audit", "api_login_buckets", "api_sessions", "api_users", "recovery_events", "recoveries", "execution_events", "executions", "review_attempts", "incident_reviews", "reviewer_history", "reviewers"):
            conn.execute(f"DROP TABLE {table}")
        conn.execute("DROP INDEX incident_analysis_retry")
        conn.execute("ALTER TABLE incidents DROP COLUMN next_attempt_at")
        conn.execute("ALTER TABLE incidents DROP COLUMN last_analysis_error")
        conn.execute("DROP TABLE topology_snapshots")
        conn.execute("PRAGMA user_version=1")

    upgraded = IncidentStore(path, clock=clock)
    assert upgraded.history("INC-001") == history
    assert upgraded.signal_count() == 1
    assert not upgraded.signal_due(signal)
    assert upgraded.get("INC-001")["attempts"] == 1
    assert upgraded.claim_next_analysis() is None
    upgraded.finish_analysis("INC-001", claim.token, mock_pipeline(claim.incident, "mock", 150))
    assert upgraded.get("INC-001")["state"] == "AWAITING_HUMAN_APPROVAL"
    with sqlite3.connect(path) as conn:
        assert conn.execute("PRAGMA user_version").fetchone() == (8,)


def test_recover_abruptly_terminated_claim_process(queue):
    store, clock = queue
    code = (
        "import os,sys; from ai_work.ai_pipeline.incident_store import IncidentStore; "
        "s=IncidentStore(sys.argv[1],clock=lambda:100); "
        "s.claim_next_analysis(lease_seconds=10); os._exit(23)"
    )
    child = subprocess.run([sys.executable, "-c", code, str(store.path)], timeout=20)
    assert child.returncode == 23
    assert store.get("INC-001")["state"] == "ANALYZING"
    clock.now = 115
    assert worker(IncidentStore(store.path, clock=clock)).run_once() == "AWAITING_HUMAN_APPROVAL"
    assert store.get("INC-001")["attempts"] == 2
    assert store.history("INC-001")[-1]["detail"]["diagnoser"] == "mock"


def test_continuous_cli_polls_for_new_incident_and_stops(tmp_path):
    import time

    store = IncidentStore(tmp_path / "live-queue.sqlite3")
    command = [sys.executable, "-m", "ai_work.ai_pipeline.analysis_worker",
               "--db", str(store.path), "--diagnoser", "mock", "--poll-interval", "0.05"]
    child = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        store.ingest(snapshot())
        deadline = time.monotonic() + 15
        while store.get("INC-001")["state"] != "AWAITING_HUMAN_APPROVAL":
            assert child.poll() is None
            assert time.monotonic() < deadline
            time.sleep(0.05)
        child.terminate()
        child.wait(timeout=10)
        # SIGTERM handler is graceful on POSIX; Windows terminate is forcible.
        if sys.platform != "win32":
            assert child.returncode == 0
        assert store.get("INC-001")["attempts"] == 1
    finally:
        if child.poll() is None:
            child.kill()
            child.wait(timeout=10)
