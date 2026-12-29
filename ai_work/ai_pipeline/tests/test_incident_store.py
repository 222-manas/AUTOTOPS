import copy
import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier

import pytest
from jsonschema import ValidationError

from ai_work.ai_pipeline import incident_exports, manage_incidents
from ai_work.ai_pipeline.incident_store import (
    IncidentStore, IncidentConflict, LifecycleError, SignalKey,
)
from ai_work.ai_pipeline.runner import process_incident_data
from observability.watcher.incident import create_incident, next_incident_id, write_incident


def snapshot(signal=None, *, incident_id=None):
    signal = signal or SignalKey("default", "demo-api", "CrashLoopBackOff", "uid-a", "main")
    evidence = {"pod_status": {"uid": signal.pod_uid}, "kubernetes_events": [],
                "metrics": {}, "logs": ["test failure"], "affected_container": signal.container}
    return create_incident(incident_id or next_incident_id(), signal.service, signal.namespace,
                           signal.failure_type, "HIGH", evidence)


@pytest.fixture
def db(tmp_path):
    return IncidentStore(tmp_path / "test.sqlite3", clock=lambda: 100)


def test_insert_reopen_and_idempotent_import(db):
    incident = snapshot()
    assert db.ingest(incident)
    other = IncidentStore(db.path)
    assert not other.ingest(copy.deepcopy(incident))
    record = other.get(incident["incident_id"])
    assert record["incident"] == incident
    assert record["state"] == "DETECTED"
    assert len(other.history(incident["incident_id"])) == 1
    assert len(other.pending_exports()) == 1
    assert "payload" not in other.list()[0]


def test_conflicting_id_is_not_overwritten(db):
    incident = snapshot()
    db.ingest(incident)
    changed = copy.deepcopy(incident)
    changed["evidence"]["logs"] = ["different"]
    with pytest.raises(IncidentConflict):
        db.ingest(changed)
    assert db.get(incident["incident_id"])["incident"] == incident


@pytest.mark.parametrize("change", [
    {"incident_id": "../escape"}, {"status": "RESOLVED"}, {"namespace": " "},
])
def test_invalid_ingestion(db, change):
    incident = snapshot()
    incident.update(change)
    with pytest.raises((ValueError, ValidationError)):
        db.ingest(incident)
    assert db.list() == []


def test_unknown_database_schema_is_rejected(tmp_path):
    path = tmp_path / "foreign.db"
    with sqlite3.connect(path) as conn:
        conn.execute("CREATE TABLE users(id INT)")
    with pytest.raises(RuntimeError):
        IncidentStore(path)
    with sqlite3.connect(path) as conn:
        assert conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall() == [("users",)]


def test_schema_version_rejects_unknown_version(db):
    with sqlite3.connect(db.path) as conn:
        conn.execute("PRAGMA user_version=99")
    with pytest.raises(RuntimeError):
        IncidentStore(db.path)


def test_cooldown_survives_reopen_and_clear_does_not_resolve(db):
    signal = SignalKey("default", "demo-api", "CrashLoopBackOff", "uid-a", "main")
    first = snapshot(signal)
    assert db.record_detection(first, signal)
    new = IncidentStore(db.path, clock=lambda: 101)
    assert not new.signal_due(signal)
    assert not new.record_detection(snapshot(signal), signal)
    new.clear_signal(signal)
    assert new.signal_due(signal)
    assert new.record_detection(snapshot(signal), signal)
    assert len(new.list()) == 2
    assert new.get(first["incident_id"])["state"] == "DETECTED"


def test_cooldown_expires(db):
    signal = SignalKey("default", "demo-api", "HighHTTP5xxRate")
    assert db.record_detection(snapshot(signal), signal)
    later = IncidentStore(db.path, clock=lambda: 400)
    assert later.signal_due(signal)
    assert later.record_detection(snapshot(signal), signal)


def test_oom_marker_survives_restart_and_new_termination_reported(db):
    signal = SignalKey("default", "demo-api", "OOMKilled", "uid-a", "main")
    assert db.record_detection(snapshot(signal), signal, marker=("attempt", 1))
    later = IncidentStore(db.path, clock=lambda: 10000)
    assert not later.record_detection(snapshot(signal), signal, marker=("attempt", 1))
    assert later.record_detection(snapshot(signal), signal, marker=("attempt", 2))
    assert len(later.list()) == 2


def test_prune_leaves_incidents_and_other_signals(db):
    pod = SignalKey("default", "demo-api", "CrashLoopBackOff", "uid-a", "main")
    http = SignalKey("default", "demo-api", "HighHTTP5xxRate")
    another = SignalKey("elsewhere", "demo-api", "CrashLoopBackOff", "uid-a", "main")
    for key in (pod, http, another):
        db.record_detection(snapshot(key), key)
    db.prune_pods("default", "demo-api", [])
    assert db.signal_count() == 2
    assert len(db.list()) == 3
    assert db.signal_due(pod)
    assert not db.signal_due(http)
    assert not db.signal_due(another)


def test_cross_service_and_pod_identity_rejected(db):
    key = SignalKey("default", "demo-api", "CrashLoopBackOff", "uid-a", "main")
    incident = snapshot(key)
    incident["service"] = "other"
    with pytest.raises(ValueError):
        db.record_detection(incident, key)
    incident["service"] = key.service
    incident["evidence"]["pod_status"]["uid"] = "different"
    with pytest.raises(ValueError):
        db.record_detection(incident, key)
    assert db.list() == []
    assert db.signal_count() == 0


def test_concurrent_detection_only_creates_one_incident(db):
    signal = SignalKey("default", "demo-api", "CrashLoopBackOff", "uid-a", "main")
    barrier = Barrier(6)
    def write():
        store = IncidentStore(db.path, clock=lambda: 100)
        barrier.wait(timeout=10)
        return store.record_detection(snapshot(signal), signal)
    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(lambda _: write(), range(6)))
    assert sum(results) == 1
    assert len(db.list()) == 1


def test_transaction_rolls_back_if_signal_update_fails(db):
    key = SignalKey("default", "demo-api", "CrashLoopBackOff", "uid-a", "main")
    with sqlite3.connect(db.path) as conn:
        conn.execute("""
            CREATE TRIGGER fail_signal BEFORE INSERT ON detection_signals
            BEGIN SELECT RAISE(ABORT, 'simulated write failure'); END
        """)
    with pytest.raises(sqlite3.DatabaseError):
        db.record_detection(snapshot(key), key)
    assert db.list() == []
    assert db.signal_count() == 0
    with sqlite3.connect(db.path) as conn:
        assert conn.execute("SELECT count(*) FROM incident_history").fetchone()[0] == 0


def test_claim_complete_and_persist_analysis(db):
    incident = snapshot()
    incident_id = incident["incident_id"]
    db.ingest(incident)
    claim = db.claim_analysis(incident_id)
    assert claim.incident == incident
    assert db.get(incident_id)["state"] == "ANALYZING"
    result = process_incident_data(claim.incident)
    db.finish_analysis(incident_id, claim.token, result)
    reopened = IncidentStore(db.path, clock=lambda: 100)
    record = reopened.get(incident_id)
    assert record["state"] == "AWAITING_HUMAN_APPROVAL"
    assert record["incident"]["status"] == "OPEN"
    assert record["analysis_result"] == result
    assert record["analysis_result"]["execution_performed"] is False
    assert record["attempts"] == 1
    assert record["lease_expires_at"] is None
    assert [x["to_state"] for x in reopened.history(incident_id)] == [
        "DETECTED", "ANALYZING", "AWAITING_HUMAN_APPROVAL"]
    with pytest.raises(LifecycleError):
        reopened.claim_analysis(incident_id)


def test_concurrent_analysis_claim_only_one_succeeds(db):
    incident = snapshot()
    incident_id = incident["incident_id"]
    db.ingest(incident)
    barrier = Barrier(4)
    def claim():
        store = IncidentStore(db.path, clock=lambda: 100)
        barrier.wait(timeout=10)
        try:
            return store.claim_analysis(incident_id)
        except LifecycleError:
            return None
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda _: claim(), range(4)))
    assert sum(result is not None for result in results) == 1
    assert db.get(incident_id)["attempts"] == 1


def test_stale_claim_reclaimed_and_old_worker_cannot_finish(db):
    incident = snapshot()
    incident_id = incident["incident_id"]
    db.ingest(incident)
    claim = db.claim_analysis(incident_id, lease_seconds=10)
    result = process_incident_data(incident)
    later = IncidentStore(db.path, clock=lambda: 110)
    with pytest.raises(LifecycleError):
        later.finish_analysis(incident_id, claim.token, result)
    second = later.claim_analysis(incident_id)
    assert second.token != claim.token
    with pytest.raises(LifecycleError):
        later.finish_analysis(incident_id, claim.token, result)
    with pytest.raises(LifecycleError):
        later.fail_analysis(incident_id, claim.token, "stale")
    later.finish_analysis(incident_id, second.token, result)
    assert later.get(incident_id)["attempts"] == 2
    assert later.history(incident_id)[2]["detail"]["event"] == "lease_reclaimed"


@pytest.mark.parametrize("field", ["executed", "approved", "wrong_id", "other_service", "changed_evidence", "malformed_diagnosis"])
def test_reject_invalid_analysis_without_state_change(db, field):
    incident = snapshot()
    incident_id = incident["incident_id"]
    db.ingest(incident)
    claim = db.claim_analysis(incident_id)
    result = process_incident_data(incident)
    if field == "executed":
        result["execution_performed"] = True
    elif field == "approved":
        result["proposal"]["status"] = "APPROVED"
    elif field == "wrong_id":
        result["diagnosis"]["incident_id"] = "INC-other"
    elif field == "other_service":
        result["proposal"]["target"] = "other"
    elif field == "changed_evidence":
        result["incident"]["evidence"]["logs"].append("fabricated")
    else:
        result["diagnosis"]["confidence"] = 2
    with pytest.raises((ValueError, ValidationError)):
        db.finish_analysis(incident_id, claim.token, result)
    assert db.get(incident_id)["state"] == "ANALYZING"
    assert db.get(incident_id)["analysis_result"] is None


def test_retry_failed_analysis_and_escalate(db, monkeypatch):
    incident = snapshot()
    incident_id = incident["incident_id"]
    db.ingest(incident)
    original = manage_incidents.process_incident_data
    def fail(*args):
        raise RuntimeError("secret diagnostic error")
    monkeypatch.setattr(manage_incidents, "process_incident_data", fail)
    with pytest.raises(RuntimeError):
        manage_incidents.analyze(db, incident_id)
    assert db.get(incident_id)["state"] == "ANALYSIS_FAILED"
    assert db.history(incident_id)[-1]["detail"]["reason"] == "RuntimeError"
    monkeypatch.setattr(manage_incidents, "process_incident_data", original)
    assert manage_incidents.analyze(db, incident_id)["state"] == "AWAITING_HUMAN_APPROVAL"
    db.escalate(incident_id, "needs manual review")
    assert db.get(incident_id)["state"] == "ESCALATED"
    with pytest.raises(LifecycleError):
        db.claim_analysis(incident_id)


def test_export_retries_after_disk_failure_and_does_not_lose_incident(db, tmp_path, monkeypatch):
    incident = snapshot()
    db.ingest(incident)
    original = incident_exports.write_incident
    def fail(*args):
        raise OSError("disk full")
    monkeypatch.setattr(incident_exports, "write_incident", fail)
    out = tmp_path / "exports"
    assert incident_exports.flush_exports(db, out) == 0
    assert db.pending_exports() == [incident]
    assert db.get(incident["incident_id"])["export_attempts"] == 1
    monkeypatch.setattr(incident_exports, "write_incident", original)
    reopened = IncidentStore(db.path)
    assert incident_exports.flush_exports(reopened, out) == 1
    assert reopened.pending_exports() == []
    assert json.loads((out / f"{incident['incident_id']}.json").read_text()) == incident


def test_export_crash_after_write_is_idempotent(db, tmp_path):
    incident = snapshot()
    db.ingest(incident)
    out = tmp_path / "exports"
    write_incident(out, incident)
    assert incident_exports.flush_exports(db, out) == 1
    assert db.pending_exports() == []


def test_export_conflict_never_overwrites_or_blocks_next_incident(db, tmp_path):
    first = snapshot(incident_id="INC-a")
    second = snapshot(incident_id="INC-b")
    db.ingest(first)
    db.ingest(second)
    out = tmp_path / "exports"
    out.mkdir()
    conflicting = out / "INC-a.json"
    conflicting.write_text('{"other":true}')
    assert incident_exports.flush_exports(db, out, limit=1) == 0
    assert conflicting.read_text() == '{"other":true}'
    assert incident_exports.flush_exports(db, out, limit=1) == 1
    assert db.pending_exports() == [first]


def test_cli_import_list_analyze_history_and_duplicate(tmp_path, capsys):
    db = tmp_path / "test.sqlite3"
    file = Path(__file__).resolve().parents[2] / "examples" / "incident-CrashLoopBackOff.json"
    def cli(*args):
        result = manage_incidents.main(["--db", str(db), *args])
        return result, json.loads(capsys.readouterr().out)
    assert cli("import", str(file))[1]["imported"] == 1
    assert cli("import", str(file))[1]["duplicates"] == 1
    _, entries = cli("list", "--state", "DETECTED")
    assert len(entries) == 1 and "payload" not in entries[0]
    incident_id = entries[0]["incident_id"]
    assert cli("analyze", incident_id)[1]["state"] == "AWAITING_HUMAN_APPROVAL"
    assert cli("history", incident_id)[1][-1]["to_state"] == "AWAITING_HUMAN_APPROVAL"
    assert cli("show", incident_id)[1]["analysis_result"]["execution_performed"] is False
    assert cli("escalate", incident_id, "--reason", "manual-review")[1]["state"] == "ESCALATED"


def test_export_does_not_acknowledge_changed_json_evidence_type(db, tmp_path):
    incident = snapshot()
    incident["evidence"]["metrics"]["healthy"] = True
    db.ingest(incident)
    out = tmp_path / "exports"
    out.mkdir()
    conflicting = copy.deepcopy(incident)
    conflicting["evidence"]["metrics"]["healthy"] = 1
    (out / f"{incident['incident_id']}.json").write_text(json.dumps(conflicting))
    assert incident_exports.flush_exports(db, out) == 0
    assert db.get(incident["incident_id"])["exported_at"] is None
