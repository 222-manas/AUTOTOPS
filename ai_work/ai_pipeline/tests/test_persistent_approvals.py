"""Approval authorization, transactional decisions, audit and expiry."""
import hashlib
import json
import sqlite3
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest

from ai_work.ai_pipeline.approval_store import (
    APPROVAL_TTL_SECONDS, REVIEW_TTL_SECONDS, ApprovalError, ReviewConflict, ReviewerAuthorizationError,
)
from ai_work.ai_pipeline.incident_store import IncidentStore, LifecycleError, SignalKey
from ai_work.ai_pipeline.runner import process_incident_data
from observability.watcher.incident import create_incident


def snapshot(incident_id="INC-REVIEW", namespace="default", service="demo-api"):
    return create_incident(incident_id, service, namespace, "CrashLoopBackOff", "HIGH", {
        "pod_status": {"uid": "uid-review", "name": "demo-api-pod",
                       "containers": [{"name": "app", "waiting_reason": "CrashLoopBackOff",
                                       "restart_count": 5}]},
        "affected_container": "app", "collection_errors": [],
        "metrics": {"restart_count": 5}, "kubernetes_events": [], "logs": ["synthetic"],
    })


def prepare(store, incident=None):
    incident = incident or snapshot()
    store.ingest(incident)
    claim = store.claim_analysis(incident["incident_id"])
    result = process_incident_data(claim.incident)
    store.finish_analysis(incident["incident_id"], claim.token, result, diagnoser="mock")
    return store.get(incident["incident_id"])


@pytest.fixture
def review(tmp_path):
    clock = [100]
    store = IncidentStore(tmp_path / "test.sqlite3", clock=lambda: clock[0])
    record = prepare(store)
    token = store.create_reviewer("alice", "default", "demo-api")
    return store, clock, token, record["review"]["proposal_digest"]


def decide(store, token, digest, **overrides):
    args = dict(reviewer_id="alice", token=token, expected_digest=digest,
                decision="APPROVED", reason="Reviewed evidence and investigation proposal.")
    args.update(overrides)
    return store.decide_review("INC-REVIEW", **args)


def test_review_opened_with_exact_digest_and_deadline(review):
    store, _, _, digest = review
    record = store.get("INC-REVIEW")
    canonical = json.dumps(record["analysis_result"], ensure_ascii=False,
                           sort_keys=True, separators=(",", ":"), allow_nan=False)
    assert digest == hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    assert record["review"]["review_expires_at"] == 100 + REVIEW_TTL_SECONDS
    assert record["review"]["decision"] is None
    assert store.list()[0]["proposal_digest"] == digest
    assert store.history("INC-REVIEW")[-1]["detail"]["proposal_digest"] == digest


def test_authorized_approval_persists_across_restart(review):
    store, clock, token, digest = review
    original = store.get("INC-REVIEW")["analysis_result"]
    clock[0] += 10
    decision = decide(store, token, digest)
    restarted = IncidentStore(store.path, clock=lambda: clock[0])
    record = restarted.get("INC-REVIEW")
    assert record["state"] == "APPROVED"
    assert record["review"] == decision
    assert decision["reviewer_id"] == "alice"
    assert decision["approval_expires_at"] == clock[0] + APPROVAL_TTL_SECONDS
    assert record["analysis_result"] == original
    assert record["analysis_result"]["proposal"]["status"] == "PROPOSED"
    assert record["analysis_result"]["execution_performed"] is False
    assert restarted.active_approval("INC-REVIEW", digest) == decision
    assert restarted.history("INC-REVIEW")[-1]["detail"]["event"] == "review_approved"
    assert restarted.review_attempts("INC-REVIEW")[0]["outcome"] == "APPROVED"


def test_rejection_is_terminal_and_cannot_be_approved(review):
    store, _, token, digest = review
    result = decide(store, token, digest, decision="REJECTED", reason="Insufficient evidence.")
    assert result["decision"] == "REJECTED"
    assert result["approval_expires_at"] is None
    assert store.get("INC-REVIEW")["state"] == "REJECTED"
    with pytest.raises(ReviewConflict):
        decide(store, token, digest)
    with pytest.raises(ReviewConflict):
        store.active_approval("INC-REVIEW", digest)
    with pytest.raises(LifecycleError):
        store.claim_analysis("INC-REVIEW")
    assert store.claim_next_analysis() is None


@pytest.mark.parametrize("override,outcome", [
    ({"reviewer_id": "unknown"}, "AUTH_DENIED"),
    ({"token": "bad"}, "AUTH_DENIED"),
    ({"token": "Z" * 43}, "AUTH_DENIED"),
    ({"expected_digest": "d" * 64}, "DIGEST_MISMATCH"),
    ({"expected_digest": "bad"}, "INVALID_REQUEST"),
    ({"reason": ""}, "INVALID_REQUEST"),
    ({"reason": "x" * 501}, "INVALID_REQUEST"),
    ({"decision": "EXECUTE"}, "INVALID_REQUEST"),
])
def test_invalid_decision_is_denied_and_audited(review, override, outcome):
    store, _, token, digest = review
    args = dict(reviewer_id="alice", token=token, expected_digest=digest,
                decision="APPROVED", reason="Reviewed.")
    args.update(override)
    with pytest.raises(ApprovalError):
        store.decide_review("INC-REVIEW", **args)
    assert store.get("INC-REVIEW")["state"] == "AWAITING_HUMAN_APPROVAL"
    assert store.get("INC-REVIEW")["review"]["decision"] is None
    event = store.review_attempts("INC-REVIEW")[0]
    assert event["outcome"] == outcome
    assert token not in json.dumps(event)


@pytest.mark.parametrize("namespace,service", [("other", "demo-api"), ("default", "other")])
def test_reviewer_scope_enforced_for_both_preview_and_decision(review, namespace, service):
    store, _, _, digest = review
    token = store.create_reviewer("other", namespace, service)
    with pytest.raises(ReviewerAuthorizationError):
        store.review_for("INC-REVIEW", reviewer_id="other", token=token)
    with pytest.raises(ReviewerAuthorizationError):
        decide(store, token, digest, reviewer_id="other")
    assert [e["outcome"] for e in store.review_attempts("INC-REVIEW")] == ["SCOPE_DENIED", "SCOPE_DENIED"]


def test_token_hash_not_plaintext_and_preview_audited(review):
    store, _, token, digest = review
    record = store.review_for("INC-REVIEW", reviewer_id="alice", token=token)
    assert record["review"]["proposal_digest"] == digest
    with sqlite3.connect(store.path) as conn:
        stored_hash = conn.execute("SELECT token_hash FROM reviewers").fetchone()[0]
        assert stored_hash == hashlib.sha256(token.encode()).hexdigest()
        assert token not in "\n".join(conn.iterdump())
    assert "token_hash" not in json.dumps(store.list_reviewers())
    assert token not in json.dumps(store.review_attempts())
    assert store.review_attempts()[0]["outcome"] == "REVIEW_VIEWED"
    with pytest.raises(ApprovalError):
        decide(store, token, digest, reason=token)


def test_token_cannot_be_reused_for_other_identity(review):
    store, _, token, digest = review
    store.create_reviewer("bob", "default", "demo-api")
    with pytest.raises(ReviewerAuthorizationError):
        decide(store, token, digest, reviewer_id="bob")
    with pytest.raises(ReviewConflict):
        store.create_reviewer("alice", "default", "demo-api")


@pytest.mark.parametrize("reviewer,namespace,service", [
    ("bad id", "default", "demo-api"), ("", "default", "demo-api"),
    ("alice2", "*", "demo-api"), ("alice2", "default", "*"),
    ("alice2", "default", "../bad"),
])
def test_provision_requires_exact_valid_scope(review, reviewer, namespace, service):
    store, _, _, _ = review
    with pytest.raises(ValueError):
        store.create_reviewer(reviewer, namespace, service)


def test_duplicate_approval_and_rejection_are_audited_without_overwrite(review):
    store, _, token, digest = review
    first = decide(store, token, digest)
    for decision in ("APPROVED", "REJECTED"):
        with pytest.raises(ReviewConflict):
            decide(store, token, digest, decision=decision)
    assert store.get("INC-REVIEW")["review"] == first
    assert [x["outcome"] for x in store.review_attempts("INC-REVIEW")] == ["CONFLICT", "CONFLICT", "APPROVED"]
    assert sum(r["detail"]["event"] == "review_approved" for r in store.history("INC-REVIEW")) == 1


def test_concurrent_approve_reject_only_one_wins(review):
    store, clock, token, digest = review
    bob = store.create_reviewer("bob", "default", "demo-api")
    barrier = Barrier(2)

    def attempt(args):
        reviewer_id, reviewer_token, decision = args
        other = IncidentStore(store.path, clock=lambda: clock[0])
        barrier.wait(timeout=10)
        try:
            return decide(other, reviewer_token, digest, reviewer_id=reviewer_id, decision=decision)["decision"]
        except ReviewConflict:
            return "CONFLICT"

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(attempt, [("alice", token, "APPROVED"), ("bob", bob, "REJECTED")]))
    assert outcomes.count("CONFLICT") == 1
    assert store.get("INC-REVIEW")["state"] in ("APPROVED", "REJECTED")
    assert len(store.review_attempts("INC-REVIEW")) == 2


def test_pending_review_expires_at_exact_deadline_after_restart(review):
    store, clock, token, digest = review
    clock[0] = 100 + REVIEW_TTL_SECONDS
    restarted = IncidentStore(store.path, clock=lambda: clock[0])
    with pytest.raises(ReviewConflict):
        decide(restarted, token, digest)
    assert restarted.get("INC-REVIEW")["state"] == "APPROVAL_EXPIRED"
    assert restarted.review_attempts("INC-REVIEW")[0]["outcome"] == "EXPIRED"
    assert restarted.history("INC-REVIEW")[-1]["detail"]["event"] == "review_expired"


def test_approval_expires_at_earlier_of_two_deadlines(review):
    store, clock, token, digest = review
    clock[0] = 100 + REVIEW_TTL_SECONDS - 5
    result = decide(store, token, digest)
    assert result["approval_expires_at"] == 100 + REVIEW_TTL_SECONDS
    clock[0] += 5
    assert store.list(state="APPROVAL_EXPIRED")[0]["incident_id"] == "INC-REVIEW"
    assert store.get("INC-REVIEW")["review"]["decision"] == "APPROVED"
    with pytest.raises(ReviewConflict):
        store.active_approval("INC-REVIEW", digest)
    assert store.history("INC-REVIEW")[-1]["detail"]["event"] == "approval_expired"


def test_approval_validity_expires_in_idle_worker_poll(review):
    store, clock, token, digest = review
    decide(store, token, digest)
    clock[0] += APPROVAL_TTL_SECONDS
    assert store.claim_next_analysis() is None
    assert store.get("INC-REVIEW")["state"] == "APPROVAL_EXPIRED"
    assert store.expire_reviews() == 0


def test_revocation_blocks_new_decisions_and_invalidates_active_approval(review):
    store, _, token, digest = review
    decide(store, token, digest)
    prepare(store, snapshot("INC-SECOND"))
    store.revoke_reviewer("alice", "Credential withdrawn.")
    assert store.get("INC-REVIEW")["state"] == "ESCALATED"
    assert store.get("INC-REVIEW")["review"]["decision"] == "APPROVED"
    assert store.history("INC-REVIEW")[-1]["detail"]["event"] == "reviewer_revoked"
    with pytest.raises(ReviewConflict):
        store.active_approval("INC-REVIEW", digest)
    second_digest = store.get("INC-SECOND")["review"]["proposal_digest"]
    with pytest.raises(ReviewerAuthorizationError):
        store.decide_review("INC-SECOND", reviewer_id="alice", token=token,
                            expected_digest=second_digest, decision="REJECTED", reason="review")
    assert [r["event"] for r in store.reviewer_history("alice")] == ["created", "revoked"]
    with pytest.raises(ReviewConflict):
        store.create_reviewer("alice", "default", "demo-api")


def test_escalating_approval_invalidates_without_erasing_decision(review):
    store, _, token, digest = review
    decide(store, token, digest)
    store.escalate("INC-REVIEW", "Manual safety stop")
    assert store.get("INC-REVIEW")["state"] == "ESCALATED"
    with pytest.raises(ReviewConflict):
        store.active_approval("INC-REVIEW", digest)


def test_tampered_analysis_fails_digest_and_policy(review):
    store, _, token, digest = review
    with sqlite3.connect(store.path) as conn:
        result = store.get("INC-REVIEW")["analysis_result"]
        result["proposal"]["action"] = "rollback"
        serialized = json.dumps(result, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        conn.execute("UPDATE incidents SET analysis_result=? WHERE incident_id='INC-REVIEW'", (serialized,))
    with pytest.raises(ReviewConflict):
        decide(store, token, digest)
    assert store.review_attempts()[0]["outcome"] == "DIGEST_MISMATCH"
    tampered_digest = hashlib.sha256(serialized.encode()).hexdigest()
    with sqlite3.connect(store.path) as conn:
        conn.execute("UPDATE incident_reviews SET proposal_digest=?", (tampered_digest,))
    with pytest.raises(ReviewConflict):
        decide(store, token, tampered_digest)
    assert store.review_attempts()[0]["outcome"] == "POLICY_DENIED"


def test_active_approval_refuses_wrong_digest_and_clock_rollback(review):
    store, clock, token, digest = review
    clock[0] += 10
    decide(store, token, digest)
    with pytest.raises(ReviewConflict):
        store.active_approval("INC-REVIEW", "d" * 64)
    clock[0] -= 1
    with pytest.raises(ReviewConflict):
        store.active_approval("INC-REVIEW", digest)


def test_cli_real_reviewer_provision_review_approve_and_audit(tmp_path):
    path = tmp_path / "cli.sqlite3"
    store = IncidentStore(path)
    prepare(store)
    base = [sys.executable, "-m", "ai_work.ai_pipeline.manage_incidents", "--db", str(path)]

    def cli(*args, token=None):
        result = subprocess.run(base + list(args), input=(token + "\n") if token is not None else None,
                                text=True, capture_output=True, timeout=15)
        return result

    provision = cli("reviewer-create", "alice", "--namespace", "default", "--service", "demo-api")
    assert provision.returncode == 0
    token = json.loads(provision.stdout)["token"]
    preview = cli("review", "INC-REVIEW", "--reviewer", "alice", "--token-stdin", token=token)
    assert preview.returncode == 0
    digest = json.loads(preview.stdout)["review"]["proposal_digest"]
    args = ("approve", "INC-REVIEW", "--reviewer", "alice", "--digest", digest,
            "--reason", "Reviewed", "--token-stdin")
    decision = cli(*args, token=token)
    assert decision.returncode == 0
    assert json.loads(decision.stdout)["decision"] == "APPROVED"
    duplicate = cli(*args, token=token)
    assert duplicate.returncode == 1
    audit = cli("review-audit", "INC-REVIEW")
    assert audit.returncode == 0
    assert len(json.loads(audit.stdout)) == 3
    for output in (preview, decision, duplicate, audit):
        assert token not in output.stdout and token not in output.stderr


def test_v3_migration_preserves_signals_results_history_and_deadlines(tmp_path):
    path = tmp_path / "migration.sqlite3"
    clock = [100]
    store = IncidentStore(path, clock=lambda: clock[0])
    incident = snapshot()
    key = SignalKey("default", "demo-api", "CrashLoopBackOff", "uid-review", "app")
    assert store.record_detection(incident, key)
    record = prepare(store, incident)
    original = record["analysis_result"]
    initial_history = store.history("INC-REVIEW")
    other = snapshot("INC-OTHER")
    store.ingest(other)
    claim = store.claim_analysis("INC-OTHER")
    # Simulate schema v3 (before any review tables), retaining real FK rows.
    with sqlite3.connect(path) as conn:
        conn.execute("DROP INDEX api_incident_scope")
        for table in ("api_audit", "api_login_buckets", "api_sessions", "api_users", "recovery_events", "recoveries", "execution_events", "executions", "review_attempts", "incident_reviews", "reviewer_history", "reviewers"):
            conn.execute(f"DROP TABLE {table}")
        conn.execute("DROP TABLE topology_snapshots")
        conn.execute("PRAGMA user_version=3")
    clock[0] += 20
    upgraded = IncidentStore(path, clock=lambda: clock[0])
    updated = upgraded.get("INC-REVIEW")
    assert updated["analysis_result"] == original
    assert updated["state"] == "AWAITING_HUMAN_APPROVAL"
    assert updated["review"]["opened_at"] == 100
    assert updated["review"]["review_expires_at"] == 100 + REVIEW_TTL_SECONDS
    assert upgraded.history("INC-REVIEW")[:-1] == initial_history
    assert upgraded.signal_count() == 1
    upgraded.finish_analysis("INC-OTHER", claim.token, process_incident_data(claim.incident))
    with sqlite3.connect(path) as conn:
        assert conn.execute("PRAGMA user_version").fetchone() == (8,)
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
    assert IncidentStore(path, clock=lambda: clock[0]).get("INC-REVIEW") == updated


def test_v3_migration_does_not_extend_expired_review(tmp_path):
    path = tmp_path / "old.sqlite3"
    store = IncidentStore(path, clock=lambda: 100)
    prepare(store)
    with sqlite3.connect(path) as conn:
        conn.execute("DROP INDEX api_incident_scope")
        for table in ("api_audit", "api_login_buckets", "api_sessions", "api_users", "recovery_events", "recoveries", "execution_events", "executions", "review_attempts", "incident_reviews", "reviewer_history", "reviewers"):
            conn.execute(f"DROP TABLE {table}")
        conn.execute("DROP TABLE topology_snapshots")
        conn.execute("PRAGMA user_version=3")
    upgraded = IncidentStore(path, clock=lambda: 100 + REVIEW_TTL_SECONDS)
    assert upgraded.get("INC-REVIEW")["state"] == "APPROVAL_EXPIRED"
    assert upgraded.history("INC-REVIEW")[-1]["detail"]["event"] == "review_expired"
