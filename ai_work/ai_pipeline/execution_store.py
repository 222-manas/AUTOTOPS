"""Durable at-most-one live dispatch intent, independent of Kubernetes transport.

An ambiguous or abandoned dispatch is never replayed. This is not exactly-once
execution: SQLite and the API server cannot share a transaction.
"""
import hmac
import json
import re
import secrets
from dataclasses import dataclass

from .approval_store import DIGEST, INCIDENT_ID, _matches, _digest
from .fixer.proposal import DNS_LABEL

CLAIM_SECONDS = 180
DISPATCH_SECONDS = 30
MIN_APPROVAL_REMAINING = 15
LIVE_STATES = {
    "SUBMITTED": "EXECUTION_SUBMITTED", "FAILED": "EXECUTION_FAILED",
    "UNKNOWN": "EXECUTION_UNKNOWN", "BLOCKED": "EXECUTION_BLOCKED",
}
SAFE_CODE = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,79}")
RESOURCE_NAME = re.compile(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?")
CLUSTER_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/@-]{0,127}")


class ExecutionDenied(ValueError):
    """Execution authorization, claim, or safety condition denied."""


def _json(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


@dataclass(frozen=True)
class ExecutionTarget:
    incident_id: str
    digest: str
    namespace: str
    service: str
    pod_name: str
    pod_uid: str
    container: str
    restart_count: int
    cluster: str


@dataclass(frozen=True)
class ExecutionClaim:
    target: ExecutionTarget
    token: str


class ExecutionStoreMixin:
    @staticmethod
    def _create_execution_schema(conn):
        conn.execute("""
            CREATE TABLE executions (
                incident_id TEXT PRIMARY KEY REFERENCES incidents(incident_id),
                proposal_digest TEXT NOT NULL, namespace TEXT NOT NULL,
                service TEXT NOT NULL, cluster TEXT NOT NULL, pod_name TEXT NOT NULL,
                pod_uid TEXT NOT NULL UNIQUE, container TEXT NOT NULL,
                restart_count INTEGER NOT NULL,
                status TEXT NOT NULL CHECK(status IN (
                    'CLAIMED','DISPATCHING','SUBMITTED','FAILED','UNKNOWN','BLOCKED')),
                token_hash TEXT NOT NULL, claimed_at REAL NOT NULL, lease_expires_at REAL,
                dispatch_at REAL, completed_at REAL, plan TEXT, outcome_code TEXT,
                CHECK (CASE WHEN status IN ('CLAIMED','DISPATCHING')
                           THEN lease_expires_at IS NOT NULL AND completed_at IS NULL
                           ELSE lease_expires_at IS NULL AND completed_at IS NOT NULL END),
                CHECK (CASE WHEN status IN ('DISPATCHING','SUBMITTED','FAILED','UNKNOWN')
                           THEN dispatch_at IS NOT NULL AND plan IS NOT NULL
                           ELSE dispatch_at IS NULL END)
            )
        """)
        # Until recovery verification exists, a submitted/uncertain action holds
        # its entire workload. A post-crash retry cannot bypass the guard.
        conn.execute("""
            CREATE UNIQUE INDEX one_workload_execution ON executions(namespace,service)
            WHERE status IN ('CLAIMED','DISPATCHING','SUBMITTED','UNKNOWN')
        """)
        conn.execute("CREATE INDEX execution_expiry ON executions(status,lease_expires_at)")
        conn.execute("""
            CREATE TABLE execution_events (
                sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_id TEXT NOT NULL REFERENCES incidents(incident_id),
                mode TEXT NOT NULL CHECK(mode IN ('DRY_RUN','LIVE')),
                event TEXT NOT NULL, changed_at REAL NOT NULL, detail TEXT NOT NULL
            )
        """)
        conn.execute("CREATE INDEX execution_events_incident ON execution_events(incident_id,sequence)")

    @staticmethod
    def _execution_row(conn, incident_id):
        return conn.execute("SELECT * FROM executions WHERE incident_id=?", (incident_id,)).fetchone()

    @staticmethod
    def _execution_record(row):
        if row is None:
            return None
        record = dict(row)
        record.pop("token_hash")
        record["plan"] = json.loads(record["plan"]) if record["plan"] is not None else None
        return record

    @staticmethod
    def _execution_event(conn, incident_id, mode, event, now, detail):
        conn.execute("""
            INSERT INTO execution_events(incident_id,mode,event,changed_at,detail)
            VALUES(?,?,?,?,?)
        """, (incident_id, mode, event, now, _json(detail)))

    def execution_history(self, incident_id):
        with self._connection(write=True) as conn:
            self._row(conn, incident_id)
            self._expire_reviews(conn, self.clock(), incident_id=incident_id)
            self._expire_executions(conn, self.clock(), incident_id=incident_id)
            return [dict(r, detail=json.loads(r["detail"])) for r in conn.execute("""
                SELECT sequence,mode,event,changed_at,detail FROM execution_events
                WHERE incident_id=? ORDER BY sequence
            """, (incident_id,))]

    def _target(self, conn, incident_id, digest, namespace, service, cluster, now):
        if not (_matches(INCIDENT_ID, incident_id) and _matches(DIGEST, digest)
                and _matches(DNS_LABEL, namespace) and _matches(DNS_LABEL, service)
                and _matches(CLUSTER_ID, cluster)):
            raise ExecutionDenied("Invalid execution identity or scope.")
        incident = conn.execute("SELECT * FROM incidents WHERE incident_id=?", (incident_id,)).fetchone()
        review = self._active_approval_row(conn, incident_id, digest, now)
        if review is None or incident is None:
            raise ExecutionDenied("No active matching approval.")
        if (incident["namespace"], incident["service"]) != (namespace, service):
            raise ExecutionDenied("Execution scope does not match the approved incident.")
        result = json.loads(incident["analysis_result"])
        if (result["proposal"]["action"] != "restart" or result["incident"]["failure_type"] != "CrashLoopBackOff"):
            raise ExecutionDenied("Only an approved CrashLoopBackOff restart candidate is executable.")
        evidence = result["incident"]["evidence"]
        pod, container = evidence["pod_status"], evidence["affected_container"]
        count = next(c["restart_count"] for c in pod["containers"] if c["name"] == container)
        if (not _matches(RESOURCE_NAME, pod["name"]) or not _matches(DNS_LABEL, container)
                or not isinstance(pod["uid"], str) or not 0 < len(pod["uid"]) <= 128
                or type(count) is not int or count < 2):
            raise ExecutionDenied("Malformed approved pod identity.")
        return ExecutionTarget(incident_id, digest, namespace, service, pod["name"],
                               pod["uid"], container, count, cluster), review

    def execution_target(self, incident_id, digest, *, namespace, service, cluster):
        result, error = None, None
        with self._connection(write=True) as conn:
            now = self.clock()
            self._expire_reviews(conn, now, incident_id=incident_id)
            self._expire_executions(conn, now, incident_id=incident_id)
            try:
                result, _ = self._target(conn, incident_id, digest, namespace, service, cluster, now)
            except ExecutionDenied as exc:
                error = exc
                if _matches(INCIDENT_ID, incident_id) and conn.execute(
                        "SELECT 1 FROM incidents WHERE incident_id=?", (incident_id,)).fetchone():
                    self._execution_event(conn, incident_id, "DRY_RUN", "authorization_denied", now,
                                          {"code": "ExecutionDenied"})
        if error:
            raise error
        return result

    def claim_execution(self, incident_id, digest, *, namespace, service, cluster, confirm_uid):
        """Claim once per incident and pod UID; serialize live workload dispatches."""
        result, error = None, None
        with self._connection(write=True) as conn:
            now = self.clock()
            self._expire_reviews(conn, now, limit=None)
            self._expire_executions(conn, now, limit=None)
            try:
                target, review = self._target(conn, incident_id, digest, namespace, service, cluster, now)
                if confirm_uid != target.pod_uid:
                    raise ExecutionDenied("Explicit pod UID confirmation does not match approval.")
                if review["approval_expires_at"] - now <= MIN_APPROVAL_REMAINING:
                    raise ExecutionDenied("Insufficient remaining approval validity.")
                if conn.execute("""
                    SELECT 1 FROM executions WHERE incident_id=? OR pod_uid=? OR
                    (namespace=? AND service=? AND released_at IS NULL AND status IN ('CLAIMED','DISPATCHING','SUBMITTED','UNKNOWN'))
                """, (incident_id, target.pod_uid, namespace, service)).fetchone():
                    raise ExecutionDenied("Duplicate pod/incident or unresolved workload execution.")
                token = secrets.token_urlsafe(32)
                expiry = min(now + CLAIM_SECONDS, review["approval_expires_at"])
                conn.execute("""
                    INSERT INTO executions(incident_id,proposal_digest,namespace,service,cluster,pod_name,pod_uid,
                       container,restart_count,status,token_hash,claimed_at,lease_expires_at)
                    VALUES(?,?,?,?,?,?,?,?,?,'CLAIMED',?,?,?)
                """, (incident_id, digest, namespace, service, cluster, target.pod_name, target.pod_uid,
                      target.container, target.restart_count, _digest(token), now, expiry))
                self._execution_event(conn, incident_id, "LIVE", "claimed", now,
                                      {"proposal_digest": digest, "pod_uid": target.pod_uid, "cluster": cluster})
                result = ExecutionClaim(target, token)
            except ExecutionDenied as exc:
                error = exc
                if _matches(INCIDENT_ID, incident_id) and conn.execute(
                        "SELECT 1 FROM incidents WHERE incident_id=?", (incident_id,)).fetchone():
                    self._execution_event(conn, incident_id, "LIVE", "claim_denied", now,
                                          {"code": "ExecutionDenied"})
        if error:
            raise error
        return result

    @staticmethod
    def _owns_claim(row, claim, status, now):
        return (row is not None and row["status"] == status
                and row["lease_expires_at"] is not None and row["lease_expires_at"] > now
                and isinstance(claim.token, str) and hmac.compare_digest(_digest(claim.token), row["token_hash"])
                and all(row[key] == getattr(claim.target, key) for key in
                        ("incident_id", "namespace", "service", "cluster", "pod_name", "pod_uid", "container", "restart_count"))
                and row["proposal_digest"] == claim.target.digest)

    @staticmethod
    def _valid_plan(target, plan):
        # This method is a trusted-process boundary, not an exposed RPC. Bind
        # the plan to immutable approval identity and require a bounded baseline.
        if not isinstance(plan, dict):
            return False
        expected = {"namespace": target.namespace, "service": target.service,
                    "pod_name": target.pod_name, "pod_uid": target.pod_uid, "container": target.container,
                    "cluster": target.cluster}
        if any(plan.get(k) != v for k, v in expected.items()):
            return False
        for key in ("pod_resource_version", "service_uid", "service_resource_version",
                    "deployment_uid", "deployment_resource_version", "replicaset_uid",
                    "replicaset_resource_version", "pdb_uid", "pdb_resource_version"):
            if not isinstance(plan.get(key), str) or not 0 < len(plan[key]) <= 256:
                return False
        siblings = plan.get("healthy_sibling_uids")
        return (type(plan.get("desired_replicas")) is int and 2 <= plan["desired_replicas"] <= 100
                and type(plan.get("healthy_siblings")) is int
                and plan["healthy_siblings"] == plan["desired_replicas"] - 1
                and isinstance(siblings, list) and len(siblings) == plan["healthy_siblings"]
                and all(isinstance(uid, str) and 0 < len(uid) <= 128 and uid != target.pod_uid for uid in siblings)
                and len(set(siblings)) == len(siblings)
                and type(plan.get("deployment_generation")) is int and plan["deployment_generation"] > 0
                and type(plan.get("pdb_min_available")) is int and 1 <= plan["pdb_min_available"] <= len(siblings)
                and type(plan.get("observed_restart_count")) is int
                and plan["observed_restart_count"] >= target.restart_count
                and len(_json(plan)) <= 8192)

    def record_dry_run(self, target, *, plan=None, code="DryRunAccepted", claim=None):
        if not _matches(SAFE_CODE, code):
            raise ValueError("Invalid dry-run outcome code.")
        with self._connection(write=True) as conn:
            now = self.clock()
            self._expire_reviews(conn, now, incident_id=target.incident_id)
            valid = (code == "DryRunAccepted" and self._valid_plan(target, plan)
                     and self._active_approval_row(conn, target.incident_id, target.digest, now) is not None)
            if claim is not None:
                row = self._execution_row(conn, target.incident_id)
                valid = valid and claim.target == target and self._owns_claim(row, claim, "CLAIMED", now)
                if valid:
                    conn.execute("UPDATE executions SET plan=? WHERE incident_id=?", (_json(plan), target.incident_id))
            self._execution_event(conn, target.incident_id, "LIVE" if claim is not None else "DRY_RUN",
                                  "dry_run_accepted" if valid else "dry_run_blocked", now,
                                  {"code": code if valid or code != "DryRunAccepted" else "ApprovalOrPlanInvalid",
                                   "proposal_digest": target.digest, "plan": plan if self._valid_plan(target, plan) else None})
        return valid

    def arm_execution(self, claim, plan):
        """Last durable authorization gate before the one real eviction call."""
        result, error = None, None
        target = claim.target
        with self._connection(write=True) as conn:
            now = self.clock()
            self._expire_reviews(conn, now, incident_id=target.incident_id)
            self._expire_executions(conn, now, incident_id=target.incident_id)
            row = self._execution_row(conn, target.incident_id)
            review = self._active_approval_row(conn, target.incident_id, target.digest, now)
            if not self._owns_claim(row, claim, "CLAIMED", now):
                error = ExecutionDenied("Execution claim stale or invalid.")
            elif review is None or review["approval_expires_at"] - now <= MIN_APPROVAL_REMAINING:
                error = ExecutionDenied("Approval revoked, expired or too close to expiry.")
            elif not self._valid_plan(target, plan) or row["plan"] != _json(plan):
                error = ExecutionDenied("Preflight plan does not match the accepted server dry-run.")
            else:
                conn.execute("""
                    UPDATE executions SET status='DISPATCHING',dispatch_at=?,lease_expires_at=?,plan=?
                    WHERE incident_id=?
                """, (now, now + DISPATCH_SECONDS, _json(plan), target.incident_id))
                conn.execute("UPDATE incidents SET state='EXECUTING',updated_at=? WHERE incident_id=?",
                             (now, target.incident_id))
                self._history(conn, target.incident_id, "APPROVED", "EXECUTING", now,
                              {"event": "execution_armed", "proposal_digest": target.digest})
                self._execution_event(conn, target.incident_id, "LIVE", "dispatch_armed", now,
                                      {"plan": plan, "proposal_digest": target.digest})
                result = True
        if error:
            raise error
        return result

    def dispatch_ready(self, claim):
        """Recheck the armed claim and current reviewer immediately before I/O.

        A pause/revocation after arming cannot knowingly send a stale request.
        There is still an unavoidable gap between this check and the API call.
        """
        target = claim.target
        ready = False
        with self._connection(write=True) as conn:
            now = self.clock()
            self._expire_executions(conn, now, incident_id=target.incident_id)
            row = self._execution_row(conn, target.incident_id)
            if self._owns_claim(row, claim, "DISPATCHING", now):
                review = self._active_approval_row(conn, target.incident_id, target.digest, now,
                                                   expected_state="EXECUTING")
                if (review is not None and review["approval_expires_at"] - now > MIN_APPROVAL_REMAINING
                        and now >= row["dispatch_at"]):
                    ready = True
                else:
                    self._terminal_execution(conn, row, "UNKNOWN", "DispatchAuthorizationLost", now)
        return ready

    def _terminal_execution(self, conn, row, status, code, now):
        incident = self._row(conn, row["incident_id"])
        conn.execute("""
            UPDATE executions SET status=?,completed_at=?,lease_expires_at=NULL,outcome_code=?
            WHERE incident_id=?
        """, (status, now, code, row["incident_id"]))
        # Revocation/expiry may have already stopped a pre-dispatch claim.
        if incident["state"] in ("APPROVED", "EXECUTING"):
            state = LIVE_STATES[status]
            conn.execute("UPDATE incidents SET state=?,updated_at=? WHERE incident_id=?",
                         (state, now, row["incident_id"]))
            self._history(conn, row["incident_id"], incident["state"], state, now,
                          {"event": "execution_" + status.lower(), "code": code,
                           "proposal_digest": row["proposal_digest"]})
        self._execution_event(conn, row["incident_id"], "LIVE", status.lower(), now, {"code": code})
        if status in ("SUBMITTED", "UNKNOWN"):
            self._enqueue_recovery(conn, self._execution_row(conn, row["incident_id"]), now)

    def finish_execution(self, claim, status, code):
        """Commit a terminal outcome; a lost/stale claim cannot change history."""
        if status not in LIVE_STATES or not _matches(SAFE_CODE, code):
            raise ValueError("Invalid execution outcome.")
        expected = "CLAIMED" if status == "BLOCKED" else "DISPATCHING"
        result, error = None, None
        with self._connection(write=True) as conn:
            now = self.clock()
            self._expire_reviews(conn, now, incident_id=claim.target.incident_id)
            self._expire_executions(conn, now, incident_id=claim.target.incident_id)
            row = self._execution_row(conn, claim.target.incident_id)
            if not self._owns_claim(row, claim, expected, now):
                error = ExecutionDenied("Execution claim stale or invalid.")
            else:
                self._terminal_execution(conn, row, status, code, now)
                result = self._execution_record(self._execution_row(conn, claim.target.incident_id))
        if error:
            raise error
        return result

    def _expire_executions(self, conn, now, *, incident_id=None, limit=100):
        rows = conn.execute("""
            SELECT * FROM executions WHERE status IN ('CLAIMED','DISPATCHING')
              AND lease_expires_at<=? AND (? IS NULL OR incident_id=?)
            ORDER BY lease_expires_at,incident_id LIMIT ?
        """, (now, incident_id, incident_id, -1 if limit is None else limit)).fetchall()
        for row in rows:
            status = "UNKNOWN" if row["status"] == "DISPATCHING" else "BLOCKED"
            self._terminal_execution(conn, row, status, "DispatchLeaseExpired" if status == "UNKNOWN"
                                     else "PreflightLeaseExpired", now)
        return len(rows)

    def expire_executions(self):
        with self._connection(write=True) as conn:
            now = self.clock()
            self._expire_reviews(conn, now, limit=None)
            return self._expire_executions(conn, now, limit=None)
