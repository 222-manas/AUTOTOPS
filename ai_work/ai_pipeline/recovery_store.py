"""Durable, lease-fenced recovery verification. Only confirmed recovery releases a hold."""
import hmac
import json
import math
import secrets
from dataclasses import dataclass

from .approval_store import _digest, _matches
from .execution_store import SAFE_CODE, CLUSTER_ID, RESOURCE_NAME

RECOVERY_SECONDS = 900
CHECK_SECONDS = 20
LEASE_SECONDS = 100
REQUIRED_HEALTHY = 3
MAX_SAMPLE_AGE = 40
MAX_STREAK_GAP = 90
TRAFFIC_WINDOW = 60
RECOVERABLE = ("SUBMITTED", "UNKNOWN")


class RecoveryDenied(ValueError):
    """Missing, expired or stale recovery claim."""


@dataclass(frozen=True)
class RecoveryClaim:
    incident_id: str
    token: str
    cluster: str
    plan: dict
    dispatch_at: float
    claimed_at: float
    expires_at: float


def _json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _number(value):
    try:
        return type(value) in (int, float) and math.isfinite(value)
    except OverflowError:
        return False


def _uid(value):
    return isinstance(value, str) and 0 < len(value) <= 128


def valid_observation(plan, dispatch_at, claimed_at, now, observation):
    """Validate bounded structured evidence again at the transaction boundary.

    The read-only probe and database owner are trusted local processes, not
    independently authenticated remote telemetry producers.
    """
    if not isinstance(observation, dict) or set(observation) != {"pods", "observed_at", "evaluated_at", "prometheus"}:
        return False
    ts, evaluated = observation["observed_at"], observation["evaluated_at"]
    if (not _number(ts) or not _number(evaluated) or not claimed_at <= evaluated <= ts <= now
            or now - ts > MAX_SAMPLE_AGE or now - evaluated > MAX_SAMPLE_AGE):
        return False
    if evaluated - dispatch_at < TRAFFIC_WINDOW:
        return False
    pods, metrics = observation["pods"], observation["prometheus"]
    if not isinstance(pods, list) or not isinstance(metrics, list) or len(pods) != plan["desired_replicas"] or len(metrics) != len(pods):
        return False
    identities = {}
    uids = set()
    siblings = set(plan["healthy_sibling_uids"])
    for pod in pods:
        if not isinstance(pod, dict) or set(pod) != {"name", "uid", "created_at", "restarts"}:
            return False
        name, uid, created, restarts = pod["name"], pod["uid"], pod["created_at"], pod["restarts"]
        if (not _matches(RESOURCE_NAME, name) or not _uid(uid) or name in identities or uid in uids
                or uid == plan["pod_uid"] or name == plan["pod_name"]
                or not _number(created) or not 0 <= created <= evaluated - TRAFFIC_WINDOW
                or not isinstance(restarts, dict) or not 1 <= len(restarts) <= 100
                or plan["container"] not in restarts
                or any(not _matches(RESOURCE_NAME, k) or type(v) is not int or v < 0 for k, v in restarts.items())):
            return False
        if uid not in siblings and (created < dispatch_at or any(restarts.values())):
            return False
        uids.add(uid)
        identities[name] = pod
    if not siblings <= uids or len(uids - siblings) != 1:
        return False
    names = set()
    for metric in metrics:
        if not isinstance(metric, dict) or set(metric) != {"pod", "sample_at", "requests", "successful"}:
            return False
        name, sample, total, success = (metric[k] for k in ("pod", "sample_at", "requests", "successful"))
        if (not isinstance(name, str) or name not in identities or name in names
                or not all(_number(v) for v in (sample, total, success))
                or not max(dispatch_at, identities[name]["created_at"], evaluated - MAX_SAMPLE_AGE) < sample <= evaluated
                or now - sample > MAX_SAMPLE_AGE
                or not 1 <= success <= total <= 1e12 or success / total < 0.90):
            return False
        names.add(name)
    return names == set(identities) and len(_json(observation)) <= 256000


class RecoveryStoreMixin:
    @staticmethod
    def _create_recovery_schema(conn):
        conn.execute("ALTER TABLE executions ADD COLUMN released_at REAL")
        conn.execute("DROP INDEX one_workload_execution")
        conn.execute("""
            CREATE UNIQUE INDEX one_workload_execution ON executions(namespace,service)
            WHERE released_at IS NULL AND status IN ('CLAIMED','DISPATCHING','SUBMITTED','UNKNOWN')
        """)
        conn.execute("""
            CREATE TABLE recoveries (
                incident_id TEXT PRIMARY KEY REFERENCES executions(incident_id),
                status TEXT NOT NULL CHECK(status IN ('PENDING','CHECKING','VERIFIED','ESCALATED')),
                deadline REAL NOT NULL, next_check_at REAL,
                token_hash TEXT, lease_expires_at REAL, claimed_at REAL,
                attempts INTEGER NOT NULL DEFAULT 0, healthy_streak INTEGER NOT NULL DEFAULT 0,
                last_observation TEXT, last_code TEXT, completed_at REAL,
                CHECK ((status='CHECKING' AND token_hash IS NOT NULL AND lease_expires_at IS NOT NULL
                        AND claimed_at IS NOT NULL) OR
                       (status!='CHECKING' AND token_hash IS NULL AND lease_expires_at IS NULL AND claimed_at IS NULL)),
                CHECK ((status IN ('PENDING','CHECKING') AND completed_at IS NULL AND next_check_at IS NOT NULL)
                       OR (status IN ('VERIFIED','ESCALATED') AND completed_at IS NOT NULL AND next_check_at IS NULL))
            )
        """)
        conn.execute("CREATE INDEX recovery_due ON recoveries(status,next_check_at,deadline)")
        conn.execute("""
            CREATE TABLE recovery_events (
                sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_id TEXT NOT NULL REFERENCES recoveries(incident_id),
                event TEXT NOT NULL, changed_at REAL NOT NULL, detail TEXT NOT NULL
            )
        """)
        conn.execute("CREATE INDEX recovery_events_incident ON recovery_events(incident_id,sequence)")

    @staticmethod
    def _recovery_event(conn, incident_id, event, now, detail):
        conn.execute("INSERT INTO recovery_events(incident_id,event,changed_at,detail) VALUES(?,?,?,?)",
                     (incident_id, event, now, _json(detail)))

    @staticmethod
    def _recovery_row(conn, incident_id):
        return conn.execute("SELECT * FROM recoveries WHERE incident_id=?", (incident_id,)).fetchone()

    @staticmethod
    def _recovery_record(row):
        if row is None:
            return None
        result = dict(row)
        result.pop("token_hash")
        result["last_observation"] = json.loads(row["last_observation"]) if row["last_observation"] else None
        return result

    def _enqueue_recovery(self, conn, execution, now):
        if execution["status"] not in RECOVERABLE or execution["dispatch_at"] is None:
            return
        deadline = execution["dispatch_at"] + RECOVERY_SECONDS
        cur = conn.execute("""
            INSERT OR IGNORE INTO recoveries(incident_id,status,deadline,next_check_at)
            VALUES(?,'PENDING',?,?)
        """, (execution["incident_id"], deadline, now))
        if cur.rowcount:
            self._recovery_event(conn, execution["incident_id"], "scheduled", now,
                                 {"deadline": deadline, "execution_status": execution["status"]})

    def _escalate_recovery(self, conn, row, now, code):
        iid = row["incident_id"]
        incident = self._row(conn, iid)
        conn.execute("""
            UPDATE recoveries SET status='ESCALATED',next_check_at=NULL,token_hash=NULL,
              lease_expires_at=NULL,claimed_at=NULL,last_code=?,completed_at=? WHERE incident_id=?
        """, (code, now, iid))
        # Deliberately leave execution.released_at NULL.
        if incident["state"] in ("EXECUTION_SUBMITTED", "EXECUTION_UNKNOWN"):
            conn.execute("UPDATE incidents SET state='RECOVERY_ESCALATED',updated_at=? WHERE incident_id=?",
                         (now, iid))
            self._history(conn, iid, incident["state"], "RECOVERY_ESCALATED", now,
                          {"event": "recovery_escalated", "code": code, "workload_hold_released": False})
        self._recovery_event(conn, iid, "escalated", now, {"code": code, "workload_hold_released": False})

    def _expire_recoveries(self, conn, now, *, incident_id=None):
        rows = conn.execute("""
            SELECT * FROM recoveries WHERE status IN ('PENDING','CHECKING')
            AND deadline<=? AND (? IS NULL OR incident_id=?)
        """, (now, incident_id, incident_id)).fetchall()
        for row in rows:
            self._escalate_recovery(conn, row, now, "RecoveryDeadlineExceeded")
        abandoned = conn.execute("""
            SELECT * FROM recoveries WHERE status='CHECKING' AND lease_expires_at<=?
            AND (? IS NULL OR incident_id=?)
        """, (now, incident_id, incident_id)).fetchall()
        for row in abandoned:
            conn.execute("""
                UPDATE recoveries SET status='PENDING',next_check_at=?,token_hash=NULL,lease_expires_at=NULL,
                claimed_at=NULL,healthy_streak=0,last_code='RecoveryLeaseExpired' WHERE incident_id=?
            """, (now, row["incident_id"]))
            self._recovery_event(conn, row["incident_id"], "lease_expired", now, {})
        return len(rows)

    def expire_recoveries(self):
        with self._connection(write=True) as conn:
            now = self.clock()
            self._expire_executions(conn, now, limit=None)
            return self._expire_recoveries(conn, now)

    def recovery_history(self, incident_id):
        with self._connection(write=True) as conn:
            self._row(conn, incident_id)
            now = self.clock()
            self._expire_executions(conn, now, incident_id=incident_id)
            self._expire_recoveries(conn, now, incident_id=incident_id)
            return [dict(r, detail=json.loads(r["detail"])) for r in conn.execute("""
                SELECT sequence,event,changed_at,detail FROM recovery_events
                WHERE incident_id=? ORDER BY sequence
            """, (incident_id,))]

    def claim_next_recovery(self, *, cluster):
        if not _matches(CLUSTER_ID, cluster):
            raise RecoveryDenied("Invalid cluster context.")
        with self._connection(write=True) as conn:
            now = self.clock()
            self._expire_executions(conn, now, limit=None)
            self._expire_recoveries(conn, now)
            row = conn.execute("""
                SELECT r.*,e.cluster,e.plan,e.dispatch_at FROM recoveries r
                JOIN executions e USING(incident_id) JOIN incidents i USING(incident_id)
                WHERE r.status='PENDING' AND r.next_check_at<=? AND r.deadline>?
                  AND e.cluster=? AND e.status IN ('SUBMITTED','UNKNOWN') AND e.released_at IS NULL
                  AND i.state IN ('EXECUTION_SUBMITTED','EXECUTION_UNKNOWN')
                ORDER BY r.next_check_at,r.incident_id LIMIT 1
            """, (now, now, cluster)).fetchone()
            if row is None:
                return None
            token = secrets.token_urlsafe(32)
            expiry = min(now + LEASE_SECONDS, row["deadline"])
            conn.execute("""
                UPDATE recoveries SET status='CHECKING',token_hash=?,lease_expires_at=?,claimed_at=?,
                  attempts=attempts+1 WHERE incident_id=?
            """, (_digest(token), expiry, now, row["incident_id"]))
            self._recovery_event(conn, row["incident_id"], "claimed", now, {"attempt": row["attempts"] + 1})
            return RecoveryClaim(row["incident_id"], token, cluster, json.loads(row["plan"]),
                                 row["dispatch_at"], now, expiry)

    def finish_recovery(self, claim, *, observation=None, code="Healthy"):
        """Fenced completion; audit the evidence, or reset the streak and retry."""
        if not _matches(SAFE_CODE, code):
            raise RecoveryDenied("Invalid outcome code.")
        with self._connection(write=True) as conn:
            now = self.clock()
            self._expire_recoveries(conn, now, incident_id=claim.incident_id)
            row = self._recovery_row(conn, claim.incident_id)
            execution = self._execution_row(conn, claim.incident_id)
            incident = self._row(conn, claim.incident_id)
            if (row is None or row["status"] != "CHECKING" or row["lease_expires_at"] <= now
                    or row["deadline"] <= now or row["claimed_at"] != claim.claimed_at
                    or not isinstance(claim.token, str)
                    or not hmac.compare_digest(_digest(claim.token), row["token_hash"])
                    or execution["status"] not in RECOVERABLE or execution["released_at"] is not None
                    or execution["cluster"] != claim.cluster or execution["dispatch_at"] != claim.dispatch_at
                    or json.loads(execution["plan"]) != claim.plan
                    or incident["state"] not in ("EXECUTION_SUBMITTED", "EXECUTION_UNKNOWN")):
                # Commit expiry reconciliation rather than roll it back.
                return "STALE"
            valid = code == "Healthy" and valid_observation(claim.plan, claim.dispatch_at, claim.claimed_at, now, observation)
            streak = 0
            if valid:
                streak = 1
                previous = json.loads(row["last_observation"]) if row["last_observation"] and row["healthy_streak"] else None
                if previous:
                    gap = observation["observed_at"] - previous["observed_at"]
                    prev_samples = {m["pod"]: m["sample_at"] for m in previous["prometheus"]}
                    if (CHECK_SECONDS <= gap <= MAX_STREAK_GAP
                            and sorted(observation["pods"], key=lambda p: p["name"]) == sorted(previous["pods"], key=lambda p: p["name"])
                            and all(m["sample_at"] > prev_samples.get(m["pod"], math.inf) for m in observation["prometheus"])):
                        streak = row["healthy_streak"] + 1
            else:
                code = "ObservationInvalid" if code == "Healthy" else code
            result = "VERIFIED" if streak >= REQUIRED_HEALTHY else "PENDING"
            conn.execute("""
                UPDATE recoveries SET status=?,healthy_streak=?,last_observation=?,last_code=?,
                next_check_at=?,token_hash=NULL,lease_expires_at=NULL,claimed_at=NULL,completed_at=?
                WHERE incident_id=?
            """, (result, streak, _json(observation) if valid else row["last_observation"], code,
                  None if result == "VERIFIED" else min(now + CHECK_SECONDS, row["deadline"]),
                  now if result == "VERIFIED" else None, claim.incident_id))
            self._recovery_event(conn, claim.incident_id, "observed" if valid else "check_failed", now,
                                 {"code": code, "healthy_streak": streak, "observation": observation if valid else None})
            if result == "VERIFIED":
                # One atomic transaction: preserve execution outcome and pod-level
                # deduplication, resolve incident, release only this workload hold.
                conn.execute("UPDATE executions SET released_at=? WHERE incident_id=? AND released_at IS NULL",
                             (now, claim.incident_id))
                conn.execute("UPDATE incidents SET state='RESOLVED',updated_at=? WHERE incident_id=?",
                             (now, claim.incident_id))
                self._history(conn, claim.incident_id, incident["state"], "RESOLVED", now,
                              {"event": "recovery_verified", "workload_hold_released": True, "execution_status": execution["status"]})
                self._recovery_event(conn, claim.incident_id, "verified", now,
                                     {"workload_hold_released": True, "execution_status": execution["status"]})
            return result
