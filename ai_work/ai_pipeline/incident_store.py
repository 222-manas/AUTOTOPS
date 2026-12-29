"""Durable, single-cluster incident storage and review lifecycle.

SQLite is the source of truth. Detection and deduplication are committed in the
same transaction. JSON exports are an asynchronous, retryable compatibility
projection. Review, execution, and recovery evidence are persisted independently.
"""
import json
import logging
import math
import os
import re
import sqlite3
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from jsonschema import ValidationError, validate

from ai_work.ai_pipeline.approval_store import ApprovalStoreMixin
from ai_work.ai_pipeline.execution_store import ExecutionStoreMixin
from ai_work.ai_pipeline.recovery_store import RecoveryStoreMixin
from ai_work.ai_pipeline.api_store import ApiStoreMixin
from ai_work.ai_pipeline.topology_store import TopologyStoreMixin

from ai_work.ai_pipeline.fixer.proposal import POLICY_VERSION, RemediationProposal

SCHEMAS = Path(__file__).resolve().parents[1] / "schemas"
INCIDENT_SCHEMA = json.loads((SCHEMAS / "incident.json").read_text(encoding="utf-8"))
DIAGNOSIS_SCHEMA = json.loads((SCHEMAS / "diagnosis.json").read_text(encoding="utf-8"))
PROPOSAL_SCHEMA = json.loads((SCHEMAS / "remediation.json").read_text(encoding="utf-8"))

STATES = ("DETECTED", "ANALYZING", "ANALYSIS_FAILED", "AWAITING_HUMAN_APPROVAL",
          "APPROVED", "REJECTED", "APPROVAL_EXPIRED", "ESCALATED", "EXECUTING",
          "EXECUTION_SUBMITTED", "EXECUTION_FAILED", "EXECUTION_UNKNOWN", "EXECUTION_BLOCKED")
V5_STATES = STATES
STATES = V5_STATES + ("RESOLVED", "RECOVERY_ESCALATED")
VERSION = 8
APPLICATION_ID = 0x41544F50  # "ATOP"
LOG = logging.getLogger("autotops.incident_store")


class IncidentConflict(ValueError):
    """The same incident ID refers to different immutable evidence."""


class LifecycleError(ValueError):
    """The operation is not valid for the current state or analysis lease."""


def default_db_path(env=None):
    env = os.environ if env is None else env
    out_dir = Path(env.get("INCIDENT_DIR", str(Path.home() / "autotops" / "incidents")))
    return Path(env.get("AUTOTOPS_DB_PATH", str(out_dir / "autotops.sqlite3")))


def _json(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _validated_payload(incident):
    validate(incident, INCIDENT_SCHEMA)
    if not re.fullmatch(r"INC-[A-Za-z0-9-]+", incident["incident_id"]):
        raise ValueError("Incident ID must be a safe INC- identifier.")
    if incident["status"] != "OPEN":
        raise ValueError("Only OPEN detection snapshots can enter the active lifecycle.")
    for key in ("service", "namespace", "detected_at"):
        if not incident[key].strip():
            raise ValueError(f"Incident {key} must not be blank.")
    return _json(incident)


@dataclass(frozen=True)
class SignalKey:
    namespace: str
    service: str
    failure_type: str
    pod_uid: str = ""
    container: str = ""

    def __post_init__(self):
        if not self.namespace or not self.service:
            raise ValueError("Signal needs a namespace and service.")
        if self.failure_type == "HighHTTP5xxRate":
            if self.pod_uid or self.container:
                raise ValueError("HTTP signal is service-scoped.")
        elif self.failure_type in ("CrashLoopBackOff", "OOMKilled"):
            if not self.pod_uid or not self.container:
                raise ValueError("Pod signal needs a UID and container.")
        else:
            raise ValueError("Unsupported failure signal.")

    def values(self):
        return (self.namespace, self.service, self.failure_type, self.pod_uid, self.container)


@dataclass(frozen=True)
class AnalysisClaim:
    incident: dict
    token: str
    expires_at: float


@dataclass(frozen=True)
class RetryPolicy:
    """Automatic analysis limits; the attempt count includes abandoned leases."""
    max_attempts: int = 3
    base_backoff: float = 5
    max_backoff: float = 60

    def __post_init__(self):
        if type(self.max_attempts) is not int or not 1 <= self.max_attempts <= 100:
            raise ValueError("Maximum attempts must be an integer between 1 and 100.")
        if (not math.isfinite(self.base_backoff) or not math.isfinite(self.max_backoff)
                or not 0 < self.base_backoff <= self.max_backoff <= 86400):
            raise ValueError("Backoff must be positive, finite and capped at one day.")

    def delay(self, attempts):
        return min(self.max_backoff, self.base_backoff * 2 ** max(0, attempts - 1))


class IncidentStore(ApprovalStoreMixin, ExecutionStoreMixin, RecoveryStoreMixin, ApiStoreMixin, TopologyStoreMixin):
    def __init__(self, path, *, clock=time.time):
        self.path = Path(path)
        self.clock = clock
        # Do not change the mode of existing user directories or database files.
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            pass
        else:
            os.close(fd)
        self._initialize()

    @contextmanager
    def _connection(self, *, write=False, foreign_keys=True):
        conn = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys=ON" if foreign_keys else "PRAGMA foreign_keys=OFF")
            conn.execute("PRAGMA synchronous=FULL")
            if write:
                conn.execute("BEGIN IMMEDIATE")
            yield conn
            if write:
                conn.commit()
        except BaseException:
            if write:
                conn.rollback()
            raise
        finally:
            conn.close()

    def _initialize(self):
        # SQLite table rebuild requires FK enforcement off on this migration
        # connection only, before BEGIN; verify all foreign keys before commit.
        with self._connection(write=True, foreign_keys=False) as conn:
            version = conn.execute("PRAGMA user_version").fetchone()[0]
            app_id = conn.execute("PRAGMA application_id").fetchone()[0]
            if version == VERSION and app_id == APPLICATION_ID:
                return
            if version in (1, 2, 3, 4, 5, 6, 7) and app_id == APPLICATION_ID:
                if version == 1:
                    self._migrate_v2(conn)
                if version <= 2:
                    self._migrate_v3(conn)
                if version <= 3:
                    self._migrate_v4(conn)
                if version <= 4:
                    self._migrate_v5(conn)
                if version <= 5:
                    self._migrate_v6(conn)
                if version <= 6:
                    self._migrate_v7(conn)
                self._migrate_v8(conn)
                return
            if version != 0 or app_id != 0:
                raise RuntimeError("Not a supported AutoTops incident database.")
            if conn.execute("SELECT name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' LIMIT 1").fetchone():
                raise RuntimeError("Refusing to initialize a non-empty, unrelated database.")
            conn.execute("""
                CREATE TABLE incidents (
                    incident_id TEXT PRIMARY KEY,
                    namespace TEXT NOT NULL,
                    service TEXT NOT NULL,
                    failure_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    state TEXT NOT NULL CHECK (state IN (
                        'DETECTED','ANALYZING','ANALYSIS_FAILED',
                        'AWAITING_HUMAN_APPROVAL','ESCALATED'
                    )),
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL,
                    exported_at REAL,
                    export_attempts INTEGER NOT NULL DEFAULT 0,
                    last_export_error TEXT,
                    analysis_result TEXT,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    lease_token TEXT,
                    lease_expires_at REAL,
                    CHECK ((state='ANALYZING' AND lease_token IS NOT NULL
                            AND lease_expires_at IS NOT NULL)
                           OR (state!='ANALYZING' AND lease_token IS NULL
                            AND lease_expires_at IS NULL))
                )
            """)
            conn.execute("""
                CREATE TABLE incident_history (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id TEXT NOT NULL REFERENCES incidents(incident_id),
                    from_state TEXT,
                    to_state TEXT NOT NULL,
                    changed_at REAL NOT NULL,
                    detail TEXT NOT NULL
                )
            """)
            conn.execute("""
                CREATE TABLE detection_signals (
                    namespace TEXT NOT NULL,
                    service TEXT NOT NULL,
                    failure_type TEXT NOT NULL,
                    pod_uid TEXT NOT NULL,
                    container TEXT NOT NULL,
                    last_emitted_at REAL NOT NULL,
                    marker TEXT,
                    incident_id TEXT NOT NULL REFERENCES incidents(incident_id),
                    PRIMARY KEY(namespace,service,failure_type,pod_uid,container)
                )
            """)
            conn.execute("CREATE INDEX incidents_queue ON incidents(state,created_at,incident_id)")
            conn.execute("CREATE INDEX incident_export_queue ON incidents(exported_at,created_at)")
            conn.execute("CREATE INDEX incident_history_lookup ON incident_history(incident_id,sequence)")
            conn.execute(f"PRAGMA application_id={APPLICATION_ID}")
            self._migrate_v2(conn)
            self._migrate_v3(conn)
            self._migrate_v4(conn)
            self._migrate_v5(conn)
            self._migrate_v6(conn)
            self._migrate_v7(conn)
            self._migrate_v8(conn)
        # If another process opened the just-initialized database, WAL setup can
        # briefly be busy. SQLite rollback-journal transactions remain durable.
        try:
            with self._connection() as conn:
                conn.execute("PRAGMA journal_mode=WAL")
        except sqlite3.OperationalError:
            LOG.warning("Could not enable WAL; database remains transactional.")

    @staticmethod
    def _migrate_v2(conn):
        # Both schema changes and the version marker commit atomically.
        conn.execute("ALTER TABLE incidents ADD COLUMN next_attempt_at REAL")
        conn.execute("ALTER TABLE incidents ADD COLUMN last_analysis_error TEXT")
        conn.execute("CREATE INDEX incident_analysis_retry ON incidents(state,next_attempt_at)")
        conn.execute("PRAGMA user_version=2")

    def _migrate_v3(self, conn):
        # Prior approval-pending proposals did not pass this policy. Keep the
        # original result and evidence intact, but fail closed for manual review.
        now = self.clock()
        rows = conn.execute(
            "SELECT incident_id FROM incidents WHERE state='AWAITING_HUMAN_APPROVAL'"
        ).fetchall()
        for row in rows:
            conn.execute("""
                UPDATE incidents SET state='ESCALATED',updated_at=?,next_attempt_at=NULL
                WHERE incident_id=?
            """, (now, row["incident_id"]))
            self._history(conn, row["incident_id"], "AWAITING_HUMAN_APPROVAL", "ESCALATED", now,
                          {"event": "legacy_proposal_requires_review", "policy_version": POLICY_VERSION})
        conn.execute("PRAGMA user_version=3")

    @staticmethod
    def _rebuild_incidents(conn, states):
        # Fixed internal state tuples only; never interpolate caller input.
        state_sql = ",".join(repr(state) for state in states)
        conn.execute(f"""
            CREATE TABLE incidents_new (
                incident_id TEXT PRIMARY KEY, namespace TEXT NOT NULL, service TEXT NOT NULL,
                failure_type TEXT NOT NULL, severity TEXT NOT NULL, payload TEXT NOT NULL,
                state TEXT NOT NULL CHECK (state IN ({state_sql})),
                created_at REAL NOT NULL, updated_at REAL NOT NULL, exported_at REAL,
                export_attempts INTEGER NOT NULL DEFAULT 0, last_export_error TEXT,
                analysis_result TEXT, attempts INTEGER NOT NULL DEFAULT 0,
                lease_token TEXT, lease_expires_at REAL, next_attempt_at REAL,
                last_analysis_error TEXT,
                CHECK ((state='ANALYZING' AND lease_token IS NOT NULL AND lease_expires_at IS NOT NULL)
                       OR (state!='ANALYZING' AND lease_token IS NULL AND lease_expires_at IS NULL))
            )
        """)
        columns = ("incident_id,namespace,service,failure_type,severity,payload,state,created_at,"
                   "updated_at,exported_at,export_attempts,last_export_error,analysis_result,attempts,"
                   "lease_token,lease_expires_at,next_attempt_at,last_analysis_error")
        conn.execute(f"INSERT INTO incidents_new({columns}) SELECT {columns} FROM incidents")
        conn.execute("DROP TABLE incidents")
        conn.execute("ALTER TABLE incidents_new RENAME TO incidents")
        conn.execute("CREATE INDEX incidents_queue ON incidents(state,created_at,incident_id)")
        conn.execute("CREATE INDEX incident_export_queue ON incidents(exported_at,created_at)")
        conn.execute("CREATE INDEX incident_analysis_retry ON incidents(state,next_attempt_at)")
    def _migrate_v4(self, conn):
        self._rebuild_incidents(conn, ("DETECTED", "ANALYZING", "ANALYSIS_FAILED",
                                "AWAITING_HUMAN_APPROVAL", "APPROVED", "REJECTED",
                                "APPROVAL_EXPIRED", "ESCALATED"))
        self._create_review_schema(conn)
        now = self.clock()
        # Only current policy results receive a review; their original analysis
        # timestamp controls age, so migration never extends a review deadline.
        for row in conn.execute("SELECT * FROM incidents WHERE state='AWAITING_HUMAN_APPROVAL'").fetchall():
            if self._stored_policy_valid(conn, row) and row["updated_at"] <= now:
                self._open_review(conn, row["incident_id"], row["analysis_result"], row["updated_at"])
                review = self._review_row(conn, row["incident_id"])
                self._history(conn, row["incident_id"], row["state"], row["state"], now,
                              {"event": "review_migrated", "proposal_digest": review["proposal_digest"],
                               "review_expires_at": review["review_expires_at"]})
            else:
                conn.execute("UPDATE incidents SET state='ESCALATED',updated_at=? WHERE incident_id=?",
                             (now, row["incident_id"]))
                self._history(conn, row["incident_id"], row["state"], "ESCALATED", now,
                              {"event": "review_migration_policy_denied"})
        self._expire_reviews(conn, now, limit=None)
        if conn.execute("PRAGMA foreign_key_check").fetchone() is not None:
            raise RuntimeError("Foreign key integrity check failed during migration.")
        conn.execute("PRAGMA user_version=4")

    def _migrate_v5(self, conn):
        self._rebuild_incidents(conn, V5_STATES)
        self._create_execution_schema(conn)
        if conn.execute("PRAGMA foreign_key_check").fetchone() is not None:
            raise RuntimeError("Foreign key integrity check failed during execution migration.")
        conn.execute("PRAGMA user_version=5")

    def _migrate_v6(self, conn):
        self._rebuild_incidents(conn, STATES)
        self._create_recovery_schema(conn)
        now = self.clock()
        for row in conn.execute("SELECT * FROM executions WHERE status IN ('SUBMITTED','UNKNOWN')").fetchall():
            self._enqueue_recovery(conn, row, now)
        self._expire_executions(conn, now, limit=None)
        self._expire_recoveries(conn, now)
        if conn.execute("PRAGMA foreign_key_check").fetchone() is not None:
            raise RuntimeError("Foreign key integrity check failed during recovery migration.")
        conn.execute("PRAGMA user_version=6")

    def _migrate_v7(self, conn):
        self._create_api_schema(conn)
        if conn.execute("PRAGMA foreign_key_check").fetchone() is not None:
            raise RuntimeError("Foreign key integrity check failed during API migration.")
        conn.execute("PRAGMA user_version=7")

    def _migrate_v8(self, conn):
        self._create_topology_schema(conn)
        if conn.execute("PRAGMA foreign_key_check").fetchone() is not None:
            raise RuntimeError("Foreign key integrity check failed during topology migration.")
        conn.execute("PRAGMA user_version=8")

    @staticmethod
    def _history(conn, incident_id, before, after, now, detail):
        conn.execute(
            "INSERT INTO incident_history(incident_id,from_state,to_state,changed_at,detail) VALUES(?,?,?,?,?)",
            (incident_id, before, after, now, _json(detail)),
        )

    @staticmethod
    def _row(conn, incident_id):
        row = conn.execute("SELECT * FROM incidents WHERE incident_id=?", (incident_id,)).fetchone()
        if row is None:
            raise KeyError(incident_id)
        return row

    def _insert(self, conn, incident, payload, now):
        existing = conn.execute("SELECT payload FROM incidents WHERE incident_id=?",
                                (incident["incident_id"],)).fetchone()
        if existing is not None:
            if existing["payload"] != payload:
                raise IncidentConflict("Incident ID already exists with different evidence.")
            return False
        conn.execute("""
            INSERT INTO incidents(incident_id,namespace,service,failure_type,severity,payload,state,created_at,updated_at)
            VALUES(?,?,?,?,?,?,'DETECTED',?,?)
        """, (incident["incident_id"], incident["namespace"], incident["service"],
              incident["failure_type"], incident["severity"], payload, now, now))
        self._history(conn, incident["incident_id"], None, "DETECTED", now, {"event": "ingested"})
        return True

    def ingest(self, incident):
        """Import an existing OPEN JSON snapshot, idempotently and without rewriting evidence."""
        payload = _validated_payload(incident)
        with self._connection(write=True) as conn:
            return self._insert(conn, incident, payload, self.clock())

    @staticmethod
    def _signal_row(conn, key):
        return conn.execute("""
            SELECT * FROM detection_signals
            WHERE namespace=? AND service=? AND failure_type=? AND pod_uid=? AND container=?
        """, key.values()).fetchone()

    @staticmethod
    def _due(row, key, marker, now, cooldown):
        if row is None:
            return True
        if key.failure_type == "OOMKilled":
            return row["marker"] != _json(marker)
        return now - row["last_emitted_at"] >= cooldown

    @staticmethod
    def _validate_signal(key, marker, cooldown):
        if not math.isfinite(cooldown) or cooldown <= 0:
            raise ValueError("Cooldown must be finite and positive.")
        if key.failure_type == "OOMKilled" and marker is None:
            raise ValueError("OOM signal needs a termination marker.")
        if key.failure_type != "OOMKilled" and marker is not None:
            raise ValueError("Only OOM signals use a termination marker.")

    def signal_due(self, key, *, marker=None, cooldown=300):
        """Read-only precheck to avoid expensive evidence collection for duplicates."""
        self._validate_signal(key, marker, cooldown)
        with self._connection() as conn:
            return self._due(self._signal_row(conn, key), key, marker, self.clock(), cooldown)

    def record_detection(self, incident, key, *, marker=None, cooldown=300):
        """Atomically check cooldown/marker, insert incident, update signal and audit history."""
        payload = _validated_payload(incident)
        self._validate_signal(key, marker, cooldown)
        if (incident["namespace"], incident["service"], incident["failure_type"]) != key.values()[:3]:
            raise ValueError("Signal identity does not match incident.")
        if key.pod_uid:
            evidence = incident["evidence"]
            if evidence["pod_status"].get("uid") != key.pod_uid or evidence.get("affected_container") != key.container:
                raise ValueError("Signal pod/container does not match incident evidence.")
        with self._connection(write=True) as conn:
            now = self.clock()
            if not self._due(self._signal_row(conn, key), key, marker, now, cooldown):
                return False
            if not self._insert(conn, incident, payload, now):
                return False
            conn.execute("""
                INSERT INTO detection_signals(
                    namespace,service,failure_type,pod_uid,container,last_emitted_at,marker,incident_id
                ) VALUES(?,?,?,?,?,?,?,?)
                ON CONFLICT(namespace,service,failure_type,pod_uid,container)
                DO UPDATE SET last_emitted_at=excluded.last_emitted_at,
                  marker=excluded.marker,incident_id=excluded.incident_id
            """, (*key.values(), now, _json(marker) if marker is not None else None, incident["incident_id"]))
            return True

    def clear_signal(self, key):
        """Reset a known cleared recurring signal; never assert incident resolution."""
        if key.failure_type == "OOMKilled":
            raise ValueError("OOM termination markers are historical, not recurring health signals.")
        with self._connection(write=True) as conn:
            conn.execute("""
                DELETE FROM detection_signals
                WHERE namespace=? AND service=? AND failure_type=? AND pod_uid=? AND container=?
            """, key.values())

    def prune_pods(self, namespace, service, live_uids):
        """Only call after a successful pod list; incident history is never deleted."""
        live_uids = set(live_uids)
        with self._connection(write=True) as conn:
            rows = conn.execute("""
                SELECT DISTINCT pod_uid FROM detection_signals WHERE namespace=? AND service=? AND pod_uid!=''
            """, (namespace, service)).fetchall()
            conn.executemany("""
                DELETE FROM detection_signals WHERE namespace=? AND service=? AND pod_uid=?
            """, [(namespace, service, row["pod_uid"]) for row in rows if row["pod_uid"] not in live_uids])

    def signal_count(self):
        with self._connection() as conn:
            return conn.execute("SELECT COUNT(*) FROM detection_signals").fetchone()[0]

    @staticmethod
    def _record(row):
        return {
            "incident_id": row["incident_id"], "state": row["state"],
            "incident": json.loads(row["payload"]),
            "analysis_result": json.loads(row["analysis_result"]) if row["analysis_result"] else None,
            "created_at": row["created_at"], "updated_at": row["updated_at"],
            "exported_at": row["exported_at"], "export_attempts": row["export_attempts"],
            "last_export_error": row["last_export_error"], "attempts": row["attempts"],
            "lease_expires_at": row["lease_expires_at"],
            "next_attempt_at": row["next_attempt_at"],
            "last_analysis_error": row["last_analysis_error"],
        }

    def get(self, incident_id):
        with self._connection(write=True) as conn:
            self._expire_reviews(conn, self.clock(), incident_id=incident_id)
            self._expire_executions(conn, self.clock(), incident_id=incident_id)
            self._expire_recoveries(conn, self.clock(), incident_id=incident_id)
            record = self._record(self._row(conn, incident_id))
            review = self._review_row(conn, incident_id)
            record["review"] = dict(review) if review is not None else None
            record["execution"] = self._execution_record(self._execution_row(conn, incident_id))
            record["recovery"] = self._recovery_record(self._recovery_row(conn, incident_id))
            return record

    def list(self, *, state=None, limit=100):
        if state is not None and state not in STATES:
            raise ValueError("Unknown lifecycle state.")
        if not isinstance(limit, int) or not 1 <= limit <= 1000:
            raise ValueError("Limit must be between 1 and 1000.")
        with self._connection(write=True) as conn:
            self._expire_reviews(conn, self.clock(), limit=None)
            self._expire_executions(conn, self.clock(), limit=None)
            self._expire_recoveries(conn, self.clock())
            rows = conn.execute("""
                SELECT i.incident_id,i.namespace,i.service,i.failure_type,i.severity,i.state,
                       i.created_at,i.updated_at,i.exported_at,i.export_attempts,i.last_export_error,
                       i.attempts,i.lease_expires_at,i.next_attempt_at,i.last_analysis_error,
                       r.proposal_digest,r.review_expires_at,r.decision,r.reviewer_id,
                       r.decided_at,r.approval_expires_at,e.status AS execution_status,e.outcome_code,e.released_at,
                       v.status AS recovery_status,v.deadline AS recovery_deadline,v.healthy_streak
                FROM incidents i LEFT JOIN incident_reviews r USING(incident_id)
                LEFT JOIN executions e USING(incident_id)
                LEFT JOIN recoveries v USING(incident_id)
                WHERE (? IS NULL OR i.state=?)
                ORDER BY i.created_at,i.incident_id LIMIT ?
            """, (state, state, limit)).fetchall()
            return [dict(row) for row in rows]

    def history(self, incident_id):
        with self._connection(write=True) as conn:
            self._expire_reviews(conn, self.clock(), incident_id=incident_id)
            self._expire_executions(conn, self.clock(), incident_id=incident_id)
            self._expire_recoveries(conn, self.clock(), incident_id=incident_id)
            self._row(conn, incident_id)
            rows = conn.execute("""
                SELECT sequence,from_state,to_state,changed_at,detail
                FROM incident_history WHERE incident_id=? ORDER BY sequence
            """, (incident_id,)).fetchall()
            return [dict(row, detail=json.loads(row["detail"])) for row in rows]

    def pending_exports(self, *, limit=100):
        if not isinstance(limit, int) or not 1 <= limit <= 1000:
            raise ValueError("Limit must be between 1 and 1000.")
        with self._connection() as conn:
            rows = conn.execute("""
                SELECT payload FROM incidents WHERE exported_at IS NULL
                ORDER BY export_attempts,created_at,incident_id LIMIT ?
            """, (limit,)).fetchall()
            return [json.loads(row["payload"]) for row in rows]

    def mark_exported(self, incident_id):
        with self._connection(write=True) as conn:
            self._row(conn, incident_id)
            conn.execute("""
                UPDATE incidents SET exported_at=COALESCE(exported_at,?),last_export_error=NULL WHERE incident_id=?
            """, (self.clock(), incident_id))

    def mark_export_failed(self, incident_id, reason):
        """Move a failing export behind unattempted records, avoiding head-of-line blocking."""
        with self._connection(write=True) as conn:
            self._row(conn, incident_id)
            conn.execute("""
                UPDATE incidents SET export_attempts=export_attempts+1,last_export_error=?
                WHERE incident_id=? AND exported_at IS NULL
            """, (reason, incident_id))

    def claim_analysis(self, incident_id, *, lease_seconds=300):
        """Claim or reclaim analysis. A stale claimant cannot commit a result."""
        if not math.isfinite(lease_seconds) or lease_seconds <= 0:
            raise ValueError("Lease must be finite and positive.")
        with self._connection(write=True) as conn:
            now = self.clock()
            row = self._row(conn, incident_id)
            before = row["state"]
            if before == "ANALYZING":
                if row["lease_expires_at"] > now:
                    raise LifecycleError("Analysis already claimed.")
            elif before not in ("DETECTED", "ANALYSIS_FAILED"):
                raise LifecycleError(f"Cannot claim analysis from {before}.")
            # Explicit operator retries may bypass automatic scheduling.
            return self._claim(conn, row, now, lease_seconds)

    def _claim(self, conn, row, now, lease_seconds):
        token = uuid.uuid4().hex
        expiry = now + lease_seconds
        incident_id = row["incident_id"]
        before = row["state"]
        conn.execute("""
            UPDATE incidents SET state='ANALYZING',updated_at=?,attempts=attempts+1,
                lease_token=?,lease_expires_at=?,next_attempt_at=NULL WHERE incident_id=?
        """, (now, token, expiry, incident_id))
        self._history(conn, incident_id, before, "ANALYZING", now,
                      {"event": "lease_reclaimed" if before == "ANALYZING" else "analysis_claimed",
                       "attempt": row["attempts"] + 1})
        return AnalysisClaim(json.loads(row["payload"]), token, expiry)

    def claim_next_analysis(self, *, lease_seconds=300, policy=RetryPolicy()):
        """Recover abandoned jobs and claim one due incident in a single transaction.

        No network or AI work happens while the database write lock is held.
        """
        if not math.isfinite(lease_seconds) or lease_seconds <= 0:
            raise ValueError("Lease must be finite and positive.")
        with self._connection(write=True) as conn:
            now = self.clock()
            self._expire_reviews(conn, now)
            self._expire_executions(conn, now)
            self._expire_recoveries(conn, now)
            # Process a bounded number per poll, keeping writer transactions short.
            abandoned = conn.execute("""
                SELECT * FROM incidents WHERE state='ANALYZING' AND lease_expires_at<=?
                ORDER BY lease_expires_at,incident_id LIMIT 100
            """, (now,)).fetchall()
            for row in abandoned:
                self._record_failure(conn, row, now, "LeaseExpired", policy,
                                     retry_from=row["lease_expires_at"])
            # Includes legacy/manual failures and changes to the configured limit.
            exhausted = conn.execute("""
                SELECT * FROM incidents WHERE state='ANALYSIS_FAILED' AND attempts>=?
                ORDER BY created_at,incident_id LIMIT 100
            """, (policy.max_attempts,)).fetchall()
            for row in exhausted:
                self._record_failure(conn, row, now,
                                     row["last_analysis_error"] or "AttemptsExhausted", policy)
            row = conn.execute("""
                SELECT * FROM incidents
                WHERE state IN ('DETECTED','ANALYSIS_FAILED') AND attempts<?
                    AND (next_attempt_at IS NULL OR next_attempt_at<=?)
                ORDER BY COALESCE(next_attempt_at,created_at),created_at,incident_id LIMIT 1
            """, (policy.max_attempts, now)).fetchone()
            return self._claim(conn, row, now, lease_seconds) if row is not None else None

    def _active_claim(self, conn, incident_id, token, now):
        row = self._row(conn, incident_id)
        if (row["state"] != "ANALYZING" or not isinstance(token, str) or not token
                or row["lease_token"] != token or row["lease_expires_at"] <= now):
            raise LifecycleError("Analysis lease is stale or invalid.")
        return row

    @staticmethod
    def _validate_analysis(incident_id, result, diagnoser):
        """Recompute and serialize a policy-validated analysis."""
        if diagnoser not in (None, "mock", "ollama"):
            raise ValueError("Unsupported diagnoser provenance.")
        required = {"incident_id", "incident", "status", "diagnosis", "proposal", "execution_performed",
                    "policy_version"}
        if (not isinstance(result, dict) or not required.issubset(result)
                or set(result) - required - {"message"}):
            raise ValueError("Invalid analysis result fields.")
        if (result["status"] != "AWAITING_HUMAN_APPROVAL" or result["execution_performed"] is not False
                or result["incident_id"] != incident_id or result["policy_version"] != POLICY_VERSION):
            raise ValueError("Only an unexecuted, approval-pending result is accepted.")
        validate(result["diagnosis"], DIAGNOSIS_SCHEMA)
        validate(result["proposal"], PROPOSAL_SCHEMA)
        if (result["diagnosis"]["incident_id"] != incident_id
                or result["proposal"]["incident_id"] != incident_id
                or result["proposal"]["status"] != "PROPOSED"):
            raise ValueError("Mismatched or pre-approved analysis result.")
        if "message" in result and not isinstance(result["message"], str):
            raise ValueError("Analysis message must be text.")
        # Recompute the policy independently of the worker, before taking the
        # write lock. The transaction then checks this snapshot against storage.
        _validated_payload(result["incident"])
        expected = RemediationProposal().create(result["incident"], result["diagnosis"])
        if expected["action"] == "restart" and diagnoser != "ollama":
            raise ValueError("A restart candidate requires non-mock diagnoser provenance.")
        if _json(result["proposal"]) != _json(expected):
            raise ValueError("Proposal does not match the current remediation policy.")
        return _json(result)

    def _stored_policy_valid(self, conn, row):
        try:
            result = json.loads(row["analysis_result"])
            provenance = conn.execute("""
                SELECT detail FROM incident_history WHERE incident_id=? AND to_state='AWAITING_HUMAN_APPROVAL'
                AND from_state='ANALYZING' ORDER BY sequence DESC LIMIT 1
            """, (row["incident_id"],)).fetchone()
            if provenance is None:
                return False
            detail = json.loads(provenance["detail"])
            if detail.get("event") != "analysis_completed" or detail.get("policy_version") != POLICY_VERSION:
                return False
            return (self._validate_analysis(row["incident_id"], result, detail.get("diagnoser")) == row["analysis_result"]
                    and _json(result["incident"]) == row["payload"]
                    and result["proposal"]["target"] == row["service"])
        except (ValueError, ValidationError, KeyError, TypeError, AttributeError):
            return False

    def finish_analysis(self, incident_id, token, result, *, diagnoser=None):
        """Persist a policy-checked proposal and open its time-limited review atomically."""
        serialized = self._validate_analysis(incident_id, result, diagnoser)
        with self._connection(write=True) as conn:
            now = self.clock()
            row = self._active_claim(conn, incident_id, token, now)
            if _json(result["incident"]) != row["payload"] or result["proposal"]["target"] != row["service"]:
                raise ValueError("Analysis does not match persisted evidence or service.")
            conn.execute("""
                UPDATE incidents SET state='AWAITING_HUMAN_APPROVAL',updated_at=?,analysis_result=?,
                    lease_token=NULL,lease_expires_at=NULL,next_attempt_at=NULL,last_analysis_error=NULL
                    WHERE incident_id=?
            """, (now, serialized, incident_id))
            self._open_review(conn, incident_id, serialized, now)
            review = self._review_row(conn, incident_id)
            self._history(conn, incident_id, "ANALYZING", "AWAITING_HUMAN_APPROVAL", now,
                          {"event": "analysis_completed", "diagnoser": diagnoser, "policy_version": POLICY_VERSION,
                           "proposal_digest": review["proposal_digest"],
                           "review_expires_at": review["review_expires_at"]})

    def fail_analysis(self, incident_id, token, reason, *, policy=None):
        """Record an error; automatic callers atomically schedule or escalate."""
        if not isinstance(reason, str) or not reason.strip() or len(reason) > 200:
            raise ValueError("Failure reason must be a short non-empty operational code.")
        with self._connection(write=True) as conn:
            now = self.clock()
            row = self._active_claim(conn, incident_id, token, now)
            return self._record_failure(conn, row, now, reason, policy)

    def _record_failure(self, conn, row, now, reason, policy, *, retry_from=None):
        exhausted = policy is not None and row["attempts"] >= policy.max_attempts
        state = "ESCALATED" if exhausted else "ANALYSIS_FAILED"
        due = None
        if policy is not None and not exhausted:
            due = (now if retry_from is None else retry_from) + policy.delay(row["attempts"])
        conn.execute("""
            UPDATE incidents SET state=?,updated_at=?,lease_token=NULL,lease_expires_at=NULL,
                next_attempt_at=?,last_analysis_error=? WHERE incident_id=?
        """, (state, now, due, reason, row["incident_id"]))
        self._history(conn, row["incident_id"], row["state"], state, now,
                      {"event": "attempts_exhausted" if exhausted else "analysis_failed",
                       "reason": reason, "attempt": row["attempts"], "next_attempt_at": due})
        return state

    def escalate(self, incident_id, reason):
        if not isinstance(reason, str) or not reason.strip() or len(reason) > 200:
            raise ValueError("Escalation reason must be a short non-empty operational code.")
        with self._connection(write=True) as conn:
            now = self.clock()
            row = self._row(conn, incident_id)
            if row["state"] not in ("DETECTED", "ANALYSIS_FAILED", "AWAITING_HUMAN_APPROVAL", "APPROVED"):
                raise LifecycleError("Escalation is not allowed during active analysis or from terminal review states.")
            self._escalate_in_transaction(conn, row, now, reason.strip())

    def _escalate_in_transaction(self, conn, row, now, reason):
        conn.execute("UPDATE incidents SET state='ESCALATED',updated_at=?,next_attempt_at=NULL WHERE incident_id=?",
                     (now, row["incident_id"]))
        self._history(conn, row["incident_id"], row["state"], "ESCALATED", now,
                      {"event": "escalated", "reason": reason})
