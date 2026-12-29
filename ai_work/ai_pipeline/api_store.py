"""Persistent API accounts, revocable sessions and scoped transaction boundaries.

The local database owner provisions accounts. HTTP clients never receive an
execution claim, raw evidence, password hash, reviewer token or session digest.
"""
import json
import math
import re
import secrets
from contextlib import contextmanager
from functools import lru_cache
from threading import BoundedSemaphore

from .approval_store import DIGEST, INCIDENT_ID, TOKEN, _digest, _matches, _valid_reason
from .fixer.proposal import DNS_LABEL

USERNAME = re.compile(r"[a-z0-9][a-z0-9_.-]{2,47}")
ROLES = ("viewer", "reviewer", "admin")
SESSION_SECONDS = 3600
MAX_SESSIONS = 5
GLOBAL_ATTEMPTS = 30
GLOBAL_WINDOW = 60
ACCOUNT_ATTEMPTS = 5
ACCOUNT_WINDOW = 300
PASSWORD_MIN = 12
PASSWORD_MAX = 128
_HASH_SLOTS = BoundedSemaphore(4)
_SAFE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,252}")
_SAFE_EVENT = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,79}")
_METRICS = ("restart_count", "http_5xx_last_minute", "requests_last_minute",
            "request_rate_per_sec", "http_5xx_ratio", "min_errors", "error_ratio_threshold",
            "telemetry_available")


class ApiProblem(ValueError):
    def __init__(self, status, code):
        self.status, self.code = status, code
        super().__init__(code)


@lru_cache(maxsize=1)
def _hasher():
    from argon2 import PasswordHasher, Type
    return PasswordHasher(time_cost=3, memory_cost=32768, parallelism=1, type=Type.ID)


@lru_cache(maxsize=1)
def _dummy_hash():
    return _hasher().hash(secrets.token_urlsafe(32))


def _password_valid(password, *, provisioning=False):
    return (isinstance(password, str)
            and (PASSWORD_MIN if provisioning else 1) <= len(password) <= PASSWORD_MAX
            and len(password.encode("utf-8", errors="replace")) <= 512
            and not any(0xD800 <= ord(c) <= 0xDFFF for c in password))


def _verify_password(encoded, password):
    from argon2.exceptions import VerificationError, InvalidHashError
    try:
        return _hasher().verify(encoded, password)
    except (VerificationError, InvalidHashError, UnicodeError):
        return False


def _public_user(row):
    return {k: row[k] for k in ("username", "role", "namespace", "service", "created_at", "disabled_at")}


def _pick(row, fields):
    return None if row is None else {k: row[k] for k in fields}


def _safe_identifier(value):
    return value if _matches(_SAFE_ID, value) else None


def _safe_code(value):
    return value if _matches(_SAFE_EVENT, value) else None


def _number(value):
    if type(value) is bool:
        return value
    try:
        return value if type(value) in (int, float) and abs(value) <= 1e15 and math.isfinite(value) else None
    except OverflowError:
        return None


def _evidence_projection(payload):
    # No raw logs, event messages, model text, arbitrary keys, or free-form
    # notes. Structured Kubernetes identity and numeric telemetry are allowed.
    data = payload.get("evidence", {})
    pod = data.get("pod_status", {})
    metrics = data.get("metrics", {})
    containers = pod.get("containers", []) if isinstance(pod, dict) else []
    if not isinstance(containers, list):
        containers = []
    return {
        "pod": {
            "name": _safe_identifier(pod.get("name")),
            "uid": _safe_identifier(pod.get("uid")),
            "phase": _safe_code(pod.get("phase")),
            "containers": [
                {"name": _safe_identifier(c.get("name")), "ready": c.get("ready") if type(c.get("ready")) is bool else None,
                 "restart_count": _number(c.get("restart_count")),
                 "waiting_reason": _safe_code(c.get("waiting_reason")),
                 "terminated_reason": _safe_code(c.get("terminated_reason")),
                 "last_terminated_reason": _safe_code(c.get("last_terminated_reason"))}
                for c in containers[:100] if isinstance(c, dict)]
        } if isinstance(pod, dict) else None,
        "affected_container": _safe_identifier(data.get("affected_container")),
        "metrics": {k: _number(metrics.get(k)) for k in _METRICS if isinstance(metrics, dict) and k in metrics},
        "collection_error_count": len(data["collection_errors"]) if isinstance(data.get("collection_errors"), list) else None,
        "raw_evidence_omitted": True,
    }


def _history_projection(row):
    detail = json.loads(row["detail"])
    allowed = {"event": _safe_code(detail.get("event")), "code": _safe_code(detail.get("code")),
               "workload_hold_released": detail.get("workload_hold_released")
               if type(detail.get("workload_hold_released")) is bool else None}
    result = {k: row[k] for k in row.keys() if k != "detail"}
    result["detail"] = {k: v for k, v in allowed.items() if v is not None}
    return result


class ApiStoreMixin:
    @staticmethod
    def _create_api_schema(conn):
        conn.execute("""
            CREATE TABLE api_users (
                username TEXT PRIMARY KEY, password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('viewer','reviewer','admin')),
                namespace TEXT NOT NULL, service TEXT NOT NULL,
                reviewer_id TEXT UNIQUE REFERENCES reviewers(reviewer_id),
                created_at REAL NOT NULL, disabled_at REAL,
                CHECK ((role='reviewer' AND reviewer_id IS NOT NULL)
                       OR (role!='reviewer' AND reviewer_id IS NULL))
            )
        """)
        conn.execute("""
            CREATE TABLE api_sessions (
                token_hash TEXT PRIMARY KEY CHECK(length(token_hash)=64),
                username TEXT NOT NULL REFERENCES api_users(username),
                created_at REAL NOT NULL, expires_at REAL NOT NULL CHECK(expires_at>created_at)
            )
        """)
        conn.execute("CREATE INDEX api_session_user ON api_sessions(username,created_at)")
        conn.execute("CREATE INDEX api_session_expiry ON api_sessions(expires_at)")
        # Bounded key space: global + 4096 hashed username buckets (including
        # unknown accounts). No arbitrary attacker-controlled usernames stored.
        conn.execute("""
            CREATE TABLE api_login_buckets (
                bucket TEXT PRIMARY KEY, opened_at REAL NOT NULL, attempts INTEGER NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE api_audit (
                sequence INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT REFERENCES api_users(username),
                namespace TEXT, service TEXT, incident_id TEXT REFERENCES incidents(incident_id),
                event TEXT NOT NULL, outcome TEXT NOT NULL, changed_at REAL NOT NULL
            )
        """)
        conn.execute("CREATE INDEX api_audit_scope ON api_audit(namespace,service,sequence)")
        conn.execute("CREATE INDEX api_audit_incident ON api_audit(incident_id,sequence)")
        conn.execute("CREATE INDEX api_incident_scope ON incidents(namespace,service,incident_id)")

    @staticmethod
    def _api_event(conn, user, event, outcome, now, *, incident_id=None):
        conn.execute("""
            INSERT INTO api_audit(username,namespace,service,incident_id,event,outcome,changed_at)
            VALUES(?,?,?,?,?,?,?)
        """, (user["username"] if user else None, user["namespace"] if user else None,
              user["service"] if user else None, incident_id, event, outcome, now))

    def create_api_user(self, username, password, *, role, namespace, service):
        """Trusted local provisioner only; no HTTP account management."""
        if (not _matches(USERNAME, username) or role not in ROLES or not _matches(DNS_LABEL, namespace)
                or not _matches(DNS_LABEL, service) or not _password_valid(password, provisioning=True)):
            raise ApiProblem(422, "invalid_account")
        encoded = _hasher().hash(password)
        with self._connection(write=True) as conn:
            now = self.clock()
            if conn.execute("SELECT 1 FROM api_users WHERE username=?", (username,)).fetchone():
                raise ApiProblem(409, "account_exists")
            reviewer_id = None
            if role == "reviewer":
                # Existing executor understands reviewers. The linked credential
                # is random and discarded, never shared with the HTTP client.
                reviewer_id = "api-" + secrets.token_hex(20)
                conn.execute("""
                    INSERT INTO reviewers(reviewer_id,token_hash,namespace,service,created_at)
                    VALUES(?,?,?,?,?)
                """, (reviewer_id, _digest(secrets.token_urlsafe(32)), namespace, service, now))
                conn.execute("INSERT INTO reviewer_history(reviewer_id,event,changed_at) VALUES(?,'created',?)",
                             (reviewer_id, now))
            conn.execute("""
                INSERT INTO api_users(username,password_hash,role,namespace,service,reviewer_id,created_at)
                VALUES(?,?,?,?,?,?,?)
            """, (username, encoded, role, namespace, service, reviewer_id, now))
            user = conn.execute("SELECT * FROM api_users WHERE username=?", (username,)).fetchone()
            self._api_event(conn, user, "account_created", "OK", now)
            return _public_user(user)

    def disable_api_user(self, username):
        if not _matches(USERNAME, username):
            raise ApiProblem(422, "invalid_account")
        with self._connection(write=True) as conn:
            now = self.clock()
            user = conn.execute("SELECT * FROM api_users WHERE username=?", (username,)).fetchone()
            if user is None or user["disabled_at"] is not None:
                raise ApiProblem(404, "account_not_available")
            conn.execute("UPDATE api_users SET disabled_at=? WHERE username=?", (now, username))
            conn.execute("DELETE FROM api_sessions WHERE username=?", (username,))
            if user["reviewer_id"]:
                reviewer = conn.execute("SELECT revoked_at FROM reviewers WHERE reviewer_id=?", (user["reviewer_id"],)).fetchone()
                if reviewer is not None and reviewer["revoked_at"] is None:
                    self._revoke_reviewer_in_transaction(conn, user["reviewer_id"], "API account disabled", now)
            self._api_event(conn, user, "account_disabled", "OK", now)

    def list_api_users(self):
        with self._connection() as conn:
            return [_public_user(r) for r in conn.execute("SELECT * FROM api_users ORDER BY username")]

    def local_api_audit(self, *, limit=100):
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ApiProblem(422, "invalid_limit")
        with self._connection() as conn:
            return [dict(r) for r in conn.execute("SELECT * FROM api_audit ORDER BY sequence DESC LIMIT ?", (limit,))]

    @staticmethod
    def _reserve_login(conn, username, now):
        buckets = [("global", GLOBAL_WINDOW, GLOBAL_ATTEMPTS),
                   ("u:" + _digest(username)[:3], ACCOUNT_WINDOW, ACCOUNT_ATTEMPTS)]
        changes = []
        for bucket, window, maximum in buckets:
            row = conn.execute("SELECT * FROM api_login_buckets WHERE bucket=?", (bucket,)).fetchone()
            if row is None or now >= row["opened_at"] + window:
                changes.append((bucket, now, 1))
            elif now < row["opened_at"] or row["attempts"] >= maximum:
                return False
            else:
                changes.append((bucket, row["opened_at"], row["attempts"] + 1))
        conn.executemany("""
            INSERT INTO api_login_buckets(bucket,opened_at,attempts) VALUES(?,?,?)
            ON CONFLICT(bucket) DO UPDATE SET opened_at=excluded.opened_at,attempts=excluded.attempts
        """, changes)
        return True

    def api_login(self, username, password):
        if not _matches(USERNAME, username) or not _password_valid(password):
            raise ApiProblem(401, "invalid_credentials")
        with self._connection(write=True) as conn:
            now = self.clock()
            if not self._reserve_login(conn, username, now):
                raise ApiProblem(429, "login_rate_limited")
            user = conn.execute("SELECT * FROM api_users WHERE username=?", (username,)).fetchone()
        # Hash outside the SQLite write lock; bound simultaneous expensive
        # operations per process and use persistent attempt limits across workers.
        if not _HASH_SLOTS.acquire(blocking=False):
            raise ApiProblem(429, "login_rate_limited")
        try:
            dummy = _dummy_hash()
            encoded = user["password_hash"] if user is not None and user["disabled_at"] is None else dummy
            matches = _verify_password(encoded, password)
        finally:
            _HASH_SLOTS.release()
        result = None
        with self._connection(write=True) as conn:
            now = self.clock()
            current = conn.execute("SELECT * FROM api_users WHERE username=?", (username,)).fetchone()
            if (matches and user is not None and current is not None and current["disabled_at"] is None
                    and user["disabled_at"] is None and current["password_hash"] == user["password_hash"]
                    and current["created_at"] <= now):
                conn.execute("DELETE FROM api_sessions WHERE expires_at<=?", (now,))
                # Keep at most MAX_SESSIONS; remove oldest before minting.
                conn.execute("""
                    DELETE FROM api_sessions WHERE username=? AND token_hash IN (
                        SELECT token_hash FROM api_sessions WHERE username=? ORDER BY created_at DESC,token_hash DESC
                        LIMIT -1 OFFSET ?
                    )
                """, (username, username, MAX_SESSIONS - 1))
                raw = secrets.token_urlsafe(32)
                conn.execute("INSERT INTO api_sessions VALUES(?,?,?,?)",
                             (_digest(raw), username, now, now + SESSION_SECONDS))
                self._api_event(conn, current, "login", "OK", now)
                result = {"access_token": raw, "token_type": "bearer", "expires_in": SESSION_SECONDS}
            else:
                # Never record unknown username strings, passwords, or tokens.
                self._api_event(conn, current, "login", "DENIED", now)
        if result is None:
            raise ApiProblem(401, "invalid_credentials")
        return result

    @staticmethod
    def _api_auth(conn, token, now):
        if not _matches(TOKEN, token):
            return None
        return conn.execute("""
            SELECT u.* FROM api_sessions s JOIN api_users u USING(username)
            WHERE s.token_hash=? AND s.created_at<=? AND s.expires_at>? AND u.disabled_at IS NULL
        """, (_digest(token), now, now)).fetchone()

    @contextmanager
    def _api_transaction(self, token, *, roles=ROLES, incident_id=None, event="read"):
        """Check session, role and exact workload scope inside the operation TX.

        Denied authenticated operations record bounded audit codes; out-of-scope
        and missing IDs return identical results and never enter scoped audits.
        """
        error = None
        with self._connection(write=True) as conn:
            now = self.clock()
            user = self._api_auth(conn, token, now)
            if user is None:
                raise ApiProblem(401, "authentication_required")
            row = None
            scoped_id = None
            try:
                if user["role"] not in roles:
                    raise ApiProblem(403, "forbidden")
                if incident_id is not None:
                    row = conn.execute("""
                        SELECT * FROM incidents WHERE incident_id=? AND namespace=? AND service=?
                    """, (incident_id, user["namespace"], user["service"])).fetchone()
                    if row is None:
                        raise ApiProblem(404, "incident_not_found")
                    scoped_id = row["incident_id"]
                    self._expire_reviews(conn, now, incident_id=scoped_id)
                    self._expire_executions(conn, now, incident_id=scoped_id)
                    self._expire_recoveries(conn, now, incident_id=scoped_id)
                    row = self._row(conn, scoped_id)
                yield conn, user, row, now
            except ApiProblem as exc:
                self._api_event(conn, user, event, exc.code, now, incident_id=scoped_id)
                error = exc
        if error is not None:
            raise error

    def api_me(self, token):
        with self._api_transaction(token) as (_, user, _, _now):
            return _public_user(user)

    def api_logout(self, token):
        with self._api_transaction(token, event="logout") as (conn, user, _, now):
            conn.execute("DELETE FROM api_sessions WHERE token_hash=?", (_digest(token),))
            self._api_event(conn, user, "logout", "OK", now)

    def _api_summary(self, conn, row):
        iid = row["incident_id"]
        review, execution, recovery = self._review_row(conn, iid), self._execution_row(conn, iid), self._recovery_row(conn, iid)
        result = _pick(row, ("incident_id", "namespace", "service", "failure_type", "severity", "state",
                             "created_at", "updated_at", "attempts"))
        result["review"] = _pick(review, ("proposal_digest", "opened_at", "review_expires_at", "decision", "decided_at", "approval_expires_at"))
        result["execution"] = _pick(execution, ("status", "claimed_at", "dispatch_at", "completed_at", "outcome_code", "released_at"))
        result["recovery"] = _pick(recovery, ("status", "deadline", "next_check_at", "attempts", "healthy_streak", "last_code", "completed_at"))
        result["workload_hold_active"] = bool(execution is not None and execution["released_at"] is None
                                             and execution["status"] in ("CLAIMED", "DISPATCHING", "SUBMITTED", "UNKNOWN"))
        return result

    def api_overview(self, token):
        """Full workload aggregates, never counts derived from a partial page."""
        with self._api_transaction(token) as (conn, user, _, now):
            self._expire_reviews(conn, now, limit=None)
            self._expire_executions(conn, now, limit=None)
            self._expire_recoveries(conn, now)
            scope = (user["namespace"], user["service"])
            states = dict(conn.execute(
                "SELECT state,COUNT(*) FROM incidents WHERE namespace=? AND service=? GROUP BY state",
                scope).fetchall())
            severities = dict(conn.execute(
                "SELECT severity,COUNT(*) FROM incidents WHERE namespace=? AND service=? GROUP BY severity",
                scope).fetchall())
            holds = conn.execute("""
                SELECT COUNT(*) FROM executions WHERE namespace=? AND service=?
                AND released_at IS NULL AND status IN ('CLAIMED','DISPATCHING','SUBMITTED','UNKNOWN')
            """, scope).fetchone()[0]
            return {"total": sum(states.values()), "state_counts": states,
                    "severity_counts": severities, "active_holds": holds}

    def api_list_incidents(self, token, *, state=None, limit=50, after=None):
        if type(limit) is not int or not 1 <= limit <= 100 or (after is not None and not _matches(INCIDENT_ID, after)):
            raise ApiProblem(422, "invalid_page")
        with self._api_transaction(token) as (conn, user, _, now):
            self._expire_reviews(conn, now, limit=None)
            self._expire_executions(conn, now, limit=None)
            self._expire_recoveries(conn, now)
            rows = conn.execute("""
                SELECT * FROM incidents WHERE namespace=? AND service=?
                AND (? IS NULL OR state=?) AND (? IS NULL OR incident_id>?)
                ORDER BY incident_id LIMIT ?
            """, (user["namespace"], user["service"], state, state, after, after, limit+1)).fetchall()
            items = [self._api_summary(conn, r) for r in rows[:limit]]
            return {"items": items, "next_cursor": items[-1]["incident_id"] if len(rows) > limit else None}

    def api_incident(self, token, incident_id):
        with self._api_transaction(token, incident_id=incident_id) as (conn, _, row, _now):
            result = self._api_summary(conn, row)
            result["evidence"] = _evidence_projection(json.loads(row["payload"]))
            result["proposal"] = None
            if row["analysis_result"] and self._stored_policy_valid(conn, row):
                analysis = json.loads(row["analysis_result"])
                proposal, diagnosis = analysis["proposal"], analysis["diagnosis"]
                result["proposal"] = {"action": proposal["action"], "risk": proposal["risk"],
                                      "target": proposal["target"], "policy_reason": proposal["reason"],
                                      "confidence": diagnosis["confidence"], "approval_required": True,
                                      "full_evidence_review_required": True}
            return result

    def api_status(self, token, incident_id, kind):
        if kind not in ("execution", "recovery"):
            raise ApiProblem(422, "invalid_status_kind")
        with self._api_transaction(token, incident_id=incident_id) as (conn,user,row,now):
            result = self._api_summary(conn, row)
            return {"incident_id": incident_id, "state": result["state"], kind: result[kind],
                    "workload_hold_active": result["workload_hold_active"]}

    def api_decide(self, token, incident_id, *, expected_digest, decision, reason, reviewed):
        with self._api_transaction(token, roles=("reviewer",), incident_id=incident_id, event="review_decision") as (conn,user,row,now):
            if (decision not in ("APPROVED","REJECTED") or not _matches(DIGEST, expected_digest)
                    or not _valid_reason(reason) or token in reason or (decision == "APPROVED" and reviewed is not True)):
                raise ApiProblem(422, "invalid_review")
            reviewer = conn.execute("SELECT * FROM reviewers WHERE reviewer_id=?", (user["reviewer_id"],)).fetchone()
            if reviewer is None or reviewer["revoked_at"] is not None or not self._in_scope(reviewer, row):
                self._audit_attempt(conn, incident_id, user["reviewer_id"], None, decision, now, "AUTH_DENIED")
                raise ApiProblem(403, "forbidden")
            outcome, error, result = self._decide_authenticated_review(conn, incident_id, reviewer,
                                                                      expected_digest, decision, reason, now)
            self._audit_attempt(conn, incident_id, reviewer["reviewer_id"], reviewer["reviewer_id"], decision, now, outcome)
            self._api_event(conn, user, "review_" + decision.lower(), outcome, now, incident_id=incident_id)
            if error is not None:
                raise ApiProblem(409, "review_conflict")
            return _pick(result, ("incident_id", "proposal_digest", "decision", "decided_at", "approval_expires_at"))

    def api_escalate(self, token, incident_id, reason):
        with self._api_transaction(token, roles=("admin",), incident_id=incident_id, event="safety_stop") as (conn,user,row,now):
            if not isinstance(reason, str) or not reason.strip() or len(reason)>200 or token in reason:
                raise ApiProblem(422, "invalid_reason")
            if row["state"] not in ("DETECTED", "ANALYSIS_FAILED", "AWAITING_HUMAN_APPROVAL", "APPROVED"):
                raise ApiProblem(409, "state_conflict")
            self._escalate_in_transaction(conn, row, now, reason.strip())
            self._api_event(conn, user, "safety_stop", "OK", now, incident_id=incident_id)
            return {"incident_id": incident_id, "state": "ESCALATED"}

    def api_history(self, token, incident_id, *, limit=50, before=None):
        with self._api_transaction(token, incident_id=incident_id) as (conn,user,row,now):
            rows = conn.execute("""
                SELECT sequence,from_state,to_state,changed_at,detail FROM incident_history WHERE incident_id=?
                AND (? IS NULL OR sequence<?) ORDER BY sequence DESC LIMIT ?
            """, (incident_id, before, before, limit+1)).fetchall()
            items = [_history_projection(r) for r in rows[:limit]]
            return {"items": items, "next_cursor": items[-1]["sequence"] if len(rows)>limit else None}

    def api_audit(self, token, *, limit=50, before=None):
        with self._api_transaction(token, roles=("admin",), event="audit_read") as (conn,user,row,now):
            rows = conn.execute("""
                SELECT sequence,username,namespace,service,incident_id,event,outcome,changed_at
                FROM api_audit WHERE namespace=? AND service=? AND (? IS NULL OR sequence<?)
                ORDER BY sequence DESC LIMIT ?
            """, (user["namespace"],user["service"],before,before,limit+1)).fetchall()
            self._api_event(conn, user, "audit_read", "OK", now)
            items = [dict(r) for r in rows[:limit]]
            return {"items": items, "next_cursor": items[-1]["sequence"] if len(rows)>limit else None}

    def api_incident_audit(self, token, incident_id, *, limit=50):
        with self._api_transaction(token, roles=("admin",), incident_id=incident_id, event="incident_audit_read") as (conn,user,row,now):
            streams = {}
            for table in ("execution_events", "recovery_events"):
                rows = conn.execute(f"""
                    SELECT sequence,event,changed_at,detail FROM {table}
                    WHERE incident_id=? ORDER BY sequence DESC LIMIT ?
                """, (incident_id,limit)).fetchall()
                streams[table] = [_history_projection(r) for r in rows]
            streams["review_attempts"] = [dict(r) for r in conn.execute("""
                SELECT sequence,requested_decision,attempted_at,outcome FROM review_attempts
                WHERE incident_id=? ORDER BY sequence DESC LIMIT ?
            """, (incident_id,limit))]
            streams["api_events"] = [dict(r) for r in conn.execute("""
                SELECT sequence,username,event,outcome,changed_at FROM api_audit
                WHERE incident_id=? AND namespace=? AND service=? ORDER BY sequence DESC LIMIT ?
            """, (incident_id,user["namespace"],user["service"],limit))]
            self._api_event(conn,user,"incident_audit_read","OK",now,incident_id=incident_id)
            return streams
