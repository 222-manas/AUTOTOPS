"""Local reviewer authorization and durable, single-decision review records.

The database owner is the trusted provisioning administrator. Reviewer bearer
tokens are generated randomly and only their digests are stored. This is not
a remote account/login service or an execution authorization protocol.
"""
import hashlib
import hmac
import re
import secrets

from ai_work.ai_pipeline.fixer.proposal import DNS_LABEL

REVIEW_TTL_SECONDS = 3600
APPROVAL_TTL_SECONDS = 900
REVIEWER_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")
DIGEST = re.compile(r"[a-f0-9]{64}")
INCIDENT_ID = re.compile(r"INC-[A-Za-z0-9-]{1,124}")


class ApprovalError(ValueError):
    """Review operation denied."""


class ReviewerAuthorizationError(ApprovalError):
    """Invalid reviewer credentials or scope."""


class ReviewConflict(ApprovalError):
    """Review is unavailable, stale, expired, or already decided."""


def _matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _digest(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _valid_reason(value):
    return isinstance(value, str) and bool(value.strip()) and len(value) <= 500


class ApprovalStoreMixin:
    @staticmethod
    def _create_review_schema(conn):
        conn.execute("""
            CREATE TABLE reviewers (
                reviewer_id TEXT PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE CHECK (length(token_hash)=64),
                namespace TEXT NOT NULL, service TEXT NOT NULL,
                created_at REAL NOT NULL, revoked_at REAL
            )
        """)
        conn.execute("""
            CREATE TABLE reviewer_history (
                sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                reviewer_id TEXT NOT NULL REFERENCES reviewers(reviewer_id),
                event TEXT NOT NULL, changed_at REAL NOT NULL, reason TEXT
            )
        """)
        conn.execute("""
            CREATE TABLE incident_reviews (
                incident_id TEXT PRIMARY KEY REFERENCES incidents(incident_id),
                proposal_digest TEXT NOT NULL CHECK (length(proposal_digest)=64),
                opened_at REAL NOT NULL, review_expires_at REAL NOT NULL,
                decision TEXT CHECK (decision IN ('APPROVED','REJECTED')),
                reviewer_id TEXT REFERENCES reviewers(reviewer_id),
                decided_at REAL, reason TEXT, approval_expires_at REAL,
                CHECK (review_expires_at > opened_at),
                CHECK (CASE
                    WHEN decision IS NULL THEN reviewer_id IS NULL AND decided_at IS NULL
                       AND reason IS NULL AND approval_expires_at IS NULL
                    WHEN decision='APPROVED' THEN reviewer_id IS NOT NULL AND decided_at IS NOT NULL
                       AND reason IS NOT NULL AND approval_expires_at IS NOT NULL
                       AND decided_at>=opened_at AND decided_at<review_expires_at
                       AND approval_expires_at>decided_at AND approval_expires_at<=review_expires_at
                    WHEN decision='REJECTED' THEN reviewer_id IS NOT NULL AND decided_at IS NOT NULL
                       AND reason IS NOT NULL AND approval_expires_at IS NULL
                       AND decided_at>=opened_at AND decided_at<review_expires_at
                    ELSE 0 END
                )
            )
        """)
        conn.execute("CREATE INDEX review_pending_expiry ON incident_reviews(review_expires_at)")
        conn.execute("CREATE INDEX review_approval_expiry ON incident_reviews(approval_expires_at)")
        conn.execute("""
            CREATE TABLE review_attempts (
                sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_id TEXT, claimed_reviewer_id TEXT,
                authenticated_reviewer_id TEXT REFERENCES reviewers(reviewer_id),
                requested_decision TEXT, attempted_at REAL NOT NULL, outcome TEXT NOT NULL
            )
        """)
        conn.execute("CREATE INDEX review_attempts_incident ON review_attempts(incident_id,sequence)")

    @staticmethod
    def _open_review(conn, incident_id, serialized, now):
        conn.execute("""
            INSERT INTO incident_reviews(incident_id,proposal_digest,opened_at,review_expires_at)
            VALUES(?,?,?,?)
        """, (incident_id, _digest(serialized), now, now + REVIEW_TTL_SECONDS))

    @staticmethod
    def _review_row(conn, incident_id):
        return conn.execute("SELECT * FROM incident_reviews WHERE incident_id=?", (incident_id,)).fetchone()

    def create_reviewer(self, reviewer_id, namespace, service):
        """Provision one exact workload scope; local DB-owner operation only."""
        if not (_matches(REVIEWER_ID, reviewer_id) and _matches(DNS_LABEL, namespace)
                and _matches(DNS_LABEL, service)):
            raise ValueError("Invalid reviewer identity or workload scope.")
        token = secrets.token_urlsafe(32)
        with self._connection(write=True) as conn:
            now = self.clock()
            if conn.execute("SELECT 1 FROM reviewers WHERE reviewer_id=?", (reviewer_id,)).fetchone():
                raise ReviewConflict("Reviewer ID already exists; revoked IDs cannot be reused.")
            conn.execute("""
                INSERT INTO reviewers(reviewer_id,token_hash,namespace,service,created_at)
                VALUES(?,?,?,?,?)
            """, (reviewer_id, _digest(token), namespace, service, now))
            conn.execute("""
                INSERT INTO reviewer_history(reviewer_id,event,changed_at) VALUES(?,'created',?)
            """, (reviewer_id, now))
        return token

    def list_reviewers(self):
        with self._connection() as conn:
            return [dict(row) for row in conn.execute("""
                SELECT reviewer_id,namespace,service,created_at,revoked_at
                FROM reviewers ORDER BY reviewer_id
            """)]

    def reviewer_history(self, reviewer_id):
        with self._connection() as conn:
            return [dict(row) for row in conn.execute("""
                SELECT sequence,reviewer_id,event,changed_at,reason FROM reviewer_history
                WHERE reviewer_id=? ORDER BY sequence
            """, (reviewer_id,))]

    def revoke_reviewer(self, reviewer_id, reason):
        """Revoke credentials and invalidate outstanding approvals atomically."""
        if not _matches(REVIEWER_ID, reviewer_id) or not _valid_reason(reason):
            raise ValueError("Invalid reviewer identity or revocation reason.")
        with self._connection(write=True) as conn:
            now = self.clock()
            self._revoke_reviewer_in_transaction(conn, reviewer_id, reason, now)

    def _revoke_reviewer_in_transaction(self, conn, reviewer_id, reason, now):
        """Shared atomic revocation for local and API account administration."""
        self._expire_reviews(conn, now, limit=None)
        result = conn.execute("""
            UPDATE reviewers SET revoked_at=? WHERE reviewer_id=? AND revoked_at IS NULL
        """, (now, reviewer_id))
        if result.rowcount != 1:
            raise ReviewConflict("Reviewer is unavailable or already revoked.")
        conn.execute("""
            INSERT INTO reviewer_history(reviewer_id,event,changed_at,reason)
            VALUES(?,'revoked',?,?)
        """, (reviewer_id, now, reason.strip()))
        rows = conn.execute("""
            SELECT i.incident_id FROM incidents i JOIN incident_reviews r USING(incident_id)
            WHERE i.state='APPROVED' AND r.reviewer_id=?
        """, (reviewer_id,)).fetchall()
        for row in rows:
            incident_id = row["incident_id"]
            conn.execute("UPDATE incidents SET state='ESCALATED',updated_at=? WHERE incident_id=?",
                         (now, incident_id))
            self._history(conn, incident_id, "APPROVED", "ESCALATED", now,
                          {"event": "reviewer_revoked", "reviewer_id": reviewer_id})

    @staticmethod
    def _authenticate(conn, reviewer_id, token):
        reviewer = conn.execute("SELECT * FROM reviewers WHERE reviewer_id=?", (reviewer_id,)).fetchone()
        # Fixed-length digest comparison, including an unknown-user dummy hash.
        valid_format = _matches(TOKEN, token)
        supplied = _digest(token) if valid_format else "0" * 64
        expected = reviewer["token_hash"] if reviewer is not None else "0" * 64
        matches = hmac.compare_digest(supplied, expected)
        return reviewer if (valid_format and reviewer is not None and matches
                            and reviewer["revoked_at"] is None) else None

    @staticmethod
    def _in_scope(reviewer, incident):
        return (incident is not None and reviewer["namespace"] == incident["namespace"]
                and reviewer["service"] == incident["service"])

    @staticmethod
    def _audit_attempt(conn, incident_id, reviewer_id, authenticated_id, decision, now, outcome):
        # Store only bounded identifiers and operational codes, not credentials,
        # requests, untrusted model text or failed-decision reasons.
        conn.execute("""
            INSERT INTO review_attempts(incident_id,claimed_reviewer_id,authenticated_reviewer_id,
               requested_decision,attempted_at,outcome) VALUES(?,?,?,?,?,?)
        """, (incident_id if _matches(INCIDENT_ID, incident_id) else None,
              reviewer_id if _matches(REVIEWER_ID, reviewer_id) else None,
              authenticated_id, decision if decision in ("APPROVED", "REJECTED") else None,
              now, outcome))

    def review_attempts(self, incident_id=None, *, limit=100):
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError("Limit must be between 1 and 1000.")
        with self._connection() as conn:
            return [dict(row) for row in conn.execute("""
                SELECT sequence,incident_id,claimed_reviewer_id,authenticated_reviewer_id,
                       requested_decision,attempted_at,outcome
                FROM review_attempts WHERE (? IS NULL OR incident_id=?)
                ORDER BY sequence DESC LIMIT ?
            """, (incident_id, incident_id, limit))]

    def _expire_reviews(self, conn, now, *, incident_id=None, limit=100):
        rows = conn.execute("""
            SELECT i.incident_id,i.state,r.proposal_digest FROM incidents i
            JOIN incident_reviews r USING(incident_id)
            WHERE (? IS NULL OR i.incident_id=?) AND (
                (i.state='AWAITING_HUMAN_APPROVAL' AND r.review_expires_at<=?)
                OR (i.state='APPROVED' AND r.approval_expires_at<=?)
            ) ORDER BY i.incident_id LIMIT ?
        """, (incident_id, incident_id, now, now, -1 if limit is None else limit)).fetchall()
        for row in rows:
            conn.execute("UPDATE incidents SET state='APPROVAL_EXPIRED',updated_at=? WHERE incident_id=?",
                         (now, row["incident_id"]))
            self._history(conn, row["incident_id"], row["state"], "APPROVAL_EXPIRED", now,
                          {"event": "review_expired" if row["state"] == "AWAITING_HUMAN_APPROVAL"
                           else "approval_expired", "proposal_digest": row["proposal_digest"]})
        return len(rows)

    def expire_reviews(self):
        with self._connection(write=True) as conn:
            return self._expire_reviews(conn, self.clock(), limit=None)

    def decide_review(self, incident_id, *, reviewer_id, token, expected_digest, decision, reason):
        """Authorize, compare the exact reviewed snapshot, decide once, and audit.

        A denied attempt is committed before raising so the audit is durable.
        Credential validation, state transition, and decision are transactional.
        """
        error = None
        result = None
        with self._connection(write=True) as conn:
            now = self.clock()
            authenticated_id = None
            if not (_matches(REVIEWER_ID, reviewer_id) and _matches(INCIDENT_ID, incident_id)
                    and _matches(DIGEST, expected_digest) and decision in ("APPROVED", "REJECTED")
                    and _valid_reason(reason) and (not _matches(TOKEN, token) or token not in reason)):
                outcome, error = "INVALID_REQUEST", ApprovalError("Invalid review request.")
            else:
                reviewer = self._authenticate(conn, reviewer_id, token)
                if reviewer is None:
                    outcome, error = "AUTH_DENIED", ReviewerAuthorizationError("Reviewer authorization denied.")
                else:
                    authenticated_id = reviewer_id
                    outcome, error, result = self._decide_authenticated_review(
                        conn, incident_id, reviewer, expected_digest, decision, reason, now)
            self._audit_attempt(conn, incident_id, reviewer_id, authenticated_id, decision, now, outcome)
        if error is not None:
            raise error
        return result

    def _decide_authenticated_review(self, conn, incident_id, reviewer, expected_digest, decision, reason, now):
        """Apply policy/expiry/digest/scope checks under the authenticated caller's transaction."""
        result, error = None, None
        reviewer_id = reviewer["reviewer_id"]
        incident = conn.execute("SELECT * FROM incidents WHERE incident_id=?", (incident_id,)).fetchone()
        if not self._in_scope(reviewer, incident):
            outcome, error = "SCOPE_DENIED", ReviewerAuthorizationError("Reviewer authorization denied.")
        else:
            self._expire_reviews(conn, now, incident_id=incident_id)
            incident = self._row(conn, incident_id)
            review = self._review_row(conn, incident_id)
            if incident["state"] == "APPROVAL_EXPIRED":
                outcome, error = "EXPIRED", ReviewConflict("Review has expired.")
            elif incident["state"] != "AWAITING_HUMAN_APPROVAL" or review is None or review["decision"] is not None:
                outcome, error = "CONFLICT", ReviewConflict("Review is unavailable or already decided.")
            elif (not hmac.compare_digest(expected_digest, review["proposal_digest"])
                  or incident["analysis_result"] is None
                  or not hmac.compare_digest(_digest(incident["analysis_result"]), review["proposal_digest"])):
                outcome, error = "DIGEST_MISMATCH", ReviewConflict("Reviewed proposal does not match.")
            elif now < review["opened_at"]:
                outcome, error = "CLOCK_INVALID", ReviewConflict("Review clock precedes creation.")
            elif not self._stored_policy_valid(conn, incident):
                outcome, error = "POLICY_DENIED", ReviewConflict("Current remediation policy denied the review.")
            else:
                expires = min(now + APPROVAL_TTL_SECONDS, review["review_expires_at"]) if decision == "APPROVED" else None
                updated = conn.execute("""
                    UPDATE incident_reviews SET decision=?,reviewer_id=?,decided_at=?,reason=?,
                        approval_expires_at=? WHERE incident_id=? AND decision IS NULL
                """, (decision, reviewer_id, now, reason.strip(), expires, incident_id))
                if updated.rowcount != 1:
                    raise RuntimeError("Review decision transaction lost its row.")
                conn.execute("UPDATE incidents SET state=?,updated_at=? WHERE incident_id=?",
                             (decision, now, incident_id))
                self._history(conn, incident_id, "AWAITING_HUMAN_APPROVAL", decision, now, {
                    "event": "review_approved" if decision == "APPROVED" else "review_rejected",
                    "reviewer_id": reviewer_id, "proposal_digest": expected_digest,
                    "reason": reason.strip(), "approval_expires_at": expires,
                })
                outcome = decision
                result = dict(self._review_row(conn, incident_id))
        return outcome, error, result

    def review_for(self, incident_id, *, reviewer_id, token):
        """View the bound proposal and evidence only within the reviewer's scope."""
        error = None
        result = None
        with self._connection(write=True) as conn:
            now = self.clock()
            reviewer = self._authenticate(conn, reviewer_id, token) if _matches(REVIEWER_ID, reviewer_id) else None
            if reviewer is None:
                outcome, error = "AUTH_DENIED", ReviewerAuthorizationError("Reviewer authorization denied.")
                authenticated_id = None
            else:
                authenticated_id = reviewer_id
                incident = conn.execute("SELECT * FROM incidents WHERE incident_id=?",
                                        (incident_id,)).fetchone() if _matches(INCIDENT_ID, incident_id) else None
                if not self._in_scope(reviewer, incident):
                    outcome, error = "SCOPE_DENIED", ReviewerAuthorizationError("Reviewer authorization denied.")
                else:
                    self._expire_reviews(conn, now, incident_id=incident_id)
                    incident = self._row(conn, incident_id)
                    review = self._review_row(conn, incident_id)
                    if review is None:
                        outcome, error = "CONFLICT", ReviewConflict("No review exists.")
                    else:
                        result = self._record(incident)
                        result["review"] = dict(review)
                        outcome = "REVIEW_VIEWED"
            self._audit_attempt(conn, incident_id, reviewer_id, authenticated_id, None, now, outcome)
        if error is not None:
            raise error
        return result

    def _active_approval_row(self, conn, incident_id, expected_digest, now, *, expected_state="APPROVED"):
        """Internal check under the caller's transaction; no transferable permit."""
        incident = conn.execute("SELECT * FROM incidents WHERE incident_id=?", (incident_id,)).fetchone()
        review = self._review_row(conn, incident_id)
        if (incident is not None and incident["state"] == expected_state and review is not None
                and review["decision"] == "APPROVED" and review["decided_at"] <= now
                and now < review["approval_expires_at"] and _matches(DIGEST, expected_digest)
                and hmac.compare_digest(expected_digest, review["proposal_digest"])
                and incident["analysis_result"] is not None
                and hmac.compare_digest(_digest(incident["analysis_result"]), review["proposal_digest"])
                and self._stored_policy_valid(conn, incident)):
            reviewer = conn.execute("SELECT * FROM reviewers WHERE reviewer_id=?",
                                    (review["reviewer_id"],)).fetchone()
            if reviewer is not None and reviewer["revoked_at"] is None and self._in_scope(reviewer, incident):
                return review
        return None

    def active_approval(self, incident_id, expected_digest):
        """Check current approval; only the execution transaction can arm dispatch."""
        if not _matches(INCIDENT_ID, incident_id) or not _matches(DIGEST, expected_digest):
            raise ReviewConflict("No active matching approval.")
        with self._connection(write=True) as conn:
            now = self.clock()
            self._expire_reviews(conn, now, incident_id=incident_id)
            row = self._active_approval_row(conn, incident_id, expected_digest, now)
            result = dict(row) if row is not None else None
        if result is None:
            raise ReviewConflict("No active matching approval.")
        return result
