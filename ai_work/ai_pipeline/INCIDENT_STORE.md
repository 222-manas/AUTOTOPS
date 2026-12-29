# V1 Parts 2–8 — Durable incident storage and lifecycle

This increment adds a local SQLite database using Python's standard library.
It remains a single-host SQLite store; Part 8 introduces a scoped web API without replacing the database. The existing
JSON runner and manual store CLI remain available. Part 3 adds the separate
[automatic background worker](ANALYSIS_WORKER.md); Part 5 adds persistent scoped
[human reviews](HUMAN_APPROVAL.md); Part 6 adds a separate
[controlled executor](CONTROLLED_REMEDIATION.md); Part 7 adds a read-only
[recovery worker](RECOVERY_MONITORING.md); Part 8 adds a separate
[FastAPI interface](API_GUIDE.md).

## Source of truth

| Table | Purpose |
|---|---|
| incidents | Immutable detection snapshot, current lifecycle state, analysis result, lease, retry and export metadata |
| incident_history | Append-only state-transition history (within the application API) |
| detection_signals | Latest cooldown/termination marker by namespace, service, failure type, pod UID and container |
| reviewers / reviewer_history | Scoped reviewer credential digests and provisioning/revocation history |
| incident_reviews | Exact analysis fingerprint, deadlines and immutable single decision |
| review_attempts | Authorized and denied review operations (no token material) |
| executions | Single durable claim per incident/pod UID, workload hold, baseline and outcome |
| execution_events | Append-only execution and preview history |
| recoveries | Persistent recovery queue, deadline, fenced lease, observations and outcome |
| recovery_events | Append-only recovery audit history |
| api_users / api_sessions | Scoped account password hashes and expiring session digests |
| api_login_buckets | Bounded persistent login rate limiting |
| api_audit | Account/login/decision/denial/audit-access history without credentials |

New incident insertion, signal suppression, and initial history are one
transaction. Concurrent detection attempts for the same signal/cooldown
are rechecked inside that transaction. The SQLite schema is identified and
versioned; unknown versions or unrelated databases are rejected. SQLite
serializes writes; WAL is enabled where supported. It is a single-host,
single-cluster database, not a distributed SaaS datastore.

The Watcher writes **SQLite first**, then publishes JSON as an atomic
compatibility export. If a JSON export fails, the incident remains pending;
individual failed exports are retried without blocking other pending exports.
A restart after file publication but before acknowledgement recognizes the
identical file. Conflicting files are never intentionally overwritten; keep
the directory private and investigate conflicts before moving any files.

Existing `OPEN` JSON snapshots remain compatible. Their snapshot status is
not overwritten by later analysis. The database stores a separate lifecycle
state. Legacy RESOLVED snapshots are not imported as active incidents because
this increment cannot establish historical recovery independently.

## Lifecycle

```mermaid
stateDiagram-v2
    [*] --> DETECTED
    DETECTED --> ANALYZING: claim
    ANALYZING --> ANALYZING: reclaim expired lease
    ANALYZING --> ANALYSIS_FAILED: failure
    ANALYSIS_FAILED --> ANALYZING: due automatic or explicit retry
    ANALYZING --> ESCALATED: automatic attempts exhausted
    ANALYSIS_FAILED --> ESCALATED: automatic attempts exhausted
    ANALYZING --> AWAITING_HUMAN_APPROVAL: validated result
    DETECTED --> ESCALATED: local operator
    ANALYSIS_FAILED --> ESCALATED: local operator
    AWAITING_HUMAN_APPROVAL --> ESCALATED: local operator
    AWAITING_HUMAN_APPROVAL --> APPROVED: authorized review
    AWAITING_HUMAN_APPROVAL --> REJECTED: authorized review
    AWAITING_HUMAN_APPROVAL --> APPROVAL_EXPIRED: deadline
    APPROVED --> APPROVAL_EXPIRED: approval deadline
    APPROVED --> ESCALATED: reviewer revoked or local operator
    APPROVED --> EXECUTING: armed claim
    APPROVED --> EXECUTION_BLOCKED: preflight fails
    EXECUTING --> EXECUTION_SUBMITTED: eviction accepted
    EXECUTING --> EXECUTION_FAILED: definitive refusal
    EXECUTING --> EXECUTION_UNKNOWN: uncertain outcome
    EXECUTION_SUBMITTED --> RESOLVED: verified sustained recovery
    EXECUTION_UNKNOWN --> RESOLVED: verified sustained recovery
    EXECUTION_SUBMITTED --> RECOVERY_ESCALATED: timeout
    EXECUTION_UNKNOWN --> RECOVERY_ESCALATED: timeout
```

A claim contains an opaque token and an expiration time (300 seconds by default).
Active claims exclude concurrent workers; a new claim after expiry invalidates the
previous token. A reclaimed claim can rerun diagnosis; it cannot reuse a stale
result. The lease is based on wall-clock time and has no heartbeat in this
increment. The automatic worker enforces a subprocess deadline shorter than the lease.
Expired claims are recorded as failures and automatically retried or escalated.
Attempts and transitions survive process exit.

Analysis completion validates the existing diagnosis and remediation proposal
schemas, verifies the IDs, service and immutable incident evidence, recomputes
the [remediation policy](REMEDIATION_POLICY.md), and only accepts an unexecuted `PROPOSED` result awaiting human approval. An invalid
result cannot advance the lifecycle. Evidence references confirm that cited values appear in the snapshot; they do
not prove the LLM reasoning is accurate. Policy version and diagnoser provenance
are recorded in completion history. Schema v4 upgrades recognized v1/v2/v3
databases; pre-policy legacy approval-pending records are escalated with their
old analysis preserved. Part 5 permits authorized APPROVED/REJECTED decisions
with deadlines. Part 6 schema v5 preserves these reviews and adds durable
execution states, claim deadlines and audit history. An accepted eviction is
not recovery or resolution. Part 7 schema v6 schedules durable recovery after
SUBMITTED or UNKNOWN without changing original execution outcomes. Verification
resolves and releases the workload hold atomically; timeout escalates and
retains the hold. Part 8 schema v7 adds API account/session/audit tables
without changing prior incident, review, execution or recovery records. See
[scoped human reviews](HUMAN_APPROVAL.md) for authorization and migration.
Escalation is a local administrative record, not a notification or a fix.
See [controlled remediation](CONTROLLED_REMEDIATION.md) for execution claims,
expiry reconciliation and workload holds. See [recovery monitoring](RECOVERY_MONITORING.md)
for the read-only verifier and lock release criteria.

## Configure and operate (PowerShell)

From the repository root:

```powershell
$env:INCIDENT_DIR = "$HOME\autotops\incidents"
$env:AUTOTOPS_DB_PATH = "$env:INCIDENT_DIR\autotops.sqlite3"
python -m observability.watcher.main
```

In another terminal with the same environment variables:

```powershell
python -m ai_work.ai_pipeline.manage_incidents list
python -m ai_work.ai_pipeline.manage_incidents list --state DETECTED
python -m ai_work.ai_pipeline.manage_incidents show INC-REPLACE-WITH-ID
python -m ai_work.ai_pipeline.manage_incidents analyze INC-REPLACE-WITH-ID --diagnoser mock
python -m ai_work.ai_pipeline.manage_incidents history INC-REPLACE-WITH-ID
python -m ai_work.ai_pipeline.manage_incidents export-pending
```

Replace the example ID with an actual ID. The optional `--diagnoser ollama`
uses the existing local model integration; if analysis fails it is recorded as
ANALYSIS_FAILED and can be retried using the same command. An active automatic
worker also picks up eligible failures according to its policy. Manual claims
may bypass scheduled delay; they still cannot reclaim an active or terminal incident. To require manual
investigation without execution, use `escalate ID --reason manual-review`.
The administrative CLI trusts the local database owner; reviewer preview and
decision commands require a scoped credential. There is no public login API.
The `show` command reveals potentially sensitive stored logs; do not publish
its output or expose the CLI to untrusted users. List output omits evidence.

### Offline smoke test without Kubernetes or Ollama

```powershell
$demoDb = "$env:TEMP\autotops-part2-demo.sqlite3"
python -m ai_work.ai_pipeline.manage_incidents --db $demoDb import ai_work/examples/incident-CrashLoopBackOff.json
python -m ai_work.ai_pipeline.manage_incidents --db $demoDb analyze INC-003 --diagnoser mock
python -m ai_work.ai_pipeline.manage_incidents --db $demoDb history INC-003
```

Use a fresh demo DB for a fresh analysis; re-importing the identical sample is
idempotent and a completed proposal cannot be reclaimed. Mock output is
synthetic and never performs a cluster-changing action.

### Migrate your existing incident files

Before using a live Watcher with old incidents, keep a backup of the JSON files
and import the OPEN snapshots deliberately. Use the same database path as the
Watcher. For example, after checking the directory:

```powershell
Get-ChildItem $env:INCIDENT_DIR -Filter 'INC-*.json' -File | ForEach-Object {
    python -m ai_work.ai_pipeline.manage_incidents import $_.FullName
}
```

Repeated imports of identical snapshots do not duplicate rows; same-ID
conflicts are rejected, not overwritten. Individual invalid files are reported
without deleting them. Imported snapshots do not reconstruct the historical
signal cooldown/termination marker because older evidence may not identify
the exact pod/container. Newly detected signals may therefore be emitted once
after migration. Subsequent detections use durable deduplication.

## Operational limits

- Keep the DB, its SQLite journal/WAL/SHM files, and incident exports private.
  The database may contain sensitive logs; filesystem permissions depend on the
  deployment OS. A new POSIX database file is created with mode 0600.
- Use one Watcher per single-cluster DB. Although the store has transactional
  concurrent-write handling, multiple observers with inconsistent telemetry
  should not clear each other's signals.
- Use a persistent local disk/PVC (not an ephemeral container filesystem).
  For backup, stop writers and use SQLite's backup API or a consistent snapshot
  that includes required sidecars. Never copy just the main DB while WAL writes
  are in progress.
- Signal health clearing only resets alert cooldown; it **does not** resolve any
  incident. No destructive actions or live recovery verification occur here.
- Data retention, PostgreSQL migration, multi-tenant access, distributed
  processing, public account authentication and real remediation are later work.

## Verification

Run from the repository root:

```powershell
python -m pytest observability/watcher/tests -v
python -m pytest ai_work/ai_pipeline -v --ignore=ai_work/ai_pipeline/diagnoser/test_ollama.py --ignore=ai_work/ai_pipeline/tests/test_ai_pipeline.py --ignore=ai_work/ai_pipeline/tests/test_all_incidents.py
```

Part 2 tests cover persistence/restart, cooldown and OOM marker persistence,
same-ID conflict, transactional rollback, concurrent writes/claims, expired
lease recovery, failure retry, analysis validation and safe JSON export.
Live cluster and live Ollama validation remain separate integration milestones.
