# V1 Part 3 — Automatic Watcher-to-AI analysis worker

The Watcher and analysis worker are independent processes. Both use the same
single-host SQLite database. The Watcher never waits for AI analysis, and JSON
exports are not required for analysis. No approval or cluster-changing action
is performed.

```mermaid
flowchart TD
    A[Watcher detects failure] --> B[(Durable SQLite incident)]
    B --> C[Worker claims due incident with lease]
    C --> D[Isolated AI subprocess with deadline]
    D --> E{Valid proposal?}
    E -->|Yes| F[Awaiting human approval]
    E -->|No| G{Attempts remain?}
    G -->|Yes| H[Persist retry time and failure code]
    H --> C
    G -->|No| I[Escalated for manual review]
    C -->|Lease expires after interruption| G
```

## Start the pipeline (PowerShell)

Install dependencies in the same Python environment before running the processes.
Before upgrading from Parts 2–7, stop **all** old Watcher/worker/CLI processes
and back up the database using SQLite's backup API or a consistent snapshot.
The current version upgrades recognized schema-v1/v2/v3/v4/v5/v6 databases to schema v7.
It adds any missing retry fields and preserves snapshots, existing history, active
leases and signal cooldowns. Pre-policy approval-pending results are retained but
escalated for manual review. Policy-validated prior results receive reviews with
original analysis timestamps. Older code rejects v4 databases; restart all
components on the updated branch. Unknown databases are not migrated. See the
[remediation policy guide](REMEDIATION_POLICY.md) and [human approval guide](HUMAN_APPROVAL.md).

Terminal 1 (repository root):

```powershell
$env:INCIDENT_DIR = "$HOME\autotops\incidents"
$env:AUTOTOPS_DB_PATH = "$env:INCIDENT_DIR\autotops.sqlite3"
python -m observability.watcher.main
```

Terminal 2 (same repository and DB path):

```powershell
$env:INCIDENT_DIR = "$HOME\autotops\incidents"
$env:AUTOTOPS_DB_PATH = "$env:INCIDENT_DIR\autotops.sqlite3"
ollama pull llama3.2:3b
python -m ai_work.ai_pipeline.analysis_worker --diagnoser ollama
```

Start Ollama locally on port 11434 first if it is not already running.
Specify the diagnoser explicitly: `ollama` uses the existing local model;
`mock` is deterministic and intended for an isolated demonstration, not
genuine AI diagnosis. Completed mock proposals cannot be automatically
reclaimed, so do not use mock against a live incident database. The successful
analysis history records the selected diagnoser (legacy records may lack it).
Use the same policy and diagnoser on all workers sharing a DB.

## Retry and restart behavior

| Flag | Default | Behavior |
|---|---:|---|
| `--db` | shared DB path | Defaults to AUTOTOPS_DB_PATH or INCIDENT_DIR/autotops.sqlite3 |
| `--max-attempts` | 3 | Total automatic attempt budget, including abandoned/manual claims |
| `--base-backoff` | 5 seconds | Initial delay after failed attempt |
| `--max-backoff` | 60 seconds | Maximum exponential backoff |
| `--poll-interval` | 2 seconds | Wait when idle or DB is temporarily unavailable |
| `--attempt-timeout` | 150 seconds | Wall-clock timeout for the analysis subprocess |
| `--lease-seconds` | 300 seconds | Must exceed the subprocess timeout by more than 10 seconds |
| `--once` | off | Attempt at most one currently due incident; then exit |

The default policy retries after 5 seconds and 10 seconds; the third failure
escalates. All attempts, error codes, retry timestamps and lifecycle events
are persisted. An abandoned lease is eligible for recovery after its original
expiry and the corresponding retry delay; if the budget is exhausted, it
escalates instead. Pending jobs are resumed when the worker restarts; terminal
approval-pending, approved, rejected, expired and escalated incidents are not rerun.
Idle worker polling also expires due pending reviews and granted approvals. Recovering an older
manual failure counts its prior attempts. Manual operator claims may explicitly
bypass backoff, but cannot claim an active lease or terminal state.

Atomic SQLite write transactions serialize lease acquisition, including
concurrent workers. Analysis itself runs outside the lock. A stale token
cannot finish or fail a reclaimed job. This is at-least-once analysis (work
may be repeated after interrupted attempts), not exactly-once AI invocation.
The worker has no heartbeat; synchronize the host clock and use a lease
longer than the deadline. The worker's child process does not operate on the
incident database or run remediation. The worker only writes an analysis
result after checking schemas, immutable evidence, IDs, target, deterministic
remediation policy and approval boundary. Invalid responses are retried within the same budget.

The worker is a foreground CLI intended to be run independently or supervised
by the deployment process manager. Ctrl+C/SIGTERM requests a stop after the
current bounded attempt; forcible termination leaves a recoverable lease.
On Windows, process-manager termination may be forcible. No daemon/service
installation, distributed queue, automatic notification, or public approval
endpoint is included yet. Scoped local reviewer decisions are available in Part 5. Part 6 adds a separate
[opt-in executor](CONTROLLED_REMEDIATION.md); the worker reconciles execution
lease and recovery deadline expiry but never dispatches remediation. Part 7
provides a separate [read-only recovery worker](RECOVERY_MONITORING.md).

Inspect persisted progress:

```powershell
python -m ai_work.ai_pipeline.manage_incidents list
python -m ai_work.ai_pipeline.manage_incidents list --state ESCALATED
python -m ai_work.ai_pipeline.manage_incidents history INC-REPLACE-WITH-ID
python -m ai_work.ai_pipeline.manage_incidents show INC-REPLACE-WITH-ID
```

Replace the example ID with an actual listed incident. The list includes
`attempts`, `next_attempt_at` (Unix seconds), `lease_expires_at` and
`last_analysis_error`. Escalation is a durable record for human investigation,
not a notification or a completed remediation. Operator access to the DB
and CLI must be restricted; show output contains sensitive evidence.

## Offline standalone smoke test

Use a fresh private demo database, **not** the production DB:

```powershell
$demoDb = "$env:TEMP\autotops-part3-demo.sqlite3"
python -m ai_work.ai_pipeline.manage_incidents --db $demoDb import ai_work/examples/incident-CrashLoopBackOff.json
python -m ai_work.ai_pipeline.analysis_worker --db $demoDb --diagnoser mock --once
python -m ai_work.ai_pipeline.manage_incidents --db $demoDb list
python -m ai_work.ai_pipeline.manage_incidents --db $demoDb history INC-003
```

Expected: one analysis attempt, a PROPOSED diagnostic result and
AWAITING_HUMAN_APPROVAL. Repeating the worker command does not reanalyze it.
The once command returns 0 on success/idle and 1 on an attempted analysis
failure or worker error. Escalating an exhausted abandoned job while no other
job is due is considered idle. In continuous mode failures are recorded and
other due incidents keep processing.

## Verification and limits

The existing GitHub Actions tests exercise the mock and simulated failure paths,
including actual child processes, abrupt exit, deadline, concurrent claims,
retry scheduling, schema migration, and Watcher detections even when JSON
exports fail. Live cluster, real Ollama quality, deployment supervision,
access controls and production readiness still require separate validation.
