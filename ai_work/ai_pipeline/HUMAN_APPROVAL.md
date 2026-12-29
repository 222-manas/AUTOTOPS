# V1 Part 5 — Persistent human approval and rejection

AutoTops opens a single review when a policy-validated analysis is persisted.
A human reviewer must inspect the exact analysis fingerprint and supply a valid
scoped credential to approve or reject it. No infrastructure action, recovery
claim, or handoff for real execution is performed by these commands.

## Trust boundary and credentials

This is a local, single-host approval system, not a public authentication
service. The trusted SQLite database owner provisions/revokes reviewers and
can inspect all incidents and audit records. Protect the database, WAL/SHM
files and backups with appropriate filesystem permissions/Windows ACLs.
Anyone with unrestricted DB write access can bypass application controls;
the audit is append-only through the application, not tamper-proof against
a database owner. Do not expose the administrative CLI to remote/untrusted
users. A later backend must authenticate administrators, enforce tenant
isolation and rate limiting, and expose only role-appropriate methods.

Each reviewer has one exact namespace/service scope (no wildcard). Provisioning
generates a 32-byte cryptographically random bearer token, returns it once,
and stores only its SHA-256 digest; a token is not a password, and possession
of it identifies the reviewer credential, not physical human presence.
Keep tokens in a secure secret store, never Git, logs, model prompts, or
command-line arguments. Provisioning is a trusted-local-administrator
operation. A revoked reviewer ID cannot be reused; provision a new ID if
replacement is needed. No default reviewer or credential is created.

## Local operating example (PowerShell)

Use the same database path for Watcher, worker and trusted administration.
The incident must have a policy-validated review open.

Trusted DB owner provisions a reviewer (replace values with the intended
scope). The token is printed exactly once: use a private terminal and save it
securely, without redirecting the output into logs.

```powershell
python -m ai_work.ai_pipeline.manage_incidents reviewer-create manas --namespace default --service demo-api
python -m ai_work.ai_pipeline.manage_incidents reviewers
```

Reviewer views the scoped incident, providing the token at the hidden prompt:

```powershell
python -m ai_work.ai_pipeline.manage_incidents review INC-REPLACE-WITH-ID --reviewer manas
```

Inspect the immutable incident, diagnosis, policy-generated proposal, and review
deadline. Copy the exact `review.proposal_digest` (a SHA-256 fingerprint of
the complete canonical stored analysis, including the incident and policy
version). Review it carefully before selecting **one** decision:

```powershell
python -m ai_work.ai_pipeline.manage_incidents approve INC-REPLACE-WITH-ID --reviewer manas --digest COPY-ACTUAL-DIGEST --reason "Reviewed the evidence"
# OR reject the proposal:
python -m ai_work.ai_pipeline.manage_incidents reject INC-REPLACE-WITH-ID --reviewer manas --digest COPY-ACTUAL-DIGEST --reason "Needs more evidence"
```

Use a hidden token prompt; for a trusted automated client, `--token-stdin`
reads one line from a private pipe. Do not put a token in the command line or
decision reason. The CLI rejects noninteractive prompting without that flag,
and refuses a prompt that cannot hide input. Approving investigation does not
approve a workload-changing action. An approval applies only to that exact
analysis and cannot approve another incident or change later parameters.

Trusted operator inspection:

```powershell
python -m ai_work.ai_pipeline.manage_incidents list --state APPROVED
python -m ai_work.ai_pipeline.manage_incidents history INC-REPLACE-WITH-ID
python -m ai_work.ai_pipeline.manage_incidents review-audit INC-REPLACE-WITH-ID
python -m ai_work.ai_pipeline.manage_incidents reviewer-history manas
python -m ai_work.ai_pipeline.manage_incidents expire-reviews
```

Revocation invalidates the credential and escalates all remaining active
approvals made by it, preserving the original decisions:

```powershell
python -m ai_work.ai_pipeline.manage_incidents reviewer-revoke manas --reason "Credential withdrawn"
```

A trusted operator can also escalate a pending or approved incident as a
safety stop. Escalation does not notify external systems or execute anything.

## Timing, integrity and state transitions

| Rule | Default |
|---|---|
| Pending review deadline | 1 hour from analysis completion |
| Granted approval lifetime | At most 15 minutes after decision, never beyond pending review deadline |
| Decision count | Exactly one successful approve or reject per incident review |
| Credential scope | Exact namespace and service |

The deadlines are fixed conservative policy defaults for this increment;
they use persisted Unix wall-clock times. Keep the host clock synchronized.
Expiry is checked during decisions, active-approval checks, incident reads
and idle worker polling. At the exact expiry boundary no grant is valid.
Clock rollback before review creation or decision fails closed. Rejection,
expiry and escalation do not automatically reopen analysis; fresh remediation
requires a new incident/review lifecycle.

```mermaid
stateDiagram-v2
    [*] --> AWAITING_HUMAN_APPROVAL: policy-validated analysis
    AWAITING_HUMAN_APPROVAL --> APPROVED: scoped reviewer + matching fingerprint
    AWAITING_HUMAN_APPROVAL --> REJECTED: scoped reviewer + matching fingerprint
    AWAITING_HUMAN_APPROVAL --> APPROVAL_EXPIRED: review deadline
    AWAITING_HUMAN_APPROVAL --> ESCALATED: operator safety stop
    APPROVED --> APPROVAL_EXPIRED: grant deadline
    APPROVED --> ESCALATED: revoke reviewer or operator safety stop
```

Credentials, exact scope, deadline, policy revalidation, immutable analysis
fingerprint, and the single-decision condition are checked under one SQLite
write transaction. Concurrent approve/reject attempts cannot both succeed.
The decision, incident state and successful audit commit atomically; denied
requests also persist a bounded audit outcome before returning an error. A
claimed reviewer ID is explicitly distinguished from an authenticated reviewer
ID. Audit reads are trusted administrator operations. Token digests are not
returned by listing or viewing reviewers; raw tokens are not persisted.
Reasons are user-provided review notes, not verified facts.

The original analysis stays unmodified (its proposal is PROPOSED and
execution_performed=false). The separate review decision and row lifecycle
state are authoritative. The trusted `active_approval(incident_id, digest)`
method checks current state, deadline, scope, revocation, fingerprint and
current policy. It is only a check, **not** a transferable execution permit.
Part 6 adds a separate [controlled executor](CONTROLLED_REMEDIATION.md) that
claims execution atomically, revalidates approval and live workload identity,
uses restricted permissions and prevents replay. Legacy approval/handoff demo
classes do not satisfy these requirements. Approval commands never dispatch.

## Database migration and tests

Stop all components and back up the DB before upgrading. Schema v4 rebuilds
the lifecycle state constraint in a single transaction, preserves incidents,
signals, history, attempts, leases, and exports, and checks foreign key
integrity. Recognized v1/v2 databases first receive prior migrations. For
v3 approval-pending records, a current policy-valid result receives a review
with its original analysis completion timestamp; older-than-one-hour reviews
expire, not restart their clock. Policy-invalid prior results are escalated
without deleting the result. Existing older versions reject schema v4. Part 6 upgrades to v5, preserving
review decisions and their original deadlines. Part 7 schema v6 preserves
these records while adding recovery monitoring and outcome verification.
Part 8 schema v7 adds [scoped API accounts and sessions](API_GUIDE.md), with
linked reviewer identities and the same transactional decision policy. The
API does not execute remediation; account disable revokes linked approval.

Offline suites cover wrong credentials/scope, no raw credential exposure,
forged fingerprints, duplicate and concurrent decisions, expiry at exact
boundaries, restart, revocation, policy tampering, CLI and DB migration.
Live Kubernetes/Ollama validation and a network-facing production security
assessment still remain later milestones. No actual user's local DB or
credentials are affected by pushing source code to GitHub.
