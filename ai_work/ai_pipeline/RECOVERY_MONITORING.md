# V1 Part 7 — Automatic post-remediation recovery verification

The separate, read-only recovery worker monitors persistent Part 6 execution
outcomes. An accepted eviction is not evidence that the workload recovered.
The worker never submits an eviction, edits a resource, retries a remediation,
or performs rollback. It can resolve the incident and release its workload
hold only after independent Kubernetes and Prometheus checks pass repeatedly.

## Run

Stop **all** earlier-version processes and back up the private SQLite database
before upgrading. Schema v6 accepts recognized v1–v5 databases; previous
execution and approval records are preserved. Current Part 8 schema v7 adds
scoped API account/session/audit tables without changing recovery records. Use one database, one trusted
cluster, and its matching trusted Prometheus instance. The worker must use the
same exact kubeconfig context name (or in-cluster mode) as the execution record.
The context name is not a cryptographic cluster identifier.

From the repository root, with the same AUTOTOPS_DB_PATH used by the Watcher,
analysis worker and controlled executor:

```powershell
python -m ai_work.ai_pipeline.recovery_worker --context YOUR_CONTEXT --prom-url http://localhost:9090
```

The default Prometheus URL comes from PROM_URL or http://localhost:9090.
Only verified HTTPS or explicit loopback HTTP is accepted; no URL credentials,
redirects, arbitrary PromQL input, or environment HTTP proxies. A local
port-forward to a trusted cluster's Prometheus is suitable for a development
test. The current adapter assumes a reachable endpoint without additional
application-level auth. A trusted/TLS/authenticated production telemetry
deployment is a later requirement. The worker must be started and kept running
by a trusted operator or service supervisor; it does not start itself when
the executor exits. Once running, it discovers scheduled recoveries without
a separate manual incident command. `--once` checks at most one due job and
exits; no mutation is performed.

Use `--in-cluster` instead of `--context` for an explicitly configured
in-cluster identity. The independent example `k8s/recovery-rbac.yaml` grants
only namespace-scoped get/list operations on required resources, not eviction,
deletion, secrets or workload updates. ServiceAccount token automount is
disabled; mount a deliberately configured short-lived API credential for a
managed worker. Use a restricted kubeconfig identity locally. The manifest is
not installed automatically. It is restricted to demo-api in default where
resource-name constraints are supported.

## What counts as recovery?

A job is automatically scheduled in the same SQLite transaction when a
live execution becomes SUBMITTED or UNKNOWN (including an expired dispatch).
DRY_RUN, pre-dispatch BLOCKED and definitive FAILED execution are not recovery
jobs. The original approved snapshot and action outcome are preserved.

Each successful check requires all of these:

1. The original pod name returns HTTP 404 from Kubernetes, not merely absence
   from a label query. The original UID is absent from the service inventory.
2. The exact service UID/selector, Deployment UID/generation, ReplicaSet UID
   and owner identities still match the execution plan. The opt-in settings
   and desired replica count remain intact. Kubernetes reports all desired
   replicas available/updated/ready, with no in-progress rollout.
3. The complete service pod inventory contains the original healthy sibling
   UIDs and exactly one replacement with a distinct name and UID, created
   after dispatch, with zero container restarts. All regular containers in
   every pod must be running and ready; all pods must be Running and Ready,
   not terminating. Unsupported or incomplete inventory fails closed.
4. Prometheus returns exactly one up series per pod for the exact
   namespace/service/job, matching the current Kubernetes pod names, all 1.
   Source sample timestamps (not just query evaluation time) and HTTP counter
   sample timestamps must be fresh (within 40 seconds) and after dispatch and
   pod creation. Missing, duplicate, stale, future, partial, non-finite, or
   mismatched series cannot count as healthy.
5. For each current pod, the trailing 60-second HTTP counter increase window
   must start after dispatch **and** pod creation. At least one observed
   successful HTTP response and at least 90% 2xx responses are required.
   Prometheus increase() handles resets/extrapolation; the values are
   estimates, not exact integer counts. The queries are fixed, scoped to the
   service, grouped by pod, and evaluated at one timestamp. No traffic means
   no positive recovery evidence.
6. Kubernetes is read again after the Prometheus query. The same pod
   identities and restart counts must still match. The store rechecks the
   bounded evidence, lease, deadlines and execution identity before persisting.

This initial adapter assumes Prometheus ServiceMonitor-style labels
`namespace`, `service`, `job` (equal to the Service name), and `pod`, with
one scrape target per pod, a 10-second scrape interval and the existing
`http_requests_total{status=...}` metric. The example ServiceMonitor already
uses a 10-second interval. A static scrape without these labels or an
incompatible metric cannot resolve a job. Do not rename or fabricate
telemetry to release a hold. Use separate trusted Prometheus instances for
separate clusters or establish verified cluster identity before multi-cluster
operation. Health probe traffic may contribute to HTTP evidence; this is not
a full application business-transaction/SLO test.

## Persistent monitoring and timeout

| Setting | Default / fixed V1 policy |
|---|---|
| Recovery deadline | 15 minutes from original dispatch (not worker startup) |
| Due-check interval | 20 seconds after an observation |
| Claim lease | 100 seconds, capped by recovery deadline |
| Probe wall-clock timeout | 75 seconds, shortened by remaining lease |
| Required consecutive healthy observations | 3, at least 20 seconds apart |
| Maximum gap within a healthy streak | 90 seconds |
| Prometheus max source sample age | 40 seconds |
| HTTP evidence window | 60 seconds |
| HTTP success requirement | At least one 2xx per pod, >=90% successful |

Unhealthy, missing or invalid checks reset the streak and retry while time
remains. Replayed source samples, changed pod/restart identity, or an excessive
gap cannot extend a streak. Abandoned leases are reclaimed after expiry with
a new token and reset streak; stale worker results are discarded. The probe
runs in a separately time-limited subprocess without a database claim token.
The worker polls every two seconds when idle and handles transient DB
unavailability. Multiple processes share the SQLite claim fencing; checks
are sequential per worker. An offline/overloaded worker does not extend
deadlines. Reads, the analysis worker poll, the recovery worker and the
explicit expiration command reconcile deadlines.

| Recovery status | Meaning |
|---|---|
| PENDING | Scheduled or retry due; execution hold remains. |
| CHECKING | Claimed by one worker, bounded by lease/deadline. |
| VERIFIED | Three consecutive healthy observations; incident RESOLVED. |
| ESCALATED | Deadline exceeded; incident RECOVERY_ESCALATED. |

Verification, incident history and workload-hold release commit together.
The original execution stays SUBMITTED or UNKNOWN, including in a resolved
incident; recovery does not prove which actor caused replacement. The
execution's released_at timestamp permits a future *different* incident/pod
on the same workload to claim only after verification. The permanent unique
incident/pod UID claims still prevent replay of the same execution. A failed
verification keeps the hold indefinitely; investigate the workload and
recorded evidence. There is no manual bypass/unlock, retry-remediation or
automatic rollback path. Escalation is a persistent state/audit event, not
an external notification. The former OPEN detection JSON and original
analysis/review remain immutable historical records; authoritative resolution
is the SQLite lifecycle state.

## Inspect

```powershell
python -m ai_work.ai_pipeline.manage_incidents show INC-ID
python -m ai_work.ai_pipeline.manage_incidents recovery-history INC-ID
python -m ai_work.ai_pipeline.manage_incidents list --state RESOLVED
python -m ai_work.ai_pipeline.manage_incidents list --state RECOVERY_ESCALATED
python -m ai_work.ai_pipeline.manage_incidents expire-recoveries
```

Recovery observations, attempts, lease expiry, escalation and verification
are durable. Claim token digests are not returned in records; raw claim
tokens are not persisted. Keep the DB private. For v5 SUBMITTED/UNKNOWN
records, migration schedules checks with their *original* dispatch deadline;
overdue records escalate immediately without unlocking. Expired DISPATCHING
records become UNKNOWN and are monitored rather than replayed.

## Validation and production limits

Offline tests cover failure/expiry, migration, concurrency, loss of responses,
stale/damaged data, identity drift, API/metric queries, strict source time
validation, least privilege and atomic resolution/unlock. No live Kubernetes,
Prometheus or Ollama service was used or modified. The unchanged demo
Deployment remains one replica and not opted in for execution. Use an
isolated, deliberately opted-in replicated development workload for later
live end-to-end tests. There is an inherent race between observations and
future cluster changes; no monitor can guarantee that a workload stays
healthy after resolution. The local OS, database owner, configured cluster
and telemetry endpoint are trusted. The worker is not public or multi-tenant
authorization, a full business SLO monitor, or a guarantee of remediation
causality.
