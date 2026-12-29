# V1 Part 6 — Controlled Kubernetes remediation

The Watcher and analysis worker never mutate Kubernetes resources. The separate
trusted-operator CLI can preview an approved action, or explicitly submit one
graceful eviction of one failing pod belonging to an opted-in Deployment.
It does not run model-generated commands, directly delete pods, force deletion,
restart Deployments, change replicas, patch configuration, or roll back revisions.

## Safety contract

- A current, scoped, non-revoked human approval of the exact persisted analysis
  fingerprint is mandatory. Only an evidence-linked, policy-approved restart
  candidate based on the real diagnoser provenance is eligible; investigation,
  mock diagnoses, scaling and rollback cannot execute.
- Specify the incident, digest, namespace, service and Kubernetes context.
  Real execution also requires deliberate confirmation of the exact incident
  pod UID. Use one database per trusted cluster. Context names are local
  configuration, not cryptographically unique cluster identities.
- Verified TLS is mandatory; network retries and redirects are disabled.
  Never use cluster-admin credentials for the executor.
- The target pod must still exist with its original UID, be Running, not
  terminating, still in CrashLoopBackOff in the originally identified regular
  container, and belong to the expected service, ReplicaSet and Deployment.
  The Deployment, pod template and pod must have
  `autotops.io/remediation-enabled: "true"`. The supported Service selector
  is exactly `app: <service>`, and the Deployment must have the same name.
- The Deployment and ReplicaSet must be stable, reconciled, replicated (at
  least two replicas), with healthy siblings and an exact matching,
  reconciled PodDisruptionBudget with integer minAvailable >= 1. The adapter
  fails closed on unsupported selectors, inconsistent inventory or uncertain
  health. No PDB bypass or force option is provided.
- The default preview makes only reads and a Kubernetes **server-side dry-run**
  eviction request. It does not reserve a real claim or mutate the workload.
  Live execution first persists a single claim, repeats preflight and
  server-side dry-run, checks the exact fresh baseline again, and atomically
  arms the claim with current approval. It checks the approval and deadline
  again immediately before dispatch. The real eviction includes both pod UID
  and resourceVersion preconditions.
- No automated replay after a real claim, including after restart. SQLite
  prevents duplicate claims per incident and pod UID and holds the workload
  while an action is in flight, submitted or uncertain.

Kubernetes admission remains authoritative. The final DB check and API call
cannot be one distributed atomic transaction: cluster state or a review can
change in that interval. Already dispatched requests cannot be recalled.
The executor does not promise exactly-once Kubernetes side effects.

## Set up in an isolated development cluster

Install project requirements and use the same private SQLite database as the
Watcher/worker. Stop all old processes and back up the database before
upgrading (current schema v7). See [human approval](HUMAN_APPROVAL.md) for reviewing
and approving. Never manually edit the approval or execution tables.

The demo Deployment currently has one replica and is not opted in, so it
will **not** satisfy execution safeguards out of the box. In a disposable
development environment, deliberately configure a stable replicated workload,
apply the opt-in label to Deployment metadata and its pod template, and
configure a suitable disruption budget after checking application availability.
`k8s/remediation-pdb.example.yaml` is an example for demo-api, not applied
automatically. Do not introduce failures into a production workload to test.

`k8s/remediation-rbac.yaml` provides a dedicated namespace-scoped ServiceAccount,
Role and RoleBinding for demo-api in default. Its only mutating permission is
create on pods/eviction. It cannot delete pods directly, change Deployments,
modify RBAC or read Secrets. Keep it separate from the Watcher and do not
bind it to other identities. Token automount is disabled on the account:
a separately managed executor workload must explicitly mount a suitable
short-lived token if using in-cluster authentication. Kubernetes RBAC cannot
restrict pod eviction creation by label; the Role grants that permission in
its namespace. Application checks enforce the narrower scope; admission
controls and workload isolation are required before untrusted multi-tenant use.

For a local trusted CLI, use an explicitly selected kubeconfig context with
equivalent restricted permissions and a verified certificate. In-cluster
mode is explicitly selected with --in-cluster instead of --context.

## Preview, execute and inspect

Run from the repository root. Replace the placeholders with exact values
from a policy-valid incident and its current approval. The default command
does not change a pod:

```powershell
python -m ai_work.ai_pipeline.execute_remediation INC-ID --digest DIGEST --namespace default --service demo-api --context YOUR_CONTEXT
```

Only if the preview is accepted, the operator has verified the workload and
intends the disruption, explicitly request live execution using the original
pod UID. This command performs fresh checks, not reuse of a previous preview:

```powershell
python -m ai_work.ai_pipeline.execute_remediation INC-ID --digest DIGEST --namespace default --service demo-api --context YOUR_CONTEXT --execute --confirm-pod-uid POD_UID
```

Inspect persisted status and history:

```powershell
python -m ai_work.ai_pipeline.manage_incidents show INC-ID
python -m ai_work.ai_pipeline.manage_incidents execution-history INC-ID
python -m ai_work.ai_pipeline.manage_incidents expire-executions
```

## Persistent execution lifecycle

| Execution status | Meaning |
|---|---|
| CLAIMED | Reserved, preflight active; claim lasts at most 180 seconds or until approval expires. |
| DISPATCHING | Durable, armed prior to network mutation; at least 15 seconds approval validity required. Dispatch lease at most 30 seconds. |
| BLOCKED | Pre-dispatch check failed or claim expired without arming. |
| FAILED | Kubernetes definitively refused the mutation. |
| SUBMITTED | Kubernetes returned success for eviction, **not** verified recovery. |
| UNKNOWN | Dispatch expired, process stopped after arming, or the result cannot safely be established. |

The incident lifecycle records EXECUTING and EXECUTION_SUBMITTED,
EXECUTION_FAILED, EXECUTION_BLOCKED or EXECUTION_UNKNOWN. Claims and bounded
outcome codes/events are persisted; raw claim tokens are not stored. Expiry
is reconciled when records are read or the worker polls, and explicitly via
the CLI. An armed action with expired lease is UNKNOWN, never retried. The
original approved analysis and review remain historical records. The
analysis's original execution_performed=false is not the authoritative
execution status.

## Rollback safeguards and remaining work

Eviction cannot recreate the exact old pod; there is no pretend rollback.
No Deployment configuration or revision is mutated. The pre-action baseline,
PDB, healthy sibling checks, and durable workload hold limit blast radius.
The controller is responsible for reconciliation. SUBMITTED and UNKNOWN
retain the workload hold until the separate Part 7
[recovery worker](RECOVERY_MONITORING.md) verifies sustained recovery. There
is no manual bypass or automatic rollback command. A failed or timed-out
recovery keeps the hold.
Inspect the Kubernetes workload and audit history if an outcome is uncertain.
Do not delete the DB or edit its rows to force a retry.

Part 6 is deliberately single-host and trusted-operator. The SQLite owner,
local credentials and OS processes are trusted. The tests simulate API
responses and failure modes, including the real Python client request
construction; no live cluster was mutated or live LLM used. Part 7 implements replacement health and telemetry-based verification and
safe hold release, tested offline. Live cluster validation, admission policy,
public user authentication/authorization and deployment security testing
remain before public production use.
