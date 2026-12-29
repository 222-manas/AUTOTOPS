# AutoTops — AI Incident Response & Kubernetes Observability

AutoTops combines Kubernetes observability, deterministic incident detection, and an AI-assisted incident-response pipeline.

## End-to-end workflow

```text
Demo API -> Prometheus / Kubernetes API -> Observability Watcher
         -> durable SQLite incident -> background AI worker
         -> evidence-linked diagnosis -> deterministic remediation policy
         -> AWAITING_HUMAN_APPROVAL -> scoped human review
         -> APPROVED / REJECTED / APPROVAL_EXPIRED (no infrastructure execution)
         -> controlled execution / recovery / reporting (future production work)
```

## Repository layout

- `app/` — Flask demo API.
- `k8s/` — Kubernetes manifests.
- `observability/watcher/` — incident rules, collectors, Watcher, and tests.
- `observability/prometheus/` — Prometheus ServiceMonitor.
- `observability/docs/` — metrics and incident contract documentation.
- `ai_work/ai_pipeline/` — incident loader, diagnosis, validation, remediation proposals, approval handoff, recovery results, reporting, and CLI runner.
- `ai_work/examples/` and `ai_work/schemas/` — sample incidents and JSON contracts.
- `scripts/` — local demo helpers.
- `.github/workflows/tests.yml` — CI for watcher and non-Ollama pipeline tests.

## Setup (PowerShell, repository root)

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements-dev.txt
```

## Run unit tests

These tests do not require a running Kubernetes cluster or Ollama service:

```powershell
python -m pytest .\observability\watcher\tests -v
python -m pytest .\ai_work\ai_pipeline -v --ignore=ai_work/ai_pipeline/diagnoser/test_ollama.py --ignore=ai_work/ai_pipeline/tests/test_ai_pipeline.py --ignore=ai_work/ai_pipeline/tests/test_all_incidents.py
```

The three ignored test files call a live Ollama server. To run the complete suite, start Ollama at `http://localhost:11434`, pull `llama3.2:3b`, then run:

```powershell
ollama pull llama3.2:3b
python -m pytest .\observability\watcher\tests -v
python -m pytest .\ai_work\ai_pipeline -v
```

GitHub Actions runs the non-Ollama unit tests on pushes and pull requests to `main`.

## Run the AI pipeline against an incident file

Use a sample incident first:

```powershell
python -m ai_work.ai_pipeline.runner .\ai_work\examples\incident-CrashLoopBackOff.json --diagnoser mock --output .\artifacts\incident-analysis.json
```

For a diagnosis from local Ollama:

```powershell
ollama pull llama3.2:3b
python -m ai_work.ai_pipeline.runner .\ai_work\examples\incident-CrashLoopBackOff.json --diagnoser ollama --output .\artifacts\incident-analysis.json
```

The runner loads and validates the incident, generates and validates a diagnosis, and creates a remediation proposal. It deliberately stops at `AWAITING_HUMAN_APPROVAL`; it does not approve or execute the proposed change. Use the persistent store and scoped human review flow for authoritative decisions; the old approval/handoff classes are dry-run demonstrations only.

## Run the Watcher

Configure Kubernetes credentials and ensure Prometheus is reachable first.

```powershell
$env:INCIDENT_DIR = "$HOME\autotops\incidents"
python -m observability.watcher.main
```

The upgraded Watcher supports multiple explicitly configured workloads:
```powershell
$env:WATCH_TARGETS = '[{"namespace":"default","service":"demo-api"},{"namespace":"testing","service":"worker"}]'
python -m observability.watcher.main
```

Each target selects pods by its `app` label and reads HTTP metrics scoped by
`namespace` and `service`. See [Watcher configuration and limitations](observability/README.md).
This is read-only detection; it does not execute fixes or automatically establish
recovery. Keep incident files private.

## Persistent incident store and lifecycle

The Watcher now uses a transactionally persisted SQLite database (default
`$HOME/autotops/incidents/autotops.sqlite3`) with durable signal state and a
retryable JSON export. Set `AUTOTOPS_DB_PATH` and `INCIDENT_DIR` consistently
for Watcher, analysis worker, and operator CLI on a private, persistent volume.

```powershell
python -m ai_work.ai_pipeline.manage_incidents list
python -m ai_work.ai_pipeline.manage_incidents list --state DETECTED
python -m ai_work.ai_pipeline.manage_incidents analyze INC-REPLACE-WITH-ID --diagnoser mock
python -m ai_work.ai_pipeline.manage_incidents history INC-REPLACE-WITH-ID
```

Replace the example ID with an actual listed incident. Manual analysis remains
available for supervised retries. All analysis stops at AWAITING_HUMAN_APPROVAL. The database records immutable
evidence, transactional lifecycle transitions, analysis attempts and history;
it does **not** authorize or perform infrastructure changes. See the
[incident store guide](ai_work/ai_pipeline/INCIDENT_STORE.md) for legacy JSON import,
leases, retries, safety boundaries, and configuration.

## Automatic incident analysis (V1 Part 3)

Start the Watcher in one terminal and the background worker in another terminal
with the same `AUTOTOPS_DB_PATH` (or the same `INCIDENT_DIR`). From the repository root:

```powershell
ollama pull llama3.2:3b
python -m ai_work.ai_pipeline.analysis_worker --diagnoser ollama
```

Ollama must be running locally. The worker automatically claims due incidents,
runs the AI pipeline outside the SQLite transaction, and saves a validated
proposal for human review. It retries failures with bounded exponential backoff,
recovers abandoned leases after restart, and escalates exhausted incidents.
For an isolated demo use `--diagnoser mock` with a separate test DB; mock
results are synthetic and also stop at the approval gate.
See the [worker operating guide](ai_work/ai_pipeline/ANALYSIS_WORKER.md) for
migration, shutdown, configuration, and a standalone smoke test.

## AI diagnosis validation and remediation policy (V1 Part 4)

The diagnoser must return strict JSON with the correct incident ID, exact
references to supplied evidence, finite confidence and a known action.
The deterministic policy permits only investigation and a narrowly gated,
high-risk restart **candidate** for human review. Scaling and rollback are
downgraded to investigation until the required workload context is available.
Malformed or fabricated evidence is rejected and follows the worker's retry
and escalation policy. The database recomputes the proposal independently.
Schema v3 preserves previous results and escalates pre-policy approval-pending
records for manual review instead of accepting them as policy-validated.
See the [remediation policy guide](ai_work/ai_pipeline/REMEDIATION_POLICY.md).

## Persistent scoped human approval (V1 Part 5)

A policy-validated incident opens a one-hour review. A trusted local database
owner provisions a reviewer for an exact namespace/service; the reviewer uses
a generated bearer token (stored only as a digest) to inspect and decide the
exact analysis fingerprint. Approvals expire after at most 15 minutes or the
original review deadline, whichever comes first. Rejection, expiration,
revocation and duplicate attempts are recorded; the approval commands do not execute anything.
See the [human approval guide](ai_work/ai_pipeline/HUMAN_APPROVAL.md) for
provisioning, secure input, decisions, audit, migration and the trust boundary.
The current CLI is single-host and does not implement public user accounts.

## Controlled Kubernetes remediation (V1 Part 6)

The separate trusted-operator executor defaults to server-side dry-run. A real
request requires an exact current approval, explicit execution and pod UID
confirmation, a durable claim, fresh live safety checks, an opted-in replicated
Deployment and a matching disruption budget. Only a graceful eviction of one
approved failing pod is permitted. Uncertain outcomes cannot be replayed.
See the [controlled remediation guide](ai_work/ai_pipeline/CONTROLLED_REMEDIATION.md)
for the CLI, scoped RBAC, requirements, audit, migration and recovery limits.
The existing demo deployment is not opted in and remains unchanged.

## Automatic recovery verification (V1 Part 7)

A separate read-only background worker automatically claims persisted
SUBMITTED/UNKNOWN execution recoveries. It verifies the original pod is gone,
the exact workload and replacement are healthy, and fresh per-pod Prometheus
scrapes and HTTP success counters satisfy a post-replacement traffic window.
Three consecutive healthy checks atomically resolve the incident and release
only its workload hold; timeout or unclear recovery escalates without
unlocking or replaying remediation. Start the worker with the original execution
context and matching Prometheus endpoint:

```powershell
python -m ai_work.ai_pipeline.recovery_worker --context YOUR_CONTEXT --prom-url http://localhost:9090
```

See the [recovery monitoring guide](ai_work/ai_pipeline/RECOVERY_MONITORING.md)
for schema v6 migration, telemetry prerequisites, read-only RBAC, audit,
defaults and production limitations.

## Secure FastAPI backend (V1 Part 8)

The separate versioned API reads the shared incident database and provides
persistent Argon2id-authenticated accounts, expiring revocable bearer sessions,
workload-scoped viewer/reviewer/admin permissions, approval/rejection, safety
stop, execution/recovery status and audit endpoints. It cannot dispatch
Kubernetes changes or release execution locks. Schema v7 preserves prior
records; accounts are provisioned only by the trusted local database owner.
See the [API guide](ai_work/ai_pipeline/API_GUIDE.md) for setup, role matrix,
endpoint contract, local-only HTTP option and public deployment requirements.

## Interactive operations dashboard (V1 Part 9)

Open `http://127.0.0.1:8000/dashboard` after starting the secured API locally.
The original dark control-room interface includes interactive CSS 3D lifecycle
nodes, scoped live database counts, severity distribution, incident search and
filters, evidence and proposal inspection, approval/rejection, execution and
recovery status, and administrator audit history. It is responsive and uses
no third-party scripts or external visual assets. The 3D view is an illustration
of incident lifecycle states, not a real-time Kubernetes topology.

See the [dashboard guide](ai_work/ai_pipeline/DASHBOARD_GUIDE.md) for
installation, account provisioning, browser tests and safety boundaries.

## Live 3D workload topology (V1 Part 10)

A separate read-only topology worker collects the exact named Kubernetes
Service, Deployment, owner ReplicaSets, verified pods and their node placement.
The dashboard renders an interactive 3D Canvas graph, supports orbit, tilt,
zoom and resource inspection, overlays open incidents by pod UID and shows
scoped Prometheus scrape, HTTP, CPU and memory metrics when available.
Snapshots persist in schema v8; stale, missing or invalid observations never
appear healthy. FastAPI retains its no-cluster-credentials boundary; the
collector's dedicated namespace-scoped role cannot mutate resources.

See [the topology guide](ai_work/ai_pipeline/TOPOLOGY_GUIDE.md) for setup,
scope limitations, freshness, metric labels, read-only RBAC and tests.

## Demo deployment

Review failure-simulation endpoints first; they intentionally disrupt the demo application.

```bash
kind create cluster --name autotops
cd app && docker build -t demo-api:v1 . && cd ..
kind load docker-image demo-api:v1 --name autotops
kubectl apply -f k8s/deployment.yaml
kubectl apply -f observability/prometheus/servicemonitor.yaml
```

Install and configure Prometheus, Grafana, and Loki before starting the Watcher. Helper scripts are in `scripts/`.

## Execution boundary

The AI pipeline validates diagnoses and prepares approval-gated remediation handoffs. Part 6 adds a separate controlled executor; no Watcher, worker or legacy dry-run demo executes remediation automatically. Automated tests simulate Kubernetes execution and recovery; they do **not** demonstrate that real Kubernetes resources were remediated. Accepted eviction is not verified recovery. Part 7 independently verifies recovery and releases a workload hold only after repeated healthy evidence. Public production deployment requires additional controls.

## Validation Results

### Automated Tests
- V1 Part 10: local non-browser regression suite **461 passed** (50 Watcher + 411 AI/API tests, including 32 topology-specific tests). Includes scoped Kubernetes/Prometheus projections, durable freshness/failure fencing, API authorization, exact UID overlay, read-only RBAC and v7→v8 migration. Two additional Chromium topology scenarios run in CI with synthetic screenshots. No live cluster, real Prometheus, or public deployment was used.
- V1 Part 9: local non-browser regression suite **429 passed** (50 Watcher + 379 AI/API tests, including three new dashboard API checks). Three real browser scenarios are configured in CI, with synthetic screenshots uploaded when available. The local execution workspace lacks a working browser binary, so browser validation requires the CI runner or an installed Chromium. No live cluster, real remediation, or public deployment was used.
- V1 Part 8: local offline regression suite **426 passed** (50 Watcher + 376 AI pipeline tests, including 67 new API security cases). Includes real local Uvicorn smoke, Argon2id/password and opaque-session persistence, role/scope isolation, approval conflicts, revocation, strict input/transport checks and v6 migration. No live Kubernetes, Prometheus, Ollama or public TLS deployment used.
- V1 Part 7: local offline regression suite **359 passed** (50 Watcher + 309 AI pipeline tests, including 73 new recovery cases). Includes read-only Kubernetes/Prometheus probes, fresh target/traffic evidence, persistent queue/leases, restart, timeout escalation, atomic resolution and hold release, and v5 migration. No live Kubernetes, Prometheus or Ollama service used.
- V1 Part 6: local offline regression suite **286 passed** (50 Watcher + 236 AI pipeline tests, including 47 new controlled-execution cases). Includes persistent claims, approval revalidation, UID preconditions, server dry-run request construction, RBAC, PDB safeguards, concurrency and unknown outcomes. No live Kubernetes or Ollama service used.
- V1 Part 5: local offline regression suite **239 passed** (50 Watcher + 189 AI pipeline/storage/worker/policy/approval tests). Includes scoped credentials, persistent approvals/rejections, concurrent decisions, expiry, revocation, digest tampering, CLI subprocesses and v3 upgrade. No live Kubernetes or Ollama service used.
- V1 Part 4: local offline regression suite **207 passed** (50 Watcher + 157 AI pipeline/storage/worker/policy tests). Includes mocked Ollama HTTP, strict model output validation, proposal tampering, policy gates and upgrade from pre-policy DB. Live Ollama and Kubernetes were not used.
- V1 Part 3: local non-Ollama regression suite **145 passed** (50 Watcher + 95 AI pipeline/storage/worker tests). Includes automatic Watcher-to-worker integration even when JSON export fails, subprocess deadlines, durable retries, restart recovery and v1 database upgrade. No live Kubernetes or Ollama service was used.
- V1 Part 2: local non-Ollama regression suite **118 passed** (49 Watcher + 69 AI pipeline/storage tests). The durable Watcher and existing mock analysis path were covered; no live Kubernetes/Ollama validation was performed for this increment.
- Watcher V1 increment: local non-Ollama regression suite **85 passed** (45 watcher tests + 40 AI pipeline tests). Kubernetes and Prometheus calls were mocked; no live-cluster validation was performed for this increment.
- Previously recorded watcher and AI pipeline validation: **22 passed**.
- AI pipeline test suite, including lifecycle integration coverage: **33 passed**.
- Lifecycle integration test: `ai_work/ai_pipeline/tests/test_lifecycle_integration.py`.
- GitHub Actions: the previously recorded run on `main` passed. Recheck CI after pushing the latest commits.

### Previously recorded local End-to-End Verification
- Kubernetes demo API health endpoint returned `healthy`.
- Prometheus and demo API scrape targets reported `UP`.
- Prometheus recorded HTTP 500 metrics from the demo API.
- Watcher generated incident `INC-017` for a high HTTP 5xx rate.
- Local Ollama diagnosis completed with supporting evidence.
- The remediation proposal was `investigate`, with `LOW` risk.
- The analysis status was `AWAITING_HUMAN_APPROVAL`.
- `approval_required` was `true` and `execution_performed` was `false`.

The HTTP 500 responses used in this demonstration were intentionally generated by the demo application's `/error` endpoint. This validates the incident-response workflow; it does not demonstrate remediation of a real production incident.

GitHub Actions run:
https://github.com/222-manas/AUTOTOPS/actions/runs/38823560720

### Lifecycle Integration Scope
The integration test covers the synthetic incident lifecycle: remediation proposal, explicit human approval, execution handoff, synthetic recovery result, and incident report generation.

**Execution boundary:** The test verifies that the handoff reaches `READY_FOR_EXECUTION`. Recovery is synthetic, and no actual remediation or Kubernetes resource changes are performed. The test does not establish production recovery or end-to-end automated remediation.
