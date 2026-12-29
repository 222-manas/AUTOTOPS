# V1 Part 8 — Secure FastAPI backend

The API is a separate, versioned HTTP interface over the same single-cluster
SQLite incident store, not the demo Flask workload. It exposes scoped
incident records, review decisions, safety stops, execution/recovery status
and audit history. It does **not** execute Kubernetes actions, create arbitrary
incidents, edit evidence, modify permissions, bypass claims, resolve incidents
manually or unlock a workload. The Watcher, analysis worker, trusted executor
and recovery worker retain their existing responsibilities.

## Setup and account provisioning

Stop **all** old components and back up the database before migration.
Schema v7 preserves v1–v6 records and adds API accounts, session digests,
bounded login throttle buckets and API audit history to SQLite. No default
user, password, public signup or automatic account migration from old CLI
reviewers exists. Existing CLI reviewer identities keep their original role.

Install from the repository root:

```powershell
python -m pip install -r requirements-dev.txt
```

Set the same private AUTOTOPS_DB_PATH used by the other components.
Provision accounts **locally**, as the trusted database owner. Use unique
passwords of at least 12 characters (up to 128); the CLI prompts without
echo and confirmation, not as a command-line argument.

```powershell
python -m ai_work.ai_pipeline.manage_api_users create reviewer1 --role reviewer --namespace default --service demo-api
python -m ai_work.ai_pipeline.manage_api_users create viewer1 --role viewer --namespace default --service demo-api
python -m ai_work.ai_pipeline.manage_api_users create admin1 --role admin --namespace default --service demo-api
python -m ai_work.ai_pipeline.manage_api_users list
```

Each account has one exact, immutable namespace/service scope. Provision a
separate account for another workload; no wildcard or global web administrator.
The local owner can disable an account by username:

```powershell
python -m ai_work.ai_pipeline.manage_api_users disable reviewer1
python -m ai_work.ai_pipeline.manage_api_users audit --limit 50
```

Disabling immediately invalidates all sessions and revokes the linked
reviewer identity and its outstanding approvals under the same transaction.
A revoked or disabled identity cannot be reused. For a replacement password
in this V1, disable the old account and provision a unique new account.
There is no HTTP account administration or password-reset flow. If a real
dispatch has already occurred, disabling an account cannot undo the
Kubernetes action; the recovery pipeline is still authoritative.

## Roles

| Capability | viewer | reviewer | admin |
|---|---|---|---|
| Own account / logout | yes | yes | yes |
| Scoped incident summaries, detail, history | yes | yes | yes |
| Scoped execution and recovery status | yes | yes | yes |
| Approve / reject exact review snapshot | no | yes | no |
| Scoped pre-execution safety stop | no | no | yes |
| Scoped API and incident audit | no | no | yes |
| Dispatch Kubernetes / unlock / provision accounts | no | no | no |

The API account's scope, session validity, role and object identity are
checked against current SQLite rows **inside the operation transaction**.
The linked reviewer is checked again, and the existing approval policy,
exact fingerprint, expiration and single-decision logic are reused. No raw
CLI-reviewer credential is available to an API account. A scoped admin is
deliberately not a reviewer. Safety stop only applies to currently eligible
pre-execution states; in-flight/terminal executions and recovery holds
cannot be released or changed through the API.

## Start the API safely

For a **local development test only** (HTTP loopback requires explicit opt-in):

```powershell
$env:AUTOTOPS_API_ALLOW_LOOPBACK_HTTP = "1"
$env:AUTOTOPS_API_HOSTS = "localhost,127.0.0.1"
python -m uvicorn ai_work.ai_pipeline.api:create_app --factory --host 127.0.0.1 --port 8000 --no-proxy-headers --no-access-log
```

The backend does not start automatically with the other components.
No API server is running publicly simply because this code was pushed.
GET /health gives minimal process health, GET /ready checks access to the
account schema, and /openapi.json exposes the machine-readable contract.
The same-origin dashboard is available at /dashboard (also /). See the
[dashboard guide](DASHBOARD_GUIDE.md) for the UI security and operation details.
Swagger UI and ReDoc are disabled (no third-party browser scripts); use an
OpenAPI client or these documented routes.

By default the ASGI request must be HTTPS and its Host must exactly match
AUTOTOPS_API_HOSTS (comma-separated explicit hostnames, no wildcard).
For a later deployment, terminate verified TLS at a trusted reverse proxy,
bind the API to a private interface, configure only the known proxy as
trusted for forwarded scheme/client information, and reject direct backend
access. Or configure Uvicorn TLS directly. Do not trust arbitrary forwarded
headers. Leave AUTOTOPS_API_ALLOW_LOOPBACK_HTTP=0; set the allowed production
hostname and disable access logs containing query strings and credentials.
A publicly reachable unauthenticated HTTP backend is not supported.

## API endpoints

All versioned endpoints except login require an Authorization header
with a valid Bearer token. GET /health, /ready and /openapi.json expose no
incident/account data. Requests with a body use UTF-8 JSON.

| Method | Path | Role |
|---|---|---|
| POST | /api/v1/auth/login | public (rate limited) |
| GET | /api/v1/auth/me | all authenticated |
| POST | /api/v1/auth/logout | all authenticated |
| GET | /api/v1/topology (no query parameters) | all authenticated |
| GET | /api/v1/overview | all authenticated |
| GET | /api/v1/incidents | all authenticated |
| GET | /api/v1/incidents/{incident_id} | all authenticated |
| GET | /api/v1/incidents/{incident_id}/history | all authenticated |
| POST | /api/v1/incidents/{incident_id}/approve | reviewer |
| POST | /api/v1/incidents/{incident_id}/reject | reviewer |
| POST | /api/v1/incidents/{incident_id}/escalate | admin |
| GET | /api/v1/incidents/{incident_id}/execution | all authenticated |
| GET | /api/v1/incidents/{incident_id}/recovery | all authenticated |
| GET | /api/v1/incidents/{incident_id}/audit | admin |
| GET | /api/v1/audit | admin |

Incident listing supports state, limit (1–100, default 50), and after
(the prior next_cursor incident ID). Scope filtering happens in SQL before
pagination. History and scoped API audit support limit and before
(the prior next_cursor sequence). The per-incident audit returns a capped
recent window of each review, execution, recovery and API event stream.
Use the existing trusted local history CLIs for complete operational
evidence. The scope-wide API audit shows only this account's workload,
including other scoped account operations; local owner CLI can see
the bounded recent global login audit. Audit entries do not contain
passwords, raw bearer/claim tokens, password hashes, request bodies,
raw logs, or free-form notes. Successful read-only polling is not logged
per request; administrative audit reads and privileged actions are logged.

### Example local API session (PowerShell)

Avoid putting a password/bearer token in a command-line argument, URL,
repository, screenshot or log. The following keeps values in shell memory
and uses an interactive credential prompt.

```powershell
$base = "http://127.0.0.1:8000/api/v1"
$credential = Get-Credential -UserName reviewer1 -Message "AutoTops login"
$login = Invoke-RestMethod -Method Post -Uri "$base/auth/login" -ContentType "application/json" -Body (@{
    username = $credential.UserName
    password = $credential.GetNetworkCredential().Password
} | ConvertTo-Json)
$headers = @{ Authorization = "Bearer $($login.access_token)" }
Invoke-RestMethod "$base/auth/me" -Headers $headers
$incidents = Invoke-RestMethod "$base/incidents?limit=20" -Headers $headers
$incidents.items
```

The incident detail has structured evidence (pod/container status and known
numeric metrics), valid policy action/risk/reason when available, and
the original proposal_digest. It deliberately does not expose raw log
and event messages, arbitrary evidence dictionaries, model root-cause text,
raw execution plans/observations, reviewer notes or secrets. Structured
resource identifiers still need to be treated as sensitive. This is an
allowlisted projection, not a universal secret-redaction guarantee.

For approval, a reviewer must inspect the **complete trusted evidence** via
the authorized local review channel or a secure operator process before
affirming reviewed_full_evidence=true. The API is not itself a full raw log
viewer. Never approve solely from a short UI summary; an API attestation
does not prove the actual human read the evidence. Rejection need not attest
full review. Use the exact digest, not one generated by a client.

```powershell
$id = "INC-REPLACE-WITH-ACTUAL-ID"
$record = Invoke-RestMethod "$base/incidents/$id" -Headers $headers
# Only after personally reviewing the complete trusted evidence:
$body = @{
    proposal_digest = $record.review.proposal_digest
    reason = "Reviewed complete authorized evidence and accept the exact proposal."
    reviewed_full_evidence = $true
} | ConvertTo-Json
# Intentional review decision, NOT execution:
Invoke-RestMethod -Method Post "$base/incidents/$id/approve" -Headers $headers -ContentType "application/json" -Body $body
Invoke-RestMethod "$base/incidents/$id/execution" -Headers $headers
Invoke-RestMethod "$base/incidents/$id/recovery" -Headers $headers
Invoke-RestMethod -Method Post "$base/auth/logout" -Headers $headers
Remove-Variable credential,login,headers -ErrorAction SilentlyContinue
```

The approve/reject routes call the same policy and transactional decision
function as the local CLI. Duplicate, expired, changed or policy-invalid
decisions conflict; successful approval still expires under the original
15-minute limit. The API never calls the executor. Logout invalidates
that session, not an already expressed durable human approval. Account
disable or the trusted safety-stop procedure invalidates outstanding
approval; verify current approval before dispatch as before.

## Security defaults and error handling

- Argon2id salted password hashing (32 MiB memory, 3 iterations, parallelism
  1); only encoded password hashes stored. Unknown/disabled users use dummy
  verification and generic login errors.
- Opaque 256-bit random bearer credentials with SHA-256 digests stored
  server-side, one-hour fixed expiration and at most five active sessions per
  account. No JWT signing secret, refresh tokens, cookies or browser storage
  required. Revocation is immediate in the shared DB.
- Persistent, transactional login throttle: 5 attempts per 5-minute hashed
  username bucket, 30 global attempts per minute, including unknown accounts.
  At most 4096 username buckets plus one global bucket; collisions can throttle
  unrelated accounts. Maximum four concurrent expensive password checks per
  worker process. The global budget intentionally trades availability for
  bounded authentication load; use additional trusted ingress protections.
- Strict bounded JSON and query validation, no extra request fields on
  defined bodies/query models, no duplicate JSON keys/ambiguous query
  parameters, no encoded/compressed request bodies. Maximum body 16 KiB
  (also for streamed bodies); query 2 KiB. Reject duplicate Authorization,
  Host and Content-Length headers. Parameterized DB access and exact
  scope checks; no caller-selected SQL, path, cluster, credential or action.
- No CORS allowlist, no cookie sessions, no public state-mutating routes
  beyond scoped review/safety-stop and session lifecycle. Security headers
  include no-store, nosniff, frame denial, restrictive CSP, and HSTS on
  HTTPS; generic validation/DB/server errors never echo submitted content.
- 401 for invalid/expired session or login (Bearer challenge),
  403 for authenticated role denial, 404 for missing/out-of-scope incidents,
  409 for stale/conflicting lifecycle state, 413 for oversized bodies,
  415 for unsupported content type/encoding, 422 for invalid input, 429 for
  login throttling, 503 for DB unavailable. HTTPS/Host violations are 400.

## Validation and remaining production work

The tests include ASGI HTTP integration, real local Uvicorn loopback smoke,
password/session storage, revocation and approval invalidation, role/scope
isolation, paging, concurrent decisions, body/transport validation and
migration. No actual credentials, live Kubernetes, Prometheus, Ollama or
public TLS deployment are used. The three existing live Ollama tests remain
excluded from the offline CI.

The current API is a **production-oriented single-host foundation**, not
an independently hardened public SaaS deployment. The DB owner and API
process are privileged local components; isolate them from workload
credentials and untrusted clients, restrict database/directory access,
use consistent backups, and define audit retention/rotation. Before exposing
it publicly, implement trusted ingress TLS and request/concurrency limits,
centralized IAM or stronger authentication (MFA), credential recovery,
secret management, deployment isolation, resource limits, dependency/security
scanning, real cluster validation, load and independent security testing.
The app's login throttle is not a replacement for ingress DoS protection
on all routes. A future dashboard should use same-origin secure transport
and must not persist bearer tokens in browser localStorage. Multi-cluster
identity, multi-tenant isolation and distributed DB architecture remain
later work.

Part 10 adds schema v8 and a scoped read-only topology snapshot route; see [TOPOLOGY_GUIDE.md](TOPOLOGY_GUIDE.md). No cluster credentials enter the HTTP API.
