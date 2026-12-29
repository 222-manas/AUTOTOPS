# AutoTops V1 Part 9 — Operations control room

The dashboard is served by the same FastAPI application as the versioned
incident API. It is an original navy/cyan, responsive control room with
CSS-based interactive 3D lifecycle nodes, four summary cards, severity bars,
incident queue, detail drawer and role-specific controls. No CDN, WebGL,
external fonts, tracking scripts or client-side framework are required.

## Run locally (Windows PowerShell)

From the repository root, follow [the API guide](API_GUIDE.md) to select
the same private incident database as the Watcher and provision an account.

```powershell
python -m pip install -r requirements-api.txt
$env:AUTOTOPS_DB_PATH = "path-to-your-existing-private-database.sqlite3"
python -m ai_work.ai_pipeline.manage_api_users create reviewer1 --role reviewer --namespace default --service demo-api
$env:AUTOTOPS_API_ALLOW_LOOPBACK_HTTP = "1"
$env:AUTOTOPS_API_HOSTS = "localhost,127.0.0.1"
python -m uvicorn ai_work.ai_pipeline.api:create_app --factory --host 127.0.0.1 --port 8000 --no-proxy-headers --no-access-log
```

Open http://127.0.0.1:8000/dashboard and sign in with the account you created.
Never share database files or account passwords in GitHub. No default
credentials, signup, fabricated incident records, or automatic Kubernetes
execution are introduced. The page is empty when the assigned workload has
no incidents. The separate Watcher, workers and controlled executor still
need to be configured and run to produce a functioning incident lifecycle.

## What the dashboard shows

- Full database aggregates scoped to the authenticated namespace/service:
  total incidents, awaiting review, active workload holds, resolved and
  severity distribution. Counts are not computed from a single table page.
- Interactive CSS 3D stages filter four exact incident states (detected,
  awaiting human approval, execution submitted and resolved). This is an
  illustrative lifecycle, not a live Kubernetes network map.
- Filterable, cursor-paginated incident queue; exact ID search, accessible
  status labels, reduced-motion styling, automatic refresh every 30 seconds
  while visible and manual refresh.
- Structured evidence, validated policy recommendation, confidence, review
  deadline and digest, execution/hold status, recovery attempts and transition
  history. Raw logs and unrestricted model text remain intentionally omitted.
- Reviewer: explicitly approve/reject the exact proposal with a reason.
  Approving attests full evidence was reviewed using an authorized trusted
  workflow. Admin: eligible pre-execution safety stop and scoped audit streams.
  Viewer: read-only. Authorization, expiry and state conflict checks remain
  server-side. Decisions are never automatically retried; inspect the state
  after an uncertain result.
- Short-lived opaque bearer token kept only in JavaScript memory. Reloading
  the page requires sign-in again. The server revokes tokens on logout,
  expiry and account disable. If logout cannot reach the server, the UI
  clears locally and warns that revocation was not confirmed.

## Security and deployment

The existing HTTPS/Host boundary is unchanged. Local loopback HTTP is for
development only. The HTML page has a strict CSP for same-origin scripts,
styles and API requests, without inline script/style allowances; APIs retain
their more restrictive CSP. Static routes expose only the allowlisted UI
files. UI text uses DOM text nodes, never HTML constructed from incident or
audit content. No token is placed in storage, a URL, or page markup.
The UI does not bypass any persistent execution/recovery safeguards.

For public use configure verified TLS, a trusted proxy, account provisioning,
database backups, secret management, supported browser checks, and the
deployment requirements in the API guide. A GitHub push is not a deployment.

## Tests

```bash
python -m pip install -r requirements-dev.txt
python -m playwright install chromium
python -m pytest ai_work/ai_pipeline/tests/test_dashboard.py ai_work/ai_pipeline/tests/test_dashboard_browser.py -v
```

Tests use synthetic incidents and an isolated real Uvicorn server; no
Kubernetes or Ollama services are required. A working Chromium/Chrome browser
is required for the three Playwright tests. They cover reviewer decisions,
admin audit/safety stop, viewer-only access, mobile layout and revocation.

## Part 10: live workload topology

The Cluster topology view uses an independently collected, persisted snapshot
and secure read-only API. See [TOPOLOGY_GUIDE.md](TOPOLOGY_GUIDE.md) for
setup, real 3D resource visualization, metric and scope requirements.
