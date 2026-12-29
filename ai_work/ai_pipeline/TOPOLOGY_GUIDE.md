# V1 Part 10 — Live workload topology

The authenticated dashboard's **Cluster topology** view displays an interactive
3D projection of Kubernetes resources: the named Service and Deployment, the
ReplicaSets owning selected pods, and the nodes those pods are scheduled on.
The user can orbit, tilt, zoom, reset, click cubes, or use the accessible
resource picker. The graph is projected from three-dimensional coordinates
onto Canvas, with no WebGL, external scripts, or remote assets.

## Design and safety boundary

A separate trusted local collector performs read-only Kubernetes requests and
publishes a bounded, sanitized snapshot to the existing incident database
(schema v8). The FastAPI process still has **no Kubernetes or Prometheus
credentials** and does not make cluster requests on behalf of a browser.
The single versioned GET /api/v1/topology route accepts no scope or query
parameters. It obtains the signed-in user's namespace/service inside the
same transaction that reads the snapshot and incident overlay. All three
roles can view their own workload; none can publish or modify topology
through HTTP. One cluster identity is bound to each scope; attempts to
overwrite it with another cluster are rejected. V1 still uses a single
trusted cluster per installation; no cluster switching or untrusted
multi-tenant deployment is introduced.

The collector verifies the exact named Deployment and Service, their
`app=<service>` selectors, pod labels, ReplicaSet controller UIDs, and
Deployment ownership. It does not list cluster-wide Nodes or read Secrets,
logs, environment variables, IP addresses, annotations or raw manifests.
The displayed node is only the scheduling destination taken from a
verified scoped pod; **node health/capacity is not measured**. Solid edges
show verified controller ownership. Dashed edges show Service selector
matches or pod placement, not endpoints, packet flows or guaranteed routing.
A Service health color describes its observed selected pods, not an
independent network/endpoint check. Workloads other than named
Service/Deployment pairs with exact app selectors are not supported yet.
Unexpected ownership, truncated lists, duplicate resources or mismatching
selectors fail closed. Limit: 80 pods and 20 active ReplicaSets per workload.

Kubernetes observations are bounded by a child-process deadline of 40 seconds.
The worker attempts collection every 10 seconds after each attempt finishes.
The browser polls the persisted snapshot and fresh incident overlay every
10 seconds while this view is visible. A snapshot older than 45 seconds
or followed by a failed collection is explicitly **stale**; resource health
and metrics are shown as unknown/unavailable, never healthy by default.
After an API/network error the UI clears resource detail and reports the
connection failure. A failed attempt retains the last successful snapshot,
and a late/older attempt cannot overwrite a newer attempt.

Incident overlays use the immutable pod UID, never a reused pod name.
Unresolved service-wide HTTP incidents attach to the Service; incidents
without a matching current pod UID appear separately. Resolved and rejected
incidents are excluded from active overlays; other states (including
escalation and expired approvals) remain visible until explicitly resolved.
The overlay is informational only: it cannot alter execution, approvals,
recovery checks or locks.

## Local setup (Windows PowerShell)

Back up the private incident database and stop older AutoTops workers before
upgrading. Database migration from v7 preserves incident/account/history
records and adds only a topology snapshot table; older schemas still migrate
through their original lifecycle changes.

```powershell
python -m pip install -r requirements-dev.txt
$env:AUTOTOPS_DB_PATH = "C:\path\to\your\private\autotops.sqlite3"
# Inspect the example; adapt namespace and exact service name before applying.
kubectl apply -f k8s/topology-rbac.yaml
```

Provision a dedicated least-privilege topology kubeconfig context using the
topology ServiceAccount, not the remediation/administrator context.
The example applies to default/demo-api. The namespace-scoped role permits
get on only the named Service and Deployment, get ReplicaSets, list Pods.
Kubernetes RBAC does not enforce label selectors on list permissions; the
collector enforces the selector and UID checks and exposes only its scoped
projection. For strict tenant isolation use dedicated namespaces and separate
installations; shared SQLite and trusted local workers are not an OS-level
credential separation boundary.

Run the collector separately using your actual configured read-only context
and Prometheus endpoint. This URL must be local loopback HTTP or verified
HTTPS, with no embedded credentials, query string, redirects or fragment:

```powershell
python -m ai_work.ai_pipeline.topology_worker --context YOUR_READ_ONLY_CONTEXT --namespace default --service demo-api --prom-url http://127.0.0.1:9090
```

Use `--once` for a one-shot smoke test. In Kubernetes, use `--in-cluster`
instead of `--context` and explicitly project the scoped ServiceAccount
token into the collector pod (the example disables automatic mounts).
Omit `--prom-url` for Kubernetes-only topology. Start the secured FastAPI
server as described in [API_GUIDE.md](API_GUIDE.md), log into the same workload
and choose **Cluster topology**. Other workers are unchanged.

Use one collector configuration per workload scope with a single stable
cluster identity; stop collectors before cluster migration. No public endpoint
can rebind a topology scope. A user who has no configured collector sees
an honest unconfigured state, not a demo graph.

## Prometheus metrics

The trusted Prometheus instance must observe the same single cluster.
The collector uses fixed PromQL with exact namespace/service/job and
Kubernetes-verified pod names for target scrape health and HTTP request/5xx
rates. Optional cAdvisor CPU usage (cores) and memory working set (MiB)
queries restrict namespace and verified pod names, job kubelet and
metrics_path /metrics/cadvisor. The Prometheus installation must provide
these labels and scrape jobs; missing series are legitimate.

Each returned vector is checked against requested scope, unique pod labels,
finite values, evaluation timestamp and raw-sample freshness (45 seconds).
Rates also require a full two-minute pod age. Missing, down, stale,
ambiguous or malformed series are not fabricated as zeros. These metrics
are for visualization; the existing independent recovery verifier remains
the authority on post-remediation success. Prometheus data is not used
to prove routing or enable actions.

## Tests

```bash
python -m pytest ai_work/ai_pipeline/tests/test_topology.py -v
python -m playwright install chromium
python -m pytest ai_work/ai_pipeline/tests/test_dashboard_browser.py -v
```

Offline tests simulate the Kubernetes and Prometheus responses with scoped
synthetic resources and run the real SQLite/FastAPI code. Browser tests
exercise the real application and create synthetic screenshots in CI.
No live cluster, Prometheus scrapes, credential deployment, or public
production trial are implied by these tests. Validate the collector against
your own scoped cluster during deployment.
