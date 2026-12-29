# Part 12 — Local failure and recovery acceptance

Run only on an operator-controlled desktop with Docker Desktop in Linux container
mode. Use a trusted Windows account, a local Docker engine, kind, kubectl,
Python 3.11 or 3.12 and Ollama. Allow enough spare CPU and RAM for another
single-node kind cluster. The cluster shares the Docker host's physical resources.
Use a separate desktop if that host runs important workloads. Never supply a
production kubeconfig, deploy these manifests into another cluster or use this
exercise against MP076. Ports 18000 and 19090 must be free.

## PowerShell window A

From the repository root, install missing dependencies and check the tools.
If you already have a working Part 11 virtual environment, reuse it.

```powershell
Set-Location C:\Users\asus\AUTOTOPS
git switch feature/v1-production-foundation
git pull --ff-only origin feature/v1-production-foundation
if (!(Test-Path .\.venv\Scripts\python.exe)) { py -3.11 -m venv .venv }
$python = ".\.venv\Scripts\python.exe"
& $python -m pip install -r requirements-dev.txt
docker version
kind version
kubectl version --client
ollama pull llama3.2:3b
& $python -m lab.control create
```

Start the Ollama desktop service first. The create command prints a random
cluster name and requires the entire displayed phrase, including CREATE.
Wait for both deployments to roll out. Stop on any error. Then run

```powershell
& $python -m lab.control account
& $python -m lab.control monitor
```

Choose a unique password of 12–128 characters at the private prompt.
The account command runs once per new cluster. Log in as **labviewer** at
[the lab dashboard](http://127.0.0.1:18000/dashboard). Open **Cluster topology**.
Check that the displayed scope ends in `autotops-lab / fault-api`, there are
two ready pods, and each has an Up scrape. The observer is a viewer.
No approval, eviction permission, executor or remediation opt-in is needed.

Leave this window running. The monitor forwards only the lab Prometheus to
127.0.0.1:19090 and starts the Part 11 supervisor on port 18000. The observer
uses a short-lived token requested for one hour. Restart monitor to renew it.
The supervisor and lab CLI share a local trust boundary. Keep the private
`$HOME\.autotops-lab` directory accessible only to your user.

## PowerShell window B

```powershell
Set-Location C:\Users\asus\AUTOTOPS
$python = ".\.venv\Scripts\python.exe"
Invoke-RestMethod http://127.0.0.1:18000/ready
$query = [uri]::EscapeDataString('up{namespace="autotops-lab",service="fault-api",job="fault-api"}')
(Invoke-RestMethod "http://127.0.0.1:19090/api/v1/query?query=$query").data.result | ConvertTo-Json -Depth 6
& $python -m lab.control crash
```

Expect two separate pod names and distinct pod_uid labels with value 1 before
injection. Confirm CRASH plus the displayed random cluster name. One pod exits
with code 42 on successive starts for up to 150 seconds. Its sibling continues
serving. Watch for CrashLoopBackOff, the exact highlighted UID, and a pending
analysis. The kubelet may delay the next restart for several minutes after
expiry. Once both pods are healthy again, allow a minute for fresh traffic.

```powershell
& $python -m lab.control verify
```

Wait for all three observations to pass before proceeding. If the probe reports
a temporary wait for detection, scrape freshness, model completion or healthy
traffic, repeat **verify** only. Do not reissue a fault to force a result.

```powershell
& $python -m lab.control oom
```

Confirm OOM plus the displayed name. The other pod consumes its one-shot
marker before touching a bounded 96 MiB allocation under its 64 MiB memory
limit. Look for OOMKilled in the current or last container termination.
An exit code of 137 alone does not qualify. Allow at least 60 seconds after
injection, wait for both pods to be healthy and run

```powershell
& $python -m lab.control verify
```

### Acceptance criteria

- The Watcher captures the matching failure after the scenario begins. The
  3D inspector associates the incident with the affected UID. A stale snapshot
  moves pod incidents to the unmatched list. Service-wide 5xx incidents stay
  on the Service. A healthy pod can still have an open incident.
- The analysis reaches AWAITING_HUMAN_APPROVAL with Ollama provenance and
  cites the observed reason. Verify recomputes the evidence and proposal
  policy. Manually assess the hypothesis in the dashboard. A citation check
  cannot establish whether the model's explanation is correct.
- CrashLoopBackOff allows investigation or a review-only restart candidate
  subject to evidence, confidence and restart count. OOMKilled must produce
  investigation even if the model suggests restarting. Invalid citations,
  unsupported policy changes and missing signals fail acceptance.
- Three distinct post-fault snapshots, 15 seconds apart, show the same
  Deployment and restarted pod, stable pod UIDs and restart counts, both
  pods healthy and fresh UID-matched Prometheus data. Each pod must have
  traffic and at least 90% successful requests in the 60-second window.
  The lab generates local synthetic requests to /work every two seconds.
  Its metrics measure container self-recovery, not external network reachability.
- Prometheus discovers pod addresses from Kubernetes. Its read-only Role
  can only get/list/watch pods in the lab namespace. Discovery filters
  workload, container, port, phase and controller, and supplies namespace,
  service, pod and pod_uid. HTTP rates require two minutes of pod age.
  CPU and working set may remain unavailable without a separate cAdvisor
  scrape. Partial telemetry is expected in this minimal cluster.

The CLI records self-recovery separately and keeps the incident pending.
It never approves, claims, evicts, resolves or releases an execution hold.
The server dry-run and controlled execution paths are tested against fake
Kubernetes clients. The lab intentionally lacks eviction access, including
for server-side dry-run.

## Cleanup and repeat

Press Ctrl+C in window A. Wait for the monitor to exit. In window B run

```powershell
& $python -m lab.control cleanup
```

Confirm DELETE plus the displayed name. Cleanup checks the single kind node,
Docker container ID and private kubeconfig fingerprint before deleting the
dedicated cluster. It preserves per-run SQLite history, exports and receipts
below `$HOME\.autotops-lab\autotops-lab-<suffix>`. The normal AutoTops
database is separate. A new create generates a new identity. Never reuse
a failed lab's kubeconfig or point cleanup at another cluster.

If a scenario fails acceptance, keep the evidence. A pending receipt blocks
a second injection, including after an ambiguous command failure. Clean up
and recreate for a new run. If setup fails before identity capture or the
monitor is killed and leaves observer.yaml behind, automatic cleanup may
refuse. Inspect the private directory and local Docker node ownership before
manual recovery. Never bypass an identity mismatch.

## Offline regression

```powershell
& $python -m playwright install chromium
& $python -m pytest -q ai_work/ai_pipeline/tests/test_part12.py
& $python -m pytest -q
```

Leave AUTOTOPS_TEST_LIVE_OLLAMA unset for deterministic offline tests.
No test invokes a real fault, cluster, or eviction.
