# Observability — Watcher & Monitoring

The read-only Watcher polls explicitly configured workloads within one Kubernetes
cluster. It checks every selected pod and container (including init containers)
and produces schema-validated incidents for the existing AI pipeline.

## Run locally (PowerShell, repository root)

Use a disposable development Kubernetes context with read-only permissions for
pods, pods/log and events in the monitored namespaces. Verify the active context
before starting. Set your Prometheus endpoint and keep incident files private;
logs and events may contain sensitive operational data.

```powershell
python -m pip install -r requirements-dev.txt
kubectl config current-context
$env:PROM_URL = "http://localhost:9090"
$env:INCIDENT_DIR = "$HOME\autotops\incidents"
$env:WATCH_TARGETS = '[{"namespace":"default","service":"demo-api"},{"namespace":"testing","service":"worker"}]'
python -m observability.watcher.main
```

To use the existing single-workload defaults, remove WATCH_TARGETS.
The legacy script entry point, `python observability/watcher/main.py`, also works.

| Environment variable | Default | Purpose |
|---|---|---|
| WATCH_TARGETS | unset | JSON array of namespace/service pairs; overrides NAMESPACE and SERVICE |
| NAMESPACE | default | Namespace in single-target mode |
| SERVICE | demo-api | Value of workload's `app` pod label and Prometheus `service` label |
| PROM_URL | http://localhost:9090 | Prometheus API |
| INCIDENT_DIR | ~/autotops/incidents | Private JSON output directory |
| INTERVAL | 10 | Seconds between polling passes (plus collection time) |
| COOLDOWN | 300 | Seconds between repeat crash/HTTP incidents while the condition persists |
| ERRORS_5XX_MIN_COUNT | 5 | Minimum HTTP 5xx count in the one-minute window |
| ERRORS_5XX_RATIO | 0.10 | Minimum HTTP error fraction (10%) |

Targets must be explicit, unique DNS labels. Existing `k8s/prometheus.yml`
supplies namespace/service labels on its demo scrape configuration. Ensure
your actual scrape targets have the correct workload labels; unlabeled metrics
are treated as missing rather than assigned to a different application.

## Test from repository root

```powershell
python -m pytest observability/watcher/tests -v
```

## Behaviour and limits

- Checks every matching pod and container per configured target; stores pod UID
  and affected container in the existing incident schema.
- Crash and HTTP signals are rate-limited per affected target. A confirmed healthy
  poll resets the signal's cooldown. OOM events use termination identity rather
  than repeat alerts for the same last termination. Exit code 137 alone is not
  treated as proof of OOM.
- Missing telemetry does not establish recovery. A failed collector does not
  suppress the other signal or other monitored targets.
- Incident files have UUID-based IDs and are atomically published after schema
  validation. Failed writes are retried on later polls.
- HTTP incidents are service-wide, with sampled pod evidence (at most 20 pod
  snapshots and bounded logs/events). The Watcher does not infer which pod
  specifically caused a service-wide error-rate spike.
- Deduplication state is in memory in this increment and is lost on restart.
  Persistent lifecycle/deduplication, automatic discovery, multi-cluster support,
  log redaction, and actual remediation are future milestones. Use one Watcher
  instance for now; it never changes Kubernetes resources.

See [metrics](docs/observability/metrics.md) and
[incident contract](docs/observability/incident-schema.md).
