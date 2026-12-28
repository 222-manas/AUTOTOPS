# Observability Metrics

The demo app exposes `/metrics`; Prometheus scrapes it using `observability/prometheus/servicemonitor.yaml`.

| Metric | Source | PromQL | Purpose |
|---|---|---|---|
| CPU usage | Prometheus (cAdvisor) | `sum(rate(container_cpu_usage_seconds_total{pod=~"demo-api.*",container="demo-api"}[1m]))` | Resource pressure |
| Memory usage | Prometheus (cAdvisor) | `sum(container_memory_working_set_bytes{pod=~"demo-api.*",container="demo-api"})` | Memory pressure |
| Request rate | App metrics | `sum(rate(http_requests_total[1m]))` | Traffic/workload |
| HTTP error count | App metrics | `sum(increase(http_requests_total{status=~"5.."}[1m]))` | Detect 5xx failures |
| Request latency (p95) | App metrics | `histogram_quantile(0.95, sum(rate(http_request_duration_seconds_bucket[5m])) by (le))` | Slow service |
| Pod status | Kubernetes | `kube_pod_container_status_waiting_reason{reason="CrashLoopBackOff"}` | Unhealthy pods |
| Restarts | Kubernetes | `kube_pod_container_status_restarts_total{pod=~"demo-api.*"}` | Repeated crashes |
| OOM kills | Kubernetes | `kube_pod_container_status_last_terminated_reason{reason="OOMKilled"}` | Memory kills |

## Logs
The Watcher collects bounded container logs directly through the Kubernetes API. Loki/centralized logging remains a deployment and integration milestone.

## Watcher rules

| Failure type | Rule |
|---|---|
| CrashLoopBackOff | Specific container waiting reason is `CrashLoopBackOff` |
| OOMKilled | Current or previous termination reason is explicitly `OOMKilled`; exit 137 alone is not proof |
| HighHTTP5xxRate | At least 5 new HTTP 5xx responses AND at least 10% of all requests in the one-minute window by default |

HTTP queries are scoped to configured namespace and service labels. For example:

```promql
sum(increase(http_requests_total{namespace="default",service="demo-api",status=~"5.."}[1m]))
or
(0 * sum(increase(http_requests_total{namespace="default",service="demo-api"}[1m])))
```

The denominator is the corresponding scoped total request count. Zero is only
inferred for a missing error series when the total metric exists. Missing,
non-finite or inconsistent samples are treated as unknown.

Thresholds are configurable with `ERRORS_5XX_MIN_COUNT` and `ERRORS_5XX_RATIO`.
The other PromQL queries above are examples for manual inspection, not yet
additional automatic rules. The Watcher uses pod state, direct logs/events,
and HTTP metrics for its three supported incident categories.
