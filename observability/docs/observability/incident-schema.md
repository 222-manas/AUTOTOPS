# Incident Schema (version 1.0)

The AUTOTOPS Watcher persists one immutable detection snapshot per incident in SQLite and exports one JSON file per incident to the configured output directory. The authoritative contract is `ai_work/schemas/incident.json`; incidents are validated against it before being written. The AI pipeline consumes the same contract without needing to know how Prometheus, Loki, or Kubernetes work.

| Field | Type | Description |
|---|---|---|
| `incident_id` | string | Unique identifier, new incidents use `INC-<uuid hex>` (older IDs remain valid) |
| `service` | string | Affected service |
| `namespace` | string | Kubernetes namespace |
| `failure_type` | enum | `CrashLoopBackOff`, `HighHTTP5xxRate`, or `OOMKilled` |
| `severity` | enum | `LOW`, `MEDIUM`, `HIGH`, or `CRITICAL` |
| `detected_at` | string | UTC ISO 8601 timestamp |
| `status` | enum | `OPEN` or `RESOLVED` |
| `source.watcher` | string | Watcher version |
| `evidence.pod_status` | object | Individual pod phase/UID/container state or bounded service-level pod snapshots |
| `evidence.kubernetes_events` | array | Recent Kubernetes events |
| `evidence.metrics` | object | Triggering metric values |
| `evidence.logs` | array | Recent application log lines |

Samples are in `ai_work/examples/`; the consumer is `ai_work/ai_pipeline/incident_loader.py`. Coordinate contract changes with all consumers and update tests and documentation together.


Watcher v1 keeps the same version 1.0 schema; additive evidence fields include
`affected_container` for container incidents and `collection_errors` for
unavailable or truncated supporting data. HTTP incidents have a `pods` array
and `observed_pod_count` inside `evidence.pod_status`. Files are published
atomically. Missing supplementary evidence is not fabricated or treated as
recovery.

The database maintains a separate lifecycle state (DETECTED through AWAITING_HUMAN_APPROVAL or ESCALATED). The original incident snapshot remains OPEN and unchanged for backward compatibility. A cleared detection signal is not evidence of actual recovery.
