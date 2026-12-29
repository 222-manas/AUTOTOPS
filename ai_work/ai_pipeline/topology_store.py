"""Bounded, read-only topology snapshots and incident overlay for the scoped API.

A trusted local collector is the only writer. These records are informational
and never participate in approval, execution, or recovery verification.
"""
import json
import math
import re

from .fixer.proposal import DNS_LABEL
from .execution_store import CLUSTER_ID

MAX_PODS = 80
MAX_REPLICASETS = 20
MAX_SNAPSHOT_BYTES = 300_000
STALE_SECONDS = 45
IDENTITY = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,252}")
HEALTH = ("healthy", "degraded", "failed", "pending", "unknown")
PHASES = ("Pending", "Running", "Succeeded", "Failed", "Unknown")
METRICS = ("scrape_up", "http_rps", "http_5xx_rps", "cpu_cores", "memory_bytes")
METRIC_STATUS = ("available", "partial", "unavailable", "disabled")
FAILURES = ("collection_failed", "collection_timeout", "invalid_snapshot")


def checked(condition):
    if not condition:
        raise ValueError("Invalid or out-of-scope topology snapshot.")


def identifier(value):
    return isinstance(value, str) and bool(IDENTITY.fullmatch(value))


def scoped(namespace, service, cluster):
    checked(isinstance(namespace, str) and DNS_LABEL.fullmatch(namespace)
            and isinstance(service, str) and DNS_LABEL.fullmatch(service)
            and isinstance(cluster, str) and CLUSTER_ID.fullmatch(cluster))


def numeric(value, *, maximum=1e15):
    return type(value) in (float, int) and 0 <= value <= maximum and math.isfinite(value)


def integer(value):
    return type(value) is int and 0 <= value <= 1_000_000


def shape(value, names):
    checked(isinstance(value, dict) and set(value) == set(names))


def resource(value, *, replicas=False):
    keys = ["uid", "name", "health"] + (["desired", "ready"] if replicas else [])
    shape(value, keys)
    checked(identifier(value["uid"]) and identifier(value["name"]) and value["health"] in HEALTH)
    if replicas:
        checked(all(v is None or integer(v) for v in (value["desired"], value["ready"])))


def validate_snapshot(snapshot, namespace, service, cluster):
    """Recheck the collector's exact public projection before persistence."""
    scoped(namespace, service, cluster)
    shape(snapshot, ("namespace", "service", "cluster", "observed_at", "service_resource",
                     "deployment", "replica_sets", "pods", "prometheus_status"))
    checked((snapshot["namespace"], snapshot["service"], snapshot["cluster"]) == (namespace, service, cluster))
    checked(numeric(snapshot["observed_at"]) and snapshot["prometheus_status"] in METRIC_STATUS)
    resource(snapshot["service_resource"])
    resource(snapshot["deployment"], replicas=True)
    checked(snapshot["service_resource"]["name"] == service == snapshot["deployment"]["name"])
    rs, pods = snapshot["replica_sets"], snapshot["pods"]
    checked(isinstance(rs, list) and len(rs) <= MAX_REPLICASETS and isinstance(pods, list) and len(pods) <= MAX_PODS)
    for row in rs:
        resource(row, replicas=True)
    rs_ids = {r["uid"] for r in rs}
    checked(len(rs_ids) == len(rs) == len({r["name"] for r in rs}))
    ids = [snapshot["service_resource"]["uid"], snapshot["deployment"]["uid"], *rs_ids]
    for pod in pods:
        shape(pod, ("uid", "name", "replicaset_uid", "node", "health", "phase", "ready",
                    "containers", "restarts", "created_at", "metrics"))
        checked(identifier(pod["uid"]) and identifier(pod["name"]) and pod["replicaset_uid"] in rs_ids
                and (pod["node"] is None or identifier(pod["node"])) and pod["health"] in HEALTH and pod["phase"] in PHASES
                and integer(pod["ready"]) and integer(pod["containers"]) and pod["ready"] <= pod["containers"]
                and integer(pod["restarts"]) and numeric(pod["created_at"]) and pod["created_at"] <= snapshot["observed_at"])
        shape(pod["metrics"], METRICS)
        for key, val in pod["metrics"].items():
            checked(val is None or numeric(val))
            if key == "scrape_up":
                checked(val is None or val in (0, 1))
        if snapshot["prometheus_status"] in ("disabled", "unavailable"):
            checked(all(v is None for v in pod["metrics"].values()))
        ids.append(pod["uid"])
    checked(len(ids) == len(set(ids)) and len(pods) == len({p["name"] for p in pods}))
    payload = json.dumps(snapshot, ensure_ascii=True, separators=(",", ":"), allow_nan=False)
    checked(len(payload.encode()) <= MAX_SNAPSHOT_BYTES)
    return payload


class TopologyStoreMixin:
    @staticmethod
    def _create_topology_schema(conn):
        conn.execute("""
            CREATE TABLE topology_snapshots (
                namespace TEXT NOT NULL, service TEXT NOT NULL, cluster TEXT NOT NULL,
                attempted_at REAL NOT NULL, outcome TEXT NOT NULL CHECK(outcome IN (
                    'ok','collection_failed','collection_timeout','invalid_snapshot')),
                observed_at REAL, payload TEXT,
                PRIMARY KEY(namespace,service),
                CHECK ((observed_at IS NULL AND payload IS NULL) OR
                       (observed_at IS NOT NULL AND payload IS NOT NULL)),
                CHECK (outcome!='ok' OR payload IS NOT NULL)
            )
        """)

    def publish_topology(self, namespace, service, cluster, attempted_at, *, snapshot=None, failure=None):
        """Atomically retain the latest successful snapshot; fence older attempts."""
        scoped(namespace, service, cluster)
        checked(numeric(attempted_at) and ((snapshot is None) != (failure is None)))
        payload = None
        if snapshot is not None:
            payload = validate_snapshot(snapshot, namespace, service, cluster)
            checked(snapshot["observed_at"] >= attempted_at)
        else:
            checked(failure in FAILURES)
        with self._connection(write=True) as conn:
            now = self.clock()
            checked(attempted_at <= now and (snapshot is None or snapshot["observed_at"] <= now))
            previous = conn.execute("SELECT * FROM topology_snapshots WHERE namespace=? AND service=?",
                                    (namespace, service)).fetchone()
            if previous is not None:
                checked(previous["cluster"] == cluster)
                if previous["attempted_at"] >= attempted_at:
                    return False
            observed = snapshot["observed_at"] if snapshot else previous["observed_at"] if previous else None
            content = payload if snapshot else previous["payload"] if previous else None
            conn.execute("""
                INSERT INTO topology_snapshots(namespace,service,cluster,attempted_at,outcome,observed_at,payload)
                VALUES(?,?,?,?,?,?,?)
                ON CONFLICT(namespace,service) DO UPDATE SET attempted_at=excluded.attempted_at,
                outcome=excluded.outcome,observed_at=excluded.observed_at,payload=excluded.payload
            """, (namespace, service, cluster, attempted_at, failure or "ok", observed, content))
            return True

    def api_topology(self, token):
        # Authentication, scope and the incident overlay share one DB transaction.
        # Never accept a caller-supplied cluster, namespace, service or PromQL.
        with self._api_transaction(token) as (conn, user, _, now):
            namespace, service = user["namespace"], user["service"]
            row = conn.execute("SELECT * FROM topology_snapshots WHERE namespace=? AND service=?",
                               (namespace, service)).fetchone()
            snapshot = json.loads(row["payload"]) if row and row["payload"] else None
            status = "not_configured" if row is None else "unavailable"
            if snapshot is not None:
                status = ("live" if row["outcome"] == "ok" and
                          0 <= now - row["observed_at"] <= STALE_SECONDS else "stale")
            uids = [p["uid"] for p in snapshot["pods"]] if status == "live" else []
            placeholders = ",".join("?" for _ in uids) or "NULL"
            # Group matches by immutable pod UID, never pod name. Scope-wide
            # HTTP incidents attach only to the service. Unknown/deleted UIDs
            # are visible as unmatched, not falsely attached to replacements.
            matches = conn.execute(f"""
                WITH matched AS (
                    SELECT incident_id,state,severity,failure_type,updated_at,
                    CASE WHEN failure_type='HighHTTP5xxRate' THEN 'service'
                         WHEN json_extract(payload,'$.evidence.pod_status.uid') IN ({placeholders})
                         THEN 'pod:' || json_extract(payload,'$.evidence.pod_status.uid')
                         ELSE 'unmatched' END AS target
                    FROM incidents WHERE namespace=? AND service=? AND state NOT IN ('RESOLVED','REJECTED')
                ), ranked AS (
                    SELECT *,COUNT(*) OVER (PARTITION BY target) AS total,
                    ROW_NUMBER() OVER (PARTITION BY target ORDER BY updated_at DESC,incident_id) AS rank
                    FROM matched
                )
                SELECT incident_id,state,severity,failure_type,target,total FROM ranked WHERE rank<=5
                ORDER BY target,rank
            """, (*uids, namespace, service)).fetchall()
            overlay = {}
            for match in matches:
                target = overlay.setdefault(match["target"], {"count": match["total"], "incidents": []})
                target["incidents"].append({k: match[k] for k in ("incident_id", "state", "severity", "failure_type")})
            return {"namespace": namespace, "service": service, "status": status,
                    "checked_at": now, "last_attempt_at": row["attempted_at"] if row else None,
                    "last_outcome": row["outcome"] if row else None, "snapshot": snapshot,
                    "incident_overlay": overlay}
