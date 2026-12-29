"""Bounded child process: read-only Kubernetes/Prometheus checks, no database access."""
import json
import sys

from .fixer.kubernetes_remediation import SafeguardDenied
from .recovery_probe import KubernetesRecovery, PrometheusRecovery, observe


def main():
    try:
        task = json.load(sys.stdin)
        k8s = KubernetesRecovery.connect(context=task["context"], in_cluster=task["in_cluster"])
        prom = PrometheusRecovery(task["prom_url"])
        result = observe(task["plan"], task["dispatch_at"], task["claimed_at"], k8s, prom)
        print(json.dumps({"observation": result}, allow_nan=False))
        return 0
    except Exception as exc:
        code = exc.code if isinstance(exc, SafeguardDenied) else type(exc).__name__
        print(json.dumps({"code": code}))
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
