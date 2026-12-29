"""Explicit trusted-operator remediation command; defaults to Kubernetes server dry-run."""
import argparse
import json
import logging
import sys

from kubernetes.client.exceptions import ApiException

from ai_work.ai_pipeline.execution_store import ExecutionDenied, SAFE_CODE
from ai_work.ai_pipeline.fixer.kubernetes_remediation import KubernetesRemediation, SafeguardDenied
from ai_work.ai_pipeline.incident_store import IncidentStore, default_db_path

LOG = logging.getLogger("autotops.execution")
REFUSALS = {400, 401, 403, 404, 409, 422, 429}


def _error_code(exc):
    if isinstance(exc, SafeguardDenied):
        return exc.code
    if isinstance(exc, ApiException) and type(exc.status) is int and 100 <= exc.status <= 599:
        return f"KubernetesHTTP{exc.status}"
    # Avoid API error bodies, credentials, arbitrary model/log content.
    code = type(exc).__name__[:80]
    return code if SAFE_CODE.fullmatch(code) else "ExecutionError"


def run_remediation(store, adapter, incident_id, digest, *, namespace, service, cluster,
                    execute=False, confirm_uid=None):
    if type(execute) is not bool:
        raise ValueError("Execution mode must be explicitly boolean.")
    scope = dict(namespace=namespace, service=service, cluster=cluster)
    claim = store.claim_execution(incident_id, digest, confirm_uid=confirm_uid, **scope) if execute else None
    target = claim.target if claim is not None else store.execution_target(incident_id, digest, **scope)
    plan = None
    try:
        plan = adapter.preflight(target)
        adapter.evict(plan, dry_run=True)
        if not store.record_dry_run(target, plan=plan, claim=claim):
            raise ExecutionDenied("Dry-run approval or plan no longer valid.")
        if not execute:
            return {"status": "DRY_RUN_ACCEPTED", "execution_performed": False, "plan": plan}
        # Repeat all live checks after API admission; any changed baseline
        # invalidates this attempt. No reusing an earlier preview or stale data.
        if adapter.preflight(target) != plan:
            raise SafeguardDenied("BaselineChangedAfterDryRun")
        store.arm_execution(claim, plan)
    except Exception as exc:
        code = _error_code(exc)
        store.record_dry_run(target, plan=plan, code=code, claim=claim)
        if claim is None:
            return {"status": "DRY_RUN_BLOCKED", "execution_performed": False, "outcome_code": code}
        return store.finish_execution(claim, "BLOCKED", code)

    # There is no cross-system atomic transaction. Once armed, even a process
    # crash before the call is ambiguous. No retry or alternative action.
    if not store.dispatch_ready(claim):
        result = store.get(incident_id)["execution"]
        if result is None or result["status"] != "UNKNOWN":
            raise ExecutionDenied("Armed claim no longer dispatchable.")
        return result
    try:
        adapter.evict(plan, dry_run=False)
    except ApiException as exc:
        status = "FAILED" if exc.status in REFUSALS else "UNKNOWN"
        return store.finish_execution(claim, status, _error_code(exc))
    except Exception as exc:
        return store.finish_execution(claim, "UNKNOWN", _error_code(exc))
    return store.finish_execution(claim, "SUBMITTED", "EvictionAccepted")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("incident_id")
    parser.add_argument("--digest", required=True, help="Exact approved analysis fingerprint.")
    parser.add_argument("--db", default=str(default_db_path()))
    parser.add_argument("--namespace", required=True)
    parser.add_argument("--service", required=True)
    cluster = parser.add_mutually_exclusive_group(required=True)
    cluster.add_argument("--context", help="Explicit kubeconfig context.")
    cluster.add_argument("--in-cluster", action="store_true", help="Use dedicated in-cluster ServiceAccount.")
    parser.add_argument("--execute", action="store_true", help="Opt in to a single real graceful eviction.")
    parser.add_argument("--confirm-pod-uid", help="Required exact approved pod UID for a live execution.")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    if args.execute and not args.confirm_pod_uid:
        parser.error("--execute requires --confirm-pod-uid")
    try:
        store = IncidentStore(args.db)
        adapter = KubernetesRemediation.connect(context=args.context, in_cluster=args.in_cluster)
        result = run_remediation(store, adapter, args.incident_id, args.digest,
                                 namespace=args.namespace, service=args.service,
                                 cluster=args.context or "in-cluster",
                                 execute=args.execute, confirm_uid=args.confirm_pod_uid)
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0 if result["status"] in ("DRY_RUN_ACCEPTED", "SUBMITTED") else 1
    except Exception as exc:
        LOG.error("Remediation stopped (%s)", _error_code(exc))
        return 1


if __name__ == "__main__":
    sys.exit(main())
