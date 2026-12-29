"""Deterministic, deny-by-default proposal policy; no infrastructure operations."""
import re

from ai_work.ai_pipeline.diagnoser.validator import DiagnosisValidator

POLICY_VERSION = "remediation-v1"
MIN_RESTART_CONFIDENCE = 0.85
DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def _valid_label(value):
    return isinstance(value, str) and DNS_LABEL.fullmatch(value) is not None


def _restart_supported(incident, diagnosis):
    if incident["failure_type"] != "CrashLoopBackOff":
        return False
    if diagnosis["confidence"] < MIN_RESTART_CONFIDENCE:
        return False
    evidence = incident["evidence"]
    if evidence.get("collection_errors") != []:
        return False
    pod = evidence.get("pod_status", {})
    container_name = evidence.get("affected_container")
    pod_name = pod.get("name")
    if (not _valid_label(container_name) or not isinstance(pod.get("uid"), str)
            or not pod["uid"].strip() or len(pod["uid"]) > 128 or not isinstance(pod_name, str)
            or not 0 < len(pod_name) <= 253
            or not all(_valid_label(part) for part in pod_name.split("."))):
        return False
    containers = pod.get("containers")
    if not isinstance(containers, list):
        return False
    matches = [(i, c) for i, c in enumerate(containers)
               if isinstance(c, dict) and c.get("name") == container_name]
    if len(matches) != 1:
        return False
    index, container = matches[0]
    count = container.get("restart_count")
    if (container.get("waiting_reason") != "CrashLoopBackOff"
            or type(count) is not int or count < 2):
        return False
    prefix = f"/pod_status/containers/{index}"
    required_refs = {prefix + "/waiting_reason", prefix + "/restart_count"}
    return required_refs.issubset(diagnosis["evidence"])


class RemediationProposal:
    """Produce a review-only action and risk from validated snapshot evidence.

    Only investigate and a narrowly gated restart candidate are allowed.
    Scale and rollback need context not available in this increment.
    """
    def create(self, incident, diagnosis):
        DiagnosisValidator().validate(diagnosis, incident)
        if (incident.get("status") != "OPEN" or not _valid_label(incident.get("namespace"))
                or not _valid_label(incident.get("service"))):
            raise ValueError("Invalid or closed remediation target.")
        requested = diagnosis["recommended_action"]
        action, risk = "investigate", "LOW"
        if requested == "restart" and _restart_supported(incident, diagnosis):
            action, risk = "restart", "HIGH"
            reason = ("Repeated CrashLoopBackOff is supported by the cited container status. "
                      "Restart is a review-only candidate, not a confirmed fix; verify live "
                      "ownership, workload health and blast radius before any action.")
        elif requested == "restart":
            reason = "Restart denied: insufficient confidence, identity or corroborating container evidence."
        elif requested in ("scale", "rollback"):
            reason = "Requested change denied: current evidence cannot safely establish scaling or rollback parameters."
        else:
            reason = "Investigate the reported symptom and verify the cause; no workload change proposed."
        return {
            "incident_id": incident["incident_id"],
            "action": action,
            "target": incident["service"],
            "reason": reason,
            "evidence_refs": list(diagnosis["evidence"]),
            "risk": risk,
            "approval_required": True,
            "status": "PROPOSED",
        }
