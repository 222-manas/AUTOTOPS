from .evidence import evidence_catalog
from .interface import Diagnoser


class MockDiagnoser(Diagnoser):
    """Deterministic offline diagnosis; never recommends a workload change."""

    def diagnose(self, incident):
        failure_type = incident.get("failure_type")
        catalog = evidence_catalog(incident)
        hypotheses = {
            "CrashLoopBackOff": "Reported repeated container crashes; the underlying cause requires investigation.",
            "OOMKilled": "Reported out-of-memory termination; investigate memory limits and usage.",
            "HighHTTP5xxRate": "Reported elevated HTTP 5xx responses; investigate the cause.",
        }
        return {
            "incident_id": incident.get("incident_id", "UNKNOWN"),
            "root_cause": hypotheses.get(failure_type, "Insufficient evidence to determine the cause."),
            "evidence": list(catalog)[:24],
            "confidence": 0.70 if catalog else 0.0,
            "recommended_action": "investigate",
        }
