"""Fail-closed validation of model output against the immutable incident."""
import json
import math
from pathlib import Path

from jsonschema import Draft7Validator

from .evidence import evidence_catalog

SCHEMA = json.loads((Path(__file__).resolve().parents[2] / "schemas" / "diagnosis.json").read_text(encoding="utf-8"))
VALIDATOR = Draft7Validator(SCHEMA)


class DiagnosisValidationError(ValueError):
    """Model output failed structural or evidence validation."""


class DiagnosisValidator:
    def validate(self, diagnosis, incident):
        # Never include untrusted diagnosis strings in operational exceptions.
        if not isinstance(diagnosis, dict) or not VALIDATOR.is_valid(diagnosis):
            raise DiagnosisValidationError("Invalid diagnosis structure, confidence or action.")
        if diagnosis["incident_id"] != incident.get("incident_id"):
            raise DiagnosisValidationError("Diagnosis incident ID does not match the snapshot.")
        if not diagnosis["root_cause"].strip():
            raise DiagnosisValidationError("Empty root cause.")
        confidence = diagnosis["confidence"]
        if type(confidence) not in (int, float) or not math.isfinite(confidence):
            raise DiagnosisValidationError("Invalid confidence.")
        catalog = evidence_catalog(incident)
        if any(ref not in catalog for ref in diagnosis["evidence"]):
            raise DiagnosisValidationError("Diagnosis cites unavailable evidence.")
        return diagnosis
