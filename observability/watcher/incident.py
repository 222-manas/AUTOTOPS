import datetime
import json
import os
import pathlib
import re
import tempfile
import uuid

from jsonschema import validate

SCHEMA_PATH = pathlib.Path(__file__).resolve().parents[2] / "ai_work" / "schemas" / "incident.json"
SCHEMA = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
WATCHER_VERSION = "watcher-v1"


def next_incident_id(out_dir=None):
    """File count is not a safe ID generator after deletions or concurrent writes."""
    return f"INC-{uuid.uuid4().hex}"


def create_incident(incident_id, service, namespace, failure_type, severity, evidence):
    incident = {
        "incident_id": incident_id,
        "service": service,
        "namespace": namespace,
        "failure_type": failure_type,
        "severity": severity,
        "detected_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "status": "OPEN",
        "source": {"watcher": WATCHER_VERSION},
        "evidence": evidence,
    }
    validate(incident, SCHEMA)
    return incident


def write_incident(out_dir, incident):
    """Publish complete JSON atomically so consumers cannot see partial files."""
    validate(incident, SCHEMA)
    out_dir = pathlib.Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    if not re.fullmatch(r"INC-[A-Za-z0-9-]+", incident["incident_id"]):
        raise ValueError("Unsafe incident filename.")
    destination = out_dir / f"{incident['incident_id']}.json"
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=out_dir, prefix=".incident-", suffix=".tmp", delete=False,
        ) as handle:
            temporary = pathlib.Path(handle.name)
            json.dump(incident, handle, indent=2, allow_nan=False)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        if destination.exists():
            raise FileExistsError(destination)
        os.replace(temporary, destination)
        return destination
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
