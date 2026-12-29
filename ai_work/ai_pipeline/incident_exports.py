"""Retryable JSON projection for existing Watcher/runner consumers."""
import json
import logging
import sqlite3
from pathlib import Path

from observability.watcher.incident import write_incident

LOG = logging.getLogger("autotops.incident_exports")


def flush_exports(store, out_dir, *, limit=100):
    """Only mark an export complete after an exact JSON snapshot is present.

    A crash after file publication but before the database update is safe: the
    next flush recognizes an identical file. Never overwrite conflicting files.
    """
    completed = 0
    for incident in store.pending_exports(limit=limit):
        path = Path(out_dir) / f"{incident['incident_id']}.json"
        try:
            try:
                write_incident(out_dir, incident)
            except FileExistsError:
                with path.open(encoding="utf-8") as handle:
                    existing = json.load(handle)
                    # Python equality conflates booleans with integers; compare
                    # canonical JSON representations to preserve evidence types.
                    if (json.dumps(existing, sort_keys=True, allow_nan=False)
                            != json.dumps(incident, sort_keys=True, allow_nan=False)):
                        raise ValueError("Existing incident export differs from database.")
            store.mark_exported(incident["incident_id"])
            completed += 1
        except (OSError, ValueError, RuntimeError, sqlite3.Error) as exc:
            LOG.warning("Incident %s export pending (%s)", incident["incident_id"], type(exc).__name__)
            try:
                store.mark_export_failed(incident["incident_id"], type(exc).__name__)
            except sqlite3.Error:
                LOG.warning("Could not record export failure; durable incident remains pending.")
    return completed
