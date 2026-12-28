"""Local operator CLI for incident storage and supervised analysis.

No network-facing API, authentication, approval or remediation is provided here.
"""
import argparse
import json
import logging
import os
import sys
from pathlib import Path

from jsonschema import ValidationError

from ai_work.ai_pipeline.incident_exports import flush_exports
from ai_work.ai_pipeline.incident_loader import IncidentLoader
from ai_work.ai_pipeline.incident_store import IncidentStore, LifecycleError, STATES, default_db_path
from ai_work.ai_pipeline.runner import process_incident_data


def analyze(store, incident_id, diagnoser="mock", *, lease_seconds=300):
    claim = store.claim_analysis(incident_id, lease_seconds=lease_seconds)
    try:
        result = process_incident_data(claim.incident, diagnoser)
        store.finish_analysis(incident_id, claim.token, result, diagnoser=diagnoser)
    except Exception as exc:
        try:
            store.fail_analysis(incident_id, claim.token, type(exc).__name__)
        except LifecycleError:
            # A timed-out claim may already have been reclaimed by another worker.
            pass
        raise
    return store.get(incident_id)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Inspect and manage the local AutoTops incident store.")
    parser.add_argument("--db", default=str(default_db_path()))
    sub = parser.add_subparsers(dest="command", required=True)
    cmd = sub.add_parser("import", help="Import existing OPEN JSON snapshots; never overwrite evidence.")
    cmd.add_argument("files", nargs="+")
    cmd = sub.add_parser("list", help="List incident summaries (no logs).")
    cmd.add_argument("--state", choices=STATES)
    cmd.add_argument("--limit", type=int, default=100)
    for name in ("show", "history", "analyze", "escalate"):
        cmd = sub.add_parser(name)
        cmd.add_argument("incident_id")
        if name == "analyze":
            cmd.add_argument("--diagnoser", choices=("mock", "ollama"), default="mock")
        if name == "escalate":
            cmd.add_argument("--reason", required=True)
    cmd = sub.add_parser("export-pending")
    cmd.add_argument("--out-dir", default=os.getenv("INCIDENT_DIR", str(Path.home() / "autotops" / "incidents")))
    args = parser.parse_args(argv)
    try:
        store = IncidentStore(args.db)
        if args.command == "import":
            imported, duplicate, failures = 0, 0, []
            for file in args.files:
                try:
                    if store.ingest(IncidentLoader().load(file)):
                        imported += 1
                    else:
                        duplicate += 1
                except (OSError, ValueError, ValidationError) as exc:
                    failures.append({"file": str(file), "error": type(exc).__name__})
            result = {"imported": imported, "duplicates": duplicate, "failures": failures}
            print(json.dumps(result, indent=2))
            return 1 if failures else 0
        if args.command == "list":
            result = store.list(state=args.state, limit=args.limit)
        elif args.command == "show":
            result = store.get(args.incident_id)
        elif args.command == "history":
            result = store.history(args.incident_id)
        elif args.command == "analyze":
            record = analyze(store, args.incident_id, args.diagnoser)
            result = {"incident_id": record["incident_id"], "state": record["state"],
                      "attempts": record["attempts"], "execution_performed": False}
        elif args.command == "escalate":
            store.escalate(args.incident_id, args.reason)
            result = {"incident_id": args.incident_id, "state": "ESCALATED"}
        else:
            result = {"exported": flush_exports(store, args.out_dir),
                      "pending_remains": bool(store.pending_exports(limit=1))}
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0
    except Exception as exc:
        logging.getLogger("autotops.incidents").error("Operation failed (%s)", type(exc).__name__)
        return 1


if __name__ == "__main__":
    sys.exit(main())
