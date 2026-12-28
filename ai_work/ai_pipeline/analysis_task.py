"""Isolated, deadline-bounded analysis subprocess; never opens the incident DB."""
import argparse
import json
import sys

from ai_work.ai_pipeline.runner import process_incident_data


def main():
    parser = argparse.ArgumentParser(description="Internal worker analysis task (JSON over stdin/stdout).")
    parser.add_argument("diagnoser", choices=("mock", "ollama"))
    args = parser.parse_args()
    try:
        result = process_incident_data(json.load(sys.stdin), args.diagnoser)
        json.dump(result, sys.stdout, allow_nan=False)
        return 0
    except Exception as exc:
        # Never expose model output, application logs or error bodies to worker logs.
        print(type(exc).__name__, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
