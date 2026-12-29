"""Trusted local account provisioning: no default credentials or HTTP registration."""
import argparse
import getpass
import json
import logging
import sys
import warnings

from .api_store import ROLES, PASSWORD_MAX, ApiProblem
from .incident_store import IncidentStore, default_db_path


def _password(stdin):
    if stdin:
        return sys.stdin.readline(PASSWORD_MAX + 2).rstrip("\r\n")
    if not sys.stdin.isatty():
        raise ValueError("Use a private hidden prompt or explicit private stdin.")
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        first = getpass.getpass("Password: ")
        second = getpass.getpass("Confirm password: ")
    if first != second:
        raise ValueError("Passwords did not match.")
    return first


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", default=str(default_db_path()))
    sub = parser.add_subparsers(dest="command", required=True)
    create = sub.add_parser("create")
    create.add_argument("username")
    create.add_argument("--role", required=True, choices=ROLES)
    create.add_argument("--namespace", required=True)
    create.add_argument("--service", required=True)
    create.add_argument("--password-stdin", action="store_true", help="Read from private stdin, never from arguments.")
    disable = sub.add_parser("disable")
    disable.add_argument("username")
    sub.add_parser("list")
    audit = sub.add_parser("audit")
    audit.add_argument("--limit", type=int, default=100)
    args = parser.parse_args(argv)
    try:
        store = IncidentStore(args.db)
        if args.command == "create":
            result = store.create_api_user(args.username, _password(args.password_stdin),
                                           role=args.role, namespace=args.namespace, service=args.service)
        elif args.command == "disable":
            store.disable_api_user(args.username)
            result = {"username": args.username, "disabled": True}
        elif args.command == "list":
            result = store.list_api_users()
        else:
            result = store.local_api_audit(limit=args.limit)
        print(json.dumps(result, indent=2))
        return 0
    except Exception as exc:
        logging.error("API user operation failed (%s)", exc.code if isinstance(exc, ApiProblem) else type(exc).__name__)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
