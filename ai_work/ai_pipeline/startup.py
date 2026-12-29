"""Loopback supervisor. Execution is intentionally a separate operator action."""
import argparse
import http.client
import json
import os
import signal
import socket
import subprocess
import sys
import time
from threading import Event

from .incident_store import IncidentStore, default_db_path

PIPELINE = "ai_work.ai_pipeline."


def commands(args, env):
    env.update(AUTOTOPS_API_ALLOW_LOOPBACK_HTTP="1", AUTOTOPS_API_HOSTS="127.0.0.1,localhost")
    services = {"API": ["uvicorn", PIPELINE + "api:create_app", "--factory", "--host",
                        "127.0.0.1", "--port", str(args.port), "--no-access-log", "--no-proxy-headers"]}
    if args.context is None:
        return services
    from observability.watcher.settings import Settings
    from .topology_store import scoped
    from .topology_probe import TopologyPrometheus
    from .recovery_probe import PrometheusRecovery

    scoped(args.namespace, args.service, args.context)
    TopologyPrometheus(args.prom_url)
    PrometheusRecovery(args.prom_url)
    env.update(AUTOTOPS_WATCH_CONTEXT=args.context, PROM_URL=args.prom_url,
               WATCH_TARGETS=json.dumps([dict(namespace=args.namespace, service=args.service)]))
    Settings.from_env(env)
    common = ["--context", args.context, "--prom-url", args.prom_url]
    services["topology"] = [PIPELINE + "topology_worker", *common, "--namespace", args.namespace,
                            "--service", args.service]
    services["recovery"] = [PIPELINE + "recovery_worker", *common]
    services["analysis"] = [PIPELINE + "analysis_worker", "--diagnoser", "ollama"]
    services["watcher"] = ["observability.watcher.main"]
    return services


def probe(port, path, expected):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
    try:
        conn.request("GET", path)
        response = conn.getresponse()
        return response.status == 200 and json.loads(response.read(4096)) == {"status": expected}
    except (OSError, http.client.HTTPException, ValueError):
        return False
    finally:
        conn.close()


def check_dependencies(args, store):
    import requests
    from .topology_worker import TopologyWorker

    with requests.Session() as session:
        session.trust_env = False
        for label, url in (("Prometheus", args.prom_url.rstrip("/") + "/-/ready"),
                           ("Ollama", "http://localhost:11434/api/tags")):
            try:
                r = session.get(url, timeout=5, allow_redirects=False)
                if r.status_code != 200:
                    raise RuntimeError(f"{label} returned HTTP {r.status_code}")
                if label == "Ollama" and not any(m["name"] == "llama3.2:3b" for m in r.json()["models"]):
                    raise RuntimeError("Ollama needs llama3.2:3b")
            except (requests.RequestException, ValueError, KeyError, TypeError) as exc:
                raise RuntimeError(f"{label} readiness failed") from exc
    result = TopologyWorker(store, args.namespace, args.service, context=args.context,
                            prom_url=args.prom_url).run_once()
    if result != "ok":
        raise RuntimeError(f"Topology {result}. Check context, read permissions and workload scope.")


def supervise(args, stop):
    env = {key: value for key, value in os.environ.items()
           if not key.startswith("UVICORN_") and key != "WEB_CONCURRENCY"}
    services = commands(args, env)
    with socket.socket() as sock:
        try:
            sock.bind(("127.0.0.1", args.port))
        except OSError as exc:
            raise RuntimeError(f"Loopback port {args.port} unavailable") from exc
    store = IncidentStore(default_db_path())
    with store._connection(write=True) as conn:
        if conn.execute("PRAGMA quick_check").fetchone()[0] != "ok":
            raise RuntimeError("SQLite integrity check failed")
    if not store.list_api_users():
        print("No users. Create a scoped account with python -m " + PIPELINE + "manage_api_users create --help")
    if args.context is not None:
        check_dependencies(args, store)

    children = {}

    def check_children():
        for name, child in children.items():
            if child.poll() is not None:
                raise RuntimeError(f"{name} exited with code {child.returncode}")

    try:
        for name, command in services.items():
            if stop.is_set():
                return
            child_env = env.copy()
            if name in ("API", "analysis"):
                for key in ("KUBECONFIG", "AUTOTOPS_WATCH_CONTEXT", "PROM_URL", "WATCH_TARGETS"):
                    child_env.pop(key, None)
            if name == "analysis":
                child_env.update(NO_PROXY="localhost,127.0.0.1", no_proxy="localhost,127.0.0.1")
            children[name] = subprocess.Popen([sys.executable, "-m", *command], env=child_env)
            if name == "API":
                deadline = time.monotonic() + 30
                while not stop.wait(.2):
                    check_children()
                    if probe(args.port, "/health", "ok") and probe(args.port, "/ready", "ready"):
                        break
                    if time.monotonic() >= deadline:
                        raise RuntimeError("API health/readiness timed out")
        if stop.is_set():
            return
        check_children()
        print(f"http://127.0.0.1:{args.port}/dashboard | started {', '.join(children)} | execution disabled",
              flush=True)
        misses = 0
        while not stop.wait(5):
            check_children()
            misses = 0 if probe(args.port, "/ready", "ready") else misses + 1
            if misses >= 3:
                raise RuntimeError("API database readiness failed")
    finally:
        for child in reversed(list(children.values())):
            if child.poll() is None:
                child.terminate()
        for child in children.values():
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--context", help="Enable monitoring using this read-only kubeconfig context")
    parser.add_argument("--namespace", default="default")
    parser.add_argument("--service", default="demo-api")
    parser.add_argument("--prom-url", default="http://127.0.0.1:9090")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("Invalid port")
    stop = Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())
    try:
        supervise(args, stop)
    except Exception as exc:
        detail = str(exc) if isinstance(exc, RuntimeError) else type(exc).__name__ + " (check configuration, dependencies and database access)"
        print("AutoTops stopped: " + detail, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
