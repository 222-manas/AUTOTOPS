"""Operator-only local kind lab. No ambient context, arbitrary targets or eviction path."""
import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import time
from threading import Event, Thread

import yaml

from ai_work.ai_pipeline.diagnoser.evidence import evidence_catalog
from ai_work.ai_pipeline.incident_store import IncidentStore
from ai_work.ai_pipeline.recovery_probe import PrometheusRecovery
from ai_work.ai_pipeline.topology_store import STALE_SECONDS

ROOT = Path.home() / ".autotops-lab"
HERE = Path(__file__).resolve().parent
NS, SERVICE = "autotops-lab", "fault-api"
PROM = "http://127.0.0.1:19090"
SCENARIOS = {"crash": "CrashLoopBackOff", "oom": "OOMKilled"}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def confirm(action, name):
    phrase = f"{action} {name}"
    require(input(f"Type {phrase} to continue: ") == phrase, "Cancelled")


def run(*args, timeout=90):
    return subprocess.run(args, check=True, capture_output=True, text=True,
                          encoding="utf-8", timeout=timeout).stdout.strip()


def command(name, *args):
    require(re.fullmatch(r"autotops-lab-[0-9a-f]{12}", name), "Invalid lab identity")
    return ["kubectl", "--kubeconfig", str(ROOT / "admin.yaml"), "--context", "kind-" + name,
            "-n", NS, *args]


def node_id(name):
    command(name)  # reject arbitrary cluster names before contacting Docker
    node = name + "-control-plane"
    require(run("kind", "get", "nodes", "--name", name) == node, "Unexpected kind nodes")
    identity = run("docker", "inspect", "--format", "{{.Id}}", node)
    require(re.fullmatch("[0-9a-f]{64}", identity), "Invalid node ID")
    return identity


def digest():
    return hashlib.sha256((ROOT / "admin.yaml").read_bytes()).hexdigest()


def check_identity(state):
    name = state["name"]
    require(node_id(name) == state["node"] and digest() == state["config"],
            "Lab node or kubeconfig changed. Refusing operation.")
    return name


def create():
    require(not (ROOT / "admin.yaml").exists(), "Lab already exists. Clean up first.")
    name = "autotops-lab-" + secrets.token_hex(6)
    confirm("CREATE", name)
    require(name not in run("kind", "get", "clusters").splitlines(), "Cluster already exists")
    print("Creating disposable cluster", name, flush=True)
    run("kind", "create", "cluster", "--name", name, "--kubeconfig", str(ROOT / "admin.yaml"),
        "--wait", "120s", timeout=420)
    state = {"name": name, "node": node_id(name), "config": digest()}
    (ROOT / "identity.json").write_text(json.dumps(state))
    config = yaml.safe_load((ROOT / "admin.yaml").read_text())
    require(config["current-context"] == "kind-" + name and
            re.fullmatch(r"https://127\.0\.0\.1:[0-9]+", config["clusters"][0]["cluster"]["server"]),
            "Expected a fresh local kind API")
    run(*command(name, "create", "namespace", NS))
    for key, file in (("workload", "workload.py"), ("telemetry", "prometheus.yml")):
        run(*command(name, "create", "configmap", key, "--from-file=" + str(HERE / file)))
    run(*command(name, "create", "-f", str(HERE / "resources.yaml")))
    for target in (SERVICE, "prometheus"):
        run(*command(name, "rollout", "status", "deployment/" + target, "--timeout=240s"), timeout=260)
    print("Lab ready", name)


def monitor(name):
    token = run(*command(name, "create", "token", "observer", "--duration=1h"))
    config = yaml.safe_load((ROOT / "admin.yaml").read_text())
    config["users"] = [{"name": "observer", "user": {"token": token}}]
    config["contexts"][0]["context"]["user"] = "observer"
    reader = ROOT / "observer.yaml"
    from ai_work.ai_pipeline.startup import supervise

    # A second monitor must never replace the first one's credentials.
    with reader.open("x") as stream:
        yaml.safe_dump(config, stream)
    forward = None
    stop = Event()
    try:
        forward = subprocess.Popen(command(name, "port-forward", "--address=127.0.0.1",
                                           "deployment/prometheus", "19090:9090"))

        def watch_forward():
            forward.wait()
            stop.set()

        Thread(target=watch_forward, daemon=True).start()
        for _ in range(20):
            require(not stop.wait(.5), "Prometheus forwarding failed")
            conn = http.client.HTTPConnection("127.0.0.1", 19090, timeout=1)
            try:
                conn.request("GET", "/-/ready")
                if conn.getresponse().status == 200:
                    break
            except (OSError, http.client.HTTPException):
                pass
            finally:
                conn.close()
        else:
            raise RuntimeError("Prometheus port-forward timed out")
        os.environ.update(KUBECONFIG=str(reader), INCIDENT_DIR=str(ROOT / name),
                          AUTOTOPS_DB_PATH=str(ROOT / name / "lab.sqlite3"), INTERVAL="3", COOLDOWN="300")
        args = argparse.Namespace(port=18000, context="kind-" + name, namespace=NS,
                                  service=SERVICE, prom_url=PROM)
        supervise(args, stop)
        require(not stop.is_set(), "Prometheus forwarding stopped")
    except KeyboardInterrupt:
        print("Stopping lab monitor")
    finally:
        if forward and forward.poll() is None:
            forward.terminate()
            forward.wait(timeout=20)
        reader.unlink(missing_ok=True)


def snapshot(store, name, after=0):
    with store._connection() as conn:
        row = conn.execute("SELECT * FROM topology_snapshots WHERE namespace=? AND service=?",
                           (NS, SERVICE)).fetchone()
    require(row and row["cluster"] == "kind-" + name and row["outcome"] == "ok"
            and row["observed_at"] > after and 0 <= time.time() - row["observed_at"] < STALE_SECONDS,
            "Need a fresh lab topology. Check monitor and retry.")
    graph = json.loads(row["payload"])
    pods = graph["pods"]
    require(len(pods) == 2 and all(p["health"] == "healthy" and p["metrics"]["scrape_up"] == 1
                                    for p in pods), "Wait for two healthy scraped pods")
    return graph


def inject(name, mode, store, receipt):
    require(not receipt.exists(), "Previous scenario pending. Verify or clean up first.")
    graph = snapshot(store, name)
    target = graph["pods"][int(mode == "oom")]
    print("One lab pod:", target["name"], target["uid"], SCENARIOS[mode])
    confirm(mode.upper(), name)
    require(check_identity(json.loads((ROOT / "identity.json").read_text())) == name, "Lab changed")
    fresh = snapshot(store, name)
    require(fresh["deployment"]["uid"] == graph["deployment"]["uid"]
            and fresh["pods"][int(mode == "oom")]["uid"] == target["uid"], "Target changed. Retry confirmation.")
    pod = json.loads(run(*command(name, "get", "pod", target["name"], "-o", "json")))
    meta = pod["metadata"]
    container = pod["spec"]["containers"][0]
    require(meta["namespace"] == NS and meta["uid"] == target["uid"]
            and meta["labels"].get("autotops-lab") == "isolated" and meta["labels"]["app"] == SERVICE
            and container["name"] == "app" and container["resources"]["limits"]["memory"] == "64Mi"
            and pod["status"]["containerStatuses"][0]["ready"]
            and pod["status"]["containerStatuses"][0]["restartCount"] == target["restarts"],
            "Lab target changed")
    with receipt.open("x") as out:
        json.dump(dict(mode=mode, uid=target["uid"], started=time.time(), restarts=target["restarts"],
                       deployment=graph["deployment"]["uid"]), out)
    run(*command(name, "exec", target["name"], "-c", "app", "--", "python", "-B",
                 "/code/workload.py", mode))
    print("Fault requested. Wait for an incident, then run verify. No eviction requested.")


def diagnosis(store, receipt):
    with store._connection() as conn:
        row = conn.execute("""
            SELECT * FROM incidents WHERE namespace=? AND service=? AND failure_type=?
            AND created_at>=? AND json_extract(payload,'$.evidence.pod_status.uid')=?
            ORDER BY created_at DESC LIMIT 1""",
            (NS, SERVICE, SCENARIOS[receipt["mode"]], receipt["started"], receipt["uid"])).fetchone()
        require(row and row["state"] == "AWAITING_HUMAN_APPROVAL" and store._stored_policy_valid(conn, row),
                "No matching pending, policy-validated analysis. Check detection and worker history.")
        result = json.loads(row["analysis_result"])
    history = store.history(row["incident_id"])
    require(any(h["detail"].get("diagnoser") == "ollama" and h["to_state"] == "AWAITING_HUMAN_APPROVAL"
                for h in history), "Expected Ollama provenance")
    model, proposal = result["diagnosis"], result["proposal"]
    print(row["incident_id"], "model:", model["recommended_action"], "policy:", proposal["action"])
    catalog = evidence_catalog(result["incident"])
    require(any(ref.startswith("/pod_status/containers/") and catalog[ref] == SCENARIOS[receipt["mode"]]
                for ref in model["evidence"]), "Model did not cite the observed failure reason")
    require(proposal["approval_required"] and (proposal["action"] == "investigate" or
            (receipt["mode"] == "crash" and proposal["action"] == "restart")), "Unsafe proposal")
    return row["incident_id"]


def verify(store, name, receipt):
    incident = diagnosis(store, receipt)
    prom = PrometheusRecovery(PROM)
    previous = receipt["started"]
    baseline = None
    last_sample = receipt["started"]
    for i in range(3):
        if i:
            time.sleep(15)
        graph = snapshot(store, name, previous)
        previous = graph["observed_at"]
        pods = graph["pods"]
        require(graph["deployment"]["uid"] == receipt["deployment"] and
                any(p["uid"] == receipt["uid"] and p["restarts"] > receipt["restarts"] for p in pods),
                "No matching container restart")
        current = {p["uid"]: p["restarts"] for p in pods}
        require(baseline is None or baseline == current, "Pod identity or restart count changed")
        baseline = current
        metrics = prom.inspect({"namespace": NS, "service": SERVICE}, pods, receipt["started"], time.time(), require_uid=True)
        require(len(metrics) == len(pods) and all(m["sample_at"] > last_sample for m in metrics),
                "Old or missing samples")
        last_sample = max(m["sample_at"] for m in metrics)
        print("Healthy observation", i + 1, flush=True)
    print(incident, "lab self-recovery confirmed. Incident and approval state unchanged.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["create", "account", "monitor", "crash", "oom", "verify", "cleanup"])
    action = parser.parse_args().action
    require(not os.getenv("DOCKER_HOST") and not os.getenv("DOCKER_CONTEXT"),
            "Use the local Docker Desktop engine without remote overrides")
    endpoint = run("docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}")
    require(endpoint.startswith(("npipe:////./pipe/", "unix:///")), "Local Docker engine required")
    ROOT.mkdir(mode=0o700, exist_ok=True)
    os.environ.update(KUBECONFIG=str(ROOT / "admin.yaml"), KIND_EXPERIMENTAL_PROVIDER="docker")
    if action == "create":
        return create()
    state = json.loads((ROOT / "identity.json").read_text())
    name = check_identity(state)
    if action == "cleanup":
        confirm("DELETE", name)
        require(not (ROOT / "observer.yaml").exists(), "Stop the lab monitor before cleanup")
        check_identity(state)
        run("kind", "delete", "cluster", "--name", name, "--kubeconfig", str(ROOT / "admin.yaml"))
        for file in ("admin.yaml", "observer.yaml", "identity.json"):
            (ROOT / file).unlink(missing_ok=True)
        print("Removed disposable cluster. Retained lab history in", ROOT / name)
    elif action == "account":
        from ai_work.ai_pipeline.manage_api_users import main as accounts
        sys.exit(accounts(["--db", str(ROOT / name / "lab.sqlite3"), "create", "labviewer",
                           "--role", "viewer", "--namespace", NS, "--service", SERVICE]))
    elif action == "monitor":
        monitor(name)
    else:
        store = IncidentStore(ROOT / name / "lab.sqlite3")
        receipt = ROOT / name / "pending.json"
        if action == "verify":
            verify(store, name, json.loads(receipt.read_text()))
            receipt.rename(receipt.with_name(f"verified-{time.time_ns()}.json"))
        else:
            inject(name, action, store, receipt)


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as exc:
        sys.exit(f"{exc.cmd[0]} failed ({exc.returncode}): {exc.stderr.strip()}")
    except (RuntimeError, OSError, ValueError, subprocess.TimeoutExpired) as exc:
        sys.exit(f"Lab stopped: {exc}")
