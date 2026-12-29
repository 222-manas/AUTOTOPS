"""Supervisor contract and real loopback startup with an isolated database."""
import socket
import time
from threading import Event
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest
import requests

from ai_work.ai_pipeline import startup
from observability.watcher.collectors import k8s
from observability.watcher.settings import Settings, Target


def options(context=None):
    return SimpleNamespace(context=context, namespace="testing", service="my-app",
                           prom_url="http://127.0.0.1:9090", port=8000)


def test_explicit_scope_and_no_executor(monkeypatch):
    env = {"WATCH_TARGETS": "invalid"}
    assert list(startup.commands(options(), env)) == ["API"]
    services = startup.commands(options("read-only"), env)
    assert set(services) == {"API", "watcher", "recovery", "analysis", "topology"}
    assert Settings.from_env(env).targets == (Target("testing", "my-app"),)
    for key in ("topology", "recovery"):
        assert env["AUTOTOPS_WATCH_CONTEXT"] in services[key]
        assert env["PROM_URL"] in services[key]
    monkeypatch.setenv("AUTOTOPS_WATCH_CONTEXT", "read-only")
    with patch("ai_work.ai_pipeline.recovery_probe.KubernetesRecovery.connect") as connect:
        assert k8s.get_api.__wrapped__() is connect.return_value.core
        connect.assert_called_once_with(context="read-only")
    with pytest.raises(ValueError):
        startup.commands(options(""), {})


def test_dependency_outage_prevents_worker_start(tmp_path, monkeypatch):
    monkeypatch.setenv("AUTOTOPS_DB_PATH", str(tmp_path / "db.sqlite3"))
    with patch("requests.Session.get", side_effect=requests.Timeout), patch("subprocess.Popen") as spawn:
        with pytest.raises(RuntimeError, match="Prometheus readiness"):
            startup.supervise(options("read-only"), Event())
        spawn.assert_not_called()


def test_api_exit_stops_launch(tmp_path, monkeypatch):
    monkeypatch.setenv("AUTOTOPS_DB_PATH", str(tmp_path / "db.sqlite3"))
    child = Mock()
    child.poll.return_value = child.returncode = 1
    with patch("subprocess.Popen", return_value=child):
        with pytest.raises(RuntimeError, match="API exited"):
            startup.supervise(options(), Event())
    child.wait.assert_called_once()


def test_supervised_dashboard_restart(tmp_path, monkeypatch):
    monkeypatch.setenv("AUTOTOPS_DB_PATH", str(tmp_path / "db.sqlite3"))
    args = options()
    for _ in range(2):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            args.port = sock.getsockname()[1]
        stop = Event()
        with ThreadPoolExecutor(1) as pool:
            task = pool.submit(startup.supervise, args, stop)
            try:
                deadline = time.monotonic() + 20
                while not startup.probe(args.port, "/ready", "ready"):
                    if task.done():
                        task.result()
                    assert time.monotonic() < deadline
                    time.sleep(.1)
                with requests.Session() as session:
                    session.trust_env = False
                    base = f"http://127.0.0.1:{args.port}"
                    assert session.get(base + "/dashboard", timeout=3).status_code == 200
                    assert session.get(base + "/api/v1/topology", timeout=3).status_code == 401
            finally:
                stop.set()
                task.result(timeout=12)
        assert not startup.probe(args.port, "/health", "ok")


def test_monitoring_preflight_and_cleanup_after_worker_failure(tmp_path, monkeypatch):
    monkeypatch.setenv("AUTOTOPS_DB_PATH", str(tmp_path / "db.sqlite3"))
    monkeypatch.setenv("KUBECONFIG", "read-only-config")
    monkeypatch.setenv("UVICORN_RELOAD", "true")
    children = [Mock() for _ in range(5)]
    for child in children:
        child.poll.return_value = None
    children[-1].poll.return_value = children[-1].returncode = 1
    reply = Mock(status_code=200)
    reply.json.return_value = {"models": [{"name": "llama3.2:3b"}]}
    with (patch("requests.Session.get", return_value=reply),
          patch("ai_work.ai_pipeline.topology_worker.TopologyWorker.run_once", return_value="ok"),
          patch("subprocess.Popen", side_effect=children) as spawn,
          patch.object(startup, "probe", return_value=True)):
        with pytest.raises(RuntimeError, match="watcher exited"):
            startup.supervise(options("read-only"), Event())
    assert spawn.call_count == 5
    api_env = spawn.call_args_list[0].kwargs["env"]
    assert "KUBECONFIG" not in api_env and "UVICORN_RELOAD" not in api_env
    assert spawn.call_args_list[-1].kwargs["env"]["KUBECONFIG"] == "read-only-config"
    for child in children[:-1]:
        child.terminate.assert_called_once()
        child.wait.assert_called_once()
