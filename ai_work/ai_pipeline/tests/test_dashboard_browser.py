"""Exercise the real browser against a local API and synthetic persistent data."""
import os
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest
import requests
from playwright.sync_api import sync_playwright, expect

from ai_work.ai_pipeline.incident_store import IncidentStore
from ai_work.ai_pipeline.tests.test_persistent_approvals import prepare, snapshot
from ai_work.ai_pipeline.tests.test_secure_api import PW, SECRET


@pytest.fixture
def live(tmp_path):
    path = tmp_path / "dashboard.sqlite3"
    store = IncidentStore(path)
    incident = snapshot()
    incident["evidence"]["logs"] = [SECRET, "<img src=x onerror=alert(1)>"]
    prepare(store, incident)
    prepare(store, snapshot("INC-SECOND"))
    prepare(store, snapshot("INC-OTHER", namespace="other"))
    store.ingest(snapshot("INC-DETECTED"))
    for name, role in (("alice", "reviewer"), ("viewer", "viewer"), ("admin", "admin")):
        store.create_api_user(name, PW, role=role, namespace="default", service="demo-api")
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    url = f"http://127.0.0.1:{port}"
    env = {**os.environ, "AUTOTOPS_DB_PATH": str(path), "AUTOTOPS_API_ALLOW_LOOPBACK_HTTP": "1",
           "AUTOTOPS_API_HOSTS": "127.0.0.1"}
    process = subprocess.Popen([sys.executable, "-m", "uvicorn", "ai_work.ai_pipeline.api:create_app",
                                "--factory", "--host", "127.0.0.1", "--port", str(port),
                                "--no-proxy-headers", "--no-access-log"], env=env)
    try:
        for _ in range(100):
            if process.poll() is not None:
                raise RuntimeError("Dashboard server exited")
            try:
                if requests.get(url + "/ready", timeout=0.25).ok:
                    break
            except requests.RequestException:
                pass
            time.sleep(0.1)
        else:
            raise RuntimeError("Dashboard server did not start")
        yield url, store
    finally:
        process.terminate()
        process.wait(timeout=10)


@pytest.fixture
def browser():
    with sync_playwright() as p:
        executable = next((path for name in ("chromium", "google-chrome", "google-chrome-stable")
                           if (path := shutil.which(name))), None)
        browser = p.chromium.launch(executable_path=executable, headless=True)
        yield browser
        browser.close()


def preview(page, name):
    # Only synthetic test data, never a real operator session/database.
    if os.getenv("AUTOTOPS_DASHBOARD_PREVIEW_DIR"):
        target = Path(os.environ["AUTOTOPS_DASHBOARD_PREVIEW_DIR"])
        target.mkdir(parents=True, exist_ok=True)
        page.screenshot(path=str(target / (name + ".png")), animations="disabled", full_page=True)


def sign_in(page, url, username):
    # Avoid continuously compositing the decorative login cube on software-only CI.
    page.emulate_media(reduced_motion="reduce")
    page.goto(url)
    if username == "alice":
        preview(page, "desktop-sign-in")
    page.get_by_label("Username").fill(username)
    page.get_by_label("Password", exact=True).fill(PW)
    # Argon2 login has its own 15s client deadline. Measure rendering after it completes.
    with page.expect_response(url + "/api/v1/auth/login", timeout=15000) as login:
        page.get_by_role("button", name="Sign in").click()
    assert login.value.status == 200
    expect(page.locator("#total-count")).to_have_text("3")
    expect(page.locator("#review-count")).to_have_text("2")
    page.emulate_media(reduced_motion="no-preference")


def test_reviewer_can_review_and_confirm_without_browser_token_storage(live, browser):
    url, store = live
    page = browser.new_page(viewport={"width": 1440, "height": 1000})
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    sign_in(page, url, "alice")
    preview(page, "desktop-dashboard")
    expect(page.locator("#audit-nav")).not_to_be_visible()
    expect(page.get_by_text("INC-OTHER", exact=True)).not_to_be_visible()
    assert page.evaluate("({local:localStorage.length,session:sessionStorage.length,cookies:document.cookie})") == {
        "local": 0, "session": 0, "cookies": ""}
    # Click the actual 3D stage and verify count-to-filter behavior.
    page.locator(".node-review").click()
    expect(page.locator("#state-filter")).to_have_value("AWAITING_HUMAN_APPROVAL")
    page.get_by_role("button", name="View INC-REVIEW", exact=True).click()
    expect(page.get_by_role("heading", name="AI-assisted recommendation", exact=True)).to_be_visible()
    preview(page, "incident-detail")
    assert SECRET not in page.locator("body").inner_text()
    page.get_by_label("Reason for decision").fill("Synthetic complete evidence review")
    page.get_by_role("button", name="Approve", exact=True).click()
    expect(page.get_by_text("Confirm that you reviewed the complete evidence.")).to_be_visible()
    page.get_by_label("I reviewed the complete evidence").check()
    page.get_by_role("button", name="Approve", exact=True).click()
    page.get_by_role("button", name="Cancel", exact=True).click()
    assert store.get("INC-REVIEW")["state"] == "AWAITING_HUMAN_APPROVAL"
    page.get_by_role("button", name="Approve", exact=True).click()
    page.get_by_role("button", name="Confirm approval", exact=True).click()
    expect(page.locator("#detail-content .detail-summary").get_by_text("Approved", exact=True)).to_be_visible()
    assert store.get("INC-REVIEW")["state"] == "APPROVED"
    page.get_by_label("Close incident details").click()
    page.get_by_label("Sign out").click()
    expect(page.get_by_role("heading", name="Sign in")).to_be_visible()
    assert not errors
    page.close()


def test_viewer_mobile_scope_and_revocation(live, browser):
    url, store = live
    page = browser.new_page(viewport={"width": 390, "height": 844}, is_mobile=True, device_scale_factor=1)
    sign_in(page, url, "viewer")
    preview(page, "mobile-dashboard")
    assert page.evaluate("document.documentElement.scrollWidth <= 390 && window.innerWidth <= 390")
    page.get_by_label("Toggle navigation").click()
    expect(page.locator("#sidebar")).to_have_class("sidebar open")
    page.get_by_role("button", name="Incidents", exact=True).click()
    page.get_by_role("button", name="View INC-REVIEW", exact=True).click()
    expect(page.get_by_role("heading", name="AI-assisted recommendation", exact=True)).to_be_visible()
    expect(page.get_by_role("button", name="Approve", exact=True)).not_to_be_visible()
    expect(page.get_by_text("Administrator safety stop")).not_to_be_visible()
    page.get_by_label("Close incident details").click()
    store.disable_api_user("viewer")
    page.locator("#refresh").click()
    expect(page.get_by_role("heading", name="Sign in")).to_be_visible()
    assert "INC-REVIEW" not in page.locator("body").inner_text()
    page.close()


def test_admin_audit_and_safety_stop(live, browser):
    url, store = live
    page = browser.new_page(viewport={"width": 1440, "height": 900})
    sign_in(page, url, "admin")
    page.get_by_role("button", name="Audit history", exact=True).click()
    expect(page.locator("#audit-rows")).to_contain_text("Login")
    page.get_by_role("button", name="Incidents", exact=True).click()
    page.get_by_role("button", name="View INC-REVIEW", exact=True).click()
    expect(page.get_by_text("Administrator safety stop")).to_be_visible()
    expect(page.get_by_role("button", name="Approve", exact=True)).not_to_be_visible()
    page.get_by_role("button", name="Load scoped audit history").click()
    expect(page.get_by_role("heading", name="Review attempts")).to_be_visible()
    page.get_by_label("Reason for decision").fill("Synthetic escalation test")
    page.get_by_role("button", name="Escalate / safety stop").click()
    page.get_by_role("button", name="Confirm escalation").click()
    expect(page.locator("#detail-content .detail-summary").get_by_text("Escalated", exact=True)).to_be_visible()
    assert store.get("INC-REVIEW")["state"] == "ESCALATED"
    page.close()


def test_interactive_topology_refresh_incident_overlay_and_stale_status(live, browser):
    from ai_work.ai_pipeline.tests.test_topology import synthetic_topology

    url, store = live
    page = browser.new_page(viewport={"width":1440,"height":1000})
    errors=[]
    page.on("pageerror",lambda error: errors.append(str(error)))
    sign_in(page,url,"viewer")
    page.get_by_role("button",name="Cluster topology",exact=True).click()
    expect(page.locator("#topology-status")).to_have_text("Collector not configured")
    assert not page.locator("#topology-workspace").is_visible()
    at=time.time()
    store.publish_topology("default","demo-api","kind-autotops",at,snapshot=synthetic_topology(at))
    page.locator("#refresh").click()
    expect(page.locator("#topology-status")).to_have_text("Live snapshot")
    expect(page.locator("#topo-pods")).to_have_text("3")
    expect(page.locator("#topo-ready")).to_have_text("2")
    expect(page.locator("#topo-inspection")).to_contain_text("Service")
    preview(page,"live-3d-topology")
    # The projection responds to camera controls; not a decorative static picture.
    canvas=page.locator("#topology-canvas")
    before=canvas.evaluate("(c)=>c.toDataURL()")
    page.get_by_role("button",name="Rotate right").click()
    assert canvas.evaluate("(c)=>c.toDataURL()")!=before
    page.get_by_role("button",name="Zoom in").click()
    page.get_by_role("button",name="Reset",exact=True).click()
    page.get_by_label("Select a resource").select_option("pod:uid-review")
    expect(page.locator("#topo-inspection")).to_contain_text("Failed")
    expect(page.locator("#topo-inspection")).to_contain_text("CPU usage")
    expect(page.locator("#topo-inspection")).to_contain_text("0.12 cores")
    expect(page.locator("#topo-inspection")).to_contain_text("CrashLoopBackOff")
    preview(page,"topology-pod-inspector")
    page.locator("#topo-inspection").get_by_role("button",name="INC-REVIEW",exact=False).click()
    expect(page.get_by_role("heading",name="AI-assisted recommendation",exact=True)).to_be_visible()
    page.get_by_label("Close incident details").click()
    store.publish_topology("default","demo-api","kind-autotops",time.time(),failure="collection_timeout")
    page.locator("#refresh").click()
    expect(page.locator("#topology-status")).to_have_text("Stale snapshot")
    expect(page.locator("#topo-ready")).to_have_text("Unknown")
    expect(page.locator("#topo-inspection")).not_to_contain_text("0.12 cores")
    expect(page.locator("#topo-inspection")).not_to_contain_text("INC-REVIEW")
    expect(page.locator("#topo-unmatched")).to_contain_text("INC-REVIEW")
    page.get_by_label("Sign out").click()
    expect(page.get_by_role("heading",name="Sign in")).to_be_visible()
    assert "worker-a" not in page.locator("body").inner_text()
    assert not errors
    page.close()


def test_mobile_topology_controls_and_no_horizontal_overflow(live, browser):
    from ai_work.ai_pipeline.tests.test_topology import synthetic_topology

    url,store=live
    at=time.time()
    store.publish_topology("default","demo-api","kind-autotops",at,snapshot=synthetic_topology(at))
    page=browser.new_page(viewport={"width":390,"height":844},is_mobile=True,device_scale_factor=1,has_touch=True)
    sign_in(page,url,"viewer")
    page.get_by_label("Toggle navigation").click()
    page.get_by_role("button",name="Cluster topology",exact=True).click()
    expect(page.locator("#topology-status")).to_have_text("Live snapshot")
    assert page.evaluate("document.documentElement.scrollWidth <= 390 && window.innerWidth <= 390")
    page.get_by_role("button",name="Zoom in").click()
    page.get_by_label("Select a resource").select_option("pod:uid-good")
    expect(page.locator("#topo-inspection")).to_contain_text("Healthy")
    preview(page,"mobile-topology")
    page.close()
