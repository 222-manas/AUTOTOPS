"""Same-origin dashboard assets and workload-scoped metrics."""
from ai_work.ai_pipeline.tests.test_secure_api import api, seed, auth


def test_static_shell_has_strict_same_origin_policy(api):
    _, _, client, _, _ = api
    for path in ("/", "/dashboard"):
        response = client.get(path)
        assert response.status_code == 200
        assert "AutoTops" in response.text
        assert "script-src 'self'" in response.headers["content-security-policy"]
        assert "'unsafe-inline'" not in response.headers["content-security-policy"]
        assert response.headers["cache-control"] == "no-store"
        assert response.headers["x-frame-options"] == "DENY"
    for asset in ("styles.css", "app.js", "api-client.js"):
        response = client.get("/dashboard/assets/" + asset)
        assert response.status_code == 200
        assert response.headers["x-content-type-options"] == "nosniff"
    assert client.get("/dashboard/assets/api.py").status_code == 404
    assert client.get("/dashboard/assets/%2e%2e%2fapi.py").status_code == 404
    assert client.get("/health").headers["content-security-policy"] == "default-src 'none'; frame-ancestors 'none'"


def test_overview_is_authenticated_and_exactly_scoped(api):
    _, _, client, tokens, _ = api
    assert client.get("/api/v1/overview").status_code == 401
    expected = {"total": 2, "state_counts": {"AWAITING_HUMAN_APPROVAL": 2},
                "severity_counts": {"HIGH": 2}, "active_holds": 0}
    for name in ("viewer", "alice", "admin"):
        result = client.get("/api/v1/overview", headers=auth(tokens[name]))
        assert result.status_code == 200 and result.json() == expected
    for name in ("other", "different"):
        result = client.get("/api/v1/overview", headers=auth(tokens[name]))
        assert result.status_code == 200 and result.json()["total"] == 1


def test_aggregate_hold_released_only_after_verified_recovery(api):
    from ai_work.ai_pipeline.tests.test_controlled_execution import prepare, fake_cluster, run, ID
    from ai_work.ai_pipeline.tests.test_recovery_monitoring import complete

    store, clock, client, tokens, _ = api
    digest = prepare(store)
    assert run(store, digest, fake_cluster(), True)["status"] == "SUBMITTED"
    result = client.get("/api/v1/overview", headers=auth(tokens["viewer"])).json()
    assert result["total"] == 3 and result["active_holds"] == 1
    assert result["state_counts"]["EXECUTION_SUBMITTED"] == 1
    assert client.get("/api/v1/overview", headers=auth(tokens["other"])).json()["active_holds"] == 0
    complete(store, clock)
    result = client.get("/api/v1/overview", headers=auth(tokens["viewer"])).json()
    assert result["state_counts"]["RESOLVED"] == 1 and result["active_holds"] == 0
