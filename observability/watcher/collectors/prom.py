import math
import os

import requests


def query(promql):
    url = os.getenv("PROM_URL", "http://localhost:9090").rstrip("/")
    response = requests.get(f"{url}/api/v1/query", params={"query": promql}, timeout=5)
    response.raise_for_status()
    payload = response.json()
    if payload.get("status") != "success":
        raise ValueError("Prometheus query did not succeed.")
    data = payload["data"]
    if data.get("resultType") != "vector":
        raise ValueError("Prometheus query must return an instant vector.")
    result = data["result"]
    if not result:
        return None
    if len(result) != 1:
        raise ValueError("Expected a single aggregated Prometheus series.")
    value = float(result[0]["value"][1])
    return value if math.isfinite(value) else None
