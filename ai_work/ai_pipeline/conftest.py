"""External inference is opt-in for the three original Ollama smoke tests."""
import json
import os
from unittest.mock import Mock

import pytest


@pytest.fixture
def ollama_transport(monkeypatch):
    if os.getenv("AUTOTOPS_TEST_LIVE_OLLAMA") == "1":
        return

    def generate(url, **kwargs):
        assert url == "http://localhost:11434/api/generate"
        data = json.loads(kwargs["json"]["prompt"].splitlines()[-1])
        result = {"incident_id": data["incident"]["incident_id"],
                  "root_cause": "Synthetic observation requires investigation.",
                  "evidence": list(data["evidence_catalog"])[:2], "confidence": 0.6,
                  "recommended_action": "investigate"}
        response = Mock()
        response.json.return_value = {"response": json.dumps(result)}
        return response

    monkeypatch.setattr("ai_work.ai_pipeline.diagnoser.ollama.requests.post", generate)
