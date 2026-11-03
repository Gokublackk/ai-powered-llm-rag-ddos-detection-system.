from pathlib import Path
from unittest.mock import Mock

import requests
from streamlit.testing.v1 import AppTest


def test_cloud_lab_renders_and_keeps_cursor_on_successful_pushes(monkeypatch):
    health_response = Mock()
    health_response.raise_for_status.return_value = None
    health_response.json.return_value = {"llm_adapter": "retrieval", "index_size": 120}
    flow_response = Mock()
    flow_response.raise_for_status.return_value = None
    flow_response.json.return_value = {
        "verdict": "ATTACK",
        "attack_type": "DDoS",
        "confidence": 0.9,
    }
    post = Mock(
        side_effect=[flow_response, requests.ConnectionError("simulated failure")]
    )
    monkeypatch.setattr(requests, "get", Mock(return_value=health_response))
    monkeypatch.setattr(requests, "post", post)

    app_path = Path(__file__).resolve().parents[2] / "cloud_lab" / "app.py"
    app = AppTest.from_file(str(app_path)).run(timeout=120)

    assert not app.exception
    assert app.title[0].value == "Nimbus Cloud Lab"

    app.slider[0].set_value(2)
    app.button[0].click().run(timeout=120)

    assert not app.exception
    assert app.session_state["cursor"] == 1
    assert app.session_state["total_pushed"] == 1
    assert len(app.session_state["last"]) == 1
    assert post.call_count == 2
