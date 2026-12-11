from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from api.main import app


client = TestClient(app)


def test_health_endpoint() -> None:
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_alert_endpoint_mock_enrichment(monkeypatch) -> None:
    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
    monkeypatch.delenv("ABUSEIPDB_API_KEY", raising=False)
    monkeypatch.setenv("SIMULATION_MODE", "true")

    response = client.post(
        "/alerts",
        json={
            "alert_type": "suspicious IP",
            "source": {"ip": "198.51.100.10"},
            "destination_port": 3389,
            "features": {"Duration": 2.0, "Destination Port": 3389},
        },
    )

    assert response.status_code == 200
    body = response.json()
    assert body["alert_type"] == "suspicious ip"
    assert 0 <= body["risk"] <= 100
    assert body["enrichment"]["ip"]["geoip"]["source"] == "mock"
    assert body["enrichment"]["file_hash"]["status"] == "skipped"
    assert "selected_playbooks" in body["playbooks"]
    assert body["model_label"] == body["label"]
    assert body["model_risk"] == body["risk"]
    assert body["escalation_reason"] is None


@pytest.mark.parametrize(
    ("abuse_confidence", "malicious_count", "model_risk", "expected_risk", "reason"),
    [
        (80, 0, 40, 70, "AbuseIPDB"),
        (0, 1, 85, 85, "VirusTotal"),
    ],
)
def test_alert_reputation_escalation(
    monkeypatch,
    abuse_confidence: int,
    malicious_count: int,
    model_risk: float,
    expected_risk: float,
    reason: str,
) -> None:
    enrichment = {
        "ip": {"abuseipdb": {"abuse_confidence": abuse_confidence}},
        "file_hash": {"malicious": malicious_count},
    }
    playbook_call = {}

    async def fake_enrich(alert):
        return enrichment

    async def fake_execute_playbooks(**kwargs):
        playbook_call.update(kwargs)
        return {"selected_playbooks": [], "actions": []}

    monkeypatch.setattr("api.main.enrich_alert", fake_enrich)
    monkeypatch.setattr(
        "api.main.score",
        lambda alert: {
            "risk": model_risk,
            "label": "benign",
            "probability": 0.4,
            "top_features": [],
            "model": "xgboost",
        },
    )
    monkeypatch.setattr("api.main.execute_playbooks", fake_execute_playbooks)

    response = client.post(
        "/alerts",
        json={"alert_type": "suspicious ip", "source": {"ip": "198.51.100.10"}},
    )

    assert response.status_code == 200
    body = response.json()
    assert body["label"] == "malicious"
    assert body["risk"] == expected_risk
    assert body["model_label"] == "benign"
    assert body["model_risk"] == model_risk
    assert reason in body["escalation_reason"]
    assert playbook_call["label"] == "malicious"
    assert playbook_call["risk"] == expected_risk


def test_alert_below_reputation_threshold_is_not_escalated(monkeypatch) -> None:
    enrichment = {
        "ip": {"abuseipdb": {"abuse_confidence": 79}},
        "file_hash": {"malicious": 0},
    }
    playbook_call = {}

    async def fake_enrich(alert):
        return enrichment

    async def fake_execute_playbooks(**kwargs):
        playbook_call.update(kwargs)
        return {"selected_playbooks": [], "actions": []}

    monkeypatch.setattr("api.main.enrich_alert", fake_enrich)
    monkeypatch.setattr(
        "api.main.score",
        lambda alert: {
            "risk": 40,
            "label": "benign",
            "probability": 0.4,
            "top_features": [],
            "model": "xgboost",
        },
    )
    monkeypatch.setattr("api.main.execute_playbooks", fake_execute_playbooks)

    response = client.post(
        "/alerts",
        json={"alert_type": "suspicious ip", "source": {"ip": "198.51.100.10"}},
    )

    assert response.status_code == 200
    body = response.json()
    assert body["label"] == "benign"
    assert body["risk"] == 40
    assert body["model_label"] == "benign"
    assert body["model_risk"] == 40
    assert body["escalation_reason"] is None
    assert playbook_call["label"] == "benign"
    assert playbook_call["risk"] == 40


def test_alert_missing_model_returns_service_unavailable(monkeypatch) -> None:
    async def fake_enrich(alert):
        return {"ip": {"status": "skipped"}, "file_hash": {"status": "skipped"}}

    def missing_model(alert):
        raise FileNotFoundError("model missing")

    monkeypatch.setattr("api.main.enrich_alert", fake_enrich)
    monkeypatch.setattr("api.main.score", missing_model)
    response = client.post("/alerts", json={"alert_type": "suspicious ip"})

    assert response.status_code == 503
    assert response.json()["detail"] == "model missing"


def test_alert_scoring_value_error_returns_unprocessable(monkeypatch) -> None:
    async def fake_enrich(alert):
        return {"ip": {"status": "skipped"}, "file_hash": {"status": "skipped"}}

    def invalid_alert(alert):
        raise ValueError("invalid feature values")

    monkeypatch.setattr("api.main.enrich_alert", fake_enrich)
    monkeypatch.setattr("api.main.score", invalid_alert)
    response = client.post("/alerts", json={"alert_type": "suspicious ip"})

    assert response.status_code == 422
    assert "invalid feature values" in response.json()["detail"]
