from datetime import date

import pytest
from fastapi.testclient import TestClient

from fwreq.api import app, get_today

VALID = {
    "id": "REQ-0001",
    "team": "payments",
    "description": "Payment API reaches the transactions database",
    "source": "10.10.0.0/24",
    "destination": "10.20.0.10",
    "protocol": "tcp",
    "ports": [443],
    "created": "2026-11-13",
    "expires": "2026-12-13",
    "justification": "Needed for the new payment flow",
}


@pytest.fixture
def client():
    app.dependency_overrides[get_today] = lambda: date(2026, 11, 13)
    yield TestClient(app)
    app.dependency_overrides.clear()


def test_health(client):
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_valid_request_returns_rules(client):
    response = client.post("/validate", json=VALID)

    body = response.json()
    assert response.status_code == 200
    assert body["valid"] is True
    assert body["findings"] == []
    assert "--dport 443" in body["rules"]


def test_policy_error_returns_findings(client):
    response = client.post("/validate", json={**VALID, "ports": [23]})

    body = response.json()
    assert response.status_code == 200
    assert body["valid"] is False
    assert body["rules"] is None
    assert "Telnet" in body["findings"][0]["message"]


def test_malformed_request_returns_422(client):
    response = client.post("/validate", json={**VALID, "protocol": "icmp"})

    assert response.status_code == 422
