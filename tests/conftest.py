from datetime import date

import pytest

from fwreq.models import FirewallRequest


@pytest.fixture
def make_request():
    """Return a factory that builds a valid request, with optional overrides."""

    def _make(**overrides):
        data = {
            "id": "REQ-0001",
            "team": "payments",
            "description": "Payment API reaches the transactions database",
            "source": "10.10.0.0/24",
            "destination": "10.20.0.10/32",
            "protocol": "tcp",
            "ports": [443],
            "created": date(2026, 11, 13),
            "expires": date(2026, 12, 13),
            "justification": "Needed for the new payment flow",
        }
        data.update(overrides)
        return FirewallRequest(**data)

    return _make
