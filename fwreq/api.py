from dataclasses import asdict
from datetime import date
from typing import Annotated

from fastapi import Depends, FastAPI

from fwreq.models import FirewallRequest
from fwreq.policy import check_request, has_errors
from fwreq.render import render_rules

app = FastAPI(
    title="firewall-requests",
    description="Validate firewall flow requests and render iptables rules.",
)


def get_today() -> date:
    """The current date; replaced by a fixed date in the tests."""
    return date.today()


@app.get("/health")
def health() -> dict:
    return {
        "status": "ok",
    }


@app.post("/validate")
def validate(request: FirewallRequest, today: Annotated[date, Depends(get_today)]) -> dict:
    findings = check_request(request, today)
    valid = not has_errors(findings)
    return {
        "valid": valid,
        "findings": [asdict(f) for f in findings],
        "rules": render_rules([request], today) if valid else None,
    }
