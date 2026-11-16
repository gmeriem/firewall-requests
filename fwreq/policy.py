from collections import Counter
from dataclasses import dataclass
from datetime import date
from typing import Literal

from fwreq.models import FirewallRequest

FORBIDDEN_PORTS = {21: "FTP", 23: "Telnet"}
MAX_PORT_RANGE = 100
MAX_LIFETIME_DAYS = 90


@dataclass(frozen=True)
class Finding:
    request_id: str
    field: str
    message: str
    severity: Literal["error", "warning"] = "error"


def check_request(req: FirewallRequest, today: date) -> list[Finding]:
    """Apply every policy rule to one request."""
    return _check_networks(req) + _check_ports(req) + _check_dates(req, today)


def _check_networks(req: FirewallRequest) -> list[Finding]:
    findings = []
    for field in ("source", "destination"):
        network = getattr(req, field)
        if network.prefixlen == 0:
            findings.append(
                Finding(
                    req.id, field, f"{network} opens everything; use the smallest network needed"
                )
            )
    return findings


def _check_ports(req: FirewallRequest) -> list[Finding]:
    findings = []
    for port_range in req.ports:
        for port, name in FORBIDDEN_PORTS.items():
            if port_range.start <= port <= port_range.end:
                findings.append(
                    Finding(
                        req.id,
                        "ports",
                        f"port {port} ({name}) is forbidden; use an encrypted protocol (SSH/SFTP)",
                    )
                )
        if port_range.size > MAX_PORT_RANGE:
            findings.append(
                Finding(
                    req.id,
                    "ports",
                    f"range {port_range.to_iptables()} has {port_range.size} ports;"
                    f"the maximum is {MAX_PORT_RANGE}",
                )
            )
    return findings


def _check_dates(req: FirewallRequest, today: date) -> list[Finding]:
    findings = []
    lifetime = (req.expires - req.created).days
    if req.expires < req.created:
        findings.append(Finding(req.id, "expires", "expires before it is created; check the dates"))
    elif lifetime > MAX_LIFETIME_DAYS:
        findings.append(
            Finding(
                req.id, "expires", f"valid for {lifetime} days; the maximum is {MAX_LIFETIME_DAYS}"
            )
        )
    if req.expires < today:
        findings.append(
            Finding(
                req.id,
                "expires",
                f"expired on {req.expires}; its rule will no longer be generated",
                severity="warning",
            )
        )
    return findings


def check_all(requests: list[FirewallRequest], today: date) -> list[Finding]:
    """Check every request, plus rules that need all of them (duplicate ids)."""
    findings = []
    for req in requests:
        findings += check_request(req, today)
    counts = Counter(req.id for req in requests)
    for request_id, count in counts.items():
        if count > 1:
            findings.append(
                Finding(request_id, "id", f"id used by {count} requests; ids must be unique")
            )
    return findings


def has_errors(findings: list[Finding]) -> bool:
    return any(f.severity == "error" for f in findings)
