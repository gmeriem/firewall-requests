from datetime import date

from fwreq.models import FirewallRequest, PortRange

HEADER_LINES = [
    "*filter",
    ":INPUT ACCEPT [0:0]",
    ":FORWARD DROP [0:0]",
    ":OUTPUT ACCEPT [0:0]",
    "-A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
]


def render_rules(requests: list[FirewallRequest], today: date) -> str:
    """Build an iptables-restore file from the active (non-expired) requests."""
    lines = list(HEADER_LINES)
    active = [req for req in requests if req.expires >= today]
    for req in sorted(active, key=lambda r: r.id):
        for port_range in sorted(req.ports, key=lambda p: p.start):
            lines.append(_rule(req, port_range))
    lines.append("COMMIT")
    return "\n".join(lines) + "\n"


def _rule(req: FirewallRequest, port_range: PortRange) -> str:
    """One ACCEPT rule in the FORWARD chain, with a traceability comment."""
    return (
        f"-A FORWARD -s {req.source} -d {req.destination} "
        f"-p {req.protocol} -m {req.protocol} --dport {port_range.to_iptables()} "
        f'-m comment --comment "{req.id} expires={req.expires}" -j ACCEPT'
    )
