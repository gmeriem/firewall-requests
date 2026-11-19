# firewall-requests

**firewall-requests** checks network flow requests written in YAML against a security policy, and turns the safe
ones into iptables rules.

## Why

In many companies, opening a network flow means filing a ticket: a security engineer checks the request by hand,
then types the rule into the firewall. This is slow, error-prone, and inconsistent from one engineer to another.
Over time, rules pile up and nobody remembers why they exist.

**firewall-requests** makes this self-service and safe: teams describe the flow they need in a YAML file, the tool
checks it automatically against a security policy, and every rule carries its request id and expiry date. Expired
requests stop generating rules, so flows close on their own.

## What it does

```
requests/*.yaml ──► load ──► check the format ──► check the security policy ──► iptables rules
                  loader.py      models.py              policy.py                 render.py
```

1. **Load** every request file (`yaml.safe_load`), reporting broken files without stopping.
2. **Check the format** with Pydantic: types, port ranges, networks without host bits, no unknown fields.
3. **Check the security policy**: no open networks, no cleartext protocols, limited port ranges, a 90-day maximum
   lifetime, no duplicate ids.
4. **Generate** an `iptables-restore` file, only if no request has an error.

The same checks run from the **command line**, in the **CI** on every pull request, and behind a small **REST API**.

## Quick start

```bash
pip install -r requirements.txt

python3 -m fwreq validate requests/              # check every request
python3 -m fwreq render requests/ -o rules.v4    # write the iptables rules
```

A dangerous request is refused, with a message that says what to fix, and exit code 1:

```
$ python3 -m fwreq validate demo/
ERROR REQ-0099 source: 0.0.0.0/0 opens everything; use the smallest network needed
ERROR REQ-0099 ports: port 23 (Telnet) is forbidden; use an encrypted protocol (SSH/SFTP)
1 request(s) checked, 2 error(s), 0 warning(s)
```

Exit codes: `0` everything is fine, `1` at least one error, `2` usage error (for example, a missing folder).
Messages go to stderr, rules to stdout, so `render requests/ > rules.v4` only writes the rules.

## Request format

One YAML file per request, in `requests/`:

```yaml
id: REQ-0001                      # REQ- followed by 4 digits, unique
team: dev
description: Web application to PostgreSQL
source: 10.10.0.6                 # an address or a network in CIDR notation (10.10.0.0/24)
destination: 10.20.0.5
protocol: tcp                     # tcp or udp
ports: [5432]                     # single ports or ranges ("8000-8010")
created: 2026-11-16
expires: 2026-12-16               # at most 90 days after created
justification: Needed for data requests
```

## Security policy

| Rule | Severity |
|---|---|
| No `0.0.0.0/0` as source or destination | error |
| No cleartext protocols: Telnet (23), FTP (21), also inside a port range | error |
| A port range covers at most 100 ports | error |
| `expires` comes after `created`, at most 90 days later | error |
| Each `id` is unique | error |
| The request has expired | warning: the request no longer generates a rule |

Every problem of every file is reported at once, so a team can fix everything in one go.

## Generated rules

```
*filter
:INPUT ACCEPT [0:0]
:FORWARD DROP [0:0]
:OUTPUT ACCEPT [0:0]
-A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
-A FORWARD -s 10.10.0.6/32 -d 10.20.0.5/32 -p tcp -m tcp --dport 5432 -m comment --comment "REQ-0001 expires=2026-12-16" -j ACCEPT
COMMIT
```

- **FORWARD chain**: the firewall sits between two network zones and filters the traffic that crosses it.
- **Default DROP**: only the requested flows go through (allowlist).
- **Connection tracking first**: replies of accepted connections go back, and most packets match after one check.
- **Traceability comment**: every rule says which request created it and until when.
- **`iptables-restore` format**: the whole file is applied at once (all or nothing).

## API

The same checks are available through a small FastAPI service:

```bash
docker compose up --build -d      # then open http://127.0.0.1:8000/docs
```

| Endpoint | Description |
|---|---|
| `GET /health` | `{"status": "ok"}`, used by the container healthcheck |
| `POST /validate` | checks one request (JSON) and returns `{"valid", "findings", "rules"}` |

A malformed request (for example `"protocol": "icmp"`) returns **422**; a well-formed but dangerous request (for
example port 23) returns **200** with `"valid": false` and the findings. The image is based on `python:3.10-slim`
and runs as a non-root user.

## Testing and CI

```bash
pip install -r requirements-dev.txt
python3 -m pytest --cov=fwreq      # 45 tests, 97% coverage
bash integration/run.sh             # Docker integration test (needs Docker)
```

The GitHub Actions workflow runs two jobs on every push and pull request:

1. **checks**: `ruff format --check`, `ruff check`, `yamllint`, `pytest` with coverage, and `fwreq validate requests/`.
   A pull request that adds a dangerous request turns red.
2. **integration** (after `checks`): generates the rules, starts three containers (client, firewall, server) on
   two Docker networks, applies the rules in the firewall, and checks that the requested port (443) goes through
   while another port (8080) is blocked.

## Design choices

- **All or nothing**: if one request has an error, no rules are generated, so the firewall never ends up half updated.
- **Fail closed**: unknown fields, ambiguous networks (`10.10.0.5/24`) and unsupported protocols are refused, not guessed.
- **Safe parsing**: `yaml.safe_load` only, so a request file can never run code.
- **Deterministic output**: the same requests always produce the same file, sorted by id and port, which keeps
  reviews readable.
- **Injectable date**: "today" is a parameter, so tests give the same result every day and expired requests are
  handled predictably.

## Limitations

- Personal project, not used in production.
- One kind of request (allow a TCP/UDP flow) and one target (iptables, IPv4 only).
- No authentication on the API.
- Rules are tested in containers only; applying them to a real firewall would need a deployment step.

## Future work

- **Protect the firewall itself**: manage the INPUT chain too (default DROP, SSH only from the admin subnet,
  monitoring), not only the flows that cross the firewall.
- **More request types**: deny rules, ICMP, port forwarding (NAT table), each with its own policy checks and tests.
- **More targets**: nftables and IPv6, by adding renderers next to the iptables one.
- **Deployment (CD)**: after a merge, generate the rules and apply them to the real firewall, with a last validation
  and a drift check (GitOps: the firewall always matches what is in Git).
- **API hardening**: authentication, per-team permissions, audit log.
- **LLM-assisted requests**: let a language model turn a free-text request ("the web server must reach the database")
  into a draft YAML request, using structured outputs constrained to the request schema. The model never writes
  firewall rules: its draft goes through the same format and policy checks, the CI, and a human review in a pull
  request. Prompt injection or misunderstandings are caught by these deterministic guardrails.

## Project layout

```
fwreq/          models.py, loader.py, policy.py, render.py, cli.py, api.py
tests/          unit tests (pytest)
requests/       the flow requests, validated by the CI
integration/    Docker integration test (docker-compose.yml, run.sh)
Dockerfile, docker-compose.yml   the API container
```
