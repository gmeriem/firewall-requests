#!/usr/bin/env bash
# Integration test: apply the generated rules in a routing firewall container and check
# that the allowed port goes through while another port is blocked.
set -euo pipefail

cd "$(dirname "$0")/.."                      # run from the repository root
TODAY=2026-11-17                             # fixed date: the test never expires
COMPOSE="docker compose -f integration/docker-compose.yml"
RULES="$(mktemp)"

cleanup() {
  $COMPOSE down --remove-orphans >/dev/null 2>&1 || true
  rm -f "$RULES"
}
trap cleanup EXIT

reachable() {   # reachable PORT -> exit code 0 if the client can open a TCP connection
  $COMPOSE exec -T client nc -z -w 3 10.20.0.10 "$1" >/dev/null 2>&1
}

expect() {      # expect open|blocked PORT
  if reachable "$2"; then actual=open; else actual=blocked; fi
  if [ "$actual" = "$1" ]; then
    echo "PASS  port $2 is $actual"
  else
    echo "FAIL  port $2 is $actual, expected $1"
    failures=$((failures + 1))
  fi
}

python3 -m fwreq render integration/requests --today "$TODAY" -o "$RULES"
$COMPOSE up -d --wait --quiet-pull

failures=0
echo "--- before the rules: the firewall forwards everything (baseline)"
expect open 443
expect open 8080

echo "--- after applying the generated rules (only the requested flow may pass)"
$COMPOSE exec -T firewall iptables-restore < "$RULES"
expect open 443
expect blocked 8080

if [ "$failures" -eq 0 ]; then echo "Integration test passed"; else echo "Integration test FAILED"; fi
exit "$failures"
