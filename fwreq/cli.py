import argparse
import sys
from datetime import date
from pathlib import Path

from fwreq.loader import load_directory
from fwreq.policy import check_all, has_errors
from fwreq.render import render_rules


def main(argv: list[str] | None = None) -> int:
    """Entry point: returns the process exit code (0 ok, 1 errors, 2 usage error)."""
    args = _parse_args(argv)
    if not args.directory.is_dir():
        print(f"error: {args.directory} is not a directory", file=sys.stderr)
        return 2

    requests, load_errors = load_directory(args.directory)
    findings = check_all(requests, args.today)
    _report(load_errors, findings, len(requests))
    if load_errors or has_errors(findings):
        return 1

    if args.command == "render":
        rules = render_rules(requests, args.today)
        if args.output:
            args.output.write_text(rules)
        else:
            sys.stdout.write(rules)
    return 0


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="fwreq", description="Validate firewall flow requests and render iptables rules."
    )
    subcommands = parser.add_subparsers(dest="command", required=True)
    for name, help_text in [
        ("validate", "check every request against the security policy"),
        ("render", "check, then write iptables-restore rules"),
    ]:
        sub = subcommands.add_parser(name, help=help_text)
        sub.add_argument("directory", type=Path, help="folder containing the YAML requests")
        sub.add_argument(
            "--today",
            type=date.fromisoformat,
            default=date.today(),
            help="date used for expiry (YYYY-MM-DD)",
        )
        if name == "render":
            sub.add_argument("-o", "--output", type=Path, help="write the rules to this file")
    return parser.parse_args(argv)


def _report(load_errors, findings, request_count: int) -> None:
    """Print every problem and a summary on stderr."""
    for error in load_errors:
        for message in error.messages:
            print(f"ERROR {error.path}: {message}", file=sys.stderr)
    for f in findings:
        print(f"{f.severity.upper()} {f.request_id} {f.field}: {f.message}", file=sys.stderr)

    if request_count == 0 and not load_errors:
        print("No requests found", file=sys.stderr)
        return
    error_count = len(load_errors) + sum(f.severity == "error" for f in findings)
    warning_count = sum(f.severity == "warning" for f in findings)
    print(
        f"{request_count} request(s) checked, {error_count} error(s), {warning_count} warning(s)",
        file=sys.stderr,
    )
