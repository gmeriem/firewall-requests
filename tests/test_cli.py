from datetime import date

from fwreq.cli import main
from fwreq.render import render_rules

VALID = """\
id: REQ-0001
team: payments
description: Payment API reaches the transactions database
source: 10.10.0.0/24
destination: 10.20.0.10
protocol: tcp
ports: [443]
created: 2026-11-13
expires: 2026-12-13
justification: Needed for the new payment flow
"""
TODAY = ["--today", "2026-11-13"]


def write(directory, name, content):
    (directory / name).write_text(content)


def test_validate_ok(tmp_path, capsys):
    write(tmp_path, "REQ-0001.yaml", VALID)

    code = main(["validate", str(tmp_path), *TODAY])

    assert code == 0
    assert "1 request(s) checked, 0 error(s), 0 warning(s)" in capsys.readouterr().err


def test_validate_policy_error(tmp_path, capsys):
    write(tmp_path, "REQ-0001.yaml", VALID.replace("[443]", "[23]"))

    code = main(["validate", str(tmp_path), *TODAY])

    assert code == 1
    assert "ERROR REQ-0001 ports:" in capsys.readouterr().err


def test_validate_warning_only(tmp_path, capsys):
    write(tmp_path, "REQ-0001.yaml", VALID)

    code = main(["validate", str(tmp_path), "--today", "2026-12-20"])

    assert code == 0
    assert "WARNING REQ-0001 expires:" in capsys.readouterr().err


def test_validate_load_error(tmp_path, capsys):
    write(tmp_path, "broken.yaml", "id: [unclosed")

    code = main(["validate", str(tmp_path), *TODAY])

    assert code == 1
    assert "broken.yaml" in capsys.readouterr().err


def test_validate_empty_dir(tmp_path, capsys):
    code = main(["validate", str(tmp_path), *TODAY])

    assert code == 0
    assert "No requests found" in capsys.readouterr().err


def test_validate_missing_dir(tmp_path, capsys):
    code = main(["validate", str(tmp_path / "nope"), *TODAY])

    assert code == 2


def test_render_refuses_on_error(tmp_path, capsys):
    write(tmp_path, "REQ-0001.yaml", VALID.replace("[443]", "[23]"))

    code = main(["render", str(tmp_path), *TODAY])

    assert code == 1
    assert capsys.readouterr().out == ""


def test_render_writes_file(tmp_path, make_request):
    requests_dir = tmp_path / "requests"
    requests_dir.mkdir()
    write(requests_dir, "REQ-0001.yaml", VALID)
    output = tmp_path / "rules.v4"

    code = main(["render", str(requests_dir), "-o", str(output), *TODAY])

    assert code == 0
    assert output.read_text() == render_rules([make_request()], date(2026, 11, 13))
