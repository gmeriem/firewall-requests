from datetime import date

import pytest

from fwreq.policy import check_all, check_request, has_errors

TODAY = date(2026, 11, 13)


def test_valid_request_has_no_findings(make_request):
    assert check_request(make_request(), TODAY) == []


@pytest.mark.parametrize("field", ["source", "destination"])
def test_any_network_rejected(make_request, field):
    req = make_request(**{field: "0.0.0.0/0"})

    findings = check_request(req, TODAY)

    assert len(findings) == 1
    assert findings[0].field == field
    assert findings[0].severity == "error"


def test_forbidden_port_rejected(make_request):
    findings = check_request(make_request(ports=[23]), TODAY)

    assert len(findings) == 1
    assert findings[0].field == "ports"
    assert "Telnet" in findings[0].message


def test_range_containing_forbidden_port(make_request):
    findings = check_request(make_request(ports=["20-25"]), TODAY)

    assert len(findings) == 2


@pytest.mark.parametrize("ports, expected", [(["1000-1100"], 1), (["1000-1099"], 0)])
def test_port_range_too_wide(make_request, ports, expected):
    findings = check_request(make_request(ports=ports), TODAY)

    assert len(findings) == expected


def test_expires_before_created(make_request):
    req = make_request(created=date(2026, 11, 13), expires=date(2026, 11, 10))

    findings = check_request(req, date(2026, 11, 1))

    assert [f.field for f in findings] == ["expires"]


@pytest.mark.parametrize("expires, expected", [(date(2027, 2, 12), 1), (date(2027, 2, 11), 0)])
def test_lifetime_over_90_days(make_request, expires, expected):
    req = make_request(created=date(2026, 11, 13), expires=expires)

    findings = check_request(req, TODAY)

    assert len(findings) == expected


def test_expired_is_warning(make_request):
    req = make_request(created=date(2026, 11, 1), expires=date(2026, 11, 12))

    findings = check_request(req, TODAY)

    assert len(findings) == 1
    assert findings[0].severity == "warning"
    assert not has_errors(findings)


def test_duplicate_ids(make_request):
    findings = check_all([make_request(), make_request()], TODAY)

    assert len(findings) == 1
    assert findings[0].field == "id"
    assert findings[0].severity == "error"


def test_all_findings_reported(make_request):
    req = make_request(source="0.0.0.0/0", ports=[23])

    findings = check_request(req, TODAY)

    assert len(findings) == 2
    assert has_errors(findings)
