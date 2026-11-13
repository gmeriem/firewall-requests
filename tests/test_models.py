import re

import pytest
from pydantic import ValidationError

from fwreq.models import PortRange


def test_valid_request(make_request):
    req = make_request()
    assert req.ports[0].to_iptables() == "443"


def test_port_range_parsing():
    ports = PortRange.model_validate("8000-8010")
    assert ports.start == 8000
    assert ports.end == 8010
    assert ports.size == 11
    assert ports.to_iptables() == "8000:8010"


@pytest.mark.parametrize("value", [0, 65536, "9000-8000", "abc"])
def test_invalid_ports_rejected(value):
    with pytest.raises(ValidationError):
        PortRange.model_validate(value)


def test_host_bits_rejected_with_hint(make_request):
    with pytest.raises(ValidationError, match=re.escape("10.10.0.0/24")):
        make_request(source="10.10.0.5/24")


def test_single_ip_is_slash_32(make_request):
    req = make_request(destination="10.20.0.10")
    assert str(req.destination) == "10.20.0.10/32"


def test_unknown_field_rejected(make_request):
    with pytest.raises(ValidationError):
        make_request(owner="x")
