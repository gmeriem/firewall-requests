from datetime import date

from fwreq.render import render_rules

TODAY = date(2026, 11, 13)

HEADER = """\
*filter
:INPUT ACCEPT [0:0]
:FORWARD DROP [0:0]
:OUTPUT ACCEPT [0:0]
-A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
"""
FOOTER = "COMMIT\n"


def test_render_single_request(make_request):
    rules = render_rules([make_request()], TODAY)

    assert rules == (
        HEADER + "-A FORWARD -s 10.10.0.0/24 -d 10.20.0.10/32 -p tcp -m tcp --dport 443 "
        '-m comment --comment "REQ-0001 expires=2026-12-13" -j ACCEPT\n' + FOOTER
    )


def test_render_port_range_and_udp(make_request):
    req = make_request(protocol="udp", ports=["8000-8010"])

    rules = render_rules([req], TODAY)

    assert "-p udp -m udp --dport 8000:8010" in rules


def test_render_is_sorted_and_deterministic(make_request):
    first = make_request(id="REQ-0001", ports=[443, 22])
    second = make_request(id="REQ-0002")

    in_order = render_rules([first, second], TODAY)
    shuffled = render_rules([second, first], TODAY)

    assert in_order == shuffled
    lines = in_order.splitlines()
    assert "REQ-0001" in lines[5] and "--dport 22 " in lines[5]
    assert "REQ-0001" in lines[6] and "--dport 443 " in lines[6]
    assert "REQ-0002" in lines[7]


def test_render_skips_expired(make_request):
    expired = make_request(created=date(2026, 11, 1), expires=date(2026, 11, 12))

    rules = render_rules([expired], TODAY)

    assert "REQ-0001" not in rules


def test_render_empty_list():
    assert render_rules([], TODAY) == HEADER + FOOTER
