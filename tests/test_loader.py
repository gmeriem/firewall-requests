import pytest

from fwreq.loader import RequestLoadError, load_directory, load_request

VALID_YAML = """\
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


def test_load_valid_file(tmp_path):
    path = tmp_path / "REQ-0001.yaml"
    path.write_text(VALID_YAML)

    req = load_request(path)

    assert req.id == "REQ-0001"


@pytest.mark.parametrize(
    "content",
    [
        "id: [unclosed",  # YAML mal formé
        "",  # fichier vide
        "- just\n- a list",  # YAML valide, mais une liste
    ],
)
def test_load_invalid_yaml_reports_file(tmp_path, content):
    path = tmp_path / "broken.yaml"
    path.write_text(content)

    with pytest.raises(RequestLoadError) as excinfo:
        load_request(path)

    assert excinfo.value.path == path
    assert excinfo.value.messages


def test_validation_errors_are_readable(tmp_path):
    path = tmp_path / "REQ-0001.yaml"
    path.write_text(VALID_YAML.replace("protocol: tcp", "protocol: icmp"))

    with pytest.raises(RequestLoadError) as excinfo:
        load_request(path)

    assert any("protocol" in message for message in excinfo.value.messages)


def test_load_directory_collects_all_errors(tmp_path):
    (tmp_path / "REQ-0001.yaml").write_text(VALID_YAML)
    (tmp_path / "REQ-0002.yaml").write_text(VALID_YAML.replace("REQ-0001", "REQ-0002"))
    (tmp_path / "broken.yaml").write_text("id: [unclosed")

    requests, errors = load_directory(tmp_path)

    assert len(requests) == 2
    assert len(errors) == 1
