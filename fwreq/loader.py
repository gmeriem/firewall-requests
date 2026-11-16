from pathlib import Path

import yaml
from pydantic import ValidationError

from fwreq.models import FirewallRequest


class RequestLoadError(Exception):
    """A request file could not be read or is not a valid request."""

    def __init__(self, path: Path, messages: list[str]):
        super().__init__(f"{path}: {'; '.join(messages)}")
        self.path = path
        self.messages = messages


def load_request(path: Path) -> FirewallRequest:
    """Read one YAML file and return a validated request."""
    # Étape 1 : lire le YAML. Un YAML mal formé lève yaml.YAMLError.
    try:
        data = yaml.safe_load(path.read_text())
    except yaml.YAMLError as exc:
        raise RequestLoadError(path, [f"invalid YAML: {exc}"]) from None

    # Étape 2 : vérifier que c'est bien un dictionnaire (clé: valeur).
    if not isinstance(data, dict):
        raise RequestLoadError(path, ["expected key: value fields"])
    # Étape 3 : valider avec le modèle.
    try:
        return FirewallRequest.model_validate(data)
    except ValidationError as exc:
        messages = [
            f"{'.'.join(str(part) for part in error['loc'])}: {error['msg']}"
            for error in exc.errors()
        ]
        raise RequestLoadError(path, messages) from None


def load_directory(directory: Path) -> tuple[list[FirewallRequest], list[RequestLoadError]]:
    """Load every *.yaml / *.yml file, collecting errors instead of stopping."""
    requests = []
    errors = []

    yaml_files = sorted([*directory.glob("*.yaml"), *directory.glob("*.yml")])

    for file in yaml_files:
        try:
            requests.append(load_request(file))
        except RequestLoadError as error:
            errors.append(error)
    return requests, errors
