"""Load and validate scenario manifests against the JSON schema.

A scenario manifest declares the kill-chain steps to execute, the ground-truth
techniques/IoCs they plant, and the detections CrowdSentinel is expected to make.
Validating manifests at PR time (Tier 3) keeps the E2E money-test honest.
"""

from __future__ import annotations

import json
from pathlib import Path

import yaml
from jsonschema import Draft7Validator

_SCHEMA_PATH = Path(__file__).resolve().parent.parent / "scenarios" / "schema.json"


def load_schema(path: Path | None = None) -> dict:
    """Load the scenario JSON schema."""
    return json.loads(Path(path or _SCHEMA_PATH).read_text(encoding="utf-8"))


def load_manifest(path: str | Path) -> dict:
    """Load a YAML scenario manifest and validate it against the schema.

    Returns the parsed manifest on success.
    Raises ValueError with a readable message if the manifest is invalid.
    """
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    validator = Draft7Validator(load_schema())
    errors = sorted(validator.iter_errors(data), key=lambda e: list(e.path))
    if errors:
        details = "; ".join(f"{list(e.path) or '<root>'}: {e.message}" for e in errors)
        raise ValueError(f"Invalid scenario manifest '{path}': {details}")
    return data
