"""OpenAPI document loading and basic structural validation."""

import json
from pathlib import Path
from typing import Any


class SpecError(ValueError):
    """Raised when an OpenAPI document cannot be read or validated."""


def load_spec(path: str | Path) -> dict[str, Any]:
    source = Path(path)
    if not source.is_file():
        raise SpecError(f"Specification file not found: {source}")

    try:
        raw = source.read_text(encoding="utf-8")
    except OSError as exc:
        raise SpecError(f"Could not read specification file: {exc.__class__.__name__}") from exc

    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise SpecError(f"Invalid JSON at line {exc.lineno}, column {exc.colno}.") from exc

    if not isinstance(data, dict):
        raise SpecError("OpenAPI document must be a JSON object.")

    version = data.get("openapi")
    if not isinstance(version, str) or not version.startswith("3."):
        raise SpecError("Only OpenAPI 3.x JSON documents are supported.")

    if not isinstance(data.get("paths", {}), dict):
        raise SpecError("The OpenAPI 'paths' field must be an object.")

    return data
