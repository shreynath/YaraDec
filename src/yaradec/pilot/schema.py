"""Small fail-closed validator for the bundled JSON Schema subset (no dependencies)."""

from __future__ import annotations

import json
import math
import re
from datetime import datetime
from pathlib import Path
from typing import Any


def canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def validate(value: Any, spec: dict[str, Any], location: str = "record") -> None:
    kinds: dict[str, Any] = {
        "object": dict,
        "array": list,
        "string": str,
        "boolean": bool,
        "integer": int,
        "number": (int, float),
        "null": type(None),
    }
    kind = spec.get("type")
    if kind:
        choices = kind if isinstance(kind, list) else [kind]
        if not any(
            isinstance(value, kinds[k])
            and not (k in {"integer", "number"} and isinstance(value, bool))
            for k in choices
        ):
            raise ValueError(f"{location}: invalid type")
    if "const" in spec and (value != spec["const"] or type(value) is not type(spec["const"])):
        raise ValueError(f"{location}: invalid constant")
    if "enum" in spec and value not in spec["enum"]:
        raise ValueError(f"{location}: invalid enum")
    if isinstance(value, dict):
        props = spec.get("properties", {})
        if not set(spec.get("required", [])) <= value.keys():
            raise ValueError(f"{location}: missing fields")
        if spec.get("additionalProperties") is False and not value.keys() <= props.keys():
            raise ValueError(f"{location}: unknown fields")
        for key, item in value.items():
            validate(item, props.get(key, {}), location + "." + key)
    if isinstance(value, list):
        if not spec.get("minItems", 0) <= len(value) <= spec.get("maxItems", 100000):
            raise ValueError(f"{location}: invalid count")
        if spec.get("uniqueItems") and len({canonical(v) for v in value}) != len(value):
            raise ValueError(f"{location}: duplicates")
        for item in value:
            validate(item, spec.get("items", {}), location + "[]")
    if isinstance(value, str):
        if not spec.get("minLength", 0) <= len(value) <= spec.get("maxLength", 65536):
            raise ValueError(f"{location}: invalid length")
        if "pattern" in spec and re.fullmatch(spec["pattern"], value) is None:
            raise ValueError(f"{location}: invalid pattern")
        if spec.get("format") in {"date", "date-time"}:
            parsed = datetime.fromisoformat(value)
            if spec["format"] == "date-time" and parsed.tzinfo is None:
                raise ValueError(f"{location}: timezone required")
            if spec["format"] == "date" and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
                raise ValueError(f"{location}: date required")
    if type(value) in {float, int}:
        if not math.isfinite(value) or not spec.get("minimum", -1e100) <= value <= spec.get(
            "maximum", 1e100
        ):
            raise ValueError(f"{location}: invalid number")


def check(value: Any, name: str) -> None:
    validate(value, json.loads((Path(__file__).parent / (name + ".json")).read_text()))
