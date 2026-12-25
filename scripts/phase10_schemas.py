"""Regenerate public v1 JSON Schemas from the typed result records."""

import json
from pathlib import Path

from pydantic import TypeAdapter

from yaradec.production.models import Candidate, DiscoveryReport, Policy, RecoveryResult, Status


def main() -> None:
    root = Path("schemas")
    root.mkdir(exist_ok=True)
    for name, model in [
        ("candidate", Candidate),
        ("discovery", DiscoveryReport),
        ("policy", Policy),
        ("recovery", RecoveryResult),
    ]:
        schema = TypeAdapter(model).json_schema()
        schema["$schema"] = "https://json-schema.org/draft/2020-12/schema"
        schema["$id"] = f"urn:yaradec:{name}:v1"
        if name == "candidate":
            schema["properties"].pop("data", None)
            schema["properties"]["status"] = {"enum": [s.value for s in Status]}
        if name == "discovery":
            schema["$defs"]["Candidate"]["properties"].pop("data", None)
            schema["properties"]["status"] = {"enum": [s.value for s in Status]}
        if name == "recovery":
            schema["properties"]["status"] = {
                "enum": [
                    "FAILED",
                    "RESOURCE_LIMIT_EXCEEDED",
                    "EMPTY_ARTIFACT",
                    "RECONSTRUCTED",
                    "PARTIAL",
                ]
            }
        (root / f"{name}-v1.json").write_text(json.dumps(schema, indent=2) + "\n")
    analysis = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "urn:yaradec:analysis:v1",
        "type": "object",
        "required": ["schema", "status"],
        "properties": {
            "schema": {"const": "yaradec.analysis/v1"},
            "status": {"type": "string"},
            "discovery": {"$ref": "discovery-v1.json"},
            "recoveries": {"type": "array", "items": {"$ref": "recovery-v1.json"}},
        },
    }
    (root / "analysis-v1.json").write_text(json.dumps(analysis, indent=2) + "\n")


if __name__ == "__main__":
    main()
