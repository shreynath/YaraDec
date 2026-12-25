"""Freeze the current deterministic engine's first pass over acquired public artifacts."""

from __future__ import annotations

import json
import resource
import struct
import sys
import time
from datetime import UTC, datetime
from io import BytesIO
from pathlib import Path
from typing import Any

from yaradec.binary.parser import parse_compiled_file
from yaradec.errors import YaraDecError
from yaradec.production.discovery import detect_artifacts
from yaradec.production.models import PROFILES

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "build/phase16"
INVENTORY = BUILD / "public-artifacts/inventory.json"


def peak_rss_bytes() -> int:
    value = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return int(value if sys.platform == "darwin" else value * 1024)


def main() -> None:
    baseline = json.loads((BUILD / "baseline-freeze.json").read_text())
    inventory = json.loads(INVENTORY.read_text())
    records: list[dict[str, Any]] = []
    for artifact in inventory["artifact_records"]:
        path = ROOT / artifact["stored_object"]
        data = path.read_bytes()
        started = time.perf_counter()
        discovery = detect_artifacts(BytesIO(data), PROFILES["large-artifact"])
        bounded_parse: dict[str, Any] = {"attempted": False}
        if len(data) >= 6 and data[:6] == b"YARA\x15\x0c":
            bounded_parse["attempted"] = True
            try:
                arena = parse_compiled_file(data, max_file_bytes=64 * 1024 * 1024)
                rules, patterns, namespaces = struct.unpack("<III", arena.sections[11].data)
                bounded_parse.update(
                    {
                        "passed": True,
                        "sections": len(arena.sections),
                        "relocations": len(arena.relocations),
                        "rules": rules,
                        "patterns": patterns,
                        "namespaces": namespaces,
                        "note": (
                            "research-only bounded structural parse above the production 32 MiB "
                            "artifact ceiling; no native YARA load or semantic recovery"
                        ),
                    }
                )
            except (OSError, ValueError, YaraDecError) as exc:
                bounded_parse.update({"passed": False, "error": f"{type(exc).__name__}: {exc}"})
        records.append(
            {
                "project": artifact["project"],
                "release_version": artifact["release_version"],
                "filename": artifact["filename"],
                "artifact_sha256": artifact["artifact_sha256"],
                "artifact_size": len(data),
                "header": {
                    "magic": data[:4].hex(),
                    "byte_4": data[4] if len(data) > 4 else None,
                    "byte_5": data[5] if len(data) > 5 else None,
                },
                "production_discovery": discovery.to_dict(),
                "production_discovery_error": None,
                "bounded_structural_parse": bounded_parse,
                "semantic_recovery": "NOT_RUN" if bounded_parse.get("passed") else "UNAVAILABLE",
                "native_runtime_validation": "NOT_RUN_UNTRUSTED_ARTIFACT",
                "elapsed_seconds": time.perf_counter() - started,
                "peak_rss_bytes": peak_rss_bytes(),
            }
        )
    statuses = [
        candidate["status"]
        for record in records
        for candidate in record["production_discovery"]["candidates"]
    ]
    report = {
        "schema": "yaradec.phase16-public-first-pass/v1",
        "generated_at": datetime.now(UTC).isoformat(),
        "candidate": "0.5.0rc1",
        "product_source_sha256": baseline["product_source_sha256"],
        "model_state": "no specialized model trained or invoked",
        "recovery_policy": PROFILES["large-artifact"].fingerprint(),
        "validation_policy": {
            "static_only": True,
            "production_max_artifact_bytes": PROFILES["large-artifact"].max_artifact_bytes,
            "research_structural_parse_max_bytes": 64 * 1024 * 1024,
            "native_runtime_requires_attested_gvisor": True,
        },
        "records": records,
        "summary": {
            "artifacts": len(records),
            "supported_production_candidates": statuses.count("SUPPORTED_COMPILED_YARA"),
            "unsupported_version_candidates": statuses.count("UNSUPPORTED_YARA_VERSION"),
            "resource_limit_candidates": statuses.count("RESOURCE_LIMIT_EXCEEDED"),
            "bounded_structural_parses": sum(
                record["bounded_structural_parse"].get("passed") is True for record in records
            ),
            "semantic_recoveries": 0,
            "native_runtime_validations": 0,
        },
        "immutable_first_pass": True,
    }
    path = BUILD / "public-first-pass.json"
    if path.exists():
        raise SystemExit(f"refusing to overwrite immutable first pass: {path}")
    path.write_text(json.dumps(report, indent=2) + "\n")
    path.chmod(0o444)
    print(json.dumps(report["summary"], indent=2))


if __name__ == "__main__":
    main()
