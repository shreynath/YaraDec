"""Versioned public records shared by CLI, workers and HTTP API."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from enum import StrEnum
from typing import Any

from yaradec import __version__

SCHEMA = "yaradec.production/v1"
ENGINE = __version__


class Status(StrEnum):
    SUPPORTED = "SUPPORTED_COMPILED_YARA"
    VERSION = "UNSUPPORTED_YARA_VERSION"
    POSSIBLE = "POSSIBLE_YARA_ARTIFACT"
    AMBIGUOUS = "AMBIGUOUS_ARTIFACT_BOUNDARY"
    CORRUPT = "CORRUPT_ARTIFACT"
    ABSENT = "NO_YARA_ARTIFACT_FOUND"
    CONTAINER = "UNSUPPORTED_CONTAINER"
    LIMIT = "RESOURCE_LIMIT_EXCEEDED"


class LimitError(ValueError):
    pass


@dataclass(frozen=True)
class Policy:
    name: str = "interactive"
    max_input_bytes: int = 32 * 1024 * 1024
    max_artifact_bytes: int = 32 * 1024 * 1024
    max_total_bytes: int = 64 * 1024 * 1024
    max_depth: int = 3
    max_entries: int = 1000
    max_ratio: int = 100
    max_candidates: int = 64
    max_rules: int = 10000
    max_patterns: int = 50000
    max_instructions: int = 100000
    max_relocations: int = 1_000_000
    max_cfg_nodes: int = 25000
    max_recursion: int = 500
    max_samples: int = 64
    memory_mb: int = 1024
    job_seconds: int = 60
    max_output_bytes: int = 32 * 1024 * 1024

    def __post_init__(self) -> None:
        for key, value in asdict(self).items():
            if key != "name" and (type(value) is not int or value <= 0):
                raise ValueError(f"{key} must be a positive integer")
        if self.max_artifact_bytes > 256 * 1024 * 1024:
            raise ValueError("core arena ceiling is 256 MiB")
        if self.max_input_bytes > 256 * 1024 * 1024:
            raise ValueError("input ceiling is 256 MiB")
        if self.max_relocations > 8_000_000:
            raise ValueError("relocation ceiling is 8000000")

    def fingerprint(self) -> str:
        return digest(json.dumps(asdict(self), sort_keys=True).encode())


PROFILES = {
    "interactive": Policy(),
    "standard-batch": Policy(name="standard-batch", job_seconds=120),
    "standard": Policy(name="standard"),
    "large-artifact": Policy(
        name="large-artifact",
        max_input_bytes=128 * 1024 * 1024,
        max_artifact_bytes=128 * 1024 * 1024,
        max_total_bytes=256 * 1024 * 1024,
        max_rules=64_000,
        max_patterns=200_000,
        max_instructions=4_000_000,
        max_relocations=4_000_000,
        max_cfg_nodes=4_000_000,
        job_seconds=600,
        memory_mb=4096,
        max_output_bytes=64 * 1024 * 1024,
    ),
    "research-exhaustive": Policy(
        name="research-exhaustive",
        max_input_bytes=256 * 1024 * 1024,
        max_artifact_bytes=256 * 1024 * 1024,
        max_total_bytes=256 * 1024 * 1024,
        max_depth=5,
        max_entries=5000,
        max_rules=200_000,
        max_patterns=500_000,
        max_instructions=8_000_000,
        max_relocations=8_000_000,
        max_cfg_nodes=8_000_000,
        job_seconds=900,
        memory_mb=4096,
        max_output_bytes=128 * 1024 * 1024,
    ),
}


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass
class Candidate:
    parent_sha256: str
    container_path: list[str]
    offset: int
    length: int | None
    status: str
    sha256: str | None = None
    arena_version: int | None = None
    section_count: int | None = None
    byte_order: str | None = None
    backend: str | None = None
    format: str = "classic-yara-arena"
    format_confidence: str = "signature-only"
    boundary_confidence: str = "unknown"
    structural_validation: str = "not-run"
    evidence: list[str] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    data: bytes = field(default=b"", repr=False)

    def to_dict(self) -> dict[str, Any]:
        return {key: value for key, value in self.__dict__.items() if key != "data"}


@dataclass
class DiscoveryReport:
    sha256: str
    size: int
    container_type: str
    status: str
    candidates: list[Candidate] = field(default_factory=list)
    diagnostics: list[str] = field(default_factory=list)
    lineage: list[dict[str, Any]] = field(default_factory=list)
    schema: str = SCHEMA

    def to_dict(self) -> dict[str, Any]:
        return {
            **{k: v for k, v in self.__dict__.items() if k != "candidates"},
            "candidates": [c.to_dict() for c in self.candidates],
        }


@dataclass
class RecoveryResult:
    artifact_id: str
    status: str
    sources: dict[str, str] = field(default_factory=dict)
    rules: list[dict[str, Any]] = field(default_factory=list)
    compilation_manifest: dict[str, Any] = field(default_factory=dict)
    condition_disassembly: list[dict[str, object]] = field(default_factory=list)
    verification: dict[str, Any] = field(
        default_factory=lambda: {
            "checks": [],
            "limitations": ["Reconstruction is not an equivalence guarantee."],
        }
    )
    diagnostics: list[str] = field(default_factory=list)
    backend: str = "classic-4.5.8/v1"
    compiler_version: str | None = None
    compiler_version_note: str = "Arena version does not identify the original compiler release."
    decompiler_version: str = ENGINE
    duration_seconds: float = 0
    peak_rss_bytes: int = 0
    schema: str = SCHEMA

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
