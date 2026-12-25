"""Explicit adapters; arena and compiler identities are separate."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

from yaradec.disassembler.opcodes import OPCODES


@dataclass(frozen=True)
class Backend:
    id: str
    format: str
    arena_versions: tuple[int, ...]
    compiler_builds: tuple[str, ...]
    byte_order: str
    section_count: int
    opcodes: tuple[int, ...]
    runtime: str
    limitations: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


BACKENDS = (
    Backend(
        "classic-4.5.8/v1",
        "classic-yara-arena",
        (21,),
        ("4.5.8@84b0e3cc0e42f8f8e6b84d19c97ec3ac6ff8aee8",),
        "little",
        12,
        tuple(sorted(OPCODES)),
        "isolated-exact-4.5.8",
        (
            "64-bit layouts only",
            "Arena 21 is not compiler version attestation",
            "YARA-X and other arena versions are detection-only/unsupported",
            "Custom base64 alphabets and noncanonical VM graphs can remain partial",
        ),
    ),
)


def select_backend(version: int, sections: int) -> Backend | None:
    return next(
        (b for b in BACKENDS if version in b.arena_versions and sections == b.section_count), None
    )
