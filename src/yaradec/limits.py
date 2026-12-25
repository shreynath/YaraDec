"""Resource limits for untrusted compiled input.

Named profiles raise ceilings only up to the hard caps below. Callers cannot
pass a larger file or relocation budget than those caps, and the default
profile stays at the historical standard ceiling.
"""

from __future__ import annotations

from dataclasses import dataclass

HARD_MAX_FILE_BYTES = 256 * 1024 * 1024
HARD_MAX_RELOCATIONS = 8_000_000


@dataclass(frozen=True)
class ResourceProfile:
    name: str
    max_file_bytes: int
    max_relocations: int

    def __post_init__(self) -> None:
        if self.max_file_bytes <= 0 or self.max_file_bytes > HARD_MAX_FILE_BYTES:
            raise ValueError(f"{self.name} file ceiling exceeds {HARD_MAX_FILE_BYTES}")
        if self.max_relocations <= 0 or self.max_relocations > HARD_MAX_RELOCATIONS:
            raise ValueError(f"{self.name} relocation ceiling exceeds {HARD_MAX_RELOCATIONS}")


STANDARD = ResourceProfile("standard", 32 * 1024 * 1024, 1_000_000)
LARGE_ARTIFACT = ResourceProfile("large-artifact", 128 * 1024 * 1024, 4_000_000)
RESEARCH_EXHAUSTIVE = ResourceProfile(
    "research-exhaustive", HARD_MAX_FILE_BYTES, HARD_MAX_RELOCATIONS
)
RESOURCE_PROFILES = {
    profile.name: profile
    for profile in (STANDARD, LARGE_ARTIFACT, RESEARCH_EXHAUSTIVE)
}

MAX_FILE_BYTES = STANDARD.max_file_bytes
MAX_INSTRUCTIONS = 100_000
MAX_RELOCATIONS = STANDARD.max_relocations
MAX_CSTRING_BYTES = 1_000_000
MAX_PATTERN_BYTES = 1_000_000
