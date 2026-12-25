"""Service-independent, bounded interfaces. No native loading or inference."""

from __future__ import annotations

from typing import BinaryIO

from yaradec.production.models import DiscoveryReport, Policy

__all__ = ["Policy", "detect_artifacts"]


def detect_artifacts(input_stream: BinaryIO, policy: Policy | None = None) -> DiscoveryReport:
    """Import the static parser only in the analysis caller, never on API startup."""
    from yaradec.production.discovery import detect_artifacts as detect

    return detect(input_stream, policy)
