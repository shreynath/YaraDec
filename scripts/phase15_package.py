"""Build a deterministic, reviewable research-collaboration package without publishing it."""

from __future__ import annotations

import hashlib
import io
import json
import zipfile
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "build/phase15"
ZIP_TIME = (2026, 11, 28, 0, 0, 0)


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def safe_member(name: str) -> bool:
    path = PurePosixPath(name)
    return not path.is_absolute() and ".." not in path.parts


def contains_private_key(data: bytes) -> bool:
    markers = (
        b"-----BEGIN PRIVATE KEY-----",
        b"-----BEGIN ENCRYPTED PRIVATE KEY-----",
        b"-----BEGIN RSA PRIVATE KEY-----",
        b"-----BEGIN EC PRIVATE KEY-----",
        b"-----BEGIN OPENSSH PRIVATE KEY-----",
    )
    if any(marker in data for marker in markers):
        return True
    stream = io.BytesIO(data)
    if not zipfile.is_zipfile(stream):
        return False
    with zipfile.ZipFile(stream) as nested:
        return any(
            not info.is_dir() and contains_private_key(nested.read(info))
            for info in nested.infolist()
        )


def main() -> None:
    files = {
        "README.md": ROOT / "docs/PHASE15_RESEARCH_COLLABORATION.md",
        "ONBOARDING.md": ROOT / "docs/PHASE15_ONBOARDING_CHECKLIST.md",
        "COHORT_PROTOCOL.md": ROOT / "docs/PHASE15_COHORT_PROTOCOL.md",
        "RECRUITMENT_DRAFTS.md": ROOT / "docs/PHASE15_RECRUITMENT_DRAFTS.md",
        "SUPPORTED_FORMATS.md": ROOT / "docs/SUPPORTED_FORMATS.md",
        "DATA_RETENTION.md": ROOT / "docs/DATA_RETENTION.md",
        "PHASE14_READINESS.md": ROOT / "docs/PHASE14_READINESS.md",
        "yaradec-0.5.0rc1-contributor-kit.zip": ROOT
        / "build/phase14/release/yaradec-0.5.0rc1-contributor-kit.zip",
        "yaradec-0.5.0rc1-pilot-kit.zip": ROOT
        / "build/phase14/release/yaradec-0.5.0rc1-pilot-kit.zip",
        "yaradec-0.5.0rc1-operator-approval-kit.zip": ROOT
        / "build/phase14/release/yaradec-0.5.0rc1-operator-approval-kit.zip",
    }
    payloads = {name: path.read_bytes() for name, path in files.items()}
    recorded_checksums = {name: digest(data) for name, data in payloads.items()}
    payloads["SHA256SUMS"] = "".join(
        f"{checksum}  {name}\n" for name, checksum in sorted(recorded_checksums.items())
    ).encode()
    path = OUTPUT / "yaradec-0.5.0rc1-research-collaboration.zip"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for name, data in sorted(payloads.items()):
            info = zipfile.ZipInfo(name, ZIP_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            archive.writestr(info, data)
    with zipfile.ZipFile(path) as archive:
        archive_names = archive.namelist()
        archive_payloads = {name: archive.read(name) for name in archive_names}
    integrity_checks = {
        "exact_entries": archive_names == sorted(payloads),
        "safe_member_paths": all(safe_member(name) for name in archive_names),
        "payloads_match_sources": archive_payloads == dict(sorted(payloads.items())),
        "sha256sums_match": recorded_checksums
        == {name: digest(data) for name, data in archive_payloads.items() if name != "SHA256SUMS"},
        "private_key_markers_absent": not any(
            contains_private_key(data) for data in archive_payloads.values()
        ),
    }
    if not all(integrity_checks.values()):
        raise RuntimeError(f"collaboration package validation failed: {integrity_checks}")
    manifest = {
        "schema": "yaradec.phase15-collaboration-package/v1",
        "generated_at": datetime.now(UTC).isoformat(),
        "path": path.relative_to(ROOT).as_posix(),
        "sha256": digest(path.read_bytes()),
        "bytes": path.stat().st_size,
        "entries": sorted(payloads),
        "integrity_checks": integrity_checks,
        "distributed": False,
        "published": False,
        "outreach_sent": False,
        "external_artifacts_included": False,
        "participant_records_included": False,
        "private_keys_included": not integrity_checks["private_key_markers_absent"],
    }
    (OUTPUT / "collaboration-package-manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n"
    )
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
