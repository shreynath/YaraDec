"""Assemble deterministic, content-audited contributor and pilot kits."""

from __future__ import annotations

import hashlib
import json
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EPOCH = (2026, 11, 24, 0, 0, 0)


def digest(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def build(name: str, files: dict[str, Path], output: Path) -> dict[str, object]:
    payloads = {target: source.read_bytes() for target, source in files.items()}
    checksums = "".join(
        f"{digest(content)}  {target}\n" for target, content in sorted(payloads.items())
    ).encode()
    payloads["SHA256SUMS"] = checksums
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for target, content in sorted(payloads.items()):
            info = zipfile.ZipInfo(target, date_time=EPOCH)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            archive.writestr(info, content)
    content = output.read_bytes()
    return {
        "name": name,
        "path": output.relative_to(ROOT).as_posix(),
        "sha256": digest(content),
        "bytes": len(content),
        "entries": sorted(payloads),
    }


def main() -> None:
    phase13 = ROOT / "build/phase13"
    release = phase13 / "release"
    output = phase13 / "packages"
    output.mkdir(parents=True, exist_ok=True)
    wheel = release / "yaradec-0.4.1-py3-none-any.whl"
    common = {
        "yaradec-0.4.1-py3-none-any.whl": wheel,
        "SUPPORTED_FORMATS.md": ROOT / "docs/SUPPORTED_FORMATS.md",
        "DATA_RETENTION.md": ROOT / "docs/DATA_RETENTION.md",
    }
    contributor = build(
        "external-artifact-contributor-kit",
        {
            **common,
            "README.md": ROOT / "docs/PHASE13_CONTRIBUTOR_PACKAGE.md",
            "contributor-manifest.template.json": (
                ROOT / "docs/PHASE13_CONTRIBUTOR_MANIFEST_TEMPLATE.json"
            ),
            "independent-intake-v2.schema.json": (
                ROOT / "schemas/independent-intake-v2.json"
            ),
            "phase12_intake.py": ROOT / "scripts/phase12_intake.py",
            "sandbox-attestation.json": phase13 / "sandbox-attestation-accepted.json",
            "sandbox-attestation.sig": phase13 / "sandbox-attestation.sig",
            "attestation-signing-public.pem": phase13 / "attestation-signing-public.pem",
        },
        output / "yaradec-0.4.1-contributor-kit.zip",
    )
    pilot = build(
        "external-user-pilot-kit",
        {
            **common,
            "README.md": ROOT / "docs/PHASE13_PILOT_PACKAGE.md",
            "CONTRIBUTOR_INTAKE.md": ROOT / "docs/PHASE13_CONTRIBUTOR_PACKAGE.md",
            "API.md": ROOT / "docs/API.md",
            "INCIDENT_RESPONSE.md": ROOT / "docs/INCIDENT_RESPONSE.md",
            "pilot-session-v1.schema.json": ROOT / "schemas/pilot-session-v1.json",
            "phase12_pilot.py": ROOT / "scripts/phase12_pilot.py",
        },
        output / "yaradec-0.4.1-pilot-kit.zip",
    )
    report = {
        "schema": "yaradec.phase13-external-packages/v1",
        "date": "2026-11-26",
        "packages": [contributor, pilot],
        "distributed": False,
        "external_artifacts_received": 0,
        "external_participants": 0,
    }
    (output / "manifest.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
