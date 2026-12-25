"""Acquire bounded first-party public compiled-YARA artifacts without executing packages."""

from __future__ import annotations

import hashlib
import json
import stat
import time
import urllib.error
import urllib.request
import zipfile
from datetime import UTC, datetime
from io import BytesIO
from pathlib import Path, PurePosixPath
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "build/phase16/public-artifacts"
OBJECTS = OUTPUT / "objects/sha256"
USER_AGENT = "YaraDec-Research/0.5.0rc1"
MAX_METADATA_BYTES = 5 * 1024 * 1024
MAX_CONTAINER_BYTES = 100 * 1024 * 1024
TIMEOUT_SECONDS = 30
RETRIES = 3
APKID_VERSIONS = ("3.2.0", "3.1.0", "3.0.0")
MAILSTRIX_API = "https://api.github.com/repos/myguard-labs/mailstrix/releases/tags/rules-current"


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fetch(url: str, *, limit: int) -> tuple[bytes, dict[str, str]]:
    last: Exception | None = None
    for attempt in range(RETRIES):
        request = urllib.request.Request(
            url,
            headers={
                "Accept": "application/vnd.github+json, application/json, */*",
                "User-Agent": USER_AGENT,
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:
                declared = response.headers.get("Content-Length")
                if declared is not None and int(declared) > limit:
                    raise ValueError(f"declared download size {declared} exceeds limit {limit}")
                data = response.read(limit + 1)
                if len(data) > limit:
                    raise ValueError(f"download exceeded limit {limit}")
                return data, {key.lower(): value for key, value in response.headers.items()}
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            last = exc
            if attempt + 1 < RETRIES:
                time.sleep(2**attempt)
    raise RuntimeError(f"failed to download {url}: {last}")


def fetch_json(url: str) -> tuple[dict[str, Any], bytes]:
    raw, _ = fetch(url, limit=MAX_METADATA_BYTES)
    value = json.loads(raw)
    if not isinstance(value, dict):
        raise ValueError(f"metadata at {url} is not an object")
    return value, raw


def store(data: bytes) -> Path:
    sha256 = digest(data)
    path = OBJECTS / sha256[:2] / sha256
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() and path.read_bytes() != data:
        raise RuntimeError(f"content-address collision at {path}")
    if not path.exists():
        path.write_bytes(data)
        path.chmod(0o444)
    return path


def relative(path: Path) -> str:
    return path.relative_to(ROOT).as_posix()


def safe_zip(archive: zipfile.ZipFile) -> None:
    if len(archive.infolist()) > 10_000:
        raise ValueError("archive member limit exceeded")
    total = 0
    for info in archive.infolist():
        name = PurePosixPath(info.filename.replace("\\", "/"))
        mode = info.external_attr >> 16
        if (
            name.is_absolute()
            or ".." in name.parts
            or ":" in info.filename
            or "\0" in info.filename
        ):
            raise ValueError(f"unsafe archive member {info.filename!r}")
        if info.flag_bits & 1 or stat.S_ISLNK(mode):
            raise ValueError(f"encrypted or linked archive member {info.filename!r}")
        if stat.S_IFMT(mode) not in (0, stat.S_IFREG, stat.S_IFDIR):
            raise ValueError(f"special archive member {info.filename!r}")
        total += info.file_size
        if info.file_size > 64 * 1024 * 1024 or total > 256 * 1024 * 1024:
            raise ValueError("archive expansion limit exceeded")


def arena_facts(data: bytes) -> dict[str, Any]:
    return {
        "detected_format": "classic-yara-arena" if data.startswith(b"YARA") else "unknown",
        "arena_version": data[4] if data.startswith(b"YARA") and len(data) >= 6 else None,
        "section_count": data[5] if data.startswith(b"YARA") and len(data) >= 6 else None,
        "yara_4_5_8_compatible_header": bool(
            data.startswith(b"YARA") and len(data) >= 6 and data[4:6] == bytes((21, 12))
        ),
    }


def artifact_record(
    *,
    publisher: str,
    project: str,
    release: str,
    url: str,
    filename: str,
    container_filename: str,
    container_sha256: str,
    data: bytes,
    acquired_at: str,
    license_name: str,
    restrictions: str,
    source_available: str,
    method: str,
) -> dict[str, Any]:
    path = store(data)
    return {
        "publisher": publisher,
        "project": project,
        "release_version": release,
        "original_url": url,
        "acquisition_timestamp": acquired_at,
        "filename": filename,
        "container_filename": container_filename,
        "container_sha256": container_sha256,
        "artifact_sha256": digest(data),
        "artifact_size": len(data),
        **arena_facts(data),
        "yara_compatibility": "requires first-pass parser evaluation",
        "license": license_name,
        "redistribution_restrictions": restrictions,
        "source_availability": source_available,
        "authentication_or_permission": "public unauthenticated publisher download",
        "acquisition_method": method,
        "predates_yaradec_development": True,
        "yaradec_involved_in_compilation": False,
        "provenance_class": "A",
        "stored_object": relative(path),
    }


def acquire_apkid(acquired_at: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    records: list[dict[str, Any]] = []
    releases: list[dict[str, Any]] = []
    for version in APKID_VERSIONS:
        metadata_url = f"https://pypi.org/pypi/apkid/{version}/json"
        metadata, raw_metadata = fetch_json(metadata_url)
        metadata_path = store(raw_metadata)
        wheels = [
            item for item in metadata.get("urls", []) if item.get("packagetype") == "bdist_wheel"
        ]
        if len(wheels) != 1:
            raise ValueError(f"APKiD {version} expected one wheel, found {len(wheels)}")
        wheel = wheels[0]
        expected_sha256 = wheel["digests"]["sha256"]
        wheel_data, headers = fetch(wheel["url"], limit=MAX_CONTAINER_BYTES)
        actual_sha256 = digest(wheel_data)
        if actual_sha256 != expected_sha256:
            raise ValueError(f"APKiD {version} wheel SHA-256 mismatch")
        wheel_path = store(wheel_data)
        release = {
            "publisher": "RedNaga",
            "project": "APKiD",
            "release_version": version,
            "metadata_url": metadata_url,
            "metadata_object": relative(metadata_path),
            "container_url": wheel["url"],
            "container_filename": wheel["filename"],
            "container_sha256": actual_sha256,
            "publisher_sha256": expected_sha256,
            "container_size": len(wheel_data),
            "publisher_size": wheel["size"],
            "container_object": relative(wheel_path),
            "upload_time": wheel["upload_time_iso_8601"],
            "content_type": headers.get("content-type"),
        }
        with zipfile.ZipFile(BytesIO(wheel_data)) as archive:
            safe_zip(archive)
            names = [
                info.filename
                for info in archive.infolist()
                if not info.is_dir() and info.filename.endswith((".yarc", ".yarac", ".yac"))
            ]
            release["compiled_members"] = names
            for name in names:
                data = archive.read(name)
                records.append(
                    artifact_record(
                        publisher="RedNaga",
                        project="APKiD",
                        release=version,
                        url=wheel["url"] + "#" + name,
                        filename=PurePosixPath(name).name,
                        container_filename=wheel["filename"],
                        container_sha256=actual_sha256,
                        data=data,
                        acquired_at=acquired_at,
                        license_name="GPL-3.0 or separate commercial license",
                        restrictions=(
                            "preserve for research; do not redistribute without license review"
                        ),
                        source_available=(
                            "upstream APKiD repository; excluded from frozen reconstruction input"
                        ),
                        method=(
                            "PyPI JSON API plus direct wheel inspection; package code not "
                            "installed or run"
                        ),
                    )
                )
        releases.append(release)
    return records, releases


def acquire_mailstrix(acquired_at: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    metadata, raw_metadata = fetch_json(MAILSTRIX_API)
    metadata_path = store(raw_metadata)
    wanted = {"compiled.yac", "compiled.yac.manifest.json"}
    assets = {item["name"]: item for item in metadata.get("assets", []) if item["name"] in wanted}
    if set(assets) != wanted:
        raise ValueError("Mailstrix release is missing compiled artifact or manifest")
    downloaded: dict[str, bytes] = {}
    asset_records: dict[str, Any] = {}
    for name in sorted(wanted):
        asset = assets[name]
        data, headers = fetch(asset["browser_download_url"], limit=MAX_CONTAINER_BYTES)
        expected = str(asset.get("digest", "")).removeprefix("sha256:")
        if expected and digest(data) != expected:
            raise ValueError(f"Mailstrix {name} SHA-256 mismatch")
        if len(data) != asset["size"]:
            raise ValueError(f"Mailstrix {name} size mismatch")
        downloaded[name] = data
        asset_records[name] = {
            "url": asset["browser_download_url"],
            "sha256": digest(data),
            "publisher_sha256": expected or None,
            "bytes": len(data),
            "object": relative(store(data)),
            "content_type": headers.get("content-type"),
        }
    manifest = json.loads(downloaded["compiled.yac.manifest.json"])
    artifact = downloaded["compiled.yac"]
    record = artifact_record(
        publisher="MyGuard",
        project="Mailstrix",
        release="rules-current",
        url=assets["compiled.yac"]["browser_download_url"],
        filename="compiled.yac",
        container_filename="compiled.yac",
        container_sha256=digest(artifact),
        data=artifact,
        acquired_at=acquired_at,
        license_name="aggregate upstream licenses; per-rule review required",
        restrictions="rolling aggregate; do not redistribute recovered or compiled rule content",
        source_available=(
            "manifest identifies upstream inputs; excluded from frozen reconstruction input"
        ),
        method="GitHub release API plus direct asset download; no project code executed",
    )
    release = {
        "publisher": "MyGuard",
        "project": "Mailstrix",
        "tag": metadata.get("tag_name"),
        "release_id": metadata.get("id"),
        "release_url": metadata.get("html_url"),
        "published_at": metadata.get("published_at"),
        "rolling_release": True,
        "release_metadata_object": relative(metadata_path),
        "assets": asset_records,
        "manifest": manifest,
    }
    return [record], release


def main() -> None:
    acquired_at = datetime.now(UTC).isoformat()
    OUTPUT.mkdir(parents=True, exist_ok=True)
    apkid_records, apkid_releases = acquire_apkid(acquired_at)
    mailstrix_records, mailstrix_release = acquire_mailstrix(acquired_at)
    records = apkid_records + mailstrix_records
    unique = {item["artifact_sha256"] for item in records}
    report = {
        "schema": "yaradec.phase16-public-artifact-inventory/v1",
        "acquired_at": acquired_at,
        "artifact_records": records,
        "summary": {
            "artifact_records": len(records),
            "unique_artifact_hashes": len(unique),
            "producers": len({item["project"] for item in records}),
            "releases": len(apkid_releases) + 1,
            "class_a_records": sum(item["provenance_class"] == "A" for item in records),
            "header_compatible_records": sum(
                item["yara_4_5_8_compatible_header"] for item in records
            ),
        },
        "release_evidence": {
            "apkid": apkid_releases,
            "mailstrix": mailstrix_release,
        },
        "security": {
            "downloaded_package_code_executed": False,
            "native_yara_loaded": False,
            "archive_members_extracted_by_path": False,
            "bounded_downloads": True,
        },
    }
    (OUTPUT / "inventory.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report["summary"], indent=2))


if __name__ == "__main__":
    main()
