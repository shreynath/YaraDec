"""Offline release integrity verification and bounded, no-overwrite ZIP extraction.

An internal manifest detects corruption, not replacement of both payload and manifest.
Authenticate the archive with an independently obtained SHA256 or trusted signature.
"""

import argparse
import hashlib
import io
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import unicodedata
import zipfile
from pathlib import Path, PurePosixPath

MAX_ARCHIVE = 128 * 1024**2
MAX_EXPANDED = 512 * 1024**2
MAX_FILES = 10000


def read_archive(path: Path) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_ARCHIVE:
            raise ValueError("ARCHIVE_NOT_REGULAR_OR_TOO_LARGE")
        data = stream.read(MAX_ARCHIVE + 1)
        if len(data) > MAX_ARCHIVE:
            raise ValueError("ARCHIVE_NOT_REGULAR_OR_TOO_LARGE")
        return data


def verify(path: Path, expected_sha256: str | None = None) -> dict:
    data = read_archive(path)
    digest = hashlib.sha256(data).hexdigest()
    if expected_sha256 is not None and digest != expected_sha256:
        raise ValueError("ARCHIVE_HASH_MISMATCH")
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        infos = z.infolist()
        if len(infos) > MAX_FILES or sum(i.file_size for i in infos) > MAX_EXPANDED:
            raise ValueError("ARCHIVE_EXPANSION_LIMIT")
        names = set()
        for entry in infos:
            name = entry.filename
            parts = PurePosixPath(name).parts
            mode = entry.external_attr >> 16
            normalized = unicodedata.normalize("NFC", name).casefold()
            if (
                not parts
                or name.startswith("/")
                or "\\" in name
                or ":" in name
                or any(p in {".", ".."} for p in name.split("/"))
                or "\x00" in name
                or stat.S_ISLNK(mode)
                or (stat.S_IFMT(mode) not in {0, stat.S_IFREG, stat.S_IFDIR})
                or mode & 0o7000
                or str(PurePosixPath(name)) != name.rstrip("/")
                or normalized in names
            ):
                raise ValueError("UNSAFE_ARCHIVE_ENTRY")
            names.add(normalized)
        manifest = json.loads(z.read("manifest.json"), object_pairs_hook=unique_object)
        if not isinstance(manifest, dict):
            raise ValueError("INVALID_MANIFEST")
        files = manifest.get("files")
        if not isinstance(files, dict) or manifest.get("schema") != "yaradec.release-manifest/v1":
            raise ValueError("INVALID_MANIFEST")
        actual = {i.filename for i in infos if not i.is_dir()}
        if actual != set(files) | {"manifest.json"}:
            raise ValueError("MANIFEST_MEMBERS_MISMATCH")
        for name, expected in files.items():
            if not isinstance(expected, str) or not re.fullmatch("[0-9a-f]{64}", expected):
                raise ValueError("INVALID_MANIFEST_DIGEST")
            if hashlib.sha256(z.read(name)).hexdigest() != expected:
                raise ValueError("MEMBER_HASH_MISMATCH")
    return {
        "status": "PASS",
        "sha256": digest,
        "files": len(files),
        "authenticity": "PINNED_HASH" if expected_sha256 else "NOT_ESTABLISHED",
    }


def unique_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("DUPLICATE_JSON_KEY")
        obj[key] = value
    return obj


def extract(path: Path, destination: Path, expected_sha256: str | None = None) -> dict:
    # Open one immutable copy for validation and extraction, preventing replacement
    # of the source path between checks. Destination must be new and locally trusted.
    with tempfile.TemporaryDirectory(prefix="yaradec-verify-") as temporary:
        staged = Path(temporary) / "release.zip"
        staged.write_bytes(read_archive(path))
        result = verify(staged, expected_sha256)
        destination.mkdir(mode=0o700)
        try:
            with zipfile.ZipFile(staged) as z:
                for info in z.infolist():
                    target = destination / info.filename
                    if info.is_dir():
                        target.mkdir(parents=True, exist_ok=True)
                    else:
                        target.parent.mkdir(parents=True, exist_ok=True)
                        with target.open("xb") as stream:
                            stream.write(z.read(info))
                        target.chmod(0o644)
        except BaseException:
            shutil.rmtree(destination)
            raise
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("archive", type=Path)
    p.add_argument("--sha256")
    p.add_argument("--extract", type=Path)
    p.add_argument("--signature", type=Path)
    p.add_argument("--trusted-public-key", type=Path)
    args = p.parse_args()
    try:
        if bool(args.signature) != bool(args.trusted_public_key):
            raise ValueError("SIGNATURE_AND_INDEPENDENT_TRUSTED_KEY_REQUIRED")
        # Verify signature, manifest and extraction against the same captured bytes.
        # Never re-open the caller's mutable archive path between trust checks.
        with tempfile.TemporaryDirectory(prefix="yaradec-signature-") as temporary:
            staged = Path(temporary) / "release.zip"
            staged.write_bytes(read_archive(args.archive))
            result = verify(staged, args.sha256)
            if args.signature:
                subprocess.run(
                    [
                        "openssl",
                        "pkeyutl",
                        "-verify",
                        "-pubin",
                        "-inkey",
                        str(args.trusted_public_key),
                        "-rawin",
                        "-in",
                        str(staged),
                        "-sigfile",
                        str(args.signature),
                    ],
                    check=True,
                    capture_output=True,
                )
                result["authenticity"] = "EXPLICIT_TRUSTED_SIGNATURE"
            if args.extract:
                # Pin the bytes just authenticated, including when only a signature was supplied.
                extract(staged, args.extract, result["sha256"])
        print(json.dumps(result))
    except (OSError, ValueError, KeyError, zipfile.BadZipFile, subprocess.SubprocessError):
        print(
            json.dumps(
                {
                    "status": "REJECTED",
                    "message": "Check the archive, trusted hash/signature and new destination.",
                }
            )
        )
        raise SystemExit(2) from None


if __name__ == "__main__":
    main()
