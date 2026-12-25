"""Bounded, static discovery with externally justified stream boundaries."""

from __future__ import annotations

import gzip
import io
import stat
import struct
import tarfile
import time
import zipfile
from pathlib import PurePosixPath
from typing import BinaryIO, Protocol

from yaradec.binary.parser import parse_compiled_file
from yaradec.errors import ResourceLimit, YaraDecError
from yaradec.production.backends import select_backend
from yaradec.production.executables import extents
from yaradec.production.models import Candidate, DiscoveryReport, LimitError, Policy, Status, digest


class Readable(Protocol):
    def read(self, size: int = -1) -> bytes: ...


def container_type(data: bytes) -> str:
    if data.startswith(b"YARA"):
        return "classic-yara-arena"
    if data.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        return "ZIP"
    if data.startswith(b"\x1f\x8b"):
        return "GZIP"
    if len(data) >= 512 and data[257:262] == b"ustar":
        return "TAR"
    if data.startswith(b"MZ"):
        return "PE"
    if data.startswith(b"\x7fELF"):
        return "ELF"
    if data[:4] in (
        b"\xcf\xfa\xed\xfe",
        b"\xce\xfa\xed\xfe",
        b"\xfe\xed\xfa\xcf",
        b"\xfe\xed\xfa\xce",
    ):
        return "Mach-O"
    if data.startswith((b"7z\xbc\xaf", b"Rar!", b"\xca\xfe\xba\xbe", b"\xfd7zXZ", b"BZh")):
        return "unsupported"
    return "raw"


class Discovery:
    def __init__(self, data: bytes, policy: Policy) -> None:
        self.policy = policy
        self.deadline = time.monotonic() + policy.job_seconds
        self.total = 0
        self.entries = 0
        self.report = DiscoveryReport(digest(data), len(data), container_type(data), Status.ABSENT)

    def check(self) -> None:
        if time.monotonic() > self.deadline:
            raise LimitError("discovery deadline exceeded")

    def candidate(
        self, data: bytes, parent: str, path: list[str], offset: int, bounded: bool, method: str
    ) -> None:
        self.check()
        if len(self.report.candidates) >= self.policy.max_candidates:
            raise LimitError("candidate count exceeded")
        c = Candidate(
            parent, path, offset, len(data) if bounded else None, Status.POSSIBLE, evidence=[method]
        )
        self.report.candidates.append(c)
        if len(data) < 6:
            c.status = Status.CORRUPT if bounded else Status.POSSIBLE
            return
        c.arena_version, c.section_count = data[4:6]
        if not bounded:
            c.status = Status.AMBIGUOUS
            c.limitations.append("No independently established end of relocation stream")
            return
        c.boundary_confidence = "declared-extent"
        if c.arena_version != 21:
            c.status = Status.VERSION
            c.limitations.append("Version byte observed; unsupported layout was not validated")
            return
        if len(data) > self.policy.max_artifact_bytes:
            c.status = Status.LIMIT
            return
        backend = select_backend(c.arena_version, c.section_count)
        if backend is None:
            c.status = Status.CORRUPT
            return
        try:
            arena = parse_compiled_file(
                data,
                max_file_bytes=self.policy.max_artifact_bytes,
                max_relocations=self.policy.max_relocations,
            )
            summary = arena.sections[11].data
            if len(summary) != 12:
                raise ValueError("invalid summary size")
            rules, patterns, namespaces = struct.unpack("<III", summary)
            if rules > self.policy.max_rules or patterns > self.policy.max_patterns:
                raise LimitError("rule/pattern budget exceeded")
            if len(arena.sections[0].data) != namespaces * 16:
                raise ValueError("namespace count disagrees with summary")
            if len(arena.sections[1].data) != (rules + 1) * 56:
                raise ValueError("rule count/sentinel disagrees with summary")
            if len(arena.sections[3].data) != patterns * 56:
                raise ValueError("pattern count disagrees with summary")
            if not arena.sections[6].data or arena.sections[6].data[-1] != 255:
                raise ValueError("missing condition halt")
            if arena.relocations.has_duplicate_sites():
                raise ValueError("duplicate relocation sites")
        except (LimitError, ResourceLimit) as exc:
            c.status = Status.LIMIT
            c.limitations.append(str(exc))
            return
        except (YaraDecError, ValueError, struct.error) as exc:
            c.status = Status.CORRUPT
            c.structural_validation = "failed"
            c.limitations.append(str(exc))
            return
        c.status = Status.SUPPORTED
        c.backend = backend.id
        c.byte_order = backend.byte_order
        c.sha256 = digest(data)
        c.data = data
        c.format_confidence = "structural"
        c.structural_validation = "arena-and-summary-passed"
        c.evidence.extend(
            [
                "canonical section extents",
                "relocation sites and targets",
                "summary/record counts",
                "condition halt",
                "unique relocation sites",
            ]
        )
        c.limitations.append("Structural validity is not safety to load in libyara")

    def member(self, stream: Readable, parent_size: int) -> bytes:
        remaining = min(
            self.policy.max_input_bytes,
            self.policy.max_total_bytes - self.total,
            max(parent_size, 1) * self.policy.max_ratio,
        )
        data = stream.read(remaining + 1)
        self.check()
        if len(data) > remaining:
            raise LimitError("archive expansion/total-byte budget exceeded")
        self.total += len(data)
        return data

    def name(self, name: str) -> None:
        p = PurePosixPath(name.replace("\\", "/"))
        if p.is_absolute() or ".." in p.parts or ":" in name or "\0" in name:
            raise ValueError("unsafe archive member path")
        self.entries += 1
        if self.entries > self.policy.max_entries:
            raise LimitError("archive entry count exceeded")

    def visit(self, data: bytes, path: list[str], depth: int) -> None:
        self.check()
        kind, parent = container_type(data), digest(data)
        self.report.lineage.append(
            {"path": path, "sha256": parent, "size": len(data), "container_type": kind}
        )
        if kind == "classic-yara-arena":
            self.candidate(data, parent, path, 0, True, "complete file/member stream")
        elif kind in ("ZIP", "TAR", "GZIP"):
            if depth >= self.policy.max_depth:
                raise LimitError("archive nesting depth exceeded")
            if kind == "ZIP":
                # Reject huge central directories before ZipFile allocates entry objects.
                end = data.rfind(b"PK\x05\x06", max(0, len(data) - 65557))
                if end < 0 or end + 22 > len(data):
                    raise ValueError("missing ZIP end record")
                disk, cd_disk, on_disk, count, cd_size, cd_off, comment = struct.unpack_from(
                    "<4H2IH", data, end + 4
                )
                if disk or cd_disk or on_disk != count or count == 65535:
                    raise ValueError("multidisk/ZIP64 unsupported")
                if count > self.policy.max_entries - self.entries:
                    raise LimitError("ZIP entry count exceeded")
                if end + 22 + comment != len(data) or cd_off + cd_size != end:
                    raise ValueError("ambiguous ZIP extent")
                with zipfile.ZipFile(io.BytesIO(data)) as z:
                    for item in z.infolist():
                        self.check()
                        self.name(item.filename)
                        mode = item.external_attr >> 16
                        if item.flag_bits & 1 or stat.S_ISLNK(mode):
                            raise ValueError("encrypted/symlink ZIP member rejected")
                        if stat.S_IFMT(mode) not in (0, stat.S_IFREG, stat.S_IFDIR):
                            raise ValueError("special ZIP member rejected")
                        if item.is_dir():
                            continue
                        if item.file_size > max(item.compress_size, 1) * self.policy.max_ratio:
                            raise LimitError("ZIP member expansion ratio exceeded")
                        with z.open(item) as stream:
                            member = self.member(stream, item.compress_size)
                        self.visit(member, path + [item.filename], depth + 1)
            elif kind == "TAR":
                with tarfile.open(fileobj=io.BytesIO(data), mode="r|") as t:
                    for entry in t:
                        self.check()
                        self.name(entry.name)
                        if entry.isdir():
                            continue
                        if not entry.isreg() or entry.issparse():
                            raise ValueError("TAR links/special/sparse members rejected")
                        tar_stream = t.extractfile(entry)
                        if tar_stream is None:
                            raise ValueError("unreadable TAR member")
                        with tar_stream:
                            member = self.member(tar_stream, len(data))
                        self.visit(member, path + [entry.name], depth + 1)
            else:
                self.name("gzip-stream")
                with gzip.GzipFile(fileobj=io.BytesIO(data)) as gz_stream:
                    member = self.member(gz_stream, len(data))
                self.visit(member, path + ["gzip-stream"], depth + 1)
        elif kind in ("PE", "ELF", "Mach-O"):
            regions = extents(data, kind, self.policy.max_entries)
            accepted: list[tuple[int, int]] = []
            for e in sorted(regions, key=lambda e: e.size):
                if any(a <= e.offset and e.offset + e.size <= b for a, b in accepted):
                    continue
                chunk = data[e.offset : e.offset + e.size]
                if chunk.startswith(b"YARA"):
                    self.candidate(
                        chunk,
                        parent,
                        path + [e.label],
                        e.offset,
                        True,
                        "container-declared file-backed extent",
                    )
                    if self.report.candidates[-1].status == Status.SUPPORTED:
                        accepted.append((e.offset, e.offset + e.size))
            start = 0
            while (pos := data.find(b"YARA", start)) >= 0:
                start = pos + 4
                if any(a <= pos < b for a, b in accepted):
                    continue
                if any(
                    c.parent_sha256 == parent and c.offset == pos for c in self.report.candidates
                ):
                    continue
                self.candidate(
                    data[pos : pos + 6],
                    parent,
                    path,
                    pos,
                    False,
                    "signature outside an independently bounded artifact",
                )
        elif kind == "unsupported":
            self.report.diagnostics.append("UNSUPPORTED_CONTAINER: " + "/".join(path))
        else:
            start = 0
            while (pos := data.find(b"YARA", start)) >= 0:
                start = pos + 4
                self.candidate(
                    data[pos : pos + 6],
                    parent,
                    path,
                    pos,
                    False,
                    "incidental magic; no container boundary evidence",
                )


def detect_artifacts(input_stream: BinaryIO, policy: Policy | None = None) -> DiscoveryReport:
    policy = policy or Policy()
    data = input_stream.read(policy.max_input_bytes + 1)
    if len(data) > policy.max_input_bytes:
        return DiscoveryReport(
            "",
            len(data),
            "unknown",
            Status.LIMIT,
            diagnostics=["input size exceeded; SHA-256 not computed"],
        )
    work = Discovery(data, policy)
    try:
        work.visit(data, [], 0)
    except LimitError as exc:
        work.report.status = Status.LIMIT
        work.report.diagnostics.append(str(exc))
        return work.report
    except (
        ValueError,
        OSError,
        EOFError,
        struct.error,
        zipfile.BadZipFile,
        tarfile.TarError,
        NotImplementedError,
        RuntimeError,
    ) as exc:
        work.report.status = Status.CONTAINER
        work.report.diagnostics.append(f"container rejected: {type(exc).__name__}: {exc}")
        return work.report
    statuses = {c.status for c in work.report.candidates}
    for status in (
        Status.LIMIT,
        Status.SUPPORTED,
        Status.CORRUPT,
        Status.VERSION,
        Status.AMBIGUOUS,
        Status.POSSIBLE,
    ):
        if status in statuses:
            work.report.status = status
            break
    if work.report.diagnostics and work.report.status == Status.ABSENT:
        work.report.status = Status.CONTAINER
    return work.report
