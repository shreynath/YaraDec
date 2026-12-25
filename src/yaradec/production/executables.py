"""Read file-backed executable extents only. Never map or execute submitted code."""

from __future__ import annotations

import struct
from dataclasses import dataclass


@dataclass(frozen=True)
class Extent:
    offset: int
    size: int
    label: str


def _check(data: bytes, offset: int, size: int) -> None:
    if offset < 0 or size < 0 or offset + size > len(data):
        raise ValueError("container extent outside file")


def extents(data: bytes, kind: str, limit: int) -> list[Extent]:
    result: list[Extent] = []

    def add(offset: int, size: int, label: str) -> None:
        _check(data, offset, size)
        if len(result) >= limit:
            raise ValueError("executable extent count exceeded")
        if size:
            result.append(Extent(offset, size, label))

    if kind == "PE":
        _check(data, 0, 64)
        pe = struct.unpack_from("<I", data, 60)[0]
        _check(data, pe, 24)
        if data[pe : pe + 4] != b"PE\0\0":
            raise ValueError("invalid PE signature")
        count = struct.unpack_from("<H", data, pe + 6)[0]
        opt_size = struct.unpack_from("<H", data, pe + 20)[0]
        table = pe + 24 + opt_size
        _check(data, table, count * 40)
        if count > limit:
            raise ValueError("PE section count exceeded")
        mappings = []
        for i in range(count):
            base = table + i * 40
            virtual_size, rva, raw_size, offset = struct.unpack_from("<IIII", data, base + 8)
            _check(data, offset, raw_size)
            # VirtualSize is the declared logical section extent; raw alignment is not data.
            size = min(virtual_size or raw_size, raw_size)
            add(offset, size, f"PE.section[{i}]")
            mappings.append((rva, raw_size, offset))

        def resolve(rva: int, size: int) -> int:
            found = [
                off + rva - start
                for start, length, off in mappings
                if start <= rva and rva + size <= start + length
            ]
            if len(found) != 1:
                raise ValueError("ambiguous/unmapped resource RVA")
            return found[0]

        if opt_size >= 2:
            magic = struct.unpack_from("<H", data, pe + 24)[0]
            dd = pe + 24 + (112 if magic == 0x20B else 96)
            if magic in (0x10B, 0x20B) and dd + 24 <= table:
                resource_rva, resource_size = struct.unpack_from("<II", data, dd + 16)
                if resource_rva and resource_size:
                    root = resolve(resource_rva, resource_size)
                    seen: set[int] = set()

                    def walk(relative: int, depth: int, label: str) -> None:
                        if depth > 4 or relative in seen or len(seen) >= limit:
                            raise ValueError("cyclic or oversized PE resource tree")
                        seen.add(relative)
                        if relative + 16 > resource_size:
                            raise ValueError("resource directory outside extent")
                        base = root + relative
                        a, b = struct.unpack_from("<HH", data, base + 12)
                        if a + b > limit or relative + 16 + (a + b) * 8 > resource_size:
                            raise ValueError("resource entries outside extent")
                        for j in range(a + b):
                            name, target = struct.unpack_from("<II", data, base + 16 + j * 8)
                            path = f"{label}/{name}"
                            if target & 0x80000000:
                                walk(target & 0x7FFFFFFF, depth + 1, path)
                            else:
                                if target + 16 > resource_size:
                                    raise ValueError("resource data entry outside extent")
                                rva, size = struct.unpack_from("<II", data, root + target)
                                add(resolve(rva, size), size, path)

                    walk(0, 0, "PE.resource")
    elif kind == "ELF":
        _check(data, 0, 16)
        if data[4] not in (1, 2) or data[5] not in (1, 2):
            raise ValueError("unsupported ELF class or byte order")
        endian = "<" if data[5] == 1 else ">"
        wide = data[4] == 2
        _check(data, 0, 64 if wide else 52)
        shoff = struct.unpack_from(endian + ("Q" if wide else "I"), data, 40 if wide else 32)[0]
        entsize, count = struct.unpack_from(endian + "HH", data, 58 if wide else 46)
        if count > limit or (count and entsize < (64 if wide else 40)):
            raise ValueError("invalid ELF section table")
        _check(data, shoff, entsize * count)
        for i in range(count):
            base = shoff + i * entsize
            typ = struct.unpack_from(endian + "I", data, base + 4)[0]
            if typ not in (0, 8):  # NULL and NOBITS do not occupy file bytes
                off, size = struct.unpack_from(
                    endian + ("QQ" if wide else "II"), data, base + (24 if wide else 16)
                )
                add(off, size, f"ELF.section[{i}]")
        phoff = struct.unpack_from(endian + ("Q" if wide else "I"), data, 32 if wide else 28)[0]
        entsize, count = struct.unpack_from(endian + "HH", data, 54 if wide else 42)
        if count > limit or (count and entsize < (56 if wide else 32)):
            raise ValueError("invalid ELF program table")
        _check(data, phoff, entsize * count)
        for i in range(count):
            base = phoff + i * entsize
            if struct.unpack_from(endian + "I", data, base)[0] == 1:
                off = struct.unpack_from(
                    endian + ("Q" if wide else "I"), data, base + (8 if wide else 4)
                )[0]
                size = struct.unpack_from(
                    endian + ("Q" if wide else "I"), data, base + (32 if wide else 16)
                )[0]
                add(off, size, f"ELF.segment[{i}]")
    elif kind == "Mach-O":
        magic = data[:4]
        endian = "<" if magic in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe") else ">"
        wide = magic in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf")
        base = 32 if wide else 28
        _check(data, 0, base)
        count, total = struct.unpack_from(endian + "II", data, 16)
        _check(data, base, total)
        end = base + total
        if count > limit:
            raise ValueError("Mach-O load command limit")
        for i in range(count):
            _check(data, base, 8)
            cmd, size = struct.unpack_from(endian + "II", data, base)
            if size < 8 or base + size > end:
                raise ValueError("invalid Mach-O load command")
            if cmd in (1, 0x19):
                w = cmd == 0x19
                header, stride = (72, 80) if w else (56, 68)
                if size < header:
                    raise ValueError("truncated Mach-O segment")
                n = struct.unpack_from(endian + "I", data, base + (64 if w else 48))[0]
                if n > limit or header + n * stride > size:
                    raise ValueError("invalid Mach-O section table")
                for j in range(n):
                    s = base + header + j * stride
                    length = struct.unpack_from(
                        endian + ("Q" if w else "I"), data, s + (40 if w else 36)
                    )[0]
                    off = struct.unpack_from(endian + "I", data, s + (48 if w else 40))[0]
                    flags = struct.unpack_from(endian + "I", data, s + (64 if w else 56))[0]
                    if flags & 0xFF not in (1, 0xC, 0x12):
                        add(off, length, f"Mach-O.section[{i}:{j}]")
            base += size
    return result
