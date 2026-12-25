"""Independently read external defaults from pinned v21 serialized arenas."""

from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def read(path: Path) -> dict[str, object]:
    data = path.read_bytes()
    assert data[:6] == b"YARA\x15\x0c"
    sections = [struct.unpack_from("<QI", data, 6 + i * 12) for i in range(12)]
    for start, size in sections:
        assert start >= 150 and start + size <= len(data)

    def cstring(reference: bytes) -> str:
        section, offset = struct.unpack("<II", reference)
        assert section < 12
        start, size = sections[section]
        assert offset < size
        end = data.find(b"\0", start + offset, start + size)
        assert end >= start + offset
        return data[start + offset : end].decode("utf-8")

    start, size = sections[4]
    assert size % 24 == 0
    records = []
    for offset in range(start, start + size, 24):
        kind = struct.unpack_from("<i", data, offset)[0]
        if kind == 0:
            break
        identifier = cstring(data[offset + 16 : offset + 24])
        if kind in (4, 5):
            value = cstring(data[offset + 8 : offset + 16])
        elif kind == 1:
            value = struct.unpack_from("<d", data, offset + 8)[0]
        elif kind in (2, 3):
            value = struct.unpack_from("<q", data, offset + 8)[0]
        else:
            raise ValueError(f"unsupported external type {kind}")
        records.append({"type": kind, "identifier": identifier, "value": value})
    return {"sha256": hashlib.sha256(data).hexdigest(), "externals": records}


def main() -> None:
    original = ROOT / (
        "build/phase16/public-artifacts/objects/sha256/f4/"
        "f4a8624adcff972e6695672196d3c58c78595527685ea22e5a27402234522700"
    )
    left = read(original)
    right = read(ROOT / "build/phase19_2/recompiled.yarc")
    result = {
        "schema": "yaradec.phase21-external-defaults/v1",
        "original": left,
        "candidate": right,
        "equal": left["externals"] == right["externals"],
        "method": "standalone struct parser; no primary decoder imports; dereference strings",
        "scope": "external names, types, defaults only; not whole-artifact equivalence",
    }
    assert result["equal"]
    (ROOT / "build/phase21/verifier-controls/mailstrix-defaults-independent.json").write_text(
        json.dumps(result, indent=2) + "\n"
    )
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
