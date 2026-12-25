"""Exploratory v19 static records, transcribed from pinned 4.2.0 headers.

No native loading, condition decoding, IR recovery, source generation, or semantic
acceptance. Not registered as a supported backend in the production parser.
"""

import hashlib
import json
import struct
from pathlib import Path


def inspect(path: Path):
    if path.stat().st_size > 64 * 1024**2:
        raise ValueError("64 MiB research bound exceeded")
    data = path.read_bytes()
    if data[:6] != b"YARA\x13\x0c" or len(data) < 150:
        raise ValueError("requires version 19, twelve sections")
    sections = [struct.unpack_from("<QI", data, 6 + 12 * i) for i in range(12)]
    cursor = 150
    for offset, size in sections:
        if offset != cursor or offset + size > len(data):
            raise ValueError("invalid section bounds/order")
        cursor += size
    if (len(data) - cursor) % 8 or (len(data) - cursor) // 8 > 2_000_000:
        raise ValueError("invalid relocation tail")
    for section, offset in struct.iter_unpack("<II", data[cursor:]):
        if section >= 12 or offset + 8 > sections[section][1]:
            raise ValueError("relocation site invalid")
        target, relative = struct.unpack_from("<II", data, sections[section][0] + offset)
        if (target, relative) != (0xFFFFFFFF, 0xFFFFFFFF):
            if target >= 12 or relative >= sections[target][1]:
                raise ValueError("relocation target invalid")

    def text(section, offset):
        target, relative = struct.unpack_from("<II", data, sections[section][0] + offset)
        if target != 5 or relative >= sections[5][1]:
            raise ValueError("string pool reference invalid")
        start = sections[5][0] + relative
        end = data.find(b"\0", start, min(start + 1024**2, sum(sections[5])))
        if end < 0:
            raise ValueError("unterminated identifier")
        return data[start:end].decode("utf8", errors="surrogateescape")

    if sections[0][1] % 16 or sections[1][1] % 48 or sections[3][1] % 56:
        raise ValueError("v19 records misaligned")
    if sections[11][1] != 12:
        raise ValueError("summary layout unsupported")
    nrules, nstrings, nspaces = struct.unpack_from("<III", data, sections[11][0])
    if sections[1][1] != (nrules + 1) * 48 or sections[3][1] != nstrings * 56:
        raise ValueError("summary/record count discrepancy")
    if sections[0][1] != nspaces * 16:
        raise ValueError("namespace summary discrepancy")
    names = [text(0, i * 16) for i in range(nspaces)]
    rules = []
    for i in range(nrules):
        base = sections[1][0] + i * 48
        target, offset = struct.unpack_from("<II", data, base + 40)
        if target != 0 or offset % 16 or offset // 16 >= nspaces:
            raise ValueError("rule namespace invalid")
        rules.append(
            {
                "namespace": names[offset // 16],
                "identifier": text(1, i * 48 + 8),
                "flags": struct.unpack_from("<I", data, base)[0],
            }
        )
    if struct.unpack_from("<I", data, sections[1][0] + nrules * 48)[0] != 4:
        raise ValueError("rule terminator invalid")
    return {
        "sha256": hashlib.sha256(data).hexdigest(),
        "bytes": len(data),
        "arena_version": 19,
        "rules": nrules,
        "strings": nstrings,
        "namespaces": nspaces,
        "records": rules,
        "relocations": (len(data) - cursor) // 8,
        "status": "EXPLORATORY_STATIC_RECORDS_ONLY",
        "source_rendering": "NOT_ATTEMPTED",
        "semantic_acceptance": "UNSUPPORTED",
        "actual_producer_compiler": "UNESTABLISHED",
    }


def main():
    inventory = json.loads(Path("build/phase21/acquisition/inventory.json").read_text())
    inputs = []
    for value in inventory.values():
        if isinstance(value, list):
            inputs.extend(r for r in value if isinstance(r, dict) and r.get("arena_version") == 19)
    output = []
    for item in inputs:
        path = Path(
            item.get("stored_object", "build/phase21/acquisition/objects/" + item["sha256"])
        )
        try:
            result = inspect(path)
        except ValueError as exc:
            result = {"status": "STATIC_REJECTED", "error": str(exc)}
        output.append({"acquisition": item, "static": result})
    Path("build/phase22/legacy/packgenome-static.json").write_text(
        json.dumps(output, indent=2) + "\n"
    )
    print(
        [{k: r["static"].get(k) for k in ("status", "rules", "strings", "error")} for r in output]
    )


if __name__ == "__main__":
    main()
