"""Assemble source-backed format and compile-order facts without native loading."""

import hashlib
import json
import struct
from pathlib import Path

from scripts.phase20_audit import CANDIDATE, ORIGINAL

from yaradec.legacy.opcodes_v19 import OPCODES

ROOT = Path("build/phase23")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    order = {}
    for name, path in [("original", ORIGINAL), ("candidate", CANDIDATE)]:
        data = path.read_bytes()
        assert data[:6] == b"YARA\x15\x0c"
        secs = [struct.unpack_from("<QI", data, 6 + 12 * i) for i in range(12)]

        def string_ref(position):
            section, offset = struct.unpack_from("<II", data, position)
            start = secs[section][0] + offset
            end = data.index(b"\0", start, start + 1024 * 1024)
            return data[start:end].decode("utf8", errors="surrogateescape")

        namespaces = [string_ref(secs[0][0] + i) for i in range(0, secs[0][1], 16)]
        nrules = struct.unpack_from("<I", data, secs[11][0])[0]
        groups = []
        for i in range(nrules):
            section, offset = struct.unpack_from("<II", data, secs[1][0] + i * 56 + 48)
            assert section == 0 and offset % 16 == 0
            ns = namespaces[offset // 16]
            if not groups or groups[-1]["namespace"] != ns:
                groups.append({"namespace": ns, "first_rule_index": i, "rules": 0})
            groups[-1]["rules"] += 1
        order[name] = {
            "sha256": digest(path),
            "namespace_table": namespaces,
            "serialized_rule_groups": groups,
            "producer_add_file_calls": "UNESTABLISHED"
            if name == "original"
            else "source-bundle manifest order",
        }
    manifest = Path("build/phase19_2/source-bundle/manifest.json")
    files = json.loads(manifest.read_text())["files"]
    assert [x["namespace"] for x in files] == [
        g["namespace"] for g in order["candidate"]["serialized_rule_groups"]
    ]
    order["candidate_manifest_sha256"] = digest(manifest)
    order["candidate_manifest_files"] = [
        {"ordinal": i, "namespace": r["namespace"], "file": r["file"], "sha256": r["sha256"]}
        for i, r in enumerate(files)
    ]
    order["interpretation"] = (
        "OP_IMPORT has a global module operand, no namespace operand. Followi"
        "ng-rule relationships are serialized associations, not proof of prod"
        "ucer source file boundaries."
    )
    (ROOT / "imports/compilation-order.json").write_text(json.dumps(order, indent=2) + "\n")
    upstream = ROOT / "legacy/upstream"
    spec = {
        "schema": "yaradec.v19-specification/v1",
        "compiler": "4.2.0",
        "commit": "136794355c51242b595af42309a234846d534e8b",
        "architecture": "aarch64 little endian",
        "header_bytes": 6,
        "section_entry_bytes": 12,
        "sections": 12,
        "reference_bytes": 8,
        "record_strides": {
            "rule": 48,
            "string": 56,
            "namespace": 16,
            "external": 24,
            "metadata": 32,
            "AC_match": 40,
        },
        "rule_offsets": {
            "flags": 0,
            "num_atoms": 4,
            "identifier": 8,
            "tags": 16,
            "metas": 24,
            "strings": 32,
            "namespace": 40,
        },
        "absent_field": "required_strings (reported -1, not invented or used for validation)",
        "relocations": (
            "uint32 section and uint32 relative offset pairs, trailing serialized"
            " pointer-site list; null=(UINT32_MAX,UINT32_MAX)"
        ),
        "serialization": (
            "packed header/buffer table; canonical contiguous sections; v19 alone"
            " does not identify compiler minor/patch/build"
        ),
        "condition_opcodes": {
            str(k): {"name": v.name, "operand": v.operand.value, "flow": v.flow.value}
            for k, v in OPCODES.items()
        },
        "pattern_format": (
            "MATCH-terminated RE byte programs; fixed operand widths from 4.2.0 r"
            "e.h/re.c; 0xAE/0xAF absent and rejected"
        ),
        "unsupported": [
            "legacy loops",
            "zero quantifiers",
            "expression depth above 128",
            "unknown opcode or pattern variants",
            "unknown serialized external types",
        ],
        "separation": (
            "explicit yaradec.legacy.v19 and legacy-recover; modern parser still rejects v19"
        ),
        "stage_E": (
            "nine byte-identical internal fixture pairs; one fixed-length-regex f"
            "lag difference with finite agreement; six published post-adaptation "
            "exact byte identities"
        ),
        "source_hashes": {
            str(p.relative_to(upstream)): digest(p) for p in upstream.rglob("*") if p.is_file()
        },
        "independent_layout_oracle": {
            "path": "build/phase23/legacy/layout-toolchain-final.txt",
            "sha256": digest(ROOT / "legacy/layout-toolchain-final.txt"),
        },
        "process_scan_limit": (
            "Untouched 4.2.0 treats zero-major-device, nonresident file mappings "
            "as anonymous and skips absent pagemap pages. Normal disk-volume suit"
            "e passes; process scanning on overlay remains affected. Validation u"
            "ses yr_rules_scan_mem."
        ),
    }
    (ROOT / "legacy/format-specification.json").write_text(json.dumps(spec, indent=2) + "\n")
    print({side: len(order[side]["serialized_rule_groups"]) for side in ("original", "candidate")})


if __name__ == "__main__":
    main()
