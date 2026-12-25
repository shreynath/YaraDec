"""Static Mailstrix audit. Does not load the artifact with libyara."""

from __future__ import annotations

import hashlib
import json
import struct
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, "src")

from yaradec.binary.format import EXTERNAL_VARIABLES
from yaradec.binary.parser import parse_compiled_file
from yaradec.binary.structures import decode_ruleset
from yaradec.disassembler.decoder import disassemble
from yaradec.limits import LARGE_ARTIFACT

ARTIFACT = Path(
    "build/phase16/public-artifacts/objects/sha256/f4/"
    "f4a8624adcff972e6695672196d3c58c78595527685ea22e5a27402234522700"
)
MANIFEST = Path("build/phase18/mailstrix-bundle/manifest.json")
OUT = Path("build/phase19/static-audit.json")


def _external_values(arena) -> list[dict[str, object]]:
    blob = arena.section(EXTERNAL_VARIABLES).data
    sites = arena.relocations.sites(EXTERNAL_VARIABLES)
    rows = []
    for index in range(len(blob) // 24):
        base = index * 24
        (type_code,) = struct.unpack_from("<i", blob, base)
        if type_code == 0:
            rows.append({"index": index, "type_code": 0, "role": "null-sentinel"})
            continue
        value = blob[base + 8 : base + 16]
        identifier_is_reloc = (base + 16) in sites
        value_is_reloc = (base + 8) in sites
        rows.append(
            {
                "index": index,
                "type_code": type_code,
                "value_is_relocation": value_is_reloc,
                "identifier_is_relocation": identifier_is_reloc,
                "value_bytes_hex": value.hex(),
                "value_is_zero": value == b"\x00" * 8,
            }
        )
    return rows


def main() -> None:
    data = ARTIFACT.read_bytes()
    arena = parse_compiled_file(
        data,
        max_file_bytes=LARGE_ARTIFACT.max_file_bytes,
        max_relocations=LARGE_ARTIFACT.max_relocations,
    )
    ruleset = decode_ruleset(arena, retain_pattern_evidence=False)
    instructions = disassemble(arena, max_instructions=4_000_000)
    by_index = {rule.index: rule for rule in ruleset.rules}
    names: dict[str, set[str]] = defaultdict(set)
    for rule in ruleset.rules:
        names[rule.identifier].add(rule.namespace)
    used_namespaces = {rule.namespace for rule in ruleset.rules}
    empty = [name for name in ruleset.namespaces if name not in used_namespaces]
    current = None
    classified = Counter()
    ambiguous_rows = []
    cross_rows = []
    for item in instructions:
        if item.name == "OP_INIT_RULE":
            current = item.rule_index
            continue
        if item.name not in {"OP_PUSH_RULE", "OP_MATCH_RULE"} or item.rule_index is None:
            continue
        source = by_index.get(current)
        target = by_index.get(item.rule_index)
        if source is None or target is None:
            classified["unresolved-index"] += 1
            continue
        same = source.namespace == target.namespace
        owners = names[target.identifier]
        if same and len(owners) == 1:
            classified["same-namespace-unique-name"] += 1
        elif same and len(owners) > 1:
            classified["same-namespace-name-also-elsewhere"] += 1
            ambiguous_rows.append(
                {
                    "opcode": item.name,
                    "from_namespace": source.namespace,
                    "from_rule": source.identifier,
                    "target_index": target.index,
                    "target_namespace": target.namespace,
                    "target_rule": target.identifier,
                    "name_owner_count": len(owners),
                    "binding": "compiled index is the rule in the same namespace",
                }
            )
        elif not same:
            classified["cross-namespace"] += 1
            cross_rows.append(
                {
                    "opcode": item.name,
                    "from_namespace": source.namespace,
                    "from_rule": source.identifier,
                    "target_index": target.index,
                    "target_namespace": target.namespace,
                    "target_rule": target.identifier,
                }
            )
        else:
            classified["other"] += 1
    manifest = json.loads(MANIFEST.read_text())
    bundle_root = MANIFEST.parent / "namespaces"
    hash_mismatches = []
    missing = []
    rendered = 0
    for item in manifest["files"]:
        path = bundle_root / item["file"]
        rendered += item["rules_rendered"]
        if not path.is_file():
            missing.append(item["file"])
            continue
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        if digest != item["sha256"]:
            hash_mismatches.append(item["file"])
    present = {path.name for path in bundle_root.glob("*.yar")}
    expected = {item["file"] for item in manifest["files"]}
    report = {
        "schema": "yaradec.phase19-static-audit/v1",
        "artifact_sha256": hashlib.sha256(data).hexdigest(),
        "artifact_bytes": len(data),
        "relocations": len(arena.relocations),
        "rules": len(ruleset.rules),
        "strings": sum(len(rule.strings) for rule in ruleset.rules),
        "namespace_records": len(ruleset.namespaces),
        "namespaces_with_rules": len(used_namespaces),
        "namespaces_without_rules": len(empty),
        "empty_namespace_names": empty,
        "instructions": len(instructions),
        "externals": [
            {"type": item.type_name, "identifier": item.identifier} for item in ruleset.externals
        ],
        "external_value_slots": _external_values(arena),
        "rule_reference_classes": dict(classified),
        "same_namespace_name_collisions": ambiguous_rows,
        "cross_namespace_references": cross_rows,
        "bundle_files": len(expected),
        "bundle_files_on_disk": len(present),
        "bundle_extra_files": sorted(present - expected),
        "bundle_missing_files": missing,
        "bundle_hash_mismatches": hash_mismatches,
        "bundle_rules_rendered_sum": rendered,
        "bundle_bytes": sum(path.stat().st_size for path in bundle_root.glob("*.yar")),
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(report, indent=2) + "\n")
    printable = {
        key: report[key]
        for key in report
        if key
        not in {
            "same_namespace_name_collisions",
            "cross_namespace_references",
            "empty_namespace_names",
        }
    }
    printable["collision_count"] = len(ambiguous_rows)
    printable["cross_count"] = len(cross_rows)
    printable["empty_namespace_count"] = len(empty)
    print(json.dumps(printable, indent=2))


if __name__ == "__main__":
    main()
