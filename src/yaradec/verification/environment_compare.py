"""Independent v21 external/default and declared scan-environment comparison.

Only the standard library is used. Layouts are transcribed from pinned YARA
4.5.2/4.5.8 types.h and arena.h. Values are dereferenced, never compared as
addresses. This is a separate layer from per-rule structural correspondence.
"""

from __future__ import annotations

import hashlib
import math
import struct
from collections import Counter
from pathlib import Path
from typing import Any

EQUAL = "EXTERNAL_DEFAULTS_EQUAL"
DIFFER = "EXTERNAL_DEFAULTS_DIFFER"
TYPES_DIFFER = "EXTERNAL_TYPES_DIFFER"
UNAVAILABLE = "EXTERNAL_VALUES_UNAVAILABLE"
UNSUPPORTED = "EXTERNAL_COMPARISON_UNSUPPORTED"
TYPES = {1: "float", 2: "integer", 3: "boolean", 4: "string"}
UNDEFINED = 0xFFFABADAFABADAFF
MAX_BYTES = 256 * 1024 * 1024
MAX_STRING = 1024 * 1024


class ExternalReadError(ValueError):
    def __init__(self, status: str, message: str) -> None:
        super().__init__(message)
        self.status = status


def read_environment(path: Path) -> dict[str, Any]:
    """Read globals independently; malformed/unsupported values cannot compare equal."""
    if path.stat().st_size > MAX_BYTES:
        raise ExternalReadError(UNAVAILABLE, "input exceeds bounded environment reader")
    data = path.read_bytes()
    if data[:6] != b"YARA\x15\x0c":
        raise ExternalReadError(
            UNSUPPORTED, "only source-validated v21/12-section arenas supported"
        )
    if len(data) < 150:
        raise ExternalReadError(UNAVAILABLE, "truncated section table")
    sections = [struct.unpack_from("<QI", data, 6 + 12 * i) for i in range(12)]
    cursor = 150
    for offset, size in sections:
        if offset != cursor or offset + size > len(data):
            raise ExternalReadError(UNAVAILABLE, "noncontiguous or out-of-bounds section")
        cursor += size
    if (len(data) - cursor) % 8 or (len(data) - cursor) // 8 > 8_000_000:
        raise ExternalReadError(UNAVAILABLE, "invalid or excessive relocation tail")
    required: set[tuple[int, int]] = set()

    def string(section: int, offset: int) -> tuple[str, str]:
        base, size = sections[section]
        if offset < 0 or offset + 8 > size:
            raise ExternalReadError(UNAVAILABLE, "reference site out of bounds")
        required.add((section, offset))
        target, relative = struct.unpack_from("<II", data, base + offset)
        if target != 5 or relative >= sections[5][1]:
            raise ExternalReadError(UNAVAILABLE, "string reference outside SZ_POOL")
        start = sections[5][0] + relative
        end = data.find(b"\0", start, min(sections[5][0] + sections[5][1], start + MAX_STRING + 1))
        if end < 0:
            raise ExternalReadError(UNAVAILABLE, "unterminated or oversized string")
        raw = data[start:end]
        return raw.hex(), raw.decode("utf-8", errors="surrogateescape")

    base, size = sections[4]
    if size < 24 or size % 24:
        raise ExternalReadError(UNAVAILABLE, "external table lacks full records/terminator")
    externals: dict[str, Any] = {}
    terminated = False
    for offset in range(0, size, 24):
        kind = struct.unpack_from("<i", data, base + offset)[0]
        if kind == 0:
            if offset != size - 24:
                raise ExternalReadError(UNSUPPORTED, "early external terminator")
            terminated = True
            break
        if kind not in TYPES:
            raise ExternalReadError(UNSUPPORTED, f"external type {kind} is not a serialized scalar")
        _, name = string(4, offset + 16)
        if not name or name in externals:
            raise ExternalReadError(UNSUPPORTED, "empty/duplicate external identifier")
        raw = data[base + offset + 8 : base + offset + 16]
        bits = int.from_bytes(raw, "little")
        defined = bits != UNDEFINED
        value: Any
        display: Any
        if kind == 4:
            value, display = string(4, offset + 8)
            defined = True
        elif kind == 1:
            floating = struct.unpack("<d", raw)[0]
            if not math.isfinite(floating):
                raise ExternalReadError(UNSUPPORTED, "nonfinite floating external")
            value, display = raw.hex(), floating
        else:
            number = struct.unpack("<q", raw)[0]
            if kind == 3 and number not in (0, 1) and defined:
                raise ExternalReadError(UNSUPPORTED, "noncanonical serialized boolean")
            value, display = number, bool(number) if kind == 3 else number
        externals[name] = {
            "type": TYPES[kind],
            "defined": defined,
            "value": value,
            "display": display,
            "representation_hex": raw.hex(),
        }
    if not terminated:
        raise ExternalReadError(UNAVAILABLE, "external terminator missing")
    ns_base, ns_size = sections[0]
    if ns_size % 16:
        raise ExternalReadError(UNAVAILABLE, "namespace records misaligned")
    namespaces = [string(0, i)[1] for i in range(0, ns_size, 16)]
    rule_base, rule_size = sections[1]
    if rule_size < 56 or rule_size % 56:
        raise ExternalReadError(UNAVAILABLE, "rule records misaligned")
    identities = []
    for offset in range(0, rule_size - 56, 56):
        flags = struct.unpack_from("<I", data, rule_base + offset)[0]
        _, name = string(1, offset + 16)
        target, relative = struct.unpack_from("<II", data, rule_base + offset + 48)
        required.add((1, offset + 48))
        if target != 0 or relative % 16 or relative // 16 >= len(namespaces):
            raise ExternalReadError(UNAVAILABLE, "rule namespace reference invalid")
        identities.append((namespaces[relative // 16], name, flags))
    seen = set()
    for site in struct.iter_unpack("<II", memoryview(data)[cursor:]):
        if site in required:
            seen.add(site)
    if seen != required:
        raise ExternalReadError(UNAVAILABLE, "required reference lacks relocation entry")
    return {
        "schema": "yaradec.independent-environment/v1",
        "sha256": hashlib.sha256(data).hexdigest(),
        "externals": externals,
        "namespaces": sorted(namespaces),
        "rule_identities_flags": sorted(identities),
        "scope": "raw external scalars, namespace and rule flags; no decompiler IR",
    }


def scalar(record: dict[str, Any]) -> tuple[Any, ...]:
    return record["type"], record["defined"], record["value"]


def compare_defaults(left: dict[str, Any], right: dict[str, Any]) -> dict[str, Any]:
    a, b = left["externals"], right["externals"]
    names = sorted(set(a) | set(b))
    rows = []
    for name in names:
        if name not in a or name not in b:
            status = DIFFER
        elif a[name]["type"] != b[name]["type"]:
            status = TYPES_DIFFER
        elif scalar(a[name]) != scalar(b[name]):
            status = DIFFER
        else:
            status = EQUAL
        rows.append(
            {"identifier": name, "status": status, "left": a.get(name), "right": b.get(name)}
        )
    status = (
        TYPES_DIFFER
        if any(r["status"] == TYPES_DIFFER for r in rows)
        else (DIFFER if any(r["status"] != EQUAL for r in rows) else EQUAL)
    )
    return {"status": status, "variables": rows}


def effective(externals: dict[str, Any], overrides: object) -> dict[str, tuple[Any, ...]]:
    if not isinstance(overrides, dict):
        raise ValueError("typed overrides must be an explicit map")
    values = {name: scalar(record) for name, record in externals.items()}
    for name, override in overrides.items():
        if name not in externals or not isinstance(override, dict):
            raise ValueError("unknown external override or malformed typed override")
        if set(override) != {"type", "value"} or override["type"] != externals[name]["type"]:
            raise ValueError("external override type mismatch")
        value, kind = override["value"], override["type"]
        if kind == "string":
            if not isinstance(value, str) or "\0" in value:
                raise ValueError("invalid string override")
            value = value.encode("utf-8").hex()
        elif kind == "boolean":
            if type(value) is not bool:
                raise ValueError("invalid boolean override")
            value = int(value)
        elif kind == "integer":
            if type(value) is not int or not -(2**63) <= value < 2**63:
                raise ValueError("invalid integer override")
        elif kind == "float":
            if type(value) is not float or not math.isfinite(value):
                raise ValueError("invalid floating override")
            value = struct.pack("<d", value).hex()
        else:
            raise ValueError("unsupported external override")
        defined = not (kind == "integer" and (value & ((1 << 64) - 1)) == UNDEFINED)
        values[name] = (kind, defined, value)
    return values


def compare_environment(
    left: Path,
    right: Path,
    *,
    left_config: dict[str, Any] | None = None,
    right_config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "schema": "yaradec.environment-comparison/v1",
        "environment_compatible": False,
        "whole_artifact_semantic_acceptance": "INCONCLUSIVE",
        "scope": "typed serialized globals and explicitly supplied scan configuration",
    }
    try:
        a, b = read_environment(left), read_environment(right)
    except (OSError, ExternalReadError) as exc:
        result.update(
            external_defaults={"status": getattr(exc, "status", UNAVAILABLE)},
            error=str(exc),
            runtime_configuration="UNAVAILABLE",
        )
        return result
    result.update(
        left_sha256=a["sha256"],
        right_sha256=b["sha256"],
        external_defaults=compare_defaults(a, b),
        namespace_identities="EQUAL"
        if Counter(a["namespaces"]) == Counter(b["namespaces"])
        else "DIFFER",
        namespace_global_rule_behavior="STRUCTURE_EQUAL"
        if a["rule_identities_flags"] == b["rule_identities_flags"]
        else "DIFFER",
    )
    required = {"engine", "scanner_flags", "module_configuration", "overrides"}
    if left_config is None or right_config is None:
        result.update(
            runtime_configuration="NOT_PROVIDED", effective_external_values="NOT_EVALUATED"
        )
        return result
    try:
        for config in (left_config, right_config):
            if set(config) != required:
                raise ValueError("scan configuration fields incomplete or unrecognized")
            if not isinstance(config["engine"], dict) or not {"version", "commit"} <= set(
                config["engine"]
            ):
                raise ValueError("engine identity incomplete")
            flags = config["scanner_flags"]
            if not isinstance(flags, dict) or not {
                "fast_mode",
                "timeout_seconds",
                "process_memory",
            } <= set(flags):
                raise ValueError("scanner flag declaration incomplete")
            if type(flags["fast_mode"]) is not bool or type(flags["process_memory"]) is not bool:
                raise ValueError("invalid scanner flags")
            if type(flags["timeout_seconds"]) is not int or flags["timeout_seconds"] < 0:
                raise ValueError("invalid timeout")
            if not isinstance(config["module_configuration"], dict):
                raise ValueError("module configuration must be explicit")
        lv = effective(a["externals"], left_config["overrides"])
        rv = effective(b["externals"], right_config["overrides"])
    except (ValueError, TypeError, UnicodeError) as exc:
        result.update(
            runtime_configuration="INVALID", effective_external_values="UNAVAILABLE", error=str(exc)
        )
        return result
    configuration_equal = all(left_config[k] == right_config[k] for k in required - {"overrides"})
    result.update(
        runtime_configuration="EQUAL" if configuration_equal else "DIFFER",
        effective_external_values="EQUAL" if lv == rv else "DIFFER",
        runtime_assignments={"left": left_config, "right": right_config},
        effective_assignments={"left": lv, "right": rv},
    )
    result["environment_compatible"] = bool(
        configuration_equal
        and lv == rv
        and result["namespace_identities"] == "EQUAL"
        and result["namespace_global_rule_behavior"] == "STRUCTURE_EQUAL"
        and result["external_defaults"]["status"] not in (TYPES_DIFFER, UNAVAILABLE, UNSUPPORTED)
    )
    return result
