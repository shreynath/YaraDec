"""Directed soundness controls; host compiler fixtures are not exact-version evidence."""

import copy
import struct

import pytest

from yaradec.verification.claims import compare_artifacts
from yaradec.verification.environment_compare import compare_environment, read_environment

yara = pytest.importorskip("yara")


def compiled(tmp_path, name, source="rule R { condition: ext }", externals=None):
    path = tmp_path / name
    yara.compile(source=source, externals=externals or {"ext": True}).save(str(path))
    return path


def config(overrides=None):
    return {
        "engine": {"version": "fixture", "commit": "test-only"},
        "scanner_flags": {"fast_mode": False, "process_memory": False, "timeout_seconds": 0},
        "module_configuration": {},
        "overrides": overrides or {},
    }


@pytest.mark.parametrize(
    "a,b,condition",
    [
        (True, False, "ext"),
        (7, 0, "ext == 7"),
        (1.5, 0.0, "ext == 1.5"),
        ("yes", "", 'ext == "yes"'),
    ],
)
def test_defaults_change_without_body_change(tmp_path, a, b, condition):
    source = f"rule R {{ condition: {condition} }}"
    left = compiled(tmp_path, "a", source, {"ext": a})
    right = compiled(tmp_path, "b", source, {"ext": b})
    result = compare_artifacts(left, right, left_config=config(), right_config=config())
    assert result["rules"][0]["rule_body_structure"] == "exact"
    assert result["environment"]["external_defaults"]["status"] == "EXTERNAL_DEFAULTS_DIFFER"
    assert not result["environment"]["environment_compatible"]
    assert result["whole_artifact_semantic_acceptance"] == "INCONCLUSIVE"


def test_matching_overrides_are_only_assignment_specific(tmp_path):
    a = compiled(tmp_path, "a", externals={"ext": True})
    b = compiled(tmp_path, "b", externals={"ext": False})
    c = config({"ext": {"type": "boolean", "value": False}})
    equal = compare_environment(a, b, left_config=c, right_config=c)
    assert equal["environment_compatible"]
    assert equal["external_defaults"]["status"] == "EXTERNAL_DEFAULTS_DIFFER"
    assert not compare_environment(a, b)["environment_compatible"]
    assert not compare_environment(a, b, left_config=config(), right_config=c)[
        "environment_compatible"
    ]


@pytest.mark.parametrize(
    "override",
    [
        {"ext": {"type": "integer", "value": 1}},
        {"ext": {"type": "boolean", "value": 1}},
        {"ext": {"value": True}},
        {"missing": {"type": "boolean", "value": True}},
    ],
)
def test_invalid_overrides_fail_closed(tmp_path, override):
    a = compiled(tmp_path, "a")
    result = compare_environment(a, a, left_config=config(override), right_config=config())
    assert result["runtime_configuration"] == "INVALID"
    assert not result["environment_compatible"]


def test_types_and_undefined_are_distinct(tmp_path):
    a = compiled(tmp_path, "a", "rule R { condition: true }", {"ext": 1})
    b = compiled(tmp_path, "b", "rule R { condition: true }", {"ext": True})
    assert compare_environment(a, b)["external_defaults"]["status"] == "EXTERNAL_TYPES_DIFFER"
    data = bytearray(a.read_bytes())
    start = struct.unpack_from("<Q", data, 6 + 12 * 4)[0]
    struct.pack_into("<Q", data, start + 8, 0xFFFABADAFABADAFF)
    b.write_bytes(data)
    assert not read_environment(b)["externals"]["ext"]["defined"]
    assert compare_environment(a, b)["external_defaults"]["status"] == "EXTERNAL_DEFAULTS_DIFFER"


def test_shared_and_duplicated_storage_compare_by_bytes(tmp_path):
    a = compiled(tmp_path, "a", "rule R { condition: one == two }", {"one": "same", "two": "same"})
    data = bytearray(a.read_bytes())
    sections = [struct.unpack_from("<QI", data, 6 + 12 * i) for i in range(12)]
    ext = sections[4][0]
    # Compiler may deduplicate or duplicate: force two references to the same value.
    data[ext + 32 : ext + 40] = data[ext + 8 : ext + 16]
    b = tmp_path / "b"
    b.write_bytes(data)
    assert compare_environment(a, b)["external_defaults"]["status"] == "EXTERNAL_DEFAULTS_EQUAL"
    # Append a duplicate value inside SZ_POOL and shift later section offsets.
    pool_end = sum(sections[5])
    duplicate = b"same\0"
    data[pool_end:pool_end] = duplicate
    struct.pack_into("<I", data, 6 + 12 * 5 + 8, sections[5][1] + len(duplicate))
    for i in range(6, 12):
        struct.pack_into("<Q", data, 6 + 12 * i, sections[i][0] + len(duplicate))
    struct.pack_into("<II", data, ext + 32, 5, sections[5][1])
    b.write_bytes(data)
    assert compare_environment(a, b)["external_defaults"]["status"] == "EXTERNAL_DEFAULTS_EQUAL"


def test_missing_relocation_and_unknown_type_do_not_compare_equal(tmp_path):
    a = compiled(tmp_path, "a")
    data = bytearray(a.read_bytes())
    sections = [struct.unpack_from("<QI", data, 6 + 12 * i) for i in range(12)]
    tail = sum(sections[-1])
    for offset in range(tail, len(data), 8):
        if struct.unpack_from("<II", data, offset) == (4, 16):
            del data[offset : offset + 8]
            break
    b = tmp_path / "b"
    b.write_bytes(data)
    assert compare_environment(a, b)["external_defaults"]["status"] == "EXTERNAL_VALUES_UNAVAILABLE"
    data = bytearray(a.read_bytes())
    struct.pack_into("<i", data, sections[4][0], 99)
    b.write_bytes(data)
    assert (
        compare_environment(a, b)["external_defaults"]["status"]
        == "EXTERNAL_COMPARISON_UNSUPPORTED"
    )


@pytest.mark.parametrize(
    "field,value",
    [
        ("scanner_flags", {"fast_mode": True, "process_memory": False, "timeout_seconds": 0}),
        ("module_configuration", {"cuckoo": "different-input"}),
        ("engine", {"version": "different", "commit": "different"}),
    ],
)
def test_different_runtime_settings_block_compatibility(tmp_path, field, value):
    a = compiled(tmp_path, "a")
    c = copy.deepcopy(config())
    c[field] = value
    assert not compare_environment(a, a, left_config=config(), right_config=c)[
        "environment_compatible"
    ]


@pytest.mark.parametrize(
    "left,right,property_name",
    [
        (
            "rule R { condition: filesize == 1 }",
            "rule R { condition: filesize == 2 }",
            "condition_structure",
        ),
        (
            'rule R { strings: $a="ab" condition: @a == 1 }',
            'rule R { strings: $a="ab" condition: @a == 2 }',
            "condition_structure",
        ),
        (
            'rule R { strings: $a="ab" condition: !a == 2 }',
            'rule R { strings: $a="ab" condition: !a == 3 }',
            "condition_structure",
        ),
        (
            "rule R { strings: $a=/ab/ condition: $a }",
            "rule R { strings: $a=/ac/ condition: $a }",
            "pattern_structure",
        ),
        (
            'rule R { strings: $a="ab" condition: $a }',
            'rule R { strings: $a="ab" nocase condition: $a }',
            "pattern_structure",
        ),
        (
            "rule B {condition: true} rule R {condition: B}",
            "rule B {condition: true} rule R {condition: R}",
            "rule_references",
        ),
    ],
)
def test_scoped_mutations(tmp_path, left, right, property_name):
    a = compiled(tmp_path, "a", left)
    b = compiled(tmp_path, "b", right)
    rows = compare_artifacts(a, b)["rules"]
    assert next(r for r in rows if r["identifier"] == "R")[property_name] != "EQUAL"


def test_namespace_global_and_module_mutations(tmp_path):
    a = compiled(tmp_path, "a", 'import "math" rule R {condition: true}')
    b = compiled(tmp_path, "b", 'import "hash" global rule R {condition: true}')
    result = compare_artifacts(a, b, left_config=config(), right_config=config())
    assert result["imports"]["status"] == "DEPENDENCIES_DIFFER"
    assert not result["environment"]["environment_compatible"]
    yara.compile(sources={"other": "rule R {condition: true}"}, externals={"ext": True}).save(
        str(b)
    )
    assert compare_environment(a, b)["namespace_identities"] == "DIFFER"
