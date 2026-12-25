"""Version-specific boundaries, exact compiler controls, and adverse mutations."""

import struct
from pathlib import Path

import pytest

from yaradec.binary.parser import parse_compiled_file
from yaradec.errors import DecodeError, FormatError, UnsupportedConstruct
from yaradec.legacy.v19 import decode, detect, disassemble, parse, recover

FIXTURES = Path(__file__).parent / "fixtures/phase23"


@pytest.mark.parametrize(
    "stem",
    [
        "boolean",
        "numeric",
        "literal",
        "regex",
        "hex",
        "quantifier",
        "reference",
        "module",
        "external",
        "namespaces",
    ],
)
def test_420_compiler_controls(stem):
    data = (FIXTURES / (stem + ".yarc")).read_bytes()
    assert detect(data)
    with pytest.raises(FormatError):
        parse_compiled_file(data)
    result = recover(data)
    assert result.complete
    assert sum(len(r.rule.strings) for r in result.outcomes) == result.ruleset.summary.num_strings
    assert all(r.required_strings == -1 for r in result.ruleset.rules)
    assert set(result.source_bundle()) == set(result.ruleset.namespaces)
    with pytest.raises(UnsupportedConstruct):
        result.source()  # namespace identities cannot disappear into one source file
    candidate = recover((FIXTURES / (stem + "-recovered.yarc")).read_bytes())
    assert candidate.complete
    assert [i.name for i in candidate.instructions] == [i.name for i in result.instructions]


@pytest.mark.parametrize("stem", ["zero_quantifier", "loop"])
def test_semantic_differences_are_not_rendered(stem):
    result = recover((FIXTURES / (stem + ".yarc")).read_bytes())
    assert not result.complete
    assert all(not r.supported and r.source is None for r in result.outcomes)


@pytest.mark.parametrize(
    "mutation",
    [
        "version",
        "bounds",
        "truncate",
        "relocation",
        "duplicate",
        "missing_rule_pointer",
        "stride",
        "opcode",
        "sentinel",
        "new_re_opcode",
    ],
)
def test_mutated_legacy_rejected(mutation):
    data = bytearray((FIXTURES / "regex.yarc").read_bytes())
    secs = [struct.unpack_from("<QI", data, 6 + i * 12) for i in range(12)]
    tail = sum(secs[-1])
    if mutation == "version":
        data[4] = 21
    elif mutation == "bounds":
        struct.pack_into("<Q", data, 6, len(data) + 1)
    elif mutation == "truncate":
        data = data[:149]
    elif mutation == "relocation":
        struct.pack_into("<I", data, tail, 99)
    elif mutation == "duplicate":
        data.extend(data[tail : tail + 8])
    elif mutation == "missing_rule_pointer":
        for offset in range(tail, len(data), 8):
            if struct.unpack_from("<II", data, offset) == (1, 8):
                del data[offset : offset + 8]
                break
        else:
            raise AssertionError("fixture relocation absent")
    elif mutation == "stride":
        struct.pack_into("<I", data, 6 + 12 + 8, 112)
    elif mutation == "opcode":
        data[secs[6][0] + 9] = 78
    elif mutation == "sentinel":
        struct.pack_into("<I", data, secs[1][0] + 48, 0)
    else:
        data[secs[7][0]] = 0xAE
    with pytest.raises((FormatError, DecodeError)):
        arena = parse(bytes(data))
        decode(arena)
        disassemble(arena)


def test_legacy_opcode_60_is_push8_not_modern_iterator_end():
    result = recover((FIXTURES / "boolean.yarc").read_bytes())
    assert result.instructions[1].opcode == 60
    assert result.instructions[1].name == "OP_PUSH_8"
    assert result.instructions[1].immediate == 1


def test_external_values_and_cli_bundle_preserve_scope(tmp_path, capsys):
    import json

    from yaradec.cli import main

    data = (FIXTURES / "external.yarc").read_bytes()
    defaults = {r["name"]: r for r in recover(data).external_defaults()}
    assert defaults["ext_i"]["value"] == 37
    assert defaults["ext_b"]["value"] is True
    assert defaults["ext_f"]["value"] == 2.5
    assert bytes.fromhex(defaults["ext_s"]["bytes_hex"]) == b"chosen"
    directory = tmp_path / "bundle"
    assert (
        main(["legacy-recover", str(FIXTURES / "external.yarc"), "--output-dir", str(directory)])
        == 0
    )
    manifest = json.loads((directory / "manifest.json").read_text())
    assert manifest["exact_validation"] == "NOT_RUN"
    assert manifest["whole_artifact_equivalence"] == "NOT_ESTABLISHED"
    assert manifest["files"][0]["namespace"] == "control"
    capsys.readouterr()


@pytest.mark.parametrize("field", ["init_index", "match_index", "halt"])
def test_rule_program_boundaries_rejected(field):
    data = bytearray((FIXTURES / "boolean.yarc").read_bytes())
    arena = parse(bytes(data))
    instructions = disassemble(arena)
    base = arena.section(6).offset
    if field == "init_index":
        struct.pack_into("<I", data, base + 5, 99)
    elif field == "match_index":
        instruction = next(i for i in instructions if i.name == "OP_MATCH_RULE")
        struct.pack_into("<q", data, base + instruction.offset + 1, 99)
    else:
        data[base + instructions[-1].offset] = 254
    with pytest.raises(DecodeError):
        disassemble(parse(bytes(data)))
