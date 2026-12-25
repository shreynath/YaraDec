"""Independent benign 4.2.0 fixture and fail-closed exploratory reader checks."""

import importlib.util
import struct
from pathlib import Path

import pytest

from yaradec.binary.parser import parse_compiled_file
from yaradec.errors import FormatError

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "legacy_static", ROOT / "scripts/phase22_legacy_static.py"
)
assert SPEC and SPEC.loader
legacy = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(legacy)
FIXTURE = ROOT / "tests/fixtures/phase22/legacy-v19.yarc"


def test_legacy_fixture_separate_from_supported_backend():
    result = legacy.inspect(FIXTURE)
    assert (result["rules"], result["strings"], result["namespaces"]) == (2, 2, 1)
    assert result["semantic_acceptance"] == "UNSUPPORTED"
    with pytest.raises(FormatError):
        parse_compiled_file(FIXTURE.read_bytes())


@pytest.mark.parametrize(
    "mutation", ["wrong_version", "section_bounds", "relocation", "rule_stride"]
)
def test_legacy_malformed_rejected(tmp_path, mutation):
    data = bytearray(FIXTURE.read_bytes())
    if mutation == "wrong_version":
        data[4] = 21
    elif mutation == "section_bounds":
        struct.pack_into("<Q", data, 6, len(data) + 1)
    elif mutation == "relocation":
        struct.pack_into("<I", data, len(data) - 8, 999)
    else:
        struct.pack_into("<I", data, 6 + 12 + 8, 56 * 3)
    path = tmp_path / "mutated.yarc"
    path.write_bytes(data)
    with pytest.raises(ValueError):
        legacy.inspect(path)
