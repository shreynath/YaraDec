from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from yaradec.verification.exact_runtime import (
    YARA_COMMIT,
    compare_compiled_files_exact,
    scan_compiled_exact,
)

ROOT = Path(__file__).resolve().parents[1]


def _docker_ready() -> bool:
    if shutil.which("docker") is None:
        return False
    return (
        subprocess.run(
            ["docker", "image", "inspect", "yaradec-yara:4.5.8"],
            check=False,
            capture_output=True,
        ).returncode
        == 0
    )


pytestmark = pytest.mark.skipif(
    not _docker_ready(), reason="pinned YARA 4.5.8 image is unavailable"
)


def _sample() -> bytes:
    def wide(value: bytes) -> bytes:
        return b"".join(bytes((byte, 0)) for byte in value)

    return (
        b"HEADababa ABxC a1b2b cat "
        + wide(b"WIDE")
        + b" jdx aGVsbG "
        + wide(b"aGVsbG")
        + b" inside anonymous namespace-hit secret TAIL"
    )


def _compile_namespaced(output: Path, *, mutated: bool = False) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    main = ROOT / "tests" / "fixtures" / "exact_oracle_main.yar"
    namespace = ROOT / "tests" / "fixtures" / "exact_oracle_namespace.yar"
    if mutated:
        changed = output.with_suffix(".yar")
        changed.write_text(main.read_text().replace("#overlap == 2", "#overlap == 1"))
        main = changed
    command = [
        "docker",
        "run",
        "--rm",
        "--platform",
        "linux/arm64",
        "--volume",
        f"{ROOT}:/workspace",
        "yaradec-yara:4.5.8",
        "yarac",
        f"alpha:/workspace/{main.relative_to(ROOT)}",
        f"beta:/workspace/{namespace.relative_to(ROOT)}",
        f"/workspace/{output.relative_to(ROOT)}",
    ]
    subprocess.run(command, check=True, capture_output=True)


def test_native_exact_oracle_captures_controlled_observables(tmp_path: Path) -> None:
    # The scanner requires repository-contained trusted inputs for its read-only mount.
    output = ROOT / "build" / "exact-runtime" / "pytest" / "oracle.yarc"
    _compile_namespaced(output)
    report = scan_compiled_exact(output, [_sample()])
    assert report["engine"] == {
        "api": "yr_rules_scan_mem",
        "arena_file_version": 21,
        "commit": YARA_COMMIT,
        "name": "libyara",
        "version": "4.5.8",
    }
    assert report["settings"]["fast_mode"] is False
    rules = {
        (rule["namespace"], rule["identifier"]): rule
        for rule in report["samples"][0]["rules"]
    }
    assert rules[("alpha", "Exact_Oracle")]["matched"] is True
    assert rules[("alpha", "Private_Helper")]["private"] is True
    assert rules[("alpha", "Private_Helper")]["matched"] is True
    assert rules[("beta", "Namespaced_Rule")]["matched"] is True
    strings = {
        item["identifier"]: item
        for item in rules[("alpha", "Exact_Oracle")]["strings"]
    }
    assert [item["offset"] for item in strings["$overlap"]["occurrences"]] == [4, 6]
    assert strings["$private"]["private"] is True
    assert strings["$"]["anonymous"] is True
    assert strings["$xor"]["occurrences"][0]["xor_key"] == 1
    assert strings["$wide"]["occurrences"][0]["matched_bytes_hex"] == (
        "5700490044004500"
    )
    assert strings["$greedy"]["occurrences"][0]["length"] > (
        strings["$ungreedy"]["occurrences"][0]["length"]
    )


def test_native_exact_oracle_rejects_wrong_candidate(tmp_path: Path) -> None:
    directory = ROOT / "build" / "exact-runtime" / "pytest"
    original = directory / "oracle.yarc"
    candidate = directory / "mutated.yarc"
    _compile_namespaced(original)
    _compile_namespaced(candidate, mutated=True)
    agreement = compare_compiled_files_exact(original, candidate, [_sample()])
    assert agreement.samples == 1
    assert agreement.agreed == 0
    assert len(agreement.disagreements) == 1
