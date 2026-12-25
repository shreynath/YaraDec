from __future__ import annotations

import random
from pathlib import Path

import pytest
from tests.test_exact_runtime import _docker_ready

from yaradec.verification.exact_runtime import compile_source_exact, scan_compiled_exact
from yaradec.verification.independent_scalar import OutsideSubset, evaluate


def test_independent_checker_rejects_string_rules() -> None:
    with pytest.raises(OutsideSubset):
        evaluate(Path("tests/fixtures/production_namespaced.yarc").read_bytes(), 0)


@pytest.mark.skipif(not _docker_ready(), reason="exact 4.5.8 image required")
def test_independent_scalar_against_exact_native() -> None:
    rng = random.Random(45810)
    expressions = [
        "defined (filesize \\ filesize)",
        "not defined (filesize \\ filesize)",
        "(filesize \\ filesize) or true",
        "(filesize \\ filesize) and true",
        "not (filesize \\ filesize)",
        "filesize % filesize == 1",
    ]
    for _ in range(100):
        a, b, c = [rng.randint(1, 30) for _ in range(3)]
        expressions.append(f"((filesize + {a}) * {b} > {c}) and not (filesize == {a})")
    source = "\n".join(
        f"rule r{i:03d} {{ condition: {expr} }}" for i, expr in enumerate(expressions)
    )
    root = Path(__file__).resolve().parents[2] / "build/phase10/semantic"
    root.mkdir(parents=True, exist_ok=True)
    compiled = root / "scalar.yarc"
    compile_source_exact(source, compiled)
    samples = [b"x" * n for n in (0, 1, 2, 7, 16, 31, 64)]
    report = scan_compiled_exact(compiled, samples)
    for sample, observation in zip(samples, report["samples"], strict=True):
        expected = {int(r["identifier"][1:]): r["matched"] for r in observation["rules"]}
        assert evaluate(compiled.read_bytes(), len(sample)) == expected
