from pathlib import Path

from yaradec.evaluation.base64_inverse import (
    STANDARD_ALPHABET,
    Base64SolverLimits,
    Base64SolverStatus,
    bounded_constraint_inverse,
    bounded_inverse_synthesis,
    collision_alphabet,
    fragments,
)
from yaradec.evaluation.transformations import analyze_transformations

ROOT = Path(__file__).parents[1]
COLLISION_ALPHABET = b"ABCDGlEFoHIJsKLvMZabWVNOPQRSTUXYchdefgijkmnpqrtuwxyz0123456789+/"


def test_base64_source_collision_generator() -> None:
    alphabet = collision_alphabet(b"hello", b"HELLO")

    assert alphabet == COLLISION_ALPHABET
    assert fragments(b"hello") == fragments(b"HELLO", alphabet)
    assert fragments(b"hello", wide=True) == fragments(b"HELLO", alphabet, wide=True)

    candidates = bounded_inverse_synthesis(
        fragments(b"hello"),
        (b"hello", b"HELLO", b"other"),
        (STANDARD_ALPHABET, alphabet),
    )
    assert [(item.plaintext_hex, item.alphabet) for item in candidates] == [
        (b"hello".hex(), STANDARD_ALPHABET.decode("ascii")),
        (b"HELLO".hex(), alphabet.decode("ascii")),
    ]


def test_exact_compiled_base64_collision_witnesses(tmp_path: Path) -> None:
    report = analyze_transformations(
        ROOT / "research" / "transformations", tmp_path / "report.json"
    )

    witnesses = report["expected_collision_witnesses"]
    assert isinstance(witnesses, list)
    assert len(witnesses) == 2
    assert all(item["inverse_candidate_generated"] for item in witnesses)
    assert all(item["relevant_structures_identical"] for item in witnesses)


def test_constraint_inverse_recovers_standard_plaintext_without_plaintext_candidates() -> None:
    report = bounded_constraint_inverse(
        fragments(b"hello"),
        limits=Base64SolverLimits(max_plaintext_length=12),
    )

    assert report.status == Base64SolverStatus.SAT_UNVERIFIED
    assert report.search_exhausted is True
    assert [item.plaintext_hex for item in report.candidates] == [b"hello".hex()]
    assert "compilation" in " ".join(report.verification_required)


def test_constraint_inverse_preserves_known_alphabet_collision() -> None:
    alphabet = collision_alphabet(b"hello", b"HELLO")
    report = bounded_constraint_inverse(
        fragments(b"hello"),
        alphabet_candidates=(STANDARD_ALPHABET, alphabet),
        limits=Base64SolverLimits(max_plaintext_length=12),
    )

    assert report.status == Base64SolverStatus.SAT_UNVERIFIED
    assert {item.plaintext_hex for item in report.candidates} == {
        b"hello".hex(),
        b"HELLO".hex(),
    }


def test_constraint_inverse_handles_base64wide_output_and_wide_source() -> None:
    output_wide = bounded_constraint_inverse(
        fragments(b"hello", wide=True),
        output_wide=True,
        limits=Base64SolverLimits(max_plaintext_length=12),
    )
    transformed = b"".join(bytes((value, 0)) for value in b"wide")
    source_wide = bounded_constraint_inverse(
        fragments(transformed),
        source_wide=True,
        limits=Base64SolverLimits(max_plaintext_length=12),
    )

    assert output_wide.candidates[0].plaintext_hex == b"hello".hex()
    assert source_wide.candidates[0].plaintext_hex == b"wide".hex()


def test_constraint_inverse_distinguishes_bounded_unsat_and_insufficient_evidence() -> None:
    unsat = bounded_constraint_inverse(
        (b"not", b"a", b"valid-set"),
        limits=Base64SolverLimits(max_plaintext_length=4),
    )
    insufficient = bounded_constraint_inverse(())

    assert unsat.status == Base64SolverStatus.UNSAT_WITHIN_MODEL
    assert unsat.search_exhausted is True
    assert insufficient.status == Base64SolverStatus.INSUFFICIENT_EVIDENCE
    assert insufficient.search_exhausted is False
