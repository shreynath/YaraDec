"""Typed evidence model for non-unique YARA 4.5.8 base64 inverses."""

from __future__ import annotations

import struct
from dataclasses import asdict, dataclass

from yaradec.binary.parser import ArenaFile
from yaradec.errors import DecodeError
from yaradec.evaluation.base64_inverse import (
    STANDARD_ALPHABET,
    Base64SolverLimits,
    Base64SolverStatus,
    bounded_constraint_inverse,
    fragments,
)
from yaradec.patterns.atoms import ObservedAtom
from yaradec.patterns.decoder import (
    PatternProgramReference,
    decode_program,
    pattern_program_candidates,
)


@dataclass(frozen=True)
class Base64VerifierFragment:
    pool_index: int
    forward_offset: int
    backward_offset: int | None
    forward_instructions: tuple[dict[str, object], ...]
    backward_instructions: tuple[dict[str, object], ...]
    decode_error: str | None = None


@dataclass(frozen=True)
class Base64AmbiguityIR:
    schema_version: int
    transformation: str
    string_index: int
    pattern_identifier: str
    compiled_string_flags: int
    source_character_modes: tuple[str, ...]
    serialized_plaintext_bytes: int
    plaintext: None
    alphabet: None
    source_inverse_status: str
    ambiguity_classification: str
    inverse_solver_status: str
    alignment_hypotheses: tuple[int, ...]
    alignment_assignment: str
    generated_fragment_offsets: tuple[dict[str, int | None], ...]
    observed_atoms: tuple[dict[str, object], ...]
    verifier_fragments: tuple[Base64VerifierFragment, ...]
    verification_constraints: tuple[str, ...]
    retained_semantic_metadata: dict[str, object]
    provenance: dict[str, object]
    acceptance_policy: str

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True)
class Base64CanonicalSynthesis:
    plaintext: bytes | None
    status: Base64SolverStatus
    reason: str
    extracted_fragments: tuple[bytes, ...]
    group_reports: tuple[dict[str, object], ...]


def recover_base64_ambiguity_ir(
    arena: ArenaFile,
    *,
    string_index: int,
    pattern_identifier: str,
    compiled_string_flags: int,
    source_character_modes: tuple[str, ...],
    wide: bool,
    atoms: list[ObservedAtom],
    references: list[PatternProgramReference] | None = None,
) -> Base64AmbiguityIR:
    fragments = []
    selected_references = (
        pattern_program_candidates(arena).get(string_index, [])
        if references is None
        else references
    )
    for reference in selected_references:
        try:
            forward = tuple(
                item.to_dict() for item in decode_program(arena, reference.forward_offset)
            )
            backward = (
                ()
                if reference.backward_offset is None
                else tuple(
                    item.to_dict()
                    for item in decode_program(arena, reference.backward_offset)
                )
            )
            error = None
        except DecodeError as exc:
            forward = ()
            backward = ()
            error = str(exc)
        fragments.append(
            Base64VerifierFragment(
                pool_index=reference.pool_index,
                forward_offset=reference.forward_offset,
                backward_offset=reference.backward_offset,
                forward_instructions=forward,
                backward_instructions=backward,
                decode_error=error,
            )
        )
    atom_records = tuple(
        {
            "pool_index": atom.pool_index,
            "data_hex": atom.data.hex(),
            "backtrack": atom.backtrack,
        }
        for atom in atoms
    )
    return Base64AmbiguityIR(
        schema_version=1,
        transformation="base64wide" if wide else "base64",
        string_index=string_index,
        pattern_identifier=pattern_identifier,
        compiled_string_flags=compiled_string_flags,
        source_character_modes=source_character_modes,
        serialized_plaintext_bytes=0,
        plaintext=None,
        alphabet=None,
        source_inverse_status="insufficient_compiled_evidence",
        ambiguity_classification=(
            "transformation family is proven source-non-unique; "
            "this record has no verified canonical inverse"
        ),
        inverse_solver_status="not_run_without_an_explicit_bounded_hypothesis_space",
        alignment_hypotheses=(0, 1, 2),
        alignment_assignment="not_serialized",
        generated_fragment_offsets=tuple(
            {
                "pool_index": item.pool_index,
                "forward_offset": item.forward_offset,
                "backward_offset": item.backward_offset,
            }
            for item in fragments
        ),
        observed_atoms=atom_records,
        verifier_fragments=tuple(fragments),
        verification_constraints=(
            "all serialized verifier programs must be reproduced",
            "all observed AC atoms and backtracks must be explained",
            "compiled flags and source character modes must be preserved",
            "exact compilation and normalized pattern identity are mandatory",
        ),
        retained_semantic_metadata={
            "base64": not wide,
            "base64wide": wide,
            "alignment_class_count": 3,
        },
        provenance={
            "arena_sections": [
                "STRINGS",
                "RE_CODE",
                "AC_TRANSITION_TABLE",
                "AC_STATE_MATCHES_TABLE",
                "AC_STATE_MATCHES_POOL",
            ],
            "compiler": "YARA 4.5.8",
        },
        acceptance_policy="preserve ambiguity; do not emit an invented source string",
    )


def synthesize_canonical_base64(
    ambiguity: Base64AmbiguityIR,
) -> Base64CanonicalSynthesis:
    """Find a standard-alphabet canonical inverse from complete verifier paths.

    The returned plaintext is still unverified. Callers must recompile with the
    exact compiler and apply all structural and runtime acceptance gates.
    """
    extracted: list[bytes] = []
    for fragment in ambiguity.verifier_fragments:
        forward = _literal_path(fragment.forward_instructions)
        backward = _literal_path(fragment.backward_instructions)
        if forward is None or backward is None:
            return Base64CanonicalSynthesis(
                None,
                Base64SolverStatus.INSUFFICIENT_EVIDENCE,
                "a verifier path contains control flow beyond literal/jump/match",
                tuple(extracted),
                (),
            )
        extracted.append(backward[::-1] + forward)
    if len(extracted) % 3:
        return Base64CanonicalSynthesis(
            None,
            Base64SolverStatus.INSUFFICIENT_EVIDENCE,
            "the verifier fragment count is not a complete set of alignment triples",
            tuple(extracted),
            (),
        )
    reports = []
    hypotheses: list[set[bytes]] = []
    limits = Base64SolverLimits(
        max_plaintext_length=512,
        max_symbolic_bits=8192,
        max_solver_steps=2_000_000,
        timeout_ms=2_000,
        max_candidates=32,
    )
    for start in range(0, len(extracted), 3):
        group = tuple(extracted[start : start + 3])
        group_candidates: set[bytes] = set()
        group_records = []
        for source_wide in (False, True):
            for output_wide in (False, True):
                report = bounded_constraint_inverse(
                    group,
                    alphabet_candidates=(STANDARD_ALPHABET,),
                    source_wide=source_wide,
                    output_wide=output_wide,
                    limits=limits,
                )
                group_records.append(report.to_dict())
                if report.status == Base64SolverStatus.SAT_UNVERIFIED:
                    group_candidates.update(
                        bytes.fromhex(candidate.plaintext_hex)
                        for candidate in report.candidates
                    )
        reports.append(
            {
                "fragments_hex": [item.hex() for item in group],
                "hypotheses": group_records,
                "candidate_plaintexts_hex": sorted(item.hex() for item in group_candidates),
            }
        )
        if not group_candidates:
            return Base64CanonicalSynthesis(
                None,
                Base64SolverStatus.UNSAT_WITHIN_MODEL,
                "an alignment triple has no standard-alphabet solution within bounds",
                tuple(extracted),
                tuple(reports),
            )
        hypotheses.append(group_candidates)
    shared = set.intersection(*hypotheses)
    valid = [
        candidate
        for candidate in shared
        if _expected_fragments(candidate, ambiguity) == sorted(extracted)
    ]
    if len(valid) == 1:
        return Base64CanonicalSynthesis(
            valid[0],
            Base64SolverStatus.SAT_UNVERIFIED,
            "one standard-alphabet candidate reproduces every complete verifier fragment",
            tuple(extracted),
            tuple(reports),
        )
    if len(valid) > 1:
        return Base64CanonicalSynthesis(
            None,
            Base64SolverStatus.SAT_UNVERIFIED,
            "multiple standard-alphabet candidates reproduce the verifier fragments",
            tuple(extracted),
            tuple(reports),
        )
    return Base64CanonicalSynthesis(
        None,
        Base64SolverStatus.UNSAT_WITHIN_MODEL,
        "group candidates do not reproduce the complete compiler-generated fragment multiset",
        tuple(extracted),
        tuple(reports),
    )


def _literal_path(instructions: tuple[dict[str, object], ...]) -> bytes | None:
    if not instructions:
        return b""
    by_offset = {_instruction_int(item, "offset"): item for item in instructions}
    order = {
        _instruction_int(item, "offset"): index for index, item in enumerate(instructions)
    }
    cursor = _instruction_int(instructions[0], "offset")
    seen: set[int] = set()
    result = bytearray()
    while cursor not in seen:
        seen.add(cursor)
        item = by_offset.get(cursor)
        if item is None:
            return None
        name = item["name"]
        if name == "MATCH":
            return bytes(result)
        if name == "JUMP":
            operand = bytes.fromhex(str(item["operand_hex"]))
            if len(operand) != 2:
                return None
            cursor += struct.unpack("<h", operand)[0]
            continue
        if name != "LITERAL":
            return None
        operand = bytes.fromhex(str(item["operand_hex"]))
        if len(operand) != 1:
            return None
        result.extend(operand)
        index = order[cursor] + 1
        if index >= len(instructions):
            return None
        cursor = _instruction_int(instructions[index], "offset")
    return None


def _instruction_int(instruction: dict[str, object], key: str) -> int:
    value = instruction.get(key)
    if not isinstance(value, int):
        raise TypeError(f"pattern instruction {key} must be an integer")
    return value


def _expected_fragments(
    plaintext: bytes, ambiguity: Base64AmbiguityIR
) -> list[bytes]:
    source_modes = ambiguity.source_character_modes or ("ascii",)
    output_modes = []
    if ambiguity.compiled_string_flags & 0x200000:
        output_modes.append(False)
    if ambiguity.compiled_string_flags & 0x400000:
        output_modes.append(True)
    expected: list[bytes] = []
    for source_mode in source_modes:
        transformed = (
            b"".join(bytes((value, 0)) for value in plaintext)
            if source_mode == "wide"
            else plaintext
        )
        for output_wide in output_modes:
            expected.extend(fragments(transformed, wide=output_wide))
    return sorted(expected)
