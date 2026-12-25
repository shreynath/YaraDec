"""Bounded experiments for YARA 4.5.8 base64 source ambiguity."""

from __future__ import annotations

import itertools
import time
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from enum import StrEnum

STANDARD_ALPHABET = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
MAX_EXPERIMENT_BYTES = 4096
MAX_INVERSE_CANDIDATES = 100_000


class Base64SolverStatus(StrEnum):
    VERIFIED_CANONICAL_EQUIVALENT = "VERIFIED_CANONICAL_EQUIVALENT"
    MULTIPLE_VERIFIED_EQUIVALENTS = "MULTIPLE_VERIFIED_EQUIVALENTS"
    SAT_UNVERIFIED = "SAT_UNVERIFIED"
    UNSAT_WITHIN_MODEL = "UNSAT_WITHIN_MODEL"
    TIMEOUT = "TIMEOUT"
    RESOURCE_LIMIT = "RESOURCE_LIMIT"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    UNSUPPORTED_TRANSFORMATION = "UNSUPPORTED_TRANSFORMATION"


@dataclass(frozen=True)
class Base64SolverLimits:
    max_plaintext_length: int = 64
    max_symbolic_bits: int = 512
    max_solver_steps: int = 1_000_000
    timeout_ms: int = 2_000
    max_candidates: int = 32
    max_alphabet_candidates: int = 8
    max_compiler_validations: int = 32


@dataclass(frozen=True)
class Base64ConstraintCandidate:
    plaintext_hex: str
    transformed_plaintext_hex: str
    alphabet_hex: str
    source_wide: bool
    output_wide: bool
    alignment_assignment: tuple[int, ...]


@dataclass(frozen=True)
class Base64ConstraintReport:
    status: Base64SolverStatus
    model: str
    limits: Base64SolverLimits
    observed_fragments_hex: tuple[str, ...]
    candidates: tuple[Base64ConstraintCandidate, ...]
    candidate_count: int
    search_exhausted: bool
    solver_steps: int
    lengths_tested: int
    elapsed_ms: float
    constraints: tuple[str, ...]
    assumptions: tuple[str, ...]
    verification_required: tuple[str, ...]
    reason: str | None = None

    def to_dict(self) -> dict[str, object]:
        result = asdict(self)
        result["status"] = self.status.value
        return result


@dataclass(frozen=True)
class Base64InverseCandidate:
    plaintext_hex: str
    alphabet: str
    wide: bool

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def fragment_indices(plaintext: bytes) -> tuple[tuple[int, ...], ...]:
    """Return the three trimmed sextet sequences emitted by YARA 4.5.8."""
    if not plaintext:
        raise ValueError("YARA base64 plaintext cannot be empty")
    if len(plaintext) > MAX_EXPERIMENT_BYTES:
        raise ValueError("base64 inverse experiment input exceeds resource limit")
    fragments: list[tuple[int, ...]] = []
    for prefix_length in range(3):
        if prefix_length == 1 and len(plaintext) == 1:
            continue
        data = b"A" * prefix_length + plaintext
        pad = (3 - len(data) % 3) % 3
        sextets: list[int | None] = []
        cursor = 0
        while len(data) - cursor >= 3:
            left, middle, right = data[cursor : cursor + 3]
            sextets.extend(
                (
                    left >> 2,
                    ((left & 0x03) << 4) | (middle >> 4),
                    ((middle & 0x0F) << 2) | (right >> 6),
                    right & 0x3F,
                )
            )
            cursor += 3
        remainder = data[cursor:]
        if len(remainder) == 1:
            sextets.extend((remainder[0] >> 2, (remainder[0] & 0x03) << 4, None, None))
        elif len(remainder) == 2:
            sextets.extend(
                (
                    remainder[0] >> 2,
                    ((remainder[0] & 0x03) << 4) | (remainder[1] >> 4),
                    (remainder[1] & 0x0F) << 2,
                    None,
                )
            )
        leading = prefix_length + 1 if prefix_length else 0
        trailing = pad + 1 if pad else 0
        stop = len(sextets) - trailing if trailing else len(sextets)
        selected = sextets[leading:stop]
        if any(value is None for value in selected):
            raise AssertionError("YARA trimming left padding in a base64 fragment")
        fragments.append(tuple(value for value in selected if value is not None))
    return tuple(fragments)


def fragments(
    plaintext: bytes, alphabet: bytes = STANDARD_ALPHABET, *, wide: bool = False
) -> tuple[bytes, ...]:
    """Render the compiler-generated literal alternatives for an alphabet."""
    if len(alphabet) != 64:
        # grammar.y in YARA 4.5.8 checks length only. Duplicate alphabet bytes
        # are legal even though they make an inverse still less unique.
        raise ValueError("base64 alphabet must contain exactly 64 bytes")
    rendered = tuple(
        bytes(alphabet[index] for index in item) for item in fragment_indices(plaintext)
    )
    if not wide:
        return rendered
    return tuple(b"".join(bytes((value, 0)) for value in item) for item in rendered)


def collision_alphabet(target: bytes, alternate: bytes) -> bytes:
    """Construct an alternate alphabet yielding the target's standard fragments.

    Failure means this particular candidate cannot witness ambiguity; it is not
    evidence that the compiled representation has a unique source inverse.
    """
    target_fragments = fragment_indices(target)
    alternate_fragments = fragment_indices(alternate)
    if tuple(map(len, target_fragments)) != tuple(map(len, alternate_fragments)):
        raise ValueError("candidate fragment lengths differ")
    mapping: dict[int, int] = {}
    reverse: dict[int, int] = {}
    for target_fragment, alternate_fragment in zip(target_fragments, alternate_fragments):
        for target_index, alternate_index in zip(target_fragment, alternate_fragment):
            desired = STANDARD_ALPHABET[target_index]
            if mapping.get(alternate_index, desired) != desired:
                raise ValueError("candidate requires one sextet to map to multiple bytes")
            if reverse.get(desired, alternate_index) != alternate_index:
                raise ValueError("candidate requires duplicate bytes in the alphabet")
            mapping[alternate_index] = desired
            reverse[desired] = alternate_index
    remaining = [value for value in STANDARD_ALPHABET if value not in reverse]
    alphabet = bytearray(64)
    cursor = iter(remaining)
    for index in range(64):
        alphabet[index] = mapping[index] if index in mapping else next(cursor)
    return bytes(alphabet)


def bounded_inverse_synthesis(
    observed_fragments: tuple[bytes, ...],
    plaintext_candidates: Iterable[bytes],
    alphabet_candidates: Iterable[bytes] = (STANDARD_ALPHABET,),
    *,
    wide: bool = False,
    limit: int = MAX_INVERSE_CANDIDATES,
) -> tuple[Base64InverseCandidate, ...]:
    """Enumerate only an explicit bounded plaintext/alphabet hypothesis space.

    This deliberately does not promote a matching hypothesis to recovered
    source: different plaintext/alphabet pairs can produce identical compiled
    fragments.
    """
    if limit <= 0 or limit > MAX_INVERSE_CANDIDATES:
        raise ValueError("base64 inverse candidate limit is outside the safe bound")
    plaintexts = tuple(plaintext_candidates)
    alphabets = tuple(alphabet_candidates)
    if len(plaintexts) * len(alphabets) > limit:
        raise ValueError("base64 inverse hypothesis space exceeds the configured limit")
    results = []
    for plaintext in plaintexts:
        for alphabet in alphabets:
            if fragments(plaintext, alphabet, wide=wide) == observed_fragments:
                results.append(
                    Base64InverseCandidate(
                        plaintext_hex=plaintext.hex(),
                        alphabet=alphabet.decode("ascii"),
                        wide=wide,
                    )
                )
    return tuple(results)


def bounded_constraint_inverse(
    observed_fragments: tuple[bytes, ...],
    *,
    alphabet_candidates: Iterable[bytes] = (STANDARD_ALPHABET,),
    source_wide: bool = False,
    output_wide: bool = False,
    limits: Base64SolverLimits = Base64SolverLimits(),
) -> Base64ConstraintReport:
    """Solve the exact trimmed-sextet equations in a finite hypothesis space.

    This solver is independent of original source. It supports a single known
    source character mode and an explicit finite list of 64-byte alphabets.
    Candidate discovery is not acceptance: exact compilation, structural gates,
    and exact-runtime validation remain mandatory.
    """
    started = time.monotonic()
    constraints = (
        "YARA 4.5.8 prepends 0, 1, or 2 ASCII 'A' bytes",
        "leading prefix-dependent and trailing padding-dependent sextets are removed",
        "every retained output byte equals alphabet[retained_sextet]",
        "assigned plaintext bits must agree across every alignment fragment",
        "source-wide mode inserts a zero byte after every source byte",
    )
    verification = (
        "exact YARA 4.5.8 candidate compilation",
        "normalized pattern-record and verifier-program identity",
        "AC atom and backtrack evidence agreement",
        "condition bytecode and typed IR agreement",
        "exact-runtime directed boundary agreement",
    )
    if not observed_fragments:
        return _constraint_report(
            Base64SolverStatus.INSUFFICIENT_EVIDENCE,
            limits,
            observed_fragments,
            (),
            False,
            0,
            0,
            started,
            constraints,
            verification,
            "no complete verifier fragments were supplied",
        )
    decoded_fragments: list[bytes] = []
    for fragment in observed_fragments:
        if output_wide:
            malformed_wide = len(fragment) % 2 or any(
                fragment[index] != 0 for index in range(1, len(fragment), 2)
            )
            if malformed_wide:
                return _constraint_report(
                    Base64SolverStatus.INSUFFICIENT_EVIDENCE,
                    limits,
                    observed_fragments,
                    (),
                    False,
                    0,
                    0,
                    started,
                    constraints,
                    verification,
                    "base64wide evidence is not a complete zero-interleaved byte sequence",
                )
            decoded_fragments.append(fragment[::2])
        else:
            decoded_fragments.append(fragment)
    alphabets = tuple(alphabet_candidates)
    if not alphabets:
        return _constraint_report(
            Base64SolverStatus.UNSUPPORTED_TRANSFORMATION,
            limits,
            observed_fragments,
            (),
            False,
            0,
            0,
            started,
            constraints,
            verification,
            "symbolic unconstrained alphabet synthesis is outside this bounded model",
        )
    if len(alphabets) > limits.max_alphabet_candidates:
        return _constraint_report(
            Base64SolverStatus.RESOURCE_LIMIT,
            limits,
            observed_fragments,
            (),
            False,
            0,
            0,
            started,
            constraints,
            verification,
            "alphabet candidate count exceeds the configured bound",
        )
    if any(len(alphabet) != 64 for alphabet in alphabets):
        return _constraint_report(
            Base64SolverStatus.UNSUPPORTED_TRANSFORMATION,
            limits,
            observed_fragments,
            (),
            False,
            0,
            0,
            started,
            constraints,
            verification,
            "YARA 4.5.8 requires each explicit base64 alphabet to contain 64 bytes",
        )

    deadline = started + limits.timeout_ms / 1000
    candidates: list[Base64ConstraintCandidate] = []
    seen: set[tuple[bytes, bytes]] = set()
    steps = 0
    lengths_tested = 0
    status = Base64SolverStatus.UNSAT_WITHIN_MODEL
    reason: str | None = None
    for source_length in range(1, limits.max_plaintext_length + 1):
        transformed_length = source_length * (2 if source_wide else 1)
        if transformed_length * 8 > limits.max_symbolic_bits:
            status = Base64SolverStatus.RESOURCE_LIMIT
            reason = "candidate plaintext exceeds the symbolic-bit bound"
            break
        lengths_tested += 1
        prefixes = (0, 2) if transformed_length == 1 else (0, 1, 2)
        expected_lengths = tuple(
            _fragment_layout_length(transformed_length, prefix) for prefix in prefixes
        )
        if sorted(expected_lengths) != sorted(map(len, decoded_fragments)):
            continue
        layouts = tuple(_fragment_layout(transformed_length, prefix) for prefix in prefixes)
        if len(layouts) != len(decoded_fragments):
            continue
        for assignment in itertools.permutations(range(len(decoded_fragments))):
            if any(
                len(layouts[index]) != len(decoded_fragments[assignment[index]])
                for index in range(len(layouts))
            ):
                continue
            for alphabet in alphabets:
                inverse: dict[int, tuple[int, ...]] = {}
                for byte in set(alphabet):
                    inverse[byte] = tuple(
                        index for index, value in enumerate(alphabet) if value == byte
                    )
                equations: list[tuple[tuple[int, ...], tuple[int, ...]]] = []
                possible = True
                for layout_index, fragment_index in enumerate(assignment):
                    for byte, bit_layout in zip(
                        decoded_fragments[fragment_index], layouts[layout_index], strict=True
                    ):
                        values = inverse.get(byte)
                        if not values:
                            possible = False
                            break
                        equations.append((values, bit_layout))
                    if not possible:
                        break
                if not possible:
                    continue
                bit_values = [-1] * (transformed_length * 8)
                stack: list[tuple[int, list[int]]] = [(0, bit_values)]
                while stack:
                    if time.monotonic() >= deadline:
                        status = Base64SolverStatus.TIMEOUT
                        reason = "solver deadline reached; search is not exhausted"
                        return _constraint_report(
                            status,
                            limits,
                            observed_fragments,
                            tuple(candidates),
                            False,
                            steps,
                            lengths_tested,
                            started,
                            constraints,
                            verification,
                            reason,
                        )
                    equation_index, current = stack.pop()
                    steps += 1
                    if steps > limits.max_solver_steps:
                        status = Base64SolverStatus.RESOURCE_LIMIT
                        reason = "solver step bound reached; search is not exhausted"
                        return _constraint_report(
                            status,
                            limits,
                            observed_fragments,
                            tuple(candidates),
                            False,
                            steps,
                            lengths_tested,
                            started,
                            constraints,
                            verification,
                            reason,
                        )
                    if equation_index == len(equations):
                        remaining = limits.max_candidates - len(candidates)
                        for completed in _complete_bits(current, remaining):
                            transformed = _bits_to_bytes(completed)
                            if source_wide:
                                has_nonzero_wide_padding = any(
                                    transformed[index] != 0
                                    for index in range(1, len(transformed), 2)
                                )
                                if has_nonzero_wide_padding:
                                    continue
                                plaintext = transformed[::2]
                            else:
                                plaintext = transformed
                            key = (plaintext, alphabet)
                            if key in seen:
                                continue
                            if fragments(transformed, alphabet, wide=output_wide) != tuple(
                                observed_fragments[index] for index in assignment
                            ):
                                continue
                            seen.add(key)
                            candidates.append(
                                Base64ConstraintCandidate(
                                    plaintext_hex=plaintext.hex(),
                                    transformed_plaintext_hex=transformed.hex(),
                                    alphabet_hex=alphabet.hex(),
                                    source_wide=source_wide,
                                    output_wide=output_wide,
                                    alignment_assignment=assignment,
                                )
                            )
                            if len(candidates) >= limits.max_candidates:
                                return _constraint_report(
                                    Base64SolverStatus.RESOURCE_LIMIT,
                                    limits,
                                    observed_fragments,
                                    tuple(candidates),
                                    False,
                                    steps,
                                    lengths_tested,
                                    started,
                                    constraints,
                                    verification,
                                    "candidate bound reached; additional solutions may exist",
                                )
                        continue
                    values, bit_layout = equations[equation_index]
                    for sextet in reversed(values):
                        updated = _apply_sextet(current, bit_layout, sextet)
                        if updated is not None:
                            stack.append((equation_index + 1, updated))
    if candidates and status == Base64SolverStatus.UNSAT_WITHIN_MODEL:
        status = Base64SolverStatus.SAT_UNVERIFIED
        reason = "candidate equations are satisfiable; acceptance gates have not run"
    return _constraint_report(
        status,
        limits,
        observed_fragments,
        tuple(candidates),
        status in {Base64SolverStatus.SAT_UNVERIFIED, Base64SolverStatus.UNSAT_WITHIN_MODEL},
        steps,
        lengths_tested,
        started,
        constraints,
        verification,
        reason,
    )


def verified_constraint_report(
    report: Base64ConstraintReport, verified_candidate_indices: Iterable[int]
) -> Base64ConstraintReport:
    """Promote only externally verified candidates to an acceptance status."""
    verified = tuple(dict.fromkeys(verified_candidate_indices))
    if any(index < 0 or index >= len(report.candidates) for index in verified):
        raise ValueError("verified candidate index is outside the solver report")
    if not verified:
        return report
    status = (
        Base64SolverStatus.VERIFIED_CANONICAL_EQUIVALENT
        if len(verified) == 1
        else Base64SolverStatus.MULTIPLE_VERIFIED_EQUIVALENTS
    )
    return Base64ConstraintReport(
        **{
            **report.__dict__,
            "status": status,
            "reason": f"{len(verified)} candidate(s) passed every external acceptance gate",
        }
    )


def _fragment_layout(length: int, prefix_length: int) -> tuple[tuple[int, ...], ...]:
    data_length = prefix_length + length
    pad = (3 - data_length % 3) % 3
    sextet_count = 4 * ((data_length + 2) // 3)
    leading = prefix_length + 1 if prefix_length else 0
    trailing = pad + 1 if pad else 0
    stop = sextet_count - trailing if trailing else sextet_count
    layouts = []
    for sextet_index in range(leading, stop):
        bits = []
        for offset in range(6):
            data_bit = sextet_index * 6 + offset
            byte_index, bit_index = divmod(data_bit, 8)
            if byte_index >= data_length:
                bits.append(-1)  # constant zero
            elif byte_index < prefix_length:
                bit = (0x41 >> (7 - bit_index)) & 1
                bits.append(-2 if bit else -1)
            else:
                bits.append((byte_index - prefix_length) * 8 + bit_index)
        layouts.append(tuple(bits))
    return tuple(layouts)


def _fragment_layout_length(length: int, prefix_length: int) -> int:
    data_length = prefix_length + length
    pad = (3 - data_length % 3) % 3
    sextet_count = 4 * ((data_length + 2) // 3)
    leading = prefix_length + 1 if prefix_length else 0
    trailing = pad + 1 if pad else 0
    return sextet_count - leading - trailing


def _apply_sextet(
    current: list[int], layout: tuple[int, ...], sextet: int
) -> list[int] | None:
    updated = current.copy()
    for offset, reference in enumerate(layout):
        bit = (sextet >> (5 - offset)) & 1
        if reference == -1:
            if bit != 0:
                return None
        elif reference == -2:
            if bit != 1:
                return None
        elif updated[reference] not in {-1, bit}:
            return None
        else:
            updated[reference] = bit
    return updated


def _complete_bits(bits: list[int], limit: int) -> Iterable[list[int]]:
    unknown = [index for index, value in enumerate(bits) if value == -1]
    combinations = 1 << len(unknown)
    for value in range(min(combinations, max(0, limit))):
        completed = bits.copy()
        for bit_index, target in enumerate(unknown):
            completed[target] = (value >> bit_index) & 1
        yield completed


def _bits_to_bytes(bits: list[int]) -> bytes:
    return bytes(
        sum(bits[offset + bit] << (7 - bit) for bit in range(8))
        for offset in range(0, len(bits), 8)
    )


def _constraint_report(
    status: Base64SolverStatus,
    limits: Base64SolverLimits,
    observed: tuple[bytes, ...],
    candidates: tuple[Base64ConstraintCandidate, ...],
    exhausted: bool,
    steps: int,
    lengths: int,
    started: float,
    constraints: tuple[str, ...],
    verification: tuple[str, ...],
    reason: str | None,
) -> Base64ConstraintReport:
    return Base64ConstraintReport(
        status=status,
        model=(
            "exact YARA 4.5.8 trimmed-sextet equations; explicit finite alphabets; "
            "one source character mode"
        ),
        limits=limits,
        observed_fragments_hex=tuple(item.hex() for item in observed),
        candidates=candidates,
        candidate_count=len(candidates),
        search_exhausted=exhausted,
        solver_steps=steps,
        lengths_tested=lengths,
        elapsed_ms=(time.monotonic() - started) * 1000,
        constraints=constraints,
        assumptions=(
            "supplied verifier fragments are complete transformed alternatives",
            "the true alphabet is among the explicit candidates",
            "the source uses the selected single ASCII or wide character mode",
            "solutions outside configured bounds are not classified",
        ),
        verification_required=verification,
        reason=reason,
    )
