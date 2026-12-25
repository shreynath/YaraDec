"""Compare two YARA sources on a corpus built from recovered literals.

This compiles source text. It does not load a compiled rules file.
"""

from __future__ import annotations

import importlib
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast

from yaradec.analysis.expressions import Expr
from yaradec.binary.structures import StringRecord


@dataclass
class Disagreement:
    sample_index: int
    sample_length: int
    original: list[str]
    recovered: list[str]


@dataclass
class Agreement:
    samples: int
    agreed: int
    disagreements: list[Disagreement] = field(default_factory=list)
    original_compiled: bool = False
    recovered_compiled: bool = False
    compile_error: str | None = None

    @property
    def rate(self) -> float:
        if self.samples == 0:
            return 0.0
        return self.agreed / self.samples

    def to_dict(self) -> dict[str, object]:
        return {
            "samples": self.samples,
            "agreed": self.agreed,
            "agreement_rate": self.rate,
            "original_compiled": self.original_compiled,
            "recovered_compiled": self.recovered_compiled,
            "compile_error": self.compile_error,
            "disagreements": [
                {
                    "sample_index": item.sample_index,
                    "sample_length": item.sample_length,
                    "original": item.original,
                    "recovered": item.recovered,
                }
                for item in self.disagreements
            ],
            "formal_equivalence": False,
        }


@dataclass
class ObservableDisagreement:
    sample_index: int
    sample_length: int
    original: list[tuple[object, ...]]
    recovered: list[tuple[object, ...]]


@dataclass
class ObservableAgreement:
    samples: int
    agreed: int
    disagreements: list[ObservableDisagreement] = field(default_factory=list)
    compile_error: str | None = None

    @property
    def rate(self) -> float:
        return self.agreed / self.samples if self.samples else 0.0

    def to_dict(self) -> dict[str, object]:
        return {
            "samples": self.samples,
            "agreed": self.agreed,
            "agreement_rate": self.rate,
            "compile_error": self.compile_error,
            "observables": [
                "rule_decision",
                "string_identifier",
                "occurrence_count",
                "offset",
                "matched_length",
                "matched_data",
            ],
            "disagreements": [
                {
                    "sample_index": item.sample_index,
                    "sample_length": item.sample_length,
                    "original": item.original,
                    "recovered": item.recovered,
                }
                for item in self.disagreements
            ],
            "formal_equivalence": False,
        }


def compare_sources(
    original_source: str,
    recovered_source: str,
    samples: list[bytes],
) -> Agreement:
    yara = importlib.import_module("yara")

    try:
        original = yara.compile(source=original_source)
        recovered = yara.compile(source=recovered_source)
    except yara.Error as exc:
        return Agreement(0, 0, compile_error=str(exc))
    disagreements: list[Disagreement] = []
    agreed = 0
    for index, sample in enumerate(samples):
        left = _names(original.match(data=sample))
        right = _names(recovered.match(data=sample))
        if left == right:
            agreed += 1
        else:
            disagreements.append(Disagreement(index, len(sample), left, right))
    return Agreement(
        samples=len(samples),
        agreed=agreed,
        disagreements=disagreements,
        original_compiled=True,
        recovered_compiled=True,
    )


def compare_compiled(
    original_path: Path,
    recovered_source: str,
    samples: list[bytes],
) -> Agreement:
    """Load a trusted compiled original and compare it with recovered source."""
    yara = importlib.import_module("yara")

    try:
        original = yara.load(str(original_path))
        recovered = yara.compile(source=recovered_source)
    except yara.Error as exc:
        return Agreement(0, 0, compile_error=str(exc))
    disagreements: list[Disagreement] = []
    agreed = 0
    for index, sample in enumerate(samples):
        left = _names(original.match(data=sample))
        right = _names(recovered.match(data=sample))
        if left == right:
            agreed += 1
        else:
            disagreements.append(Disagreement(index, len(sample), left, right))
    return Agreement(
        samples=len(samples),
        agreed=agreed,
        disagreements=disagreements,
        original_compiled=True,
        recovered_compiled=True,
    )


def compare_match_observables(
    original_source: str,
    recovered_source: str,
    samples: list[bytes],
) -> ObservableAgreement:
    """Compare stable yara-python rule and string-match observables."""
    yara = importlib.import_module("yara")
    try:
        original = yara.compile(source=original_source)
        recovered = yara.compile(source=recovered_source)
    except yara.Error as exc:
        return ObservableAgreement(0, 0, compile_error=str(exc))
    disagreements = []
    agreed = 0
    for index, sample in enumerate(samples):
        left = _observable_matches(original.match(data=sample))
        right = _observable_matches(recovered.match(data=sample))
        if left == right:
            agreed += 1
        else:
            disagreements.append(
                ObservableDisagreement(index, len(sample), left, right)
            )
    return ObservableAgreement(len(samples), agreed, disagreements)


def compare_compiled_observables(
    original_path: Path,
    recovered_source: str,
    samples: list[bytes],
) -> ObservableAgreement:
    """Compare a trusted compiled original with recovered source observables.

    Loading compiled rules invokes libyara and therefore belongs only in validation
    workflows over locally produced, trusted artifacts.
    """
    yara = importlib.import_module("yara")
    try:
        original = yara.load(str(original_path))
        recovered = yara.compile(source=recovered_source)
    except yara.Error as exc:
        return ObservableAgreement(0, 0, compile_error=str(exc))
    disagreements: list[ObservableDisagreement] = []
    agreed = 0
    for index, sample in enumerate(samples):
        left = _observable_matches(original.match(data=sample))
        right = _observable_matches(recovered.match(data=sample))
        if left == right:
            agreed += 1
        else:
            disagreements.append(
                ObservableDisagreement(index, len(sample), left, right)
            )
    return ObservableAgreement(len(samples), agreed, disagreements)


def compare_compiled_files_observables(
    original_path: Path,
    candidate_path: Path,
    samples: list[bytes],
) -> ObservableAgreement:
    """Compare two trusted compiled artifacts with the local libyara runtime."""
    yara = importlib.import_module("yara")
    try:
        original = yara.load(str(original_path))
        candidate = yara.load(str(candidate_path))
    except yara.Error as exc:
        return ObservableAgreement(0, 0, compile_error=str(exc))
    disagreements: list[ObservableDisagreement] = []
    agreed = 0
    for index, sample in enumerate(samples):
        left = _observable_matches(original.match(data=sample))
        right = _observable_matches(candidate.match(data=sample))
        if left == right:
            agreed += 1
        else:
            disagreements.append(
                ObservableDisagreement(index, len(sample), left, right)
            )
    return ObservableAgreement(len(samples), agreed, disagreements)


def corpus_for(strings: list[StringRecord], condition: Expr | None) -> list[bytes]:
    """Build a small behavioral corpus from literals and filesize boundaries."""
    examples = {
        item.identifier: _string_examples(item)
        for item in strings
        if item.supported
    }
    payloads = [sample for values in examples.values() for sample in values]
    by_identifier = {
        identifier: values[0] for identifier, values in examples.items() if values
    }
    samples: list[bytes] = [b"", b"\x00", b"ordinary text"]
    for payload in payloads:
        samples.append(payload)
        samples.append(payload + b"\x00tail")
        samples.append(payload.upper())
        samples.append(payload.lower())
        if payload:
            flipped = bytearray(payload)
            flipped[-1] ^= 0x01
            samples.append(bytes(flipped))
        samples.extend([payload * 2, payload * 3, payload + payload[-1:] * len(payload)])
    if payloads:
        samples.append(b" ".join(payloads))
        samples.append(b"".join(payloads))
    for threshold in _filesize_thresholds(condition):
        # Larger boundaries are left to explicit tests. A 2MB rule would
        # otherwise allocate several multi-megabyte samples on every run.
        if threshold < 0 or threshold > 64 * 1024:
            continue
        filler = payloads[0] if payloads else b"A"
        for size in {max(threshold - 1, 0), threshold, threshold + 1}:
            samples.append(_sized(filler, size))
    samples.extend(_predicate_samples(condition, by_identifier))
    # ELF magic is a common onboarding predicate. Include it with and without literals.
    magic = b"\x7fELF"
    samples.append(magic)
    for payload in payloads:
        samples.append(magic + payload)
    if payloads:
        samples.append(magic + b"".join(payloads))
    unique: list[bytes] = []
    seen: set[bytes] = set()
    for sample in samples:
        if sample in seen:
            continue
        seen.add(sample)
        unique.append(sample)
    return unique


def _string_examples(record: StringRecord) -> list[bytes]:
    if record.payload:
        return [record.payload]
    if record.source_pattern is None:
        return []
    source = record.source_pattern
    if source.startswith("{") and source.endswith("}"):
        return _hex_examples(source[1:-1].split())
    if source.startswith("/") and source.endswith("/"):
        return _regex_examples(source[1:-1])
    return []


def _hex_examples(tokens: list[str]) -> list[bytes]:
    variants = [bytearray(), bytearray()]
    for token in tokens:
        if len(token) == 2 and all(char in "0123456789abcdefABCDEF?" for char in token):
            low = int(token.replace("?", "0"), 16)
            high = int(token.replace("?", "F"), 16)
            variants[0].append(low)
            variants[1].append(high)
            continue
        if token.startswith("[") and token.endswith("]"):
            bounds = token[1:-1].split("-", 1)
            try:
                minimum = int(bounds[0])
                maximum = int(bounds[-1])
            except ValueError:
                return []
            if not (0 <= minimum <= maximum <= 4096):
                return []
            variants[0].extend(b"G" * minimum)
            variants[1].extend(b"G" * maximum)
            continue
        return []
    return _unique_bytes([bytes(item) for item in variants])


def _regex_examples(body: str) -> list[bytes]:
    anchored_start = body.startswith("^")
    anchored_end = body.endswith("$") and not body.endswith(r"\$")
    if anchored_start:
        body = body[1:]
    if anchored_end:
        body = body[:-1]
    branches = [body]
    if body.startswith("(") and body.endswith(")") and "|" in body:
        branches = body[1:-1].split("|", 1)
    examples = []
    for branch in branches:
        exemplar = _regex_branch_exemplar(branch)
        if exemplar is None:
            continue
        examples.append(exemplar)
        if anchored_start:
            examples.append(b"X" + exemplar)
        if anchored_end:
            examples.append(exemplar + b"X")
    return _unique_bytes(examples)


def _regex_branch_exemplar(body: str) -> bytes | None:
    output = bytearray()
    index = 0
    escapes = {"w": ord("A"), "W": ord("-"), "s": ord(" "), "S": ord("A"),
               "d": ord("0"), "D": ord("A"), "b": None, "B": None}
    while index < len(body):
        char = body[index]
        if char == ".":
            value = ord("X")
            index += 1
            if index < len(body) and body[index] == "{":
                end = body.find("}", index)
                if end < 0:
                    return None
                try:
                    count = int(body[index + 1 : end].split(",", 1)[0])
                except ValueError:
                    return None
                if not 0 <= count <= 4096:
                    return None
                output.extend(bytes([value]) * count)
                index = end + 1
                if index < len(body) and body[index] == "?":
                    index += 1
                continue
            output.append(value)
            continue
        if char == "[":
            end = body.find("]", index + 1)
            if end < 0:
                return None
            chosen = _class_exemplar(body[index + 1 : end])
            if chosen is None:
                return None
            output.append(chosen)
            index = end + 1
            continue
        if char == "\\":
            if index + 1 >= len(body):
                return None
            escaped = body[index + 1]
            if escaped == "x" and index + 3 < len(body):
                try:
                    output.append(int(body[index + 2 : index + 4], 16))
                except ValueError:
                    return None
                index += 4
                continue
            if escaped in escapes:
                escaped_value = escapes[escaped]
                if escaped_value is not None:
                    output.append(escaped_value)
                index += 2
                continue
            output.extend(escaped.encode("latin-1"))
            index += 2
            continue
        try:
            output.extend(char.encode("latin-1"))
        except UnicodeEncodeError:
            return None
        index += 1
    return bytes(output)


def _class_exemplar(body: str) -> int | None:
    negated = body.startswith("^")
    if negated:
        body = body[1:]
    if not body:
        return None
    if body.startswith(r"\x") and len(body) >= 4:
        try:
            chosen = int(body[2:4], 16)
        except ValueError:
            return None
    elif body.startswith("\\") and len(body) >= 2:
        chosen = ord(body[1])
    else:
        chosen = ord(body[0])
    if not negated:
        return chosen
    for candidate in (ord("A"), ord("0"), 0, 255):
        if candidate != chosen:
            return candidate
    return None


def _unique_bytes(items: list[bytes]) -> list[bytes]:
    seen: set[bytes] = set()
    result = []
    for item in items:
        if item not in seen:
            seen.add(item)
            result.append(item)
    return result


def minimize_counterexample(
    original_source: str,
    recovered_source: str,
    sample: bytes,
) -> bytes:
    """Remove chunks while preserving a demonstrated source disagreement."""
    if not compare_sources(original_source, recovered_source, [sample]).disagreements:
        return sample
    candidate = sample
    granularity = 2
    while len(candidate) > 1:
        chunk = max(1, (len(candidate) + granularity - 1) // granularity)
        reduced = False
        for start in range(0, len(candidate), chunk):
            proposal = candidate[:start] + candidate[start + chunk :]
            if compare_sources(original_source, recovered_source, [proposal]).disagreements:
                candidate = proposal
                granularity = max(2, granularity - 1)
                reduced = True
                break
        if not reduced:
            if granularity >= len(candidate):
                break
            granularity = min(len(candidate), granularity * 2)
    return candidate


def _sized(filler: bytes, size: int) -> bytes:
    if size == 0:
        return b""
    if not filler:
        filler = b"A"
    repeats = (size // len(filler)) + 1
    return (filler * repeats)[:size]


def _filesize_thresholds(condition: Expr | None) -> list[int]:
    if condition is None:
        return []
    found: list[int] = []

    def walk(node: Expr) -> None:
        if node.kind in {"lt", "le", "gt", "ge", "eq"} and any(
            arg.kind == "filesize" for arg in node.args
        ):
            for arg in node.args:
                if arg.kind == "int" and isinstance(arg.value, int):
                    found.append(arg.value)
        for arg in node.args:
            walk(arg)

    walk(condition)
    return found


def _predicate_samples(
    condition: Expr | None,
    payloads: dict[str, bytes],
) -> list[bytes]:
    if condition is None:
        return []
    samples: list[bytes] = []

    def integer(node: Expr) -> int | None:
        return node.value if node.kind == "int" and isinstance(node.value, int) else None

    def payload(node: Expr) -> bytes | None:
        if node.kind == "string" and isinstance(node.value, str):
            return payloads.get(node.value)
        return None

    def walk(node: Expr) -> None:
        if node.kind == "found_at" and len(node.args) == 2:
            data = payload(node.args[0])
            offset = integer(node.args[1])
            if data is not None and offset is not None and 0 <= offset <= 64 * 1024:
                for point in {max(0, offset - 1), offset, offset + 1}:
                    samples.append(b"X" * point + data)
        if node.kind == "found_in" and len(node.args) == 3:
            data = payload(node.args[0])
            start = integer(node.args[1])
            end = integer(node.args[2])
            if data is not None and start is not None and end is not None and 0 <= end <= 64 * 1024:
                samples.extend(
                    [
                        b"X" * max(0, start - 1) + data,
                        b"X" * start + data,
                        b"X" * max(start, end - len(data)) + data,
                        b"X" * (end + 1) + data,
                    ]
                )
        if node.kind in {"eq", "neq", "lt", "le", "gt", "ge"} and len(node.args) == 2:
            count_node = next((item for item in node.args if item.kind == "count"), None)
            threshold_node = next((item for item in node.args if item.kind == "int"), None)
            if count_node is not None and threshold_node is not None and count_node.args:
                data = payload(count_node.args[0])
                threshold = integer(threshold_node)
                if data is not None and threshold is not None and 0 <= threshold <= 64:
                    for count in {max(0, threshold - 1), threshold, threshold + 1}:
                        samples.append(b" ".join([data] * count))
        if node.kind == "read" and node.args:
            offset = integer(node.args[0])
            widths = {
                "int8": 1,
                "uint8": 1,
                "int16": 2,
                "uint16": 2,
                "int16be": 2,
                "uint16be": 2,
                "int32": 4,
                "uint32": 4,
                "int32be": 4,
                "uint32be": 4,
            }
            width = widths.get(str(node.value))
            if offset is not None and width is not None and 0 <= offset <= 64 * 1024:
                for size in {max(0, offset - 1), offset, offset + width - 1, offset + width}:
                    samples.append(b"\x00" * size)
        for child in node.args:
            walk(child)

    walk(condition)
    return samples


def _names(matches: object) -> list[str]:
    names = [f"{match.namespace}:{match.rule}" for match in matches]  # type: ignore[attr-defined]
    return sorted(names)


def _observable_matches(matches: object) -> list[tuple[object, ...]]:
    result: list[tuple[object, ...]] = []
    for match in cast(Iterable[Any], matches):
        result.append(("rule", match.namespace, match.rule))
        for string_match in match.strings:
            instances = []
            for instance in string_match.instances:
                data = bytes(instance.matched_data)
                instances.append((int(instance.offset), int(instance.matched_length), data.hex()))
            result.append(
                (
                    "string",
                    match.namespace,
                    match.rule,
                    string_match.identifier,
                    tuple(sorted(instances)),
                )
            )
    return sorted(result, key=repr)
