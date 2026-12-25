"""Pinned YARA 4.5.8 native runtime oracle integration.

The native scanner runs in the exact-version container. There is deliberately
no fallback to yara-python: callers asking for this backend either receive an
exact 4.5.8 result or an explicit error.
"""

from __future__ import annotations

import json
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from yaradec.errors import YaraDecError

YARA_VERSION = "4.5.8"
YARA_COMMIT = "84b0e3cc0e42f8f8e6b84d19c97ec3ac6ff8aee8"
IMAGE = "yaradec-yara:4.5.8"


class ExactRuntimeError(YaraDecError):
    """The exact runtime could not produce a trustworthy result."""


@dataclass(frozen=True)
class ExactDisagreement:
    sample_index: int
    sample_length: int
    original: list[dict[str, Any]]
    recovered: list[dict[str, Any]]


@dataclass
class ExactAgreement:
    samples: int
    agreed: int
    disagreements: list[ExactDisagreement] = field(default_factory=list)
    compile_error: str | None = None
    engine: dict[str, Any] = field(default_factory=dict)

    @property
    def rate(self) -> float:
        return self.agreed / self.samples if self.samples else 0.0

    def to_dict(self) -> dict[str, object]:
        return {
            "samples": self.samples,
            "agreed": self.agreed,
            "agreement_rate": self.rate,
            "compile_error": self.compile_error,
            "runtime_backend": "exact-4.5.8",
            "engine": self.engine,
            "observables": [
                "private_and_public_rule_decision",
                "namespace",
                "string_identifier",
                "occurrence_count",
                "base",
                "offset",
                "matched_length",
                "matched_bytes",
                "xor_key",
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


def repository_root() -> Path:
    return Path(__file__).resolve().parents[3]


def compile_source_exact(source: str, output: Path) -> None:
    """Compile source using only the pinned exact-version container."""
    root = repository_root()
    output = output.resolve()
    if not output.is_relative_to(root):
        raise ExactRuntimeError("exact compiler output must be inside the repository")
    staging_root = root / "build" / "exact-runtime"
    staging_root.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="compile-", dir=staging_root) as directory:
        source_path = Path(directory) / "input.yar"
        source_path.write_text(source)
        source_container = f"/workspace/{source_path.relative_to(root)}"
        output_container = f"/workspace/{output.relative_to(root)}"
        output.parent.mkdir(parents=True, exist_ok=True)
        command = [
            "docker",
            "run",
            "--rm",
            "--platform",
            "linux/arm64",
            "--volume",
            f"{root}:/workspace",
            IMAGE,
            "yarac",
            source_container,
            output_container,
        ]
        _run(command, "exact YARA compilation")
    if not output.is_file():
        raise ExactRuntimeError("exact compiler did not create the requested artifact")


def scan_compiled_exact(
    rules_path: Path,
    samples: list[bytes],
    *,
    externals: dict[str, bool | int | float | str] | None = None,
) -> dict[str, Any]:
    """Scan samples with the pinned 4.5.8 libyara oracle."""
    root = repository_root()
    rules_path = rules_path.resolve()
    if not rules_path.is_relative_to(root):
        raise ExactRuntimeError("exact scanner rules must be inside the repository")
    staging_root = root / "build" / "exact-runtime"
    staging_root.mkdir(parents=True, exist_ok=True)
    script = root / "scripts" / "exact_scan_4_5_8.sh"
    with tempfile.TemporaryDirectory(prefix="samples-", dir=staging_root) as directory:
        sample_paths = []
        for index, sample in enumerate(samples):
            path = Path(directory) / f"sample-{index:06d}.bin"
            path.write_bytes(sample)
            sample_paths.append(path)
        command = [str(script), "--rules", str(rules_path)]
        for name, value in sorted((externals or {}).items()):
            if isinstance(value, bool):
                rendered = "true" if value else "false"
            else:
                rendered = str(value)
            command.extend(("--define", f"{name}={rendered}"))
        command.extend(str(path) for path in sample_paths)
        completed = _run(command, "exact YARA scan")
    try:
        report = json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        raise ExactRuntimeError(f"exact scanner emitted invalid JSON: {exc}") from exc
    engine = report.get("engine")
    if not isinstance(engine, dict) or engine.get("version") != YARA_VERSION:
        raise ExactRuntimeError("exact scanner did not attest YARA 4.5.8")
    if engine.get("commit") != YARA_COMMIT:
        raise ExactRuntimeError("exact scanner commit attestation does not match the target")
    result_samples = report.get("samples")
    if not isinstance(result_samples, list) or len(result_samples) != len(samples):
        raise ExactRuntimeError("exact scanner returned an unexpected sample count")
    return report


def compare_compiled_files_exact(
    original_path: Path,
    candidate_path: Path,
    samples: list[bytes],
    *,
    externals: dict[str, bool | int | float | str] | None = None,
) -> ExactAgreement:
    """Compare complete exact-runtime rule and match records."""
    original = scan_compiled_exact(original_path, samples, externals=externals)
    candidate = scan_compiled_exact(candidate_path, samples, externals=externals)
    left_samples = original["samples"]
    right_samples = candidate["samples"]
    disagreements: list[ExactDisagreement] = []
    agreed = 0
    for index, (left, right) in enumerate(zip(left_samples, right_samples, strict=True)):
        left_errors = left.get("errors", [])
        right_errors = right.get("errors", [])
        if left_errors or right_errors:
            raise ExactRuntimeError(
                f"exact scan error for sample {index}: original={left_errors!r}, "
                f"candidate={right_errors!r}"
            )
        left_rules = _semantic_rules(left.get("rules", []))
        right_rules = _semantic_rules(right.get("rules", []))
        if left_rules == right_rules:
            agreed += 1
        else:
            disagreements.append(
                ExactDisagreement(index, len(samples[index]), left_rules, right_rules)
            )
    return ExactAgreement(
        samples=len(samples),
        agreed=agreed,
        disagreements=disagreements,
        engine=dict(original["engine"]),
    )


def compare_compiled_to_source_exact(
    original_path: Path,
    candidate_source: str,
    samples: list[bytes],
    *,
    externals: dict[str, bool | int | float | str] | None = None,
) -> ExactAgreement:
    root = repository_root()
    staging_root = root / "build" / "exact-runtime"
    staging_root.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="candidate-", dir=staging_root) as directory:
        candidate_path = Path(directory) / "candidate.yarc"
        try:
            compile_source_exact(candidate_source, candidate_path)
        except ExactRuntimeError as exc:
            return ExactAgreement(0, 0, compile_error=str(exc))
        return compare_compiled_files_exact(
            original_path, candidate_path, samples, externals=externals
        )


def _semantic_rules(value: object) -> list[dict[str, Any]]:
    """Remove API-presentation fields that are not scan semantics."""
    if not isinstance(value, list):
        raise ExactRuntimeError("exact scanner returned malformed rule observations")
    rules: list[dict[str, Any]] = []
    for raw_rule in value:
        if not isinstance(raw_rule, dict):
            raise ExactRuntimeError("exact scanner returned a malformed rule record")
        rule = {
            key: item
            for key, item in raw_rule.items()
            if key != "reported_by_standard_callback"
        }
        strings = []
        for raw_string in rule.get("strings", []):
            string = {key: item for key, item in raw_string.items() if key != "index"}
            occurrences = []
            for raw_occurrence in string.get("occurrences", []):
                occurrences.append(
                    {
                        key: item
                        for key, item in raw_occurrence.items()
                        if key not in {"callback_data_length", "private_match"}
                    }
                )
            string["occurrences"] = occurrences
            strings.append(string)
        rule["strings"] = strings
        rules.append(rule)
    return rules


def _run(command: list[str], operation: str) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            command,
            check=True,
            capture_output=True,
            text=True,
            timeout=300,
        )
    except FileNotFoundError as exc:
        raise ExactRuntimeError(f"{operation} is unavailable: {exc}") from exc
    except subprocess.TimeoutExpired as exc:
        raise ExactRuntimeError(f"{operation} exceeded the 300 second limit") from exc
    except subprocess.CalledProcessError as exc:
        detail = exc.stderr.strip() or exc.stdout.strip() or f"exit {exc.returncode}"
        raise ExactRuntimeError(f"{operation} failed: {detail}") from exc
