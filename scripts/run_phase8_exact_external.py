#!/usr/bin/env python3
"""Prepare, execute, and summarize the Phase 8 exact-runtime corpus audit."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import time
from pathlib import Path
from typing import Any

from yaradec.pipeline import recover_bytes
from yaradec.verification.compare import corpus_for
from yaradec.verification.exact_runtime import YARA_COMMIT, YARA_VERSION

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CORPUS = ROOT / "build" / "external" / "evaluation"
DEFAULT_OUTPUT = ROOT / "build" / "external" / "phase8-exact-runtime"


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text().splitlines() if line]


def _unique(values: list[bytes]) -> list[bytes]:
    return list(dict.fromkeys(values))


def prepare(corpus: Path, output: Path, cap: int) -> dict[str, Any]:
    started = time.perf_counter()
    output.mkdir(parents=True, exist_ok=True)
    samples_root = output / "samples"
    samples_root.mkdir(exist_ok=True)
    records = _read_jsonl(corpus / "external-records.jsonl")
    manifest_lines = []
    prepared = []
    for record in records:
        if record.get("evaluation_status") != "verified_normalized_identity":
            continue
        identifier = str(record["id"])
        repository = str(record["repository"])
        original = corpus / repository / "compiled" / f"{identifier}.yarc"
        candidate = corpus / "recovered-compiled" / f"{identifier}.yarc"
        if not original.is_file() or not candidate.is_file():
            raise FileNotFoundError(f"missing exact artifact for {identifier}")
        recovery = recover_bytes(original.read_bytes())
        samples: list[bytes] = []
        for outcome in recovery.outcomes:
            samples.extend(corpus_for(outcome.rule.strings, outcome.condition))
        selected = _unique(samples)[:cap]
        sample_dir = samples_root / identifier
        sample_dir.mkdir(exist_ok=True)
        for stale in sample_dir.glob("*.bin"):
            stale.unlink()
        hashes = []
        for index, sample in enumerate(selected):
            sample_path = sample_dir / f"{index:04d}.bin"
            sample_path.write_bytes(sample)
            hashes.append(hashlib.sha256(sample).hexdigest())
        manifest_lines.append(
            "\t".join(
                (
                    identifier,
                    f"/workspace/{original.relative_to(ROOT)}",
                    f"/workspace/{candidate.relative_to(ROOT)}",
                    f"/workspace/{sample_dir.relative_to(ROOT)}",
                )
            )
        )
        prepared.append(
            {
                "id": identifier,
                "repository": repository,
                "path": record["path"],
                "samples": len(selected),
                "sample_sha256": hashes,
            }
        )
    manifest = output / "manifest.tsv"
    manifest.write_text("\n".join(manifest_lines) + "\n")
    records_path = output / "prepared-records.jsonl"
    records_path.write_text("".join(json.dumps(item, sort_keys=True) + "\n" for item in prepared))
    report = {
        "schema": "yaradec.phase8-exact-preparation/v1",
        "files": len(prepared),
        "samples": sum(item["samples"] for item in prepared),
        "sample_cap_per_file": cap,
        "sample_generation": "unchanged Phase 7 pattern- and predicate-directed corpus",
        "runtime_seconds": time.perf_counter() - started,
        "manifest": str(manifest.relative_to(ROOT)),
        "records": str(records_path.relative_to(ROOT)),
    }
    (output / "preparation-summary.json").write_text(json.dumps(report, indent=2) + "\n")
    return report


def execute(output: Path) -> None:
    command = [
        "docker",
        "run",
        "--rm",
        "--platform",
        "linux/arm64",
        "--volume",
        f"{ROOT}:/workspace",
        "yaradec-yara:4.5.8",
        "bash",
        "/workspace/scripts/run_exact_external_batch.sh",
        f"/workspace/{(output / 'manifest.tsv').relative_to(ROOT)}",
        f"/workspace/{output.relative_to(ROOT)}",
    ]
    subprocess.run(command, check=True)


def finalize(corpus: Path, output: Path) -> dict[str, Any]:
    started = time.perf_counter()
    prepared = _read_jsonl(output / "prepared-records.jsonl")
    historical = {
        str(item["id"]): item
        for item in _read_jsonl(corpus / "external-observable-records.jsonl")
    }
    results = []
    for item in prepared:
        identifier = str(item["id"])
        result_path = output / "results" / f"{identifier}.json"
        error_path = output / "errors" / f"{identifier}.log"
        if not result_path.is_file():
            results.append(
                {
                    **item,
                    "loaded": False,
                    "execution_succeeded": False,
                    "error": error_path.read_text() if error_path.is_file() else "missing result",
                }
            )
            continue
        raw = json.loads(result_path.read_text())
        comparison = raw["comparison"]
        engine = raw["engine"]
        if engine.get("version") != YARA_VERSION or engine.get("commit") != YARA_COMMIT:
            raise RuntimeError(f"invalid engine attestation for {identifier}: {engine!r}")
        old = historical.get(identifier, {})
        result = {
            **item,
            "loaded": True,
            "execution_succeeded": comparison["scan_errors"] == 0,
            "samples": comparison["samples"],
            "agreed": comparison["agreed"],
            "agreement_rate": comparison["agreement_rate"],
            "scan_errors": comparison["scan_errors"],
            "warnings": comparison["warnings"],
            "disagreements": len(comparison["disagreements"]),
            "historical_python_samples": old.get("samples"),
            "historical_python_agreed": old.get("agreed"),
            "historical_phase7_metric_difference": (
                old.get("samples") != comparison["samples"]
                or old.get("agreed") != comparison["agreed"]
            ),
            "result": str(result_path.relative_to(ROOT)),
        }
        results.append(result)
    records_path = output / "exact-observable-records.jsonl"
    records_path.write_text("".join(json.dumps(item, sort_keys=True) + "\n" for item in results))
    samples = sum(int(item.get("samples", 0)) for item in results)
    agreed = sum(int(item.get("agreed", 0)) for item in results)
    report = {
        "schema": "yaradec.phase8-exact-runtime-summary/v1",
        "historical_baseline": "phase7-1230",
        "historical_results_modified": False,
        "engine": {
            "name": "libyara",
            "version": YARA_VERSION,
            "commit": YARA_COMMIT,
            "api": "yr_rules_scan_mem",
            "fast_mode": False,
        },
        "files": len(results),
        "compiled_pairs_loaded": sum(bool(item.get("loaded")) for item in results),
        "scan_execution_successes": sum(
            bool(item.get("execution_succeeded")) for item in results
        ),
        "files_with_full_agreement": sum(
            item.get("agreement_rate") == 1.0 and item.get("scan_errors") == 0
            for item in results
        ),
        "samples": samples,
        "agreed": agreed,
        "agreement_rate": agreed / samples if samples else 0.0,
        "scan_errors": sum(int(item.get("scan_errors", 0)) for item in results),
        "scanner_warnings": sum(int(item.get("warnings", 0)) for item in results),
        "disagreements": sum(int(item.get("disagreements", 0)) for item in results),
        "historical_phase7_metric_differences": sum(
            bool(item.get("historical_phase7_metric_difference")) for item in results
        ),
        "comparison_scope": "complete deterministic native records",
        "formal_equivalence": False,
        "runtime_seconds": time.perf_counter() - started,
        "records": str(records_path.relative_to(ROOT)),
    }
    (output / "exact-observable-summary.json").write_text(json.dumps(report, indent=2) + "\n")
    return report


def _python_public_fingerprint(matches: object) -> str:
    rules = []
    for match in matches:  # type: ignore[union-attr]
        strings = []
        for string_match in match.strings:
            occurrences = [
                {
                    "offset": int(instance.offset),
                    "length": int(instance.matched_length),
                    "data_hex": bytes(instance.matched_data).hex(),
                }
                for instance in string_match.instances
            ]
            strings.append(
                {
                    "identifier": string_match.identifier,
                    "occurrences": sorted(
                        occurrences,
                        key=lambda item: (
                            item["offset"], item["length"], item["data_hex"]
                        ),
                    ),
                }
            )
        rules.append(
            {
                "namespace": match.namespace,
                "identifier": match.rule,
                "strings": sorted(strings, key=lambda item: item["identifier"]),
            }
        )
    canonical = json.dumps(
        sorted(rules, key=lambda item: (item["namespace"], item["identifier"])),
        separators=(",", ":"),
        sort_keys=True,
    ).encode()
    return hashlib.sha256(canonical).hexdigest()


def cross_runtime(corpus: Path, output: Path) -> dict[str, Any]:
    """Compare exact native public observables to yara-python 4.5.4."""
    import yara  # type: ignore[import-not-found]

    started = time.perf_counter()
    prepared = _read_jsonl(output / "prepared-records.jsonl")
    records = []
    for item in prepared:
        identifier = str(item["id"])
        result_path = output / "results" / f"{identifier}.json"
        if not result_path.is_file():
            records.append({**item, "compared": False, "error": "missing native result"})
            continue
        raw = json.loads(result_path.read_text())
        expected = raw["comparison"]["original_public_observable_sha256"]
        original = (
            corpus
            / str(item["repository"])
            / "compiled"
            / f"{identifier}.yarc"
        )
        try:
            rules = yara.load(str(original))
            sample_paths = sorted((output / "samples" / identifier).glob("*.bin"))
            observed = [
                _python_public_fingerprint(rules.match(data=path.read_bytes()))
                for path in sample_paths
            ]
            differing = [
                index
                for index, (left, right) in enumerate(zip(expected, observed, strict=True))
                if left != right
            ]
            records.append(
                {
                    **item,
                    "compared": True,
                    "samples": len(observed),
                    "agreed": len(observed) - len(differing),
                    "differing_sample_indices": differing,
                    "full_agreement": not differing,
                }
            )
        except yara.Error as exc:
            records.append({**item, "compared": False, "error": str(exc)})
    records_path = output / "python-native-records.jsonl"
    records_path.write_text("".join(json.dumps(item, sort_keys=True) + "\n" for item in records))
    samples = sum(int(item.get("samples", 0)) for item in records)
    agreed = sum(int(item.get("agreed", 0)) for item in records)
    report = {
        "schema": "yaradec.phase8-python-native-crosscheck/v1",
        "native_engine": {
            "name": "libyara",
            "version": YARA_VERSION,
            "commit": YARA_COMMIT,
        },
        "python_engine": {"name": "yara-python", "version": yara.__version__},
        "files": len(records),
        "files_compared": sum(bool(item.get("compared")) for item in records),
        "files_with_full_agreement": sum(bool(item.get("full_agreement")) for item in records),
        "samples": samples,
        "agreed": agreed,
        "agreement_rate": agreed / samples if samples else 0.0,
        "differences": samples - agreed,
        "comparison_scope": "public matching rules and public string occurrences",
        "formal_equivalence": False,
        "runtime_seconds": time.perf_counter() - started,
        "records": str(records_path.relative_to(ROOT)),
    }
    (output / "python-native-summary.json").write_text(json.dumps(report, indent=2) + "\n")
    return report


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "action", choices=("prepare", "execute", "finalize", "cross-runtime", "all")
    )
    parser.add_argument("--corpus", type=Path, default=DEFAULT_CORPUS)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--max-samples-per-file", type=int, default=32)
    args = parser.parse_args()
    corpus = args.corpus.resolve()
    output = args.output.resolve()
    if args.action in {"prepare", "all"}:
        print(json.dumps(prepare(corpus, output, args.max_samples_per_file), indent=2))
    if args.action in {"execute", "all"}:
        execute(output)
    if args.action in {"finalize", "all"}:
        print(json.dumps(finalize(corpus, output), indent=2))
    if args.action in {"cross-runtime", "all"}:
        print(json.dumps(cross_runtime(corpus, output), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
