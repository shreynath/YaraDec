"""Command line for the deterministic YARA decompiler."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import tempfile
from pathlib import Path
from typing import Any

from yaradec import __version__
from yaradec.binary.parser import parse_compiled_file
from yaradec.binary.structures import decode_ruleset
from yaradec.disassembler.decoder import disassemble
from yaradec.environment import doctor
from yaradec.errors import ResourceLimit, YaraDecError
from yaradec.limits import RESOURCE_PROFILES
from yaradec.pipeline import recover_bytes


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["crypto"]:
        from yaradec.product import _crypto

        return _crypto(argparse.Namespace(crypto_args=argv[1:]))
    parser = _parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except YaraDecError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="yaradec",
        description="Decompile serialized YARA rules into readable, canonical source",
    )
    parser.add_argument("--version", action="version", version=f"yaradec {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)
    from yaradec.production.cli import add_commands

    add_commands(commands)
    from yaradec.pilot.cli import add_commands as add_pilot_commands

    add_pilot_commands(commands)
    from yaradec.product import add_commands as add_product_commands

    add_product_commands(commands)

    compare_cmd = commands.add_parser(
        "compare-artifacts", help="compare scoped rule and scan-environment properties"
    )
    compare_cmd.add_argument("left", type=Path)
    compare_cmd.add_argument("right", type=Path)
    compare_cmd.add_argument("--left-config", type=Path)
    compare_cmd.add_argument("--right-config", type=Path)
    compare_cmd.add_argument("--output", "-o", type=Path)
    compare_cmd.set_defaults(func=_compare_artifacts)

    legacy_cmd = commands.add_parser(
        "legacy-recover", help="recover an experimental v19 namespace bundle for 4.2.0 validation"
    )
    legacy_cmd.add_argument("path", type=Path)
    legacy_cmd.add_argument("--output-dir", type=Path, required=True)
    legacy_cmd.set_defaults(func=_legacy_recover)

    model_cmd = commands.add_parser("model", help="use the optional offline YaraDec-IR model")
    model_commands = model_cmd.add_subparsers(dest="model_command", required=True)

    model_inspect_cmd = model_commands.add_parser(
        "inspect", help="inspect local base and adapter provenance without loading MLX"
    )
    _add_model_paths(model_inspect_cmd)
    model_inspect_cmd.set_defaults(func=_model_inspect)

    model_generate_cmd = model_commands.add_parser(
        "generate", help="generate one bounded local JSON candidate from a message file"
    )
    model_generate_cmd.add_argument("input", type=Path)
    _add_model_paths(model_generate_cmd)
    _add_model_limits(model_generate_cmd)
    model_generate_cmd.add_argument("--output", "-o", type=Path)
    model_generate_cmd.set_defaults(func=_model_generate)

    model_explain_cmd = model_commands.add_parser(
        "explain", help="explain deterministic recovery using the local adapter"
    )
    model_explain_cmd.add_argument("path", type=Path)
    _add_model_paths(model_explain_cmd)
    _add_model_limits(model_explain_cmd)
    model_explain_cmd.add_argument("--output", "-o", type=Path)
    model_explain_cmd.set_defaults(func=_model_explain)

    scratch_condition_cmd = model_commands.add_parser(
        "scratch-condition",
        help="generate and bytecode-verify one condition with a scratch-model bundle",
    )
    scratch_condition_cmd.add_argument("path", type=Path)
    scratch_condition_cmd.add_argument("--bundle", type=Path, required=True)
    scratch_condition_cmd.add_argument(
        "--beam-width", type=int, choices=range(1, 9), default=8
    )
    scratch_condition_cmd.add_argument("--output", "-o", type=Path)
    scratch_condition_cmd.add_argument(
        "--profile", choices=tuple(RESOURCE_PROFILES), default="standard"
    )
    scratch_condition_cmd.set_defaults(func=_model_scratch_condition)

    doctor_cmd = commands.add_parser("doctor", help="report the local toolchain")
    doctor_cmd.add_argument("--json", action="store_true")
    doctor_cmd.set_defaults(func=_doctor)

    inspect_cmd = commands.add_parser("inspect", help="show the compiled arena")
    inspect_cmd.add_argument("path", type=Path)
    inspect_cmd.add_argument("--json", action="store_true")
    inspect_cmd.add_argument("--profile", choices=tuple(RESOURCE_PROFILES), default="standard")
    inspect_cmd.set_defaults(func=_inspect)

    disasm_cmd = commands.add_parser("disasm", help="disassemble condition bytecode")
    disasm_cmd.add_argument("path", type=Path)
    disasm_cmd.add_argument("--json", action="store_true")
    disasm_cmd.set_defaults(func=_disasm)

    patterns_cmd = commands.add_parser(
        "patterns",
        help="inspect compiled pattern programs separately from condition bytecode",
    )
    patterns_cmd.add_argument("path", type=Path)
    patterns_cmd.add_argument("--json", action="store_true")
    patterns_cmd.set_defaults(func=_patterns)

    ir_cmd = commands.add_parser("ir", help="show recovered expressions and basic blocks")
    ir_cmd.add_argument("path", type=Path)
    ir_cmd.add_argument("--json", action="store_true")
    ir_cmd.set_defaults(func=_ir)

    recover_cmd = commands.add_parser("recover", help="reconstruct YARA source")
    recover_cmd.add_argument("path", type=Path)
    recover_cmd.add_argument("--output", "-o", type=Path)
    recover_cmd.add_argument(
        "--no-llm",
        action="store_true",
        help="use deterministic recovery (this is the default)",
    )
    recover_cmd.add_argument(
        "--llm",
        choices=["ollama"],
        help="not implemented; deterministic recovery remains available without this flag",
    )
    recover_cmd.add_argument("--profile", choices=tuple(RESOURCE_PROFILES), default="standard")
    recover_cmd.set_defaults(func=_recover)

    validate_cmd = commands.add_parser("validate", help="compile and compare match behavior")
    validate_cmd.add_argument("original", type=Path)
    validate_cmd.add_argument("recovered", type=Path)
    validate_cmd.add_argument(
        "--trust-compiled",
        action="store_true",
        help="allow libyara to load a compiled original; do not use this on untrusted files",
    )
    validate_cmd.add_argument(
        "--runtime",
        choices=["python", "exact-4.5.8"],
        default="python",
        help="scan with the host yara-python runtime or pinned native YARA 4.5.8",
    )
    validate_cmd.add_argument("--json", action="store_true")
    validate_cmd.set_defaults(func=_validate)

    models_cmd = commands.add_parser("models", help="list local Ollama models")
    models_cmd.set_defaults(func=_models)

    llm_cmd = commands.add_parser(
        "llm-experiment",
        help="ask local Ollama for condition proposals and compare compiled bytecode",
    )
    llm_cmd.add_argument("path", type=Path)
    llm_cmd.add_argument("--model", default="llama3.2:3b")
    llm_cmd.add_argument("--candidate-output", type=Path)
    llm_cmd.add_argument("--json", action="store_true")
    llm_cmd.set_defaults(func=_llm_experiment)

    coverage_cmd = commands.add_parser(
        "coverage",
        help="report declared and observed opcode/rule recovery coverage",
    )
    coverage_cmd.add_argument("paths", nargs="*", type=Path)
    coverage_cmd.add_argument("--output", "-o", type=Path)
    coverage_cmd.set_defaults(func=_coverage)

    matrix_cmd = commands.add_parser(
        "coverage-matrix",
        help="combine regression and external execution into an opcode/construct matrix",
    )
    matrix_cmd.add_argument("regression", type=Path)
    matrix_cmd.add_argument("external", type=Path)
    matrix_cmd.add_argument("--output", "-o", type=Path)
    matrix_cmd.set_defaults(func=_coverage_matrix)

    generate_cmd = commands.add_parser(
        "dataset-generate",
        help="generate a seeded synthetic YARA source corpus",
    )
    generate_cmd.add_argument("output", type=Path)
    generate_cmd.add_argument("--count", type=int, default=1000)
    generate_cmd.add_argument("--seed", type=int, default=458)
    generate_cmd.set_defaults(func=_dataset_generate)

    scratch_generate_cmd = commands.add_parser(
        "scratch-dataset-generate",
        help="generate the expanded structure-held-out scratch-model corpus",
    )
    scratch_generate_cmd.add_argument("output", type=Path)
    scratch_generate_cmd.add_argument("--count", type=int, default=2000)
    scratch_generate_cmd.add_argument("--seed", type=int, default=1458)
    scratch_generate_cmd.set_defaults(func=_scratch_dataset_generate)

    pattern_generate_cmd = commands.add_parser(
        "pattern-dataset-generate",
        help="generate a seeded corpus grouped by compiled pattern-graph topology",
    )
    pattern_generate_cmd.add_argument("output", type=Path)
    pattern_generate_cmd.add_argument("--count", type=int, default=150)
    pattern_generate_cmd.add_argument("--seed", type=int, default=5458)
    pattern_generate_cmd.set_defaults(func=_pattern_dataset_generate)

    enrich_cmd = commands.add_parser(
        "dataset-enrich",
        help="decode, validate, and export an exact-compiler synthetic corpus",
    )
    enrich_cmd.add_argument("root", type=Path)
    enrich_cmd.add_argument("--compiler-version", default="4.5.8")
    enrich_cmd.set_defaults(func=_dataset_enrich)

    benchmark_cmd = commands.add_parser(
        "benchmark",
        help="run deterministic and local-Ollama systems on held-out structures",
    )
    benchmark_cmd.add_argument("root", type=Path)
    benchmark_cmd.add_argument("--model", default="llama3.2:3b")
    benchmark_cmd.add_argument("--limit", type=int, default=9)
    benchmark_cmd.set_defaults(func=_benchmark)

    deterministic_cmd = commands.add_parser(
        "benchmark-deterministic",
        help="run deterministic recovery over a complete dataset split",
    )
    deterministic_cmd.add_argument("root", type=Path)
    deterministic_cmd.add_argument("--split", default="test")
    deterministic_cmd.set_defaults(func=_benchmark_deterministic)

    external_cmd = commands.add_parser(
        "external-analyze",
        help="analyze pinned external corpora without source-assisted recovery",
    )
    external_cmd.add_argument("root", type=Path)
    external_cmd.add_argument("sources", type=Path)
    external_cmd.set_defaults(func=_external_analyze)

    failures_cmd = commands.add_parser(
        "pattern-failures",
        help="inventory every blocker in unresolved compiled external files",
    )
    failures_cmd.add_argument("records", type=Path)
    failures_cmd.add_argument("compiled_root", type=Path)
    failures_cmd.add_argument("--output", "-o", type=Path, required=True)
    failures_cmd.set_defaults(func=_pattern_failures)

    transformation_cmd = commands.add_parser(
        "transformation-study",
        help="compare exact compiled structures for XOR and base64 experiments",
    )
    transformation_cmd.add_argument("root", type=Path)
    transformation_cmd.add_argument("--output", "-o", type=Path, required=True)
    transformation_cmd.set_defaults(func=_transformation_study)

    pattern_benchmark_cmd = commands.add_parser(
        "pattern-benchmark",
        help="aggregate topology-grouped exact-compiled pattern recovery results",
    )
    pattern_benchmark_cmd.add_argument("root", type=Path)
    pattern_benchmark_cmd.set_defaults(func=_pattern_benchmark)

    fetch_cmd = commands.add_parser(
        "external-fetch",
        help="fetch exact pinned external corpus revisions",
    )
    fetch_cmd.add_argument("config", type=Path)
    fetch_cmd.add_argument("destination", type=Path)
    fetch_cmd.set_defaults(func=_external_fetch)

    finalize_cmd = commands.add_parser(
        "external-finalize",
        help="compare exact-version recompilations for external recoveries",
    )
    finalize_cmd.add_argument("root", type=Path)
    finalize_cmd.set_defaults(func=_external_finalize)

    behavior_cmd = commands.add_parser(
        "external-behavior",
        help="run predicate-directed benign differential tests on verified external recoveries",
    )
    behavior_cmd.add_argument("root", type=Path)
    behavior_cmd.add_argument("--max-samples-per-file", type=int, default=32)
    behavior_cmd.set_defaults(func=_external_behavior)

    observable_cmd = commands.add_parser(
        "external-observables",
        help="compare per-string match offsets, lengths, and bytes on verified recoveries",
    )
    observable_cmd.add_argument("root", type=Path)
    observable_cmd.add_argument("--max-samples-per-file", type=int, default=32)
    observable_cmd.set_defaults(func=_external_observables)

    repair_cmd = commands.add_parser(
        "repair-evaluate",
        help="apply fail-closed eligibility checks for targeted typed-IR repair",
    )
    repair_cmd.add_argument("unresolved", type=Path)
    repair_cmd.add_argument("--model", default="llama3.2:3b")
    repair_cmd.add_argument("--output", type=Path, required=True)
    repair_cmd.add_argument("--report", type=Path, required=True)
    repair_cmd.set_defaults(func=_repair_evaluate)

    status_cmd = commands.add_parser("research-status", help="show milestone status")
    status_cmd.set_defaults(func=_status)
    return parser


def _compare_artifacts(args: argparse.Namespace) -> int:
    from yaradec.verification.claims import compare_artifacts

    try:
        configs = [
            json.loads(p.read_text()) if p else None for p in (args.left_config, args.right_config)
        ]
        if any(c is not None and not isinstance(c, dict) for c in configs):
            raise ValueError("configuration must be a JSON object")
        result = compare_artifacts(
            args.left, args.right, left_config=configs[0], right_config=configs[1]
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    _write_or_print(result, args.output)
    return 0


def _add_model_paths(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--model-path", type=Path, required=True)
    parser.add_argument("--adapter-path", type=Path, required=True)


def _add_model_limits(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--max-tokens", type=int, default=160)
    parser.add_argument("--timeout-seconds", type=int, default=120)
    parser.add_argument("--memory-mb", type=int, default=8192)


def _model_inspect(args: argparse.Namespace) -> int:
    from yaradec.reconstruction.mlx_local import inspect_local_model

    print(json.dumps(inspect_local_model(args.model_path, args.adapter_path), indent=2))
    return 0


def _model_generate(args: argparse.Namespace) -> int:
    from yaradec.reconstruction.mlx_local import MLXLocalError, generate_json

    value = json.loads(args.input.read_text())
    if not isinstance(value, dict) or not isinstance(value.get("messages"), list):
        raise MLXLocalError("input must be an object containing a messages array")
    messages = value["messages"]
    if not all(isinstance(item, dict) for item in messages):
        raise MLXLocalError("every message must be an object")
    report = generate_json(
        messages,
        model_path=args.model_path,
        adapter_path=args.adapter_path,
        max_tokens=args.max_tokens,
        timeout_seconds=args.timeout_seconds,
        memory_mb=args.memory_mb,
    )
    _write_or_print(report, args.output)
    return 0 if report["schema_valid"] else 2


def _model_explain(args: argparse.Namespace) -> int:
    from yaradec.reconstruction.mlx_local import generate_json
    from yaradec.reconstruction.source import render_expression

    recovery = recover_bytes(_read(args.path))
    if not recovery.complete:
        raise YaraDecError("model explanations require complete deterministic recovery")
    results: list[dict[str, Any]] = []
    for outcome in recovery.outcomes:
        if outcome.condition is None:
            raise YaraDecError(f"{outcome.rule.identifier} has no recovered condition")
        condition = render_expression(outcome.condition, boolean=True)
        prompt = json.dumps(
            {"condition": condition, "typed_ir": {"expression": outcome.condition.to_dict()}},
            sort_keys=True,
            separators=(",", ":"),
        )
        generation = generate_json(
            [
                {
                    "role": "system",
                    "content": (
                        "You are YaraDec-IR, a local compiler-guided assistant. Output one "
                        "compact JSON object. Never invent threat attribution."
                    ),
                },
                {
                    "role": "user",
                    "content": "Explain only the recovered detection logic:\n" + prompt,
                },
            ],
            model_path=args.model_path,
            adapter_path=args.adapter_path,
            max_tokens=args.max_tokens,
            timeout_seconds=args.timeout_seconds,
            memory_mb=args.memory_mb,
        )
        candidate = generation["candidate"]
        accepted = bool(
            isinstance(candidate, dict)
            and candidate.get("condition") == condition
            and candidate.get("threat_attribution") is None
            and isinstance(candidate.get("summary"), str)
        )
        generation["accepted"] = accepted
        generation["acceptance_reason"] = (
            "condition and no-attribution constraints preserved"
            if accepted
            else "grounding constraint failed"
        )
        results.append(
            {
                "rule": outcome.rule.identifier,
                "deterministic_condition": condition,
                "generation": generation,
            }
        )
    report = {
        "schema": "yaradec.local-mlx-explanation/v1",
        "artifact_sha256": hashlib.sha256(_read(args.path)).hexdigest(),
        "deterministic_recovery_complete": True,
        "results": results,
        "accepted": all(item["generation"]["accepted"] for item in results),
        "formal_equivalence": False,
    }
    _write_or_print(report, args.output)
    return 0 if report["accepted"] else 2


def _model_scratch_condition(args: argparse.Namespace) -> int:
    from yaradec.scratch_model import ScratchConditionModel

    profile = RESOURCE_PROFILES[args.profile]
    artifact = _read_limited(args.path, profile.max_file_bytes)
    proposal = ScratchConditionModel(args.bundle).propose(
        artifact, beam_width=args.beam_width
    )
    report = proposal.to_dict()
    report["schema"] = "yaradec.scratch-condition-proposal/v1"
    report["artifact_sha256"] = hashlib.sha256(artifact).hexdigest()
    if proposal.accepted:
        report["source"] = proposal.candidate_source
    _write_or_print(report, args.output)
    return 0 if proposal.accepted else 2


def _write_or_print(value: dict[str, Any], output: Path | None) -> None:
    rendered = json.dumps(value, indent=2) + "\n"
    if output is None:
        sys.stdout.write(rendered)
    else:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(rendered)
        print(f"wrote {output}", file=sys.stderr)


def _doctor(args: argparse.Namespace) -> int:
    checks = doctor()
    if args.json:
        print(json.dumps([item.to_dict() for item in checks], indent=2))
    else:
        for item in checks:
            print(f"{item.status:12} {item.name:16} {item.detail}")
    return 0


def _profile(args: argparse.Namespace):  # type: ignore[no-untyped-def]
    return RESOURCE_PROFILES[getattr(args, "profile", "standard")]


def _read_limited(path: Path, maximum: int) -> bytes:
    size = path.stat().st_size
    if size > maximum:
        raise ResourceLimit(f"file is {size} bytes; limit is {maximum}")
    return path.read_bytes()


def _inspect(args: argparse.Namespace) -> int:
    profile = _profile(args)
    data = _read_limited(path=args.path, maximum=profile.max_file_bytes)
    arena = parse_compiled_file(
        data,
        max_file_bytes=profile.max_file_bytes,
        max_relocations=profile.max_relocations,
    )
    ruleset = decode_ruleset(arena)
    payload: dict[str, Any] = {
        "version": arena.version,
        "file_bytes": len(data),
        "relocations": len(arena.relocations),
        "sections": [
            {
                "index": section.index,
                "name": section.name,
                "offset": section.offset,
                "size": section.size,
            }
            for section in arena.sections
        ],
        "summary": {
            "rules": ruleset.summary.num_rules,
            "strings": ruleset.summary.num_strings,
            "namespaces": ruleset.summary.num_namespaces,
        },
        "namespaces": ruleset.namespaces,
        "externals": [
            {"type": item.type_name, "identifier": item.identifier} for item in ruleset.externals
        ],
        "rules": [_rule_dict(rule) for rule in ruleset.rules],
        "code_prefix_hex": arena.section(6).data[:32].hex(" "),
    }
    if args.json:
        print(json.dumps(payload, indent=2))
        return 0
    print(
        f"arena version {payload['version']}  {payload['file_bytes']} bytes  "
        f"{payload['relocations']} relocations"
    )
    for section in payload["sections"]:
        print(
            f"{section['index']:2d}  {section['name']:<24} "
            f"offset={section['offset']:<8} size={section['size']}"
        )
    print(
        f"summary rules={ruleset.summary.num_rules} strings={ruleset.summary.num_strings} "
        f"namespaces={ruleset.summary.num_namespaces}"
    )
    for rule in ruleset.rules:
        flags = []
        if rule.private:
            flags.append("private")
        if rule.global_rule:
            flags.append("global")
        if rule.disabled:
            flags.append("disabled")
        suffix = (" " + ",".join(flags)) if flags else ""
        print(f"rule {rule.namespace}:{rule.identifier}{suffix}")
        for meta in rule.metas:
            print(f"  meta {meta.identifier} ({meta.type_name})")
        for string in rule.strings:
            state = "ok" if string.supported else f"unsupported: {string.unsupported_reason}"
            print(f"  string {string.identifier} {state}")
    return 0


def _disasm(args: argparse.Namespace) -> int:
    data = _read(args.path)
    instructions = disassemble(parse_compiled_file(data))
    if args.json:
        print(json.dumps([item.to_dict() for item in instructions], indent=2))
        return 0
    print(f"{'OFFSET':<8} {'OPCODE':<16} OPERAND")
    for item in instructions:
        print(item.text())
    return 0


def _patterns(args: argparse.Namespace) -> int:
    arena = parse_compiled_file(_read(args.path))
    ruleset = decode_ruleset(arena)
    payload: list[dict[str, Any]] = [
        {
            "identifier": item.identifier,
            "rule_index": item.rule_index,
            "flags": item.flags,
            "supported": item.supported,
            "reason": item.unsupported_reason,
            "canonical_source": item.source_pattern,
            "instructions": item.pattern_instructions,
            "graphs": item.pattern_graphs,
            "pattern_ir": item.pattern_ir,
            "internal_fragment": item.internal_fragment,
        }
        for item in ruleset.strings
        if item.source_pattern is not None or not item.supported
    ]
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        for item in payload:
            state = "recovered" if item["supported"] else "unsupported"
            print(f"{item['identifier']}: {state}")
            if item["canonical_source"]:
                print(f"  {item['canonical_source']}")
            if item["reason"]:
                print(f"  {item['reason']}")
            for instruction in item["instructions"]:
                print(
                    f"  {instruction['offset']:06d} {instruction['name']:<24} "
                    f"{instruction['operand_hex']}"
                )
    return 0 if all(bool(item["supported"]) for item in payload) else 2


def _ir(args: argparse.Namespace) -> int:
    recovery = recover_bytes(_read(args.path))
    payload: dict[str, Any] = {
        "imports": recovery.conditions.imports,
        "blocks": [
            {"start": block.start, "end": block.end, "successors": block.successors()}
            for block in recovery.blocks
        ],
        "rules": [
            {
                "identifier": item.rule.identifier,
                "supported": item.supported,
                "reason": item.reason,
                "condition": None if item.condition is None else item.condition.to_dict(),
            }
            for item in recovery.outcomes
        ],
    }
    if args.json:
        print(json.dumps(payload, indent=2))
        return 0
    print("imports:", ", ".join(payload["imports"]) or "-")
    print(f"basic blocks: {len(recovery.blocks)}")
    for block in recovery.blocks:
        print(f"  {block.start:06d}-{block.end:06d} -> {block.successors()}")
    for item in recovery.outcomes:
        state = "recovered" if item.supported else "unsupported"
        print(f"{item.rule.identifier}: {state}")
        if item.reason:
            print(f"  {item.reason}")
        if item.source:
            print(item.source)
    return 0 if recovery.complete else 2


def _recover(args: argparse.Namespace) -> int:
    if args.llm:
        print(
            "error: --llm is not implemented. Run without --llm to use deterministic recovery.",
            file=sys.stderr,
        )
        return 1
    profile = _profile(args)
    recovery = recover_bytes(
        _read_limited(args.path, profile.max_file_bytes),
        max_file_bytes=profile.max_file_bytes,
        max_relocations=profile.max_relocations,
    )
    source = recovery.source()
    for item in recovery.outcomes:
        state = "recovered" if item.supported else "unsupported"
        print(f"{item.rule.identifier}: {state}", file=sys.stderr)
        if item.reason:
            print(f"  {item.reason}", file=sys.stderr)
    if not source:
        print("error: no rule was fully recovered", file=sys.stderr)
        return 2
    if args.output:
        args.output.write_text(source)
        print(f"wrote {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(source)
    return 0 if recovery.complete else 2


def _validate(args: argparse.Namespace) -> int:
    recovered_source = args.recovered.read_text()
    original_path = args.original
    report: Any
    if original_path.suffix == ".yarc" and not args.trust_compiled:
        print(
            "error: refusing to load a compiled rules file with libyara. "
            "Pass --trust-compiled only for a file you compiled yourself.",
            file=sys.stderr,
        )
        return 1
    if args.runtime == "exact-4.5.8":
        from yaradec.verification.exact_runtime import (
            compare_compiled_to_source_exact,
            compile_source_exact,
            repository_root,
        )

        if original_path.suffix == ".yarc":
            compiled_path = original_path
            recovery = recover_bytes(_read(compiled_path))
            samples = _samples(recovery)
            report = compare_compiled_to_source_exact(compiled_path, recovered_source, samples)
        else:
            staging = repository_root() / "build" / "exact-runtime"
            staging.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(prefix="validate-", dir=staging) as directory:
                compiled_path = Path(directory) / "original.yarc"
                compile_source_exact(original_path.read_text(), compiled_path)
                recovery = recover_bytes(compiled_path.read_bytes())
                samples = _samples(recovery)
                report = compare_compiled_to_source_exact(compiled_path, recovered_source, samples)
    else:
        import yara  # type: ignore[import-not-found]

        from yaradec.verification.compare import compare_sources

        if original_path.suffix == ".yarc":
            recovery = recover_bytes(_read(original_path))
            samples = _samples(recovery)
            try:
                original_rules = yara.load(str(original_path))
                recovered_rules = yara.compile(source=recovered_source)
            except yara.Error as exc:
                print(f"error: {exc}", file=sys.stderr)
                return 1
            report = _match_report(original_rules, recovered_rules, samples)
        else:
            original_source = original_path.read_text()
            compiled = yara.compile(source=original_source)
            with tempfile.TemporaryDirectory() as directory:
                compiled_path = Path(directory) / "original.yarc"
                compiled.save(str(compiled_path))
                recovery = recover_bytes(compiled_path.read_bytes())
            samples = _samples(recovery)
            report = compare_sources(original_source, recovered_source, samples)
    payload = report.to_dict()
    payload["runtime_backend"] = args.runtime
    payload["recovery_complete"] = recovery.complete
    payload["formal_equivalence"] = False
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(f"samples: {report.samples}")
        print(f"agreed: {report.agreed}")
        print(f"agreement_rate: {report.rate}")
        print(f"recovery_complete: {recovery.complete}")
        print("formal_equivalence: false")
        if report.compile_error:
            print(f"compile_error: {report.compile_error}")
        for item in report.disagreements:
            print(
                f"disagree sample {item.sample_index} "
                f"original={item.original} recovered={item.recovered}"
            )
    if report.compile_error or report.disagreements or not recovery.complete:
        return 2
    return 0


def _models(_args: argparse.Namespace) -> int:
    for item in doctor():
        if item.name == "ollama-api":
            print(f"{item.status}: {item.detail}")
            return 0 if item.status == "ok" else 1
    return 1


def _llm_experiment(args: argparse.Namespace) -> int:
    from yaradec.reconstruction.model_adapter import run_model_experiment

    recovery = recover_bytes(_read(args.path))
    experiment = run_model_experiment(recovery, model=args.model)
    if args.candidate_output:
        args.candidate_output.write_text(experiment.candidate_source)
    payload = experiment.to_dict()
    if args.candidate_output:
        payload["candidate_output"] = str(args.candidate_output)
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        for proposal in experiment.proposals:
            state = "changed" if proposal.changed else "unchanged"
            print(f"{proposal.identifier}: {state}")
            print(f"  {proposal.proposed_condition}")
        print(f"candidate_compiled: {str(experiment.candidate_compiled).lower()}")
        print(f"condition_code_identical: {str(experiment.code_identical).lower()}")
        print(f"accepted: {str(experiment.accepted).lower()}")
        print("formal_equivalence: false")
        if experiment.compile_error:
            print(f"compile_error: {experiment.compile_error}")
    return 0 if experiment.accepted else 2


def _coverage(args: argparse.Namespace) -> int:
    from yaradec.analysis.coverage import coverage_report

    compiled = {str(path): _read(path) for path in args.paths}
    report = coverage_report(compiled)
    rendered = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered)
        print(f"wrote {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(rendered)
    return 0 if not report["failures"] else 2


def _coverage_matrix(args: argparse.Namespace) -> int:
    from yaradec.analysis.coverage import coverage_matrix

    report = coverage_matrix(
        json.loads(args.regression.read_text()),
        json.loads(args.external.read_text()),
    )
    rendered = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered)
        print(f"wrote {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(rendered)
    return 0


def _dataset_generate(args: argparse.Namespace) -> int:
    from yaradec.training.generator import write_generation

    summary = write_generation(args.output, count=args.count, seed=args.seed)
    print(json.dumps(summary, indent=2))
    return 0


def _scratch_dataset_generate(args: argparse.Namespace) -> int:
    from yaradec.training.scratch_generator import write_scratch_generation

    summary = write_scratch_generation(args.output, count=args.count, seed=args.seed)
    print(json.dumps(summary, indent=2))
    return 0


def _pattern_dataset_generate(args: argparse.Namespace) -> int:
    from yaradec.training.pattern_generator import write_pattern_generation

    summary = write_pattern_generation(args.output, count=args.count, seed=args.seed)
    print(json.dumps(summary, indent=2))
    return 0 if not summary["structure_leaks"] else 2


def _dataset_enrich(args: argparse.Namespace) -> int:
    from yaradec.training.dataset import enrich_dataset

    report = enrich_dataset(args.root, compiler_version=args.compiler_version)
    print(json.dumps(report, indent=2))
    if report["structure_leaks"]:
        return 2
    return 0 if report["recovery_complete"] == report["records"] else 2


def _benchmark(args: argparse.Namespace) -> int:
    from yaradec.training.benchmark import run_benchmark

    report = run_benchmark(args.root, model=args.model, limit=args.limit)
    print(json.dumps(report, indent=2))
    return 0


def _benchmark_deterministic(args: argparse.Namespace) -> int:
    from yaradec.training.benchmark import run_deterministic_split

    report = run_deterministic_split(args.root, split=args.split)
    print(json.dumps(report, indent=2))
    return 0


def _external_analyze(args: argparse.Namespace) -> int:
    from yaradec.evaluation.external import analyze_external_corpus

    report = analyze_external_corpus(args.root, args.sources)
    print(json.dumps(report, indent=2))
    return 0


def _pattern_failures(args: argparse.Namespace) -> int:
    from yaradec.evaluation.pattern_failures import build_failure_inventory

    report = build_failure_inventory(args.records, args.compiled_root, args.output)
    print(
        json.dumps(
            {
                "unresolved_files": report["unresolved_files"],
                "feature_priority": report["feature_priority"],
                "output": str(args.output),
            },
            indent=2,
        )
    )
    return 0


def _transformation_study(args: argparse.Namespace) -> int:
    from yaradec.evaluation.transformations import analyze_transformations

    report = analyze_transformations(args.root, args.output)
    cases = report["cases"]
    if not isinstance(cases, list):
        raise TypeError("transformation study cases must be a list")
    print(
        json.dumps(
            {
                "cases": len(cases),
                "relevant_structure_collisions": report["relevant_structure_collisions"],
                "output": str(args.output),
            },
            indent=2,
        )
    )
    return 0


def _pattern_benchmark(args: argparse.Namespace) -> int:
    from yaradec.evaluation.pattern_benchmark import evaluate_pattern_dataset

    report = evaluate_pattern_dataset(args.root)
    print(json.dumps(report, indent=2))
    return 0


def _external_fetch(args: argparse.Namespace) -> int:
    from yaradec.evaluation.external import fetch_external_sources

    results = fetch_external_sources(args.config, args.destination)
    print(json.dumps(results, indent=2))
    return 0


def _external_finalize(args: argparse.Namespace) -> int:
    from yaradec.evaluation.external import finalize_external_corpus

    report = finalize_external_corpus(args.root)
    print(json.dumps(report, indent=2))
    return 0


def _external_behavior(args: argparse.Namespace) -> int:
    from yaradec.evaluation.external import validate_external_behavior

    report = validate_external_behavior(
        args.root,
        max_samples_per_file=args.max_samples_per_file,
    )
    print(json.dumps(report, indent=2))
    return 0 if report["files"] == report["files_with_full_agreement"] else 2


def _external_observables(args: argparse.Namespace) -> int:
    from yaradec.evaluation.external import validate_external_observables

    report = validate_external_observables(
        args.root,
        max_samples_per_file=args.max_samples_per_file,
    )
    print(json.dumps(report, indent=2))
    return 0 if report["files"] == report["files_with_full_agreement"] else 2


def _repair_evaluate(args: argparse.Namespace) -> int:
    from yaradec.reconstruction.repair import evaluate_repair_eligibility

    report = evaluate_repair_eligibility(
        args.unresolved,
        args.output,
        model=args.model,
    )
    args.report.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    return 0


def _status(_args: argparse.Namespace) -> int:
    from yaradec.sdk import capabilities

    print(json.dumps(capabilities(), indent=2))
    return 0


def _samples(recovery: object) -> list[bytes]:
    from yaradec.verification.compare import corpus_for

    samples: list[bytes] = []
    for item in recovery.outcomes:  # type: ignore[attr-defined]
        samples.extend(corpus_for(item.rule.strings, item.condition))
    if not samples:
        samples = [b""]
    unique: list[bytes] = []
    seen: set[bytes] = set()
    for sample in samples:
        if sample in seen:
            continue
        seen.add(sample)
        unique.append(sample)
    return unique


def _match_report(original: Any, recovered: Any, samples: list[bytes]) -> Any:
    from yaradec.verification.compare import Agreement, Disagreement

    disagreements = []
    agreed = 0
    for index, sample in enumerate(samples):
        left = sorted(f"{match.namespace}:{match.rule}" for match in original.match(data=sample))
        right = sorted(f"{match.namespace}:{match.rule}" for match in recovered.match(data=sample))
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


def _rule_dict(rule: object) -> dict[str, object]:
    return {
        "identifier": rule.identifier,  # type: ignore[attr-defined]
        "namespace": rule.namespace,  # type: ignore[attr-defined]
        "tags": rule.tags,  # type: ignore[attr-defined]
        "private": rule.private,  # type: ignore[attr-defined]
        "global": rule.global_rule,  # type: ignore[attr-defined]
        "strings": [
            {
                "identifier": string.identifier,
                "modifiers": string.modifiers,
                "supported": string.supported,
                "reason": string.unsupported_reason,
                "length": string.length,
            }
            for string in rule.strings  # type: ignore[attr-defined]
        ],
    }


def _read(path: Path) -> bytes:
    return path.read_bytes()


def _legacy_recover(args: argparse.Namespace) -> int:
    from yaradec.legacy.v19 import MAX_BYTES, recover

    with args.path.open("rb") as stream:
        data = stream.read(MAX_BYTES + 1)
    result = recover(data)
    destination = args.output_dir
    destination.mkdir(parents=True, exist_ok=False)
    files = []
    for index, (namespace, source) in enumerate(result.source_bundle().items()):
        name = f"namespace-{index:04d}.yar"
        (destination / name).write_text(source)
        files.append({"namespace": namespace, "path": name})
    manifest = {
        "schema": "yaradec.legacy-source-bundle/v1",
        "input_sha256": hashlib.sha256(data).hexdigest(),
        "arena_version": 19,
        "candidate_compiler": "4.2.0",
        "producer_compiler": "UNESTABLISHED",
        "source_complete": result.complete,
        "exact_validation": "NOT_RUN",
        "whole_artifact_equivalence": "NOT_ESTABLISHED",
        "files": files,
        "external_defaults": result.external_defaults(),
        "unsupported": [
            {"namespace": r.rule.namespace, "rule": r.rule.identifier, "reason": r.reason}
            for r in result.outcomes
            if not r.supported
        ],
    }
    (destination / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(json.dumps(manifest, indent=2))
    return 0 if result.complete else 2
