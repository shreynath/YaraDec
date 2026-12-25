"""Adapt the unchanged deterministic engine to namespace-aware production records."""

from __future__ import annotations

import resource
import struct
import sys
import time
from dataclasses import replace

from yaradec.analysis.control_flow import build_cfg
from yaradec.analysis.expressions import Expr
from yaradec.binary.parser import parse_compiled_file
from yaradec.binary.structures import RuleRecord
from yaradec.disassembler.decoder import disassemble
from yaradec.errors import YaraDecError
from yaradec.pipeline import recover_bytes
from yaradec.production.backends import select_backend
from yaradec.production.models import Policy, RecoveryResult, digest
from yaradec.reconstruction.source import render_rules


def recover_artifact(
    artifact: bytes, backend: str = "classic-4.5.8/v1", recovery_policy: Policy | None = None
) -> RecoveryResult:
    """Static recovery. For untrusted inputs invoke through runner.analyze_file.

    No compilation or native loading occurs here. Hard wall/memory limits belong
    to the disposable subprocess supervisor, not this reusable Python function.
    """
    policy = recovery_policy or Policy()
    start = time.monotonic()
    result = RecoveryResult(digest(artifact), "FAILED", backend=backend)
    try:
        arena = parse_compiled_file(
            artifact,
            max_file_bytes=policy.max_artifact_bytes,
            max_relocations=policy.max_relocations,
        )
        selected = select_backend(arena.version, len(arena.sections))
        if selected is None or selected.id != backend:
            raise ValueError("backend mismatch")
        rules, patterns, _ = struct.unpack("<III", arena.sections[11].data)
        if rules > policy.max_rules or patterns > policy.max_patterns:
            result.status = "RESOURCE_LIMIT_EXCEEDED"
            return result
        instructions = disassemble(arena, max_instructions=policy.max_instructions)
        if len(build_cfg(instructions)) > policy.max_cfg_nodes:
            result.status = "RESOURCE_LIMIT_EXCEEDED"
            return result
        recovery = recover_bytes(
            artifact,
            max_file_bytes=policy.max_artifact_bytes,
            max_relocations=policy.max_relocations,
            max_instructions=policy.max_instructions,
        )
        groups: dict[str, list[tuple[RuleRecord, Expr]]] = {}
        for outcome in recovery.outcomes:
            rule = outcome.rule
            source = None
            reason = outcome.reason
            if outcome.condition is not None and not rule.disabled:
                try:
                    # Namespaces are compiler inputs, not YARA syntax. Preserve one
                    # source per namespace and its association in the manifest.
                    source = render_rules(
                        recovery.conditions.imports,
                        [(replace(rule, namespace="default"), outcome.condition)],
                    )
                    groups.setdefault(rule.namespace, []).append(
                        (replace(rule, namespace="default"), outcome.condition)
                    )
                    reason = None
                except YaraDecError as exc:
                    reason = str(exc)
            result.rules.append(
                {
                    "identifier": rule.identifier,
                    "namespace": rule.namespace,
                    "status": "RECONSTRUCTED" if source is not None else "UNSUPPORTED",
                    "reason": reason,
                    "ir": outcome.condition.to_dict() if outcome.condition else None,
                    "patterns": [
                        {
                            "identifier": s.identifier,
                            "ir": s.pattern_ir,
                            "ambiguity": s.base64_ir,
                            "disassembly": s.pattern_instructions,
                            "unsupported": s.unsupported_reason,
                        }
                        for s in rule.strings
                    ],
                }
            )
        result.sources = {
            ns: render_rules(recovery.conditions.imports, pairs) for ns, pairs in groups.items()
        }
        result.compilation_manifest = {
            "namespaces": [{"namespace": ns, "source_key": ns} for ns in result.sources],
            "externals": [
                {"name": e.identifier, "type": e.type_name, "value": "must be explicitly supplied"}
                for e in recovery.ruleset.externals
            ],
            "imports": recovery.conditions.imports,
        }
        if len(recovery.instructions) <= 4096:
            result.condition_disassembly = [i.to_dict() for i in recovery.instructions]
        else:
            result.verification["condition_instruction_count"] = len(recovery.instructions)
            result.verification["condition_disassembly"] = "omitted-above-4096"
        result.status = (
            "EMPTY_ARTIFACT"
            if recovery.empty_artifact is not None
            else "RECONSTRUCTED"
            if all(r["status"] == "RECONSTRUCTED" for r in result.rules)
            else "PARTIAL"
        )
        result.verification["checks"] = [
            {"property": "inspection", "passed": True},
            {"property": "reconstructed", "passed": result.status == "RECONSTRUCTED"},
        ]
    except (RecursionError, MemoryError):
        result.status = "RESOURCE_LIMIT_EXCEEDED"
    except (YaraDecError, ValueError, struct.error) as exc:
        result.diagnostics.append(f"{type(exc).__name__}: {exc}")
    result.duration_seconds = time.monotonic() - start
    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    result.peak_rss_bytes = int(rss if sys.platform == "darwin" else rss * 1024)
    return result
