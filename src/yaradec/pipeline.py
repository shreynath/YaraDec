"""Connect parsing, disassembly, symbolic recovery, and source generation."""

from __future__ import annotations

from dataclasses import dataclass

from yaradec.analysis.control_flow import BasicBlock, build_cfg
from yaradec.analysis.expressions import Expr
from yaradec.analysis.symbolic import ConditionRecovery, RecoveredRule, recover_conditions
from yaradec.binary.parser import ArenaFile, parse_compiled_file
from yaradec.binary.structures import ExternalRecord, RuleRecord, RuleSet, decode_ruleset
from yaradec.disassembler.decoder import Instruction, disassemble
from yaradec.errors import UnsupportedConstruct
from yaradec.limits import MAX_FILE_BYTES, MAX_INSTRUCTIONS, MAX_RELOCATIONS
from yaradec.reconstruction.source import render_rule, render_rules


@dataclass
class RuleOutcome:
    rule: RuleRecord
    condition: Expr | None
    supported: bool
    reason: str | None
    source: str | None


@dataclass(frozen=True)
class EmptyCompiledArtifact:
    """A valid compiled arena whose summary intentionally contains no rules.

    YARA accepts comment-only and include-index source files and serializes a
    zero-rule arena.  This is an input classification, not a failed recovery,
    and must never count as a successfully decompiled rule file.
    """

    num_rules: int
    num_strings: int
    num_namespaces: int
    namespaces: tuple[str, ...]
    imports: tuple[str, ...]
    externals: tuple[tuple[str, str], ...]
    opcodes: tuple[str, ...]


@dataclass
class Recovery:
    arena: ArenaFile
    ruleset: RuleSet
    instructions: list[Instruction]
    blocks: list[BasicBlock]
    conditions: ConditionRecovery
    outcomes: list[RuleOutcome]
    empty_artifact: EmptyCompiledArtifact | None = None

    @property
    def complete(self) -> bool:
        return bool(self.outcomes) and all(item.supported for item in self.outcomes)

    def source(self) -> str:
        rendered = [
            (item.rule, item.condition)
            for item in self.outcomes
            if item.supported and item.condition is not None
        ]
        if not rendered:
            return ""
        return render_rules(self.conditions.imports, rendered)


def recover_bytes(
    data: bytes,
    *,
    retain_pattern_evidence: bool = True,
    max_file_bytes: int = MAX_FILE_BYTES,
    max_relocations: int = MAX_RELOCATIONS,
    max_instructions: int = MAX_INSTRUCTIONS,
) -> Recovery:
    arena = parse_compiled_file(
        data, max_file_bytes=max_file_bytes, max_relocations=max_relocations
    )
    ruleset = decode_ruleset(
        arena, retain_pattern_evidence=retain_pattern_evidence
    )
    instructions = disassemble(arena, max_instructions=max_instructions)
    blocks = build_cfg(instructions)
    conditions = recover_conditions(arena, ruleset, instructions)
    by_index = {item.rule_index: item for item in conditions.rules}
    outcomes = [_outcome(rule, by_index.get(rule.index)) for rule in ruleset.rules]
    empty_artifact = None
    if ruleset.summary.num_rules == 0:
        empty_artifact = EmptyCompiledArtifact(
            num_rules=ruleset.summary.num_rules,
            num_strings=ruleset.summary.num_strings,
            num_namespaces=ruleset.summary.num_namespaces,
            namespaces=tuple(ruleset.namespaces),
            imports=tuple(conditions.imports),
            externals=tuple(
                (item.identifier, item.type_name) for item in ruleset.externals
            ),
            opcodes=tuple(item.name for item in instructions),
        )
    return Recovery(
        arena,
        ruleset,
        instructions,
        blocks,
        conditions,
        outcomes,
        empty_artifact,
    )


def _outcome(rule: RuleRecord, recovered: RecoveredRule | None) -> RuleOutcome:
    if rule.disabled:
        return RuleOutcome(
            rule,
            None,
            False,
            "compiled rule is disabled; source cannot preserve that flag",
            None,
        )
    if recovered is None or not recovered.supported or recovered.expression is None:
        reason = None if recovered is None else recovered.reason
        return RuleOutcome(rule, None, False, reason or "condition was not recovered", None)
    try:
        source = render_rule(rule, recovered.expression)
    except UnsupportedConstruct as exc:
        return RuleOutcome(rule, recovered.expression, False, str(exc), None)
    return RuleOutcome(rule, recovered.expression, True, None, source)


def externals_of(recovery: Recovery) -> list[ExternalRecord]:
    return recovery.ruleset.externals
