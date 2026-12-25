"""Machine-readable opcode and rule recovery coverage.

Support classifications are intentionally conservative. An opcode marked as a
pattern is reconstructed only inside a verified compiler-emitted scaffold, not
as an arbitrary instruction sequence.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass

from yaradec.disassembler.opcodes import OPCODES


@dataclass(frozen=True)
class OpcodeSupport:
    status: str
    construct: str
    tests: tuple[str, ...] = ()
    limitation: str | None = None


_ROUNDTRIP = ("tests/test_roundtrip.py",)
_ITERATION = (
    "tests/test_roundtrip.py::test_iteration_forms_and_nested_boolean",
    "tests/test_roundtrip.py::test_nested_sequential_and_object_iterations",
)
_DISASM = ("tests/test_disasm.py",)

_DIRECT = {
    "OP_AND",
    "OP_OR",
    "OP_NOT",
    "OP_BITWISE_NOT",
    "OP_BITWISE_AND",
    "OP_BITWISE_OR",
    "OP_BITWISE_XOR",
    "OP_SHL",
    "OP_SHR",
    "OP_MOD",
    "OP_PUSH",
    "OP_POP",
    "OP_OBJ_LOAD",
    "OP_OBJ_VALUE",
    "OP_OBJ_FIELD",
    "OP_CALL",
    "OP_INDEX_ARRAY",
    "OP_LOOKUP_DICT",
    "OP_INT_TO_DBL",
    "OP_COUNT",
    "OP_LENGTH",
    "OP_FOUND",
    "OP_FOUND_AT",
    "OP_FOUND_IN",
    "OP_OFFSET",
    "OP_OF",
    "OP_PUSH_RULE",
    "OP_FILESIZE",
    "OP_ENTRYPOINT",
    "OP_IMPORT",
    "OP_PUSH_8",
    "OP_PUSH_16",
    "OP_PUSH_32",
    "OP_PUSH_U",
    "OP_CONTAINS",
    "OP_STARTSWITH",
    "OP_ENDSWITH",
    "OP_ICONTAINS",
    "OP_ISTARTSWITH",
    "OP_IENDSWITH",
    "OP_IEQUALS",
    "OP_OF_PERCENT",
    "OP_COUNT_IN",
    "OP_DEFINED",
    "OP_INT_EQ",
    "OP_INT_NEQ",
    "OP_INT_LT",
    "OP_INT_GT",
    "OP_INT_LE",
    "OP_INT_GE",
    "OP_INT_ADD",
    "OP_INT_SUB",
    "OP_INT_MUL",
    "OP_INT_DIV",
    "OP_INT_MINUS",
    "OP_DBL_EQ",
    "OP_DBL_NEQ",
    "OP_DBL_LT",
    "OP_DBL_GT",
    "OP_DBL_LE",
    "OP_DBL_GE",
    "OP_DBL_ADD",
    "OP_DBL_SUB",
    "OP_DBL_MUL",
    "OP_DBL_DIV",
    "OP_DBL_MINUS",
    "OP_STR_EQ",
    "OP_STR_NEQ",
    "OP_STR_LT",
    "OP_STR_GT",
    "OP_STR_LE",
    "OP_STR_GE",
    "OP_INT8",
    "OP_INT16",
    "OP_INT32",
    "OP_UINT8",
    "OP_UINT16",
    "OP_UINT32",
    "OP_INT8BE",
    "OP_INT16BE",
    "OP_INT32BE",
    "OP_UINT8BE",
    "OP_UINT16BE",
    "OP_UINT32BE",
}

_SHORT_CIRCUIT = {"OP_JNUNDEF", "OP_JFALSE", "OP_JTRUE", "OP_JZ"}
_ITERATION_PATTERN = {
    "OP_INCR_M",
    "OP_CLEAR_M",
    "OP_ADD_M",
    "OP_POP_M",
    "OP_PUSH_M",
    "OP_ITER_NEXT",
    "OP_ITER_START_INT_RANGE",
    "OP_ITER_START_INT_ENUM",
    "OP_ITER_START_STRING_SET",
    "OP_ITER_START_TEXT_STRING_SET",
    "OP_ITER_START_ARRAY",
    "OP_ITER_START_DICT",
    "OP_ITER_CONDITION",
    "OP_ITER_END",
}
_CONTROL = {"OP_INIT_RULE", "OP_MATCH_RULE", "OP_NOP", "OP_HALT"}
_DECLARED_UNUSED = {
    0: "OP_ERROR",
    39: "OP_UNUSED",
    43: "OP_JUNDEF",
    46: "OP_JNUNDEF_P",
}


def opcode_inventory() -> list[dict[str, object]]:
    entries: list[dict[str, object]] = []
    by_code = {**{code: item.name for code, item in OPCODES.items()}, **_DECLARED_UNUSED}
    for code, name in sorted(by_code.items()):
        support = _support(name)
        entries.append(
            {
                "code": code,
                "name": name,
                "decoder": code in OPCODES,
                "status": support.status,
                "construct": support.construct,
                "tests": list(support.tests),
                "limitation": support.limitation,
            }
        )
    return entries


def coverage_report(compiled_files: dict[str, bytes]) -> dict[str, object]:
    from yaradec.pipeline import recover_bytes

    inventory = opcode_inventory()
    counts: Counter[str] = Counter()
    observed_files: dict[str, set[str]] = defaultdict(set)
    rule_total = 0
    rule_recovered = 0
    failures: list[dict[str, str]] = []
    file_reports: list[dict[str, object]] = []
    for name, data in sorted(compiled_files.items()):
        recovery = recover_bytes(data)
        file_counts = Counter(item.name for item in recovery.instructions)
        counts.update(file_counts)
        for opcode in file_counts:
            observed_files[opcode].add(name)
        supported = sum(outcome.supported for outcome in recovery.outcomes)
        rule_total += len(recovery.outcomes)
        rule_recovered += supported
        for outcome in recovery.outcomes:
            if not outcome.supported:
                failures.append(
                    {
                        "file": name,
                        "rule": outcome.rule.identifier,
                        "reason": outcome.reason or "unknown",
                    }
                )
        file_reports.append(
            {
                "file": name,
                "rules": len(recovery.outcomes),
                "rules_recovered": supported,
                "instructions": len(recovery.instructions),
                "unique_opcodes": len(file_counts),
            }
        )
    for entry in inventory:
        opcode = str(entry["name"])
        entry["observed_count"] = counts[opcode]
        entry["observed_files"] = sorted(observed_files[opcode])
        entry["execution_tested"] = bool(counts[opcode])
    decoded = [entry for entry in inventory if entry["decoder"]]
    observed = [entry for entry in decoded if entry["observed_count"]]
    return {
        "target": "YARA 4.5.8",
        "arena_version": 21,
        "classification_note": (
            "pattern_reconstructed means only a verified compiler-emitted scaffold is supported"
        ),
        "summary": {
            "declared_opcodes": len(inventory),
            "decoded_opcodes": len(decoded),
            "observed_opcodes": len(observed),
            "observed_decoder_coverage": len(observed) / len(decoded) if decoded else 0.0,
            "rules": rule_total,
            "rules_recovered": rule_recovered,
            "rule_recovery_rate": rule_recovered / rule_total if rule_total else 0.0,
        },
        "files": file_reports,
        "failures": failures,
        "opcodes": inventory,
    }


def coverage_matrix(
    regression_report: dict[str, object],
    external_report: dict[str, object],
) -> dict[str, object]:
    raw_regression = regression_report.get("opcodes", [])
    regression_items = raw_regression if isinstance(raw_regression, list) else []
    regression_by_name = {
        str(item["name"]): item
        for item in regression_items
        if isinstance(item, dict) and "name" in item
    }
    external_metrics = external_report.get("opcode_metrics", {})
    external_counts = (
        external_metrics.get("observed_counts", {})
        if isinstance(external_metrics, dict)
        else {}
    )
    opcodes = []
    for item in opcode_inventory():
        name = str(item["name"])
        regression = regression_by_name.get(name, {})
        regression_count = int(regression.get("observed_count", 0))
        external_count = (
            int(external_counts.get(name, 0)) if isinstance(external_counts, dict) else 0
        )
        opcodes.append(
            {
                **item,
                "symbolic_execution_supported": item["status"]
                in {"reconstructed", "pattern_reconstructed"},
                "regression_execution_count": regression_count,
                "independently_passing_regression": regression_count > 0,
                "external_execution_count": external_count,
                "externally_observed": external_count > 0,
            }
        )
    return {
        "target": "YARA 4.5.8",
        "metric_warning": "opcode coverage is not a proxy for language-construct coverage",
        "summary": {
            "decoder_implemented": sum(bool(item["decoder"]) for item in opcodes),
            "symbolically_supported": sum(
                bool(item["symbolic_execution_supported"]) for item in opcodes
            ),
            "independently_regression_tested": sum(
                bool(item["independently_passing_regression"]) for item in opcodes
            ),
            "observed_external": sum(bool(item["externally_observed"]) for item in opcodes),
        },
        "opcodes": opcodes,
        "constructs": _construct_coverage(),
    }


def _construct_coverage() -> list[dict[str, object]]:
    nested_test = "tests/test_roundtrip.py::test_nested_sequential_and_object_iterations"
    return [
        {
            "construct": "literal_text_strings",
            "status": "full",
            "tests": list(_ROUNDTRIP),
        },
        {
            "construct": "scalar_and_boolean_expressions",
            "status": "partial",
            "tests": list(_ROUNDTRIP),
        },
        {
            "construct": "string_presence_count_offset_length",
            "status": "full",
            "tests": list(_ROUNDTRIP),
        },
        {
            "construct": "quantified_string_and_rule_sets",
            "status": "full",
            "tests": list(_ROUNDTRIP),
        },
        {
            "construct": "integer_and_text_value_iteration",
            "status": "full",
            "tests": list(_ITERATION),
        },
        {
            "construct": "nested_canonical_iteration",
            "status": "full",
            "tests": [nested_test],
        },
        {
            "construct": "array_and_dictionary_iteration",
            "status": "verified_subset",
            "tests": [nested_test],
            "limitation": "requires a typed object path preserved by OP_OBJ_*",
        },
        {
            "construct": "module_field_lookup",
            "status": "partial",
            "tests": [nested_test],
        },
        {
            "construct": "module_function_call",
            "status": "verified_subset",
            "tests": ["tests/test_roundtrip.py::test_import_and_module_field"],
            "limitation": "requires compiler-preserved function path and argument signature",
        },
        {
            "construct": "array_and_dictionary_index_lookup",
            "status": "verified_subset",
            "tests": ["tests/test_roundtrip.py::test_module_calls_and_indexed_object_lookups"],
            "limitation": "requires a typed compiler-verified object path",
        },
        {
            "construct": "arbitrary_popping_branch_merge",
            "status": "unsupported",
            "tests": [],
            "limitation": "only verified canonical loop popping branches are accepted",
        },
        {
            "construct": "regular_expression_pattern",
            "status": "verified_canonical_subset",
            "tests": ["tests/test_patterns.py", "tests/test_pattern_graphs.py"],
            "limitation": (
                "canonical semantic recovery only; arbitrary original spelling is not preserved"
            ),
        },
        {
            "construct": "hex_pattern_and_chains",
            "status": "verified_canonical_subset",
            "tests": ["tests/test_patterns.py"],
            "limitation": "restricted masks, gaps, negation, and compiler chains",
        },
        {
            "construct": "structured_bounded_and_nested_pattern_repetition",
            "status": "verified_canonical_subset",
            "tests": ["tests/test_pattern_graphs.py", "tests/test_patterns.py"],
            "limitation": "requires validated non-crossing compiler repetition frames",
        },
        {
            "construct": "backward_pattern_graph_recovery",
            "status": "verified_canonical_subset",
            "tests": ["tests/test_pattern_graphs.py"],
            "limitation": "requires compiler-shape reduction and canonical orientation",
        },
        {
            "construct": "xor_modifier",
            "status": "verified_canonical_subset",
            "tests": ["tests/test_patterns.py"],
            "limitation": "requires every observed AC atom to be explained by retained plaintext",
        },
        {
            "construct": "base64_and_base64wide_modifiers",
            "status": "verified_bounded_canonical_subset",
            "tests": ["tests/test_base64_inverse.py"],
            "limitation": (
                "exact trimmed-sextet inversion is bounded to complete literal verifier "
                "paths and explicit finite alphabets; original source can remain non-unique"
            ),
        },
    ]


def _support(name: str) -> OpcodeSupport:
    if name in _DECLARED_UNUSED.values():
        return OpcodeSupport(
            "declared_unused",
            "macro declared in exec.h without an interpreter case",
            limitation="not valid executable bytecode in the pinned interpreter",
        )
    if name in {"OP_STR_TO_BOOL", "OP_MATCHES", "OP_OF_FOUND_IN", "OP_OF_FOUND_AT"}:
        return OpcodeSupport(
            "reconstructed",
            "compiler-emitted string boolean, regexp match, or located string-set semantics",
            ("tests/test_remaining_condition_opcodes.py",),
        )
    if name in _DIRECT:
        return OpcodeSupport("reconstructed", "direct symbolic stack semantics", _ROUNDTRIP)
    if name in _SHORT_CIRCUIT:
        return OpcodeSupport(
            "pattern_reconstructed",
            "non-popping compiler short-circuit branch",
            _ROUNDTRIP,
            "arbitrary control-flow merges are not accepted",
        )
    if name in _ITERATION_PATTERN:
        return OpcodeSupport(
            "pattern_reconstructed",
            "canonical integer, text, or string-set iteration scaffold",
            _ITERATION,
            "nested loops and array/dictionary iterators are not supported",
        )
    if name == "OP_JTRUE_P":
        return OpcodeSupport(
            "pattern_reconstructed",
            "canonical iteration exhausted/back-edge branches",
            _ITERATION,
            "other popping-branch shapes are rejected",
        )
    if name in _CONTROL:
        return OpcodeSupport("control", "rule or program boundary", _DISASM)
    return OpcodeSupport(
        "decoded_only",
        "operand width and CFG effect decoded",
        _DISASM,
        "no faithful source reconstruction implemented",
    )
