"""Symbolic stack execution for the supported YARA opcode subset.

Short-circuit `and` and `or` are compiled as a non-popping jump over the
right-hand side and the following OP_AND or OP_OR. Falling through still
executes that operator, so a straight-line walk rebuilds the expression.
Canonical loops are recovered recursively only after their frame slots,
iterator entry, popping branches, back-edge, and cleanup target are verified.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

from yaradec.analysis.expressions import Expr, expr
from yaradec.analysis.module_signatures import argument_types, signatures_for
from yaradec.binary.format import (
    OF_RULE_SET,
    OF_STRING_SET,
    RE_CODE,
    SIZE_STRING,
    STRINGS,
    SZ_POOL,
)
from yaradec.binary.parser import ArenaFile, read_c_string, read_sized_string
from yaradec.binary.structures import RuleSet
from yaradec.disassembler.decoder import Instruction
from yaradec.disassembler.opcodes import Flow
from yaradec.errors import FormatError, UnsupportedConstruct
from yaradec.limits import MAX_CSTRING_BYTES, MAX_PATTERN_BYTES

_INT_BINARY = {
    "OP_INT_EQ": "eq",
    "OP_INT_NEQ": "ne",
    "OP_INT_LT": "lt",
    "OP_INT_GT": "gt",
    "OP_INT_LE": "le",
    "OP_INT_GE": "ge",
    "OP_INT_ADD": "add",
    "OP_INT_SUB": "sub",
    "OP_INT_MUL": "mul",
    "OP_INT_DIV": "div",
    "OP_MOD": "mod",
    "OP_SHL": "shl",
    "OP_SHR": "shr",
    "OP_BITWISE_AND": "bitand",
    "OP_BITWISE_OR": "bitor",
    "OP_BITWISE_XOR": "bitxor",
    "OP_AND": "and",
    "OP_OR": "or",
}

_DBL_BINARY = {
    "OP_DBL_EQ": "eq",
    "OP_DBL_NEQ": "ne",
    "OP_DBL_LT": "lt",
    "OP_DBL_GT": "gt",
    "OP_DBL_LE": "le",
    "OP_DBL_GE": "ge",
    "OP_DBL_ADD": "add",
    "OP_DBL_SUB": "sub",
    "OP_DBL_MUL": "mul",
    "OP_DBL_DIV": "div",
}

_STR_BINARY = {
    "OP_STR_EQ": "eq",
    "OP_STR_NEQ": "ne",
    "OP_STR_LT": "lt",
    "OP_STR_GT": "gt",
    "OP_STR_LE": "le",
    "OP_STR_GE": "ge",
    "OP_CONTAINS": "contains",
    "OP_ICONTAINS": "icontains",
    "OP_STARTSWITH": "startswith",
    "OP_ISTARTSWITH": "istartswith",
    "OP_ENDSWITH": "endswith",
    "OP_IENDSWITH": "iendswith",
    "OP_IEQUALS": "iequals",
}

_READS = {
    "OP_INT8": "int8",
    "OP_INT16": "int16",
    "OP_INT32": "int32",
    "OP_UINT8": "uint8",
    "OP_UINT16": "uint16",
    "OP_UINT32": "uint32",
    "OP_INT8BE": "int8be",
    "OP_INT16BE": "int16be",
    "OP_INT32BE": "int32be",
    "OP_UINT8BE": "uint8be",
    "OP_UINT16BE": "uint16be",
    "OP_UINT32BE": "uint32be",
}

_LINEAR_UNSAFE = {
    "OP_INCR_M",
    "OP_CLEAR_M",
    "OP_ADD_M",
    "OP_POP_M",
    "OP_PUSH_M",
    "OP_SET_M",
    "OP_SWAPUNDEF",
    "OP_ITER_NEXT",
    "OP_ITER_START_ARRAY",
    "OP_ITER_START_DICT",
    "OP_ITER_START_INT_RANGE",
    "OP_ITER_START_INT_ENUM",
    "OP_ITER_START_STRING_SET",
    "OP_ITER_START_TEXT_STRING_SET",
    "OP_ITER_CONDITION",
    "OP_ITER_END",
}

_OBJECT_KINDS = {"object", "object_field", "object_index", "object_call"}

_ITER_STARTS = {
    "OP_ITER_START_ARRAY",
    "OP_ITER_START_DICT",
    "OP_ITER_START_INT_RANGE",
    "OP_ITER_START_INT_ENUM",
    "OP_ITER_START_STRING_SET",
    "OP_ITER_START_TEXT_STRING_SET",
}


@dataclass
class RecoveredRule:
    rule_index: int
    expression: Expr | None
    supported: bool
    reason: str | None = None
    imports_seen: list[str] = field(default_factory=list)


@dataclass
class ConditionRecovery:
    imports: list[str]
    rules: list[RecoveredRule]


def recover_conditions(
    arena: ArenaFile,
    ruleset: RuleSet,
    instructions: list[Instruction],
) -> ConditionRecovery:
    machine = _Machine(arena, ruleset)
    return machine.run(instructions)


class _Machine:
    def __init__(self, arena: ArenaFile, ruleset: RuleSet) -> None:
        self.arena = arena
        self.ruleset = ruleset
        self.strings = {item.index: item for item in ruleset.strings}
        self.rule_names = {item.index: item.identifier for item in ruleset.rules}

    def run(self, instructions: list[Instruction]) -> ConditionRecovery:
        imports: list[str] = []
        recovered: list[RecoveredRule] = []
        cursor = 0
        while cursor < len(instructions):
            item = instructions[cursor]
            if item.name == "OP_IMPORT":
                imports.append(self._import_name(item))
                cursor += 1
                continue
            if item.name == "OP_INIT_RULE":
                rule_index = item.rule_index if item.rule_index is not None else -1
                end = self._find_rule_end(instructions, cursor + 1)
                if end is None:
                    recovered.append(
                        RecoveredRule(rule_index, None, False, "rule bytecode did not end")
                    )
                    break
                try:
                    expression = self._recover_rule(instructions[cursor + 1 : end])
                    recovered.append(RecoveredRule(rule_index, expression, True))
                except (UnsupportedConstruct, FormatError) as exc:
                    recovered.append(RecoveredRule(rule_index, None, False, str(exc)))
                cursor = end + 1
                continue
            if item.name == "OP_HALT":
                break
            if item.name == "OP_NOP":
                cursor += 1
                continue
            recovered.append(
                RecoveredRule(-1, None, False, f"{item.name} outside a rule at {item.offset}")
            )
            cursor += 1
        return ConditionRecovery(imports=_unique(imports), rules=recovered)

    def _find_rule_end(
        self,
        instructions: list[Instruction],
        start: int,
    ) -> int | None:
        for index in range(start, len(instructions)):
            if instructions[index].name == "OP_MATCH_RULE":
                return index
            if instructions[index].name in {"OP_INIT_RULE", "OP_HALT"}:
                return None
        return None

    def _recover_rule(self, instructions: list[Instruction]) -> Expr:
        return self._finish(self._eval_sequence(instructions))

    def _eval_sequence(
        self,
        instructions: list[Instruction],
        *,
        loop_values: dict[int, Expr] | None = None,
        initial_stack: list[Expr] | None = None,
        depth: int = 0,
    ) -> list[Expr]:
        values = dict(loop_values or {})
        stack = list(initial_stack or [])
        cursor = 0
        while True:
            start = next(
                (
                    index
                    for index in range(cursor, len(instructions))
                    if instructions[index].name in _ITER_STARTS
                ),
                None,
            )
            if start is None:
                return self._eval_linear(
                    instructions[cursor:],
                    loop_values=values,
                    initial_stack=stack,
                )
            init = self._find_loop_init(instructions, cursor, start)
            stack = self._eval_linear(
                instructions[cursor:init],
                loop_values=values,
                initial_stack=stack,
            )
            if not stack:
                raise UnsupportedConstruct("iteration has no quantifier")
            quantifier = stack.pop()
            loop, cursor = self._recover_iteration(
                instructions,
                init,
                start,
                quantifier,
                values,
                depth,
            )
            stack.append(loop)

    def _eval_linear(
        self,
        instructions: list[Instruction],
        *,
        loop_values: dict[int, Expr] | None = None,
        initial_stack: list[Expr] | None = None,
    ) -> list[Expr]:
        values = loop_values or {}
        stack = list(initial_stack or [])
        for item in instructions:
            if item.name == "OP_NOP":
                continue
            if item.flow is Flow.POP_JUMP:
                raise UnsupportedConstruct(
                    f"{item.name} at {item.offset} needs an unsupported stack merge"
                )
            if item.name in _LINEAR_UNSAFE and not (
                item.name == "OP_PUSH_M" and item.immediate in values
            ):
                raise UnsupportedConstruct(f"{item.name} is not in the recovered subset")
            if item.flow in {Flow.JUMP, Flow.RULE}:
                continue
            self._apply(item, stack, loop_values=values)
        return stack

    def _find_loop_init(
        self,
        instructions: list[Instruction],
        lower: int,
        start: int,
    ) -> int:
        for index in range(start - 3, lower - 1, -1):
            group = instructions[index : index + 3]
            if len(group) != 3 or [item.name for item in group] != [
                "OP_CLEAR_M",
                "OP_CLEAR_M",
                "OP_POP_M",
            ]:
                continue
            frame = group[0].immediate
            if isinstance(frame, int) and [item.immediate for item in group] == [
                frame,
                frame + 1,
                frame + 2,
            ]:
                return index
        raise UnsupportedConstruct("iteration is missing its memory initialization")

    def _recover_iteration(
        self,
        instructions: list[Instruction],
        init: int,
        start: int,
        quantifier: Expr,
        outer_values: dict[int, Expr],
        depth: int,
    ) -> tuple[Expr, int]:
        frame = instructions[init].immediate
        if not isinstance(frame, int):
            raise UnsupportedConstruct("iteration frame is not an integer")
        iterator = instructions[start]
        self._require_ops(
            instructions[init : init + 3],
            [
                ("OP_CLEAR_M", frame),
                ("OP_CLEAR_M", frame + 1),
                ("OP_POP_M", frame + 2),
            ],
            "iteration memory initialization",
        )
        enumeration = self._iteration_enumeration(
            iterator,
            instructions[init + 3 : start],
            outer_values,
        )
        variable_count = 2 if iterator.name == "OP_ITER_START_DICT" else 1
        entry_end = start + 2 + variable_count
        if entry_end >= len(instructions):
            raise UnsupportedConstruct("iteration scaffold is truncated")
        self._require_ops(
            instructions[start + 1 : entry_end],
            [("OP_ITER_NEXT", None)]
            + [("OP_POP_M", frame + 3 + index) for index in range(variable_count)],
            "iteration entry",
        )
        entry_jump = instructions[entry_end]
        if entry_jump.name != "OP_JTRUE_P" or entry_jump.jump_target is None:
            raise UnsupportedConstruct("iteration entry is missing its exhausted-iterator jump")
        offsets = {item.offset: index for index, item in enumerate(instructions)}
        cleanup = offsets.get(entry_jump.jump_target)
        if cleanup is None or instructions[cleanup].name != "OP_POP":
            raise UnsupportedConstruct("iteration exit does not target its cleanup block")
        scaffold_start = cleanup - 6
        if scaffold_start <= entry_end:
            raise UnsupportedConstruct("iteration body or exit scaffold is truncated")
        scaffold = instructions[scaffold_start : cleanup + 5]
        self._require_ops(
            scaffold,
            [
                ("OP_INCR_M", frame + 1),
                ("OP_PUSH_M", frame),
                ("OP_PUSH_M", frame + 2),
                ("OP_ITER_CONDITION", None),
                ("OP_ADD_M", frame),
                ("OP_JTRUE_P", None),
                ("OP_POP", None),
                ("OP_PUSH_M", frame + 1),
                ("OP_PUSH_M", frame),
                ("OP_PUSH_M", frame + 2),
                ("OP_ITER_END", None),
            ],
            "iteration exit",
        )
        if scaffold[5].jump_target != instructions[start + 1].offset:
            raise UnsupportedConstruct("iteration back-edge does not target OP_ITER_NEXT")
        loop_values, variable = self._loop_values(iterator, frame, depth)
        active_values = {**outer_values, **loop_values}
        body = self._finish(
            self._eval_sequence(
                instructions[entry_end + 1 : scaffold_start],
                loop_values=active_values,
                depth=depth + 1,
            )
        )
        loop = expr(
            "for",
            quantifier,
            enumeration,
            body,
            value=variable,
            origin=iterator.offset,
        )
        return loop, cleanup + 5

    def _iteration_enumeration(
        self,
        iterator: Instruction,
        instructions: list[Instruction],
        loop_values: dict[int, Expr],
    ) -> Expr:
        values = self._eval_linear(instructions, loop_values=loop_values)
        if iterator.name in {"OP_ITER_START_ARRAY", "OP_ITER_START_DICT"}:
            if len(values) != 1 or values[0].kind not in _OBJECT_KINDS:
                raise UnsupportedConstruct("object iteration is missing a typed object path")
            kind = "array" if iterator.name == "OP_ITER_START_ARRAY" else "dictionary"
            return expr("object_iterable", values[0], value=kind, origin=iterator.offset)
        if iterator.name == "OP_ITER_START_INT_RANGE":
            if len(values) != 2:
                raise UnsupportedConstruct("integer range does not have two bounds")
            return expr("range", values[0], values[1], origin=iterator.offset)
        if not values or values[-1].kind != "int" or not isinstance(values[-1].value, int):
            raise UnsupportedConstruct("iteration enumeration is missing a constant item count")
        count = values[-1].value
        if count < 0 or count > len(values) - 1:
            raise UnsupportedConstruct(f"iteration item count {count} is invalid")
        members = values[-1 - count : -1] if count else []
        leading = values[: len(values) - count - 1]
        if iterator.name == "OP_ITER_START_STRING_SET":
            if len(leading) != 1 or leading[0].kind != "undefined":
                raise UnsupportedConstruct("string-set iteration is missing its end marker")
            if any(member.kind != "string" for member in members):
                raise UnsupportedConstruct("string-set iteration contains a non-string member")
            return expr("string_set", *members, origin=iterator.offset)
        if leading:
            raise UnsupportedConstruct("iteration enumeration has unexpected leading values")
        kind = "integer" if iterator.name == "OP_ITER_START_INT_ENUM" else "text"
        expected = "int" if kind == "integer" else "bytes"
        if any(member.kind != expected for member in members):
            raise UnsupportedConstruct(f"{kind} enumeration contains a mismatched item")
        return expr("enumeration", *members, value=kind, origin=iterator.offset)

    def _loop_values(
        self,
        iterator: Instruction,
        frame: int,
        depth: int,
    ) -> tuple[dict[int, Expr], str | tuple[str, str] | None]:
        if iterator.name == "OP_ITER_START_STRING_SET":
            return {frame + 3: expr("string", value="$", origin=iterator.offset)}, None
        suffix = "" if depth == 0 else str(depth + 1)
        if iterator.name == "OP_ITER_START_DICT":
            key = f"key{suffix}"
            value = f"value{suffix}"
            return {
                frame + 3: expr("loop_var", value=key, origin=iterator.offset),
                frame + 4: expr("object", value=value, origin=iterator.offset),
            }, (key, value)
        if iterator.name == "OP_ITER_START_ARRAY":
            name = f"item{suffix}"
            return {frame + 3: expr("object", value=name, origin=iterator.offset)}, name
        names = "stuvwxyz" if iterator.name == "OP_ITER_START_TEXT_STRING_SET" else "ijklmnop"
        name = names[depth] if depth < len(names) else f"v{depth}"
        return {frame + 3: expr("loop_var", value=name, origin=iterator.offset)}, name

    def _require_ops(
        self,
        actual: list[Instruction],
        expected: list[tuple[str, int | None]],
        context: str,
    ) -> None:
        if len(actual) != len(expected):
            raise UnsupportedConstruct(
                f"{context} has {len(actual)} instructions, expected {len(expected)}"
            )
        for item, (name, immediate) in zip(actual, expected, strict=True):
            if item.name != name or (immediate is not None and item.immediate != immediate):
                raise UnsupportedConstruct(
                    f"{context} expected {name} {immediate}, got {item.name} {item.immediate}"
                )

    def _apply(
        self,
        item: Instruction,
        stack: list[Expr],
        *,
        loop_values: dict[int, Expr] | None = None,
    ) -> None:
        name = item.name
        if name == "OP_PUSH_8" or name == "OP_PUSH_16" or name == "OP_PUSH_32":
            stack.append(expr("int", value=item.immediate, origin=item.offset))
            return
        if name == "OP_PUSH_U":
            stack.append(expr("undefined", origin=item.offset))
            return
        if name == "OP_PUSH":
            stack.append(self._push_value(item))
            return
        if name == "OP_POP":
            self._pop(stack, item)
            return
        if name == "OP_FILESIZE":
            stack.append(expr("filesize", origin=item.offset))
            return
        if name == "OP_ENTRYPOINT":
            stack.append(expr("entrypoint", origin=item.offset))
            return
        if name in _READS:
            offset = self._pop(stack, item)
            stack.append(expr("read", offset, value=_READS[name], origin=item.offset))
            return
        if name in _INT_BINARY:
            self._binary(stack, item, _INT_BINARY[name], float_op=False)
            return
        if name in _DBL_BINARY:
            self._binary(stack, item, _DBL_BINARY[name], float_op=True)
            return
        if name in _STR_BINARY:
            self._binary(stack, item, _STR_BINARY[name], float_op=False)
            return
        if name == "OP_STR_TO_BOOL":
            stack.append(expr("string_bool", self._pop(stack, item), origin=item.offset))
            return
        if name == "OP_MATCHES":
            right = self._pop(stack, item)
            left = self._pop(stack, item)
            if right.kind != "regexp":
                raise UnsupportedConstruct("OP_MATCHES right operand is not a regexp")
            stack.append(expr("matches", left, right, origin=item.offset))
            return
        if name == "OP_NOT":
            stack.append(expr("not", self._pop(stack, item), origin=item.offset))
            return
        if name == "OP_DEFINED":
            stack.append(expr("defined", self._pop(stack, item), origin=item.offset))
            return
        if name == "OP_INT_MINUS":
            stack.append(expr("neg", self._pop(stack, item), origin=item.offset))
            return
        if name == "OP_DBL_MINUS":
            stack.append(expr("neg", self._as_float(self._pop(stack, item)), origin=item.offset))
            return
        if name == "OP_BITWISE_NOT":
            stack.append(expr("bitnot", self._pop(stack, item), origin=item.offset))
            return
        if name == "OP_FOUND":
            stack.append(expr("found", self._pop(stack, item), origin=item.offset))
            return
        if name == "OP_FOUND_AT":
            string = self._pop(stack, item)
            offset = self._pop(stack, item)
            stack.append(expr("found_at", string, offset, origin=item.offset))
            return
        if name == "OP_FOUND_IN":
            string = self._pop(stack, item)
            end = self._pop(stack, item)
            start = self._pop(stack, item)
            stack.append(expr("found_in", string, start, end, origin=item.offset))
            return
        if name == "OP_COUNT":
            stack.append(expr("count", self._pop(stack, item), origin=item.offset))
            return
        if name == "OP_COUNT_IN":
            string = self._pop(stack, item)
            end = self._pop(stack, item)
            start = self._pop(stack, item)
            stack.append(expr("count_in", string, start, end, origin=item.offset))
            return
        if name == "OP_OFFSET":
            string = self._pop(stack, item)
            index = self._pop(stack, item)
            stack.append(expr("offset", string, index, origin=item.offset))
            return
        if name == "OP_LENGTH":
            string = self._pop(stack, item)
            index = self._pop(stack, item)
            stack.append(expr("length", string, index, origin=item.offset))
            return
        if name in {"OP_OF", "OP_OF_PERCENT"}:
            stack.append(self._of(item, stack))
            return
        if name == "OP_OF_FOUND_IN":
            end = self._pop(stack, item)
            start = self._pop(stack, item)
            quantifier, members = self._string_set_operands(item, stack)
            stack.append(
                expr(
                    "of_found_in",
                    quantifier,
                    *members,
                    start,
                    end,
                    value=len(members),
                    origin=item.offset,
                )
            )
            return
        if name == "OP_OF_FOUND_AT":
            offset = self._pop(stack, item)
            quantifier, members = self._string_set_operands(item, stack)
            stack.append(
                expr(
                    "of_found_at",
                    quantifier,
                    *members,
                    offset,
                    value=len(members),
                    origin=item.offset,
                )
            )
            return
        if name == "OP_PUSH_RULE":
            stack.append(self._rule_ref(item))
            return
        if name == "OP_INT_TO_DBL":
            depth = item.immediate
            if not isinstance(depth, int) or depth <= 0 or depth > len(stack):
                raise UnsupportedConstruct(f"OP_INT_TO_DBL has invalid stack depth {depth}")
            value = stack[-depth]
            if value.kind != "int" or not isinstance(value.value, int):
                raise UnsupportedConstruct("OP_INT_TO_DBL target is not an integer")
            stack[-depth] = expr("float_cast", value, origin=value.origin)
            return
        if name == "OP_PUSH_M" and loop_values is not None and item.immediate in loop_values:
            stack.append(loop_values[item.immediate])
            return
        if name == "OP_OBJ_LOAD":
            stack.append(expr("object", value=self._c_string(item), origin=item.offset))
            return
        if name == "OP_OBJ_FIELD":
            base = self._pop(stack, item)
            field_name = self._c_string(item)
            if base.kind not in _OBJECT_KINDS:
                raise UnsupportedConstruct("OP_OBJ_FIELD applied to a non-object")
            stack.append(expr("object_field", base, value=field_name, origin=item.offset))
            return
        if name == "OP_INDEX_ARRAY":
            index = self._pop(stack, item)
            base = self._pop(stack, item)
            if base.kind not in _OBJECT_KINDS:
                raise UnsupportedConstruct("OP_INDEX_ARRAY applied to a non-object")
            stack.append(expr("object_index", base, index, value="array", origin=item.offset))
            return
        if name == "OP_LOOKUP_DICT":
            key = self._pop(stack, item)
            base = self._pop(stack, item)
            if base.kind not in _OBJECT_KINDS:
                raise UnsupportedConstruct("OP_LOOKUP_DICT applied to a non-object")
            stack.append(expr("object_index", base, key, value="dictionary", origin=item.offset))
            return
        if name == "OP_CALL":
            argument_format = self._c_string(item)
            if len(argument_format) > len(stack) - 1:
                raise UnsupportedConstruct("OP_CALL argument signature exceeds the stack")
            arguments = [self._pop(stack, item) for _ in argument_format]
            arguments.reverse()
            function = self._pop(stack, item)
            if function.kind not in _OBJECT_KINDS:
                raise UnsupportedConstruct("OP_CALL applied to a non-function object")
            try:
                types = argument_types(argument_format)
            except ValueError as exc:
                raise UnsupportedConstruct(str(exc)) from exc
            arguments = [
                self._call_argument(value, expected)
                for value, expected in zip(arguments, types)
            ]
            function_path = self._object_path(function)
            overloads = signatures_for(function_path) if function_path is not None else ()
            selected = next(
                (
                    signature
                    for signature in overloads
                    if signature.arguments_format == argument_format
                ),
                None,
            )
            if overloads and selected is None:
                raise UnsupportedConstruct(
                    f"OP_CALL signature {argument_format!r} is not declared for {function_path}"
                )
            stack.append(
                expr(
                    "object_call",
                    function,
                    *arguments,
                    value={
                        "function": function_path,
                        "arguments_format": argument_format,
                        "argument_types": types,
                        "result_type": None if selected is None else selected.result_type,
                        "overload_candidates": [
                            signature.arguments_format for signature in overloads
                        ],
                        "compiler_inserted_conversions": [
                            value.kind == "float_cast" for value in arguments
                        ],
                        "operand_provenance": [value.origin for value in arguments],
                    },
                    origin=item.offset,
                )
            )
            return
        if name == "OP_OBJ_VALUE":
            base = self._pop(stack, item)
            if base.kind not in _OBJECT_KINDS:
                raise UnsupportedConstruct("OP_OBJ_VALUE applied to a non-object")
            stack.append(base)
            return
        if name == "OP_MATCH_RULE":
            return
        raise UnsupportedConstruct(f"{name} has no symbolic rule")

    def _binary(self, stack: list[Expr], item: Instruction, kind: str, *, float_op: bool) -> None:
        right = self._pop(stack, item)
        left = self._pop(stack, item)
        if float_op:
            left = self._as_float(left)
            right = self._as_float(right)
        stack.append(expr(kind, left, right, origin=item.offset))

    def _of(self, item: Instruction, stack: list[Expr]) -> Expr:
        if item.immediate not in {OF_STRING_SET, OF_RULE_SET}:
            raise UnsupportedConstruct(f"{item.name} has unexpected set kind {item.immediate}")
        members: list[Expr] = []
        while True:
            member = self._pop(stack, item)
            if member.kind == "undefined":
                break
            members.append(member)
        members.reverse()
        quantifier = self._pop(stack, item)
        kind = "of_percent" if item.name == "OP_OF_PERCENT" else "of"
        set_kind = "rules" if item.immediate == OF_RULE_SET else "strings"
        return expr(kind, quantifier, *members, value=set_kind, origin=item.offset)

    def _string_set_operands(
        self, item: Instruction, stack: list[Expr]
    ) -> tuple[Expr, list[Expr]]:
        members: list[Expr] = []
        while True:
            member = self._pop(stack, item)
            if member.kind == "undefined":
                break
            if member.kind != "string":
                raise UnsupportedConstruct(f"{item.name} contains a non-string member")
            members.append(member)
        members.reverse()
        quantifier = self._pop(stack, item)
        return quantifier, members

    def _finish(self, stack: list[Expr]) -> Expr:
        if len(stack) != 1:
            raise UnsupportedConstruct(f"rule ended with {len(stack)} stack values, expected 1")
        return stack[0]

    def _push_value(self, item: Instruction) -> Expr:
        if item.reference is not None:
            ref = item.reference
            if ref.buffer_id == STRINGS:
                return self._string_at(ref.offset, item.offset)
            if ref.buffer_id == SZ_POOL:
                payload, flags = read_sized_string(
                    self.arena, ref, limit=MAX_PATTERN_BYTES
                )
                if flags != 0:
                    raise UnsupportedConstruct(
                        f"condition string at {item.offset} has sized-string flags {flags}"
                    )
                return expr("bytes", value=payload, origin=item.offset)
            if ref.buffer_id == RE_CODE:
                return self._condition_regexp(ref.offset, item.offset)
            raise UnsupportedConstruct(
                f"OP_PUSH reference {ref.buffer_id}:{ref.offset} is not a string or literal"
            )
        if item.immediate is None:
            raise UnsupportedConstruct("OP_PUSH is missing an immediate")
        return expr("int", value=item.immediate, origin=item.offset)

    def _condition_regexp(self, offset: int, origin: int) -> Expr:
        from yaradec.patterns.decoder import recover_referenced_pattern

        data = self.arena.section(RE_CODE).data
        if offset < 0 or offset + 4 > len(data):
            raise UnsupportedConstruct("condition regexp header is outside RE_CODE")
        flags = struct.unpack_from("<I", data, offset)[0]
        allowed = 0x20 | 0x80 | 0x400 | 0x800
        if flags & ~allowed:
            raise UnsupportedConstruct(
                f"condition regexp has unsupported flags 0x{flags & ~allowed:x}"
            )
        source, _, _, _ = recover_referenced_pattern(
            self.arena,
            offset + 4,
            None,
            kind="regex",
            flags=flags,
            include_evidence=False,
        )
        suffix = ("i" if flags & 0x20 else "") + ("s" if flags & 0x80 else "")
        return expr("regexp", value=source + suffix, origin=origin)

    def _string_at(self, offset: int, origin: int) -> Expr:
        if offset % SIZE_STRING != 0:
            raise UnsupportedConstruct(f"string reference offset {offset} is not record-aligned")
        record = self.strings.get(offset // SIZE_STRING)
        if record is None:
            raise UnsupportedConstruct(f"string reference {offset} does not match a string record")
        return expr("string", value=record.identifier, origin=origin)

    def _rule_ref(self, item: Instruction) -> Expr:
        if item.rule_index is None or item.rule_index not in self.rule_names:
            raise UnsupportedConstruct(f"OP_PUSH_RULE index {item.rule_index} is unknown")
        return expr("rule", value=self.rule_names[item.rule_index], origin=item.offset)

    def _import_name(self, item: Instruction) -> str:
        return self._c_string(item)

    def _c_string(self, item: Instruction) -> str:
        if item.reference is None:
            raise UnsupportedConstruct(f"{item.name} operand is not a relocated string")
        return read_c_string(self.arena, item.reference, limit=MAX_CSTRING_BYTES)

    def _pop(self, stack: list[Expr], item: Instruction) -> Expr:
        if not stack:
            raise UnsupportedConstruct(f"{item.name} at {item.offset} popped an empty stack")
        return stack.pop()

    def _as_float(self, value: Expr) -> Expr:
        if value.kind in {"float", "float_cast"}:
            return value
        if value.kind == "int" and isinstance(value.value, int):
            raw = struct.pack("<q", value.value)
            number = struct.unpack("<d", raw)[0]
            return expr("float", value=number, origin=value.origin)
        return value

    def _call_argument(self, value: Expr, expected: str) -> Expr:
        if expected == "float":
            return self._as_float(value)
        return value

    def _object_path(self, value: Expr) -> str | None:
        if value.kind == "object" and isinstance(value.value, str):
            return value.value
        if (
            value.kind == "object_field"
            and isinstance(value.value, str)
            and len(value.args) == 1
        ):
            parent = self._object_path(value.args[0])
            return None if parent is None else f"{parent}.{value.value}"
        return None


def _unique(items: list[str]) -> list[str]:
    seen: set[str] = set()
    ordered: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            ordered.append(item)
    return ordered


def string_record_for(expression: Expr) -> str | None:
    if expression.kind == "string" and isinstance(expression.value, str):
        return expression.value
    return None
