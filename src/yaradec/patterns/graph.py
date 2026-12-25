"""Typed control-flow and structured IR for YARA 4.5.8 pattern programs."""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

from yaradec.errors import DecodeError, UnsupportedConstruct
from yaradec.patterns.decoder import PatternInstruction

MAX_PATTERN_GRAPH_NODES = 10_000
MAX_PATTERN_GRAPH_EDGES = 30_000
MAX_PATTERN_IR_DEPTH = 128

_CONSUMING = {
    "ANY",
    "LITERAL",
    "MASKED_LITERAL",
    "CLASS",
    "WORD_CHAR",
    "NON_WORD_CHAR",
    "SPACE",
    "NON_SPACE",
    "DIGIT",
    "NON_DIGIT",
    "NOT_LITERAL",
    "MASKED_NOT_LITERAL",
    "REPEAT_ANY_GREEDY",
    "REPEAT_ANY_UNGREEDY",
}


@dataclass(frozen=True)
class PatternEdge:
    source: int
    target: int
    kind: str
    consumes: bool
    priority: int

    def to_dict(self) -> dict[str, object]:
        return {
            "source": self.source,
            "target": self.target,
            "kind": self.kind,
            "consumes": self.consumes,
            "priority": self.priority,
        }


@dataclass(frozen=True)
class RepeatRegion:
    start: int
    end: int
    body_entry: int
    continuation: int
    minimum: int
    maximum: int | None
    greedy: bool
    parent_start: int | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "start": self.start,
            "end": self.end,
            "body_entry": self.body_entry,
            "continuation": self.continuation,
            "minimum": self.minimum,
            "maximum": self.maximum,
            "greedy": self.greedy,
            "parent_start": self.parent_start,
        }


@dataclass(frozen=True)
class PatternGraph:
    entry: int
    direction: str
    instructions: tuple[PatternInstruction, ...]
    edges: tuple[PatternEdge, ...]
    accepting: tuple[int, ...]
    unreachable: tuple[int, ...]
    repetitions: tuple[RepeatRegion, ...] = ()
    flags: int = 0
    fragment_index: int | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "entry": self.entry,
            "direction": self.direction,
            "flags": self.flags,
            "fragment_index": self.fragment_index,
            "instructions": [item.to_dict() for item in self.instructions],
            "edges": [item.to_dict() for item in self.edges],
            "accepting": list(self.accepting),
            "unreachable": list(self.unreachable),
            "repetitions": [item.to_dict() for item in self.repetitions],
        }


@dataclass(frozen=True)
class PatternExpr:
    kind: str
    children: tuple[PatternExpr, ...] = ()
    instruction: PatternInstruction | None = None
    minimum: int | None = None
    maximum: int | None = None
    greedy: bool = True
    provenance: tuple[int, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, object]:
        return {
            "kind": self.kind,
            "children": [item.to_dict() for item in self.children],
            "instruction": None if self.instruction is None else self.instruction.to_dict(),
            "minimum": self.minimum,
            "maximum": self.maximum,
            "greedy": self.greedy,
            "provenance": list(self.provenance),
        }


def build_pattern_graph(
    instructions: list[PatternInstruction],
    *,
    direction: str,
    flags: int = 0,
    fragment_index: int | None = None,
) -> PatternGraph:
    if direction not in {"forward", "backward"}:
        raise ValueError("pattern graph direction must be forward or backward")
    if not instructions or len(instructions) > MAX_PATTERN_GRAPH_NODES:
        raise DecodeError("pattern graph has an invalid instruction count")
    by_offset = {item.offset: item for item in instructions}
    if len(by_offset) != len(instructions):
        raise DecodeError("pattern graph contains duplicate instruction offsets")
    edges: list[PatternEdge] = []
    for index, item in enumerate(instructions):
        following = instructions[index + 1].offset if index + 1 < len(instructions) else None
        if item.name == "MATCH":
            continue
        if item.name in {"SPLIT_A", "SPLIT_B"}:
            if following is None:
                raise DecodeError(f"{item.name} at {item.offset} has no fallthrough")
            target = item.offset + struct.unpack("<h", item.operand[1:])[0]
            _require_target(by_offset, item, target)
            fallthrough_priority = 0 if item.name == "SPLIT_A" else 1
            edges.extend(
                [
                    PatternEdge(item.offset, following, "split_fallthrough", False,
                                fallthrough_priority),
                    PatternEdge(item.offset, target, "split_target", False,
                                1 - fallthrough_priority),
                ]
            )
        elif item.name == "JUMP":
            target = item.offset + struct.unpack("<h", item.operand)[0]
            _require_target(by_offset, item, target)
            edges.append(PatternEdge(item.offset, target, "jump", False, 0))
        elif item.name.startswith("REPEAT_ANY"):
            if following is None:
                raise DecodeError(f"{item.name} at {item.offset} has no exit")
            consume_priority = 0 if item.name.endswith("GREEDY") else 1
            edges.extend(
                [
                    PatternEdge(item.offset, item.offset, "repeat_any_consume", True,
                                consume_priority),
                    PatternEdge(item.offset, following, "repeat_any_exit", False,
                                1 - consume_priority),
                ]
            )
        elif item.name.startswith("REPEAT_START"):
            if following is None:
                raise DecodeError(f"{item.name} at {item.offset} has no body")
            minimum, _maximum, relative = struct.unpack("<HHi", item.operand)
            edges.append(PatternEdge(item.offset, following, "repeat_body", False, 0))
            if minimum == 0:
                target = item.offset + relative
                _require_target(by_offset, item, target)
                edges.append(PatternEdge(item.offset, target, "repeat_exit", False, 1))
        elif item.name.startswith("REPEAT_END"):
            if following is None:
                raise DecodeError(f"{item.name} at {item.offset} has no exit")
            _minimum, _maximum, relative = struct.unpack("<HHi", item.operand)
            target = item.offset + relative
            _require_target(by_offset, item, target)
            loop_priority = 0 if item.name.endswith("GREEDY") else 1
            edges.extend(
                [
                    PatternEdge(item.offset, target, "repeat_loop", False, loop_priority),
                    PatternEdge(item.offset, following, "repeat_exit", False,
                                1 - loop_priority),
                ]
            )
        else:
            if following is None:
                raise DecodeError(f"{item.name} at {item.offset} has no terminator")
            edges.append(
                PatternEdge(
                    item.offset,
                    following,
                    "consume" if item.name in _CONSUMING else "epsilon",
                    item.name in _CONSUMING,
                    0,
                )
            )
    if len(edges) > MAX_PATTERN_GRAPH_EDGES:
        raise DecodeError("pattern graph edge limit exceeded")
    repetitions = _repeat_regions(instructions, by_offset)
    reachable = _reachable(instructions[0].offset, edges)
    accepting = tuple(item.offset for item in instructions if item.name == "MATCH")
    if not accepting or not any(item in reachable for item in accepting):
        raise DecodeError("pattern graph has no reachable accepting state")
    unreachable = tuple(sorted(set(by_offset) - reachable))
    if unreachable:
        raise DecodeError(f"pattern graph contains unreachable instructions: {unreachable[:8]}")
    return PatternGraph(
        entry=instructions[0].offset,
        direction=direction,
        instructions=tuple(instructions),
        edges=tuple(edges),
        accepting=accepting,
        unreachable=unreachable,
        repetitions=repetitions,
        flags=flags,
        fragment_index=fragment_index,
    )


def reduce_compiler_graph(graph: PatternGraph) -> PatternExpr:
    """Reduce verified compiler split/jump shapes to typed structured pattern IR."""
    parser = _CompilerGraphParser(list(graph.instructions))
    result = parser.parse()
    oriented = reverse_pattern(result) if graph.direction == "backward" else result
    return normalize_pattern(oriented)


def normalize_pattern(node: PatternExpr, *, _depth: int = 0) -> PatternExpr:
    """Recursively apply canonical concatenation and repeat normalization."""
    if _depth > MAX_PATTERN_IR_DEPTH:
        raise UnsupportedConstruct("pattern IR normalization depth limit exceeded")
    children = tuple(normalize_pattern(item, _depth=_depth + 1) for item in node.children)
    if node.kind == "concat":
        return concat_patterns(*children)
    return PatternExpr(
        node.kind,
        children,
        node.instruction,
        node.minimum,
        node.maximum,
        node.greedy,
        node.provenance,
    )


def reverse_pattern(node: PatternExpr, *, _depth: int = 0) -> PatternExpr:
    if _depth > MAX_PATTERN_IR_DEPTH:
        raise UnsupportedConstruct("pattern IR reversal depth limit exceeded")
    if node.kind == "concat":
        children = tuple(
            reverse_pattern(item, _depth=_depth + 1) for item in reversed(node.children)
        )
        return concat_patterns(*children)
    else:
        children = tuple(reverse_pattern(item, _depth=_depth + 1) for item in node.children)
    return PatternExpr(
        node.kind,
        children,
        node.instruction,
        node.minimum,
        node.maximum,
        node.greedy,
        node.provenance,
    )


def concat_patterns(*nodes: PatternExpr) -> PatternExpr:
    children = tuple(
        child
        for node in nodes
        for child in (node.children if node.kind == "concat" else (node,))
        if child.kind != "empty"
    )
    children = _coalesce_bounded_repeats(children)
    if not children:
        return PatternExpr("empty")
    if len(children) == 1:
        return children[0]
    return PatternExpr(
        "concat",
        children,
        provenance=tuple(offset for child in children for offset in child.provenance),
    )


def _coalesce_bounded_repeats(
    children: tuple[PatternExpr, ...],
) -> tuple[PatternExpr, ...]:
    """Undo compiler atom-splitting around finite repetition regions.

    The compiler can retain one or more copies of a repeated unit on either
    side of the verifier atom. Without this normalization, recompiling a
    recovered expression peels another copy and changes the canonical IR on
    every pass.
    """
    values = list(children)
    changed = True
    while changed:
        changed = False
        for index, node in enumerate(values):
            if node.kind != "repeat" or node.maximum is None or len(node.children) != 1:
                continue
            child = node.children[0]
            unit = list(child.children if child.kind == "concat" else (child,))
            if not unit:
                continue
            unit_keys = [_pattern_semantic_key(item) for item in unit]
            start = index
            while start >= len(unit) and [
                _pattern_semantic_key(item) for item in values[start - len(unit) : start]
            ] == unit_keys:
                start -= len(unit)
            end = index + 1
            while end + len(unit) <= len(values) and [
                _pattern_semantic_key(item) for item in values[end : end + len(unit)]
            ] == unit_keys:
                end += len(unit)
            copies = (index - start + end - index - 1) // len(unit)
            if not copies or node.maximum + copies > 32767:
                continue
            provenance = tuple(
                offset for item in values[start:end] for offset in item.provenance
            )
            values[start:end] = [
                PatternExpr(
                    "repeat",
                    (child,),
                    minimum=(node.minimum or 0) + copies,
                    maximum=node.maximum + copies,
                    greedy=node.greedy,
                    provenance=provenance,
                )
            ]
            changed = True
            break
    return _coalesce_adjacent_single_unit_repeats(tuple(values))


def _coalesce_adjacent_single_unit_repeats(
    children: tuple[PatternExpr, ...],
) -> tuple[PatternExpr, ...]:
    result: list[PatternExpr] = []
    index = 0
    while index < len(children):
        base, minimum, maximum, greedy, is_repeat = _single_unit_bounds(children[index])
        group = [children[index]]
        cursor = index + 1
        while cursor < len(children):
            other_base, other_minimum, other_maximum, other_greedy, other_repeat = (
                _single_unit_bounds(children[cursor])
            )
            if (
                _pattern_semantic_key(other_base) != _pattern_semantic_key(base)
                or maximum is None
                or other_maximum is None
                or (is_repeat and other_repeat and greedy != other_greedy)
            ):
                break
            combined_maximum = maximum + other_maximum
            if combined_maximum > 32767:
                break
            minimum += other_minimum
            maximum = combined_maximum
            if other_repeat:
                greedy = other_greedy
            is_repeat = is_repeat or other_repeat
            group.append(children[cursor])
            cursor += 1
        if len(group) > 1 and is_repeat:
            result.append(
                PatternExpr(
                    "repeat",
                    (base,),
                    minimum=minimum,
                    maximum=maximum,
                    greedy=greedy,
                    provenance=tuple(
                        offset for item in group for offset in item.provenance
                    ),
                )
            )
            index = cursor
        else:
            result.append(children[index])
            index += 1
    return tuple(result)


def _single_unit_bounds(
    node: PatternExpr,
) -> tuple[PatternExpr, int, int | None, bool, bool]:
    if node.kind == "repeat" and len(node.children) == 1:
        return (
            node.children[0],
            node.minimum or 0,
            node.maximum,
            node.greedy,
            True,
        )
    return node, 1, 1, True, False


def _pattern_semantic_key(node: PatternExpr) -> tuple[object, ...]:
    instruction = node.instruction
    return (
        node.kind,
        None if instruction is None else instruction.name,
        None if instruction is None else instruction.operand,
        node.minimum,
        node.maximum,
        node.greedy,
        tuple(_pattern_semantic_key(item) for item in node.children),
    )


class _CompilerGraphParser:
    def __init__(self, instructions: list[PatternInstruction]) -> None:
        self.instructions = instructions
        self.body = instructions[:-1]
        self.offset_to_index = {item.offset: index for index, item in enumerate(instructions)}

    def parse(self) -> PatternExpr:
        if not self.instructions or self.instructions[-1].name != "MATCH":
            raise UnsupportedConstruct("structured pattern graph has no final MATCH")
        return self._region(0, len(self.body), depth=0)

    def _region(self, start: int, end: int, *, depth: int) -> PatternExpr:
        if depth > MAX_PATTERN_IR_DEPTH:
            raise UnsupportedConstruct("pattern graph reduction depth limit exceeded")
        segments: list[tuple[PatternExpr, int, int]] = []
        index = start
        while index < end:
            item = self.body[index]
            if item.name in {"REPEAT_START_GREEDY", "REPEAT_START_UNGREEDY"}:
                minimum, maximum_raw, relative = struct.unpack("<HHi", item.operand)
                continuation_offset = item.offset + relative
                continuation_index = self.offset_to_index.get(continuation_offset)
                if (
                    continuation_index is None
                    or continuation_index <= index + 1
                    or continuation_index > end
                ):
                    raise UnsupportedConstruct("repeat continuation escapes structured region")
                repeat_end_index = continuation_index - 1
                repeat_end = self.body[repeat_end_index]
                expected_end = (
                    "REPEAT_END_GREEDY"
                    if item.name == "REPEAT_START_GREEDY"
                    else "REPEAT_END_UNGREEDY"
                )
                if repeat_end.name != expected_end:
                    raise UnsupportedConstruct("repeat frame has no matching end instruction")
                end_minimum, end_maximum, end_relative = struct.unpack(
                    "<HHi", repeat_end.operand
                )
                body_offset = repeat_end.offset + end_relative
                if (
                    (minimum, maximum_raw) != (end_minimum, end_maximum)
                    or body_offset != self.body[index + 1].offset
                ):
                    raise UnsupportedConstruct("repeat frame bounds or body target disagree")
                child = self._region(index + 1, repeat_end_index, depth=depth + 1)
                maximum = None if maximum_raw == 0xFFFF else maximum_raw
                node = PatternExpr(
                    "repeat",
                    (child,),
                    minimum=minimum,
                    maximum=maximum,
                    greedy=item.name == "REPEAT_START_GREEDY",
                    provenance=self._provenance(index, continuation_index),
                )
                segments.append((node, index, continuation_index))
                index = continuation_index
                continue
            if item.name in {"SPLIT_A", "SPLIT_B"}:
                target = item.offset + struct.unpack("<h", item.operand[1:])[0]
                target_index = self.offset_to_index.get(target)
                if target_index is None or target_index > end:
                    raise UnsupportedConstruct("split target escapes structured region")
                if target_index > index:
                    jump_index = target_index - 1
                    if jump_index > index and self.body[jump_index].name == "JUMP":
                        jump = self.body[jump_index]
                        exit_offset = jump.offset + struct.unpack("<h", jump.operand)[0]
                        exit_index = self.offset_to_index.get(exit_offset)
                        if exit_index is not None and target_index <= exit_index <= end:
                            left = self._region(index + 1, jump_index, depth=depth + 1)
                            right = self._region(target_index, exit_index, depth=depth + 1)
                            node = PatternExpr(
                                "alternation",
                                (left, right),
                                greedy=item.name == "SPLIT_A",
                                provenance=self._provenance(index, exit_index),
                            )
                            segments.append((node, index, exit_index))
                            index = exit_index
                            continue
                    loop_jump = next(
                        (
                            candidate
                            for candidate in range(index + 1, target_index)
                            if self.body[candidate].name == "JUMP"
                            and self._jump_target(self.body[candidate]) == item.offset
                        ),
                        None,
                    )
                    if loop_jump is not None:
                        child = self._region(index + 1, loop_jump, depth=depth + 1)
                        node = PatternExpr(
                            "repeat",
                            (child,),
                            minimum=0,
                            maximum=None,
                            greedy=item.name == "SPLIT_A",
                            provenance=self._provenance(index, target_index),
                        )
                        segments.append((node, index, target_index))
                        index = target_index
                        continue
                    child = self._region(index + 1, target_index, depth=depth + 1)
                    node = PatternExpr(
                        "repeat",
                        (child,),
                        minimum=0,
                        maximum=1,
                        greedy=item.name == "SPLIT_A",
                        provenance=self._provenance(index, target_index),
                    )
                    segments.append((node, index, target_index))
                    index = target_index
                    continue
                body_start = target_index
                suffix_at = next(
                    (position for position, (_, segment_start, _) in enumerate(segments)
                     if segment_start == body_start),
                    None,
                )
                if suffix_at is None:
                    raise UnsupportedConstruct("backward split does not align with an IR region")
                child = concat_patterns(*(entry[0] for entry in segments[suffix_at:]))
                node = PatternExpr(
                    "repeat",
                    (child,),
                    minimum=1,
                    maximum=None,
                    greedy=item.name == "SPLIT_B",
                    provenance=self._provenance(body_start, index + 1),
                )
                segments[suffix_at:] = [(node, body_start, index + 1)]
                index += 1
                continue
            if item.name in {"JUMP", "REPEAT_END_GREEDY", "REPEAT_END_UNGREEDY"}:
                raise UnsupportedConstruct(f"{item.name} graph shape is not reducible yet")
            node = PatternExpr("instruction", instruction=item, provenance=(item.offset,))
            segments.append((node, index, index + 1))
            index += 1
        return concat_patterns(*(entry[0] for entry in segments))

    def _jump_target(self, item: PatternInstruction) -> int:
        return item.offset + struct.unpack("<h", item.operand)[0]

    def _provenance(self, start: int, end: int) -> tuple[int, ...]:
        return tuple(item.offset for item in self.body[start:end])


def _require_target(
    by_offset: dict[int, PatternInstruction], item: PatternInstruction, target: int
) -> None:
    if target not in by_offset:
        raise DecodeError(f"{item.name} at {item.offset} targets non-instruction {target}")


def _repeat_regions(
    instructions: list[PatternInstruction],
    by_offset: dict[int, PatternInstruction],
) -> tuple[RepeatRegion, ...]:
    """Validate compiler repetition frames and return their nesting hierarchy."""
    by_index = {item.offset: index for index, item in enumerate(instructions)}
    regions: list[RepeatRegion] = []
    for index, item in enumerate(instructions):
        if item.name not in {"REPEAT_START_GREEDY", "REPEAT_START_UNGREEDY"}:
            continue
        if index + 1 >= len(instructions):
            raise DecodeError(f"repeat start at {item.offset} has no body")
        minimum, maximum_raw, relative = struct.unpack("<HHi", item.operand)
        if maximum_raw != 0xFFFF and maximum_raw < minimum:
            raise DecodeError(f"repeat start at {item.offset} has inverted bounds")
        continuation = item.offset + relative
        _require_target(by_offset, item, continuation)
        continuation_index = by_index[continuation]
        if continuation_index <= index + 1:
            raise DecodeError(f"repeat start at {item.offset} has empty or backward region")
        end = instructions[continuation_index - 1]
        expected_end = (
            "REPEAT_END_GREEDY"
            if item.name == "REPEAT_START_GREEDY"
            else "REPEAT_END_UNGREEDY"
        )
        if end.name != expected_end:
            raise DecodeError(f"repeat start at {item.offset} has no matching end")
        end_minimum, end_maximum, end_relative = struct.unpack("<HHi", end.operand)
        body_entry = instructions[index + 1].offset
        if (
            (minimum, maximum_raw) != (end_minimum, end_maximum)
            or end.offset + end_relative != body_entry
        ):
            raise DecodeError(f"repeat frame at {item.offset} has inconsistent operands")
        regions.append(
            RepeatRegion(
                item.offset,
                end.offset,
                body_entry,
                continuation,
                minimum,
                None if maximum_raw == 0xFFFF else maximum_raw,
                item.name == "REPEAT_START_GREEDY",
            )
        )
    nested: list[RepeatRegion] = []
    for region in regions:
        containers = [
            candidate
            for candidate in regions
            if candidate.start < region.start and region.end < candidate.end
        ]
        for other in regions:
            if region.start < other.start <= region.end < other.end:
                raise DecodeError("pattern graph contains crossing repetition frames")
        parent = max(containers, key=lambda item: item.start, default=None)
        nested.append(
            RepeatRegion(
                region.start,
                region.end,
                region.body_entry,
                region.continuation,
                region.minimum,
                region.maximum,
                region.greedy,
                None if parent is None else parent.start,
            )
        )
    return tuple(nested)


def _reachable(entry: int, edges: list[PatternEdge]) -> set[int]:
    successors: dict[int, list[int]] = {}
    for edge in edges:
        successors.setdefault(edge.source, []).append(edge.target)
    pending = [entry]
    seen: set[int] = set()
    while pending:
        current = pending.pop()
        if current in seen:
            continue
        seen.add(current)
        pending.extend(successors.get(current, ()))
    return seen
