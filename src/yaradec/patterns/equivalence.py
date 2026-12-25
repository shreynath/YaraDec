"""Bounded regular-language equivalence for assertion-free pattern IR."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field

from yaradec.errors import UnsupportedConstruct
from yaradec.patterns.decoder import PatternInstruction
from yaradec.patterns.graph import PatternExpr

MAX_EQUIVALENCE_STATES = 10_000
MAX_EXPANDED_REPEAT = 64
_ALL_BYTES = frozenset(range(256))


@dataclass(frozen=True)
class EquivalenceResult:
    status: str
    model: str
    explored_state_pairs: int
    counterexample: bytes | None = None
    reason: str | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "status": self.status,
            "model": self.model,
            "explored_state_pairs": self.explored_state_pairs,
            "counterexample_hex": (
                None if self.counterexample is None else self.counterexample.hex()
            ),
            "reason": self.reason,
        }


@dataclass
class _NFA:
    start: int
    accept: int
    epsilon: dict[int, set[int]] = field(default_factory=dict)
    transitions: dict[int, list[tuple[frozenset[int], int]]] = field(default_factory=dict)
    states: int = 0


class _Builder:
    def __init__(self) -> None:
        self.epsilon: dict[int, set[int]] = {}
        self.transitions: dict[int, list[tuple[frozenset[int], int]]] = {}
        self.next_state = 0

    def state(self) -> int:
        result = self.next_state
        self.next_state += 1
        return result

    def eps(self, source: int, target: int) -> None:
        self.epsilon.setdefault(source, set()).add(target)

    def consume(self, source: int, values: frozenset[int], target: int) -> None:
        self.transitions.setdefault(source, []).append((values, target))

    def build(self, node: PatternExpr) -> tuple[int, int]:
        if node.kind == "empty":
            start, end = self.state(), self.state()
            self.eps(start, end)
            return start, end
        if node.kind == "instruction" and node.instruction is not None:
            return self._instruction(node.instruction)
        if node.kind == "concat":
            if not node.children:
                return self.build(PatternExpr("empty"))
            start, end = self.build(node.children[0])
            for child in node.children[1:]:
                child_start, child_end = self.build(child)
                self.eps(end, child_start)
                end = child_end
            return start, end
        if node.kind == "alternation":
            start, end = self.state(), self.state()
            for child in node.children:
                child_start, child_end = self.build(child)
                self.eps(start, child_start)
                self.eps(child_end, end)
            return start, end
        if node.kind == "repeat" and len(node.children) == 1:
            return self._repeat(node.children[0], node.minimum, node.maximum)
        raise UnsupportedConstruct(f"equivalence model does not support {node.kind}")

    def _instruction(self, item: PatternInstruction) -> tuple[int, int]:
        if item.name in {"ANCHOR_START", "ANCHOR_END", "WORD_BOUNDARY",
                         "NON_WORD_BOUNDARY"}:
            raise UnsupportedConstruct(f"assertion {item.name} is context-sensitive")
        if item.name.startswith("REPEAT_ANY"):
            minimum = int.from_bytes(item.operand[:2], "little", signed=False)
            maximum = int.from_bytes(item.operand[2:4], "little", signed=False)
            wildcard = PatternExpr(
                "instruction",
                instruction=PatternInstruction(item.offset, 0xA0, "ANY", b""),
            )
            return self._repeat(wildcard, minimum, maximum)
        values = _instruction_values(item)
        start, end = self.state(), self.state()
        self.consume(start, values, end)
        return start, end

    def _repeat(
        self, child: PatternExpr, minimum: int | None, maximum: int | None
    ) -> tuple[int, int]:
        if minimum is None or minimum < 0:
            raise UnsupportedConstruct("repetition has no valid minimum")
        if maximum is not None and (maximum < minimum or maximum > MAX_EXPANDED_REPEAT):
            raise UnsupportedConstruct("bounded repetition exceeds equivalence limit")
        start, end = self.state(), self.state()
        cursor = start
        for _ in range(minimum):
            child_start, child_end = self.build(child)
            self.eps(cursor, child_start)
            cursor = child_end
        if maximum is None:
            self.eps(cursor, end)
            child_start, child_end = self.build(child)
            self.eps(cursor, child_start)
            self.eps(child_end, cursor)
            return start, end
        self.eps(cursor, end)
        for _ in range(maximum - minimum):
            child_start, child_end = self.build(child)
            self.eps(cursor, child_start)
            cursor = child_end
            self.eps(cursor, end)
        return start, end


def compare_pattern_ir(left: PatternExpr, right: PatternExpr) -> EquivalenceResult:
    """Compare exact semantic structure, then an assertion-free byte language."""
    model = "byte-language; assertions/modifiers/offset observables excluded"
    # Exact structured identity after dropping relocated instruction offsets is a
    # proof without constructing two potentially large automata. Operand bytes and
    # repetition policy remain in the key.
    if _semantic_key(left) == _semantic_key(right):
        return EquivalenceResult(
            "proven_equivalent",
            "exact Pattern IR structure; relocation offsets excluded",
            0,
        )
    try:
        left_nfa = _build_nfa(left)
        right_nfa = _build_nfa(right)
    except UnsupportedConstruct as exc:
        return EquivalenceResult("unsupported", model, 0, reason=str(exc))
    left_start = _closure(left_nfa, frozenset({left_nfa.start}))
    right_start = _closure(right_nfa, frozenset({right_nfa.start}))
    pending = deque([(left_start, right_start, b"")])
    seen: set[tuple[frozenset[int], frozenset[int]]] = set()
    while pending:
        left_states, right_states, witness = pending.popleft()
        key = (left_states, right_states)
        if key in seen:
            continue
        seen.add(key)
        if len(seen) > MAX_EQUIVALENCE_STATES:
            return EquivalenceResult(
                "inconclusive", model, len(seen), reason="product-state limit exceeded"
            )
        if (left_nfa.accept in left_states) != (right_nfa.accept in right_states):
            return EquivalenceResult("counterexample", model, len(seen), witness)
        for value in range(256):
            left_next = _move(left_nfa, left_states, value)
            right_next = _move(right_nfa, right_states, value)
            if not left_next and not right_next:
                continue
            next_key = (left_next, right_next)
            if next_key not in seen:
                pending.append((left_next, right_next, witness + bytes([value])))
    return EquivalenceResult("proven_equivalent", model, len(seen))


def _semantic_key(node: PatternExpr) -> tuple[object, ...]:
    instruction = node.instruction
    return (
        node.kind,
        None
        if instruction is None
        else (instruction.opcode, instruction.name, instruction.operand),
        node.minimum,
        node.maximum,
        node.greedy,
        tuple(_semantic_key(child) for child in node.children),
    )


def pattern_expr_from_dict(value: dict[str, object]) -> PatternExpr:
    instruction_value = value.get("instruction")
    instruction = None
    if isinstance(instruction_value, dict):
        instruction = PatternInstruction(
            offset=int(instruction_value["offset"]),
            opcode=int(instruction_value["opcode"]),
            name=str(instruction_value["name"]),
            operand=bytes.fromhex(str(instruction_value["operand_hex"])),
        )
    children_value = value.get("children", [])
    if not isinstance(children_value, list):
        raise ValueError("pattern IR children must be a list")
    children = tuple(
        pattern_expr_from_dict(item) for item in children_value if isinstance(item, dict)
    )
    provenance_value = value.get("provenance", [])
    provenance = (
        tuple(int(item) for item in provenance_value)
        if isinstance(provenance_value, list)
        else ()
    )
    minimum = value.get("minimum")
    maximum = value.get("maximum")
    return PatternExpr(
        kind=str(value["kind"]),
        children=children,
        instruction=instruction,
        minimum=None if minimum is None else int(str(minimum)),
        maximum=None if maximum is None else int(str(maximum)),
        greedy=bool(value.get("greedy", True)),
        provenance=provenance,
    )


def _build_nfa(node: PatternExpr) -> _NFA:
    builder = _Builder()
    start, accept = builder.build(node)
    return _NFA(start, accept, builder.epsilon, builder.transitions, builder.next_state)


def _closure(nfa: _NFA, states: frozenset[int]) -> frozenset[int]:
    pending = list(states)
    result = set(states)
    while pending:
        state = pending.pop()
        for target in nfa.epsilon.get(state, ()):
            if target not in result:
                result.add(target)
                pending.append(target)
    return frozenset(result)


def _move(nfa: _NFA, states: frozenset[int], value: int) -> frozenset[int]:
    targets = {
        target
        for state in states
        for values, target in nfa.transitions.get(state, ())
        if value in values
    }
    return _closure(nfa, frozenset(targets)) if targets else frozenset()


def _instruction_values(item: PatternInstruction) -> frozenset[int]:
    if item.name == "ANY":
        return _ALL_BYTES
    if item.name == "LITERAL":
        return frozenset({item.operand[0]})
    if item.name == "NOT_LITERAL":
        return _ALL_BYTES - {item.operand[0]}
    if item.name in {"MASKED_LITERAL", "MASKED_NOT_LITERAL"}:
        value, mask = item.operand
        selected = frozenset(byte for byte in range(256) if byte & mask == value & mask)
        return _ALL_BYTES - selected if item.name.startswith("MASKED_NOT") else selected
    if item.name == "CLASS":
        values = frozenset(
            byte
            for byte in range(256)
            if item.operand[1 + byte // 8] & (1 << (byte % 8))
        )
        return _ALL_BYTES - values if item.operand[0] else values
    classes = {
        "WORD_CHAR": frozenset(
            byte for byte in range(128) if chr(byte).isalnum() or byte == ord("_")
        ),
        "SPACE": frozenset(map(ord, " \t\r\n\v\f")),
        "DIGIT": frozenset(range(ord("0"), ord("9") + 1)),
    }
    if item.name in classes:
        return classes[item.name]
    if item.name.startswith("NON_") and item.name[4:] in classes:
        return _ALL_BYTES - classes[item.name[4:]]
    raise UnsupportedConstruct(f"instruction {item.name} has no byte-language model")
