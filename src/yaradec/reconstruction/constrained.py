"""Finite-language token masking for optional MLX generation.

The model chooses among six operator proposals and abstention. This enforces
syntax during sampling; it never selects the correct semantic answer for the
model. Symbols/constants remain in immutable caller input, outside generated
text. A separate evidence/compiler gate is mandatory.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from typing import Any

OPERATORS = ("eq", "ne", "lt", "le", "gt", "ge")
OUTPUTS = ('{"action":"abstain"}',) + tuple(
    '{"action":"repair","operator":"' + op + '"}' for op in OPERATORS
)


def parse_choice(text: str) -> dict[str, str]:
    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result

    obj = json.loads(text, object_pairs_hook=unique)
    if obj == {"action": "abstain"}:
        return obj
    if (
        isinstance(obj, dict)
        and set(obj) == {"action", "operator"}
        and obj["action"] == "repair"
        and obj["operator"] in OPERATORS
    ):
        return obj
    raise ValueError("proposal outside closed repair/abstention schema")


class TokenTrie:
    """Bounded finite token language with explicit EOS and prompt binding."""

    def __init__(self, paths: Sequence[Sequence[int]], *, eos: int, prompt: Sequence[int]) -> None:
        if type(eos) is not int or eos < 0 or not paths or len(paths) > 64:
            raise ValueError("invalid EOS or constraint count")
        self.eos = eos
        self.prompt = tuple(prompt)
        if not self.prompt or any(type(x) is not int or x < 0 for x in self.prompt):
            raise ValueError("invalid prompt tokens")
        normalized = [tuple(path) for path in paths]
        if len(set(normalized)) != len(normalized):
            raise ValueError("duplicate constraint tokenization")
        self.edges: dict[tuple[int, ...], set[int]] = {}
        self.terminal: set[tuple[int, ...]] = set()
        for path in normalized:
            if (
                not path
                or len(path) > 256
                or any(type(x) is not int or x < 0 or x == eos for x in path)
            ):
                raise ValueError("empty, unbounded, or invalid token path")
            for index, token in enumerate((*path, eos)):
                self.edges.setdefault(path[:index], set()).add(token)
            self.terminal.add((*path, eos))
        self.steps = 0
        self._masks: dict[tuple[int, tuple[int, ...]], Any] = {}

    def allowed(self, prefix: Sequence[int]) -> tuple[int, ...]:
        # MLX 0.32 precomputes one step past EOS before the stream stops.
        # Only EOS is legal in that terminal look-ahead state.
        if tuple(prefix) in self.terminal:
            return (self.eos,)
        options = self.edges.get(tuple(prefix))
        if not options:
            raise ValueError("generated prefix has no legal continuation")
        return tuple(sorted(options))

    def accepts(self, tokens: Sequence[int]) -> bool:
        return tuple(tokens) in self.terminal

    def __call__(self, tokens: Any, logits: Any) -> Any:
        import mlx.core as mx  # type: ignore[import-not-found]

        sequence = tuple(tokens.tolist())
        if sequence[: len(self.prompt)] != self.prompt:
            raise ValueError("constraint prompt/cache binding mismatch")
        allowed = self.allowed(sequence[len(self.prompt) :])
        size = logits.shape[-1]
        if max(allowed) >= size:
            raise ValueError("constraint token outside model vocabulary")
        key = (size, allowed)
        mask = self._masks.get(key)
        if mask is None:
            positions = mx.arange(size)
            mask = positions == allowed[0]
            for token in allowed[1:]:
                mask = mx.logical_or(mask, positions == token)
            self._masks[key] = mask
        self.steps += 1
        return mx.where(mask, logits, -float("inf"))


def constrain(tokenizer: Any, prompt: Sequence[int], outputs: Sequence[str] = OUTPUTS) -> TokenTrie:
    if not outputs:
        raise ValueError("no output constraints")
    for output in outputs:
        parse_choice(output)
    paths = [tokenizer.encode(output, add_special_tokens=False) for output in outputs]
    if any(tokenizer.decode(path) != output for path, output in zip(paths, outputs)):
        raise ValueError("tokenizer does not round-trip constrained output")
    return TokenTrie(paths, eos=tokenizer.eos_token_id, prompt=prompt)
