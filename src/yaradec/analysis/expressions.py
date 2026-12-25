"""Typed intermediate expressions recovered from condition bytecode."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Expr:
    kind: str
    value: object = None
    args: tuple[Expr, ...] = ()
    origin: int | None = None

    def to_dict(self) -> dict[str, object]:
        value: object
        if isinstance(self.value, bytes):
            value = self.value.hex()
        else:
            value = self.value
        return {
            "kind": self.kind,
            "value": value,
            "origin": self.origin,
            "args": [arg.to_dict() for arg in self.args],
        }


def expr(kind: str, *args: Expr, value: object = None, origin: int | None = None) -> Expr:
    return Expr(kind=kind, value=value, args=args, origin=origin)


def expr_from_dict(payload: dict[str, object]) -> Expr:
    """Rebuild a typed expression from the JSON form stored in model prompts.

    Bytes are stored as hex by ``Expr.to_dict``. Only kinds that carry raw
    bytes are decoded; other values stay as JSON produced them.
    """
    kind = payload.get("kind")
    if not isinstance(kind, str):
        raise ValueError("expression kind is missing")
    raw_args = payload.get("args", [])
    if not isinstance(raw_args, list):
        raise ValueError("expression args are not a list")
    args = tuple(expr_from_dict(item) for item in raw_args if isinstance(item, dict))
    if len(args) != len(raw_args):
        raise ValueError("expression args must be objects")
    origin = payload.get("origin")
    if origin is not None and not isinstance(origin, int):
        raise ValueError("expression origin is not an integer")
    value = payload.get("value")
    if kind in {"bytes", "literal_bytes"} and isinstance(value, str):
        value = bytes.fromhex(value)
    return Expr(kind=kind, value=value, args=args, origin=origin)
