"""Source-verified YARA 4.5.8 module function signatures."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class FunctionSignature:
    arguments_format: str
    result_type: str


# libyara/modules/math/math.c at v4.5.8 commit 84b0e3cc. OP_CALL still carries
# the selected format; this registry validates known overloads and adds result
# types without pretending to describe every third-party module.
_REGISTRY: dict[str, tuple[FunctionSignature, ...]] = {
    "math.in_range": (FunctionSignature("fff", "integer"),),
    "math.deviation": (
        FunctionSignature("iif", "float"),
        FunctionSignature("sf", "float"),
    ),
    "math.mean": (
        FunctionSignature("ii", "float"),
        FunctionSignature("s", "float"),
    ),
    "math.serial_correlation": (
        FunctionSignature("ii", "float"),
        FunctionSignature("s", "float"),
    ),
    "math.monte_carlo_pi": (
        FunctionSignature("ii", "float"),
        FunctionSignature("s", "float"),
    ),
    "math.entropy": (
        FunctionSignature("ii", "float"),
        FunctionSignature("s", "float"),
    ),
    "math.min": (FunctionSignature("ii", "integer"),),
    "math.max": (FunctionSignature("ii", "integer"),),
    "math.to_number": (FunctionSignature("b", "integer"),),
    "math.abs": (FunctionSignature("i", "integer"),),
    "math.count": (
        FunctionSignature("iii", "integer"),
        FunctionSignature("i", "integer"),
    ),
    "math.percentage": (
        FunctionSignature("iii", "float"),
        FunctionSignature("i", "float"),
    ),
    "math.mode": (
        FunctionSignature("ii", "integer"),
        FunctionSignature("", "integer"),
    ),
    "math.to_string": (
        FunctionSignature("i", "string"),
        FunctionSignature("ii", "string"),
    ),
}

_ARGUMENT_TYPES = {
    "i": "integer",
    "f": "float",
    "b": "boolean",
    "s": "string",
    "r": "regexp",
}


def signatures_for(function_path: str) -> tuple[FunctionSignature, ...]:
    return _REGISTRY.get(function_path, ())


def argument_types(arguments_format: str) -> list[str]:
    try:
        return [_ARGUMENT_TYPES[value] for value in arguments_format]
    except KeyError as exc:
        raise ValueError(f"unknown module argument format {exc.args[0]!r}") from exc
