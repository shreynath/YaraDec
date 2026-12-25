"""Typed-IR rendering is deterministic and does not require a language model."""

from __future__ import annotations

from yaradec.analysis.expressions import expr, expr_from_dict
from yaradec.reconstruction.source import render_expression


def test_expr_dict_round_trip_renders_string_positions() -> None:
    node = expr(
        "and",
        expr(
            "ge",
            expr("count", expr("string", value="$a")),
            expr("int", value=1),
        ),
        expr(
            "eq",
            expr("length", expr("string", value="$a"), expr("int", value=1)),
            expr("int", value=14),
        ),
    )
    restored = expr_from_dict(node.to_dict())
    assert render_expression(restored, boolean=True) == "#a >= 1 and !a == 14"
    assert render_expression(restored, boolean=True) == render_expression(node, boolean=True)
