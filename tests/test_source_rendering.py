from yaradec.analysis.expressions import Expr
from yaradec.reconstruction.source import render_expression


def test_large_left_associated_condition_renders_without_recursion() -> None:
    expression = Expr(kind="int", value=0)
    for value in range(1, 2001):
        expression = Expr(
            kind="or",
            args=(expression, Expr(kind="int", value=value)),
        )

    rendered = render_expression(expression, boolean=True)

    assert rendered.startswith("false or true or 2")
    assert rendered.endswith("or 2000")
    assert rendered.count(" or ") == 2000


def test_right_associated_nonassociative_expression_keeps_parentheses() -> None:
    expression = Expr(
        kind="sub",
        args=(
            Expr(kind="int", value=10),
            Expr(
                kind="sub",
                args=(Expr(kind="int", value=4), Expr(kind="int", value=1)),
            ),
        ),
    )

    assert render_expression(expression) == "10 - (4 - 1)"
