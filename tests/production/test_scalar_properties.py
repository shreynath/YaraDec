# ruff: noqa: E402
from __future__ import annotations

import io

import pytest

hypothesis = pytest.importorskip("hypothesis")
yara = pytest.importorskip("yara")
from hypothesis import given, settings
from hypothesis import strategies as st

from yaradec.verification.independent_scalar import evaluate


@given(
    a=st.integers(-30, 30), b=st.integers(-20, 20), c=st.integers(-100, 100), n=st.integers(0, 80)
)
@settings(max_examples=100, deadline=None, derandomize=True)
def test_scalar_properties_with_shrinking(a: int, b: int, c: int, n: int) -> None:
    # Only self-generated trusted source is compiled/scanned on the host.
    # This fast property test is 4.5.4; the separate exact native suite is 4.5.8.
    source = (
        f"rule check {{ condition: ((filesize + {a}) * {b} > {c}) or defined (1 \\ filesize) }}"
    )
    rules = yara.compile(source=source)
    stream = io.BytesIO()
    rules.save(file=stream)
    assert evaluate(stream.getvalue(), n) == {0: bool(rules.match(data=b"x" * n))}
