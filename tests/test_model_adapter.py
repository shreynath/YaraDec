"""Local-model adapter tests use a fake HTTP response; no model is required."""

from __future__ import annotations

import io
import json

import pytest

from yaradec.reconstruction.model_adapter import (
    ModelError,
    _generate,
    _validate_condition,
    propose_condition,
)


class _FakeResponse:
    def __init__(self, payload: bytes) -> None:
        self.payload = io.BytesIO(payload)

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, *_args: object) -> None:
        return None

    def read(self, amount: int) -> bytes:
        return self.payload.read(amount)


def test_structured_local_response(monkeypatch: pytest.MonkeyPatch) -> None:
    envelope = {
        "response": json.dumps({"condition": "filesize < 64", "reason": "already clear"}),
        "prompt_eval_count": 100,
        "eval_count": 10,
        "total_duration": 123,
    }

    def fake_urlopen(request: object, timeout: int) -> _FakeResponse:
        assert "127.0.0.1:11434" in request.full_url  # type: ignore[attr-defined]
        assert timeout == 120
        return _FakeResponse(json.dumps(envelope).encode())

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    response = _generate(
        "local-test",
        rule_name="A",
        expression={"kind": "lt"},
        deterministic="filesize < 64",
    )
    assert response.condition == "filesize < 64"
    assert response.prompt_eval_count == 100


@pytest.mark.parametrize("condition", ["", "true\nrule Injected", "true { false }"])
def test_condition_boundary_rejects_injection(condition: str) -> None:
    with pytest.raises(ModelError):
        _validate_condition(condition)


def test_schema_constrained_proposal_preserves_string_sigils(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    envelope = {
        "response": json.dumps(
            {
                "condition": "#a >= 1 and @a < 64 and !a == 4",
                "reason": "preserved",
            }
        ),
        "prompt_eval_count": 10,
        "eval_count": 5,
        "total_duration": 20,
    }

    def fake_urlopen(request: object, timeout: int) -> _FakeResponse:
        payload = json.loads(request.data)  # type: ignore[attr-defined]
        assert "Preserve #, @, !, $" in payload["prompt"]
        assert payload["format"]["required"] == ["condition", "reason"]
        assert timeout == 120
        return _FakeResponse(json.dumps(envelope).encode())

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    proposal = propose_condition(
        model="local-test",
        rule_name="A",
        mode="hybrid",
        symbols=["$a"],
        instructions=[],
        ir={"kind": "and"},
        deterministic="#a >= 1 and @a < 64 and !a == 4",
    )
    assert proposal.condition == "#a >= 1 and @a < 64 and !a == 4"
