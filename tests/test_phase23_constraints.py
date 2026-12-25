"""Decoder language boundaries, independently from any model's predictions."""

import json

import pytest

from yaradec.reconstruction.constrained import OUTPUTS, TokenTrie, constrain, parse_choice


class CharacterTokenizer:
    eos_token_id = 1000

    def encode(self, text, add_special_tokens=False):
        return [ord(c) for c in text]

    def decode(self, tokens):
        return "".join(chr(t) for t in tokens)


def test_all_paths_and_only_paths_reachable():
    tokenizer = CharacterTokenizer()
    trie = constrain(tokenizer, [42])
    leaves = []

    def walk(prefix):
        for token in trie.allowed(prefix):
            path = (*prefix, token)
            if token == 1000:
                assert trie.accepts(path)
                leaves.append(tokenizer.decode(path[:-1]))
            else:
                walk(path)

    walk(())
    assert set(leaves) == set(OUTPUTS)
    assert len(leaves) == 7
    assert not trie.accepts(tokenizer.encode(OUTPUTS[0]))
    with pytest.raises(ValueError):
        trie.allowed([ord("`")])


@pytest.mark.parametrize(
    "paths,eos",
    [
        ([], 0),
        ([[]], 0),
        ([[1, 0]], 0),
        ([[1], [1]], 0),
        ([[True]], 0),
        ([[-1]], 0),
        ([[1] * 257], 0),
        ([[1]], -1),
    ],
)
def test_invalid_constraints_fail_closed(paths, eos):
    with pytest.raises(ValueError):
        TokenTrie(paths, eos=eos, prompt=[3])


@pytest.mark.parametrize(
    "text",
    [
        "```json\n{}\n```",
        '{"action":"abstain","extra":1}',
        '{"action":"abstain","action":"abstain"}',
        '{"action":"repair","operator":"execute"}',
        '{"action":"repair","operator":[]}',
        "[]",
        "null",
        '{"action":"repair"}',
    ],
)
def test_strict_choice_rejects_invalid_paths(text):
    with pytest.raises((ValueError, TypeError)):
        constrain(CharacterTokenizer(), [42], [text])


def test_symbol_and_constant_are_not_generated_fields():
    for text in OUTPUTS:
        obj = parse_choice(text)
        assert set(obj) <= {"action", "operator"}
        assert json.dumps(obj)


def test_prefix_acceptance_requires_eos():
    trie = TokenTrie([[1], [1, 2]], eos=9, prompt=[42])
    assert trie.allowed([1]) == (2, 9)
    assert trie.accepts([1, 9]) and trie.accepts([1, 2, 9])
    assert not trie.accepts([1, 2, 3, 9])
