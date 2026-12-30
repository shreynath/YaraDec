from __future__ import annotations

import json
from pathlib import Path

import pytest

pytest.importorskip("mlx.core")

import mlx.core as mx
import mlx.nn as nn
import numpy as np
from mlx.utils import tree_flatten
from scripts.train_scratch_raw_to_yara import grow_from_checkpoint

from yaradec.scratch_model import RawYaraTransformer


def test_added_layers_preserve_logits_and_receive_gradients(tmp_path: Path) -> None:
    config = dict(
        dimensions=16,
        heads=2,
        encoder_layers=1,
        decoder_layers=1,
        mlp_dimensions=32,
        dropout=0,
        convolution_kernel=1,
        convolution_stride=1,
        convolution_padding=0,
    )
    parent = RawYaraTransformer(config)
    parent.eval()
    parent.save_weights(str(tmp_path / "model.safetensors"))
    (tmp_path / "state.json").write_text(json.dumps({"epoch": 32}))
    child = RawYaraTransformer({**config, "encoder_layers": 2, "decoder_layers": 2})
    report = grow_from_checkpoint(tmp_path, child)
    child.eval()
    source, lengths = mx.array([[12, 31, 42, 258]]), mx.array([4])
    target, target_lengths = mx.array([[257, 132, 40]]), mx.array([3])
    before = parent(source, lengths, target, target_lengths)
    after = child(source, lengths, target, target_lengths)
    assert np.array_equal(np.array(before), np.array(after))
    assert report["new_parameters"] > 0
    assert report["identity_initialized_tensors"] == 7
    _, gradients = nn.value_and_grad(
        child, lambda model: mx.mean(model(source, lengths, target, target_lengths) ** 2)
    )(child)
    added_gradients = [
        value
        for name, value in tree_flatten(gradients)
        if name.startswith(("encoder.layers.1.", "decoder.layers.1."))
    ]
    assert any(float(mx.max(mx.abs(value))) > 0 for value in added_gradients)
    child.encoder.layers[-1].norm_first = False
    with pytest.raises(ValueError, match="pre-normalized"):
        grow_from_checkpoint(tmp_path, child)
    mx.clear_cache()
