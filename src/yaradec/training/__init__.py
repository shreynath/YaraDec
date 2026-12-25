"""Synthetic corpus generation and training-data preparation."""

from yaradec.training.dataset import enrich_dataset, quality_report
from yaradec.training.generator import SyntheticExample, generate_examples, write_generation

__all__ = [
    "SyntheticExample",
    "enrich_dataset",
    "generate_examples",
    "quality_report",
    "write_generation",
]
