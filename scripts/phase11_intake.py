"""Validate, evaluate, or reveal a Phase 11 authorized artifact intake."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from yaradec.intake import evaluate_manifest, reveal_ground_truth


def main() -> None:
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    evaluate = commands.add_parser("evaluate")
    evaluate.add_argument("manifest", type=Path)
    evaluate.add_argument("--output", type=Path, required=True)
    reveal = commands.add_parser("reveal")
    reveal.add_argument("evaluation", type=Path)
    reveal.add_argument("ground_truth", type=Path)
    reveal.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "evaluate":
        report = evaluate_manifest(args.manifest, args.output)
    else:
        report = reveal_ground_truth(args.evaluation, args.ground_truth, args.output)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
