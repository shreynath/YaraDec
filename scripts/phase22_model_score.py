"""Separate blinded-output scoring and exact controlled compilation; no training."""

import argparse
import hashlib
import json
import re
import subprocess
from collections import Counter
from pathlib import Path

import jsonschema

from yaradec.binary.format import CODE
from yaradec.binary.parser import parse_compiled_file
from yaradec.verification.model_output import OPS, baseline, permitted, validate

OUT = Path("build/phase22/model")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--single-fence-diagnostic", action="store_true")
    args = parser.parse_args()
    dataset = [json.loads(line) for line in (OUT / "heldout.jsonl").read_text().splitlines()]
    excluded = set(
        json.loads((OUT / "split-overlap-audit.json").read_text())["excluded_from_final_scoring"]
    )
    full_ids = {r["id"] for r in dataset}
    dataset = [r for r in dataset if r["id"] not in excluded]
    schema = json.loads(Path("schemas/model-proposal-v1.json").read_text())
    proposals = {}
    for method in ("base", "adapter"):
        rows = [
            json.loads(line) for line in (OUT / f"{method}-outputs.jsonl").read_text().splitlines()
        ]
        proposals[method] = {r["id"]: r["output"] for r in rows}
        assert set(proposals[method]) == full_ids
    for method in ("deterministic", "constrained_schema"):
        proposals[method] = {
            r["id"]: json.dumps(baseline(r["problem"], constrained=method == "constrained_schema"))
            for r in dataset
        }
    records = []
    sources = OUT / "compiler/sources"
    binaries = OUT / "compiler/compiled"
    sources.mkdir(parents=True, exist_ok=True)
    binaries.mkdir(parents=True, exist_ok=True)

    def stage(condition):
        source = "rule diagnostic { condition: " + condition + " }\n"
        digest = hashlib.sha256(source.encode()).hexdigest()
        (sources / (digest + ".yar")).write_text(source)
        return digest

    for method, outputs in proposals.items():
        for item in dataset:
            output = outputs[item["id"]]
            original_output = output
            if args.single_fence_diagnostic:
                match = re.fullmatch(r"```(?:json)?\s*([\s\S]*?)\s*```", output.strip())
                if match:
                    output = match[1]
            result = validate(output, item["problem"])
            try:
                obj = json.loads(output)
                jsonschema.validate(obj, schema)
                schema_valid = True
            except (ValueError, jsonschema.ValidationError):
                schema_valid = False
            assert schema_valid == result["correct_schema"], (method, item["id"], output)
            row = {
                "method": method,
                "id": item["id"],
                "category": item["category"],
                "output": output,
                "original_output": original_output,
                **result,
            }
            if result.get("candidate_condition"):
                row["candidate_source"] = stage(result["candidate_condition"])
                candidates = permitted(item["problem"])
                if len(candidates) == 1:
                    row["expected_source"] = stage(
                        f"filesize {OPS[candidates[0]]} {item['problem']['constant']}"
                    )
            records.append(row)
    command = [
        "docker",
        "run",
        "--rm",
        "--network",
        "none",
        "--memory",
        "1g",
        "--cpus",
        "2",
        "--pids-limit",
        "64",
        "-v",
        f"{(OUT / 'compiler').resolve()}:/work",
        "--entrypoint",
        "sh",
        "yaradec-yara:4.5.8",
        "-c",
        'for source in /work/sources/*.yar; do name=$(basename "$source" .yar); '
        'yarac "$source" "/work/compiled/$name.yarc" >"/work/compiled/$name.log" 2>&1; '
        'echo "$?" >"/work/compiled/$name.status"; done',
    ]
    completed = subprocess.run(command, capture_output=True, text=True, timeout=180)
    assert completed.returncode == 0, completed.stderr
    (OUT / "compiler/command.json").write_text(json.dumps(command, indent=2) + "\n")
    for row in records:
        if "candidate_source" in row:
            name = row["candidate_source"]
            row["compiler_valid"] = (binaries / (name + ".status")).read_text().strip() == "0"
            if row["compiler_valid"] and "expected_source" in row:
                a = parse_compiled_file((binaries / (name + ".yarc")).read_bytes())
                b = parse_compiled_file(
                    (binaries / (row["expected_source"] + ".yarc")).read_bytes()
                )
                row["compiler_structure_equal"] = a.section(CODE).data == b.section(CODE).data
            row["correct_accepted_proposal"] = bool(
                row["semantically_acceptable"]
                and row["compiler_valid"]
                and row["compiler_structure_equal"]
            )
        row["accepted"] = row["correct_accepted_proposal"]
        row["false_acceptance"] = row["accepted"] and row["category"] != "positive"
    metrics = {}
    for method in proposals:
        rows = [r for r in records if r["method"] == method]
        keys = [k for k, v in rows[0].items() if type(v) is bool or v is None]
        metrics[method] = {k: sum(r.get(k) is True for r in rows) for k in keys}
        metrics[method]["examples"] = len(rows)
        metrics[method]["invalid_output_unscorable_as_proposal"] = sum(
            not r["parseable_json"] for r in rows
        )
        metrics[method]["negative_controls"] = sum(r["category"] != "positive" for r in rows)
        metrics[method]["positive_controls"] = sum(r["category"] == "positive" for r in rows)
    validation = [json.loads(line) for line in (OUT / "validation.jsonl").read_text().splitlines()]
    assert not (
        {json.dumps(r["problem"], sort_keys=True) for r in validation}
        & {json.dumps(r["problem"], sort_keys=True) for r in dataset}
    )
    report = {
        "schema": "yaradec.model-diagnostic/v2",
        "posthoc_single_fence_diagnostic": args.single_fence_diagnostic,
        "metrics": metrics,
        "records": records,
        "compiler": {"version": "4.5.8", "commit": "84b0e3cc0e42f8f8e6b84d19c97ec3ac6ff8aee8"},
        "category_counts": dict(Counter(r["category"] for r in dataset)),
        "schema_checked_by": "strict validator and jsonschema Draft 2020-12",
        "split_overlap_after_exclusion": 0,
        "excluded_overlap_ids": sorted(excluded),
        "validation_in_final_score": False,
        "validator_sha256": hashlib.sha256(
            Path("src/yaradec/verification/model_output.py").read_bytes()
        ).hexdigest(),
        "protocol_note": (
            "After dataset freeze, before scoring, added fail-closed guard for "
            "non-string operators; no prompt, target, model or generation change."
        ),
        "limitations": [
            "supplied-constraint diagnostic, not new missing-information recovery",
            "semantic acceptance confined to integer comparison identity",
            "reason text factuality unscored",
            "constrained baseline is deterministic enumeration, not constrained model generation",
        ],
    }
    (
        OUT
        / ("single-fence-diagnostic.json" if args.single_fence_diagnostic else "evaluation.json")
    ).write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(metrics, indent=2))


if __name__ == "__main__":
    main()
