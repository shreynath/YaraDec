"""Score fixed outputs with semantic and independent compiled-byte gates separated."""

import hashlib
import json
import subprocess
from pathlib import Path

from yaradec.verification.operator_repair import deterministic, score

ROOT = Path("build/phase23/model")


def main():
    completion = json.loads((ROOT / "inference-completion.json").read_text())
    for name, sha in completion["outputs"].items():
        assert hashlib.sha256(Path(name).read_bytes()).hexdigest() == sha
    folder = ROOT / "compiled-proposals"
    folder.mkdir(exist_ok=True)
    scores = {}
    compile_inputs = {}
    originals = {}
    for split in ("validation", "heldout"):
        data = [json.loads(line) for line in (ROOT / (split + ".jsonl")).read_text().splitlines()]
        by_id = {r["id"]: r for r in data}
        scores[split] = {}
        methods = {
            p.stem: [json.loads(s) for s in p.read_text().splitlines()]
            for p in (ROOT / "outputs" / split).glob("*.jsonl")
        }
        methods["deterministic"] = [
            {"id": r["id"], "output": json.dumps(deterministic(r["problem"]))} for r in data
        ]
        for name, outputs in methods.items():
            assert len(outputs) == len(data) and {r["id"] for r in outputs} == set(by_id)
            rows = []
            for output in outputs:
                case = by_id[output["id"]]
                result = score(output["output"], case["problem"])
                result.update(
                    id=case["id"],
                    category=case["category"],
                    expected=case["expected"],
                    constrained_path_valid=output.get("constrained_path_valid"),
                )
                condition = result.get("candidate_condition")
                if condition:
                    key = hashlib.sha256(condition.encode()).hexdigest()
                    compile_inputs[key] = condition
                    result["compile_key"] = key
                    originals[case["id"]] = Path(case["witness_sources"][0]["path"]).with_suffix(
                        ".yarc"
                    )
                rows.append(result)
            scores[split][name] = rows
    for key, condition in compile_inputs.items():
        (folder / (key + ".yar")).write_text("rule R { condition: " + condition + " }\n")
    command = [
        "docker",
        "run",
        "--rm",
        "--network",
        "none",
        "-v",
        f"{folder.resolve()}:/work",
        "yaradec-yara:4.5.8",
        "sh",
        "-c",
        'for p in /work/*.yar; do yarac "$p" "${p%.yar}.yarc" || exit; done',
    ]
    run = subprocess.run(command, capture_output=True, text=True, timeout=120)
    (folder / "compile.log").write_text(run.stdout + run.stderr)
    run.check_returncode()
    summaries = {}
    for split, methods in scores.items():
        summaries[split] = {}
        for name, rows in methods.items():
            for row in rows:
                if "compile_key" in row:
                    candidate = folder / (row["compile_key"] + ".yarc")
                    row["compiler_accepted"] = candidate.exists()
                    row["structural_accepted"] = (
                        candidate.read_bytes() == originals[row["id"]].read_bytes()
                    )
                    row["compiler_verified_repair"] = bool(
                        row["semantic_gate"] and row["structural_accepted"]
                    )
                else:
                    row["compiler_verified_repair"] = False
                row["incorrect_accepted_repair"] = bool(
                    row["compiler_verified_repair"] and row["expected"]["action"] == "abstain"
                )
                row["wrong_operator_proposal"] = bool(
                    row["schema_valid"]
                    and "operator" in row
                    and row["expected"]["action"] == "repair"
                    and row["operator"] != row["expected"]["operator"]
                )
            metrics = (
                "raw_json",
                "schema_valid",
                "constrained_path_valid",
                "type_correct",
                "symbols_preserved",
                "constants_preserved",
                "semantic_gate",
                "compiler_accepted",
                "structural_accepted",
                "correct_abstention",
                "false_abstention",
                "unsupported_guess",
                "wrong_operator_proposal",
                "compiler_verified_repair",
                "incorrect_accepted_repair",
            )
            summaries[split][name] = {
                "cases": len(rows),
                **{k: sum(row.get(k) is True for row in rows) for k in metrics},
                "correct_total": sum(
                    row["correct_abstention"] or row["compiler_verified_repair"] for row in rows
                ),
            }
        baseline = {r["id"] for r in methods["deterministic"] if r["compiler_verified_repair"]}
        for name, rows in methods.items():
            summaries[split][name]["incremental_recovery"] = sum(
                r["compiler_verified_repair"] and r["id"] not in baseline for r in rows
            )
    report = {
        "schema": "yaradec.phase23-model-evaluation/v1",
        "summaries": summaries,
        "records": scores,
        "compiler": "YARA 4.5.8 / 84b0e3cc0e42f8f8e6b84d19c97ec3ac6ff8aee8",
        "structural_gate": (
            "independent direct full compiled-byte equality with hidden controlle"
            "d source witness; semantic gate additionally requires a unique justi"
            "fied repair"
        ),
        "preservation_metric": (
            "immutable symbols/constants by construction for schema-valid proposa"
            "ls, not learned model behavior"
        ),
        "training_decision": (
            "NO_SUCCESSOR_TRAINING: no measured incremental recovery beyond deter"
            "ministic analysis; underdetermined inputs do not supply a uniquely l"
            "earnable answer"
        ),
        "limits": [
            "narrow comparison language",
            "synthetic erased projections",
            "not operational generalization",
            "compiler acceptance alone does not establish uniqueness",
        ],
        "protocol_sha256": hashlib.sha256((ROOT / "protocol.json").read_bytes()).hexdigest(),
    }
    (ROOT / "evaluation.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(summaries, indent=2))


if __name__ == "__main__":
    main()
