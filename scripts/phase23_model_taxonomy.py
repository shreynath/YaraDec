"""Descriptive failure taxonomy; keeps raw and post-hoc intent separate."""

import json
from collections import Counter
from pathlib import Path

ROOT = Path("build/phase23/model")


def classify(text):
    result = {
        "markdown_fence": text.strip().startswith("```"),
        "invalid_json": False,
        "incomplete_json": False,
        "repeated_text": text.count('"value"') > 8,
        "missing_schema_fields": False,
        "extra_schema_fields": False,
        "wrong_node_types": False,
        "invalid_operator": False,
        "action": None,
    }
    try:
        obj = json.loads(text)
    except ValueError:
        result["invalid_json"] = True
        result["incomplete_json"] = text.lstrip().startswith("{") and not text.rstrip().endswith(
            "}"
        )
        return result
    if not isinstance(obj, dict):
        result["wrong_node_types"] = True
        return result
    result["action"] = obj.get("action")
    expected = {"action"} if obj.get("action") == "abstain" else {"action", "operator"}
    result["missing_schema_fields"] = not expected <= set(obj)
    result["extra_schema_fields"] = bool(set(obj) - expected)
    if obj.get("action") == "repair":
        result["invalid_operator"] = obj.get("operator") not in ("eq", "ne", "lt", "le", "gt", "ge")
    return result


def main():
    report = {}
    for name, path in [
        ("phase22-base", Path("build/phase22/model/base-outputs.jsonl")),
        ("phase22-adapter", Path("build/phase22/model/adapter-outputs.jsonl")),
        ("phase23-base", ROOT / "outputs/heldout/base-raw.jsonl"),
        ("phase23-adapter", ROOT / "outputs/heldout/adapter-raw.jsonl"),
    ]:
        rows = [json.loads(s) for s in path.read_text().splitlines()]
        classified = [{"id": r["id"], **classify(r["output"])} for r in rows]
        report[name] = {
            "emitted_records": len(rows),
            "counts": {
                k: sum(r.get(k) is True for r in classified)
                for k in classified[0]
                if k not in ("id", "action")
            },
            "actions": dict(Counter(str(r["action"]) for r in classified)),
            "records": classified,
            "schema_taxonomy_scope": (
                "Phase23 narrow choice fields; Phase22 historical full AST schema met"
                "rics remain unchanged"
            ),
        }
    cases = {r["id"]: r for r in map(json.loads, (ROOT / "heldout.jsonl").read_text().splitlines())}
    intent = {}
    for name in ("base", "adapter"):
        rows = [
            json.loads(s)
            for s in (ROOT / f"outputs/heldout/{name}-raw.jsonl").read_text().splitlines()
        ]
        count = Counter()
        for r in rows:
            try:
                obj = json.loads(r["output"])
            except ValueError:
                continue
            if isinstance(obj, dict) and obj.get("action") == "abstain":
                count[
                    "correct_abstention_intent"
                    if cases[r["id"]]["expected"]["action"] == "abstain"
                    else "false_abstention_intent"
                ] += 1
        intent[name] = dict(count)
    ablations = [
        json.loads(s) for s in (ROOT / "diagnostic-ablation.jsonl").read_text().splitlines()
    ]
    report["validation_ablations"] = [
        {
            k: r[k]
            for k in (
                "method",
                "case",
                "limit",
                "chat_template",
                "raw_json",
                "finish_reason",
                "tokens",
            )
        }
        for r in ablations
    ]
    report["posthoc_intent_only"] = intent
    report["causal_limits"] = [
        (
            "Changing token limit does not fix Phase22-format adapter repetition "
            "in these two controls."
        ),
        "Training-format validation succeeds with chat template; no-chat does not in this control.",
        "All 2100 training records fit 512 tokens; tokenizer output strings round-trip.",
        "Training uses action/value or action/reason, not Phase22 action/node schema.",
        (
            "Evidence supports format sensitivity and repetition, not an isolated"
            " causal proof of overfitting or capacity limits."
        ),
        "Posthoc intent ignores disallowed fields and is not raw compliance or gate acceptance.",
        (
            "Missing symbols/constants and invalid node semantics are assessed se"
            "parately by acceptance gates; no output value generation is allowed "
            "in Phase23."
        ),
    ]
    (ROOT / "failure-taxonomy.json").write_text(json.dumps(report, indent=2) + "\n")
    print(intent)


if __name__ == "__main__":
    main()
