"""Check controlled observations without promoting them to artifact equivalence."""

import hashlib
import json
from pathlib import Path

OUT = Path("build/phase23/imports")


def main():
    runtime = json.loads((OUT / "runtime-results.json").read_text())
    counts = []
    for pair in ("order", "duplicate", "placement"):
        for mode in ("passive", "fail_elf", "stateful_pe"):
            rows = [
                r for r in runtime["records"] if r["pair"] == pair and r["callback_mode"] == mode
            ]
            assert len(rows) == 4
            row = {"pair": pair, "mode": mode, "pairs": 4}
            row.update(
                {
                    key: sum(r[key] for r in rows)
                    for key in ("events_equal", "rule_records_equal", "scan_errors_equal")
                }
            )
            if pair == "duplicate":
                assert all(
                    row[k] == 4 for k in ("events_equal", "rule_records_equal", "scan_errors_equal")
                )
            if pair == "order" and mode == "stateful_pe":
                assert row["scan_errors_equal"] == row["rule_records_equal"] == 0
            if mode == "passive":
                assert row["rule_records_equal"] == row["scan_errors_equal"] == 4
            counts.append(row)
    summary = json.loads((OUT / "sequence-summary.json").read_text())
    first = {
        s: [r["module"] for r in summary[s]["first_imports"]] for s in ("original", "candidate")
    }
    assert first["original"] == first["candidate"]
    report = {
        "schema": "yaradec.phase23-import-disposition/v1",
        "mailstrix_disposition": "FINITE_TEST_AGREEMENT_ONLY",
        "whole_artifact_equivalence": "INCONCLUSIVE",
        "candidate_modified": False,
        "actual_first_unique_module_order": first["original"],
        "actual_import_counts": {s: summary[s]["imports"] for s in first},
        "controlled_pair_results": counts,
        "duplicate_import_component": {
            "status": "PROVEN_NONOBSERVABLE_WITHIN_MODEL",
            "source": "pinned 4.5.2 libyara/modules.c yr_modules_load early existing-object return",
            "assumptions": [
                "same scan context and stable objects_table",
                "first load succeeded",
                "callbacks do not mutate/remove module objects",
                "no timeout/resource accounting observable",
            ],
            "projection": ["rule decisions", "string matches", "module values", "module callbacks"],
            "argument": (
                "An existing object returns success before allocation, declarations, "
                "callbacks, or module_load. Removing later identical imports leaves m"
                "odule state and subsequent projected execution unchanged by inductio"
                "n."
            ),
            "excluded": [
                "instruction count",
                "elapsed time",
                "timeout boundaries",
                "allocation failure in first loads",
            ],
        },
        "first_load_hoisting": {
            "status": "UNRESOLVED_FOR_COMPLETE_MAILSTRIX_SEMANTICS",
            "facts": [
                "actual first-occurrence order agrees",
                "candidate loads all seven before its first rule",
                "original first loads are spread across rules",
                "all three console-using original rules follow the seven first loads",
            ],
            "limits": [
                "no universal proof of module purity or absence of all resource failures",
                "stateful callbacks and console placement are observable in controls",
                "Mailstrix original and candidate also differ in namespace/rule enumeration order",
            ],
        },
        "lifecycle": {
            "initialize": (
                "yr_initialize initializes the fixed compiled module table independen"
                "tly of OP_IMPORT order"
            ),
            "load": (
                "lookup cache; create object; IMPORT_MODULE callback; declarations; i"
                "nsert in global object table; module_load; MODULE_IMPORTED callback"
            ),
            "failure": (
                "non-success propagates through OP_IMPORT and stops execution; rule c"
                "allbacks are emitted only after successful execution"
            ),
            "unload": (
                "fixed module-table order removes loaded objects, invokes module_unlo"
                "ad and destroys objects"
            ),
            "resolution": (
                "objects_table uses global module names with NULL namespace; external"
                "s have their own names"
            ),
            "warnings": (
                "probe records callback message numbers; no warning-specific payload "
                "analysis or exhaustion proof"
            ),
        },
        "coverage": {
            "paired_runs": 36,
            "containers": 72,
            "samples": 4,
            "modules": 7,
            "positive_dotnet_fixture": False,
            "mailstrix_native_rerun_in_phase23": False,
        },
        "source_evidence_sha256": hashlib.sha256(
            Path("build/phase23/upstream/4.5.2/hashes.json").read_bytes()
        ).hexdigest(),
        "runtime_evidence_sha256": hashlib.sha256(
            (OUT / "runtime-results.json").read_bytes()
        ).hexdigest(),
        "historical_scope": (
            "Phase22 preserves earlier finite Mailstrix observations; controls he"
            "re do not substitute for a Mailstrix scan or prove whole-artifact eq"
            "uivalence."
        ),
    }
    (OUT / "disposition.json").write_text(json.dumps(report, indent=2) + "\n")
    print(report["mailstrix_disposition"], counts)


if __name__ == "__main__":
    main()
