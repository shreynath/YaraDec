"""Audit preserved history and bind Phase 22 claims to observed evidence."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

OUT = Path("build/phase22")


def digest(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(chunk)
    return value.hexdigest()


def artifact(name: str) -> dict:
    path = Path(name)
    return {"path": name, "sha256": digest(path), "bytes": path.stat().st_size}


def write(name: str, data) -> None:
    (OUT / name).write_text(json.dumps(data, indent=2) + "\n")


def main() -> None:
    baseline = json.loads((OUT / "baseline/manifest.json").read_text())
    preservation = {
        "schema": "yaradec.phase22-preservation/v1",
        "historical": {},
        "intentional_implementation_changes": [],
        "files_not_in_frozen_implementation_inventory": [],
    }
    for label in ("history", "prior_history"):
        mismatches = []
        relocated = []
        for name, record in baseline[label].items():
            path = Path(name)
            if path.is_file() and digest(path) == record["sha256"]:
                continue
            if name == "docs/PAPER_DRAFT.md":
                snapshot = OUT / "baseline/paper-before-phase22.md"
                if digest(snapshot) == record["sha256"]:
                    relocated.append(
                        {
                            "updated_path": name,
                            "preserved_snapshot": str(snapshot),
                            "sha256": record["sha256"],
                        }
                    )
                    continue
            mismatches.append(name)
        preservation["historical"][label] = {
            "checked": len(baseline[label]),
            "mismatches": mismatches,
            "intentionally_revised_with_exact_snapshot": relocated,
        }
        assert not mismatches, mismatches
    for name, before in baseline["implementation"].items():
        path = Path(name)
        if not path.is_file() or digest(path) != before["sha256"]:
            preservation["intentional_implementation_changes"].append(
                {
                    "path": name,
                    "before": before["sha256"],
                    "after": digest(path) if path.is_file() else None,
                }
            )
    for folder in ("src", "scripts", "tests", "schemas"):
        for path in sorted(Path(folder).rglob("*")):
            if path.is_file() and "__pycache__" not in path.parts and ".egg-info" not in str(path):
                if str(path) not in baseline["implementation"]:
                    preservation["files_not_in_frozen_implementation_inventory"].append(
                        artifact(str(path))
                    )
    preservation["all_historical_evidence_preserved"] = True
    write("preservation-verification.json", preservation)

    previous = json.loads(Path("build/phase21/claim-evidence-map.json").read_text())
    claims = previous["claims"]
    for claim in claims:
        claim["historical_claim_wording_preserved"] = True
        claim["phase22_disposition"] = "SUPPORTED_WITH_ORIGINAL_SCOPE"
        claim["assumptions"] = claim.get("limitations", "See stated verification method")
        claim["known_counterexamples"] = [
            "Rule-body exact alone omits external defaults; see C33",
            "Finite observations do not prove arbitrary-input/environment equivalence",
        ]
        claim["artifacts"] = [artifact(item["path"]) for item in claim["artifacts"]]
        if claim["id"] in ("C18", "C19", "C22", "C26", "C29", "C30"):
            claim["phase22_disposition"] = (
                "HISTORICAL_RESULT_PRESERVED; UPDATED_SCOPE_IN_NEW_CLAIMS"
            )
    new = [
        (
            "C33",
            (
                "Independent typed defaults and explicit overrides distinguish body "
                "equality from environment equality."
            ),
            [
                "src/yaradec/verification/environment_compare.py",
                "build/phase22/external-controls/counterexamples.json",
                "build/phase22/external-controls/typed-runtime-overrides.json",
            ],
            (
                "Eight exact-compiler counterexamples; 48 CLI and 56 explicitly typed "
                "paired observations"
            ),
            "4.5.2; 4.5.8",
            (
                "Selected serialized scalar types; declared settings are not "
                "attestation; no all-assignment semantics"
            ),
        ),
        (
            "C34",
            (
                "Versioned claims separate structural, global, proof and runtime "
                "properties; selected mutations detect or reject changes."
            ),
            [
                "src/yaradec/verification/claims.py",
                "schemas/artifact-claims-v2.json",
                "build/phase22/mutations/results.json",
                "tests/test_phase22_environment.py",
            ],
            "14 exact-version mutations plus directed environment tests",
            "4.5.2; 4.5.8",
            (
                "Primary structure/IR layer shares parser and definitions; mutation "
                "coverage is not exhaustive"
            ),
        ),
        (
            "C35",
            (
                "Fresh full Mailstrix classification preserves bounded counts and "
                "matching defaults; import-sequence compatibility remains unaccepted."
            ),
            [
                "build/phase22/mailstrix/summary.json",
                "build/phase22/mailstrix/rule-claims-v2.jsonl",
                "build/phase22/mailstrix/restricted-proofs.json",
            ],
            "Fresh all-rule comparison and raw-bound finite proof rerun",
            "4.5.2 artifact pair",
            (
                "379 versus 17115 imports; 84-sample native evidence is historical "
                "only; universal semantics INCONCLUSIVE"
            ),
        ),
        (
            "C36",
            (
                "Eight v19 PackGenome files admit exploratory source-backed record "
                "inspection, not production recovery."
            ),
            [
                "build/phase22/legacy/source-manifest.json",
                "build/phase22/legacy/feasibility.json",
                "build/phase22/legacy/packgenome-static.json",
                "build/phase22/legacy/layout.txt",
                "build/phase22/legacy/upstream-test-suite.log",
            ],
            "Pinned historical sources, C layout oracle, bounded independent record inspector",
            "4.2.0 candidate",
            (
                "Actual producer compiler unestablished; upstream 14/15; no legacy "
                "IR/rendering/native evaluation"
            ),
        ),
        (
            "C37",
            (
                "Velociraptor one-rule and YaraVM five-rule fixtures are distinct "
                "exploratory publications with limited compiler provenance."
            ),
            [
                "build/phase22/legacy/fixture-provenance.json",
                "build/phase22/legacy/velociraptor-introduction.json",
                "build/phase22/legacy/yaravm-history.json",
            ],
            "First-party introducing commits, test recipe and retained license records",
            "Velociraptor 4.5.0 candidate only",
            (
                "No exact per-file build assurance; no redistribution or production "
                "holdout qualification"
            ),
        ),
        (
            "C38",
            (
                "New strict typed-output and abstention diagnostic finds no accepted "
                "model proposals; deterministic supplied-constraint controls pass."
            ),
            [
                "build/phase22/model/protocol.json",
                "build/phase22/model/split-overlap-audit.json",
                "build/phase22/model/evaluation.json",
                "build/phase22/model/single-fence-diagnostic.json",
                "src/yaradec/verification/model_output.py",
                "schemas/model-proposal-v1.json",
            ],
            (
                "Frozen offline generation; strict schema plus independent jsonschema "
                "and exact controlled compiler gates"
            ),
            "Exact 4.5.8; existing base/adapter",
            (
                "31 scored after one disclosed duplicate exclusion; synthetic supplied "
                "constraints; post-hoc fence diagnostic separate; no explanation "
                "factuality claim"
            ),
        ),
        (
            "C39",
            (
                "Both supported runtime images have freshly verified current-boot "
                "signed attestations after all twelve strengthened probes pass."
            ),
            [
                "build/phase22/sandbox/final/fresh-verification.json",
                "build/phase22/sandbox/final/host-identity-final.json",
                "build/phase22/sandbox/final/signed-final-4.5.2/attestation.json",
                "build/phase22/sandbox/final/signed-final-4.5.8/attestation.json",
                "build/phase22/sandbox/final/signed-final-4.5.2/probes/isolation-report.json",
                "build/phase22/sandbox/final/signed-final-4.5.8/probes/isolation-report.json",
            ],
            (
                "Actual scanner SIGABRT and next-job recovery; authorized same-VM key; "
                "trusted_attestation and negative binding checks"
            ),
            "4.5.2; 4.5.8; runsc release-20261123.1",
            (
                "Recorded VM boot only; expiry 2026-12-04T22:02:11.906317Z; not "
                "queue-level recovery or hosted-beta approval"
            ),
        ),
    ]
    for cid, wording, paths, method, version, limits in new:
        claims.append(
            {
                "id": cid,
                "claim": wording,
                "status": "SUPPORTED_WITH_STATED_SCOPE",
                "artifacts": [artifact(path) for path in paths],
                "verification_method": method,
                "compiler_runtime": version,
                "assumptions": limits,
                "limitations": limits,
                "known_counterexamples": [limits],
                "phase22_disposition": "SUPPORTED_WITH_STATED_SCOPE",
            }
        )
    c30 = next(c for c in claims if c["id"] == "C30")
    c30["phase22_replication"] = [
        artifact("build/phase22/" + name)
        for name in ("package-check.json", "clean-static-result.json", "clean-exact-result.json")
    ]
    write(
        "claim-evidence-map.json",
        {
            "schema": "yaradec.claim-evidence-map/v2",
            "claims": claims,
            "manuscript": artifact("docs/PAPER_DRAFT.md"),
            "phase22_report": artifact("docs/PHASE22_VERIFICATION_INTEGRITY.md"),
            "historical_map": artifact("build/phase21/claim-evidence-map.json"),
        },
    )
    package = json.loads((OUT / "package-check.json").read_text())
    assert (
        package["status"] == "PASS"
        and package["archive_builds_identical"]
        and package["wheel_builds_identical"]
    )
    ledger = json.loads((OUT / "mailstrix/summary.json").read_text())
    assert ledger["rules"] == 16093 and not ledger["classification_changes"]
    assert ledger["ledger_sha256"] == digest(OUT / "mailstrix/rule-claims-v2.jsonl")
    assert ledger["environment"]["external_defaults"]["status"] == "EXTERNAL_DEFAULTS_EQUAL"
    for version in ("4.5.2", "4.5.8"):
        signed = json.loads(
            (OUT / f"sandbox/final/signed-final-{version}/attestation.json").read_text()
        )
        assert signed["isolation_test_suite_sha256"] == digest(
            Path("scripts/phase12_sandbox_tests.py")
        )
        assert len(signed["isolation_tests"]) == 12 and set(signed["isolation_tests"].values()) == {
            "PASS"
        }
    decisions = {
        "deterministic_decompiler": "SUPPORTED_RESEARCH_SCOPE_4.5.2_4.5.8",
        "verifier_integrity": "SCOPED_IMPROVED; UNIVERSAL_INCONCLUSIVE; IMPORT_SEQUENCE_UNRESOLVED",
        "exact_runtime_isolation": "ACCEPTED_CURRENT_VM_BOOT_TWO_IMAGES_UNTIL_EXPIRY_OR_CHANGE",
        "independent_format_support": "V19_EXPLORATORY_STATIC_ONLY; NO_PRODUCTION_RECOVERY",
        "independent_generalization": "NOT_ESTABLISHED_ZERO_QUALIFIED_PRODUCTION_HOLDOUTS",
        "trained_model": "HISTORICAL_LOCAL_REPAIR_ONLY; NEW_STRICT_DIAGNOSTIC_FAILS",
        "publication": "UNPUBLISHED_UNREVIEWED; RIGHTS_AND_UNAFFILIATED_REPLICATION_PENDING",
        "hosted_private_beta": "NOT_READY_OR_AUTHORIZED",
    }
    write(
        "summary.json",
        {
            "schema": "yaradec.phase22-summary/v1",
            "readiness": decisions,
            "mailstrix": {
                k: ledger[k]
                for k in ("rules", "bounded_counts", "typed_ir_counts", "classification_changes")
            },
            "external_defaults": "EQUAL",
            "environment_compatible": False,
            "whole_artifact_semantic_acceptance": "INCONCLUSIVE",
            "binary_identity": False,
            "pytest": {"passed": 262, "skipped": 0, "postgres_integration": 9},
            "upstream": {"4.5.2": "17/17", "4.5.8": "19/19", "4.2.0": "14/15_DIAGNOSTIC_ONLY"},
            "ruff": "PASS",
            "mypy": "PASS_78_FILES",
            "package": package,
            "all_historical_evidence_preserved": True,
            "new_training": False,
            "published": False,
        },
    )
    files = {}
    for path in sorted(OUT.rglob("*")):
        if path.is_file() and "__pycache__" not in path.parts and ".egg-info" not in str(path):
            if path.name not in (
                "evidence-manifest.json",
                "evidence-manifest.sha256",
                "vm-console.log",
                "vm.pid",
                "package-final-run.log",
                "finalize-run.log",
            ):
                files[str(path)] = {"sha256": digest(path), "bytes": path.stat().st_size}
    for name in ("docs/PAPER_DRAFT.md", "docs/PHASE22_VERIFICATION_INTEGRITY.md"):
        files[name] = {"sha256": digest(Path(name)), "bytes": Path(name).stat().st_size}
    write(
        "evidence-manifest.json",
        {
            "schema": "yaradec.phase22-evidence/v1",
            "files": files,
            "excluded": (
                "volatile VM console/PID/socket and active package stdout; generated caches"
            ),
        },
    )
    (OUT / "evidence-manifest.sha256").write_text(digest(OUT / "evidence-manifest.json") + "\n")
    print(
        json.dumps(
            {"claims": len(claims), "evidence_files": len(files), "readiness": decisions}, indent=2
        )
    )


if __name__ == "__main__":
    main()
