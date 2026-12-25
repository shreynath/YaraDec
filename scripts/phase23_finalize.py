"""Finalize Phase23 claims without rewriting earlier evidence or forming hash cycles."""

import argparse
import copy
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "build/phase23"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def artifact(name):
    path = ROOT / name
    return {"path": name, "sha256": digest(path), "bytes": path.stat().st_size}


def write(name, obj):
    (OUT / name).write_text(json.dumps(obj, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--prepackage", action="store_true")
    args = parser.parse_args()
    baseline = json.loads((OUT / "baseline/manifest.json").read_text())
    preserved = []
    for name, expected in baseline["history"].items():
        actual = ROOT / name
        if name == "docs/PAPER_DRAFT.md":
            actual = OUT / "baseline/paper-before-phase23.md"
        assert digest(actual) == expected["sha256"], name
        preserved.append(
            {
                "original_path": name,
                "preserved_path": str(actual.relative_to(ROOT)),
                "sha256": expected["sha256"],
            }
        )
    assert digest(OUT / "baseline/source-only.tar.gz") == baseline["source_archive"]["sha256"]
    old = json.loads((ROOT / "build/phase22/claim-evidence-map.json").read_text())
    claims = copy.deepcopy(old["claims"])
    for claim in claims:
        claim["phase23_disposition"] = "HISTORICAL_SCOPE_PRESERVED; current extensions are C40-C52"
        for entry in claim["artifacts"]:
            path = ROOT / entry["path"]
            if digest(path) != entry["sha256"]:
                original = entry["path"]
                snapshot = OUT / "baseline/source-snapshot" / original
                assert snapshot.exists() and digest(snapshot) == entry["sha256"], original
                entry["historical_working_path"] = original
                entry["path"] = str(snapshot.relative_to(ROOT))
    weights = json.loads((OUT / "model/diagnostic-identity.json").read_text())["weights"]
    for name, expected in weights.items():
        assert digest(ROOT / name) == expected, name
    mailstrix = {
        (
            "build/phase16/public-artifacts/objects/sha256/f4/"
            "f4a8624adcff972e6695672196d3c58c78595527685ea22e5a27402234522700"
        ): ("f4a8624adcff972e6695672196d3c58c78595527685ea22e5a27402234522700"),
        "build/phase19_2/recompiled.yarc": (
            "0f78d53c5407ac50b4e9dbac29f9bc3014f2bc60204eaebe565f9d4fd857622e"
        ),
        "build/phase19_2/source-bundle/manifest.json": (
            "12e0d786ab86ec58e03fa013383443e437cc41980a765bf2ca8883f534e2f812"
        ),
    }
    for name, expected in mailstrix.items():
        assert digest(ROOT / name) == expected, name
    write(
        "preservation.json",
        {
            "schema": "yaradec.phase23-preservation/v1",
            "historical_entries": len(preserved),
            "all_hashes_match": True,
            "records": preserved,
            "prior_manuscript_preserved": True,
            "source_archive_verified": True,
            "mailstrix_candidate_and_source_unchanged": True,
            "mailstrix_verified_hashes": mailstrix,
            "model_weights_unchanged": json.loads(
                (OUT / "model/diagnostic-identity.json").read_text()
            )["weights"],
        },
    )
    definitions = [
        (
            "C40",
            (
                "Mailstrix imports have identical first-occurrence order but "
                "changed multiplicity/placement; duplicate imports have a res"
                "tricted idempotence argument, while complete artifact equiva"
                "lence remains inconclusive."
            ),
            [
                "imports/disposition.json",
                "imports/runtime-results.json",
                "imports/compilation-order.json",
            ],
            "Exact 4.5.2 source trace and 36 paired accepted-runtime controls",
            "4.5.2",
            (
                "Stable object model excludes resource/time observables; no Phase23 M"
                "ailstrix native rerun."
            ),
            "Stateful callback and console-placement controls are observable.",
        ),
        (
            "C41",
            (
                "The untouched 4.2.0 suite passes 15/15 on disk-backed storage; the o"
                "riginal overlay process-scan failure is reproduced and explained."
            ),
            [
                "legacy/minimal-reproducer.json",
                "legacy/upstream-ptrace.log",
                "legacy/upstream-volume.log",
                "legacy/upstream-volume-default.log",
                "legacy/layout-toolchain-final.txt",
            ],
            "Minimal parent/child scans, pinned proc source, complete unskipped suites",
            "4.2.0",
            (
                "Zero-major-device nonresident process mappings remain affect"
                "ed; memory-scan validation uses a different API path."
            ),
            "Overlay gives 14/15, even with SYS_PTRACE.",
        ),
        (
            "C42",
            (
                "A dedicated experimental v19 backend recovers the tested sub"
                "set; nine of ten compiled fixture pairs are byte-identical a"
                "nd fifty finite paired scans agree."
            ),
            [
                "legacy/format-specification.json",
                "legacy/fixture-independent-comparison.json",
                "legacy/runtime-results.json",
                "legacy/final-backend-recheck.json",
            ],
            (
                "Independent sizeof/offsetof oracle, controlled compilers, ra"
                "w byte comparisons and mutations"
            ),
            "4.2.0",
            (
                "Shared generic readers are not independent validators; unkno"
                "wn variants, loops, zero quantifiers and deep expressions ar"
                "e excluded."
            ),
            "One regex greedy flag differs; no silent normalization.",
        ),
        (
            "C43",
            (
                "Six of eight PackGenome artifacts are byte-identically recon"
                "structed after adaptation; two remain incomplete."
            ),
            [
                "legacy/packgenome/results.json",
                "legacy/packgenome/validation.json",
                "legacy/packgenome-first-adaptation/results.json",
            ],
            (
                "Frozen acquisition hashes, post-adaptation recovery, direct "
                "whole-file equality and attested finite scans"
            ),
            "Candidate 4.2.0; producer build unestablished",
            "One publisher; not untouched first-pass production generalization.",
            (
                "Large partial candidate fails referenced-rule compilation; n"
                "ine-of-79 partial candidate is rejected."
            ),
        ),
        (
            "C44",
            (
                "Exposed validation ablations show schema sensitivity and repeated/tr"
                "uncated adapter output; more generation tokens do not fix the tested"
                " Phase22-format failures."
            ),
            [
                "model/diagnostic-ablation.jsonl",
                "model/diagnostic-identity.json",
                "model/failure-taxonomy.json",
            ],
            "18 local validation ablations; tokenizer/training-length audit",
            "MLX-LM 0.32.2 / MLX 0.32.5",
            "No isolated causal proof of overfitting or capacity; historical metrics unchanged.",
            "Training-format validation succeeds while new AST schema repeats.",
        ),
        (
            "C45",
            (
                "An actual MLX token masker enforces seven complete schema ou"
                "tputs and rejects invalid paths."
            ),
            ["model/constrained-smoke.json", "model/constraint-tests.log"],
            (
                "Installed source inspection, dominant forbidden-logit maskin"
                "g, six adversarial generations and trie tests"
            ),
            "MLX-LM 0.32.2",
            (
                "Finite-language decoder only; input-bound symbols/constants,"
                " not learned preservation."
            ),
            "Valid constrained output can propose a semantically wrong operator.",
        ),
        (
            "C46",
            (
                "The new final model evaluation has 36 frozen cases, compiled"
                " ambiguity witnesses and pre-inference exact overlap checks."
            ),
            [
                "model/protocol.json",
                "model/heldout.jsonl",
                "model/validation.jsonl",
                "model/inference-completion.json",
            ],
            "Freeze before inference; independent source alternatives and compiled bytes",
            "4.5.8 / local MLX",
            (
                "24 negative and 12 positive controls; shared families across"
                " splits, synthetic rather than operational."
            ),
            "Exact original source spelling can be ambiguous despite identical compiled bytes.",
        ),
        (
            "C47",
            (
                "Constrained syntax does not establish model semantic reliabi"
                "lity; deterministic analysis achieves 12 repairs and 24 abst"
                "entions, with zero incremental model recovery."
            ),
            ["model/evaluation.json", "model/failure-taxonomy.json"],
            "Strict raw/constraint scoring, unique-evidence gate and direct compiled-byte checks",
            "4.5.8 / local MLX",
            (
                "Base constrained: 3 repairs, 0 correct abstentions. Adapter "
                "constrained: 0 repairs, 18 correct and 12 false abstentions."
            ),
            (
                "Compiler acceptance and equality to one completion do not es"
                "tablish uniqueness; no successor training."
            ),
        ),
        (
            "C48",
            (
                "A bounded additional first-party search yields no newly qual"
                "ified compiled operational holdout."
            ),
            [
                "generalization/search.json",
                "generalization/forge-archive-inventory.json",
                "generalization/implementation-freeze.json",
            ],
            "Release API inventory and hash-verified archive header inspection",
            "No candidate compiler established",
            "No exhaustive absence claim; source bundles are not compiled holdouts.",
            "Inspected Forge archive contains text source; Elastic queried release list is empty.",
        ),
        (
            "C49",
            (
                "Four recorded images pass current host-specific trust checks"
                "; the new legacy and module-probe images each have twelve pa"
                "ssing isolation probes."
            ),
            [
                "security/current-trust.json",
                "imports/signed-probe/attestation.json",
                "legacy/signed-runtime/attestation.json",
            ],
            "Current signature/host/image/runtime/expiry checks and negative identities",
            "4.5.2;4.5.8;4.2.0; runsc release-20261123.1",
            "Recorded boot only; expiry 2026-12-04T22:02:11.906317Z; not permanent authorization.",
            "Wrong boot/runtime/image/expiry and historical stale binding rejected.",
        ),
        (
            "C50",
            (
                "Engineering checks pass: 321 PostgreSQL-backed tests, clean "
                "Ruff/mypy, full 4.5.2/4.5.8/4.2.0 upstream suites and fourte"
                "en comparator mutations."
            ),
            [
                "regression/regression.json",
                "regression/full-pytest.log",
                "ruff.log",
                "mypy.log",
                "toolchains/upstream-4.5.2.log",
                "toolchains/upstream-4.5.8.log",
                "legacy/upstream-volume-default.log",
                "mutations/results.json",
            ],
            "Executed complete suites; no skipped tests",
            "4.5.2=17/17;4.5.8=19/19;4.2.0=15/15",
            "Existing Starlette/httpx deprecation warning; 4.2.0 storage requirement retained.",
            "Historical 14/15 logs preserved.",
        ),
        (
            "C52",
            (
                "Historical evidence and model weights are preserved; the cha"
                "nged manuscript and decoder source have exact baseline snaps"
                "hots."
            ),
            ["preservation.json", "baseline/manifest.json"],
            "SHA-256 verification against Phase23 frozen baseline",
            "Not applicable",
            "686 historical entries preserved or resolved to the exact prior-paper snapshot.",
            (
                "Current working source intentionally differs; historical cod"
                "e is resolved through the source archive/snapshot."
            ),
        ),
    ]
    for ident, claim, paths, method, compiler, assumptions, counter in definitions:
        claims.append(
            {
                "id": ident,
                "claim": claim,
                "status": "SUPPORTED_WITH_STATED_SCOPE",
                "artifacts": [artifact("build/phase23/" + p) for p in paths],
                "verification_method": method,
                "compiler_runtime": compiler,
                "assumptions": assumptions,
                "known_counterexamples": [counter],
                "remaining_uncertainty": assumptions,
                "supporting_report": artifact("docs/PHASE23_RESEARCH_COMPLETION.md"),
            }
        )
    if not args.prepackage:
        package = json.loads((OUT / "package-check.json").read_text())
        assert package["status"] == "PASS"
        claims.append(
            {
                "id": "C51",
                "claim": (
                    "The unpublished benign package installs and replays successf"
                    "ully; two archive and wheel builds are identical."
                ),
                "status": "SUPPORTED_WITH_STATED_SCOPE",
                "artifacts": [
                    artifact("build/phase23/package-check.json"),
                    artifact("build/phase23/" + package["archive"]["path"]),
                ],
                "verification_method": (
                    "Fresh virtual environment, installed CLI, static and exact controlled replay"
                ),
                "compiler_runtime": "4.5.2;4.5.8;4.2.0",
                "assumptions": (
                    "Same host, not unaffiliated replication; native Phase23 chec"
                    "ks replay saved evidence only."
                ),
                "known_counterexamples": [
                    "Historical signatures do not authorize another execution host."
                ],
                "remaining_uncertainty": (
                    "OS container rebuilds are not byte-reproducibly pinned; owne"
                    "r/license review before publication."
                ),
            }
        )
    mapping = {
        "schema": "yaradec.phase23-claim-evidence/v1",
        "claims": sorted(claims, key=lambda c: int(c["id"][1:])),
        "manuscript": artifact("docs/PAPER_DRAFT.md"),
        "phase23_report": artifact("docs/PHASE23_RESEARCH_COMPLETION.md"),
        "historical_map": artifact("build/phase22/claim-evidence-map.json"),
        "package_hash_cycle_policy": (
            "Internal pre-package map omits C51; final external map adds archive verification."
        ),
    }
    write(
        "claim-evidence-map-prepackage.json" if args.prepackage else "claim-evidence-map.json",
        mapping,
    )
    if args.prepackage:
        return
    summary = {
        "schema": "yaradec.phase23-completion/v1",
        "date": "2026-12-04",
        "mailstrix": "FINITE_TEST_AGREEMENT_ONLY; whole artifact INCONCLUSIVE",
        "legacy": {
            "rules": 11247,
            "strings": 33747,
            "rendered": 10511,
            "unsupported": 736,
            "byte_identical_artifacts": 6,
            "artifacts": 8,
            "publisher_count": 1,
        },
        "model": json.loads((OUT / "model/evaluation.json").read_text())["summaries"]["heldout"],
        "training": "NOT_JUSTIFIED; no weights changed",
        "new_qualified_holdouts": 0,
        "tests": 321,
        "readiness": {
            "deterministic": "SCOPED_RESEARCH",
            "artifact_verifier": "SCOPED_FAIL_CLOSED",
            "runtime": "RECORDED_BOOT_AND_EXPIRY_ONLY",
            "legacy": "EXPERIMENTAL_PARTIAL",
            "generalization": "UNTOUCHED_PRODUCTION_UNESTABLISHED",
            "model": "SEMANTICALLY_UNRELIABLE",
            "publication": "TECHNICAL_REVIEW_READY_WITH_LIMITATIONS",
            "private_beta": "NOT_QUALIFIED",
        },
        "package": package,
        "historical_entries_preserved": 686,
    }
    write("summary.json", summary)
    files = {}
    for path in sorted(OUT.rglob("*")):
        if not path.is_file() or any(x in path.parts for x in ("replication-kit", "__pycache__")):
            continue
        if path.name in {"evidence-manifest.json", "evidence-manifest.sha256", "finalize.log"}:
            continue
        files[str(path.relative_to(ROOT))] = {"sha256": digest(path), "bytes": path.stat().st_size}
    for name in ("docs/PAPER_DRAFT.md", "docs/PHASE23_RESEARCH_COMPLETION.md"):
        files[name] = {"sha256": digest(ROOT / name), "bytes": (ROOT / name).stat().st_size}
    write("evidence-manifest.json", {"schema": "yaradec.phase23-evidence/v1", "files": files})
    (OUT / "evidence-manifest.sha256").write_text(
        digest(OUT / "evidence-manifest.json") + "  evidence-manifest.json\n"
    )
    print(
        json.dumps(
            {
                "claims": len(claims),
                "evidence_files": len(files),
                "archive": package["archive"],
                "historical_entries": 686,
            }
        )
    )


if __name__ == "__main__":
    main()
