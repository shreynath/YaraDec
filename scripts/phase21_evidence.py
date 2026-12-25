# ruff: noqa: E501
"""Bind the Phase21 manuscript's claims to local, hashed evidence."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "build/phase21"
REPORT = "docs/PHASE21_RESEARCH_QUALIFICATION.md"


def sha(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def main() -> None:
    rows = []

    def add(number, claim, observed, paths, command, version, method, limits, report=REPORT):
        artifacts = []
        for relative in paths:
            p = ROOT / relative
            assert p.is_file(), relative
            artifacts.append({"path": relative, "sha256": sha(p), "bytes": p.stat().st_size})
        rows.append(
            {
                "id": f"C{number:02d}",
                "claim": claim,
                "status": "SUPPORTED_WITH_STATED_SCOPE",
                "supporting_report": {"path": report, "sha256": sha(ROOT / report)},
                "artifacts": artifacts,
                "command_or_procedure": command,
                "observed_result": observed,
                "compiler_runtime": version,
                "verification_method": method,
                "limitations": limits,
            }
        )

    add(
        1,
        "Target is tested classic YARA 4.5.2/4.5.8, not universal YARA",
        "Pinned commits; v21/12 sections; separate upstream tests",
        [
            "docker/Dockerfile.yara-4.5.2",
            "docker/Dockerfile.yara-4.5.8",
            "build/phase21/upstream/version-source-audit.json",
        ],
        "docker run --rm --network none --entrypoint sh yaradec-yara:VERSION "
        "-c 'git -C /src/yara rev-parse HEAD; cd /src/yara && make check'",
        "4.5.2; 4.5.8",
        "pinned image source and controlled oracle",
        "No other backend certified",
    )
    add(
        2,
        "Bounded arena and relocation parsing",
        "Checks and resource profiles present; compact relocation storage",
        ["src/yaradec/binary/parser.py", "src/yaradec/limits.py", "tests/test_large_arena.py"],
        "python -m pytest tests/test_parser.py tests/test_large_arena.py -q",
        "Python 3.13.5; v21 arenas",
        "source audit and full regression",
        "Static checks are not a libyara safety proof",
    )
    add(
        3,
        "Deterministic condition decoding, CFG, typed recovery and rendering",
        "Implemented path is deterministic and bounded; unsupported outcomes are explicit",
        [
            "src/yaradec/pipeline.py",
            "src/yaradec/disassembler/decoder.py",
            "src/yaradec/analysis/symbolic.py",
            "src/yaradec/reconstruction/source.py",
        ],
        "python -m pytest tests -q (with YARADEC_TEST_DSN)",
        "tested 4.5.2/4.5.8",
        "implementation inspection and regression",
        "Not arbitrary malformed VM semantics",
    )
    add(
        4,
        "Pattern graph recovery and canonical regex/hex handling",
        "Entry-aware pattern pipeline and restricted forms; Mailstrix adaptations retained",
        [
            "src/yaradec/patterns/decoder.py",
            "tests/test_pattern_graphs.py",
            "docs/PHASE20_1_DISCREPANCY_CLOSURE.md",
        ],
        "python -m pytest tests/test_patterns.py tests/test_pattern_graphs.py -q",
        "tested 4.5.2/4.5.8",
        "source/tests plus original-bound proofs",
        "Unsupported graphs and erased information remain limits",
    )
    add(
        5,
        "Canonical output is not unique original source",
        "Namespace-aware compiler inputs required; erased text cannot be reconstructed uniquely",
        [
            "src/yaradec/reconstruction/source.py",
            "tests/test_base64_inverse.py",
            "scripts/phase18_mailstrix_bundle.py",
        ],
        "python -m pytest tests/test_base64_inverse.py tests/test_source_rendering.py -q",
        "tested 4.5.2/4.5.8",
        "implementation boundaries and inversion controls",
        "No promise of comments, original spelling, order or unique base64 preimage",
    )
    add(
        6,
        "Verifier independence is partial and explicit",
        "Main comparator shares parser/decoders; standalone checker and bounded proof do not",
        [
            "build/phase21/verifier-import-audit.json",
            "src/yaradec/verification/ruleset_diff.py",
            "src/yaradec/verification/independent_arena.py",
            "scripts/phase20_1_proof.py",
        ],
        "AST import audit; python scripts/run_phase9_independent_audit.py with OUTPUT redirected",
        "4.5.8 structural transcription; 4.5.2 bounded proof",
        "source/import audit",
        "Common upstream assumptions; no complete independent semantics",
    )
    add(
        7,
        "Public source-derived development corpus breadth",
        "1321 collected; 1250 compile; 6 empty; 1244 rule files; 28458 instances; 37610 observations",
        [
            "build/external/evaluation/external-summary.json",
            "build/external/phase8-exact-runtime/exact-observable-summary.json",
        ],
        "Historical external evaluation and exact-observable commands recorded in Phase8 report",
        "4.5.8",
        "retained historical benchmark summaries",
        "Project compiled public source; duplicate/related rules; not independent binaries",
    )
    add(
        8,
        "Historical first pass differs from adapted holdout",
        "972/974 files and 2852/2854 rules first pass; 974/974 and 2854/2854 after adaptation",
        [
            "build/phase9/reports/holdout-summary.json",
            "build/phase9/holdout/frozen-phase8-first-pass/external-summary.json",
            "build/phase9/holdout/phase9-post-adaptation/external-summary.json",
        ],
        "scripts/freeze_phase9_first_pass.py; scripts/build_phase9_holdout_report.py (historical)",
        "4.5.8",
        "frozen and post-adaptation summaries",
        "976 collected source files; two exact overlaps and possible family correlation",
    )
    add(
        9,
        "Mailstrix exposure history and Phase21 freeze preserved",
        "5418 historical files unchanged; 291 implementation files archived; 238 evidence entries verified",
        [
            "build/phase21/baseline-verification.json",
            "build/phase21/baseline/manifest.json",
            "build/phase21/preservation-verification.json",
            "build/phase16/public-first-pass.json",
            "build/phase17/mailstrix-recovery.json",
        ],
        "python scripts/phase21_freeze.py (write-once); hash recheck against baseline manifest",
        "content-addressed snapshot; no Git metadata",
        "SHA-256 verification",
        "Tamper-evident local snapshot, not WORM; freeze-script lint comment changed after archive",
    )
    shared = [
        "build/phase20_1/summary.json",
        "build/phase19_2/summary.json",
        "build/phase19_2/source-bundle/manifest.json",
    ]
    for n, claim, observed, limit in [
        (
            10,
            "Complete post-adaptation Mailstrix canonical rendering",
            "16093 rules; 89288 strings",
            "Not original spelling or untouched first pass",
        ),
        (
            11,
            "Exact-version Mailstrix compilation",
            "16093 rules; 2507 namespaces including 62 empty",
            "Historical verified compile, not a Phase21 native replay",
        ),
        (
            12,
            "Complete scoped structural classification",
            "16076 exact + 7 flag + 9 restricted + 1 optimization; zero unclassified",
            "Five raw representation discrepancies remain; per-rule/global-state boundary",
        ),
        (
            13,
            "Normalized structural identity",
            "16076 exact compared rule rows",
            "Not all serialized fields or whole-artifact semantics",
        ),
    ]:
        add(
            n,
            claim,
            observed,
            shared + ["build/phase20_1/rule-status.jsonl"],
            "Namespace compiler scripts/phase19_nscompile.c; scripts/phase20_audit.py "
            "with OUT redirected; retained Phase20.1 proof overlay",
            "4.5.2 commit 688268d83983a0d61bb68ef3d8dfd28102b7d1b4",
            "historical exact compile, complete row ledger, SHA-256 binding",
            limit,
            "docs/PHASE20_1_DISCREPANCY_CLOSURE.md",
        )
    add(
        14,
        "Restricted proofs and compiler optimization classifications",
        "JSP 51 words/100 paths each; HP 5 words/8 paths; Watchdog eight-byte bridge; nine total restricted rows",
        [
            "build/phase20_1/restricted-proofs.json",
            "build/phase21/restricted-proof-replay/restricted-proofs.json",
            "build/phase20_1/literal-mutation-runtime.json",
            "build/phase19_3/greedy-inventory.json",
        ],
        "Import scripts.phase20_1_proof; set OUT to new directory; copy five-rule-ledger.json; main()",
        "4.5.2",
        "raw-byte-bound finite interpreter and retained exact runtime counterexample",
        "Restricted model; no resource/module/environment universality",
        "docs/PHASE20_1_DISCREPANCY_CLOSURE.md",
    )
    add(
        15,
        "Finite Mailstrix matching agreement",
        "84 samples; zero semantic mismatches/errors/warnings; 3 positive rules; 14 with string hits",
        ["build/phase20_1/summary.json", "build/phase20_1/environment.json"],
        "native/exact_scanner.c --rules ORIGINAL --candidate CANDIDATE SAMPLE... "
        "inside historically attested runsc, retained raw batches under build/phase20_1/runtime",
        "exact 4.5.2; no overrides; fast=false; timeout=0, outer 150s",
        "normalized identity/occurrence comparison",
        "Historical finite observations; raw arrays differ",
        "docs/PHASE20_1_DISCREPANCY_CLOSURE.md",
    )
    add(
        16,
        "Whole-artifact equivalence remains inconclusive",
        "No complete sound proof supplied",
        ["build/phase20_1/summary.json", "build/phase21/verifier-controls/replay/result.json"],
        "Review proof boundaries and reproduce external-default control",
        "4.5.2 case; 4.5.4 control",
        "scope audit and concrete checker counterexample",
        "Not a claim of Mailstrix inequivalence",
    )
    add(
        17,
        "Original and candidate serialization differ",
        "SHA-256 and byte sizes differ",
        [
            "build/phase16/public-artifacts/objects/sha256/f4/"
            "f4a8624adcff972e6695672196d3c58c78595527685ea22e5a27402234522700",
            "build/phase19_2/recompiled.yarc",
        ],
        "SHA-256 and byte-length check",
        "4.5.2",
        "direct byte hashing",
        "Different serialization is not itself semantic inequivalence",
    )
    add(
        18,
        "New independent acquisition with preserved failures",
        "9 distinct files, 2 publishers; 8 unsupported v19; 1 compatible fixture; zero qualified production holdouts",
        [
            "build/phase21/acquisition/inventory.json",
            "build/phase21/first-pass.json",
            "build/phase21/first-pass-velociraptor.json",
        ],
        "PYTHONPATH=build/phase21/frozen-implementation/src python build/phase21/first-pass-worker.py INPUT",
        "v19 unsupported; v21 fixture compiler unknown",
        "pinned publisher bytes and frozen static recovery",
        "Non-exhaustive search; unknown rule counts retained; no exact compile/native run",
    )
    add(
        19,
        "Small fixtures are exploratory only",
        "Velociraptor: 1 rule/1 string; earlier YaraVM: 5 rules; exact compilers unestablished",
        [
            "build/phase21/acquisition/velociraptor-acquired.json",
            "build/phase21/acquisition/yaravm-metadata.json",
            "build/phase20_1/holdout-search/yaravm-provenance.json",
            "build/phase20_1/holdout-search/inspect.json",
        ],
        "First-party README/tree/license/dependency inspection; frozen static first pass",
        "v21 does not identify exact compiler",
        "provenance and permission audit",
        "YaraVM has no explicit license; diagnostic fixtures not production holdouts",
    )
    add(
        20,
        "Two tested compiler versions share headers but differ in execution sources",
        "Four inspected headers identical; re.c/exec.c differ; 17 and 19 upstream passes",
        [
            "build/phase21/upstream/version-source-audit.json",
            "build/phase21/upstream/module-source-audit.json",
            "build/phase21/upstream/4.5.2-check.log",
            "build/phase21/upstream/4.5.8-check.log",
            "build/phase21/clean-exact-result.json",
        ],
        "Pinned Docker make check; source extraction/diff; reproduce.py --compiler-checks",
        "4.5.2; 4.5.8",
        "source hashes/diffs and exact-version controlled experiments",
        "No full module equivalence or all historical version support",
    )
    add(
        21,
        "Selected verifier mutations and historical independent checks replay",
        "22 tests pass; 5 malformed controls reject; first/adapted 972/974 condition identities, 970/972 selected structures",
        [
            "build/phase21/mutation-tests.log",
            "build/phase21/independent-verifier-replay.json",
            "tests/test_phase20_diff.py",
            "tests/test_phase20_1.py",
        ],
        "python -m pytest tests/test_phase20_diff.py tests/test_phase20_1.py -q; "
        "import scripts.run_phase9_independent_audit; override OUTPUT; main()",
        "4.5.4 controlled compiler; 4.5.2 proof bytes; 4.5.8 corpus",
        "mutation/independence controls",
        "Not every structural mutation changes semantics; incomplete verifier",
    )
    add(
        22,
        "External defaults expose a checker limit; Mailstrix defaults agree separately",
        "ext=1 vs ext=0: exact row, different native truth; independent Mailstrix defaults equal",
        [
            "build/phase21/verifier-controls/replay/result.json",
            "build/phase21/verifier-controls/mailstrix-defaults-independent.json",
            "scripts/phase21_verifier_controls.py",
            "scripts/phase21_external_defaults.py",
        ],
        "PYTHONPATH=src python scripts/phase21_verifier_controls.py --output NEW_DIR; "
        "python scripts/phase21_external_defaults.py",
        "4.5.4 benign control; 4.5.2 Mailstrix raw arena",
        "native controlled counterexample plus independently read raw defaults",
        "Frozen comparator unchanged; not evidence of a Mailstrix mismatch",
    )
    add(
        23,
        "Existing local adapter was trained and preserved",
        "400 steps; saved step100; 120.86s; ~2.779GB MLX; pinned Qwen/adapter hashes",
        [
            "docs/PHASE16_MODEL_CARD.md",
            "build/phase16/model/YaraDec-IR-1.5B-v0.1/training.log",
            "build/phase16/model/YaraDec-IR-1.5B-v0.1/selected/adapter_config.json",
            "build/phase21/baseline/manifest.json",
        ],
        "Historical MLX LoRA command in model card/config; no Phase21 training",
        "MLX-LM 0.32.2; Qwen pinned revision b3252a2f97102b1fb1571fec2c9b27219a8536be",
        "retained training logs and weight hashes",
        "Best measured step50 unsaved; test-exposed checkpoint comparison",
    )
    add(
        24,
        "Dataset provenance and corrected abstention denominator",
        "3000 examples, 2100/450/450; 20 structures; no exact/hash-label overlap; 300 negative repairs, none in test",
        [
            "build/phase21/model/audit.json",
            "build/phase16/model/dataset/manifest.json",
            "scripts/phase16_model_dataset.py",
        ],
        "python scripts/phase21_model_audit.py",
        "4.5.8 synthetic fixture provenance",
        "recount original JSONL/hash/structure sets",
        "Small synthetic space; no held-out abstention or independent selection",
    )
    add(
        25,
        "Historical model contribution is narrow",
        "148/150 JSON objects/target shapes; A0/50 B33/50 C50/50; base0/30",
        [
            "build/phase21/model/audit.json",
            "scripts/phase16_model_eval.py",
            "src/yaradec/reconstruction/model_adapter.py",
        ],
        "python scripts/phase21_model_audit.py",
        "historical gate uses yara-python 4.5.4 on 4.5.8 fixture CODE",
        "raw-output recount and acceptance-code audit",
        "Historical schema_valid is JSON-object only; explanation facts not checked; original comparison unpaired",
    )
    add(
        26,
        "Fresh paired model replay and exact compiler recheck",
        "base0/30; adapter29/30 shape, A0/10 B6/10 C10/10; exact4.5.8 confirms A0/B6; timing/memory recorded",
        [
            "build/phase21/model/base-replay.json",
            "build/phase21/model/adapter-replay.json",
            "build/phase21/model/exact-compiler-recheck.json",
            "build/phase21/model/runtime-versions.txt",
        ],
        "HF_HUB_OFFLINE=1 TRANSFORMERS_OFFLINE=1 PYTHONPATH=src .venv-phase16-mlx/bin/python "
        "scripts/phase16_model_eval.py --per-task 10 --output NEW.json "
        "[--adapter build/phase16/model/YaraDec-IR-1.5B-v0.1/selected]; "
        "saved candidate yarac commands in exact-compiler-recheck.json",
        "Python3.13.5 MLX-LM0.32.2; exact candidate recheck4.5.8",
        "offline same-input replay and exact-version syntactic/CODE check",
        "Exposed synthetic samples; 160-token cap; not new generalization or factual explanation proof",
    )
    add(
        27,
        "No incremental complete recovery or justified successor model",
        "Deterministic printer50/50 taskA; model0/50; no new training",
        [
            "build/phase17/task-a-deterministic.json",
            "build/phase21/model/audit.json",
            "build/phase21/readiness.json",
        ],
        "Audit real failures, prompt contents and ground-truth availability",
        "existing selected adapter only",
        "comparative historical evidence and explicit benchmark criteria",
        "Negative research decision; unsupported serialization/default omission are deterministic tasks",
    )
    add(
        28,
        "Historical scalability with bounded larger profile",
        "Mailstrix recovery37.611s; RSS1089503232 bytes; initial15998 rendered",
        [
            "build/phase17/mailstrix-recovery.json",
            "build/phase17/scale.json",
            "src/yaradec/limits.py",
        ],
        "scripts/phase17_scale.py; historical Mailstrix recovery command in Phase17 report",
        "historical local Mac/Python; original4.5.2 arena",
        "retained timings/RSS and explicit policy bounds",
        "Not final full-pipeline timing or cross-host performance guarantee",
    )
    add(
        29,
        "Fresh trust/isolation blockers separate from historical sandbox success",
        "Current trust SIGNING_KEY_HOST_UNTRUSTED; 11/12 probes pass; API health unavailable; no untrusted native replay",
        [
            "build/phase21/attestation-verification.log",
            "build/phase21/current-host-binding.json",
            "build/phase21/isolation-report.json",
            "build/phase21/vm-start.json",
            "build/phase20_1/environment.json",
        ],
        "SSH existing host: python3 /home/yaradec/verify_phase20_1.py; "
        "PYTHONPATH=src python3 scripts/phase12_sandbox_tests.py --runtime runsc "
        "--image sha256:b271f339c05038b34e022cb6fae03aaa40334cff20be23e268774d30bba2c270 --output NEW_DIR",
        "runsc release-20261123.1; exact4.5.2 payload",
        "signed binding validation and benign isolation probes",
        "Unsigned legacy labels not accepted; no hosted operational qualification",
    )
    add(
        30,
        "Standalone benign replication and clean package checks",
        "2 identical ZIPs/2 identical wheels; clean install/CLI/static/exact pass;16 rule instances and16 paired scans",
        [
            "build/phase21/package-check.json",
            "build/phase21/clean-static-result.json",
            "build/phase21/clean-exact-result.json",
            "build/phase21/replication-kit/manifest.json",
        ],
        "python scripts/phase21_package.py; extracted python3 reproduce.py [--compiler-checks] --output NEW_DIR",
        "Python3.13.5; exact4.5.2/4.5.8; setuptools80.9.0/wheel0.45.1",
        "double deterministic packaging, temporary venv, schema and source-hash checks",
        "Same host; benign controls only; OS image dependencies not fully pinned; licensing notice review pending",
    )
    add(
        31,
        "Fresh regression checks with explicitly scoped lint",
        "220 pytest,9 DB tests; Ruff core/tests/Phase21 pass; Mypy75; four historical script E402 findings remain",
        [
            "build/phase21/regression/regression.json",
            "build/phase21/regression/full-pytest.log",
            "build/phase21/ruff-final.log",
            "build/phase21/ruff-all-scripts-final.log",
            "build/phase21/mypy.log",
        ],
        "Import scripts.phase20_1_regression, override OUT=build/phase21/regression, main(); "
        "ruff check src tests scripts/phase21_*.py; mypy src; ruff check scripts (known findings)",
        "PostgreSQL18.3 UTF8; Python3.13.5",
        "fresh executed tests and logs",
        "One existing deprecation warning; no claim all historical scripts are lint-clean",
    )
    add(
        32,
        "Research and hosted-beta readiness are separate",
        "Qualified local research review; independent production/unaffiliated replication unestablished; hosted beta blocked",
        [
            "build/phase21/readiness.json",
            "build/phase15/readiness.json",
            "build/phase21/package-check.json",
            "build/phase21/acquisition/inventory.json",
        ],
        "Audit retained human-gate evidence plus fresh Phase21 technical checks",
        "local unpublished research workspace",
        "evidence-based readiness review",
        "No participants/approvals/TLS/contact supplied; no publication or outreach",
    )
    assert [r["id"] for r in rows] == [f"C{i:02d}" for i in range(1, 33)]
    paper = ROOT / "docs/PAPER_DRAFT.md"
    referenced = set(re.findall(r"C\d{2}", paper.read_text()))
    assert referenced <= {r["id"] for r in rows}
    result = {
        "schema": "yaradec.claim-evidence-map/v1",
        "manuscript": {"path": str(paper.relative_to(ROOT)), "sha256": sha(paper)},
        "claims": rows,
        "unsupported_claims": [
            {"claim": c, "action": a}
            for c, a in [
                ("Universal whole-artifact equivalence", "replaced by INCONCLUSIVE"),
                ("Binary identity", "replaced by FALSE"),
                ("Untouched production generalization", "not established; cohort counts retained"),
                (
                    "Fully independent semantic verifier",
                    "revised to selected structural independence",
                ),
                (
                    "Model improved complete Mailstrix recovery",
                    "removed; deterministic contribution only",
                ),
                (
                    "Historical schema_valid means JSON Schema",
                    "corrected to JSON object; separate shape audit",
                ),
                (
                    "10 percent negative repairs / held-out abstention",
                    "corrected to30 percent, no test negatives",
                ),
                ("Validation-only checkpoint selection", "test exposure disclosed"),
                ("Hosted beta ready", "BLOCKED"),
            ]
        ],
        "limits": "Local artifact links are not public distribution; historical vs fresh noted per claim",
    }
    (OUT / "claim-evidence-map.json").write_text(json.dumps(result, indent=2) + "\n")
    print(
        json.dumps(
            {
                "claims": len(rows),
                "referenced_ids": len(referenced),
                "manuscript_sha256": sha(paper),
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
