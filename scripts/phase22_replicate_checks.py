"""Portable Phase 22 replay using packaged benign controls and public signatures."""

import hashlib
import json
import subprocess
from pathlib import Path

from yaradec.verification.claims import compare_artifacts
from yaradec.verification.environment_compare import compare_environment
from yaradec.verification.independent_arena import CheckError, check
from yaradec.verification.model_output import baseline, validate


def run(root: Path, out: Path, compiler_checks: bool):
    externals = root / "fixtures/externals"
    records = []
    for version, commit in [
        ("4.5.2", "688268d83983a0d61bb68ef3d8dfd28102b7d1b4"),
        ("4.5.8", "84b0e3cc0e42f8f8e6b84d19c97ec3ac6ff8aee8"),
    ]:
        for kind, value in [("string", "yes"), ("integer", 7), ("boolean", True), ("float", 1.5)]:
            a, b = [externals / f"{version}-{kind}-{side}.yarc" for side in ("left", "right")]
            config = {
                "engine": {"version": version, "commit": commit},
                "scanner_flags": {
                    "fast_mode": False,
                    "process_memory": False,
                    "timeout_seconds": 0,
                },
                "module_configuration": {},
                "overrides": {},
            }
            compared = compare_artifacts(a, b, left_config=config, right_config=config)
            assert compared["rule_body_counts"] == {"exact": 1}
            env = compared["environment"]
            assert env["external_defaults"]["status"] == "EXTERNAL_DEFAULTS_DIFFER"
            assert not env["environment_compatible"]
            config["overrides"] = {"ext": {"type": kind, "value": value}}
            overridden = compare_environment(a, b, left_config=config, right_config=config)
            assert overridden["environment_compatible"]
            runtime = "NOT_RUN"
            if compiler_checks:
                (out / "empty.bin").write_bytes(b"")
                scans = []
                for path in (a, b):
                    command = [
                        "docker",
                        "run",
                        "--rm",
                        "--network",
                        "none",
                        "-v",
                        f"{externals}:/fixtures:ro",
                        "-v",
                        f"{out}:/work:ro",
                        "--entrypoint",
                        "yara",
                        "yaradec-yara:" + version,
                        "-C",
                        "/fixtures/" + path.name,
                        "/work/empty.bin",
                    ]
                    result = subprocess.run(command, capture_output=True, text=True, timeout=30)
                    assert result.returncode == 0
                    scans.append(result.stdout)
                assert scans[0] != scans[1]
                runtime = "DEFAULT_COUNTEREXAMPLE_REPRODUCED"
            records.append(
                {
                    "version": version,
                    "type": kind,
                    "rule_body": "exact",
                    "defaults": "DIFFER",
                    "matching_override": "EQUAL",
                    "namespace": env["namespace_identities"],
                    "runtime": runtime,
                }
            )
    mutations = []
    for folder in sorted((root / "fixtures/mutations").iterdir()):
        for left in sorted(folder.glob("*-left.yarc")):
            right = left.with_name(left.name.replace("-left", "-right"))
            try:
                a, b = check(left), check(right)
                assert (
                    a["selected_structure_sha256"] != b["selected_structure_sha256"]
                    or a["condition_sha256"] != b["condition_sha256"]
                )
                status = "DETECTED"
            except CheckError:
                status = "REJECTED"
            mutations.append({"fixture": str(left.relative_to(root)), "status": status})
    model = root / "model-controls"
    excluded = set(
        json.loads((model / "split-overlap-audit.json").read_text())["excluded_from_final_scoring"]
    )
    dataset = [json.loads(line) for line in (model / "heldout.jsonl").read_text().splitlines()]
    dataset = [row for row in dataset if row["id"] not in excluded]
    scores = {}
    for method in ("base", "adapter", "deterministic", "constrained_schema"):
        outputs = (
            {
                r["id"]: r["output"]
                for line in (model / f"{method}-outputs.jsonl").read_text().splitlines()
                if (r := json.loads(line))
            }
            if method in ("base", "adapter")
            else {r["id"]: json.dumps(baseline(r["problem"])) for r in dataset}
        )
        checked = [validate(outputs[r["id"]], r["problem"]) for r in dataset]
        scores[method] = {
            key: sum(r[key] for r in checked)
            for key in (
                "parseable_json",
                "correct_schema",
                "correct_abstention",
                "structurally_acceptable",
            )
        }
    assert scores["base"]["correct_schema"] == scores["adapter"]["correct_schema"] == 0
    assert scores["deterministic"]["correct_abstention"] == 23
    assert scores["deterministic"]["structurally_acceptable"] == 8
    signatures = []
    for version in ("4.5.2", "4.5.8"):
        folder = root / "attestation" / ("signed-final-" + version)
        record = json.loads((folder / "attestation.json").read_text())
        public = root / "attestation/attestation-signing-public.pem"
        assert hashlib.sha256(public.read_bytes()).hexdigest() == record["signing_key_sha256"]
        assert all(status == "PASS" for status in record["isolation_tests"].values())
        assert (
            hashlib.sha256((root / "scripts/phase12_sandbox_tests.py").read_bytes()).hexdigest()
            == record["isolation_test_suite_sha256"]
        )
        command = [
            "openssl",
            "pkeyutl",
            "-verify",
            "-pubin",
            "-inkey",
            str(public),
            "-rawin",
            "-in",
            str(folder / "attestation.json"),
            "-sigfile",
            str(folder / "attestation.sig"),
        ]
        result = subprocess.run(command, capture_output=True, timeout=10)
        assert result.returncode == 0
        tampered = out / f"tampered-{version}.json"
        tampered.write_bytes((folder / "attestation.json").read_bytes() + b" ")
        command[command.index("-in") + 1] = str(tampered)
        assert subprocess.run(command, capture_output=True, timeout=10).returncode != 0
        signatures.append(
            {
                "version": version,
                "signed_bytes_verified": True,
                "tamper_rejected": True,
                "current_execution_authorized": False,
            }
        )
    return {
        "external_controls": records,
        "mutations": mutations,
        "model_saved_output_replay": scores,
        "attestations": signatures,
        "scope": "benign controls; signatures do not authorize this host",
    }
