"""VM-only bounded exact scans; preserve raw records and compare stable identities."""

from __future__ import annotations

import gzip
import hashlib
import json
import subprocess
from pathlib import Path

ROOT = Path("/home/yaradec/phase20_1")
IMAGE = "sha256:b271f339c05038b34e022cb6fae03aaa40334cff20be23e268774d30bba2c270"
ORIGINAL = Path(
    "/home/yaradec/mailstrix-in/f4a8624adcff972e6695672196d3c58c78595527685ea22e5a27402234522700"
)
CANDIDATE = Path("/home/yaradec/phase19_2/out/phase19_2.yarc")


def stable(rule):
    return {
        **rule,
        "strings": [{k: v for k, v in s.items() if k != "index"} for s in rule["strings"]],
    }


def main():
    subprocess.run(
        ["sudo", "python3", "/home/yaradec/verify_phase20_1.py"],
        check=True,
        stdout=(ROOT / "environment-before.json").open("w"),
    )
    assert hashlib.sha256(ORIGINAL.read_bytes()).hexdigest() == ORIGINAL.name
    assert (
        hashlib.sha256(CANDIDATE.read_bytes()).hexdigest()
        == "0f78d53c5407ac50b4e9dbac29f9bc3014f2bc60204eaebe565f9d4fd857622e"
    )
    manifest = json.loads((ROOT / "witness-manifest.json").read_text())
    targets = {
        (r["namespace"], r["rule"])
        for r in json.loads((ROOT / "five-rule-ledger.json").read_text())
    }
    for row in manifest:
        assert (
            hashlib.sha256((ROOT / "samples" / Path(row["path"]).name).read_bytes()).hexdigest()
            == row["sha256"]
        )
    result = []
    for batch in range(0, len(manifest), 6):
        chosen = manifest[batch : batch + 6]
        name = f"yaradec-p20-1-{batch:03}"
        command = [
            "sudo",
            "docker",
            "run",
            "--name",
            name,
            "--runtime",
            "runsc",
            "--network",
            "none",
            "--read-only",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--memory",
            "6g",
            "--memory-swap",
            "6g",
            "--cpus",
            "4",
            "--pids-limit",
            "256",
            "--user",
            "10001:10001",
            "--tmpfs",
            "/tmp:rw,nosuid,nodev,noexec,size=32m,uid=10001,gid=10001",
            "--mount",
            f"type=bind,src={ORIGINAL},dst=/original.yarc,readonly",
            "--mount",
            f"type=bind,src={CANDIDATE},dst=/candidate.yarc,readonly",
            "--mount",
            f"type=bind,src={ROOT}/samples,dst=/samples,readonly",
            "--entrypoint",
            "/opt/yaradec/exact-scanner",
            IMAGE,
            "--rules",
            "/original.yarc",
            "--candidate",
            "/candidate.yarc",
        ]
        command += ["/samples/" + Path(r["path"]).name for r in chosen]
        raw = ROOT / f"batch-{batch:03}.json"
        with raw.open("wb") as stream, (ROOT / f"batch-{batch:03}.stderr").open("wb") as err:
            try:
                completed = subprocess.run(command, stdout=stream, stderr=err, timeout=150)
                completed.check_returncode()
            finally:
                inspect = subprocess.run(["sudo", "docker", "inspect", name], capture_output=True)
                (ROOT / f"batch-{batch:03}-container.json").write_bytes(inspect.stdout)
                subprocess.run(
                    ["sudo", "docker", "rm", "-f", name], capture_output=True, check=True
                )
        report = json.loads(raw.read_bytes())
        cmp = report["comparison"]
        summary = {
            "batch": batch,
            "engine": report["engine"],
            "settings": report["settings"],
            "externals": report["externals"],
            "scan_errors": cmp["scan_errors"],
            "warnings": cmp["warnings"],
            "raw_agreed": cmp["agreed"],
            "samples": [],
        }
        disagreements = {d["sample_index"]: d for d in cmp["disagreements"]}
        for i, row in enumerate(chosen):
            sample = {
                "name": row["name"],
                "mismatches": [],
                "target_records": [],
                "positive_rules": [],
                "string_hit_rules": [],
            }
            if i not in disagreements:
                sample["raw_equal"] = True
            else:
                pair = disagreements[i]
                left = {
                    (r["namespace"], r["identifier"]): stable(r) for r in pair["original"]["rules"]
                }
                right = {
                    (r["namespace"], r["identifier"]): stable(r) for r in pair["candidate"]["rules"]
                }
                assert len(left) == len(right) == 16093
                for key in sorted(left.keys() | right.keys()):
                    a, b = left.get(key), right.get(key)
                    if a != b:
                        sample["mismatches"].append(
                            {"identity": key, "original": a, "candidate": b}
                        )
                    if key in targets:
                        sample["target_records"].append(
                            {"identity": key, "original": a, "candidate": b}
                        )
                    if a and a["matched"]:
                        sample["positive_rules"].append(key)
                    if a and any(s["occurrences"] for s in a["strings"]):
                        sample["string_hit_rules"].append(key)
                for field in ("errors", "warnings"):
                    assert pair["original"][field] == pair["candidate"][field]
            summary["samples"].append(sample)
        digest = hashlib.sha256(raw.read_bytes()).hexdigest()
        with raw.open("rb") as src, gzip.open(str(raw) + ".gz", "wb") as dst:
            while chunk := src.read(1024 * 1024):
                dst.write(chunk)
        raw.unlink()
        summary["raw_sha256"] = digest
        result.append(summary)
        (ROOT / "runtime-results.json").write_text(json.dumps(result, indent=2) + "\n")
        print(
            "completed",
            batch,
            len(chosen),
            "mismatches",
            sum(len(s["mismatches"]) for s in summary["samples"]),
            flush=True,
        )
    subprocess.run(
        ["sudo", "python3", "/home/yaradec/verify_phase20_1.py"],
        check=True,
        stdout=(ROOT / "environment-after.json").open("w"),
    )


if __name__ == "__main__":
    main()
