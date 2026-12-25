"""Portable install-to-cleanup workflow using only installed commands and bundled examples."""

import argparse
import json
import os
import shutil
import subprocess
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--workspace", type=Path, required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    args = parser.parse_args()
    work = args.workspace.resolve()
    work.mkdir(mode=0o700)
    command = str(args.bin.resolve() / "yaradec")
    env = {
        k: v for k, v in os.environ.items() if k != "PYTHONPATH" and not k.startswith("YARADEC_")
    }
    records = []

    def run(label, argv, expected=0):
        value = subprocess.run(
            [command, *argv], cwd=work, env=env, text=True, capture_output=True, timeout=90
        )
        assert value.returncode == expected, (label, value.returncode, value.stdout, value.stderr)
        records.append(
            {
                "step": label,
                "exit": value.returncode,
                "status": "PASS",
                "argv": ["$VENV/bin/yaradec", *argv],
                "cwd": "$WORK",
                "stdout": value.stdout.replace(str(work), "$WORK"),
                "stderr": value.stderr.replace(str(work), "$WORK"),
                "generated_files": [
                    {
                        "path": str(p.relative_to(work)),
                        "bytes": p.stat().st_size,
                        "mode": oct(p.stat().st_mode & 0o777),
                    }
                    for p in sorted(work.rglob("*"))
                    if p.is_file()
                ],
            }
        )
        return value.stdout

    try:
        diag = json.loads(run("diagnostics", ["diagnose"]))
        assert not diag["network_used"]
        run("capabilities", ["capabilities"])
        run("benign_fixture", ["demo", "--output-dir", "demo"])
        run("identify", ["detect", "demo/demo.yarc", "--output", "results", "--json"])
        recovered = json.loads(
            run("recover", ["analyze", "demo/demo.yarc", "--output", "results", "--json"])
        )
        assert recovered["recoveries"] and all(
            r["status"] == "RECONSTRUCTED" for r in recovered["recoveries"]
        )
        assert all(
            r.get("verification", {}).get("status") != "VERIFIED" for r in recovered["recoveries"]
        )
        ident = recovered["result_id"]
        run("inspect_status", ["report", ident, "--store", "results"])
        run(
            "save_source",
            ["export", ident, "--store", "results", "--format", "yara", "--output", "recovered"],
        )
        assert list((work / "recovered").glob("*.yar"))
        blocked = json.loads(
            run(
                "native_unavailable",
                ["analyze", "demo/demo.yarc", "--output", "results", "--verify", "exact", "--json"],
                2,
            )
        )
        assert all(
            r["verification"]["status"] == "ISOLATION_UNAVAILABLE" for r in blocked["recoveries"]
        )
        run("crypto_demo", ["crypto", "demo", "--output-dir", "crypto-demo"])
        info = json.loads(run("inspect_crypto", ["crypto", "inspect", "crypto-demo/hybrid.json"]))
        assert info["integrity"] == "NOT_VERIFIED"
        result = json.loads(
            run(
                "authorized_decrypt",
                [
                    "crypto",
                    "decrypt",
                    "crypto-demo/hybrid.json",
                    "--key-file",
                    "crypto-demo/TEST-ONLY-private.pem",
                    "--authorize",
                    "--output",
                    "plain.txt",
                ],
            )
        )
        assert result["authenticated"]
        assert (work / "plain.txt").read_bytes() == (
            work / "crypto-demo/expected-BENIGN.txt"
        ).read_bytes()
        run(
            "tamper_rejected",
            [
                "crypto",
                "decrypt",
                "crypto-demo/tampered.json",
                "--key-file",
                "crypto-demo/TEST-ONLY-private.pem",
                "--authorize",
                "--output",
                "rejected.txt",
            ],
            2,
        )
        assert not (work / "rejected.txt").exists()
        run(
            "overwrite_rejected",
            [
                "crypto",
                "decrypt",
                "crypto-demo/hybrid.json",
                "--key-file",
                "crypto-demo/TEST-ONLY-private.pem",
                "--authorize",
                "--output",
                "plain.txt",
            ],
            2,
        )
    finally:
        shutil.rmtree(work)
    assert not work.exists()
    records.append({"step": "remove_generated_files", "status": "PASS"})
    args.evidence.write_text(
        json.dumps(
            {
                "schema": "yaradec.phase26-first-user/v1",
                "status": "PASS",
                "steps": records,
                "internal_development_paths_required": False,
                "model_required": False,
                "cleanup": "COMPLETE",
            },
            indent=2,
        )
        + "\n"
    )
    print(json.dumps({"status": "PASS", "steps": len(records), "cleanup": "COMPLETE"}))


if __name__ == "__main__":
    main()
