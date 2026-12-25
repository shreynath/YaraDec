"""Read-only release inventory and trust replay; disposable signing controls; OSV query."""

import hashlib
import io
import json
import platform
import subprocess
import tempfile
import urllib.request
import zipfile
from datetime import UTC, datetime
from pathlib import Path

from scripts.verify_release import verify

from yaradec.verification.attestation import AttestationError
from yaradec.verification.trust import trusted_attestation

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "build/phase26/final"


def save(name, data):
    (OUT / name).write_text(json.dumps(data, indent=2) + "\n")


def main():
    now = datetime.now(UTC)
    baseline = json.loads((ROOT / "build/phase26/baseline/manifest.json").read_text())
    historical = {n: h for n, h in baseline["files"].items() if n.startswith("build/phase25/")}
    changed = [
        n for n, h in historical.items() if hashlib.sha256((ROOT / n).read_bytes()).hexdigest() != h
    ]
    assert not changed, changed
    save("baseline-preserved.json", {"status": "PASS", "historical_files": len(historical)})
    current = ROOT / "build/phase26/native/current"
    records = []
    for version in ("4.5.8", "4.5.2", "4.2.0"):
        directory = current / ("signed-" + version)
        raw = json.loads((directory / "attestation.json").read_text())
        kwargs = {
            "expected_image": raw["image_digest"],
            "expected_policy": raw["security_policy_digest"],
            "runtime_version": raw["runtime_version"],
            "host_architecture": raw["host_architecture"],
            "host_kernel": raw["host_kernel"],
        }
        args = (
            directory / "attestation.json",
            directory / "attestation.sig",
            current / "validation-trust.json",
            raw["execution_binding"],
        )
        assert trusted_attestation(
            *args, now=datetime.fromisoformat(raw["last_successful_verification"]), **kwargs
        ).accepted
        try:
            trusted_attestation(*args, now=now, **kwargs)
        except AttestationError as exc:
            status = str(exc)
        else:
            status = "HISTORICAL_BINDING_ACCEPTED_NOT_LIVE_HOST_AUTHORIZATION"
        records.append(
            {"image": version, "signature_at_recorded_time": "PASS", "current_time_replay": status}
        )
    launch = json.loads((ROOT / "build/phase26/native/vm-launch-command.json").read_text())
    missing = []
    for item in launch:
        for value in item.split(","):
            if value.startswith("file="):
                path = Path(value[5:])
                if not path.is_absolute():
                    path = ROOT / path
                if not path.exists():
                    missing.append(str(path).replace(str(ROOT), "$PROJECT"))
    save(
        "native-current-check.json",
        {
            "checked_at": now.isoformat(),
            "records": records,
            "missing_vm_launch_files": missing,
            "live_host_qualification": "BLOCKED",
            "private_keys_read_or_exported": False,
            "trust_modified": False,
            "module_probe": "historical crash-containment failure; unsigned",
        },
    )
    archive = OUT / "yaradec-0.5.0rc3-offline-macos-arm64.zip"
    inventory, native, notices, findings = [], [], [], []

    def inspect(data, prefix, depth=0):
        assert depth < 5
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for info in z.infolist():
                if info.is_dir():
                    continue
                name = prefix + info.filename
                body = z.read(info)
                inventory.append(
                    {
                        "path": name,
                        "bytes": len(body),
                        "sha256": hashlib.sha256(body).hexdigest(),
                        "mode": oct(info.external_attr >> 16),
                    }
                )
                if any(x in name for x in ("__pycache__", ".venv/", ".ruff_cache", ".DS_Store")):
                    findings.append({"path": name, "kind": "unexpected_cache"})
                if b"/Users/" in body or b"/home/" in body:
                    findings.append({"path": name, "kind": "path_string_review"})
                if info.filename.endswith((".whl", ".zip")):
                    inspect(body, name + "!", depth + 1)
                if "license" in name.lower() or "sbom" in name.lower():
                    notices.append(name)
                if info.filename.endswith((".so", ".dylib")):
                    with tempfile.TemporaryDirectory() as d:
                        p = Path(d) / Path(info.filename).name
                        p.write_bytes(body)
                        row = {"path": name}
                        for label, argv in (
                            ("file", ["file", "-b", str(p)]),
                            ("libraries", ["otool", "-L", str(p)]),
                            ("signature", ["codesign", "-dv", "--verbose=4", str(p)]),
                        ):
                            r = subprocess.run(argv, capture_output=True, text=True)
                            row[label] = {
                                "exit": r.returncode,
                                "output": (r.stdout + r.stderr).replace(d, "$TEMP"),
                            }
                        native.append(row)

    inspect(archive.read_bytes(), "")
    save("package-files.json", inventory)
    save("native-binaries.json", native)
    save(
        "package-audit.json",
        {
            "integrity": verify(archive),
            "files_recursively": len(inventory),
            "native_count": len(native),
            "notices": notices,
            "review_findings": findings,
            "python_interpreter_bundled": False,
            "model_weights_bundled": False,
            "platform": platform.platform(),
        },
    )
    # TEST ONLY keys generated in a disposable directory, never preserved or uploaded.
    with tempfile.TemporaryDirectory(prefix="yaradec-sign-control-") as d:
        p = Path(d)
        logs = []
        commands = [
            ["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(p / "test.key")],
            ["openssl", "pkey", "-in", str(p / "test.key"), "-pubout", "-out", str(p / "test.pub")],
            [
                "openssl",
                "pkeyutl",
                "-sign",
                "-rawin",
                "-inkey",
                str(p / "test.key"),
                "-in",
                str(archive),
                "-out",
                str(p / "test.sig"),
            ],
            [
                str(ROOT / ".venv/bin/python"),
                str(ROOT / "scripts/verify_release.py"),
                str(archive),
                "--signature",
                str(p / "test.sig"),
                "--trusted-public-key",
                str(p / "test.pub"),
            ],
        ]
        for argv in commands:
            r = subprocess.run(argv, text=True, capture_output=True)
            logs.append(
                {
                    "argv": [a.replace(d, "$TEMP") for a in argv],
                    "exit": r.returncode,
                    "stdout": r.stdout,
                    "stderr": r.stderr,
                }
            )
            assert r.returncode == 0, logs[-1]
        (p / "test.sig").write_bytes(bytes(64))
        rejected = subprocess.run(commands[-1], capture_output=True, text=True)
        assert rejected.returncode == 2
        # Local ad-hoc code-signing exercises the toolchain, not Developer ID/Gatekeeper.
        (p / "benign.c").write_text("int main(void) { return 0; }\n")
        for argv in (
            ["cc", str(p / "benign.c"), "-o", str(p / "benign")],
            ["codesign", "--force", "--sign", "-", str(p / "benign")],
            ["codesign", "--verify", "--strict", str(p / "benign")],
        ):
            r = subprocess.run(argv, text=True, capture_output=True)
            assert r.returncode == 0, r.stderr
        save(
            "signing-controls.json",
            {
                "test_only": True,
                "commands": logs,
                "corrupt_signature_exit": rejected.returncode,
                "adhoc_signature_verification": "PASS",
                "developer_id": "NOT_PROVIDED",
                "notarization": "NOT_SUBMITTED",
                "gatekeeper": "NOT_QUALIFIED",
                "production_manifest_signature": "BLOCKED_NO_TRUSTED_KEY",
            },
        )
    packages = json.loads((OUT / "release/license-inventory.json").read_text())
    unique = sorted(
        {(r["name"], r["version"]) for r in packages if not r["name"].startswith("yaradec")}
    )
    query = {
        "queries": [{"package": {"ecosystem": "PyPI", "name": n}, "version": v} for n, v in unique]
    }
    request = urllib.request.Request(
        "https://api.osv.dev/v1/querybatch",
        data=json.dumps(query).encode(),
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=40) as response:
            result = json.load(response)
        assert len(result["results"]) == len(unique)
        status = (
            "FINDINGS"
            if any(r.get("vulns") or r.get("next_page_token") for r in result["results"])
            else "NO_REPORTED_FINDINGS"
        )
    except Exception as exc:
        result, status = {"error_type": type(exc).__name__}, "UNAVAILABLE"
    save(
        "vulnerability-check.json",
        {
            "checked_at": now.isoformat(),
            "request": query,
            "response": result,
            "status": status,
            "scope": ("shipped PyPI dependencies and build tools only; no proof of absence; "
                  "nested native components not exhaustively scanned"),
        },
    )
    print(
        json.dumps(
            {
                "baseline": "PASS",
                "inventory": len(inventory),
                "native": len(native),
                "vulnerability_status": status,
                "trust": records,
            }
        )
    )


if __name__ == "__main__":
    main()
