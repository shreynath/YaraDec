#!/usr/bin/env python3
"""Verify the canonical exact-4.5.8 zero-rule artifact against corpus cases."""

from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path

from yaradec.pipeline import recover_bytes

ROOT = Path(__file__).resolve().parents[1]
TARGET_HASH = "7a1cc6e69d0a74639351e32e3fcf3b91776e4cbad4d4e7ac0c7082a91f2db723"


def main() -> int:
    output_root = ROOT / "build/empty-artifact"
    output_root.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "-v",
            f"{ROOT}:/workspace",
            "-w",
            "/workspace",
            "yaradec-yara:4.5.8",
            "bash",
            "-lc",
            (
                "yarac research/empty_artifact/comment_only.yar "
                "build/empty-artifact/comment-only.yarc && "
                "yarac research/empty_artifact/import_only.yar "
                "build/empty-artifact/import-only.yarc && "
                "yarac -d external_flag=true "
                "research/empty_artifact/comment_only.yar "
                "build/empty-artifact/external-only.yarc"
            ),
        ],
        check=True,
    )
    output = output_root / "comment-only.yarc"
    data = output.read_bytes()
    recovery = recover_bytes(data)
    digest = hashlib.sha256(data).hexdigest()
    report = {
        "schema_version": 1,
        "compiler": "YARA 4.5.8 commit 84b0e3cc0e42f8f8e6b84d19c97ec3ac6ff8aee8",
        "sha256": digest,
        "matches_all_six_corpus_artifacts": digest == TARGET_HASH,
        "summary": {
            "rules": recovery.ruleset.summary.num_rules,
            "strings": recovery.ruleset.summary.num_strings,
            "namespaces": recovery.ruleset.summary.num_namespaces,
        },
        "namespace_names": recovery.ruleset.namespaces,
        "imports": recovery.conditions.imports,
        "externals": [item.identifier for item in recovery.ruleset.externals],
        "opcodes": [item.name for item in recovery.instructions],
        "classified_as_empty_compiled_artifact": recovery.empty_artifact is not None,
        "counts_as_recovered_rule_file": recovery.complete,
        "controlled_variants": [
            _variant(output_root / f"{name}.yarc", name)
            for name in ("comment-only", "import-only", "external-only")
        ],
    }
    report_path = ROOT / "build/empty-artifact/report.json"
    report_path.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    return 0 if report["matches_all_six_corpus_artifacts"] else 1


def _variant(path: Path, name: str) -> dict[str, object]:
    data = path.read_bytes()
    recovery = recover_bytes(data)
    return {
        "name": name,
        "sha256": hashlib.sha256(data).hexdigest(),
        "imports": recovery.conditions.imports,
        "externals": [item.identifier for item in recovery.ruleset.externals],
        "opcodes": [item.name for item in recovery.instructions],
        "empty_compiled_artifact": recovery.empty_artifact is not None,
    }


if __name__ == "__main__":
    raise SystemExit(main())
