"""Render a namespace-aware Mailstrix source bundle.

Recovered source stays under build/, which is gitignored. The manifest records
counts and hashes, not a second copy of the rule text.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from collections import Counter, defaultdict
from dataclasses import replace
from pathlib import Path

sys.path.insert(0, "src")

from yaradec.analysis.expressions import Expr
from yaradec.limits import LARGE_ARTIFACT
from yaradec.pipeline import recover_bytes
from yaradec.reconstruction.source import render_rules

ARTIFACT = Path(
    "build/phase16/public-artifacts/objects/sha256/f4/"
    "f4a8624adcff972e6695672196d3c58c78595527685ea22e5a27402234522700"
)
OUT = Path("build/phase18/mailstrix-bundle")
SAFE = re.compile(r"[^A-Za-z0-9._-]+")


def _walk_rules(node: Expr, found: list[str]) -> None:
    if node.kind == "rule" and isinstance(node.value, str):
        found.append(node.value)
    for child in node.args:
        _walk_rules(child, found)


def main() -> None:
    global OUT
    if len(sys.argv) == 2:
        OUT = Path(sys.argv[1])
    data = ARTIFACT.read_bytes()
    recovery = recover_bytes(
        data,
        retain_pattern_evidence=False,
        max_file_bytes=LARGE_ARTIFACT.max_file_bytes,
        max_relocations=LARGE_ARTIFACT.max_relocations,
        max_instructions=4_000_000,
    )
    groups: dict[str, list[tuple[object, Expr]]] = defaultdict(list)
    for outcome in recovery.outcomes:
        if outcome.condition is None:
            continue
        groups[outcome.rule.namespace].append((outcome.rule, outcome.condition))
    names_by_ns: dict[str, set[str]] = {
        ns: {rule.identifier for rule, _ in pairs} for ns, pairs in groups.items()
    }
    all_names: dict[str, set[str]] = defaultdict(set)
    for ns, names in names_by_ns.items():
        for name in names:
            all_names[name].add(ns)
    OUT.mkdir(parents=True, exist_ok=True)
    source_dir = OUT / "namespaces"
    source_dir.mkdir(exist_ok=True)
    failures = []
    rendered_rules = 0
    cross_namespace_refs = 0
    ambiguous_refs = 0
    files = []
    for index, namespace in enumerate(sorted(groups)):
        kept = []
        for rule, condition in groups[namespace]:
            refs: list[str] = []
            _walk_rules(condition, refs)
            for name in refs:
                owners = all_names.get(name, set())
                if namespace not in owners and owners:
                    cross_namespace_refs += 1
                elif len(owners) > 1:
                    ambiguous_refs += 1
            try:
                render_rules(
                    recovery.conditions.imports,
                    [(replace(rule, namespace="default"), condition)],
                )
            except Exception as exc:
                failures.append(
                    {
                        "namespace": namespace,
                        "rule": rule.identifier,
                        "error": f"{type(exc).__name__}: {exc}"[:240],
                    }
                )
                continue
            kept.append((rule, condition))
        body = ""
        if kept:
            body = render_rules(
                recovery.conditions.imports,
                [(replace(rule, namespace="default"), condition) for rule, condition in kept],
            )
            rendered_rules += len(kept)
        digest = hashlib.sha256(body.encode()).hexdigest()
        slug = SAFE.sub("_", namespace)[:80] or "namespace"
        filename = f"{index:05d}-{digest[:12]}-{slug}.yar"
        path = source_dir / filename
        path.write_text(body)
        files.append(
            {
                "namespace": namespace,
                "file": filename,
                "rules_rendered": len(kept),
                "rules_failed": len(groups[namespace]) - len(kept),
                "sha256": digest,
                "bytes": len(body.encode()),
            }
        )
    manifest = {
        "schema": "yaradec.phase18-mailstrix-bundle/v1",
        "artifact_sha256": hashlib.sha256(data).hexdigest(),
        "all_rules_rendered": not failures and rendered_rules == len(recovery.outcomes),
        "fully_verified": False,
        "rules": len(recovery.outcomes),
        "expressions": sum(len(pairs) for pairs in groups.values()),
        "rendered_rules": rendered_rules,
        "failed_rules": len(failures),
        "namespaces_with_rules": len(groups),
        "cross_namespace_rule_references": cross_namespace_refs,
        "ambiguous_same_name_rule_references": ambiguous_refs,
        "imports": list(recovery.conditions.imports),
        "externals": [item.identifier for item in recovery.ruleset.externals],
        "failure_classes": dict(Counter(item["error"].split(":", 1)[0] for item in failures)),
        "failures": failures[:40],
        "files": files,
        "native_validation": "NOT_RUN_UNTRUSTED_ARTIFACT",
        "exact_recompilation": "NOT_RUN_UNTRUSTED_RECOVERED_SOURCE",
        "note": (
            "Each file is one compiled namespace. Rule text uses the default "
            "namespace because YARA namespace identity is a compiler input. "
            "Cross-namespace rule references are counted and not rewritten."
        ),
    }
    (OUT / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(
        json.dumps(
            {key: manifest[key] for key in manifest if key not in {"files", "failures"}},
            indent=2,
        )
    )
    print("failure sample", failures[:8])


if __name__ == "__main__":
    main()
