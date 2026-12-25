"""Portable benign legacy, import, model and public-signature replay."""

import hashlib
import json
import subprocess
from pathlib import Path

from yaradec.binary.parser import parse_compiled_file, read_c_string
from yaradec.disassembler.decoder import disassemble
from yaradec.legacy.v19 import recover
from yaradec.reconstruction.constrained import OUTPUTS, TokenTrie
from yaradec.verification.operator_repair import score


def run(root: Path, out: Path, compiler_checks: bool):
    fixtures = root / "fixtures/legacy"
    names = [
        "boolean",
        "numeric",
        "literal",
        "regex",
        "hex",
        "quantifier",
        "reference",
        "module",
        "external",
        "namespaces",
    ]
    rows = []
    manifests = []
    for name in names:
        result = recover((fixtures / (name + ".yarc")).read_bytes())
        assert result.complete
        lines = []
        for index, (namespace, source) in enumerate(result.source_bundle().items()):
            filename = f"legacy-{name}-{index}.yar"
            (out / filename).write_text(source)
            lines.append(f"{namespace}\t/work/{filename}\n")
        manifest = "legacy-" + name + ".tsv"
        (out / manifest).write_text("".join(lines))
        manifests.append((name, manifest))
        identical = (fixtures / (name + ".yarc")).read_bytes() == (
            fixtures / (name + "-recovered.yarc")
        ).read_bytes()
        assert identical == (name != "regex")
        rows.append(
            {
                "fixture": name,
                "complete": True,
                "saved_byte_identical": identical,
                "compiler": "NOT_RUN",
            }
        )
    for name in ("loop", "zero_quantifier"):
        assert not recover((fixtures / (name + ".yarc")).read_bytes()).complete
    if compiler_checks:
        command = [
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            "-v",
            f"{out}:/work",
            "-v",
            f"{fixtures}:/fixtures:ro",
            "-v",
            f"{root / 'scripts'}:/scripts:ro",
            "yaradec-yara:4.2.0-phase22",
            "sh",
            "-ec",
            (
                'test "$(git -C /src/yara420 rev-parse HEAD)" = 136794355c51242b595af'
                "42309a234846d534e8b; "
            )
            + (
                "cc -I/opt/yara420/include /scripts/phase19_nscompile.c -L/opt/yara42"
                "0/lib -lyara -o /tmp/nscompile; "
            )
            + "; ".join(
                f"/tmp/nscompile /work/legacy-{name}.yarc /work/{manifest} /fixtures/defines.tsv"
                for name, manifest in manifests
            ),
        ]
        result = subprocess.run(command, capture_output=True, text=True, timeout=120)
        (out / "legacy-compile.log").write_text(result.stdout + result.stderr)
        result.check_returncode()
        for row in rows:
            name = row["fixture"]
            candidate = out / ("legacy-" + name + ".yarc")
            assert candidate.read_bytes() == (fixtures / (name + "-recovered.yarc")).read_bytes()
            row["compiler"] = "PASS"
    sequences = {}
    for path in (root / "fixtures/imports").glob("*.yarc"):
        arena = parse_compiled_file(path.read_bytes())
        sequences[path.stem] = [
            read_c_string(arena, i.reference, limit=1024)
            for i in disassemble(arena)
            if i.name == "OP_IMPORT"
        ]
    assert sequences["order-left"] == list(reversed(sequences["order-right"]))
    assert sequences["duplicate-right"] == sequences["duplicate-left"] * 2
    model = root / "model-phase23"
    data = {r["id"]: r for r in map(json.loads, (model / "heldout.jsonl").read_text().splitlines())}
    expected = json.loads((model / "evaluation.json").read_text())["summaries"]["heldout"]
    replay = {}
    for path in (model / "outputs/heldout").glob("*.jsonl"):
        counts = {
            "schema_valid": 0,
            "correct_abstention": 0,
            "semantic_gate": 0,
            "compiler_verified_repair": 0,
        }
        for output in map(json.loads, path.read_text().splitlines()):
            record = data[output["id"]]
            observed = score(output["output"], record["problem"])
            for key in ("schema_valid", "correct_abstention", "semantic_gate"):
                counts[key] += observed[key]
            if observed.get("candidate_condition"):
                key = hashlib.sha256(observed["candidate_condition"].encode()).hexdigest()
                candidate = model / "compiled-proposals" / (key + ".yarc")
                original = (
                    model
                    / "compiled-witnesses"
                    / Path(record["witness_sources"][0]["path"]).with_suffix(".yarc").name
                )
                if observed["semantic_gate"] and candidate.read_bytes() == original.read_bytes():
                    counts["compiler_verified_repair"] += 1
        assert all(value == expected[path.stem][key] for key, value in counts.items())
        replay[path.stem] = counts
    trie = TokenTrie([[ord(c) for c in text] for text in OUTPUTS], eos=1000, prompt=[42])
    for text in OUTPUTS:
        path = [ord(c) for c in text]
        for index, token in enumerate(path):
            assert token in trie.allowed(path[:index])
        assert trie.accepts([*path, 1000])
    try:
        trie.allowed([ord("`")])
    except ValueError:
        pass
    else:
        raise AssertionError("invalid path accepted")
    signatures = []
    public = root / "attestation/attestation-signing-public.pem"
    for name in ("module-probe", "legacy-runtime"):
        folder = root / "attestation-phase23" / name
        record = json.loads((folder / "attestation.json").read_text())
        assert hashlib.sha256(public.read_bytes()).hexdigest() == record["signing_key_sha256"]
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
        assert subprocess.run(command, capture_output=True, timeout=10).returncode == 0
        signatures.append(
            {
                "image": record["image_digest"],
                "signature_verified": True,
                "current_host_authorized": False,
            }
        )
    return {
        "legacy": rows,
        "import_sequences": sequences,
        "saved_model_replay": replay,
        "token_trie_languages": 7,
        "signatures": signatures,
        "native_phase23_replay": "SAVED_EVIDENCE_ONLY",
        "scope": (
            "Benign controls; optional legacy compilation only. Fresh native jobs"
            " require current host-specific trust."
        ),
    }
