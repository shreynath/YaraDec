"""Production commands supplement, rather than replace, research commands."""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from yaradec.production.backends import BACKENDS
from yaradec.production.models import PROFILES
from yaradec.production.runner import InputError, analyze_file, batch
from yaradec.production.storage import Store, atomic_write, atomic_write_new


def add_commands(commands: Any) -> None:
    p = commands.add_parser(
        "decompile",
        help="safely reconstruct YARA source in one step",
        description=(
            "Recover canonical YARA source in an isolated worker. A single default "
            "namespace is written to stdout or --output; multi-artifact and named-namespace "
            "results require --bundle. Partial recovery never emits source."
        ),
    )
    p.add_argument("path", type=Path)
    destination = p.add_mutually_exclusive_group()
    destination.add_argument("--output", "-o", type=Path, help="write one source file")
    destination.add_argument(
        "--bundle", type=Path, help="write source files and a namespace manifest"
    )
    p.add_argument("--profile", choices=PROFILES, default="interactive")
    p.set_defaults(func=decompile)
    for name in ("detect", "extract", "analyze", "batch"):
        p = commands.add_parser(name, help=f"bounded production {name}")
        p.add_argument("path", type=Path)
        p.add_argument("--output", "-o", type=Path, default=Path(".yaradec"))
        p.add_argument("--profile", choices=PROFILES, default="interactive")
        p.add_argument("--json", action="store_true")
        p.add_argument("--verify", choices=("none", "exact"), default="none")
        p.add_argument("--workers", type=int, default=2)
        p.add_argument("--recursive", action="store_true")
        p.add_argument("--no-resume", action="store_true")
        p.set_defaults(func=run)
    p = commands.add_parser("versions", help="backend compatibility declarations")
    p.add_argument("--json", action="store_true")
    p.set_defaults(
        func=lambda args: print(json.dumps([b.to_dict() for b in BACKENDS], indent=2)) or 0
    )
    for name in ("report", "export"):
        p = commands.add_parser(name, help=f"{name} a persisted analysis")
        p.add_argument("artifact_id")
        p.add_argument("--store", type=Path, default=Path(".yaradec"))
        p.add_argument("--format", choices=("json", "yara"), default="json")
        p.add_argument("--output", "-o", type=Path)
        p.set_defaults(func=export)


def _complete_sources(result: dict[str, Any]) -> list[dict[str, Any]]:
    if result.get("status") != "SUPPORTED_COMPILED_YARA":
        raise ValueError(f"input status is {result.get('status', 'UNKNOWN')}")
    recoveries = result.get("recoveries")
    if not isinstance(recoveries, list) or not recoveries:
        raise ValueError("no compiled YARA artifact was recovered")
    if any(item.get("status") != "RECONSTRUCTED" for item in recoveries):
        statuses = ", ".join(str(item.get("status", "UNKNOWN")) for item in recoveries)
        raise ValueError(f"complete source is unavailable ({statuses})")
    if any(not isinstance(item.get("sources"), dict) or not item["sources"] for item in recoveries):
        raise ValueError("recovery produced no source")
    return recoveries


def _write_bundle(destination: Path, recoveries: list[dict[str, Any]]) -> int:
    if destination.exists():
        raise ValueError("bundle destination already exists")
    destination.mkdir(parents=True, mode=0o700)
    manifest: list[dict[str, Any]] = []
    for artifact_index, recovered in enumerate(recoveries):
        for namespace_index, (namespace, source) in enumerate(recovered["sources"].items()):
            filename = f"artifact-{artifact_index}-namespace-{namespace_index}.yar"
            atomic_write(destination / filename, source.encode())
            manifest.append(
                {
                    "artifact_id": recovered["artifact_id"],
                    "namespace": namespace,
                    "file": filename,
                    "requirements": recovered["compilation_manifest"],
                }
            )
    atomic_write(destination / "manifest.json", (json.dumps(manifest, indent=2) + "\n").encode())
    return len(manifest)


def decompile(args: argparse.Namespace) -> int:
    """Expose the original product goal as a safe, direct CLI workflow."""
    try:
        with tempfile.TemporaryDirectory(prefix="yaradec-decompile-") as temporary:
            result = analyze_file(
                args.path,
                Path(temporary),
                PROFILES[args.profile],
                verify="none",
                mode="analyze",
                resume=False,
            )
            recoveries = _complete_sources(result)

        if args.bundle is not None:
            count = _write_bundle(args.bundle, recoveries)
            print(f"wrote {count} source file(s) and manifest to {args.bundle}", file=sys.stderr)
            return 0

        if len(recoveries) != 1 or list(recoveries[0]["sources"]) != ["default"]:
            raise ValueError("multiple artifacts or namespaces require --bundle DIRECTORY")
        source = recoveries[0]["sources"]["default"]
        if args.output is None:
            print(source, end="" if source.endswith("\n") else "\n")
        else:
            atomic_write_new(args.output, source.encode())
            print(f"wrote {args.output}", file=sys.stderr)
        return 0
    except (ValueError, OSError) as exc:
        print(f"error: decompilation failed: {exc}", file=sys.stderr)
        return 2


def inputs(path: Path, recursive: bool, manifest: bool) -> Iterator[Path | InputError]:
    if path.is_dir():
        if path.is_symlink():
            raise ValueError("symlink directory rejected")
        for root, directories, files in os.walk(path, followlinks=False):
            directories[:] = sorted(
                d for d in directories if not (Path(root) / d).is_symlink() and d != ".yaradec"
            )
            for name in sorted(files):
                item = Path(root) / name
                if item.is_file() and not item.is_symlink():
                    yield item
            if not recursive:
                break
    elif manifest:
        # One JSON object per line: {"path": "..."}; relative to the manifest.
        with path.open() as stream:
            for number, line in enumerate(stream, 1):
                if not line.strip():
                    continue
                try:
                    entry = json.loads(line)
                    item = Path(entry["path"])
                    yield item if item.is_absolute() else path.parent / item
                except (ValueError, TypeError, KeyError) as exc:
                    yield InputError(number, type(exc).__name__)
    else:
        yield path


def accepted(result: dict[str, Any]) -> bool:
    recoveries = result.get("recoveries", [])
    return (
        result.get("status") == "SUPPORTED_COMPILED_YARA"
        and all(r["status"] in ("RECONSTRUCTED", "EMPTY_ARTIFACT") for r in recoveries)
        and (
            result.get("verify_requested") != "exact"
            or all(r.get("verification", {}).get("status") == "VERIFIED" for r in recoveries)
        )
    )


def run(args: argparse.Namespace) -> int:
    policy = PROFILES[args.profile]
    try:
        if args.command == "batch" or args.path.is_dir():
            if args.path.is_dir() and args.command != "batch" and not args.recursive:
                raise ValueError("directory analysis requires --recursive")
            failed = False
            for result in batch(
                inputs(
                    args.path,
                    args.recursive or args.command == "batch",
                    args.command == "batch" and args.path.is_file(),
                ),
                args.output,
                policy,
                args.workers,
                args.verify,
                not args.no_resume,
            ):
                print(json.dumps(result), flush=True)
                failed |= not accepted(result)
            return 2 if failed else 0
        result = analyze_file(
            args.path, args.output, policy, args.verify, args.command, not args.no_resume
        )
        print(
            json.dumps(result, indent=2)
            if args.json
            else f"{result['status']}  result={result.get('result_id', 'none')} "
            f"recoveries={len(result.get('recoveries', []))}"
        )
        return 0 if accepted(result) else 2
    except (ValueError, OSError) as exc:
        print(json.dumps({"status": "INVALID_REQUEST", "detail": str(exc)}), file=sys.stderr)
        return 1


def export(args: argparse.Namespace) -> int:
    try:
        result = Store(args.store).result(args.artifact_id)
        if args.format == "json":
            text = json.dumps(result, indent=2) + "\n"
            if args.output:
                atomic_write(args.output, text.encode())
            else:
                print(text, end="")
        else:
            recoveries = result.get("recoveries", [])
            if not recoveries or any(r["status"] != "RECONSTRUCTED" for r in recoveries):
                raise ValueError("complete reconstructed source is unavailable")
            if args.output is None:
                if len(recoveries) != 1 or len(recoveries[0]["sources"]) != 1:
                    raise ValueError("namespace bundle requires --output DIRECTORY")
                if list(recoveries[0]["sources"]) != ["default"]:
                    raise ValueError("named namespace requires --output DIRECTORY")
                print(recoveries[0]["sources"]["default"], end="")
            else:
                manifest = []
                for i, recovered in enumerate(recoveries):
                    for j, (namespace, source) in enumerate(recovered["sources"].items()):
                        filename = f"artifact-{i}-namespace-{j}.yar"
                        atomic_write(args.output / filename, source.encode())
                        manifest.append(
                            {
                                "artifact_id": recovered["artifact_id"],
                                "namespace": namespace,
                                "file": filename,
                                "requirements": recovered["compilation_manifest"],
                            }
                        )
                atomic_write(args.output / "manifest.json", json.dumps(manifest, indent=2).encode())
        return 0
    except (ValueError, OSError) as exc:
        print(json.dumps({"status": "EXPORT_FAILED", "detail": str(exc)}), file=sys.stderr)
        return 1
