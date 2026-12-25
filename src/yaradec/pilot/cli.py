"""Installed contributor commands; no repository scripts or third-party uploads."""

from __future__ import annotations

import argparse
import json
import platform
import sys
from pathlib import Path
from typing import Any

from yaradec import __version__
from yaradec.pilot import records, workflow
from yaradec.verification.sandbox import status


def add_commands(commands: Any) -> None:
    pilot = commands.add_parser("pilot", help="private external-validation workflow")
    sub = pilot.add_subparsers(dest="pilot_command", required=True)
    sub.add_parser("doctor").set_defaults(func=run)
    p = sub.add_parser("evaluate")
    p.add_argument("file", type=Path)
    p.add_argument("--mode", choices=["local"], default="local")
    p.add_argument("--provenance", type=Path, required=True)
    p.add_argument("--ledger", type=Path, default=Path(".yaradec-pilot"))
    p.add_argument("--exact", action="store_true")
    p.add_argument("--post-adaptation")
    p.set_defaults(func=run)
    p = sub.add_parser("export")
    p.add_argument("attempt", type=Path)
    p.add_argument("--consent", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    p.set_defaults(func=run)
    p = sub.add_parser("validate")
    p.add_argument("bundle", type=Path)
    p.set_defaults(func=run)
    p = sub.add_parser("reveal")
    p.add_argument("attempt", type=Path)
    p.add_argument("--source-bundle", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    p.set_defaults(func=run)
    for name in ("sessions", "cohort"):
        p = sub.add_parser(name)
        p.add_argument("directory", type=Path)
        p.add_argument("--output", type=Path, required=True)
        p.set_defaults(func=run)


def run(args: argparse.Namespace) -> int:
    try:
        command = args.pilot_command
        if command == "doctor":
            print(
                json.dumps(
                    {
                        "schema": "yaradec.pilot-doctor/v1",
                        "version": __version__,
                        "python": platform.python_version(),
                        "static_ready": True,
                        "native": status().to_dict(),
                        "external_transfer": False,
                    }
                )
            )
        elif command == "evaluate":
            root = workflow.evaluate(
                args.file,
                args.provenance,
                args.ledger,
                exact=args.exact,
                adaptation=args.post_adaptation,
            )
            print(json.dumps({"attempt_directory": str(root), "sealed": True, "exported": False}))
        elif command == "export":
            workflow.export_bundle(args.attempt, args.consent, args.output)
            print(json.dumps({"bundle": str(args.output), "shared": False}))
        elif command == "validate":
            workflow.validate_bundle(workflow.load(args.bundle))
            print(json.dumps({"integrity_valid": True, "scientific_claims_verified": False}))
        elif command == "reveal":
            workflow.reveal(args.attempt, args.source_bundle, args.output)
            print(json.dumps({"review": str(args.output)}))
        elif command in {"sessions", "cohort"}:
            if not args.directory.is_dir():
                raise ValueError("record directory does not exist")
            result = getattr(records, command)(args.directory)
            workflow.exclusive(args.output, result)
            print(json.dumps(result))
        return 0
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(
            json.dumps(
                {
                    "status": "PILOT_REQUEST_REJECTED",
                    "category": type(exc).__name__,
                    "detail": str(exc),
                }
            ),
            file=sys.stderr,
        )
        return 1
