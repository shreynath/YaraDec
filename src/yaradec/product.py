"""Small installed product entry points; existing research/API/worker commands remain intact."""

from __future__ import annotations

import argparse
import importlib.util
import json
import platform
import sys
from importlib.resources import files
from pathlib import Path
from typing import Any

from yaradec import __version__
from yaradec.sdk import capabilities


def diagnostics() -> dict[str, Any]:
    return {
        "schema": "yaradec.diagnostics/v1",
        "version": __version__,
        "python": platform.python_version(),
        "platform": platform.system(),
        "architecture": platform.machine(),
        "core": "AVAILABLE_OFFLINE",
        "crypto": "INSTALLED" if importlib.util.find_spec("yaradec_crypto") else "NOT_INSTALLED",
        "model": "OPTIONAL_NOT_LOADED",
        "network_used": False,
        "native_verification": "NOT_AUTHORIZED_BY_DIAGNOSTIC",
        "next_step": "Exact native jobs need an accepted Linux host-specific attestation.",
    }


def add_commands(commands: Any) -> None:
    p = commands.add_parser("diagnose", help="offline installation check; no network or model load")
    p.set_defaults(func=lambda args: print(json.dumps(diagnostics(), indent=2)) or 0)
    p = commands.add_parser("capabilities", help="show supported operations and their limitations")
    p.set_defaults(func=lambda args: print(json.dumps(capabilities(), indent=2)) or 0)
    p = commands.add_parser("demo", help="export the bundled benign YARA installation control")
    p.add_argument("--output-dir", type=Path, required=True)
    p.set_defaults(func=_demo)
    p = commands.add_parser(
        "crypto", help="optional cryptographic inspection and authorized decryption", add_help=False
    )
    p.add_argument("crypto_args", nargs=argparse.REMAINDER)
    p.set_defaults(func=_crypto)


def _demo(args: argparse.Namespace) -> int:
    args.output_dir.mkdir(mode=0o700)
    for name in ("demo.yarc", "demo.yar", "DEMO.txt"):
        resource = files("yaradec.data").joinpath(name)
        (args.output_dir / name).write_bytes(resource.read_bytes())
    print(
        json.dumps(
            {
                "status": "DEMO_CREATED",
                "source": "PROJECT_AUTHORED_CONTROL",
                "verification": "NOT_RUN",
                "files": ["demo.yarc", "demo.yar", "DEMO.txt"],
            }
        )
    )
    return 0


def _crypto(args: argparse.Namespace) -> int:
    if importlib.util.find_spec("yaradec_crypto") is None:
        print(
            "Crypto is optional. Install yaradec[crypto] using the supplied offline wheelhouse.",
            file=sys.stderr,
        )
        return 2
    # Lazy optional import: the original recovery distribution needs no crypto dependency.
    from yaradec_crypto.cli import main

    return main(args.crypto_args)
