"""Rerun preserved deployment checks into Phase 16 evidence only."""

from __future__ import annotations

import argparse
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("check", choices=["service", "retention", "faults"])
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    names = {
        "service": "phase10_service_smoke.py",
        "retention": "phase12_retention_smoke.py",
        "faults": "phase12_faults.py",
    }
    source_path = root / "scripts" / names[args.check]
    source = source_path.read_text()
    replacements = {
        "build/phase10/service-smoke.json": "build/phase16/service-smoke.json",
        "build/phase12/retention-smoke.json": "build/phase16/retention-smoke.json",
        "build/phase12/fault-injection.json": "build/phase16/fault-injection.json",
    }
    for old, new in replacements.items():
        source = source.replace(old, new)
    scope = {"__file__": str(source_path), "__name__": "phase16_rerun"}
    exec(compile(source, str(source_path), "exec"), scope)
    result = scope["main"]()
    if result:
        raise SystemExit(result)


if __name__ == "__main__":
    main()
