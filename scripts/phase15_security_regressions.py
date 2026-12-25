"""Rerun preserved security/reliability checks into Phase 15 evidence only."""

from __future__ import annotations

import argparse
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "check", choices=["service", "retention", "faults", "independent8", "independent9"]
    )
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    names = {
        "service": "phase10_service_smoke.py",
        "retention": "phase12_retention_smoke.py",
        "faults": "phase12_faults.py",
        "independent8": "run_independent_checker_audit.py",
        "independent9": "run_phase9_independent_audit.py",
    }
    source_path = root / "scripts" / names[args.check]
    source = source_path.read_text()
    phase8_old = 'ROOT / "build" / "independent-checker" / "phase8-audit.json"'
    phase9_old = 'ROOT / "build" / "phase9" / "independent-verifier" / "report.json"'
    replacements = {
        "build/phase10/service-smoke.json": "build/phase15/service-smoke.json",
        "build/phase12/retention-smoke.json": "build/phase15/retention-smoke.json",
        "build/phase12/fault-injection.json": "build/phase15/fault-injection.json",
        phase8_old: 'ROOT / "build" / "phase15" / "independent8.json"',
        phase9_old: 'ROOT / "build" / "phase15" / "independent9.json"',
    }
    for old, new in replacements.items():
        source = source.replace(old, new)
    scope = {"__file__": str(source_path), "__name__": "phase15_rerun"}
    exec(compile(source, str(source_path), "exec"), scope)
    result = scope["main"]()
    if result:
        raise SystemExit(result)


if __name__ == "__main__":
    main()
