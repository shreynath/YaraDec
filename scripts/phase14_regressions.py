"""Run existing owned-deployment checks with new output destinations only."""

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
    path = root / "scripts" / names[args.check]
    source = path.read_text()
    phase8_old = 'ROOT / "build" / "independent-checker" / "phase8-audit.json"'
    phase9_old = 'ROOT / "build" / "phase9" / "independent-verifier" / "report.json"'
    replacements = {
        "build/phase10/service-smoke.json": "build/phase14/service-smoke.json",
        "build/phase12/retention-smoke.json": "build/phase14/retention-smoke.json",
        "build/phase12/fault-injection.json": "build/phase14/fault-injection.json",
        phase8_old: 'ROOT / "build" / "phase14" / "independent8.json"',
        phase9_old: 'ROOT / "build" / "phase14" / "independent9.json"',
    }
    for old, new in replacements.items():
        source = source.replace(old, new)
    scope = {"__file__": str(path), "__name__": "phase14_rerun"}
    exec(compile(source, str(path), "exec"), scope)
    result = scope["main"]()
    if result:
        raise SystemExit(result)


if __name__ == "__main__":
    main()
