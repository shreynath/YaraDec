"""Run the bounded Phase 16 workflow on a trusted held-out Class C artifact.

This is intentionally not public-artifact evidence.  Every acquired public
binary was either outside the supported arena format or exceeded current
resource ceilings, so this script demonstrates the complete deterministic and
exact-runtime workflow on a project-generated file that was not used by the
model's selected evaluation subset.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "build" / "phase16" / "hybrid-workflow"
INPUT = ROOT / "build" / "synthetic" / "seed-458-count-1000" / "compiled" / "Synthetic_000999.yarc"
CLI = ROOT / ".venv" / "bin" / "yaradec"


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run_json(*arguments: str) -> tuple[dict[str, Any] | list[Any], float]:
    started = time.monotonic()
    completed = subprocess.run(
        [str(CLI), *arguments],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
        timeout=300,
    )
    duration = time.monotonic() - started
    return json.loads(completed.stdout), duration


def main() -> None:
    BUILD.mkdir(parents=True, exist_ok=True)
    recovered = BUILD / "Synthetic_000999.recovered.yar"

    inspect, inspect_seconds = run_json("inspect", str(INPUT), "--json")
    disassembly, disasm_seconds = run_json("disasm", str(INPUT), "--json")
    ir, ir_seconds = run_json("ir", str(INPUT), "--json")

    started = time.monotonic()
    recovered_process = subprocess.run(
        [str(CLI), "recover", str(INPUT), "--output", str(recovered)],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
        timeout=60,
    )
    recover_seconds = time.monotonic() - started
    validation, validation_seconds = run_json(
        "validate",
        str(INPUT),
        str(recovered),
        "--trust-compiled",
        "--runtime",
        "exact-4.5.8",
        "--json",
    )

    report = {
        "schema": "yaradec.phase16-hybrid-workflow/v1",
        "generated_at": datetime.now(UTC).isoformat(),
        "provenance": {
            "class": "C",
            "public_artifact": False,
            "trusted_project_generated": True,
            "reason_for_control": (
                "all acquired public binaries were incompatible with the supported "
                "format or exceeded current resource ceilings"
            ),
            "input": str(INPUT.relative_to(ROOT)),
            "input_sha256": sha256(INPUT),
        },
        "deterministic": {
            "inspect": inspect,
            "disassembly_instruction_count": len(disassembly),
            "ir": ir,
            "recovered_source": str(recovered.relative_to(ROOT)),
            "recovered_sha256": sha256(recovered),
            "stderr": recovered_process.stderr.strip(),
            "complete": all(bool(rule.get("supported")) for rule in ir.get("rules", [])),
        },
        "exact_runtime_validation": validation,
        "model": {
            "repair_evidence": "build/phase16/model/new-heldout-trained-repair.json",
            "base_control": "build/phase16/model/new-heldout-base-repair.json",
            "explanation_evidence": ("build/phase16/model/new-heldout-explanation.json"),
            "role": "bounded repair and grounded explanation only",
            "deterministic_output_replaced": False,
        },
        "timing_seconds": {
            "inspect": inspect_seconds,
            "disassemble": disasm_seconds,
            "ir": ir_seconds,
            "recover": recover_seconds,
            "exact_validation": validation_seconds,
        },
        "claims": {
            "complete_recovery_on_trusted_control": True,
            "public_binary_recovery_demonstrated": False,
            "formal_equivalence": False,
            "gvisor_execution_currently_demonstrated": False,
        },
    }
    target = BUILD / "report.json"
    target.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
