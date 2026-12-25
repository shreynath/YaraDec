"""Fresh existing release checks, with outputs confined to Phase 20.1."""

import sys
from pathlib import Path

sys.path.insert(0, "scripts")
import phase9_release_audit

if __name__ == "__main__":
    phase9_release_audit.OUTPUT = Path("build/phase20_1/historical-evidence-audit.json")
    code = phase9_release_audit.main()
    if code:
        raise SystemExit(code)
    script = Path("scripts/phase14_release.py")
    source = script.read_text().replace(
        'ROOT / "build/phase14/release"', 'ROOT / "build/phase20_1/release"'
    )
    scope = {"__file__": str(script.resolve()), "__name__": "phase20_1_release_run"}
    exec(compile(source, str(script), "exec"), scope)
    scope["main"]()
