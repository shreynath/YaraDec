#!/usr/bin/env bash
set -euo pipefail

repo_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
output_dir="$repo_dir/build/phase9/demo"
fixture="$repo_dir/tests/fixtures/phase9_observables.yar"
original="$output_dir/phase9-observables.yarc"
recovered_source="$output_dir/phase9-observables.recovered.yar"
recovered="$output_dir/phase9-observables.recovered.yarc"

mkdir -p "$output_dir"
rm -f "$original" "$recovered" "$recovered_source"

echo "[1/7] Compile the nonmalicious fixture with exact YARA 4.5.8"
docker run --rm --platform linux/arm64 \
  -v "$repo_dir:/workspace" -w /workspace yaradec-yara:4.5.8 \
  yarac "/workspace/${fixture#"$repo_dir/"}" "/workspace/${original#"$repo_dir/"}"

echo "[2/7] Inspect the arena sections"
"$repo_dir/.venv/bin/yaradec" inspect "$original" --json \
  > "$output_dir/inspect.json"

echo "[3/7] Decode condition instructions"
"$repo_dir/.venv/bin/yaradec" disasm "$original" --json \
  > "$output_dir/disassembly.json"

echo "[4/7] Decode compiled pattern programs"
"$repo_dir/.venv/bin/yaradec" patterns "$original" --json \
  > "$output_dir/patterns.json"

echo "[5/7] Generate deterministic recovered source"
"$repo_dir/.venv/bin/yaradec" recover "$original" --no-llm \
  --output "$recovered_source"

echo "[6/7] Compile recovered source with exact YARA 4.5.8"
docker run --rm --platform linux/arm64 \
  -v "$repo_dir:/workspace" -w /workspace yaradec-yara:4.5.8 \
  yarac "/workspace/${recovered_source#"$repo_dir/"}" "/workspace/${recovered#"$repo_dir/"}"

echo "[7/7] Run exact-version occurrence-sensitive validation"
"$repo_dir/.venv/bin/python" "$repo_dir/scripts/run_phase9_observable_oracle.py" \
  > "$output_dir/observable-oracle.stdout.json"
cp "$repo_dir/build/phase9/observable-oracle/report.json" \
  "$output_dir/verification-report.json"

echo "Demo complete: $output_dir"
"$repo_dir/.venv/bin/python" -c \
  'import json,sys; print(json.dumps(json.load(open(sys.argv[1])), indent=2))' \
  "$output_dir/verification-report.json"
