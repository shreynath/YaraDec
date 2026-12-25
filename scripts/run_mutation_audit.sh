#!/usr/bin/env bash
set -euo pipefail

repo_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
source_dir="$repo_dir/research/mutations"
output_dir="$repo_dir/build/mutation-audit"
compiled_dir="$output_dir/compiled"
mkdir -p "$compiled_dir"
find "$compiled_dir" -type f -name '*.yarc' -delete

docker run --rm -i \
  -v "$repo_dir:/workspace" \
  -w /workspace \
  yaradec-yara:4.5.8 \
  bash -s <<'INNER'
set -u
source_dir=/workspace/research/mutations
output_dir=/workspace/build/mutation-audit
compiled_dir="$output_dir/compiled"
printf 'id\toriginal_status\tmutated_status\toriginal_error_base64\tmutated_error_base64\n' > "$output_dir/compile-manifest.tsv"
for original in "$source_dir"/*.original.yar; do
  identifier=$(basename "$original" .original.yar)
  mutated="$source_dir/$identifier.mutated.yar"
  original_error="$output_dir/$identifier.original.error"
  mutated_error="$output_dir/$identifier.mutated.error"
  original_input="$original"
  mutated_input="$mutated"
  if [[ "$identifier" == namespace_reference ]]; then
    original_input="alpha:$original"
    mutated_input="beta:$mutated"
  fi
  if yarac "$original_input" "$compiled_dir/$identifier.original.yarc" 2> "$original_error"; then
    original_status=compiled
  else
    original_status=compile_failed
  fi
  if yarac "$mutated_input" "$compiled_dir/$identifier.mutated.yarc" 2> "$mutated_error"; then
    mutated_status=compiled
  else
    mutated_status=compile_failed
  fi
  printf '%s\t%s\t%s\t%s\t%s\n' \
    "$identifier" "$original_status" "$mutated_status" \
    "$(base64 -w 0 < "$original_error")" \
    "$(base64 -w 0 < "$mutated_error")" \
    >> "$output_dir/compile-manifest.tsv"
done
INNER

"$repo_dir/.venv/bin/python" "$repo_dir/scripts/build_mutation_audit.py" \
  "$source_dir/manifest.json" "$output_dir"
