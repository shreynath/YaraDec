#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "usage: $0 EVALUATION_ROOT" >&2
  exit 64
fi

root=$1
source_root="$root/recovered"
compiled_root="$root/recovered-compiled"
manifest="$root/recovered-compile-manifest.tsv"
mkdir -p "$compiled_root"
printf 'id\tstatus\terror_base64\n' > "$manifest"

while IFS= read -r -d '' source_path; do
  identifier=$(basename "$source_path" .yar)
  output_path="$compiled_root/$identifier.yarc"
  error_file="$root/$identifier.recovered.error"
  if yarac -w "$source_path" "$output_path" > /dev/null 2> "$error_file"; then
    status=compiled
  else
    status=compile_failed
    rm -f "$output_path"
  fi
  error_base64=$(base64 -w 0 < "$error_file")
  rm -f "$error_file"
  printf '%s\t%s\t%s\n' "$identifier" "$status" "$error_base64" >> "$manifest"
done < <(find "$source_root" -type f -name '*.yar' -print0 | sort -z)

echo "wrote $manifest" >&2
