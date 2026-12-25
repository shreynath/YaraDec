#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 4 || $# -gt 5 ]]; then
  echo "usage: $0 SOURCE_ROOT REPOSITORY REVISION OUTPUT_ROOT [LIMIT]" >&2
  exit 64
fi

source_root=$1
repository=$2
revision=$3
output_root=$4
limit=${5:-0}
compiled_root="$output_root/compiled"
manifest="$output_root/compile-manifest.tsv"

mkdir -p "$compiled_root"
printf 'repository\trevision\tpath\tsource_sha256\tid\tstatus\terror_base64\n' > "$manifest"

seen=0
while IFS= read -r -d '' source_path; do
  if [[ "$limit" -gt 0 && "$seen" -ge "$limit" ]]; then
    break
  fi
  seen=$((seen + 1))
  relative=${source_path#"$source_root"/}
  source_hash=$(sha256sum "$source_path" | awk '{print $1}')
  identifier=$(printf '%s\0%s' "$repository" "$relative" | sha256sum | awk '{print $1}')
  output_path="$compiled_root/$identifier.yarc"
  error_file="$output_root/$identifier.error"
  if (cd "$(dirname "$source_path")" && yarac -w "$(basename "$source_path")" "$output_path") \
      > /dev/null 2> "$error_file"; then
    status=compiled
  else
    status=compile_failed
    rm -f "$output_path"
  fi
  error_base64=$(base64 -w 0 < "$error_file")
  rm -f "$error_file"
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$repository" "$revision" "$relative" "$source_hash" "$identifier" "$status" \
    "$error_base64" >> "$manifest"
done < <(find "$source_root" -type f \( -name '*.yar' -o -name '*.yara' \) -print0 | sort -z)

echo "wrote $manifest" >&2
