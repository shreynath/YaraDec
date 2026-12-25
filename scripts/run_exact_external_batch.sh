#!/usr/bin/env bash
set -uo pipefail

manifest=${1:?manifest path is required}
output_dir=${2:?output directory is required}
scanner=/workspace/build/exact-runtime/yaradec-exact-scanner-4.5.8

mkdir -p "${output_dir}/results" "${output_dir}/errors"
count=0
failures=0
while IFS=$'\t' read -r identifier original candidate sample_dir; do
  [[ -n "${identifier}" ]] || continue
  mapfile -t samples < <(find "${sample_dir}" -maxdepth 1 -type f -name '*.bin' -print | sort)
  if "${scanner}" \
      --rules "${original}" \
      --candidate "${candidate}" \
      "${samples[@]}" > "${output_dir}/results/${identifier}.json" \
      2> "${output_dir}/errors/${identifier}.log"; then
    if [[ ! -s "${output_dir}/errors/${identifier}.log" ]]; then
      rm -f "${output_dir}/errors/${identifier}.log"
    fi
  else
    failures=$((failures + 1))
    rm -f "${output_dir}/results/${identifier}.json"
  fi
  count=$((count + 1))
  if (( count % 100 == 0 )); then
    printf 'exact-runtime files: %d, failures: %d\n' "${count}" "${failures}" >&2
  fi
done < "${manifest}"
printf 'exact-runtime complete: %d files, %d failures\n' "${count}" "${failures}" >&2
[[ "${failures}" -eq 0 ]]
