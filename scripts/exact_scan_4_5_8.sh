#!/usr/bin/env bash
set -euo pipefail

repo_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
binary="${repo_dir}/build/exact-runtime/yaradec-exact-scanner-4.5.8"
image=yaradec-yara:4.5.8

if [[ ! -x "${binary}" ]]; then
  "${repo_dir}/scripts/build_exact_scanner_4_5_8.sh"
fi

translated=()
expect_path=false
expect_define=false
for argument in "$@"; do
  if [[ "${expect_path}" == true ]]; then
    resolved=$(cd "$(dirname "${argument}")" && pwd)/$(basename "${argument}")
    if [[ "${resolved}" != "${repo_dir}"/* ]]; then
      echo "exact scan inputs must be inside ${repo_dir}" >&2
      exit 2
    fi
    translated+=("/workspace/${resolved#"${repo_dir}/"}")
    expect_path=false
  elif [[ "${expect_define}" == true ]]; then
    translated+=("${argument}")
    expect_define=false
  elif [[ "${argument}" == "--rules" || "${argument}" == "--candidate" ]]; then
    translated+=("${argument}")
    expect_path=true
  elif [[ "${argument}" == "--define" ]]; then
    translated+=("${argument}")
    expect_define=true
  elif [[ "${argument}" == -* ]]; then
    translated+=("${argument}")
  else
    resolved=$(cd "$(dirname "${argument}")" && pwd)/$(basename "${argument}")
    if [[ "${resolved}" != "${repo_dir}"/* ]]; then
      echo "exact scan inputs must be inside ${repo_dir}" >&2
      exit 2
    fi
    translated+=("/workspace/${resolved#"${repo_dir}/"}")
  fi
done

docker run --rm \
  --platform linux/arm64 \
  --volume "${repo_dir}:/workspace:ro" \
  "${image}" \
  /workspace/build/exact-runtime/yaradec-exact-scanner-4.5.8 "${translated[@]}"
