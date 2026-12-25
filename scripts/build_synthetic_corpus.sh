#!/usr/bin/env bash
set -euo pipefail

repo_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
count=${1:-1000}
seed=${2:-458}
root="${repo_dir}/build/synthetic/seed-${seed}-count-${count}"
image=yaradec-yara:4.5.8

"${repo_dir}/.venv/bin/yaradec" dataset-generate \
  "${root}" --count "${count}" --seed "${seed}"
mkdir -p "${root}/compiled"

docker build \
  --platform linux/arm64 \
  --file "${repo_dir}/docker/Dockerfile.yara-4.5.8" \
  --tag "${image}" \
  "${repo_dir}" >/dev/null

docker run --rm \
  --platform linux/arm64 \
  --volume "${repo_dir}:/workspace" \
  "${image}" \
  bash -lc "
    set -euo pipefail
    for source in /workspace/build/synthetic/seed-${seed}-count-${count}/sources/*.yar; do
      name=\$(basename \"\${source}\" .yar)
      yarac \"\${source}\" \
        /workspace/build/synthetic/seed-${seed}-count-${count}/compiled/\"\${name}\".yarc
    done
  "

"${repo_dir}/.venv/bin/yaradec" dataset-enrich \
  "${root}" --compiler-version 4.5.8

printf 'Synthetic corpus: %s\n' "${root}"
