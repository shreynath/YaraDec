#!/usr/bin/env bash
set -euo pipefail

repo_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
root="${repo_dir}/research/transformations"
compiled="${root}/compiled"
image=yaradec-yara:4.5.8
mkdir -p "${compiled}"

docker build \
  --platform linux/arm64 \
  --file "${repo_dir}/docker/Dockerfile.yara-4.5.8" \
  --tag "${image}" \
  "${repo_dir}" >/dev/null

docker run --rm \
  --platform linux/arm64 \
  --volume "${repo_dir}:/workspace" \
  "${image}" \
  bash -lc '
    set -euo pipefail
    for source in /workspace/research/transformations/*.yar; do
      name=$(basename "${source}" .yar)
      yarac "${source}" "/workspace/research/transformations/compiled/${name}.yarc"
    done
  '

"${repo_dir}/.venv/bin/yaradec" transformation-study \
  "${root}" --output "${root}/report.json"
