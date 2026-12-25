#!/usr/bin/env bash
set -euo pipefail

repo_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
image=yaradec-yara:4.5.8
output_dir="${repo_dir}/build/yara-4.5.8"

docker build \
  --platform linux/arm64 \
  --file "${repo_dir}/docker/Dockerfile.yara-4.5.8" \
  --tag "${image}" \
  "${repo_dir}"

mkdir -p "${output_dir}"
# `yarac` intentionally refuses to overwrite existing binaries. Remove only
# this workflow's generated arenas so the exact-version check is idempotent.
find "${output_dir}" -maxdepth 1 -type f -name '*.yarc' -delete
docker run --rm \
  --platform linux/arm64 \
  --volume "${repo_dir}:/workspace" \
  "${image}" \
  bash -lc '
    set -euo pipefail
    test "$(yara --version)" = 4.5.8
    test "$(yarac --version)" = 4.5.8
    for source in /workspace/tests/fixtures/*.yar; do
      name=$(basename "${source}" .yar)
      yarac "${source}" "/workspace/build/yara-4.5.8/${name}.yarc"
    done
  '

for compiled in "${output_dir}"/*.yarc; do
  name=$(basename "${compiled}" .yarc)
  "${repo_dir}/.venv/bin/yaradec" inspect \
    "${compiled}" --json > "${output_dir}/${name}-inspect.json"
  "${repo_dir}/.venv/bin/yaradec" recover \
    "${compiled}" --output "${output_dir}/${name}-recovered.yar"
  "${repo_dir}/.venv/bin/yaradec" validate \
    "${compiled}" "${output_dir}/${name}-recovered.yar" \
    --trust-compiled --json > "${output_dir}/${name}-validation.json"
  printf 'Verified exact 4.5.8 fixture: %s\n' "${name}"
done
