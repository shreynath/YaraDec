#!/usr/bin/env bash
set -euo pipefail

repo_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
image=yaradec-cleanroom:phase8

docker build \
  --platform linux/arm64 \
  --file "${repo_dir}/docker/Dockerfile.cleanroom" \
  --tag "${image}" \
  "${repo_dir}"

mkdir -p "${repo_dir}/build/cleanroom"
docker run --rm \
  --platform linux/arm64 \
  --volume "${repo_dir}/build/cleanroom:/workspace/build/cleanroom" \
  "${image}"
