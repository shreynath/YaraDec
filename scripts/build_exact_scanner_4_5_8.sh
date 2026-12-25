#!/usr/bin/env bash
set -euo pipefail

repo_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
image=yaradec-yara:4.5.8
output_dir="${repo_dir}/build/exact-runtime"

mkdir -p "${output_dir}"
docker run --rm \
  --platform linux/arm64 \
  --volume "${repo_dir}:/workspace" \
  "${image}" \
  gcc -std=c11 -O2 -Wall -Wextra -Werror \
    -DYARA_COMMIT='"84b0e3cc0e42f8f8e6b84d19c97ec3ac6ff8aee8"' \
    /workspace/native/exact_scanner.c \
    -lyara -ljansson -lcrypto \
    -o /workspace/build/exact-runtime/yaradec-exact-scanner-4.5.8

docker image inspect "${image}" --format '{{.Id}}' \
  > "${output_dir}/image-id.txt"
sha256sum "${output_dir}/yaradec-exact-scanner-4.5.8" \
  > "${output_dir}/scanner-sha256.txt"
