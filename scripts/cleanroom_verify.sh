#!/usr/bin/env bash
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "${root}"

test "$(yara --version)" = "4.5.8"
test "$(yarac --version)" = "4.5.8"

mkdir -p build/exact-runtime build/cleanroom
gcc -std=c11 -O2 -Wall -Wextra -Werror \
  -DYARA_COMMIT='"84b0e3cc0e42f8f8e6b84d19c97ec3ac6ff8aee8"' \
  native/exact_scanner.c -lyara -ljansson -lcrypto \
  -o build/exact-runtime/yaradec-exact-scanner-4.5.8

pytest -q
ruff check src tests scripts
mypy src/yaradec

yarac alpha:tests/fixtures/exact_oracle_main.yar \
  beta:tests/fixtures/exact_oracle_namespace.yar \
  build/cleanroom/exact-oracle.yarc
python - <<'PY'
from pathlib import Path

wide = lambda value: b"".join(bytes((byte, 0)) for byte in value)
sample = (
    b"HEADababa ABxC a1b2b cat " + wide(b"WIDE") + b" jdx aGVsbG "
    + wide(b"aGVsbG") + b" inside anonymous namespace-hit secret TAIL"
)
Path("build/cleanroom/exact-oracle.bin").write_bytes(sample)
PY
build/exact-runtime/yaradec-exact-scanner-4.5.8 \
  --rules build/cleanroom/exact-oracle.yarc \
  build/cleanroom/exact-oracle.bin > build/cleanroom/exact-oracle.json
python - <<'PY'
import json
from pathlib import Path

report = json.loads(Path("build/cleanroom/exact-oracle.json").read_text())
assert report["engine"]["version"] == "4.5.8"
assert report["engine"]["commit"] == "84b0e3cc0e42f8f8e6b84d19c97ec3ac6ff8aee8"
rules = report["samples"][0]["rules"]
assert all(item["matched"] for item in rules)
PY

cat > build/cleanroom/summary.json <<'JSON'
{
  "schema": "yaradec.cleanroom-summary/v1",
  "yara_version": "4.5.8",
  "python_tests": "passed",
  "ruff": "passed",
  "mypy": "passed",
  "native_oracle_fixture": "passed",
  "external_corpus": "not bundled; run the documented pinned retrieval workflow"
}
JSON
cat build/cleanroom/summary.json
