#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
: "${YARADEC_TEST_DSN:?Provide an owned PostgreSQL test database; integration checks are mandatory}"
.venv/bin/python -m pytest -q
.venv/bin/ruff check src tests
.venv/bin/mypy src/yaradec
.venv/bin/python -m build
.venv/bin/pip-audit -r requirements-production-lock.txt
