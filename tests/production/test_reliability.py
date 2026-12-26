from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

import pytest

from yaradec.production.models import Policy
from yaradec.production.runner import analyze_file
from yaradec.production.storage import Store, atomic_write, atomic_write_new

FIXTURE = Path("tests/fixtures/production_namespaced.yarc")


def test_atomic_write_keeps_previous_on_failure(tmp_path: Path) -> None:
    target = tmp_path / "result"
    atomic_write(target, b"previous")
    with patch("yaradec.production.storage.os.replace", side_effect=OSError("disk failure")):
        try:
            atomic_write(target, b"partial new data")
        except OSError:
            pass
    assert target.read_bytes() == b"previous"
    assert not list(tmp_path.glob(".pending-*"))


def test_atomic_write_new_never_replaces_existing_file(tmp_path: Path) -> None:
    target = tmp_path / "source.yar"
    atomic_write_new(target, b"first")
    with pytest.raises(FileExistsError):
        atomic_write_new(target, b"second")
    assert target.read_bytes() == b"first"
    assert not list(tmp_path.glob(".pending-*"))


def test_concurrent_duplicates_have_one_computation(tmp_path: Path) -> None:
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda _: analyze_file(FIXTURE, tmp_path), range(4)))
    assert sum(not r["cache_hit"] for r in results) == 1
    assert len({r["result_id"] for r in results}) == 1


def test_cancellation_is_not_cached(tmp_path: Path) -> None:
    first = analyze_file(FIXTURE, tmp_path, cancel_check=lambda: True)
    assert first["status"] == "CANCELLED"
    assert not Store(tmp_path).path("results", first["result_id"]).exists()
    assert analyze_file(FIXTURE, tmp_path)["recoveries"][0]["status"] == "RECONSTRUCTED"


def test_worker_memory_budget(tmp_path: Path) -> None:
    result = analyze_file(FIXTURE, tmp_path, replace(Policy(), memory_mb=1))
    assert result["status"] == "RESOURCE_LIMIT_EXCEEDED"


def test_discovery_and_recovery_json_schema(tmp_path: Path) -> None:
    jsonschema = pytest.importorskip("jsonschema")
    result = analyze_file(FIXTURE, tmp_path)
    jsonschema.validate(
        result["discovery"], json.loads(Path("schemas/discovery-v1.json").read_text())
    )
    for r in result["recoveries"]:
        jsonschema.validate(r, json.loads(Path("schemas/recovery-v1.json").read_text()))


def test_killed_process_releases_content_lock(tmp_path: Path) -> None:
    key = "a" * 64
    code = """import sys,time
from pathlib import Path
from yaradec.production.storage import Store
with Store(Path(sys.argv[1])).lock("a"*64,5) as acquired:
 print(acquired,flush=True)
 time.sleep(60)
"""
    process = subprocess.Popen(
        [sys.executable, "-c", code, str(tmp_path)],
        stdout=subprocess.PIPE,
        start_new_session=True,
        text=True,
    )
    assert process.stdout is not None
    try:
        assert process.stdout.readline().strip() == "True"
        os.killpg(process.pid, signal.SIGKILL)
        process.wait(timeout=5)
        start = time.monotonic()
        with Store(tmp_path).lock(key, 1) as acquired:
            assert acquired
        assert time.monotonic() - start < 1
    finally:
        if process.poll() is None:
            process.kill()
        process.stdout.close()


def test_invalid_manifest_record_does_not_end_batch(tmp_path: Path) -> None:
    from yaradec.production.cli import inputs
    from yaradec.production.runner import batch

    manifest = tmp_path / "manifest.jsonl"
    manifest.write_text(
        json.dumps({"path": str(FIXTURE.resolve())})
        + "\n{invalid\n"
        + json.dumps({"path": str(FIXTURE.resolve())})
        + "\n"
    )
    results = list(batch(inputs(manifest, False, True), tmp_path / "store"))
    assert len(results) == 3
    assert sum(r["status"] == "SUPPORTED_COMPILED_YARA" for r in results) == 2
    assert sum(r["status"] == "INVALID_MANIFEST_RECORD" for r in results) == 1
