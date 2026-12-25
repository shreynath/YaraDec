"""Bounded disposable process execution and streaming resumable local batches."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Iterable, Iterator
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, as_completed, wait
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from yaradec.production.models import Policy
from yaradec.production.resources import resident_bytes
from yaradec.production.storage import Store, read_regular


def analyze_file(
    path: Path,
    store_root: Path,
    policy: Policy | None = None,
    verify: str = "none",
    mode: str = "analyze",
    resume: bool = True,
    cancel_check: Callable[[], bool] | None = None,
) -> dict[str, Any]:
    policy = policy or Policy()
    if verify not in {"none", "exact"} or mode not in {"analyze", "detect", "extract"}:
        raise ValueError("unsupported analysis configuration")
    store = Store(store_root)
    start = time.monotonic()
    try:
        data = read_regular(path, policy.max_input_bytes)
        sha = store.put(data)
        del data
    except (OSError, ValueError) as exc:
        return {
            "status": "INPUT_REJECTED",
            "error_category": type(exc).__name__,
            "input": str(path),
        }
    key = store.result_key(sha, policy, verify + ":" + mode)
    with store.lock(key, policy.job_seconds) as acquired:
        if not acquired:
            return {"status": "RESOURCE_LIMIT_EXCEEDED", "input_sha256": sha}
        if resume and store.path("results", key).exists():
            result = store.result(key)
            return {
                **result,
                "cache_hit": True,
                "result_id": key,
                "input": str(path),
                "original_duration_seconds": result["duration_seconds"],
                "duration_seconds": time.monotonic() - start,
            }
        with tempfile.TemporaryDirectory(prefix="job-", dir=store.root) as temporary:
            root = Path(temporary)
            req, output = root / "request.json", root / "result.json"
            req.write_text(
                json.dumps(
                    {
                        "input": str(store.path("objects", sha)),
                        "store": str(store.root),
                        "policy": asdict(policy),
                        "verify": verify,
                        "mode": mode,
                    }
                )
            )
            env = {
                k: v
                for k, v in os.environ.items()
                if k
                in {
                    "PATH",
                    "SYSTEMROOT",
                    "TMPDIR",
                    "PYTHONPATH",
                    "DOCKER_HOST",
                    "DOCKER_CONTEXT",
                    "YARADEC_SANDBOX_IMAGE_ID",
                    "YARADEC_SANDBOX_IMAGE",
                    "YARADEC_SANDBOX_ATTESTATION",
                    "YARADEC_SANDBOX_SIGNATURE",
                    "YARADEC_SANDBOX_TRUST",
                    "YARADEC_SANDBOX_WORK_ROOT",
                }
            }
            # Child receives no cloud tokens, API secrets or inherited home directory.
            env["HOME"] = str(root)
            env["PYTHONPATH"] = str(Path(__file__).parents[2])
            # Keep the trusted Docker CLI's Go/libc allocation within the worker's
            # unchanged address-space ceiling. This does not alter container limits.
            env["GOMAXPROCS"] = "2"
            env["MALLOC_ARENA_MAX"] = "2"
            command = [sys.executable, "-m", "yaradec.production.worker", str(req), str(output)]
            process = subprocess.Popen(
                command,
                env=env,
                start_new_session=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            failure = None
            try:
                while process.poll() is None:
                    if cancel_check and cancel_check():
                        failure = "CANCELLED"
                        break
                    if time.monotonic() - start >= policy.job_seconds:
                        failure = "RESOURCE_LIMIT_EXCEEDED"
                        break
                    if sys.platform == "darwin":
                        try:
                            rss = resident_bytes(process.pid)
                        except OSError:
                            failure = "WORKER_FAILED"
                            break
                        if rss is not None and rss > policy.memory_mb * 1024 * 1024:
                            failure = "RESOURCE_LIMIT_EXCEEDED"
                            break
                    time.sleep(0.05)
            finally:
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGKILL)
                process.wait()
            if failure or process.returncode != 0 or not output.exists():
                result = {
                    "schema": "yaradec.analysis/v1",
                    "input_sha256": sha,
                    "status": failure
                    or ("RESOURCE_LIMIT_EXCEEDED" if process.returncode < 0 else "WORKER_FAILED"),
                }
            else:
                result = json.loads(read_regular(output, policy.max_output_bytes))
        result.update(
            {
                "result_id": key,
                "duration_seconds": time.monotonic() - start,
                "cache_hit": False,
                "input": str(path),
            }
        )
        # Retry transient worker failures; successful negatives and partial recoveries are durable.
        if result["status"] not in {
            "WORKER_FAILED",
            "FAILED",
            "RESOURCE_LIMIT_EXCEEDED",
            "CANCELLED",
        }:
            store.save_result(key, result)
        return result


@dataclass(frozen=True)
class InputError:
    line: int
    category: str


def batch(
    paths: Iterable[Path | InputError],
    store: Path,
    policy: Policy | None = None,
    workers: int = 2,
    verify: str = "none",
    resume: bool = True,
) -> Iterator[dict[str, Any]]:
    if not 1 <= workers <= 8:
        raise ValueError("workers must be between 1 and 8")

    def execute(path: Path) -> dict[str, Any]:
        try:
            return analyze_file(path, store, policy, verify, "analyze", resume)
        except Exception as exc:
            return {
                "status": "INFRASTRUCTURE_FAILURE",
                "input": str(path),
                "error_category": type(exc).__name__,
            }

    pending: set[Future[dict[str, Any]]] = set()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for path in paths:
            if isinstance(path, InputError):
                yield {
                    "status": "INVALID_MANIFEST_RECORD",
                    "line": path.line,
                    "error_category": path.category,
                }
                continue
            pending.add(pool.submit(execute, path))
            if len(pending) >= workers * 2:
                completed, pending = wait(pending, return_when=FIRST_COMPLETED)
                for future in completed:
                    yield future.result()
        for future in as_completed(pending):
            yield future.result()
