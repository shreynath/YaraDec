"""Durable queue consumer. Database/object credentials stay out of analysis children."""

from __future__ import annotations

import json
import os
import signal
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from yaradec.production.models import PROFILES, Policy, digest
from yaradec.production.runner import analyze_file
from yaradec.production.storage import atomic_write, engine_fingerprint
from yaradec.service.objects import Objects
from yaradec.service.queue import Queue
from yaradec.verification.sandbox import status as sandbox_status


def process_one(
    queue: Queue,
    objects: Objects,
    work: Path,
    policy: Policy | None = None,
    shutdown: threading.Event | None = None,
    accepted_verify: str = "none",
) -> bool:
    policy = policy or Policy()
    shutdown = shutdown or threading.Event()
    owner = str(uuid.uuid4())  # Fencing token unique to this attempt, not just this worker.
    if accepted_verify not in {"none", "exact"}:
        raise ValueError("worker verification pool must be none or exact")
    job = queue.claim(owner, verify=accepted_verify)
    if job is None:
        return False
    lost = threading.Event()
    done = threading.Event()

    def heartbeat() -> None:
        while not done.wait(3):
            try:
                if shutdown.is_set() or not queue.heartbeat(job["id"], owner):
                    lost.set()
                    return
            except Exception:
                lost.set()
                return

    thread = threading.Thread(target=heartbeat, daemon=True)
    thread.start()
    started = time.monotonic()
    try:
        expected = digest((engine_fingerprint() + policy.fingerprint()).encode())
        if expected != job["configuration"] or job["verify"] != accepted_verify:
            queue.fail(job["id"], owner, "ENGINE_CONFIGURATION_MISMATCH", False)
            return True
        artifact = queue.artifact(job["tenant"], job["artifact_id"])
        if artifact is None:
            queue.fail(job["id"], owner, "ARTIFACT_MISSING", False)
            return True
        data = objects.get(job["tenant"], artifact["object_key"], policy.max_input_bytes)
        work.mkdir(parents=True, exist_ok=True, mode=0o700)
        with tempfile.TemporaryDirectory(dir=work, prefix="execution-") as directory:
            root = Path(directory)
            input_path = root / "input.bin"
            atomic_write(input_path, data)
            result = analyze_file(
                input_path,
                root / "store",
                policy,
                verify=job["verify"],
                cancel_check=lambda: lost.is_set() or shutdown.is_set(),
            )
            result.pop("input", None)  # local worker paths are not public identifiers
            # Preserve extracted immutable objects separately; lineage is in the result.
            for candidate in result.get("discovery", {}).get("candidates", []):
                if candidate.get("sha256"):
                    from yaradec.production.storage import Store

                    objects.put(job["tenant"], Store(root / "store").get(candidate["sha256"]))
            if lost.is_set() or shutdown.is_set():
                return True
            if result["status"] in ("FAILED", "WORKER_FAILED"):
                queue.fail(job["id"], owner, result["status"], True)
            else:
                key = objects.put(job["tenant"], json.dumps(result).encode())
                queue.finish(job["id"], owner, key)
    except Exception as exc:
        try:
            queue.fail(job["id"], owner, type(exc).__name__, True)
        except Exception:
            pass  # Expiring lease is the durable recovery path if the DB is down.
    finally:
        done.set()
        thread.join(timeout=4)
        print(
            json.dumps(
                {
                    "event": "execution_finished",
                    "job_id": str(job["id"]),
                    "duration_seconds": time.monotonic() - started,
                    "lease_lost": lost.is_set(),
                }
            ),
            flush=True,
        )
    return True


def main() -> None:
    stop = threading.Event()

    def shutdown(signum: int, frame: Any) -> None:
        stop.set()

    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)
    profile_name = os.environ.get("YARADEC_RESOURCE_PROFILE", "interactive")
    if profile_name not in PROFILES:
        raise ValueError("YARADEC_RESOURCE_PROFILE is not an administrator profile")
    policy = PROFILES[profile_name]
    queue = Queue(os.environ["YARADEC_DATABASE_URL"])
    accepted_verify = os.environ.get("YARADEC_WORKER_VERIFY", "none")
    if accepted_verify not in {"none", "exact"}:
        raise ValueError("YARADEC_WORKER_VERIFY must be none or exact")
    if accepted_verify == "exact":
        current = sandbox_status()
        if not current.available:
            raise RuntimeError("native verifier attestation unavailable: " + current.category)
    objects = Objects(
        Path(os.environ.get("YARADEC_OBJECT_ROOT", "/data/objects")),
        os.environ.get("YARADEC_S3_ENDPOINT"),
    )
    last_retention_sweep = 0.0
    while not stop.is_set():
        try:
            if accepted_verify == "none" and time.monotonic() - last_retention_sweep >= 60:
                removed = queue.purge_expired(objects.delete)
                last_retention_sweep = time.monotonic()
                if removed:
                    print(
                        json.dumps({"event": "retention_sweep", "artifacts_deleted": removed}),
                        flush=True,
                    )
            if not process_one(
                queue,
                objects,
                Path(os.environ.get("YARADEC_WORK_ROOT", "/tmp/jobs")),
                policy=policy,
                shutdown=stop,
                accepted_verify=accepted_verify,
            ):
                stop.wait(1)
        except Exception as exc:
            print(
                json.dumps({"event": "worker_dependency_error", "category": type(exc).__name__}),
                flush=True,
            )
            stop.wait(3)


if __name__ == "__main__":
    main()
