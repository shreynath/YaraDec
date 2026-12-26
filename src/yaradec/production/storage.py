"""Private filesystem CAS and atomic JSON records. No user-controlled object paths."""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import stat
import tempfile
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from yaradec.production.models import ENGINE, Policy, digest

HEX = re.compile(r"^[0-9a-f]{64}$")


def atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, name = tempfile.mkstemp(prefix=".pending-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def atomic_write_new(path: Path, data: bytes) -> None:
    """Atomically publish a new regular file without replacing an existing path."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with tempfile.TemporaryDirectory(prefix=".pending-", dir=path.parent) as raw:
        staged = Path(raw) / "content"
        fd = os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(staged, path, follow_symlinks=False)
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)


def read_regular(path: Path, maximum: int) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("input must be a regular file, not a link or device")
        data = stream.read(maximum + 1)
    if len(data) > maximum:
        raise ValueError("input size budget exceeded")
    return data


def engine_fingerprint() -> str:
    h = hashlib.sha256(ENGINE.encode())
    for p in sorted(Path(__file__).parents[1].rglob("*.py")):
        h.update(str(p.relative_to(Path(__file__).parents[1])).encode())
        h.update(p.read_bytes())
    return h.hexdigest()


class Store:
    def __init__(self, root: Path) -> None:
        self.root = root.resolve()
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.root, 0o700)

    def path(self, category: str, key: str) -> Path:
        if category not in {"objects", "results"} or HEX.fullmatch(key) is None:
            raise ValueError("invalid object identifier")
        return self.root / category / key[:2] / key[2:]

    def put(self, data: bytes) -> str:
        key = digest(data)
        path = self.path("objects", key)
        if path.exists():
            if digest(path.read_bytes()) != key:
                raise OSError("content store integrity failure")
        else:
            atomic_write(path, data)
        return key

    def get(self, key: str) -> bytes:
        data = self.path("objects", key).read_bytes()
        if digest(data) != key:
            raise OSError("content store integrity failure")
        return data

    @contextmanager
    def lock(self, key: str, timeout: float) -> Iterator[bool]:
        if HEX.fullmatch(key) is None:
            raise ValueError("invalid lock key")
        directory = self.root / "locks"
        directory.mkdir(mode=0o700, exist_ok=True)
        with (directory / key).open("a+b") as stream:
            deadline = time.monotonic() + timeout
            while True:
                try:
                    fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        yield False
                        return
                    time.sleep(0.05)
            try:
                yield True
            finally:
                fcntl.flock(stream, fcntl.LOCK_UN)

    def result_key(self, input_hash: str, policy: Policy, verify: str) -> str:
        return digest(
            json.dumps(
                [input_hash, engine_fingerprint(), policy.fingerprint(), verify], sort_keys=True
            ).encode()
        )

    def save_result(self, key: str, value: dict[str, Any]) -> None:
        atomic_write(self.path("results", key), json.dumps(value, ensure_ascii=True).encode())

    def result(self, key: str) -> dict[str, Any]:
        value: dict[str, Any] = json.loads(self.path("results", key).read_bytes())
        return value
