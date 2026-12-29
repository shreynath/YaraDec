"""Serialize local MLX jobs and set conservative allocator/cache budgets."""

from __future__ import annotations

import fcntl
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any


@contextmanager
def exclusive_mlx_job(root: Path) -> Iterator[None]:
    directory = root / "build"
    directory.mkdir(exist_ok=True)
    with (directory / ".scratch-mlx.lock").open("a") as stream:
        try:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise RuntimeError("another scratch MLX job is running; wait for it to finish") from exc
        try:
            yield
        finally:
            fcntl.flock(stream, fcntl.LOCK_UN)


def configure_mlx_limits(mx: Any) -> None:
    # MLX's memory limit is a guideline, not an OS-enforced hard limit. The
    # exclusive process lock is essential; the measured training peak is <3 GiB.
    mx.set_memory_limit(6 * 1024**3)
    mx.set_cache_limit(512 * 1024**2)
