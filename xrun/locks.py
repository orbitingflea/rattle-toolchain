"""Advisory file locking and monotonic deadline helpers for xrun."""

from __future__ import annotations

import subprocess
import time
from collections.abc import Collection, Generator
from contextlib import contextmanager
from pathlib import Path

from toolchain.common import file_lock as _shared_file_lock
from xrun.env import ToolchainError


def remaining_timeout(
    deadline: float, total_timeout: float, cmd: list[str] | str
) -> float:
    """Return remaining seconds before deadline or raise TimeoutExpired."""
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=total_timeout)
    return remaining


@contextmanager
def file_lock(
    lock_path: Path,
    *,
    shared: bool = False,
    timeout: float | None = None,
    distinct_from: Collection[tuple[int, int]] = (),
) -> Generator[tuple[int, int]]:
    """Acquire an advisory flock on lock_path, optionally bounded by timeout."""
    with _shared_file_lock(
        lock_path,
        shared=shared,
        timeout=timeout,
        distinct_from=distinct_from,
        error_type=ToolchainError,
    ) as lock_id:
        yield lock_id
