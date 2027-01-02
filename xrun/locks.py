"""Advisory file locking and monotonic deadline helpers for xrun."""

from __future__ import annotations

import errno
import fcntl
import os
import stat
import subprocess
import time
from collections.abc import Collection, Generator
from contextlib import contextmanager
from pathlib import Path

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
    try:
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            fd = os.open(
                lock_path,
                os.O_CREAT | os.O_RDWR | os.O_CLOEXEC | os.O_NONBLOCK,
                0o644,
            )
        except PermissionError:
            fd = os.open(
                lock_path,
                os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK,
            )
    except OSError as exc:
        raise ToolchainError(f"Cannot open lock file {lock_path}: {exc}") from exc
    mode = fcntl.LOCK_SH if shared else fcntl.LOCK_EX
    locked = False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ToolchainError(f"Lock path is not a regular file: {lock_path}")
        lock_id = (st.st_dev, st.st_ino)
        if lock_id in distinct_from:
            raise ToolchainError(
                f"Refusing to nest lock on aliased lock file: {lock_path}"
            )
        if timeout is None:
            fcntl.flock(fd, mode)
        else:
            deadline = time.monotonic() + timeout
            poll_interval = 0.01
            while True:
                try:
                    fcntl.flock(fd, mode | fcntl.LOCK_NB)
                    break
                except OSError as exc:
                    if exc.errno not in (errno.EAGAIN, errno.EACCES, errno.EWOULDBLOCK):
                        raise
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise subprocess.TimeoutExpired(
                            cmd=["flock", str(lock_path)], timeout=timeout
                        ) from exc
                    time.sleep(min(poll_interval, remaining))
                    if time.monotonic() >= deadline:
                        raise subprocess.TimeoutExpired(
                            cmd=["flock", str(lock_path)], timeout=timeout
                        ) from exc
                    poll_interval = min(poll_interval * 1.5, 0.05)
        locked = True
        yield lock_id
    finally:
        try:
            if locked:
                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)
