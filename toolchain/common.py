"""Shared zero-dependency primitives for stdlib layout, locking, hashing, and Node detection."""

from __future__ import annotations

import errno
import fcntl
import hashlib
import os
import re
import shutil
import stat
import subprocess
import time
from collections.abc import Collection, Generator, Iterator, Mapping, Sequence
from contextlib import contextmanager
from pathlib import Path
from types import MappingProxyType

STDLIB_DAG: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("core", ()),
    ("os", ("core",)),
    ("access", ("core", "os")),
    ("heap", ("core", "os", "access")),
    ("global", ("core",)),
    ("alloc", ("core", "global")),
    ("std", ("core", "os", "access", "heap", "global", "alloc")),
)
STDLIB_CRATES: tuple[str, ...] = tuple(name for name, _ in STDLIB_DAG)
STDLIB_DEPS: Mapping[str, tuple[str, ...]] = MappingProxyType(dict(STDLIB_DAG))
ALL_LIBRARY_CRATES: str = ",".join(STDLIB_CRATES)

MIN_NODE_VERSION: tuple[int, int, int] = (22, 6, 0)
_NODE_VERSION_RE = re.compile(r"^v?(\d+)\.(\d+)(?:\.(\d+))?")
_HASH_CHUNK_BYTES = 1 << 20
_DEFAULT_SOURCE_SUFFIXES: tuple[str, ...] = (".rt", ".rs")


@contextmanager
def file_lock(
    lock_path: Path,
    *,
    shared: bool = False,
    timeout: float | None = None,
    distinct_from: Collection[tuple[int, int]] = (),
    error_type: type[Exception] = RuntimeError,
) -> Generator[tuple[int, int], None, None]:
    """Acquire an advisory flock on a regular file, with read-only fallback and optional timeout."""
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
        raise error_type(f"Cannot open lock file {lock_path}: {exc}") from exc

    mode = fcntl.LOCK_SH if shared else fcntl.LOCK_EX
    locked = False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise error_type(f"Lock path is not a regular file: {lock_path}")
        lock_id = (st.st_dev, st.st_ino)
        if lock_id in distinct_from:
            raise error_type(f"Refusing to nest lock on aliased lock file: {lock_path}")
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


def hash_file_into(digest: hashlib._Hash, path: Path) -> None:
    """Stream a file's bytes into an existing hashlib digest."""
    with path.open("rb") as handle:
        while chunk := handle.read(_HASH_CHUNK_BYTES):
            digest.update(chunk)


def collect_source_files(
    src_dir: Path,
    *,
    suffixes: Collection[str] | None = _DEFAULT_SOURCE_SUFFIXES,
) -> list[Path]:
    """Collect regular files under `src_dir`, following symlinked subdirs without cycles."""
    files: list[Path] = []
    try:
        root_stat = os.stat(src_dir)
    except OSError as exc:
        if exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP):
            return files
        raise
    if not stat.S_ISDIR(root_stat.st_mode):
        return files

    ancestors: set[tuple[int, int]] = {(root_stat.st_dev, root_stat.st_ino)}
    with os.scandir(src_dir) as it:
        root_entries = sorted(it, key=lambda entry: entry.name)
    stack: list[tuple[Path, Iterator[os.DirEntry[str]], tuple[int, int] | None]] = [
        (src_dir, iter(root_entries), None)
    ]

    while stack:
        cur_dir, children, dir_id_to_remove = stack[-1]
        entry = next(children, None)
        if entry is None:
            stack.pop()
            if dir_id_to_remove is not None:
                ancestors.remove(dir_id_to_remove)
            continue

        entry_path = cur_dir / entry.name
        try:
            st = entry.stat(follow_symlinks=True)
        except OSError as exc:
            if exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP):
                continue
            raise
        if stat.S_ISDIR(st.st_mode):
            dir_id = (st.st_dev, st.st_ino)
            if dir_id in ancestors:
                continue
            try:
                with os.scandir(entry_path) as it:
                    child_entries = sorted(it, key=lambda child: child.name)
            except OSError as exc:
                if exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP):
                    continue
                raise
            ancestors.add(dir_id)
            stack.append((entry_path, iter(child_entries), dir_id))
        elif stat.S_ISREG(st.st_mode) and (
            suffixes is None or entry_path.suffix in suffixes
        ):
            files.append(entry_path)

    files.sort(key=lambda p: p.relative_to(src_dir).as_posix())
    return files


def compute_stdlib_fingerprint(
    rattle_bin: Path,
    library_dir: Path,
    *,
    namespace: str,
    extra: Sequence[tuple[str, str]] = (),
    suffixes: Collection[str] | None = _DEFAULT_SOURCE_SUFFIXES,
    length: int = 32,
    require_lib_rt: bool = False,
    error_type: type[Exception] = RuntimeError,
) -> str:
    """Compute a deterministic SHA-256 prefix over the compiler binary and stdlib sources."""
    digest = hashlib.sha256()
    digest.update(namespace.encode("utf-8"))
    digest.update(b"\0")
    hash_file_into(digest, rattle_bin)
    digest.update(b"\0")
    for key, value in extra:
        digest.update(key.encode("utf-8"))
        digest.update(b"=")
        digest.update(value.encode("utf-8"))
        digest.update(b"\0")
    for crate in STDLIB_CRATES:
        src_dir = library_dir / crate / "src"
        if require_lib_rt and not (src_dir / "lib.rt").is_file():
            raise error_type(f"Missing stdlib crate source: {src_dir / 'lib.rt'}")
        digest.update(crate.encode("utf-8"))
        digest.update(b"\0")
        for src_file in collect_source_files(src_dir, suffixes=suffixes):
            rel = src_file.relative_to(src_dir).as_posix().encode("utf-8")
            digest.update(rel)
            digest.update(b"\0")
            hash_file_into(digest, src_file)
            digest.update(b"\0")
    return digest.hexdigest()[:length]


def detect_node_version(
    *,
    min_version: tuple[int, int, int] = MIN_NODE_VERSION,
    timeout: float = 10.0,
    error_type: type[Exception] = RuntimeError,
) -> tuple[str, tuple[int, int, int]]:
    """Locate `node` on PATH, query its version with a bounded timeout, and check `min_version`."""
    node_bin = shutil.which("node")
    if not node_bin:
        min_str = ".".join(str(part) for part in min_version)
        raise error_type(
            f"Node.js >= {min_str} is required, but `node` was not found on PATH"
        )
    try:
        proc = subprocess.run(
            [node_bin, "--version"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        raise error_type(f"Failed to query Node.js version: {exc}") from exc
    if proc.returncode != 0:
        detail = (
            proc.stderr or proc.stdout
        ).strip() or f"exit status {proc.returncode}"
        raise error_type(f"Failed to query Node.js version: {detail}")
    raw = proc.stdout.strip()
    match = _NODE_VERSION_RE.match(raw)
    if match is None:
        raise error_type(f"Unrecognized Node.js version output: {raw!r}")
    version = (
        int(match.group(1)),
        int(match.group(2)),
        int(match.group(3) or 0),
    )
    if version < min_version:
        min_str = ".".join(str(part) for part in min_version)
        ver_str = ".".join(str(part) for part in version)
        raise error_type(f"Node.js >= {min_str} is required (found {ver_str})")
    return node_bin, version
