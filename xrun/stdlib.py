"""Content-addressed, file-locked stdlib artifact cache for Rattle."""

from __future__ import annotations

import hashlib
import os
import shutil
import stat
import subprocess
import tempfile
import threading
import time
from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from xrun.env import ToolchainError, ToolchainPaths
from xrun.graph import STDLIB_CRATES, STDLIB_DEPS
from xrun.locks import file_lock, remaining_timeout

StdlibProfile = Literal["dev", "o3"]
CACHE_SCHEMA_VERSION = "v1"
CACHE_MARKER_NAME = ".rattle-xrun-cache"
CACHE_MARKER_CONTENT = "rattle-xrun-stdlib-cache-v1\n"
CACHE_MARKER_BYTES = CACHE_MARKER_CONTENT.encode("utf-8")
LIBRARY_CRATES_ARG = ",".join(STDLIB_CRATES)


@dataclass(frozen=True)
class StdlibArtifacts:
    cache_key: str
    root: Path
    profile: StdlibProfile
    interfaces: dict[str, Path]
    codegen_interfaces: dict[str, Path]
    exports: dict[str, Path]
    objects: dict[str, Path]
    mirs: dict[str, Path]


def _sha256_file(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def compute_stdlib_cache_key(
    paths: ToolchainPaths,
    *,
    max_type_depth: int | None = None,
) -> str:
    """Hash compiler binary, stdlib sources, and type-depth limit into a cache key."""
    hasher = hashlib.sha256()
    hasher.update(f"schema:{CACHE_SCHEMA_VERSION}\n".encode())
    hasher.update(f"compiler:{_sha256_file(paths.rattle_bin)}\n".encode())
    if max_type_depth is not None:
        hasher.update(f"max_type_depth:{max_type_depth}\n".encode())

    for crate in STDLIB_CRATES:
        crate_src = paths.library_dir / crate / "src"
        files = sorted(
            p
            for p in crate_src.rglob("*")
            if p.is_file() and p.suffix in (".rt", ".rs")
        )
        for file_path in files:
            rel = file_path.relative_to(paths.library_dir).as_posix()
            hasher.update(f"file:{rel}:{_sha256_file(file_path)}\n".encode())
    return hasher.hexdigest()[:24]


def _run_rattle(
    paths: ToolchainPaths,
    args: list[str],
    *,
    step_label: str,
    timeout: float,
) -> None:
    proc = subprocess.run(
        [str(paths.rattle_bin), *args],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
    )
    if proc.returncode != 0:
        detail = (
            proc.stderr.strip() or proc.stdout.strip() or f"exit code {proc.returncode}"
        )
        raise ToolchainError(f"Failed building stdlib {step_label}: {detail}")


def _depth_flags(max_type_depth: int | None) -> list[str]:
    return (
        ["--max-type-depth", str(max_type_depth)] if max_type_depth is not None else []
    )


def _tier_complete(marker: Path, required_files: list[Path]) -> bool:
    return marker.is_file() and all(path.is_file() for path in required_files)


def _ensure_interfaces(
    paths: ToolchainPaths,
    root: Path,
    *,
    max_type_depth: int | None,
    deadline: float,
    total_timeout: float,
) -> tuple[dict[str, Path], dict[str, Path]]:
    interfaces = {crate: root / f"{crate}.rti" for crate in STDLIB_CRATES}
    codegen_interfaces = {crate: root / f"{crate}.rtc" for crate in STDLIB_CRATES}
    marker = root / ".interfaces.done"
    required = [*interfaces.values(), *codegen_interfaces.values()]
    if _tier_complete(marker, required):
        return interfaces, codegen_interfaces

    root.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".tmp-iface-", dir=root) as tmp:
        stage = Path(tmp)
        for crate in STDLIB_CRATES:
            cmd = [
                "interface",
                "--library-crates",
                LIBRARY_CRATES_ARG,
                "--crate-name",
                crate,
                "--output",
                str(stage / f"{crate}.rti"),
                "--codegen-output",
                str(stage / f"{crate}.rtc"),
                *_depth_flags(max_type_depth),
            ]
            for dep in STDLIB_DEPS[crate]:
                cmd.extend(
                    [
                        "--interface",
                        str(stage / f"{dep}.rti"),
                        "--codegen-interface",
                        str(stage / f"{dep}.rtc"),
                    ]
                )
            cmd.append(str(paths.library_dir / crate / "src" / "lib.rt"))
            step_timeout = remaining_timeout(
                deadline, total_timeout, [str(paths.rattle_bin), *cmd]
            )
            _run_rattle(
                paths, cmd, step_label=f"interface({crate})", timeout=step_timeout
            )

        for crate in STDLIB_CRATES:
            os.replace(stage / f"{crate}.rti", interfaces[crate])
            os.replace(stage / f"{crate}.rtc", codegen_interfaces[crate])
        marker_tmp = stage / ".interfaces.done"
        marker_tmp.write_text("ok\n", encoding="utf-8")
        os.replace(marker_tmp, marker)

    return interfaces, codegen_interfaces


def _ensure_bodies_and_objects(
    paths: ToolchainPaths,
    root: Path,
    interfaces: dict[str, Path],
    codegen_interfaces: dict[str, Path],
    *,
    profile: StdlibProfile,
    max_type_depth: int | None,
    deadline: float,
    total_timeout: float,
) -> tuple[dict[str, Path], dict[str, Path]]:
    bodies = {crate: root / f"{crate}.rtb" for crate in STDLIB_CRATES}
    exports = {crate: root / f"{crate}.rtg" for crate in STDLIB_CRATES}
    bodies_marker = root / ".bodies.done"
    if not _tier_complete(bodies_marker, [*bodies.values(), *exports.values()]):
        with tempfile.TemporaryDirectory(prefix=".tmp-bodies-", dir=root) as tmp:
            stage = Path(tmp)
            for crate in STDLIB_CRATES:
                cmd = [
                    "bodies",
                    "--library-crates",
                    LIBRARY_CRATES_ARG,
                    "--crate-name",
                    crate,
                    "--output",
                    str(stage / f"{crate}.rtb"),
                    "--export-output",
                    str(stage / f"{crate}.rtg"),
                    *_depth_flags(max_type_depth),
                ]
                for dep in STDLIB_DEPS[crate]:
                    cmd.extend(
                        [
                            "--interface",
                            str(interfaces[dep]),
                            "--codegen-interface",
                            str(codegen_interfaces[dep]),
                        ]
                    )
                cmd.append(str(paths.library_dir / crate / "src" / "lib.rt"))
                step_timeout = remaining_timeout(
                    deadline, total_timeout, [str(paths.rattle_bin), *cmd]
                )
                _run_rattle(
                    paths, cmd, step_label=f"bodies({crate})", timeout=step_timeout
                )

            for crate in STDLIB_CRATES:
                os.replace(stage / f"{crate}.rtb", bodies[crate])
                os.replace(stage / f"{crate}.rtg", exports[crate])
            marker_tmp = stage / ".bodies.done"
            marker_tmp.write_text("ok\n", encoding="utf-8")
            os.replace(marker_tmp, bodies_marker)

    obj_dir = root / f"objects-{profile}"
    objects = {crate: obj_dir / f"{crate}.o" for crate in STDLIB_CRATES}
    obj_marker = obj_dir / ".objects.done"
    if not _tier_complete(obj_marker, list(objects.values())):
        obj_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix=".tmp-obj-", dir=obj_dir) as tmp:
            stage = Path(tmp)
            for crate in STDLIB_CRATES:
                cmd = [
                    "object",
                    "--crate-name",
                    crate,
                    "--output",
                    str(stage / f"{crate}.o"),
                    *_depth_flags(max_type_depth),
                ]
                if profile == "o3":
                    cmd.append("-O3")
                cmd.append(str(bodies[crate]))
                for dep in STDLIB_DEPS[crate]:
                    cmd.append(str(exports[dep]))
                step_timeout = remaining_timeout(
                    deadline, total_timeout, [str(paths.rattle_bin), *cmd]
                )
                _run_rattle(
                    paths,
                    cmd,
                    step_label=f"object({crate},{profile})",
                    timeout=step_timeout,
                )

            for crate in STDLIB_CRATES:
                os.replace(stage / f"{crate}.o", objects[crate])
            marker_tmp = stage / ".objects.done"
            marker_tmp.write_text("ok\n", encoding="utf-8")
            os.replace(marker_tmp, obj_marker)

    return exports, objects


def _ensure_mirs(
    paths: ToolchainPaths,
    root: Path,
    interfaces: dict[str, Path],
    codegen_interfaces: dict[str, Path],
    *,
    max_type_depth: int | None,
    deadline: float,
    total_timeout: float,
) -> dict[str, Path]:
    mirs = {crate: root / f"{crate}.mir" for crate in STDLIB_CRATES}
    marker = root / ".mir.done"
    if _tier_complete(marker, list(mirs.values())):
        return mirs

    with tempfile.TemporaryDirectory(prefix=".tmp-mir-", dir=root) as tmp:
        stage = Path(tmp)
        for crate in STDLIB_CRATES:
            cmd = [
                "mir",
                "--library-crates",
                LIBRARY_CRATES_ARG,
                "--crate-name",
                crate,
                "--output",
                str(stage / f"{crate}.mir"),
                *_depth_flags(max_type_depth),
            ]
            for dep in STDLIB_DEPS[crate]:
                cmd.extend(
                    [
                        "--interface",
                        str(interfaces[dep]),
                        "--codegen-interface",
                        str(codegen_interfaces[dep]),
                    ]
                )
            cmd.append(str(paths.library_dir / crate / "src" / "lib.rt"))
            step_timeout = remaining_timeout(
                deadline, total_timeout, [str(paths.rattle_bin), *cmd]
            )
            _run_rattle(paths, cmd, step_label=f"mir({crate})", timeout=step_timeout)

        for crate in STDLIB_CRATES:
            os.replace(stage / f"{crate}.mir", mirs[crate])
        marker_tmp = stage / ".mir.done"
        marker_tmp.write_text("ok\n", encoding="utf-8")
        os.replace(marker_tmp, marker)

    return mirs


def _has_valid_cache_marker(stdlib_root: Path) -> bool:
    marker = stdlib_root / CACHE_MARKER_NAME
    try:
        st = os.lstat(marker)
    except OSError:
        return False
    if not stat.S_ISREG(st.st_mode) or st.st_size != len(CACHE_MARKER_BYTES):
        return False
    try:
        return marker.read_bytes() == CACHE_MARKER_BYTES
    except OSError:
        return False


def _validate_cache_root(stdlib_root: Path) -> None:
    try:
        st = os.lstat(stdlib_root)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode):
        raise ToolchainError(
            f"Refusing to use symbolic link cache directory: {stdlib_root}"
        )
    if not stat.S_ISDIR(st.st_mode):
        raise ToolchainError(f"Cache path {stdlib_root} is not a directory")
    if not _has_valid_cache_marker(stdlib_root) and any(stdlib_root.iterdir()):
        raise ToolchainError(
            f"Refusing to use non-empty directory {stdlib_root} without "
            f"{CACHE_MARKER_NAME} marker"
        )


def _ensure_cache_root(stdlib_root: Path) -> None:
    _validate_cache_root(stdlib_root)
    stdlib_root.mkdir(parents=True, exist_ok=True)
    if not _has_valid_cache_marker(stdlib_root):
        marker = stdlib_root / CACHE_MARKER_NAME
        tmp_path = stdlib_root / f".tmp-marker-{os.getpid()}-{threading.get_ident()}"
        try:
            tmp_path.write_bytes(CACHE_MARKER_BYTES)
            os.replace(tmp_path, marker)
        except BaseException:
            tmp_path.unlink(missing_ok=True)
            raise


def _try_load_stdlib(
    stdlib_root: Path,
    root: Path,
    cache_key: str,
    *,
    need_objects: bool,
    need_mir: bool,
    profile: StdlibProfile,
) -> StdlibArtifacts | None:
    if stdlib_root.is_symlink() or not _has_valid_cache_marker(stdlib_root):
        return None
    interfaces = {crate: root / f"{crate}.rti" for crate in STDLIB_CRATES}
    codegen_interfaces = {crate: root / f"{crate}.rtc" for crate in STDLIB_CRATES}
    if not _tier_complete(
        root / ".interfaces.done", [*interfaces.values(), *codegen_interfaces.values()]
    ):
        return None

    exports: dict[str, Path] = {}
    objects: dict[str, Path] = {}
    if need_objects:
        bodies = {crate: root / f"{crate}.rtb" for crate in STDLIB_CRATES}
        exports = {crate: root / f"{crate}.rtg" for crate in STDLIB_CRATES}
        if not _tier_complete(
            root / ".bodies.done", [*bodies.values(), *exports.values()]
        ):
            return None
        obj_dir = root / f"objects-{profile}"
        objects = {crate: obj_dir / f"{crate}.o" for crate in STDLIB_CRATES}
        if not _tier_complete(obj_dir / ".objects.done", list(objects.values())):
            return None

    mirs: dict[str, Path] = {}
    if need_mir:
        mirs = {crate: root / f"{crate}.mir" for crate in STDLIB_CRATES}
        if not _tier_complete(root / ".mir.done", list(mirs.values())):
            return None

    return StdlibArtifacts(
        cache_key=cache_key,
        root=root,
        profile=profile,
        interfaces=interfaces,
        codegen_interfaces=codegen_interfaces,
        exports=exports,
        objects=objects,
        mirs=mirs,
    )


@contextmanager
def use_stdlib(
    paths: ToolchainPaths,
    *,
    need_objects: bool = False,
    need_mir: bool = False,
    profile: StdlibProfile = "dev",
    max_type_depth: int | None = None,
    timeout: float = 120.0,
) -> Generator[StdlibArtifacts]:
    """Materialize stdlib artifacts and hold a shared cache lock while in use."""
    deadline = time.monotonic() + timeout
    cache_key = compute_stdlib_cache_key(paths, max_type_depth=max_type_depth)
    stdlib_root = paths.cache_dir / "stdlib"
    root = stdlib_root / cache_key
    locks_dir = paths.cache_dir / "locks"
    cache_lock = locks_dir / "stdlib.lock"
    build_lock = locks_dir / f"stdlib-{cache_key}.lock"
    init_lock = locks_dir / "stdlib-init.lock"

    if not cache_lock.exists():
        try:
            _validate_cache_root(stdlib_root)
        except ToolchainError:
            if not cache_lock.exists():
                raise

    cache_wait = remaining_timeout(deadline, timeout, ["flock", str(cache_lock)])
    with file_lock(cache_lock, shared=True, timeout=cache_wait) as cache_lock_id:
        artifacts = _try_load_stdlib(
            stdlib_root,
            root,
            cache_key,
            need_objects=need_objects,
            need_mir=need_mir,
            profile=profile,
        )
        if artifacts is None:
            build_wait = remaining_timeout(
                deadline, timeout, ["flock", str(build_lock)]
            )
            with file_lock(
                build_lock,
                shared=False,
                timeout=build_wait,
                distinct_from=(cache_lock_id,),
            ) as build_lock_id:
                artifacts = _try_load_stdlib(
                    stdlib_root,
                    root,
                    cache_key,
                    need_objects=need_objects,
                    need_mir=need_mir,
                    profile=profile,
                )
                if artifacts is None:
                    if stdlib_root.is_symlink() or not _has_valid_cache_marker(
                        stdlib_root
                    ):
                        init_wait = remaining_timeout(
                            deadline, timeout, ["flock", str(init_lock)]
                        )
                        with file_lock(
                            init_lock,
                            shared=False,
                            timeout=init_wait,
                            distinct_from=(cache_lock_id, build_lock_id),
                        ):
                            _ensure_cache_root(stdlib_root)
                    interfaces, codegen_interfaces = _ensure_interfaces(
                        paths,
                        root,
                        max_type_depth=max_type_depth,
                        deadline=deadline,
                        total_timeout=timeout,
                    )
                    exports: dict[str, Path] = {}
                    objects: dict[str, Path] = {}
                    mirs: dict[str, Path] = {}
                    if need_objects:
                        exports, objects = _ensure_bodies_and_objects(
                            paths,
                            root,
                            interfaces,
                            codegen_interfaces,
                            profile=profile,
                            max_type_depth=max_type_depth,
                            deadline=deadline,
                            total_timeout=timeout,
                        )
                    if need_mir:
                        mirs = _ensure_mirs(
                            paths,
                            root,
                            interfaces,
                            codegen_interfaces,
                            max_type_depth=max_type_depth,
                            deadline=deadline,
                            total_timeout=timeout,
                        )
                    artifacts = StdlibArtifacts(
                        cache_key=cache_key,
                        root=root,
                        profile=profile,
                        interfaces=interfaces,
                        codegen_interfaces=codegen_interfaces,
                        exports=exports,
                        objects=objects,
                        mirs=mirs,
                    )
        yield artifacts


def ensure_stdlib(
    paths: ToolchainPaths,
    *,
    need_objects: bool = False,
    need_mir: bool = False,
    profile: StdlibProfile = "dev",
    max_type_depth: int | None = None,
    timeout: float = 120.0,
) -> StdlibArtifacts:
    """Materialize requested stdlib artifacts in the content-addressed cache."""
    with use_stdlib(
        paths,
        need_objects=need_objects,
        need_mir=need_mir,
        profile=profile,
        max_type_depth=max_type_depth,
        timeout=timeout,
    ) as artifacts:
        return artifacts


def clean_cache(
    paths_or_cache_dir: ToolchainPaths | Path,
    *,
    timeout: float | None = None,
) -> Path:
    """Delete cached stdlib artifacts under <cache_dir>/stdlib after active users finish."""
    cache_dir = (
        paths_or_cache_dir.cache_dir
        if isinstance(paths_or_cache_dir, ToolchainPaths)
        else paths_or_cache_dir.expanduser().resolve()
    )
    stdlib_dir = cache_dir / "stdlib"
    cache_lock = cache_dir / "locks" / "stdlib.lock"

    if not cache_lock.exists():
        if not stdlib_dir.exists() and not stdlib_dir.is_symlink():
            return stdlib_dir
        if (
            stdlib_dir.is_symlink() or not _has_valid_cache_marker(stdlib_dir)
        ) and not cache_lock.exists():
            raise ToolchainError(
                f"Refusing to clean {stdlib_dir}: missing {CACHE_MARKER_NAME} marker"
            )

    with file_lock(cache_lock, shared=False, timeout=timeout):
        if not stdlib_dir.exists() and not stdlib_dir.is_symlink():
            return stdlib_dir
        if stdlib_dir.is_symlink() or not _has_valid_cache_marker(stdlib_dir):
            raise ToolchainError(
                f"Refusing to clean {stdlib_dir}: missing {CACHE_MARKER_NAME} marker"
            )
        shutil.rmtree(stdlib_dir)
        return stdlib_dir
