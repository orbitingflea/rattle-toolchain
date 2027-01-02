"""Content-addressed, file-locked persistent cache for Rattle standard library artifacts."""

from __future__ import annotations

import errno
import fcntl
import hashlib
import os
import re
import shutil
import stat
import subprocess
import threading
from collections.abc import Generator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from .models import RTestError
from .toolchain_env import ALL_LIBRARY_CRATES, STDLIB_DAG, ToolchainEnv

CacheTier = Literal["interface", "native", "native-o3", "interpret", "wasm"]

_HASH_CHUNK_BYTES = 1 << 20
_SOURCE_SUFFIXES = (".rt", ".rs")
_CACHE_ENTRY_MARKER = ".rtest-stdlib-cache"
_CACHE_ENTRY_MARKER_CONTENT = b"rtest-stdlib-v2\n"
_CACHE_KEY_RE = re.compile(r"^[0-9a-f]{32}$")


@dataclass(frozen=True)
class StdlibArtifacts:
    """Paths to cached compiled standard library artifacts."""

    cache_key: str
    cache_root: Path
    interfaces: dict[str, Path]
    codegen_interfaces: dict[str, Path]
    exports: dict[str, Path]
    objects: dict[str, Path]
    mirs: dict[str, Path]
    ygg_runtime_mir: Path | None = None

    def ordered_exports(self) -> list[Path]:
        return [self.exports[name] for name, _ in STDLIB_DAG if name in self.exports]

    def ordered_objects(self) -> list[Path]:
        return [self.objects[name] for name, _ in STDLIB_DAG if name in self.objects]

    def ordered_mirs(self) -> list[Path]:
        return [self.mirs[name] for name, _ in STDLIB_DAG if name in self.mirs]


@contextmanager
def _file_lock(
    lock_path: Path,
    *,
    shared: bool = False,
    distinct_from: tuple[int, int] | None = None,
) -> Generator[tuple[int, int], None, None]:
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_CLOEXEC, 0o644)
    mode = fcntl.LOCK_SH if shared else fcntl.LOCK_EX
    locked = False
    try:
        st = os.fstat(fd)
        lock_id = (st.st_dev, st.st_ino)
        if distinct_from is not None and lock_id == distinct_from:
            raise RTestError(f"Refusing to nest lock on aliased lock file: {lock_path}")
        fcntl.flock(fd, mode)
        locked = True
        yield lock_id
    finally:
        try:
            if locked:
                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _hash_file_into(digest: hashlib._Hash, path: Path) -> None:
    with path.open("rb") as handle:
        while chunk := handle.read(_HASH_CHUNK_BYTES):
            digest.update(chunk)


def _collect_source_files(src_dir: Path) -> list[Path]:
    files: list[Path] = []
    if not src_dir.is_dir():
        return files
    root_stat = os.stat(src_dir)
    ancestors: set[tuple[int, int]] = {(root_stat.st_dev, root_stat.st_ino)}

    def _walk(directory: Path) -> None:
        with os.scandir(directory) as entries:
            sorted_entries = sorted(entries, key=lambda entry: entry.name)
        for entry in sorted_entries:
            entry_path = Path(entry.path)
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
                ancestors.add(dir_id)
                try:
                    _walk(entry_path)
                finally:
                    ancestors.remove(dir_id)
            elif stat.S_ISREG(st.st_mode) and entry_path.suffix in _SOURCE_SUFFIXES:
                files.append(entry_path)

    _walk(src_dir)
    files.sort(key=lambda p: p.relative_to(src_dir).as_posix())
    return files


def compute_stdlib_cache_key(rattle_home: Path, rattle_bin: Path) -> str:
    """Compute a content hash of the compiler binary and all standard library sources."""
    digest = hashlib.sha256()
    digest.update(b"rtest-stdlib-v2\0")
    _hash_file_into(digest, rattle_bin)
    digest.update(b"\0")
    for crate_name, _ in STDLIB_DAG:
        src_dir = rattle_home / "library" / crate_name / "src"
        files = _collect_source_files(src_dir)
        digest.update(crate_name.encode("utf-8"))
        digest.update(b"\0")
        for src_file in files:
            rel = src_file.relative_to(src_dir).as_posix().encode("utf-8")
            digest.update(rel)
            digest.update(b"\0")
            _hash_file_into(digest, src_file)
            digest.update(b"\0")
    return digest.hexdigest()[:32]


def _compute_runtime_hash(stdlib_key: str, runtime_rt: Path) -> str:
    digest = hashlib.sha256()
    digest.update(stdlib_key.encode("utf-8"))
    digest.update(b"\0")
    _hash_file_into(digest, runtime_rt)
    return digest.hexdigest()[:16]


def _tmp_sibling(dest: Path) -> Path:
    return (
        dest.parent
        / f".{dest.stem}.tmp.{os.getpid()}.{threading.get_ident()}{dest.suffix}"
    )


def _run_rattle_step(rattle_bin: Path, args: Sequence[str], *, label: str) -> None:
    try:
        proc = subprocess.run(
            [str(rattle_bin), *args],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        raise RTestError(f"Failed to invoke {rattle_bin} for {label}: {exc}") from exc
    if proc.returncode != 0:
        detail = (
            proc.stderr or proc.stdout
        ).strip() or f"exit status {proc.returncode}"
        raise RTestError(f"rattle {label} failed:\n{detail}")


def _ensure_not_symlink_dir(path: Path, *, verb: str, label: str) -> None:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode):
        raise RTestError(f"Refusing to {verb} symbolic link {label}: {path}")
    if not stat.S_ISDIR(st.st_mode):
        raise RTestError(f"Refusing to {verb} non-directory {label}: {path}")


def _has_valid_marker(cache_root: Path) -> bool:
    marker = cache_root / _CACHE_ENTRY_MARKER
    try:
        st = os.lstat(marker)
    except OSError:
        return False
    if not stat.S_ISREG(st.st_mode):
        return False
    try:
        return marker.read_bytes() == _CACHE_ENTRY_MARKER_CONTENT
    except OSError:
        return False


def _is_cache_entry(entry: Path) -> bool:
    if entry.is_symlink() or not entry.is_dir():
        return False
    if not _CACHE_KEY_RE.fullmatch(entry.name):
        return False
    return _has_valid_marker(entry)


def _try_load_cached_artifacts(
    cache_root: Path,
    key: str,
    tier: CacheTier,
    *,
    runtime_rt: Path | None,
) -> StdlibArtifacts | None:
    if not _is_cache_entry(cache_root):
        return None

    need_native = tier in ("native", "native-o3")
    need_mir = tier in ("interpret", "wasm")
    opt_dir = "o3" if tier == "native-o3" else "dev"

    interfaces: dict[str, Path] = {}
    codegen_interfaces: dict[str, Path] = {}
    exports: dict[str, Path] = {}
    objects: dict[str, Path] = {}
    mirs: dict[str, Path] = {}
    ygg_runtime_mir: Path | None = None

    for crate_name, _ in STDLIB_DAG:
        rti = cache_root / f"{crate_name}.rti"
        rtc = cache_root / f"{crate_name}.rtc"
        if not (rti.is_file() and rtc.is_file()):
            return None
        interfaces[crate_name] = rti
        codegen_interfaces[crate_name] = rtc

        if need_native:
            rtb = cache_root / f"{crate_name}.rtb"
            rtg = cache_root / f"{crate_name}.rtg"
            obj = cache_root / opt_dir / f"{crate_name}.o"
            if not (rtb.is_file() and rtg.is_file() and obj.is_file()):
                return None
            exports[crate_name] = rtg
            objects[crate_name] = obj

        if need_mir:
            mir = cache_root / f"{crate_name}.mir"
            if not mir.is_file():
                return None
            mirs[crate_name] = mir

    if runtime_rt is not None:
        rt_hash = _compute_runtime_hash(key, runtime_rt)
        rt_mir = cache_root / f"ygg_runtime-{rt_hash}.mir"
        if not rt_mir.is_file():
            return None
        ygg_runtime_mir = rt_mir

    return StdlibArtifacts(
        cache_key=key,
        cache_root=cache_root,
        interfaces=interfaces,
        codegen_interfaces=codegen_interfaces,
        exports=exports,
        objects=objects,
        mirs=mirs,
        ygg_runtime_mir=ygg_runtime_mir,
    )


def _populate_stdlib_artifacts(
    env: ToolchainEnv,
    stdlib_dir: Path,
    cache_root: Path,
    key: str,
    tier: CacheTier,
    *,
    runtime_rt: Path | None,
) -> StdlibArtifacts:
    need_native = tier in ("native", "native-o3")
    need_mir = tier in ("interpret", "wasm")
    opt_dir = "o3" if tier == "native-o3" else "dev"

    interfaces: dict[str, Path] = {}
    codegen_interfaces: dict[str, Path] = {}
    exports: dict[str, Path] = {}
    objects: dict[str, Path] = {}
    mirs: dict[str, Path] = {}
    ygg_runtime_mir: Path | None = None

    stdlib_dir.mkdir(parents=True, exist_ok=True)
    if (
        cache_root.exists()
        and not _has_valid_marker(cache_root)
        and any(cache_root.iterdir())
    ):
        raise RTestError(
            f"Refusing to use non-empty cache entry without valid marker: {cache_root}"
        )
    marker = cache_root / _CACHE_ENTRY_MARKER
    if not _has_valid_marker(cache_root):
        tmp_marker = _tmp_sibling(stdlib_dir / f"{key}.marker")
        try:
            tmp_marker.write_bytes(_CACHE_ENTRY_MARKER_CONTENT)
            cache_root.mkdir(exist_ok=True)
            os.replace(tmp_marker, marker)
        except BaseException:
            tmp_marker.unlink(missing_ok=True)
            raise

    if need_native:
        (cache_root / opt_dir).mkdir(parents=True, exist_ok=True)

    for crate_name, deps in STDLIB_DAG:
        src_root = env.rattle_home / "library" / crate_name / "src" / "lib.rt"
        rti = cache_root / f"{crate_name}.rti"
        rtc = cache_root / f"{crate_name}.rtc"
        dep_ifaces: list[str] = []
        for dep in deps:
            dep_ifaces.extend(
                [
                    "--interface",
                    str(interfaces[dep]),
                    "--codegen-interface",
                    str(codegen_interfaces[dep]),
                ]
            )

        if not (rti.is_file() and rtc.is_file()):
            tmp_rti = _tmp_sibling(rti)
            tmp_rtc = _tmp_sibling(rtc)
            try:
                _run_rattle_step(
                    env.rattle_bin,
                    [
                        "interface",
                        "--crate-name",
                        crate_name,
                        "--output",
                        str(tmp_rti),
                        "--codegen-output",
                        str(tmp_rtc),
                        "--library-crates",
                        ALL_LIBRARY_CRATES,
                        *dep_ifaces,
                        str(src_root),
                    ],
                    label=f"stdlib interface ({crate_name})",
                )
                os.replace(tmp_rti, rti)
                os.replace(tmp_rtc, rtc)
            except BaseException:
                tmp_rti.unlink(missing_ok=True)
                tmp_rtc.unlink(missing_ok=True)
                raise
        interfaces[crate_name] = rti
        codegen_interfaces[crate_name] = rtc

        if need_native:
            rtb = cache_root / f"{crate_name}.rtb"
            rtg = cache_root / f"{crate_name}.rtg"
            if not (rtb.is_file() and rtg.is_file()):
                tmp_rtb = _tmp_sibling(rtb)
                tmp_rtg = _tmp_sibling(rtg)
                try:
                    _run_rattle_step(
                        env.rattle_bin,
                        [
                            "bodies",
                            "--crate-name",
                            crate_name,
                            "--output",
                            str(tmp_rtb),
                            "--export-output",
                            str(tmp_rtg),
                            "--library-crates",
                            ALL_LIBRARY_CRATES,
                            *dep_ifaces,
                            str(src_root),
                        ],
                        label=f"stdlib bodies ({crate_name})",
                    )
                    os.replace(tmp_rtb, rtb)
                    os.replace(tmp_rtg, rtg)
                except BaseException:
                    tmp_rtb.unlink(missing_ok=True)
                    tmp_rtg.unlink(missing_ok=True)
                    raise
            exports[crate_name] = rtg

            obj = cache_root / opt_dir / f"{crate_name}.o"
            if not obj.is_file():
                tmp_obj = _tmp_sibling(obj)
                prior_exports = [
                    str(exports[n])
                    for n, _ in STDLIB_DAG
                    if n in exports and n != crate_name
                ]
                obj_args = [
                    "object",
                    "--crate-name",
                    crate_name,
                    "--output",
                    str(tmp_obj),
                    "--library-crates",
                    ALL_LIBRARY_CRATES,
                ]
                if tier == "native-o3":
                    obj_args.append("-O3")
                obj_args.extend([str(rtb), *prior_exports])
                try:
                    _run_rattle_step(
                        env.rattle_bin,
                        obj_args,
                        label=f"stdlib object/{opt_dir} ({crate_name})",
                    )
                    os.replace(tmp_obj, obj)
                except BaseException:
                    tmp_obj.unlink(missing_ok=True)
                    raise
            objects[crate_name] = obj

        if need_mir:
            mir = cache_root / f"{crate_name}.mir"
            if not mir.is_file():
                tmp_mir = _tmp_sibling(mir)
                try:
                    _run_rattle_step(
                        env.rattle_bin,
                        [
                            "mir",
                            "--crate-name",
                            crate_name,
                            "--output",
                            str(tmp_mir),
                            "--library-crates",
                            ALL_LIBRARY_CRATES,
                            *dep_ifaces,
                            str(src_root),
                        ],
                        label=f"stdlib mir ({crate_name})",
                    )
                    os.replace(tmp_mir, mir)
                except BaseException:
                    tmp_mir.unlink(missing_ok=True)
                    raise
            mirs[crate_name] = mir

    if runtime_rt is not None:
        rt_hash = _compute_runtime_hash(key, runtime_rt)
        rt_mir = cache_root / f"ygg_runtime-{rt_hash}.mir"
        if not rt_mir.is_file():
            tmp_rt = _tmp_sibling(rt_mir)
            try:
                _run_rattle_step(
                    env.rattle_bin,
                    [
                        "mir",
                        "--crate-name",
                        "ygg_runtime",
                        "--output",
                        str(tmp_rt),
                        "--library-crates",
                        ALL_LIBRARY_CRATES,
                        "--interface",
                        str(interfaces["core"]),
                        "--codegen-interface",
                        str(codegen_interfaces["core"]),
                        str(runtime_rt),
                    ],
                    label="ygg_runtime mir",
                )
                os.replace(tmp_rt, rt_mir)
            except BaseException:
                tmp_rt.unlink(missing_ok=True)
                raise
        ygg_runtime_mir = rt_mir

    return StdlibArtifacts(
        cache_key=key,
        cache_root=cache_root,
        interfaces=interfaces,
        codegen_interfaces=codegen_interfaces,
        exports=exports,
        objects=objects,
        mirs=mirs,
        ygg_runtime_mir=ygg_runtime_mir,
    )


@contextmanager
def ensure_stdlib_artifacts(
    env: ToolchainEnv, *, tier: CacheTier
) -> Generator[StdlibArtifacts, None, None]:
    """Build, cache, and shared-lock standard library artifacts for the caller's scope."""
    runtime_rt: Path | None = None
    if tier == "wasm":
        if env.wasm_dir is None:
            raise RTestError("WebAssembly backend requires ygg-rattle-wasm directory")
        runtime_rt = env.wasm_dir / "runtime" / "ygg_runtime.rt"

    stdlib_dir = env.build_cache_dir / "stdlib"
    cache_lock = env.build_cache_dir / "locks" / "stdlib.lock"
    build_lock = env.build_cache_dir / "locks" / "stdlib-build.lock"

    with _file_lock(cache_lock, shared=True) as cache_lock_id:
        key = compute_stdlib_cache_key(env.rattle_home, env.rattle_bin)
        cache_root = stdlib_dir / key
        _ensure_not_symlink_dir(stdlib_dir, verb="use", label="cache directory")
        _ensure_not_symlink_dir(cache_root, verb="use", label="cache entry")
        artifacts = _try_load_cached_artifacts(
            cache_root, key, tier, runtime_rt=runtime_rt
        )
        if artifacts is None:
            with _file_lock(build_lock, shared=False, distinct_from=cache_lock_id):
                key = compute_stdlib_cache_key(env.rattle_home, env.rattle_bin)
                cache_root = stdlib_dir / key
                _ensure_not_symlink_dir(stdlib_dir, verb="use", label="cache directory")
                _ensure_not_symlink_dir(cache_root, verb="use", label="cache entry")
                artifacts = _try_load_cached_artifacts(
                    cache_root, key, tier, runtime_rt=runtime_rt
                )
                if artifacts is None:
                    artifacts = _populate_stdlib_artifacts(
                        env,
                        stdlib_dir,
                        cache_root,
                        key,
                        tier,
                        runtime_rt=runtime_rt,
                    )
        yield artifacts


def clean_build_cache(cache_dir: Path) -> bool:
    """Remove verified cached standard library entries under `stdlib/`, preserving locks and unrelated files."""
    stdlib_dir = cache_dir / "stdlib"
    _ensure_not_symlink_dir(stdlib_dir, verb="clean", label="cache directory")
    if not stdlib_dir.exists():
        return False

    cache_lock = cache_dir / "locks" / "stdlib.lock"
    if not cache_lock.exists():
        try:
            has_cache_entry = any(
                _is_cache_entry(entry) for entry in stdlib_dir.iterdir()
            )
        except FileNotFoundError:
            return False
        if not has_cache_entry:
            return False

    with _file_lock(cache_lock, shared=False):
        _ensure_not_symlink_dir(stdlib_dir, verb="clean", label="cache directory")
        if not stdlib_dir.exists():
            return False
        removed = False
        for entry in sorted(stdlib_dir.iterdir(), key=lambda p: p.name):
            if _is_cache_entry(entry):
                shutil.rmtree(entry)
                removed = True
        if removed:
            try:
                stdlib_dir.rmdir()
            except OSError:
                pass
        return removed
