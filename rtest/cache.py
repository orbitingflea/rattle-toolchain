"""Content-addressed, file-locked persistent cache for Rattle standard library artifacts."""

from __future__ import annotations

import fcntl
import hashlib
import os
import shutil
import subprocess
import threading
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from .models import RTestError
from .toolchain_env import ALL_LIBRARY_CRATES, STDLIB_DAG, ToolchainEnv

CacheTier = Literal["interface", "native", "native-o3", "interpret", "wasm"]

_HASH_CHUNK_BYTES = 1 << 20
_SOURCE_SUFFIXES = (".rt", ".rs")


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
def _exclusive_lock(lock_path: Path) -> Iterator[None]:
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_CLOEXEC, 0o644)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _hash_file_into(digest: hashlib._Hash, path: Path) -> None:
    with path.open("rb") as handle:
        while chunk := handle.read(_HASH_CHUNK_BYTES):
            digest.update(chunk)


def compute_stdlib_cache_key(rattle_home: Path, rattle_bin: Path) -> str:
    """Compute a content hash of the compiler binary and all standard library sources."""
    digest = hashlib.sha256()
    digest.update(b"rtest-stdlib-v1\0")
    _hash_file_into(digest, rattle_bin)
    digest.update(b"\0")
    for crate_name, _ in STDLIB_DAG:
        src_dir = rattle_home / "library" / crate_name / "src"
        files = sorted(
            p
            for p in src_dir.rglob("*")
            if p.is_file() and p.suffix in _SOURCE_SUFFIXES
        )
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


def ensure_stdlib_artifacts(env: ToolchainEnv, *, tier: CacheTier) -> StdlibArtifacts:
    """Build and cache standard library artifacts required for the selected backend tier."""
    key = compute_stdlib_cache_key(env.rattle_home, env.rattle_bin)
    cache_root = env.build_cache_dir / "stdlib" / key
    lock_path = env.build_cache_dir / "locks" / f"stdlib-{key}.lock"

    interfaces: dict[str, Path] = {}
    codegen_interfaces: dict[str, Path] = {}
    exports: dict[str, Path] = {}
    objects: dict[str, Path] = {}
    mirs: dict[str, Path] = {}
    ygg_runtime_mir: Path | None = None

    need_native = tier in ("native", "native-o3")
    need_mir = tier in ("interpret", "wasm")
    opt_dir = "o3" if tier == "native-o3" else "dev"

    with _exclusive_lock(lock_path):
        cache_root.mkdir(parents=True, exist_ok=True)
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

        if tier == "wasm":
            if env.wasm_dir is None:
                raise RTestError(
                    "WebAssembly backend requires ygg-rattle-wasm directory"
                )
            runtime_rt = env.wasm_dir / "runtime" / "ygg_runtime.rt"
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


def clean_build_cache(cache_dir: Path) -> bool:
    """Remove cached standard library artifact entries under `stdlib/`, preserving locks and unrelated files."""
    stdlib_dir = cache_dir / "stdlib"
    if not stdlib_dir.is_dir():
        return False
    removed = False
    for entry in sorted(stdlib_dir.iterdir(), key=lambda p: p.name):
        lock_path = cache_dir / "locks" / f"stdlib-{entry.name}.lock"
        with _exclusive_lock(lock_path):
            if entry.is_dir() and not entry.is_symlink():
                shutil.rmtree(entry)
                removed = True
            elif entry.exists() or entry.is_symlink():
                entry.unlink()
                removed = True
    try:
        stdlib_dir.rmdir()
        removed = True
    except OSError:
        pass
    return removed
