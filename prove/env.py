"""Toolchain environment resolution and cached stdlib interface builder for `rattle-prove`."""

from __future__ import annotations

import fcntl
import hashlib
import os
import shutil
import subprocess
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from toolchain.archive import ArchiveError, sha256_file
from toolchain.cache import CacheError, default_cache_dir, resolve_toolchain_env
from toolchain.manifest import ManifestError, load_manifest

from .checked import CheckedStore
from .logic import ResolvedLogic, ensure_logic_source_tree, resolve_logic_inputs
from .models import STDLIB_DEPS, STDLIB_ORDER, ProveError, expand_stdlib_deps


@dataclass(frozen=True)
class ProveEnv:
    """Resolved compiler, checked proof store, pinned logic source root, and cache paths."""

    release_tag: str
    rattle_home: Path
    rattle_bin: Path
    checked_store: CheckedStore
    rattle_src_root: Path
    cache_root: Path

    def resolve_logic(self, *, linux: bool = False) -> ResolvedLogic:
        checked_dir = self.checked_store.checked_logic_dir(linux=linux)
        label = "checked-linux-logic" if linux else "checked-logic"
        return resolve_logic_inputs(
            checked_dir=checked_dir,
            rattle_src_root=self.rattle_src_root,
            cache_root=self.cache_root,
            label=label,
        )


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


def resolve_prove_env(
    *,
    manifest_path: Path | None = None,
    release_tag: str | None = None,
    cache_dir: Path | None = None,
    source_dir: Path | None = None,
    base_url: str | None = None,
    rattle_home: Path | None = None,
    checked_dir: Path | None = None,
    rattle_src: Path | None = None,
) -> ProveEnv:
    """Resolve `rattle`, `build/checked`, and logic sources from overrides or `releases.json`."""
    resolved_cache = (
        cache_dir.expanduser().resolve()
        if cache_dir is not None
        else default_cache_dir()
    )
    prove_cache = resolved_cache / "prove"

    env_home = rattle_home or (
        Path(os.environ["RATTLE_HOME"]) if os.environ.get("RATTLE_HOME") else None
    )
    env_checked = checked_dir or (
        Path(os.environ["RATTLE_CHECKED_DIR"])
        if os.environ.get("RATTLE_CHECKED_DIR")
        else None
    )
    env_src = rattle_src or (
        Path(os.environ["RATTLE_SRC"]) if os.environ.get("RATTLE_SRC") else None
    )

    try:
        manifest = load_manifest(manifest_path)
        release = manifest.get_release(release_tag)
    except ManifestError as exc:
        raise ProveError(str(exc)) from exc

    missing_components: list[str] = []
    if env_home is None:
        missing_components.append("compiler")
    if env_checked is None:
        missing_components.append("checked")

    if missing_components:
        try:
            resolved_env, _ = resolve_toolchain_env(
                manifest,
                release,
                missing_components,
                cache_dir=resolved_cache,
                source_dir=source_dir,
                base_url=base_url,
            )
        except (CacheError, ArchiveError) as exc:
            raise ProveError(str(exc)) from exc
        if env_home is None:
            env_home = Path(resolved_env["RATTLE_HOME"])
        if env_checked is None:
            env_checked = Path(resolved_env["RATTLE_CHECKED_DIR"])

    assert env_home is not None
    assert env_checked is not None

    home_resolved = env_home.expanduser().resolve()
    rattle_bin = home_resolved / "build" / "rattle"
    if not rattle_bin.is_file():
        raise ProveError(f"Missing Rattle compiler binary at {rattle_bin}")
    if not os.access(rattle_bin, os.X_OK):
        raise ProveError(f"Rattle compiler binary is not executable: {rattle_bin}")

    release_cache = prove_cache / release.tag
    checked_store = CheckedStore(env_checked, release_cache)
    src_root = ensure_logic_source_tree(
        rattle_repo=release.rattle.repo,
        rattle_commit=release.rattle.commit,
        cache_root=release_cache,
        rattle_src=env_src,
    )

    return ProveEnv(
        release_tag=release.tag,
        rattle_home=home_resolved,
        rattle_bin=rattle_bin,
        checked_store=checked_store,
        rattle_src_root=src_root,
        cache_root=release_cache,
    )


def _stdlib_fingerprint(
    rattle_bin: Path, rattle_home: Path, crates: Sequence[str]
) -> str:
    digest = hashlib.sha256()
    digest.update(sha256_file(rattle_bin).encode("ascii"))
    digest.update(b"\n")
    for crate in crates:
        src_dir = rattle_home / "library" / crate / "src"
        if not (src_dir / "lib.rt").is_file():
            raise ProveError(f"Missing stdlib crate source: {src_dir / 'lib.rt'}")
        for path in sorted(p for p in src_dir.rglob("*") if p.is_file()):
            rel = path.relative_to(rattle_home).as_posix()
            digest.update(f"{rel}:{sha256_file(path)}\n".encode("ascii"))
    return digest.hexdigest()[:16]


def ensure_stdlib_interfaces(
    env: ProveEnv, stdlib_crates: Sequence[str] = STDLIB_ORDER
) -> dict[str, tuple[Path, Path]]:
    """Build and cache `.rti` and `.rtc` interfaces for the requested stdlib closure."""
    closure = expand_stdlib_deps(tuple(stdlib_crates))
    fingerprint = _stdlib_fingerprint(env.rattle_bin, env.rattle_home, closure)
    iface_root = env.cache_root / "stdlib-ifaces" / fingerprint
    lock_path = env.cache_root / "locks" / f"stdlib-ifaces-{fingerprint}.lock"

    results: dict[str, tuple[Path, Path]] = {}
    with _exclusive_lock(lock_path):
        iface_root.mkdir(parents=True, exist_ok=True)
        for crate in closure:
            rti = iface_root / f"{crate}.rti"
            rtc = iface_root / f"{crate}.rtc"
            if (
                rti.is_file()
                and rtc.is_file()
                and rti.stat().st_size > 0
                and rtc.stat().st_size > 0
            ):
                results[crate] = (rti, rtc)
                continue

            deps = expand_stdlib_deps(STDLIB_DEPS[crate]) if STDLIB_DEPS[crate] else ()
            lib_crates = ",".join((*deps, crate))
            stage_dir = iface_root / f".{crate}.tmp.{os.getpid()}"
            shutil.rmtree(stage_dir, ignore_errors=True)
            stage_dir.mkdir(parents=True, exist_ok=True)
            stage_rti = stage_dir / f"{crate}.rti"
            stage_rtc = stage_dir / f"{crate}.rtc"
            try:
                cmd = [
                    str(env.rattle_bin),
                    "interface",
                    "--crate-name",
                    crate,
                    "--library-crates",
                    lib_crates,
                    "--output",
                    str(stage_rti),
                    "--codegen-output",
                    str(stage_rtc),
                ]
                for dep in STDLIB_DEPS[crate]:
                    dep_rti, dep_rtc = results[dep]
                    cmd.extend(
                        [
                            "--interface",
                            str(dep_rti),
                            "--codegen-interface",
                            str(dep_rtc),
                        ]
                    )
                cmd.append(str(env.rattle_home / "library" / crate / "src" / "lib.rt"))
                proc = subprocess.run(
                    cmd,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=180,
                    check=False,
                )
                if proc.returncode != 0:
                    detail = (proc.stderr or proc.stdout).strip()
                    raise ProveError(
                        f"Failed compiling stdlib interface for {crate}: {detail}"
                    )
                os.replace(stage_rti, rti)
                os.replace(stage_rtc, rtc)
            finally:
                shutil.rmtree(stage_dir, ignore_errors=True)

            results[crate] = (rti, rtc)

    return results
