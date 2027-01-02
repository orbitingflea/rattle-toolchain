"""Toolchain binary, standard library, and WebAssembly environment resolution."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from .models import BackendName, RTestError

STDLIB_DAG: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("core", ()),
    ("os", ("core",)),
    ("access", ("core", "os")),
    ("heap", ("core", "access", "os")),
    ("global", ("core",)),
    ("alloc", ("core", "global")),
    ("std", ("core", "access", "alloc", "global", "heap", "os")),
)
STDLIB_NAMES: tuple[str, ...] = tuple(name for name, _ in STDLIB_DAG)
ALL_LIBRARY_CRATES: str = ",".join(STDLIB_NAMES)

_NODE_VERSION_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)")
_MIN_NODE_VERSION = (22, 6, 0)


@dataclass(frozen=True)
class ToolchainEnv:
    """Resolved paths needed to compile and execute Rattle tests."""

    rattle_home: Path
    rattle_bin: Path
    wasm_dir: Path | None
    node_bin: str | None
    build_cache_dir: Path


def default_build_cache_dir(explicit: Path | None = None) -> Path:
    """Return the persistent directory used for cached stdlib test artifacts."""
    if explicit is not None:
        return explicit.expanduser().resolve()
    env_dir = os.environ.get("RATTLE_TEST_CACHE")
    if env_dir:
        return Path(env_dir).expanduser().resolve()
    xdg = os.environ.get("XDG_CACHE_HOME")
    if xdg:
        return (Path(xdg).expanduser() / "rattle-test").resolve()
    return (Path.home() / ".cache" / "rattle-test").resolve()


def detect_node_binary() -> tuple[str, tuple[int, int, int]]:
    """Locate Node >= 22.6 on PATH or fail loudly."""
    node = shutil.which("node")
    if not node:
        raise RTestError("WebAssembly backend requires `node` (>= 22.6) on PATH")
    proc = subprocess.run(
        [node, "--version"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RTestError(f"Failed to query Node version: {proc.stderr.strip()}")
    match = _NODE_VERSION_RE.match(proc.stdout.strip())
    if not match:
        raise RTestError(f"Unrecognized Node version output: {proc.stdout.strip()!r}")
    version = (int(match.group(1)), int(match.group(2)), int(match.group(3)))
    if version < _MIN_NODE_VERSION:
        ver_str = ".".join(str(part) for part in version)
        raise RTestError(
            f"WebAssembly backend requires Node >= 22.6.0 (found {ver_str})"
        )
    return node, version


def _validate_rattle_home(rattle_home: Path) -> Path:
    resolved = rattle_home.expanduser().resolve()
    rattle_bin = resolved / "build" / "rattle"
    if not rattle_bin.is_file() or not os.access(rattle_bin, os.X_OK):
        raise RTestError(
            f"Executable Rattle compiler not found at {rattle_bin} "
            "(set --rattle-home or RATTLE_HOME)"
        )
    for crate in STDLIB_NAMES:
        entry = resolved / "library" / crate / "src" / "lib.rt"
        if not entry.is_file():
            raise RTestError(f"Missing Rattle standard library source: {entry}")
    return resolved


def _validate_wasm_dir(wasm_dir: Path) -> Path:
    resolved = wasm_dir.expanduser().resolve()
    for rel in ("src/mir.ts", "src/link.ts", "host/node.js", "runtime/ygg_runtime.rt"):
        target = resolved / rel
        if not target.is_file():
            raise RTestError(
                f"Incomplete ygg-rattle-wasm checkout (missing {target}); "
                "set --wasm-dir or YGG_RATTLE_WASM_DIR"
            )
    return resolved


def _fetch_from_manifest(
    components: tuple[str, ...],
    *,
    release_tag: str | None,
    manifest_path: Path | None,
    toolchain_cache_dir: Path | None,
    source_dir: Path | None,
    base_url: str | None,
) -> dict[str, str]:
    from toolchain.archive import ArchiveError
    from toolchain.cache import CacheError, resolve_toolchain_env
    from toolchain.manifest import ManifestError, load_manifest

    try:
        manifest = load_manifest(manifest_path)
        release = manifest.get_release(release_tag)
        env, _ = resolve_toolchain_env(
            manifest,
            release,
            components,
            cache_dir=toolchain_cache_dir,
            source_dir=source_dir,
            base_url=base_url,
        )
    except (ManifestError, ArchiveError, CacheError, OSError) as exc:
        raise RTestError(
            f"Failed to resolve toolchain via releases.json: {exc}"
        ) from exc
    return env


def resolve_environment(
    *,
    backend: BackendName | Literal["list"],
    rattle_home: Path | None = None,
    wasm_dir: Path | None = None,
    build_cache_dir: Path | None = None,
    release_tag: str | None = None,
    manifest_path: Path | None = None,
    toolchain_cache_dir: Path | None = None,
    source_dir: Path | None = None,
    base_url: str | None = None,
) -> ToolchainEnv:
    """Resolve compiler, optional ygg-rattle-wasm, Node, and build cache paths."""
    need_wasm = backend == "wasm"
    node_bin: str | None = None
    if need_wasm:
        node_bin, _ = detect_node_binary()

    resolved_rattle: Path | None = None
    if rattle_home is not None:
        resolved_rattle = _validate_rattle_home(rattle_home)
    elif os.environ.get("RATTLE_HOME"):
        resolved_rattle = _validate_rattle_home(Path(os.environ["RATTLE_HOME"]))

    resolved_wasm: Path | None = None
    if need_wasm:
        if wasm_dir is not None:
            resolved_wasm = _validate_wasm_dir(wasm_dir)
        elif os.environ.get("YGG_RATTLE_WASM_DIR"):
            resolved_wasm = _validate_wasm_dir(Path(os.environ["YGG_RATTLE_WASM_DIR"]))

    missing_components: list[str] = []
    if resolved_rattle is None:
        missing_components.append("compiler")
    if need_wasm and resolved_wasm is None:
        missing_components.append("wasm")

    if missing_components:
        fetched = _fetch_from_manifest(
            tuple(missing_components),
            release_tag=release_tag,
            manifest_path=manifest_path,
            toolchain_cache_dir=toolchain_cache_dir,
            source_dir=source_dir,
            base_url=base_url,
        )
        if resolved_rattle is None:
            resolved_rattle = _validate_rattle_home(Path(fetched["RATTLE_HOME"]))
        if need_wasm and resolved_wasm is None:
            resolved_wasm = _validate_wasm_dir(Path(fetched["YGG_RATTLE_WASM_DIR"]))

    assert resolved_rattle is not None
    return ToolchainEnv(
        rattle_home=resolved_rattle,
        rattle_bin=resolved_rattle / "build" / "rattle",
        wasm_dir=resolved_wasm,
        node_bin=node_bin,
        build_cache_dir=default_build_cache_dir(build_cache_dir),
    )
