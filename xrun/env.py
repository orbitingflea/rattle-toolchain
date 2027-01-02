"""Resolve and validate local Rattle compiler, stdlib, wasm, and cache paths."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from xrun.graph import STDLIB_CRATES

MIN_NODE_VERSION = (22, 6)
NODE_VERSION_RE = re.compile(r"^v?(\d+)\.(\d+)(?:\.(\d+))?")


class ToolchainError(RuntimeError):
    """Raised when required Rattle or WebAssembly toolchain components are missing or invalid."""


@dataclass(frozen=True)
class ToolchainPaths:
    rattle_home: Path
    rattle_bin: Path
    library_dir: Path
    wasm_dir: Path | None
    wasm_cli: Path | None
    cache_dir: Path


def default_cache_dir(env: Mapping[str, str] | None = None) -> Path:
    mapping = os.environ if env is None else env
    explicit = mapping.get("RATTLE_XRUN_CACHE")
    if explicit:
        return Path(explicit).expanduser().resolve()
    xdg = mapping.get("XDG_CACHE_HOME")
    base = Path(xdg).expanduser() if xdg else Path.home() / ".cache"
    return (base / "rattle-xrun").resolve()


def resolve_toolchain(
    *,
    rattle_home: Path | None = None,
    rattle_compiler: Path | None = None,
    wasm_dir: Path | None = None,
    wasm_cli: Path | None = None,
    cache_dir: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> ToolchainPaths:
    """Resolve compiler, stdlib, optional ygg-rattle-wasm, and cache paths."""
    mapping = os.environ if env is None else env

    if rattle_compiler is not None:
        rattle_bin = rattle_compiler.expanduser().resolve()
        resolved_home = (
            rattle_home.expanduser().resolve()
            if rattle_home is not None
            else (
                Path(mapping["RATTLE_HOME"]).expanduser().resolve()
                if mapping.get("RATTLE_HOME")
                else rattle_bin.parent.parent.resolve()
            )
        )
    elif rattle_home is not None:
        resolved_home = rattle_home.expanduser().resolve()
        rattle_bin = (resolved_home / "build" / "rattle").resolve()
    elif mapping.get("RATTLE_COMPILER"):
        rattle_bin = Path(mapping["RATTLE_COMPILER"]).expanduser().resolve()
        resolved_home = (
            Path(mapping["RATTLE_HOME"]).expanduser().resolve()
            if mapping.get("RATTLE_HOME")
            else rattle_bin.parent.parent.resolve()
        )
    elif mapping.get("RATTLE_HOME"):
        resolved_home = Path(mapping["RATTLE_HOME"]).expanduser().resolve()
        rattle_bin = (resolved_home / "build" / "rattle").resolve()
    else:
        raise ToolchainError(
            "Rattle compiler not configured: set RATTLE_HOME or RATTLE_COMPILER, "
            "or pass --rattle-home"
        )

    if not rattle_bin.is_file():
        raise ToolchainError(f"Rattle compiler binary not found: {rattle_bin}")
    if not os.access(rattle_bin, os.X_OK):
        raise ToolchainError(f"Rattle compiler binary is not executable: {rattle_bin}")

    library_dir = (resolved_home / "library").resolve()
    missing_libs = [
        name
        for name in STDLIB_CRATES
        if not (library_dir / name / "src" / "lib.rt").is_file()
    ]
    if missing_libs:
        raise ToolchainError(
            f"Rattle standard library incomplete under {library_dir}; "
            f"missing: {', '.join(missing_libs)}"
        )

    resolved_wasm_dir: Path | None = None
    resolved_wasm_cli: Path | None = None
    if wasm_cli is not None:
        resolved_wasm_cli = wasm_cli.expanduser().resolve()
        resolved_wasm_dir = (
            wasm_dir.expanduser().resolve()
            if wasm_dir is not None
            else (
                Path(mapping["YGG_RATTLE_WASM_DIR"]).expanduser().resolve()
                if mapping.get("YGG_RATTLE_WASM_DIR")
                else resolved_wasm_cli.parent.parent.resolve()
            )
        )
    elif wasm_dir is not None:
        resolved_wasm_dir = wasm_dir.expanduser().resolve()
        resolved_wasm_cli = (resolved_wasm_dir / "src" / "cli.ts").resolve()
    elif mapping.get("YGG_RATTLE_WASM_CLI"):
        resolved_wasm_cli = Path(mapping["YGG_RATTLE_WASM_CLI"]).expanduser().resolve()
        resolved_wasm_dir = (
            Path(mapping["YGG_RATTLE_WASM_DIR"]).expanduser().resolve()
            if mapping.get("YGG_RATTLE_WASM_DIR")
            else resolved_wasm_cli.parent.parent.resolve()
        )
    elif mapping.get("YGG_RATTLE_WASM_DIR"):
        resolved_wasm_dir = Path(mapping["YGG_RATTLE_WASM_DIR"]).expanduser().resolve()
        resolved_wasm_cli = (resolved_wasm_dir / "src" / "cli.ts").resolve()

    resolved_cache = (
        cache_dir.expanduser().resolve()
        if cache_dir is not None
        else default_cache_dir(mapping)
    )

    return ToolchainPaths(
        rattle_home=resolved_home,
        rattle_bin=rattle_bin,
        library_dir=library_dir,
        wasm_dir=resolved_wasm_dir,
        wasm_cli=resolved_wasm_cli,
        cache_dir=resolved_cache,
    )


def require_wasm(paths: ToolchainPaths) -> tuple[Path, Path, str]:
    """Validate ygg-rattle-wasm directory, CLI, host runner, and Node >= 22.6."""
    if paths.wasm_dir is None or paths.wasm_cli is None:
        raise ToolchainError(
            "WebAssembly backend requested, but ygg-rattle-wasm is not configured: "
            "set YGG_RATTLE_WASM_DIR or pass --wasm-dir"
        )
    if not paths.wasm_cli.is_file():
        raise ToolchainError(f"ygg-rattle-wasm CLI not found: {paths.wasm_cli}")
    host_node = paths.wasm_dir / "host" / "node.js"
    if not host_node.is_file():
        raise ToolchainError(f"ygg-rattle-wasm Node host not found: {host_node}")

    node_bin = shutil.which("node")
    if node_bin is None:
        raise ToolchainError(
            "Node.js (>= 22.6) is required for the wasm backend, but `node` is missing"
        )

    proc = subprocess.run(
        [node_bin, "--version"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    if proc.returncode != 0:
        raise ToolchainError(f"Failed to query Node.js version: {proc.stderr.strip()}")
    match = NODE_VERSION_RE.match(proc.stdout.strip())
    if match is None:
        raise ToolchainError(
            f"Could not parse Node.js version: {proc.stdout.strip()!r}"
        )
    version = (int(match.group(1)), int(match.group(2)))
    if version < MIN_NODE_VERSION:
        raise ToolchainError(
            f"Node.js >= {MIN_NODE_VERSION[0]}.{MIN_NODE_VERSION[1]} is required for "
            f"ygg-rattle-wasm, found {proc.stdout.strip()}"
        )
    return paths.wasm_dir, paths.wasm_cli, node_bin
