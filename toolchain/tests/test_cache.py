"""Tests for locked persistent caching, selective fetching, and env formatting."""

from __future__ import annotations

import functools
import http.server
import os
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from toolchain.cache import (
    CacheError,
    ensure_component,
    format_shell_env,
    parse_components,
    resolve_toolchain_env,
)
from toolchain.manifest import Manifest
from toolchain.package import PackageResult


class _QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return


def _start_static_server(directory: Path) -> tuple[http.server.ThreadingHTTPServer, str]:
    handler = functools.partial(_QuietHandler, directory=str(directory))
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    return server, f"http://{host}:{port}"


def test_parse_components_and_shell_quoting() -> None:
    assert parse_components("wasm,compiler") == ("compiler", "wasm")
    assert parse_components("all") == ("compiler", "checked", "wasm")
    with pytest.raises(CacheError, match="Unknown component"):
        parse_components("compiler,bogus")
    with pytest.raises(CacheError, match="Unknown component"):
        parse_components("all,bogus")
    with pytest.raises(CacheError, match="No components specified"):
        parse_components(" , ")

    formatted = format_shell_env({"RATTLE_HOME": "/tmp/with space/rattle's"})
    assert formatted == "export RATTLE_HOME='/tmp/with space/rattle'\"'\"'s'\n"


def test_http_fetch_caches_and_works_offline_afterward(
    tmp_path: Path, packaged_release: tuple[Path, Manifest, PackageResult]
) -> None:
    dist_dir, manifest, _ = packaged_release
    release = manifest.get_release()
    cache_dir = tmp_path / "cache"

    server, base_url = _start_static_server(dist_dir)
    try:
        env1, fetched1 = resolve_toolchain_env(
            manifest,
            release,
            ("compiler", "wasm"),
            cache_dir=cache_dir,
            base_url=base_url,
        )
    finally:
        server.shutdown()
        server.server_close()

    assert set(fetched1) == {"compiler", "wasm"}
    assert Path(env1["RATTLE_COMPILER"]).is_file()
    assert Path(env1["YGG_RATTLE_WASM_CLI"]).is_file()
    assert "RATTLE_CHECKED_DIR" not in env1

    env2, _ = resolve_toolchain_env(
        manifest,
        release,
        ("compiler", "wasm"),
        cache_dir=cache_dir,
        base_url="http://127.0.0.1:1",
    )
    assert env2 == env1


def test_concurrent_fetches_do_not_corrupt_cache(
    tmp_path: Path, packaged_release: tuple[Path, Manifest, PackageResult]
) -> None:
    dist_dir, manifest, _ = packaged_release
    release = manifest.get_release()
    cache_dir = tmp_path / "concurrent-cache"

    server, base_url = _start_static_server(dist_dir)
    try:
        with ThreadPoolExecutor(max_workers=4) as pool:
            futures = [
                pool.submit(
                    ensure_component,
                    manifest,
                    release,
                    "compiler",
                    cache_dir=cache_dir,
                    base_url=base_url,
                )
                for _ in range(4)
            ]
            results = [f.result() for f in futures]
    finally:
        server.shutdown()
        server.server_close()

    roots = {item.root_dir for item in results}
    assert len(roots) == 1
    assert (results[0].root_dir / "build" / "rattle").is_file()


def test_tampered_download_fails_without_leaving_temp_files(
    tmp_path: Path, packaged_release: tuple[Path, Manifest, PackageResult]
) -> None:
    dist_dir, manifest, _ = packaged_release
    release = manifest.get_release()
    cache_dir = tmp_path / "tamper-cache"

    wasm_file = dist_dir / release.assets["wasm"].filename
    original = wasm_file.read_bytes()
    wasm_file.write_bytes(original[:-1] + bytes([original[-1] ^ 0xFF]))

    server, base_url = _start_static_server(dist_dir)
    try:
        with pytest.raises(CacheError, match="SHA-256 mismatch"):
            ensure_component(
                manifest,
                release,
                "wasm",
                cache_dir=cache_dir,
                base_url=base_url,
            )
    finally:
        server.shutdown()
        server.server_close()

    archive_dir = cache_dir / "archives" / release.assets["wasm"].sha256
    assert list(archive_dir.glob("*.tmp.*")) == []
    assert not (archive_dir / release.assets["wasm"].filename).exists()


def test_relative_cache_dir_resolves_absolute_and_recovers_missing_entrypoint(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    packaged_release: tuple[Path, Manifest, PackageResult],
) -> None:
    dist_dir, manifest, _ = packaged_release
    release = manifest.get_release()
    monkeypatch.chdir(tmp_path)

    env, fetched = resolve_toolchain_env(
        manifest,
        release,
        ("compiler",),
        cache_dir=Path("rel-cache"),
        source_dir=dist_dir,
    )
    compiler_bin = Path(env["RATTLE_COMPILER"])
    assert compiler_bin.is_absolute()
    assert compiler_bin.is_file()

    compiler_bin.unlink()
    repaired = ensure_component(
        manifest,
        release,
        "compiler",
        cache_dir=Path("rel-cache"),
        source_dir=dist_dir,
    )
    assert (repaired.root_dir / "build" / "rattle").is_file()
    assert repaired.root_dir == fetched["compiler"].root_dir


def test_cache_lock_rejects_fifo_and_handles_readonly_lock(
    tmp_path: Path, packaged_release: tuple[Path, Manifest, PackageResult]
) -> None:
    dist_dir, manifest, _ = packaged_release
    release = manifest.get_release()
    asset = release.assets["compiler"]
    cache_dir = tmp_path / "fifo-cache"
    lock_path = (
        cache_dir
        / "locks"
        / f"unpack-{release.tag}-compiler-{asset.sha256[:16]}.lock"
    )
    lock_path.parent.mkdir(parents=True)
    os.mkfifo(lock_path)

    with pytest.raises(CacheError, match="not a regular file"):
        ensure_component(
            manifest,
            release,
            "compiler",
            cache_dir=cache_dir,
            source_dir=dist_dir,
        )

    lock_path.unlink()
    lock_path.write_bytes(b"")
    lock_path.chmod(0o444)
    comp = ensure_component(
        manifest,
        release,
        "compiler",
        cache_dir=cache_dir,
        source_dir=dist_dir,
    )
    assert (comp.root_dir / "build" / "rattle").is_file()
