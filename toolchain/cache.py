"""Persistent content-addressed toolchain cache with locking and atomic staging."""

from __future__ import annotations

import fcntl
import hashlib
import http.client
import os
import shlex
import shutil
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from .archive import ArchiveError, safe_extract, sha256_file
from .manifest import COMPONENTS, AssetSpec, Manifest, ReleaseSpec

_DOWNLOAD_CHUNK_BYTES = 1 << 20
_VERIFIED_MARKER = ".verified-sha256"


class CacheError(RuntimeError):
    """Raised when fetching or caching toolchain assets fails."""


@dataclass(frozen=True)
class CachedComponent:
    """Resolved local paths for one cached toolchain component."""

    component: str
    archive_path: Path | None
    root_dir: Path
    sha256: str


def default_cache_dir() -> Path:
    """Return the default persistent cache directory as an absolute path."""
    explicit = os.environ.get("RATTLE_TOOLCHAIN_CACHE")
    if explicit:
        return Path(explicit).expanduser().resolve()
    xdg = os.environ.get("XDG_CACHE_HOME")
    if xdg:
        return (Path(xdg).expanduser() / "rattle-toolchain").resolve()
    return (Path.home() / ".cache" / "rattle-toolchain").resolve()


def _resolve_cache_root(cache_dir: Path | None) -> Path:
    if cache_dir is None:
        return default_cache_dir()
    return cache_dir.expanduser().resolve()


def parse_components(raw: str | Sequence[str]) -> tuple[str, ...]:
    """Parse a comma-separated component list or `all` into canonical order."""
    if isinstance(raw, str):
        tokens = [tok.strip() for tok in raw.split(",") if tok.strip()]
    else:
        tokens = [tok.strip() for item in raw for tok in item.split(",") if tok.strip()]
    if not tokens:
        raise CacheError(
            f"No components specified (valid: {', '.join(COMPONENTS)}, all)"
        )
    valid = set(COMPONENTS) | {"all"}
    unknown = sorted(set(tokens) - valid)
    if unknown:
        raise CacheError(
            f"Unknown component(s): {', '.join(unknown)} (valid: {', '.join(COMPONENTS)}, all)"
        )
    if "all" in tokens:
        return COMPONENTS
    return tuple(comp for comp in COMPONENTS if comp in tokens)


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


def _asset_url(
    manifest: Manifest,
    release: ReleaseSpec,
    asset: AssetSpec,
    base_url: str | None,
) -> str:
    if base_url:
        return f"{base_url.rstrip('/')}/{asset.filename}"
    return asset.download_url(manifest.repository, release.tag)


def fetch_text_url(url: str, *, retries: int = 3, timeout: float = 30.0) -> str:
    """Download a small UTF-8 text resource with retries."""
    last_error: Exception | None = None
    for attempt in range(1, retries + 1):
        try:
            req = urllib.request.Request(
                url, headers={"User-Agent": "rattle-toolchain"}
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read().decode("utf-8")
        except (
            urllib.error.URLError,
            http.client.HTTPException,
            TimeoutError,
            OSError,
            UnicodeDecodeError,
        ) as exc:
            last_error = exc
            if isinstance(exc, UnicodeDecodeError):
                break
            if attempt < retries:
                time.sleep(min(2.0 * attempt, 5.0))
    raise CacheError(f"Failed to fetch {url}: {last_error}")


def download_verified_file(
    url: str,
    dest_path: Path,
    *,
    expected_sha256: str,
    expected_size: int | None = None,
    retries: int = 3,
    timeout: float = 60.0,
) -> Path:
    """Atomically download a file and verify its size and SHA-256 before moving into place."""
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = (
        dest_path.parent
        / f".{dest_path.name}.tmp.{os.getpid()}.{threading.get_ident()}"
    )
    last_error: Exception | None = None

    for attempt in range(1, retries + 1):
        try:
            digest = hashlib.sha256()
            written = 0
            req = urllib.request.Request(
                url, headers={"User-Agent": "rattle-toolchain"}
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp, tmp_path.open(
                "wb"
            ) as out:
                while chunk := resp.read(_DOWNLOAD_CHUNK_BYTES):
                    written += len(chunk)
                    if expected_size is not None and written > expected_size:
                        raise CacheError(
                            f"Download for {dest_path.name} exceeded expected {expected_size} bytes"
                        )
                    out.write(chunk)
                    digest.update(chunk)

            if expected_size is not None and written != expected_size:
                raise CacheError(
                    f"Size mismatch for {dest_path.name}: expected {expected_size} bytes, got {written}"
                )
            actual_sha = digest.hexdigest()
            if actual_sha != expected_sha256:
                raise CacheError(
                    f"SHA-256 mismatch for {dest_path.name}: expected {expected_sha256}, got {actual_sha}"
                )
            os.replace(tmp_path, dest_path)
            return dest_path
        except CacheError:
            tmp_path.unlink(missing_ok=True)
            raise
        except (
            urllib.error.URLError,
            http.client.HTTPException,
            TimeoutError,
            OSError,
        ) as exc:
            tmp_path.unlink(missing_ok=True)
            last_error = exc
            if attempt < retries:
                time.sleep(min(2.0 * attempt, 5.0))

    raise CacheError(f"Failed to download {url}: {last_error}")


def _verify_cached_archive(path: Path, asset: AssetSpec, *, rehash: bool) -> bool:
    if not path.is_file():
        return False
    if path.stat().st_size != asset.size:
        return False
    if rehash:
        return sha256_file(path) == asset.sha256
    marker = path.parent / _VERIFIED_MARKER
    return marker.is_file() and marker.read_text(encoding="utf-8").strip() == asset.sha256


def ensure_archive(
    manifest: Manifest,
    release: ReleaseSpec,
    component: str,
    *,
    cache_dir: Path | None = None,
    source_dir: Path | None = None,
    base_url: str | None = None,
    verify_existing: bool = False,
) -> Path:
    """Return a SHA-256-verified archive path for a component, fetching if absent."""
    asset = release.assets[component]
    if source_dir is not None:
        local = (source_dir.expanduser().resolve()) / asset.filename
        if not local.is_file():
            raise CacheError(f"Missing local archive: {local}")
        if local.stat().st_size != asset.size:
            raise CacheError(
                f"Size mismatch for {local}: expected {asset.size}, got {local.stat().st_size}"
            )
        actual = sha256_file(local)
        if actual != asset.sha256:
            raise CacheError(
                f"SHA-256 mismatch for {local}: expected {asset.sha256}, got {actual}"
            )
        return local

    root = _resolve_cache_root(cache_dir)
    lock_path = root / "locks" / f"archive-{asset.sha256[:16]}.lock"
    archive_dir = root / "archives" / asset.sha256
    archive_path = archive_dir / asset.filename

    with _exclusive_lock(lock_path):
        if _verify_cached_archive(archive_path, asset, rehash=verify_existing):
            return archive_path
        url = _asset_url(manifest, release, asset, base_url)
        download_verified_file(
            url,
            archive_path,
            expected_sha256=asset.sha256,
            expected_size=asset.size,
        )
        (archive_dir / _VERIFIED_MARKER).write_text(
            f"{asset.sha256}\n", encoding="utf-8"
        )
        return archive_path


def _unpacked_entrypoint_exists(comp_root: Path, component: str) -> bool:
    if component == "compiler":
        return (comp_root / "build" / "rattle").is_file()
    if component == "checked":
        checked_dir = comp_root / "build" / "checked"
        return checked_dir.is_dir() and any(checked_dir.glob("*.tar"))
    if component == "wasm":
        return (comp_root / "src" / "cli.ts").is_file()
    return False


def ensure_component(
    manifest: Manifest,
    release: ReleaseSpec,
    component: str,
    *,
    cache_dir: Path | None = None,
    source_dir: Path | None = None,
    base_url: str | None = None,
) -> CachedComponent:
    """Ensure a component is downloaded, verified, and unpacked in the persistent cache."""
    asset = release.assets[component]
    root = _resolve_cache_root(cache_dir)
    unpacked_parent = root / "unpacked" / release.tag
    target_dir = unpacked_parent / f"{component}-{asset.sha256[:16]}"
    lock_path = root / "locks" / f"unpack-{release.tag}-{component}-{asset.sha256[:16]}.lock"
    comp_root = target_dir / asset.extract_root if asset.extract_root else target_dir

    with _exclusive_lock(lock_path):
        marker = target_dir / _VERIFIED_MARKER
        if (
            target_dir.is_dir()
            and marker.is_file()
            and marker.read_text(encoding="utf-8").strip() == asset.sha256
            and _unpacked_entrypoint_exists(comp_root, component)
        ):
            candidate = root / "archives" / asset.sha256 / asset.filename
            return CachedComponent(
                component=component,
                archive_path=candidate if candidate.is_file() else None,
                root_dir=comp_root,
                sha256=asset.sha256,
            )

        archive_path = ensure_archive(
            manifest,
            release,
            component,
            cache_dir=root,
            source_dir=source_dir,
            base_url=base_url,
            verify_existing=True,
        )

        unpacked_parent.mkdir(parents=True, exist_ok=True)
        stage_dir = unpacked_parent / f".{target_dir.name}.tmp.{os.getpid()}"
        shutil.rmtree(stage_dir, ignore_errors=True)
        try:
            safe_extract(archive_path, stage_dir, component, asset.extract_root)
            (stage_dir / _VERIFIED_MARKER).write_text(
                f"{asset.sha256}\n", encoding="utf-8"
            )
            if target_dir.exists():
                shutil.rmtree(target_dir)
            os.replace(stage_dir, target_dir)
        except (ArchiveError, OSError):
            shutil.rmtree(stage_dir, ignore_errors=True)
            raise

    return CachedComponent(
        component=component,
        archive_path=archive_path,
        root_dir=comp_root,
        sha256=asset.sha256,
    )


def resolve_toolchain_env(
    manifest: Manifest,
    release: ReleaseSpec,
    components: Sequence[str],
    *,
    cache_dir: Path | None = None,
    source_dir: Path | None = None,
    base_url: str | None = None,
) -> tuple[dict[str, str], dict[str, CachedComponent]]:
    """Fetch selected components and build canonical environment variables."""
    fetched: dict[str, CachedComponent] = {}
    for comp in components:
        fetched[comp] = ensure_component(
            manifest,
            release,
            comp,
            cache_dir=cache_dir,
            source_dir=source_dir,
            base_url=base_url,
        )

    env: dict[str, str] = {"RATTLE_TOOLCHAIN_RELEASE": release.tag}
    if "compiler" in fetched:
        home = fetched["compiler"].root_dir
        env["RATTLE_HOME"] = str(home)
        env["RATTLE_COMPILER"] = str(home / "build" / "rattle")
    if "checked" in fetched:
        checked_root = fetched["checked"].root_dir
        env["RATTLE_CHECKED_ROOT"] = str(checked_root)
        env["RATTLE_CHECKED_DIR"] = str(checked_root / "build" / "checked")
    if "wasm" in fetched:
        wasm_root = fetched["wasm"].root_dir
        env["YGG_RATTLE_WASM_DIR"] = str(wasm_root)
        env["YGG_RATTLE_WASM_CLI"] = str(wasm_root / "src" / "cli.ts")
    return env, fetched


def format_shell_env(env: dict[str, str]) -> str:
    """Format environment variables as POSIX-safe export lines."""
    return "".join(f"export {key}={shlex.quote(value)}\n" for key, value in env.items())
