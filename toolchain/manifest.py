"""Release manifest schema, validation, and notice-file checks."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .common import STDLIB_CRATES

__all__ = [
    "COMPONENTS",
    "STDLIB_CRATES",
    "AssetSpec",
    "Manifest",
    "ManifestError",
    "ReleaseSpec",
    "UpstreamSpec",
    "default_manifest_path",
    "default_repo_root",
    "load_manifest",
    "verify_repo_notices",
]

COMPONENTS: tuple[str, ...] = ("compiler", "checked", "wasm")

_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_SAFE_TAG_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_NOTICE_PATH_RE = re.compile(r"LICENSES/[A-Za-z0-9._-]+")


class ManifestError(ValueError):
    """Raised when releases.json fails schema or consistency validation."""


@dataclass(frozen=True)
class UpstreamSpec:
    """Pinned upstream repository source and license."""

    repo: str
    commit: str
    license: str

    def short_commit(self, length: int = 9) -> str:
        return self.commit[:length]

    def to_dict(self) -> dict[str, str]:
        return {
            "repo": self.repo,
            "commit": self.commit,
            "license": self.license,
        }


@dataclass(frozen=True)
class AssetSpec:
    """Single release archive entry."""

    component: str
    filename: str
    sha256: str
    size: int
    extract_root: str

    def download_url(self, repository: str, tag: str) -> str:
        return (
            f"https://github.com/{repository}/releases/download/{tag}/{self.filename}"
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "filename": self.filename,
            "sha256": self.sha256,
            "size": self.size,
            "extract_root": self.extract_root,
        }


@dataclass(frozen=True)
class ReleaseSpec:
    """Complete release definition for one tag."""

    tag: str
    platform: str
    rattle: UpstreamSpec
    ygg_rattle_wasm: UpstreamSpec
    checksums_file: str
    assets: dict[str, AssetSpec]

    def checksums_url(self, repository: str) -> str:
        return (
            f"https://github.com/{repository}/releases/download/"
            f"{self.tag}/{self.checksums_file}"
        )

    def expected_sha256sums(self) -> dict[str, str]:
        return {asset.filename: asset.sha256 for asset in self.assets.values()}

    def to_dict(self) -> dict[str, Any]:
        return {
            "platform": self.platform,
            "upstream": {
                "rattle": self.rattle.to_dict(),
                "ygg_rattle_wasm": self.ygg_rattle_wasm.to_dict(),
            },
            "checksums_file": self.checksums_file,
            "assets": {
                comp: self.assets[comp].to_dict()
                for comp in COMPONENTS
                if comp in self.assets
            },
        }


@dataclass(frozen=True)
class Manifest:
    """Top-level releases.json manifest."""

    schema_version: int
    repository: str
    default_release: str
    releases: dict[str, ReleaseSpec]

    def get_release(self, tag: str | None = None) -> ReleaseSpec:
        target = tag or self.default_release
        if target not in self.releases:
            known = ", ".join(sorted(self.releases))
            raise ManifestError(f"Unknown release tag {target!r} (available: {known})")
        return self.releases[target]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "repository": self.repository,
            "default_release": self.default_release,
            "releases": {
                tag: spec.to_dict() for tag, spec in self.releases.items()
            },
        }


def default_repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def default_manifest_path() -> Path:
    return default_repo_root() / "releases.json"


def _require_mapping(value: Any, context: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ManifestError(f"{context} must be a JSON object")
    return value


def _require_str(mapping: dict[str, Any], key: str, context: str) -> str:
    value = mapping.get(key)
    if not isinstance(value, str):
        raise ManifestError(f"{context}.{key} must be a string")
    return value


def _require_nonempty_str(mapping: dict[str, Any], key: str, context: str) -> str:
    value = _require_str(mapping, key, context)
    if not value.strip():
        raise ManifestError(f"{context}.{key} must be non-empty")
    return value


def _parse_upstream(raw: Any, context: str) -> UpstreamSpec:
    obj = _require_mapping(raw, context)
    repo = _require_nonempty_str(obj, "repo", context)
    commit = _require_nonempty_str(obj, "commit", context)
    if not _HEX40_RE.match(commit):
        raise ManifestError(f"{context}.commit must be a 40-char lowercase hex SHA")
    license_name = _require_nonempty_str(obj, "license", context)
    return UpstreamSpec(repo=repo, commit=commit, license=license_name)


def _validate_plain_filename(value: str, context: str) -> str:
    if "/" in value or "\\" in value or value in (".", ".."):
        raise ManifestError(f"{context} must be a plain filename: {value!r}")
    return value


def _validate_release_tag(tag: str) -> str:
    if not _SAFE_TAG_RE.match(tag) or tag in (".", ".."):
        raise ManifestError(f"Unsafe release tag: {tag!r}")
    return tag


def _parse_asset(component: str, raw: Any, context: str) -> AssetSpec:
    obj = _require_mapping(raw, context)
    filename = _validate_plain_filename(
        _require_nonempty_str(obj, "filename", context), f"{context}.filename"
    )
    sha256 = _require_nonempty_str(obj, "sha256", context)
    if not _HEX64_RE.match(sha256):
        raise ManifestError(f"{context}.sha256 must be a 64-char lowercase hex digest")
    size = obj.get("size")
    if isinstance(size, bool) or not isinstance(size, int) or size <= 0:
        raise ManifestError(f"{context}.size must be a positive integer")
    extract_root = _require_str(obj, "extract_root", context)
    if extract_root.startswith("/") or ".." in Path(extract_root).parts:
        raise ManifestError(f"{context}.extract_root is unsafe: {extract_root!r}")
    return AssetSpec(
        component=component,
        filename=filename,
        sha256=sha256,
        size=size,
        extract_root=extract_root,
    )


def load_manifest(path: Path | None = None) -> Manifest:
    """Load and validate releases.json."""
    manifest_path = path or default_manifest_path()
    try:
        raw = json.loads(manifest_path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ManifestError(f"Failed to read manifest {manifest_path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ManifestError(f"Invalid JSON in {manifest_path}: {exc}") from exc

    root = _require_mapping(raw, "manifest")
    schema_version = root.get("schema_version")
    if isinstance(schema_version, bool) or schema_version != 1:
        raise ManifestError(f"Unsupported manifest schema_version: {schema_version!r}")
    repository = _require_nonempty_str(root, "repository", "manifest")
    if repository.count("/") != 1:
        raise ManifestError(f"manifest.repository must be owner/name: {repository!r}")
    default_release = _require_nonempty_str(root, "default_release", "manifest")

    raw_releases = _require_mapping(root.get("releases"), "manifest.releases")
    if not raw_releases:
        raise ManifestError("manifest.releases must contain at least one release")

    releases: dict[str, ReleaseSpec] = {}
    for tag, raw_rel in raw_releases.items():
        _validate_release_tag(tag)
        ctx = f"releases.{tag}"
        rel_obj = _require_mapping(raw_rel, ctx)
        platform = _require_nonempty_str(rel_obj, "platform", ctx)
        checksums_file = _validate_plain_filename(
            _require_nonempty_str(rel_obj, "checksums_file", ctx),
            f"{ctx}.checksums_file",
        )
        upstream_obj = _require_mapping(rel_obj.get("upstream"), f"{ctx}.upstream")
        rattle = _parse_upstream(upstream_obj.get("rattle"), f"{ctx}.upstream.rattle")
        wasm = _parse_upstream(
            upstream_obj.get("ygg_rattle_wasm"), f"{ctx}.upstream.ygg_rattle_wasm"
        )
        assets_obj = _require_mapping(rel_obj.get("assets"), f"{ctx}.assets")
        unknown_components = sorted(set(assets_obj) - set(COMPONENTS))
        if unknown_components:
            raise ManifestError(
                f"{ctx}.assets has unknown components: {', '.join(unknown_components)}"
            )
        missing_components = [c for c in COMPONENTS if c not in assets_obj]
        if missing_components:
            raise ManifestError(
                f"{ctx}.assets missing required components: {', '.join(missing_components)}"
            )
        assets = {
            comp: _parse_asset(comp, assets_obj[comp], f"{ctx}.assets.{comp}")
            for comp in COMPONENTS
        }
        filenames = [a.filename for a in assets.values()]
        if len(set(filenames)) != len(filenames):
            raise ManifestError(f"{ctx}.assets has duplicate filenames")
        releases[tag] = ReleaseSpec(
            tag=tag,
            platform=platform,
            rattle=rattle,
            ygg_rattle_wasm=wasm,
            checksums_file=checksums_file,
            assets=assets,
        )

    if default_release not in releases:
        raise ManifestError(
            f"manifest.default_release {default_release!r} is not present in releases"
        )

    return Manifest(
        schema_version=schema_version,
        repository=repository,
        default_release=default_release,
        releases=releases,
    )


def verify_repo_notices(repo_root: Path) -> list[str]:
    """Return errors if LICENSE, NOTICE, or cited LICENSES/* files are missing or empty."""
    errors: list[str] = []
    for required in ("LICENSE", "NOTICE"):
        target = repo_root / required
        if not target.is_file() or target.stat().st_size == 0:
            errors.append(f"Missing or empty repository file: {required}")

    notice_path = repo_root / "NOTICE"
    if not notice_path.is_file():
        return errors

    notice_text = notice_path.read_text(encoding="utf-8")
    cited = sorted(set(_NOTICE_PATH_RE.findall(notice_text)))
    if not cited:
        errors.append("NOTICE does not reference any LICENSES/* files")
        return errors

    for rel_path in cited:
        target = repo_root / rel_path
        if not target.is_file() or target.stat().st_size == 0:
            errors.append(f"NOTICE cites missing or empty file: {rel_path}")
    return errors
