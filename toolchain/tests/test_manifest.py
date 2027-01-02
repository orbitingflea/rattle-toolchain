"""Tests for releases.json manifest loading and notice checks."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from toolchain.manifest import (
    ManifestError,
    default_manifest_path,
    default_repo_root,
    load_manifest,
    verify_repo_notices,
)


def test_repo_manifest_and_notices_are_valid() -> None:
    manifest = load_manifest(default_manifest_path())
    assert manifest.schema_version == 1
    assert manifest.repository == "orbitingflea/rattle-toolchain"
    release = manifest.get_release()
    assert release.tag == "rattle-3237c1496-wasm-4e50ba7"
    assert set(release.assets) == {"compiler", "checked", "wasm"}
    assert release.assets["compiler"].extract_root == "rattle-3237c1496"
    assert release.assets["checked"].extract_root == ""
    assert release.assets["wasm"].extract_root == "ygg-rattle-wasm-4e50ba7"
    assert verify_repo_notices(default_repo_root()) == []


def test_unknown_release_tag_fails() -> None:
    manifest = load_manifest(default_manifest_path())
    with pytest.raises(ManifestError, match="Unknown release tag"):
        manifest.get_release("nonexistent-tag")


def _write_manifest(tmp_path: Path, data: dict) -> Path:
    path = tmp_path / "releases.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


@pytest.mark.parametrize(
    ("mutator", "pattern"),
    [
        (lambda d: d.__setitem__("schema_version", 2), "Unsupported manifest schema_version"),
        (lambda d: d.__setitem__("repository", "no-slash"), "owner/name"),
        (lambda d: d.__setitem__("default_release", "missing"), "not present in releases"),
        (
            lambda d: d["releases"]["rattle-3237c1496-wasm-4e50ba7"]["upstream"]["rattle"].__setitem__(
                "commit", "short"
            ),
            "40-char lowercase hex SHA",
        ),
        (
            lambda d: d["releases"]["rattle-3237c1496-wasm-4e50ba7"]["assets"]["compiler"].__setitem__(
                "sha256", "not-hex"
            ),
            "64-char lowercase hex digest",
        ),
        (
            lambda d: d["releases"]["rattle-3237c1496-wasm-4e50ba7"]["assets"]["compiler"].__setitem__(
                "size", 0
            ),
            "positive integer",
        ),
        (
            lambda d: d["releases"]["rattle-3237c1496-wasm-4e50ba7"]["assets"]["compiler"].__setitem__(
                "extract_root", "../escape"
            ),
            "unsafe",
        ),
        (
            lambda d: d["releases"]["rattle-3237c1496-wasm-4e50ba7"]["assets"].pop("wasm"),
            "missing required components",
        ),
        (
            lambda d: d["releases"]["rattle-3237c1496-wasm-4e50ba7"].__setitem__(
                "checksums_file", "../escape.txt"
            ),
            "plain filename",
        ),
        (
            lambda d: (
                d["releases"].__setitem__(
                    "../evil", d["releases"].pop("rattle-3237c1496-wasm-4e50ba7")
                ),
                d.__setitem__("default_release", "../evil"),
            ),
            "Unsafe release tag",
        ),
    ],
)
def test_manifest_rejects_invalid_schema(tmp_path: Path, mutator, pattern: str) -> None:
    base = json.loads(default_manifest_path().read_text(encoding="utf-8"))
    mutated = copy.deepcopy(base)
    mutator(mutated)
    with pytest.raises(ManifestError, match=pattern):
        load_manifest(_write_manifest(tmp_path, mutated))


def test_verify_repo_notices_catches_missing_cited_file(tmp_path: Path) -> None:
    (tmp_path / "LICENSE").write_text("Apache-2.0\n", encoding="utf-8")
    (tmp_path / "NOTICE").write_text(
        "See LICENSES/Apache-2.0.txt and LICENSES/missing.txt\n", encoding="utf-8"
    )
    (tmp_path / "LICENSES").mkdir()
    (tmp_path / "LICENSES" / "Apache-2.0.txt").write_text("text\n", encoding="utf-8")
    errors = verify_repo_notices(tmp_path)
    assert errors == ["NOTICE cites missing or empty file: LICENSES/missing.txt"]
