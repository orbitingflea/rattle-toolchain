"""Indexer, integrity validator, and selective cached extractor for `build/checked/*.tar`."""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import shutil
import stat
import tarfile
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path

from .models import STDLIB_ORDER, CheckedArchiveEntry, CheckedInspection, ProveError

_TAR_NAME_RE = re.compile(r"^([0-9a-f]{64})\.tar$")
_COPY_CHUNK = 1 << 20
_INDEX_VERSION = 1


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


def _normalize_tar_path(raw_name: str) -> str:
    if raw_name.startswith("/") or "\\" in raw_name:
        raise ProveError(f"Unsafe tar member path: {raw_name!r}")
    norm = raw_name.removeprefix("./")
    norm = norm.rstrip("/")
    if not norm or norm == ".":
        return ""
    parts = norm.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ProveError(f"Non-canonical or escaping tar member path: {raw_name!r}")
    return norm


def _validate_member(member: tarfile.TarInfo) -> str:
    if member.issym() or member.islnk():
        raise ProveError(
            f"Checked archive contains forbidden link {member.name!r} -> {member.linkname!r}"
        )
    if member.isdev() or member.isfifo() or not (member.isfile() or member.isdir()):
        raise ProveError(
            f"Checked archive contains unsupported member: {member.name!r}"
        )
    return _normalize_tar_path(member.name)


def _classify_primary_artifact(members: Sequence[str]) -> str:
    non_key = [name for name in members if name and name != "key"]
    for prefix in ("bazel/checked_linux_logic", "bazel/checked_logic"):
        if any(name == prefix or name.startswith(prefix + "/") for name in non_key):
            return prefix
    for suffix in (".contracts", ".tests.theorem", ".theorem", ".typing"):
        for name in non_key:
            if name.endswith(suffix):
                return name
    return non_key[0] if non_key else ""


def _read_tar_entry(
    tar_path: Path, *, verify_key: bool
) -> tuple[CheckedArchiveEntry, list[str]]:
    match = _TAR_NAME_RE.match(tar_path.name)
    if not match:
        raise ProveError(f"Unexpected checked archive filename: {tar_path.name!r}")
    expected_key = match.group(1)
    members: list[str] = []
    actual_key = ""
    try:
        with tarfile.open(tar_path, mode="r|") as tf:
            for member in tf:
                norm = _validate_member(member)
                if not norm:
                    continue
                members.append(norm)
                if verify_key and norm == "key" and member.isfile():
                    extracted = tf.extractfile(member)
                    if extracted is not None:
                        actual_key = (
                            extracted.read(256)
                            .decode("utf-8", errors="replace")
                            .strip()
                        )
    except (tarfile.TarError, EOFError, OSError) as exc:
        raise ProveError(f"Corrupt checked archive {tar_path.name}: {exc}") from exc

    key_matches = (actual_key == expected_key) if verify_key else True
    primary = _classify_primary_artifact(members)
    entry = CheckedArchiveEntry(
        tar_name=tar_path.name,
        key=actual_key or expected_key,
        key_matches=key_matches,
        size=tar_path.stat().st_size,
        primary_artifact=primary,
        member_count=len(members),
    )
    return entry, members


def inspect_checked_dir(
    checked_dir: Path, *, verify_keys: bool = True
) -> CheckedInspection:
    """Validate every `<sha256>.tar` in `checked_dir` and report logic and stdlib proof coverage."""
    resolved = checked_dir.expanduser().resolve()
    if not resolved.is_dir():
        raise ProveError(f"Checked proof directory does not exist: {resolved}")

    tar_paths = sorted(
        p for p in resolved.iterdir() if p.is_file() and p.name.endswith(".tar")
    )
    if not tar_paths:
        raise ProveError(f"No .tar archives found in {resolved}")

    entries: list[CheckedArchiveEntry] = []
    errors: list[str] = []
    artifacts: set[str] = set()
    total_bytes = 0

    for tar_path in tar_paths:
        total_bytes += tar_path.stat().st_size
        try:
            entry, _ = _read_tar_entry(tar_path, verify_key=verify_keys)
        except ProveError as exc:
            errors.append(str(exc))
            continue
        entries.append(entry)
        if verify_keys and not entry.key_matches:
            errors.append(
                f"{tar_path.name}: internal key {entry.key!r} does not match filename"
            )
        if entry.primary_artifact:
            artifacts.add(entry.primary_artifact)

    has_logic = "bazel/checked_logic" in artifacts
    has_linux_logic = "bazel/checked_linux_logic" in artifacts

    stdlib_coverage: dict[str, tuple[str, ...]] = {}
    missing_required: list[str] = []
    if not has_logic:
        missing_required.append("bazel/checked_logic")
    if not has_linux_logic:
        missing_required.append("bazel/checked_linux_logic")

    for crate in STDLIB_ORDER:
        found_kinds: list[str] = []
        for kind in ("contracts", "theorem", "typing", "tests.theorem"):
            artifact = f"library/{crate}/{crate}.{kind}"
            if artifact in artifacts:
                found_kinds.append(kind)
            elif kind in ("contracts", "theorem"):
                missing_required.append(artifact)
        stdlib_coverage[crate] = tuple(found_kinds)

    ok = not errors and not missing_required
    return CheckedInspection(
        checked_dir=resolved,
        ok=ok,
        tar_count=len(tar_paths),
        total_bytes=total_bytes,
        has_checked_logic=has_logic,
        has_checked_linux_logic=has_linux_logic,
        stdlib_coverage=stdlib_coverage,
        missing_required=tuple(missing_required),
        errors=tuple(errors),
        entries=tuple(entries),
    )


def _dir_fingerprint(checked_dir: Path) -> str:
    digest = hashlib.sha256()
    for path in sorted(
        p for p in checked_dir.iterdir() if p.is_file() and p.name.endswith(".tar")
    ):
        st = path.stat()
        digest.update(f"{path.name}:{st.st_size}\n".encode())
    return digest.hexdigest()[:16]


def _safe_extract_tar(tar_path: Path, dest_dir: Path, *, expected_key: str) -> None:
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest_resolved = dest_dir.resolve()
    key_found = False
    try:
        with tarfile.open(tar_path, mode="r|") as tf:
            for member in tf:
                norm = _validate_member(member)
                if not norm:
                    continue
                if norm == "key" and member.isfile():
                    extracted = tf.extractfile(member)
                    if extracted is None:
                        raise ProveError(f"{tar_path.name}: unreadable key member")
                    actual = (
                        extracted.read(256).decode("utf-8", errors="replace").strip()
                    )
                    if actual != expected_key:
                        raise ProveError(
                            f"{tar_path.name}: damaged archive key ({actual!r} != {expected_key!r})"
                        )
                    key_found = True
                    continue
                target = (dest_resolved / norm).resolve()
                if target != dest_resolved and dest_resolved not in target.parents:
                    raise ProveError(
                        f"{tar_path.name}: member escapes destination: {norm!r}"
                    )
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                else:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    extracted = tf.extractfile(member)
                    if extracted is None:
                        raise ProveError(f"{tar_path.name}: unreadable member {norm!r}")
                    with extracted, target.open("wb") as out:
                        shutil.copyfileobj(extracted, out, length=_COPY_CHUNK)
                    mode = stat.S_IMODE(member.mode) & 0o777
                    os.chmod(target, mode or 0o644)
    except (tarfile.TarError, EOFError, OSError) as exc:
        raise ProveError(f"Failed extracting {tar_path.name}: {exc}") from exc
    if not key_found:
        raise ProveError(f"{tar_path.name}: missing internal key member")


class CheckedStore:
    """Selective, locked, content-addressed cache over a `build/checked` tar directory."""

    def __init__(self, checked_dir: Path, cache_root: Path) -> None:
        self.checked_dir = checked_dir.expanduser().resolve()
        if not self.checked_dir.is_dir():
            raise ProveError(
                f"Checked proof directory does not exist: {self.checked_dir}"
            )
        self._fingerprint = _dir_fingerprint(self.checked_dir)
        self.store_dir = (
            cache_root.expanduser().resolve() / f"checked-{self._fingerprint}"
        )
        self._locks_dir = self.store_dir / "locks"
        self._index_path = self.store_dir / "index.json"
        self._index: dict[str, str] | None = None

    def _load_index(self) -> dict[str, str]:
        if self._index is not None:
            return self._index
        with _exclusive_lock(self._locks_dir / "index.lock"):
            if self._index_path.is_file():
                try:
                    raw = json.loads(self._index_path.read_text(encoding="utf-8"))
                    if (
                        isinstance(raw, dict)
                        and raw.get("version") == _INDEX_VERSION
                        and raw.get("source") == str(self.checked_dir)
                        and isinstance(raw.get("artifacts"), dict)
                    ):
                        self._index = {
                            str(k): str(v) for k, v in raw["artifacts"].items()
                        }
                        return self._index
                except (OSError, json.JSONDecodeError):
                    pass

            artifacts: dict[str, str] = {}
            tar_paths = sorted(
                p
                for p in self.checked_dir.iterdir()
                if p.is_file() and p.name.endswith(".tar")
            )
            if not tar_paths:
                raise ProveError(f"No .tar proof archives found in {self.checked_dir}")
            for tar_path in tar_paths:
                entry, _ = _read_tar_entry(tar_path, verify_key=False)
                if entry.primary_artifact:
                    artifacts[entry.primary_artifact] = entry.tar_name

            self.store_dir.mkdir(parents=True, exist_ok=True)
            tmp = self._index_path.parent / f".index.json.tmp.{os.getpid()}"
            tmp.write_text(
                json.dumps(
                    {
                        "version": _INDEX_VERSION,
                        "source": str(self.checked_dir),
                        "artifacts": artifacts,
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
            os.replace(tmp, self._index_path)
            self._index = artifacts
            return self._index

    def _ensure_artifact(self, artifact_key: str) -> Path:
        index = self._load_index()
        tar_name = index.get(artifact_key)
        if not tar_name:
            raise ProveError(
                f"Checked proof bundle {self.checked_dir} is missing {artifact_key!r}"
            )
        match = _TAR_NAME_RE.match(tar_name)
        if not match:
            raise ProveError(f"Invalid indexed tar filename: {tar_name!r}")
        expected_key = match.group(1)

        slot_dir = self.store_dir / "extracted" / expected_key[:16]
        marker = slot_dir / ".complete"
        artifact_path = slot_dir / artifact_key

        with _exclusive_lock(self._locks_dir / f"extract-{expected_key[:16]}.lock"):
            if (
                marker.is_file()
                and marker.read_text(encoding="utf-8").strip() == expected_key
                and artifact_path.exists()
            ):
                return artifact_path

            stage_dir = slot_dir.parent / f".{slot_dir.name}.tmp.{os.getpid()}"
            shutil.rmtree(stage_dir, ignore_errors=True)
            try:
                _safe_extract_tar(
                    self.checked_dir / tar_name,
                    stage_dir,
                    expected_key=expected_key,
                )
                (stage_dir / ".complete").write_text(
                    f"{expected_key}\n", encoding="utf-8"
                )
                if slot_dir.exists():
                    shutil.rmtree(slot_dir)
                os.replace(stage_dir, slot_dir)
            except BaseException:
                shutil.rmtree(stage_dir, ignore_errors=True)
                raise

        if not artifact_path.exists():
            raise ProveError(
                f"Extracted {tar_name} did not contain expected artifact {artifact_key!r}"
            )
        return artifact_path

    def checked_logic_dir(self, *, linux: bool = False) -> Path:
        """Return the extracted `checked_logic` or `checked_linux_logic` directory."""
        key = "bazel/checked_linux_logic" if linux else "bazel/checked_logic"
        return self._ensure_artifact(key)

    def stdlib_contracts(self, crate: str) -> Path:
        """Return the extracted `.contracts` file (with sibling `.layouts`, `.below`, `.records`)."""
        return self._ensure_artifact(f"library/{crate}/{crate}.contracts")

    def stdlib_records(self, crate: str) -> Path:
        """Return the sibling `.contracts.records` file for a stdlib crate."""
        contracts = self.stdlib_contracts(crate)
        records = contracts.parent / f"{crate}.contracts.records"
        if not records.is_file():
            raise ProveError(
                f"Missing sibling records file beside {contracts}: {records}"
            )
        return records

    def stdlib_theorem(self, crate: str) -> Path:
        """Return the extracted `.theorem` file for a stdlib crate."""
        return self._ensure_artifact(f"library/{crate}/{crate}.theorem")
