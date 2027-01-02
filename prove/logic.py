"""Pinned Rattle logic source resolver, sparse fetcher, and `RattleCallTable` builder."""

from __future__ import annotations

import fcntl
import hashlib
import itertools
import os
import re
import shutil
import subprocess
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from .models import ProveError

_BUILD_LIB_RE = re.compile(r'"//([^"]+)":\s*"(\w+)"')
_ANTT_FOLDER_RE = re.compile(r'name\s*=\s*"([^"]+)",\s*folder\s*=\s*"([^"]+)"')

_SPARSE_PATHS: tuple[str, ...] = (
    "/rattle/bazel/BUILD.bazel",
    "/rattle/antt/BUILD.bazel",
    "/rattle/logic/**",
    "/rattle/third_party/**/*.antt",
    "/antt/lib/**",
    "/antt/port/**",
    "/antt/third_party/**/*.antt",
    "/x86-model/x86/antt/**",
    "/x86-model/x86-user/antt/**",
    "/x86-model/third_party/**/*.antt",
)
_SPARSE_STAMP = hashlib.sha256("\n".join(_SPARSE_PATHS).encode()).hexdigest()[:12]


@dataclass(frozen=True)
class ResolvedLogic:
    """Resolved logic hashes file and ordered `--logic NAME=FOLDER` directory map."""

    checked_dir: Path
    hashes_file: Path
    libraries: tuple[tuple[str, Path], ...]

    def cli_args(self) -> list[str]:
        args = [
            "--checked-logic",
            str(self.checked_dir),
            "--logic-hashes",
            str(self.hashes_file),
        ]
        for name, folder in self.libraries:
            args.extend(["--logic", f"{name}={folder}"])
        return args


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


def _without_license_header(text: str) -> str:
    if text.startswith("-- Copyright "):
        lines = text.split("\n")
        for idx, line in enumerate(lines):
            if line.startswith(("-- SPDX-License-Identifier: ", "-- Modified by ")):
                return "\n".join(lines[idx + 1 :])
            if not line.startswith("--"):
                break
    return text


def _rename_call_table(text: str) -> str:
    for prefix in ("X86", "X86User"):
        parts = text.split(prefix + ".")
        out = [parts[0]]
        for before, after in itertools.pairwise(parts):
            is_path = bool(after[:1].isupper()) and not (
                before[-1:].isalnum() or before.endswith("_")
            )
            out.append(("RattleCallTable" if is_path else prefix) + "." + after)
        text = "".join(out)
    return text


def materialize_call_table(rattle_src_root: Path, dest_dir: Path) -> Path:
    """Build `RattleCallTable/src` from `x86-model`, verifying every file against `model.lock`."""
    lock_path = rattle_src_root / "rattle" / "logic" / "linux" / "table" / "model.lock"
    x86_model = rattle_src_root / "x86-model"
    if not lock_path.is_file():
        raise ProveError(f"Missing model.lock in Rattle source tree: {lock_path}")
    if not x86_model.is_dir():
        raise ProveError(
            f"Missing x86-model directory in Rattle source tree: {x86_model}"
        )

    lock_text = lock_path.read_text(encoding="utf-8")
    lock_digest = hashlib.sha256(lock_text.encode("utf-8")).hexdigest()
    marker = dest_dir / ".model-lock-sha256"
    src_dir = dest_dir / "src"

    lock_file = dest_dir.parent / f".{dest_dir.name}.lock"
    with _exclusive_lock(lock_file):
        if (
            marker.is_file()
            and marker.read_text(encoding="utf-8").strip() == lock_digest
            and (src_dir / "Lib.antt").is_file()
        ):
            return src_dir

        stage_dir = dest_dir.parent / f".{dest_dir.name}.tmp.{os.getpid()}"
        stage_src = stage_dir / "src"
        shutil.rmtree(stage_dir, ignore_errors=True)
        try:
            stage_src.mkdir(parents=True, exist_ok=True)
            children: dict[str, dict[str, None]] = {}
            for raw_line in lock_text.splitlines():
                line = raw_line.strip()
                if not line:
                    continue
                expected_sha, sep, rel_path = line.partition("  ")
                if not sep or rel_path.startswith("/") or ".." in Path(rel_path).parts:
                    raise ProveError(f"Malformed model.lock line: {raw_line!r}")
                source_file = x86_model / rel_path
                if not source_file.is_file():
                    raise ProveError(
                        f"Missing x86-model file required by model.lock: {source_file}"
                    )
                body = _without_license_header(source_file.read_text(encoding="utf-8"))
                actual_sha = hashlib.sha256(body.encode("utf-8")).hexdigest()
                if actual_sha != expected_sha:
                    raise ProveError(
                        f"SHA-256 mismatch for {rel_path}: expected {expected_sha}, got {actual_sha}"
                    )
                parts = rel_path.split("/", 3)
                if len(parts) < 4:
                    raise ProveError(f"Unexpected x86-model path layout: {rel_path!r}")
                module_rel = parts[3]
                out_file = stage_src / module_rel
                out_file.parent.mkdir(parents=True, exist_ok=True)
                out_file.write_text(_rename_call_table(body), encoding="utf-8")

                parent = ""
                for part in module_rel.removesuffix(".antt").split("/"):
                    children.setdefault(parent, {})[f"pub mod {part}\n"] = None
                    parent = f"{parent}/{part}" if parent else part

            for parent, mod_lines in children.items():
                sibling = stage_src / f"{parent}.antt" if parent else None
                if sibling is None or not sibling.exists():
                    lib_file = (
                        stage_src / parent / "Lib.antt"
                        if parent
                        else stage_src / "Lib.antt"
                    )
                    lib_file.parent.mkdir(parents=True, exist_ok=True)
                    lib_file.write_text("".join(mod_lines.keys()), encoding="utf-8")

            (stage_dir / ".model-lock-sha256").write_text(
                f"{lock_digest}\n", encoding="utf-8"
            )
            if dest_dir.exists():
                shutil.rmtree(dest_dir)
            os.replace(stage_dir, dest_dir)
        except BaseException:
            shutil.rmtree(stage_dir, ignore_errors=True)
            raise

    return src_dir


def ensure_logic_source_tree(
    *,
    rattle_repo: str,
    rattle_commit: str,
    cache_root: Path,
    rattle_src: Path | None = None,
) -> Path:
    """Return a Rattle source root containing logic `.antt` files, sparse-fetching if needed."""
    if rattle_src is not None:
        candidate = rattle_src.expanduser().resolve()
        if (candidate / "rattle" / "bazel" / "BUILD.bazel").is_file():
            return candidate
        if (candidate / "bazel" / "BUILD.bazel").is_file() and (
            candidate.parent / "x86-model"
        ).is_dir():
            return candidate.parent
        raise ProveError(
            f"--rattle-src {candidate} does not contain rattle/bazel/BUILD.bazel and x86-model/"
        )

    git_bin = shutil.which("git")
    if not git_bin:
        raise ProveError(
            "git is required to auto-fetch pinned Rattle logic sources; install git or pass --rattle-src"
        )

    target_dir = cache_root.expanduser().resolve() / f"logic-src-{rattle_commit[:12]}"
    marker = target_dir / ".commit"
    lock_file = (
        cache_root.expanduser().resolve()
        / "locks"
        / f"logic-src-{rattle_commit[:12]}.lock"
    )

    expected_marker = f"{rattle_commit}:{_SPARSE_STAMP}"
    with _exclusive_lock(lock_file):
        if (
            marker.is_file()
            and marker.read_text(encoding="utf-8").strip() == expected_marker
            and (target_dir / "rattle" / "bazel" / "BUILD.bazel").is_file()
        ):
            return target_dir

        stage_dir = target_dir.parent / f".{target_dir.name}.tmp.{os.getpid()}"
        shutil.rmtree(stage_dir, ignore_errors=True)
        stage_dir.mkdir(parents=True, exist_ok=True)
        try:
            repo_url = (
                rattle_repo if rattle_repo.endswith(".git") else f"{rattle_repo}.git"
            )
            commands = [
                [git_bin, "-C", str(stage_dir), "init", "-q"],
                [git_bin, "-C", str(stage_dir), "remote", "add", "origin", repo_url],
                [
                    git_bin,
                    "-C",
                    str(stage_dir),
                    "sparse-checkout",
                    "set",
                    "--no-cone",
                    *_SPARSE_PATHS,
                ],
                [
                    git_bin,
                    "-C",
                    str(stage_dir),
                    "fetch",
                    "--depth",
                    "1",
                    "--filter=blob:none",
                    "-q",
                    "origin",
                    rattle_commit,
                ],
                [git_bin, "-C", str(stage_dir), "checkout", "-q", "FETCH_HEAD"],
            ]
            for cmd in commands:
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
                        f"Failed to sparse-fetch Rattle logic sources: {detail}"
                    )

            shutil.rmtree(stage_dir / ".git", ignore_errors=True)
            (stage_dir / ".commit").write_text(f"{expected_marker}\n", encoding="utf-8")
            if target_dir.exists():
                shutil.rmtree(target_dir)
            os.replace(stage_dir, target_dir)
        except BaseException:
            shutil.rmtree(stage_dir, ignore_errors=True)
            raise

    return target_dir


def parse_logic_folder_map(
    rattle_src_root: Path, call_table_src: Path
) -> dict[str, Path]:
    """Parse `rattle/bazel/BUILD.bazel` and `rattle/antt/BUILD.bazel` into library name -> src dir."""
    bazel_build_path = rattle_src_root / "rattle" / "bazel" / "BUILD.bazel"
    antt_build_path = rattle_src_root / "rattle" / "antt" / "BUILD.bazel"
    if not bazel_build_path.is_file() or not antt_build_path.is_file():
        raise ProveError(
            f"Missing BUILD.bazel logic definitions under {rattle_src_root / 'rattle'}"
        )

    bazel_text = bazel_build_path.read_text(encoding="utf-8")
    antt_text = antt_build_path.read_text(encoding="utf-8")
    antt_folders = dict(_ANTT_FOLDER_RE.findall(antt_text))

    mapping: dict[str, Path] = {}
    for label, lib_name in _BUILD_LIB_RE.findall(bazel_text):
        if label == "logic/linux/table":
            folder = call_table_src
        elif label.startswith("antt:"):
            target = label[len("antt:") :]
            if target not in antt_folders:
                raise ProveError(
                    f"Unknown antt target {target!r} in rattle/bazel/BUILD.bazel"
                )
            rel = antt_folders[target]
            direct = rattle_src_root / "rattle" / "antt" / rel / "src"
            if direct.is_dir():
                folder = direct.resolve()
            else:
                folder = (rattle_src_root / "antt" / rel / "src").resolve()
        else:
            folder = (rattle_src_root / "rattle" / label / "src").resolve()
        if not folder.is_dir():
            raise ProveError(
                f"Missing logic library directory for {lib_name}: {folder}"
            )
        mapping[lib_name] = folder

    return mapping


def resolve_logic_inputs(
    *,
    checked_dir: Path,
    rattle_src_root: Path,
    cache_root: Path,
    label: str,
) -> ResolvedLogic:
    """Resolve `--checked-logic`, clean `--logic-hashes`, and ordered `--logic` folders."""
    libraries_blob = checked_dir / "libraries"
    if not libraries_blob.is_file():
        raise ProveError(
            f"Missing libraries manifest inside checked logic dir: {libraries_blob}"
        )

    raw_text = libraries_blob.read_bytes().rstrip(b"\x00").decode("utf-8")
    if "\x00" in raw_text:
        raise ProveError(f"Unexpected embedded NUL byte in {libraries_blob}")

    call_table_src = materialize_call_table(
        rattle_src_root,
        cache_root.expanduser().resolve() / "call-table",
    )
    folder_map = parse_logic_folder_map(rattle_src_root, call_table_src)

    ordered: list[tuple[str, Path]] = []
    for raw_line in raw_text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        lib_name = line.split()[0]
        if lib_name not in folder_map:
            raise ProveError(
                f"Checked logic requires library {lib_name!r}, not found in {rattle_src_root}"
            )
        ordered.append((lib_name, folder_map[lib_name]))

    if not ordered:
        raise ProveError(f"Empty logic libraries manifest: {libraries_blob}")

    hashes_dir = cache_root.expanduser().resolve() / "logic-hashes"
    hashes_dir.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256(raw_text.encode("utf-8")).hexdigest()[:16]
    hashes_file = hashes_dir / f"{label}-{digest}.hashes"
    if not hashes_file.is_file() or hashes_file.read_text(encoding="utf-8") != raw_text:
        tmp = hashes_dir / f".{hashes_file.name}.tmp.{os.getpid()}"
        tmp.write_text(raw_text, encoding="utf-8")
        os.replace(tmp, hashes_file)

    return ResolvedLogic(
        checked_dir=checked_dir,
        hashes_file=hashes_file,
        libraries=tuple(ordered),
    )
