"""Crate discovery, AnTT spec/proof mapping, stdlib inference, and dependency graph ordering."""

from __future__ import annotations

import re
from collections.abc import Sequence
from pathlib import Path

from .models import STDLIB_DEPS, STDLIB_ORDER, CrateSpec, ProveError, expand_stdlib_deps

_CRATE_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_STD_EXPLICIT_RE = re.compile(
    r"\b(?:std::|println!|eprintln!|print!|eprint!)"
    r"|extern\s+crate\s+std\b|use\s+std\b"
)
_PRELUDE_ALLOC_RE = re.compile(r"(?<![:\w])(?:String|Vec)\b|(?<!::)\b(?:format|vec)!")
_ALLOC_HINT_RE = re.compile(r"\balloc::|extern\s+crate\s+alloc\b|use\s+alloc\b")


def _validate_crate_name(name: str) -> str:
    if not _CRATE_NAME_RE.match(name):
        raise ProveError(
            f"Invalid crate name {name!r}: must start with a letter or '_' and use ASCII word chars"
        )
    if name in STDLIB_DEPS:
        raise ProveError(
            f"User crate name {name!r} conflicts with standard library crate"
        )
    return name


def _resolve_root_file(path: Path, kind: str | None) -> tuple[Path, Path, str]:
    resolved = path.expanduser().resolve()
    if resolved.is_file():
        if resolved.suffix not in (".rt", ".rs"):
            raise ProveError(f"Expected a .rt or .rs root source file, got: {resolved}")
        inferred_kind = kind or ("bin" if resolved.stem == "main" else "lib")
        crate_dir = (
            resolved.parent.parent if resolved.parent.name == "src" else resolved.parent
        )
        return crate_dir, resolved, inferred_kind

    if not resolved.is_dir():
        raise ProveError(f"Crate path does not exist: {resolved}")

    src_dir = resolved / "src"
    bin_candidates = [
        p for p in (src_dir / "main.rt", src_dir / "main.rs") if p.is_file()
    ]
    lib_candidates = [
        p for p in (src_dir / "lib.rt", src_dir / "lib.rs") if p.is_file()
    ]

    if kind == "bin":
        if not bin_candidates:
            raise ProveError(
                f"Binary crate {resolved} has no src/main.rt or src/main.rs"
            )
        return resolved, bin_candidates[0], "bin"
    if kind == "lib":
        if not lib_candidates:
            raise ProveError(
                f"Library crate {resolved} has no src/lib.rt or src/lib.rs"
            )
        return resolved, lib_candidates[0], "lib"

    if bin_candidates and not lib_candidates:
        return resolved, bin_candidates[0], "bin"
    if lib_candidates and not bin_candidates:
        return resolved, lib_candidates[0], "lib"
    if bin_candidates and lib_candidates:
        raise ProveError(
            f"Crate {resolved} has both src/main.* and src/lib.*; specify --kind bin or --kind lib"
        )
    raise ProveError(f"Crate {resolved} has neither src/main.rt nor src/lib.rt")


def _collect_antt_files(folder: Path) -> list[Path]:
    if not folder.is_dir():
        return []
    return sorted(
        (p for p in folder.rglob("*.antt") if p.is_file()),
        key=lambda p: p.relative_to(folder).as_posix(),
    )


def collect_crate_antt(
    crate_dir: Path,
) -> tuple[tuple[tuple[str, Path], ...], tuple[tuple[str, Path], ...]]:
    """Collect `(logical_name, path)` pairs for specs/lemmas/Impls and proofs matching Bazel rules."""
    specs: list[tuple[str, Path]] = []
    specs_dir = crate_dir / "specs"
    for path in _collect_antt_files(specs_dir):
        specs.append((path.relative_to(specs_dir).as_posix(), path))

    lemmas_dir = crate_dir / "lemmas"
    for path in _collect_antt_files(lemmas_dir):
        specs.append((f"Lemmas/{path.relative_to(lemmas_dir).as_posix()}", path))

    proofs_dir = crate_dir / "proofs"
    proofs: list[tuple[str, Path]] = []
    for path in _collect_antt_files(proofs_dir):
        rel = path.relative_to(proofs_dir).as_posix()
        proofs.append((rel, path))
        if rel == "Impls.antt" or rel.startswith("Impls/"):
            specs.append((f"../proofs/{rel}", path))

    return tuple(specs), tuple(proofs)


def _infer_stdlib_deps(crate_dir: Path, root_file: Path) -> tuple[str, ...]:
    src_dir = crate_dir / "src"
    files = (
        sorted(
            p for p in src_dir.rglob("*") if p.is_file() and p.suffix in (".rt", ".rs")
        )
        if src_dir.is_dir() and root_file.is_relative_to(src_dir)
        else [root_file]
    )
    uses_std = False
    uses_alloc = False
    uses_prelude_alloc = False
    for path in files:
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if not uses_std and _STD_EXPLICIT_RE.search(text):
            uses_std = True
        if not uses_alloc and _ALLOC_HINT_RE.search(text):
            uses_alloc = True
        if not uses_prelude_alloc and _PRELUDE_ALLOC_RE.search(text):
            uses_prelude_alloc = True
        if uses_std and uses_alloc:
            break

    if uses_std and uses_alloc:
        return ("core", "alloc", "std")
    if uses_std:
        return ("core", "std")
    if uses_alloc:
        return ("core", "alloc")
    if uses_prelude_alloc:
        return ("core", "std")
    return ("core",)


def parse_stdlib_option(raw: str, crate_dir: Path, root_file: Path) -> tuple[str, ...]:
    """Parse `--stdlib` (`auto`, `core`, `std`, or comma-separated crates) into direct stdlib deps."""
    token = raw.strip()
    if not token or token == "auto":
        return _infer_stdlib_deps(crate_dir, root_file)
    parts = [part.strip() for part in token.split(",") if part.strip()]
    if not parts:
        return ("core",)
    for part in parts:
        if part not in STDLIB_DEPS:
            known = ", ".join(STDLIB_ORDER)
            raise ProveError(f"Unknown stdlib crate {part!r} (valid: auto, {known})")
    ordered = ["core"] + [part for part in parts if part != "core"]
    return tuple(dict.fromkeys(ordered))


def discover_crate(
    path: Path,
    *,
    name: str | None = None,
    kind: str | None = None,
    deps: Sequence[str] = (),
    stdlib: str = "auto",
    axioms: Sequence[str] = (),
    unproved_modules: Sequence[str] = (),
    features: Sequence[str] = (),
    edition: str | None = None,
    debug_assertions: bool = True,
    env_vars: Sequence[tuple[str, str]] = (),
    sliced: bool = False,
) -> CrateSpec:
    """Inspect a Rattle crate directory or root file and build a validated `CrateSpec`."""
    crate_dir, root_file, resolved_kind = _resolve_root_file(path, kind)
    inferred_name = (name or crate_dir.name).replace("-", "_")
    crate_name = _validate_crate_name(inferred_name)
    specs, proofs = collect_crate_antt(crate_dir)
    stdlib_deps = parse_stdlib_option(stdlib, crate_dir, root_file)
    return CrateSpec(
        name=crate_name,
        root_dir=crate_dir,
        kind=resolved_kind,
        root_file=root_file,
        deps=tuple(dict.fromkeys(deps)),
        stdlib_deps=stdlib_deps,
        specs=specs,
        proofs=proofs,
        axioms=tuple(dict.fromkeys(axioms)),
        unproved_modules=tuple(dict.fromkeys(unproved_modules)),
        features=tuple(dict.fromkeys(features)),
        edition=edition,
        debug_assertions=debug_assertions,
        env_vars=tuple(env_vars),
        sliced=sliced,
    )


def parse_dep_flag(raw: str) -> tuple[str, Path, tuple[str, ...]]:
    """Parse `--dep NAME=PATH` or `--dep NAME=PATH:dep1,dep2` into `(name, path, deps)`."""
    if "=" not in raw:
        raise ProveError(f"Invalid --dep value {raw!r}: expected NAME=PATH[:dep1,dep2]")
    raw_name, rest = raw.split("=", 1)
    name = _validate_crate_name(raw_name.strip())
    dep_names: tuple[str, ...] = ()
    if ":" in rest:
        path_str, raw_deps = rest.rsplit(":", 1)
        if raw_deps and not Path(rest).exists():
            dep_names = tuple(
                _validate_crate_name(d.strip())
                for d in raw_deps.split(",")
                if d.strip()
            )
            rest = path_str
    cleaned = rest.strip()
    if not cleaned:
        raise ProveError(f"Empty path in --dep {raw!r}")
    return name, Path(cleaned), dep_names


def resolve_crate_graph(
    target: CrateSpec, dep_specs: Sequence[CrateSpec]
) -> tuple[CrateSpec, ...]:
    """Validate and topologically sort user crates (dependencies first, target last)."""
    by_name: dict[str, CrateSpec] = {}
    for spec in (*dep_specs, target):
        if spec.name in by_name:
            raise ProveError(f"Duplicate crate name in dependency graph: {spec.name!r}")
        by_name[spec.name] = spec

    for spec in by_name.values():
        if spec.name != target.name and spec.kind != "lib":
            raise ProveError(f"Dependency crate {spec.name!r} must be a library crate")
        for dep_name in spec.deps:
            if dep_name not in by_name:
                raise ProveError(
                    f"Crate {spec.name!r} depends on unknown crate {dep_name!r}; pass --dep {dep_name}=<path>"
                )

    visiting: set[str] = set()
    visited: set[str] = set()
    order: list[CrateSpec] = []

    def dfs(name: str) -> None:
        if name in visited:
            return
        if name in visiting:
            raise ProveError(f"Cyclic crate dependency involving {name!r}")
        visiting.add(name)
        spec = by_name[name]
        for dep_name in spec.deps:
            dfs(dep_name)
        visiting.remove(name)
        visited.add(name)
        order.append(spec)

    dfs(target.name)
    return tuple(order)


def transitive_stdlib_for_graph(crates: Sequence[CrateSpec]) -> tuple[str, ...]:
    """Return the topological union of all stdlib crates required by a crate graph."""
    direct: list[str] = ["core"]
    for crate in crates:
        direct.extend(crate.stdlib_deps)
    return expand_stdlib_deps(tuple(dict.fromkeys(direct)))


def transitive_deps_of(
    crate: CrateSpec, by_name: dict[str, CrateSpec]
) -> tuple[CrateSpec, ...]:
    """Return all transitive user dependency crates of `crate` in topological postorder."""
    visited: set[str] = set()
    ordered: list[CrateSpec] = []

    def dfs(name: str) -> None:
        if name in visited:
            return
        visited.add(name)
        spec = by_name[name]
        for dep_name in spec.deps:
            dfs(dep_name)
        ordered.append(spec)

    for dep_name in crate.deps:
        dfs(dep_name)
    return tuple(ordered)
