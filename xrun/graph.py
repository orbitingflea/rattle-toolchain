"""Rattle standard library DAG, user crate graph resolution, and compiler options."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

STDLIB_CRATES: tuple[str, ...] = (
    "core",
    "os",
    "access",
    "heap",
    "global",
    "alloc",
    "std",
)

STDLIB_DEPS: dict[str, tuple[str, ...]] = {
    "core": (),
    "os": ("core",),
    "access": ("core", "os"),
    "heap": ("core", "access", "os"),
    "global": ("core",),
    "alloc": ("core", "global"),
    "std": ("core", "access", "alloc", "global", "heap", "os"),
}

DEFAULT_USER_STDLIB_DEPS: tuple[str, ...] = ("core", "std")
CRATE_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


@dataclass(frozen=True)
class CrateSpec:
    name: str
    root: Path
    deps: tuple[str, ...] = ()


@dataclass(frozen=True)
class CrateOptions:
    features: tuple[str, ...] = ()
    editions: tuple[str, ...] = ()
    envs: tuple[str, ...] = ()
    no_debug_assertions: tuple[str, ...] = ()
    threads: int | None = None
    max_type_depth: int | None = None


DEFAULT_CRATE_OPTIONS = CrateOptions()


def validate_crate_name(name: str) -> str:
    if not CRATE_NAME_RE.match(name):
        raise ValueError(f"Invalid Rattle crate name: {name!r}")
    return name


def infer_crate_name(source: Path) -> str:
    """Infer a crate name from its root file path, matching Rattle and ygg-rattle-wasm conventions."""
    resolved = source.expanduser().resolve()
    stem = resolved.stem
    if stem in ("main", "lib") and resolved.parent.name == "src":
        raw = resolved.parent.parent.name
    elif stem in ("main", "lib"):
        raw = resolved.parent.name
    else:
        raw = stem
    normalized = raw.replace("-", "_")
    return validate_crate_name(normalized)


def parse_dep_spec(spec: str) -> CrateSpec:
    """Parse NAME=ROOT[,DEP1,DEP2...] into a validated CrateSpec."""
    if "=" not in spec:
        raise ValueError(f"Invalid --dep value {spec!r}; expected NAME=ROOT[,DEP...]")
    name_raw, rest = spec.split("=", 1)
    name = validate_crate_name(name_raw.strip())
    if name in STDLIB_CRATES:
        raise ValueError(f"User crate cannot reuse standard library name: {name!r}")
    parts = [part.strip() for part in rest.split(",") if part.strip()]
    if not parts:
        raise ValueError(f"Invalid --dep value {spec!r}; missing root path")
    root = Path(parts[0]).expanduser().resolve()
    if not root.is_file():
        raise ValueError(f"Dependency crate root not found: {root}")
    deps = tuple(validate_crate_name(dep) for dep in parts[1:])
    return CrateSpec(name=name, root=root, deps=deps)


def resolve_crate_graph(
    entry: Path,
    crate_name: str | None = None,
    deps: Sequence[CrateSpec] = (),
) -> list[CrateSpec]:
    """Return user crates in deterministic topological order with the entry crate last."""
    entry_path = entry.expanduser().resolve()
    if not entry_path.is_file():
        raise ValueError(f"Source file not found: {entry_path}")

    resolved_entry_name = (
        validate_crate_name(crate_name)
        if crate_name is not None
        else infer_crate_name(entry_path)
    )
    if resolved_entry_name in STDLIB_CRATES:
        raise ValueError(
            f"Entry crate cannot reuse standard library name: {resolved_entry_name!r}"
        )

    by_name: dict[str, CrateSpec] = {}
    for dep in deps:
        validate_crate_name(dep.name)
        if dep.name in STDLIB_CRATES:
            raise ValueError(
                f"Dependency crate cannot reuse standard library name: {dep.name!r}"
            )
        if dep.name in by_name:
            raise ValueError(f"Duplicate dependency crate name: {dep.name!r}")
        if dep.name == resolved_entry_name:
            raise ValueError(
                f"Dependency crate collides with entry crate: {dep.name!r}"
            )
        by_name[dep.name] = dep

    stdlib_set = set(STDLIB_CRATES)
    for spec in by_name.values():
        for dep_name in spec.deps:
            if dep_name not in by_name and dep_name not in stdlib_set:
                raise ValueError(
                    f"Crate {spec.name!r} depends on unknown crate {dep_name!r}"
                )

    visiting: set[str] = set()
    visited: set[str] = set()
    ordered: list[CrateSpec] = []

    def visit(name: str) -> None:
        if name in visited:
            return
        if name in visiting:
            raise ValueError(f"Dependency cycle involving crate {name!r}")
        visiting.add(name)
        spec = by_name[name]
        for dep_name in spec.deps:
            if dep_name in by_name:
                visit(dep_name)
        visiting.remove(name)
        visited.add(name)
        ordered.append(spec)

    for dep in deps:
        visit(dep.name)

    entry_deps = tuple(spec.name for spec in ordered)
    ordered.append(
        CrateSpec(name=resolved_entry_name, root=entry_path, deps=entry_deps)
    )
    return ordered


def direct_stdlib_deps(spec: CrateSpec) -> tuple[str, ...]:
    """Return direct stdlib crates exposed to a user crate."""
    seen: list[str] = list(DEFAULT_USER_STDLIB_DEPS)
    for dep in spec.deps:
        if dep in STDLIB_DEPS and dep not in seen:
            seen.append(dep)
    return tuple(seen)


def user_crate_deps(spec: CrateSpec) -> tuple[str, ...]:
    """Return non-stdlib user crate dependencies for a crate."""
    return tuple(dep for dep in spec.deps if dep not in STDLIB_DEPS)


def option_flags(options: CrateOptions, *, include_threads: bool = False) -> list[str]:
    """Translate CrateOptions into Rattle compiler CLI flags."""
    flags: list[str] = []
    for feature in options.features:
        flags.extend(["--feature", feature])
    for edition in options.editions:
        flags.extend(["--edition", edition])
    for item in options.envs:
        flags.extend(["--env", item])
    for crate in options.no_debug_assertions:
        flags.extend(["--no-debug-assertions", crate])
    if options.max_type_depth is not None:
        flags.extend(["--max-type-depth", str(options.max_type_depth)])
    if include_threads and options.threads is not None:
        flags.extend(["--threads", str(options.threads)])
    return flags
