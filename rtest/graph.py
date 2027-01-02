"""Crate path resolution, CLI spec parsing, and dependency graph ordering."""

from __future__ import annotations

import re
from collections.abc import Sequence
from pathlib import Path

from .models import CrateSpec, RTestError
from .toolchain_env import STDLIB_NAMES

_CRATE_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_RESERVED_HARNESS_NAMES = frozenset(
    {
        "rtest_plain_harness",
        "rtest_io_harness",
        "rtest_interp_plain",
        "rtest_interp_io",
        "ygg_runtime",
    }
)


def validate_crate_name(name: str) -> str:
    """Ensure a crate identifier is valid and does not collide with reserved names."""
    if not _CRATE_NAME_RE.match(name):
        raise RTestError(
            f"Invalid crate name {name!r} (expected letters, digits, and underscores)"
        )
    if name in STDLIB_NAMES or name in _RESERVED_HARNESS_NAMES:
        raise RTestError(f"Crate name {name!r} collides with a reserved name")
    return name


def resolve_crate_entry(
    target: Path, *, crate_name: str | None = None
) -> tuple[str, Path]:
    """Resolve a crate directory or `.rt`/`.rs` entry file into `(crate_name, root_file)`."""
    resolved = target.expanduser().resolve()
    if resolved.is_dir():
        root: Path | None = None
        for rel in ("src/lib.rt", "src/lib.rs", "src/main.rt", "src/main.rs"):
            candidate = resolved / rel
            if candidate.is_file():
                root = candidate
                break
        if root is None:
            raise RTestError(
                f"No src/lib.rt, src/lib.rs, src/main.rt, or src/main.rs found inside crate directory {resolved}"
            )
        inferred = resolved.name.replace("-", "_")
    elif resolved.is_file():
        root = resolved
        stem = resolved.stem
        if stem in ("lib", "main") and resolved.parent.name == "src":
            inferred = resolved.parent.parent.name.replace("-", "_")
        else:
            inferred = stem.replace("-", "_")
    else:
        raise RTestError(f"Target path does not exist: {resolved}")

    final_name = validate_crate_name(crate_name or inferred)
    return final_name, root


def parse_dep_spec(raw: str) -> CrateSpec:
    """Parse `--dep NAME=PATH[,DEP...]` into a `CrateSpec`."""
    if "=" not in raw:
        raise RTestError(f"Invalid --dep value {raw!r} (expected NAME=PATH[,DEP...])")
    name_part, rhs = raw.split("=", 1)
    name = validate_crate_name(name_part.strip())
    tokens = [tok.strip() for tok in rhs.split(",") if tok.strip()]
    if not tokens:
        raise RTestError(f"Missing crate path in --dep {raw!r}")
    _, root = resolve_crate_entry(Path(tokens[0]), crate_name=name)
    return CrateSpec(name=name, root=root, deps=tuple(tokens[1:]))


def parse_env_specs(raw_items: Sequence[str]) -> tuple[tuple[str, str], ...]:
    """Parse repeatable `KEY=VALUE` `--env` options."""
    parsed: list[tuple[str, str]] = []
    for item in raw_items:
        if "=" not in item:
            raise RTestError(f"Invalid --env value {item!r} (expected KEY=VALUE)")
        key, val = item.split("=", 1)
        if not key:
            raise RTestError(f"Empty variable name in --env {item!r}")
        parsed.append((key, val))
    return tuple(parsed)


def sort_user_deps(
    raw_deps: Sequence[CrateSpec], target: CrateSpec
) -> tuple[CrateSpec, ...]:
    """Validate and topologically sort user dependencies before the target crate."""
    by_name: dict[str, CrateSpec] = {}
    for dep in raw_deps:
        if dep.name == target.name:
            raise RTestError(
                f"Dependency {dep.name!r} has the same name as the target crate"
            )
        if dep.name in by_name:
            raise RTestError(f"Duplicate --dep crate name: {dep.name!r}")
        by_name[dep.name] = dep

    valid_names = set(by_name) | set(STDLIB_NAMES)
    for dep in by_name.values():
        unknown = [d for d in dep.deps if d not in valid_names]
        if unknown:
            raise RTestError(
                f"Dependency {dep.name!r} references unknown crate(s): {', '.join(unknown)}"
            )

    ordered: list[CrateSpec] = []
    state: dict[str, int] = {}

    def visit(name: str) -> None:
        mark = state.get(name, 0)
        if mark == 2:
            return
        if mark == 1:
            raise RTestError(f"Dependency cycle detected involving crate {name!r}")
        state[name] = 1
        for child in by_name[name].deps:
            if child in by_name:
                visit(child)
        state[name] = 2
        ordered.append(by_name[name])

    for name in by_name:
        visit(name)
    return tuple(ordered)
