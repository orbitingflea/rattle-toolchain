"""Command-line interface for rattle-toolchain."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from .archive import ArchiveError
from .cache import (
    CacheError,
    format_shell_env,
    parse_components,
    resolve_toolchain_env,
)
from .manifest import ManifestError, default_manifest_path, load_manifest
from .package import PackageError, package_release
from .verify import verify_release


def _add_common_manifest_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--manifest",
        type=Path,
        default=None,
        help=f"Path to releases.json (default: {default_manifest_path().name})",
    )


def _add_source_args(
    parser: argparse.ArgumentParser, *, include_cache: bool = True
) -> None:
    parser.add_argument(
        "--release",
        default=None,
        help="Release tag from releases.json (default: manifest default_release)",
    )
    parser.add_argument(
        "--components",
        default="all",
        help="Comma-separated components: compiler, checked, wasm, or all",
    )
    if include_cache:
        parser.add_argument(
            "--cache-dir",
            type=Path,
            default=None,
            help="Persistent cache directory (default: $RATTLE_TOOLCHAIN_CACHE or XDG cache)",
        )
    parser.add_argument(
        "--source-dir",
        type=Path,
        default=None,
        help="Read release archives from a local directory instead of downloading",
    )
    parser.add_argument(
        "--base-url",
        default=None,
        help="Override download base URL for release assets and SHA256SUMS.txt",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="rattle-toolchain",
        description="Fetch, cache, verify, and package pinned Rattle toolchain releases.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_list = sub.add_parser("list", help="List pinned releases in releases.json")
    _add_common_manifest_args(p_list)
    p_list.add_argument("--json", action="store_true", help="Emit JSON output")

    p_fetch = sub.add_parser(
        "fetch", help="Download, verify, and unpack toolchain components into the cache"
    )
    _add_common_manifest_args(p_fetch)
    _add_source_args(p_fetch)
    p_fetch.add_argument("--json", action="store_true", help="Emit JSON output")

    p_env = sub.add_parser(
        "env",
        help="Ensure components are cached and print shell export or JSON paths",
    )
    _add_common_manifest_args(p_env)
    _add_source_args(p_env)
    p_env.add_argument(
        "--format",
        choices=("sh", "json"),
        default="sh",
        help="Output format (default: sh)",
    )

    p_verify = sub.add_parser(
        "verify",
        help="Verify release checksums, archive safety/layout, notices, and smoke runs",
    )
    _add_common_manifest_args(p_verify)
    _add_source_args(p_verify, include_cache=False)
    p_verify.add_argument(
        "--dir",
        dest="local_dir",
        type=Path,
        default=None,
        help="Verify a local staging directory of release archives",
    )
    p_verify.add_argument(
        "--no-smoke",
        action="store_true",
        help="Skip native build/rattle and ygg-rattle-wasm execution smoke tests",
    )
    p_verify.add_argument(
        "--no-notices",
        action="store_true",
        help="Skip repository LICENSE/NOTICE/LICENSES/* integrity check",
    )
    p_verify.add_argument(
        "--require-wasm-smoke",
        action="store_true",
        help="Fail instead of skipping if Node >= 22.6 is unavailable",
    )
    p_verify.add_argument(
        "--strict-determinism",
        action="store_true",
        help="Fail if tar entries have non-zero uid/gid or non-zero mtime",
    )
    p_verify.add_argument("--json", action="store_true", help="Emit JSON output")

    p_pkg = sub.add_parser(
        "package",
        help="Build deterministic release archives, SHA256SUMS.txt, and manifest entry",
    )
    p_pkg.add_argument(
        "--rattle-dir",
        type=Path,
        required=True,
        help="Path to upstream anthropics/rattle checkout with build/rattle and build/checked",
    )
    p_pkg.add_argument(
        "--wasm-dir",
        type=Path,
        required=True,
        help="Path to upstream mozabes/ygg-rattle-wasm checkout",
    )
    p_pkg.add_argument("--rattle-commit", required=True, help="40-char rattle commit SHA")
    p_pkg.add_argument("--wasm-commit", required=True, help="40-char ygg-rattle-wasm commit SHA")
    p_pkg.add_argument("--out-dir", type=Path, required=True, help="Output directory")
    p_pkg.add_argument("--tag", default=None, help="Release tag override")
    p_pkg.add_argument("--platform", default="x86_64-linux", help="Target platform suffix")
    p_pkg.add_argument(
        "--zstd-level",
        type=int,
        default=3,
        help="zstd compression level 1..19 (default: 3)",
    )
    p_pkg.add_argument("--json", action="store_true", help="Emit JSON output")

    return parser


def _cmd_list(args: argparse.Namespace) -> int:
    manifest = load_manifest(args.manifest)
    if args.json:
        print(json.dumps(manifest.to_dict(), indent=2))
        return 0
    for tag, spec in manifest.releases.items():
        marker = " (default)" if tag == manifest.default_release else ""
        print(f"{tag}{marker}  platform={spec.platform}")
        print(
            f"  rattle={spec.rattle.commit[:12]}  ygg-rattle-wasm={spec.ygg_rattle_wasm.commit[:12]}"
        )
        for comp, asset in spec.assets.items():
            print(f"  [{comp}] {asset.filename}  {asset.size} bytes  sha256={asset.sha256[:16]}...")
    return 0


def _cmd_fetch(args: argparse.Namespace) -> int:
    manifest = load_manifest(args.manifest)
    release = manifest.get_release(args.release)
    components = parse_components(args.components)
    env, fetched = resolve_toolchain_env(
        manifest,
        release,
        components,
        cache_dir=args.cache_dir,
        source_dir=args.source_dir,
        base_url=args.base_url,
    )
    if args.json:
        payload = {
            "release": release.tag,
            "env": env,
            "components": {
                comp: {
                    "archive": (
                        str(item.archive_path) if item.archive_path is not None else None
                    ),
                    "root_dir": str(item.root_dir),
                    "sha256": item.sha256,
                }
                for comp, item in fetched.items()
            },
        }
        print(json.dumps(payload, indent=2))
        return 0
    for comp, item in fetched.items():
        print(f"{comp}: {item.root_dir}")
    return 0


def _cmd_env(args: argparse.Namespace) -> int:
    manifest = load_manifest(args.manifest)
    release = manifest.get_release(args.release)
    components = parse_components(args.components)
    env, _ = resolve_toolchain_env(
        manifest,
        release,
        components,
        cache_dir=args.cache_dir,
        source_dir=args.source_dir,
        base_url=args.base_url,
    )
    if args.format == "json":
        print(json.dumps(env, indent=2))
    else:
        sys.stdout.write(format_shell_env(env))
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    manifest = load_manifest(args.manifest)
    release = manifest.get_release(args.release)
    components = parse_components(args.components)
    local_dir = args.local_dir or args.source_dir
    report = verify_release(
        manifest,
        release,
        components=components,
        local_dir=local_dir,
        base_url=args.base_url,
        check_notices=not args.no_notices,
        run_smoke=not args.no_smoke,
        require_wasm_smoke=args.require_wasm_smoke,
        strict_determinism=args.strict_determinism,
    )
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        for check in report.checks:
            print(f"[{check.status.upper():7s}] {check.name}: {check.detail}")
    return 0 if report.ok else 1


def _cmd_package(args: argparse.Namespace) -> int:
    result = package_release(
        rattle_dir=args.rattle_dir,
        wasm_dir=args.wasm_dir,
        rattle_commit=args.rattle_commit,
        wasm_commit=args.wasm_commit,
        out_dir=args.out_dir,
        tag=args.tag,
        platform=args.platform,
        zstd_level=args.zstd_level,
    )
    if args.json:
        payload = {
            "tag": result.release.tag,
            "checksums_path": str(result.checksums_path),
            "manifest_entry_path": str(result.manifest_entry_path),
            "release": result.release.to_dict(),
        }
        print(json.dumps(payload, indent=2))
        return 0
    print(f"Packaged release {result.release.tag}:")
    for comp, asset in result.release.assets.items():
        print(f"  [{comp}] {asset.filename} ({asset.size} bytes) sha256={asset.sha256}")
    print(f"  checksums: {result.checksums_path}")
    print(f"  manifest:  {result.manifest_entry_path}")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    handlers = {
        "list": _cmd_list,
        "fetch": _cmd_fetch,
        "env": _cmd_env,
        "verify": _cmd_verify,
        "package": _cmd_package,
    }
    try:
        return handlers[args.command](args)
    except (ManifestError, ArchiveError, CacheError, PackageError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
