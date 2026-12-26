# rattle-toolchain

Pinned, SHA-256-verified release archives for building and proving Rattle crates and compiling them to WebAssembly on x86-64 Linux.

## Upstream Sources

- [anthropics/rattle](https://github.com/anthropics/rattle) at commit `3237c1496bb7566637d2bacf51c67d8c984d4e56` (Apache-2.0)
- [mozabes/ygg-rattle-wasm](https://github.com/mozabes/ygg-rattle-wasm) at commit `4e50ba7c34d15c802cc1a7778440138b715a2aab` (MIT)

## Release Assets

Each GitHub Release publishes:

- `rattle-compiler-<commit>-x86_64-linux.tar.zst` — prebuilt `build/rattle` binary and standard library sources (`core`, `os`, `access`, `heap`, `global`, `alloc`, `std`).
- `rattle-checked-<commit>-x86_64-linux.tar.zst` — pre-recorded `build/checked/*.tar` proof archives for the logic and standard library (`bazel build --define checked=take`).
- `ygg-rattle-wasm-<commit>.tar.gz` — pinned source archive of `ygg-rattle-wasm` (requires Node >= 22.6).
- `SHA256SUMS.txt` — SHA-256 checksums for every release asset.

## Licenses

- Rattle compiler, standard library, and checked proof archives: Apache-2.0 (`LICENSES/Apache-2.0.txt`, `LICENSES/NOTICE-rattle.txt`).
- `ygg-rattle-wasm`: MIT (`LICENSES/MIT-ygg-rattle-wasm.txt`).
