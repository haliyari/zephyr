---
name: release-and-installer
description: >-
  Manages Zephyr releases, multi-target GitHub Actions builds, version bumps,
  and the cross-platform zephyr.sh installer. Use when updating Cargo.toml version,
  editing .github/workflows/release.yml, modifying zephyr.sh, or preparing a new tag.
---

# Release & Cross-Platform Installer Workflow

Use this runbook when preparing a release or modifying build targets, archive names, or the installer script.

## 1. Version Bump Checklist

When bumping the crate version (e.g., `0.1.0` -> `0.2.0`):
1. Update `version` in `Cargo.toml`.
2. Update hardcoded `User-Agent` version strings in `src/fetcher.rs` (`"Mozilla/5.0 Zephyr/<version>"`).
3. Run `cargo check` so `Cargo.lock` updates cleanly.

## 2. Archive Name Parity Across All Files

Every target archive name MUST match identically across:
- `.github/workflows/release.yml` (12 targets across `desktop`, `linux`, `linux-armv7`, `linux-musl`, `android`)
- `zephyr.sh` (`get_archive_name()` mapping for `termux`, `macos`, `linux`)
- `README.md` & `README.fa.md` (Download Prebuilt Binaries table)
- `Docs/DOCS.en.md` & `Docs/DOCS.fa.md` (Prebuilt Binaries table)

Current 12-target matrix:
- Android (Termux, NDK r26d API 24): `zephyr-android-{arm64,armv7,x86_64}.tar.gz`
- Linux glibc: `zephyr-linux-{x86_64,arm64,armv7}.tar.gz`
- Linux musl static (via `cross`): `zephyr-linux-{x86_64,aarch64,armv7}-musl.tar.gz`
- macOS: `zephyr-macos-{arm64,x86_64}.tar.gz`
- Windows: `zephyr-windows-x86_64.zip`

Every release archive packages `zephyr` (or `zephyr.exe`), `README.md`, and `LICENSE`, and the `release` job generates per-archive `.sha256` files plus `SHA256SUMS.txt`.

## 3. Installer Script Rules (`zephyr.sh`)

- Must remain compatible with **Linux**, **macOS**, and **Android Termux**:
  - Detect Termux via `${TERMUX_VERSION:-}` or `/data/data/com.termux/files/usr`.
  - Install to `${PREFIX:-/data/data/com.termux/files/usr}/bin` on Termux, `/usr/local/bin` when root, `~/.local/bin` otherwise.
  - Always honor `${TMPDIR:-/tmp}` when creating temporary directories (Termux cannot write to `/tmp`).
  - Support both `sha256sum` (Linux/Termux) and `shasum -a 256` (macOS).
  - Strip macOS quarantine attribute (`xattr -d com.apple.quarantine ... || true`).
  - Avoid GNU-only flags in `mktemp`, `grep`, `tar`, or `sed` that break on macOS BSD userland.

## 4. Validation Steps

1. Verify Rust release compilation and metadata:
   ```bash
   cargo build --release
   ./target/release/zephyr --version
   ```
2. Verify installer script syntax and help output without modifying the host system:
   ```bash
   bash -n zephyr.sh
   ./zephyr.sh --help
   ```
3. If `shellcheck` is installed, run `shellcheck zephyr.sh`.
4. Confirm `.github/workflows/release.yml` YAML is valid:
   ```bash
   python3 -c "import pathlib; text = pathlib.Path('.github/workflows/release.yml').read_text(); assert 'zephyr-android-arm64.tar.gz' in text; print('OK')"
   ```
5. Releases trigger automatically on `v*` tags (`git tag vX.Y.Z && git push origin vX.Y.Z`) or manually via `workflow_dispatch`. Never push tags without explicit user approval.
