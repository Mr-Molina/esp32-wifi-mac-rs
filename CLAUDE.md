# esp32-wifi-mac-rs

Pure-Rust ESP32 802.11 STA Wi-Fi MAC, WPA2-PSK (CCMP) supplicant, LMAC DMA driver, `smoltcp`
`Device` adapter, and RF/clock layer that links only `libphy`. See `README.md` for the crate
table and how consumer workspaces must patch `esp-wifi-sys-esp32`.

## Layout
- `crates/esp32-wifi-mac` — MAC, LMAC DMA, `smoltcp` phy adapter (`src/smoltcp_phy.rs`)
- `crates/esp32-wpa2` — supplicant and crypto (PBKDF2, PRF, AES-KW, CCMP, 4-way handshake)
- `crates/esp32-rf-clock` — RF/clock, regulatory, NVS, `printf` compatibility
- `crates/esp-wifi-sys-esp32-seam` — published as `esp-wifi-sys-esp32`; patched in via the root
  `[patch.crates-io]` so only `libphy` is linked

## Setup (do this first)
Run `scripts/setup-dev.sh` before building or testing. It is idempotent and installs only what is
missing: rustup + stable (rustfmt, clippy, rust-analyzer), `cargo-deny`, `espup` and the pinned
`esp` toolchain, and the upstream crate below. In Claude Code the committed SessionStart hook
(`.claude/settings.json`) runs it automatically and exports the toolchain environment; elsewhere,
run it once and then `source ~/export-esp.sh` in each shell before Xtensa builds.

## Toolchain
- `rust-toolchain.toml` selects the `esp` toolchain (from `espup`, version pinned in
  `scripts/setup-dev.sh`); `~/export-esp.sh` puts `xtensa-esp32-elf-gcc` on `PATH` and sets
  `LIBCLANG_PATH`. CI overrides it with `RUSTUP_TOOLCHAIN=stable`, so host code must also build
  on stable.
- The seam crate's `build.rs` needs upstream `esp-wifi-sys-esp32-0.3.0`, which
  `[patch.crates-io]` stops cargo from downloading. `scripts/fetch-upstream.sh` (run by setup and
  CI) checksum-verifies the `.crate` and unpacks it into the git-ignored `.cache/`, where
  `build.rs` looks first; `ESP_WIFI_SYS_ESP32_UPSTREAM_DIR` still overrides.
- Do not set `[build] target` in `.cargo/config.toml`: host tests must keep building for the
  host. Firmware builds pass `--target` explicitly.
- To bump a pinned version, change it in `scripts/setup-dev.sh` (and the checksum in
  `scripts/fetch-upstream.sh` for the upstream crate) and update this file.

## Checks (all must pass before committing)
```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check
cargo check --target xtensa-esp32-none-elf -Zbuild-std=core,alloc -p esp32-wifi-mac --release
```

## Conventions
- Workspace lints warn on `unwrap_used` and `undocumented_unsafe_blocks`, and clippy runs with
  `-D warnings`: no `unwrap()` in library code, and every `unsafe` block gets a `// SAFETY:`
  comment.
- `unsafe_op_in_unsafe_fn` and `static_mut_refs` are warned: wrap unsafe ops inside
  `unsafe fn` in their own `unsafe {}` blocks and avoid references to `static mut`.
- Crypto in `esp32-wpa2` is security-critical: change it only with test vectors.

## Testing
- The host PHY mock (`phy_bridge`'s `MOCK_*` statics, `PHY_SESSION_ACTIVE`, the regulatory
  domain) is process-wide. Any test that calls `host_mock_*` or drives a driver through the PHY
  must first take `let _guard = crate::phy_bridge::test_sync::lock_host_phy();`, or it races
  with other tests under the default parallel runner.
