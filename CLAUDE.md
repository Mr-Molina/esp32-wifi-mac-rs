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

## Toolchain
- `rust-toolchain.toml` selects the `esp` toolchain (from `espup`); source `export-esp.sh` so
  `xtensa-esp32-elf-gcc` and `LIBCLANG_PATH` are set. CI overrides it with
  `RUSTUP_TOOLCHAIN=stable`, so host code must also build on stable.
- Do not set `[build] target` in `.cargo/config.toml`: host tests must keep building for the
  host. Firmware builds pass `--target` explicitly.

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

## Known issues
- Some `smoltcp_phy` tests in `esp32-wifi-mac` are flaky under parallel test threads (seen:
  `test_ap_mode_drop_shuts_down_and_halts_dma`, `scan_nearby_networks_dedups_...`), roughly 1 in
  20–40 runs, but pass reliably with `--test-threads=1`, which points to shared mock state. A
  red `cargo test` there is not necessarily your change; rerun before debugging.
