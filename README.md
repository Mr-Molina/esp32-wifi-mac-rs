# esp32-wifi-mac-rs

Pure-Rust ESP32 802.11 STA Wi-Fi MAC, WPA2-PSK (CCMP) supplicant, LMAC DMA driver, `smoltcp` `Device` adapter, and RF/clock compatibility layer (linking only `libphy`).

Extracted from `esp32-camera@79f4f03`.

## Workspace Crates

| Crate | Path | Description |
|---|---|---|
| `esp32-wifi-mac` | `crates/esp32-wifi-mac` | Pure-Rust ESP32 802.11 STA MAC, LMAC DMA, and `smoltcp` phy adapter |
| `esp32-wpa2` | `crates/esp32-wpa2` | Pure-Rust WPA2 supplicant and crypto primitives (PBKDF2, PRF, AES-KW, CCMP, 4-way handshake) |
| `esp32-rf-clock` | `crates/esp32-rf-clock` | Pure-Rust RF/clock, regulatory, NVS, and `printf` compatibility layer |
| `esp-wifi-sys-esp32` | `crates/esp-wifi-sys-esp32-seam` | Seam crate patching `esp-wifi-sys-esp32` `0.4.0` so only `libphy` is linked |
| `esp-wifi-sys-esp32s3` | `crates/esp-wifi-sys-esp32s3-seam` | Seam crate patching `esp-wifi-sys-esp32s3` `0.4.0` so only `libphy` is linked |

## Usage in Consumer Workspaces

Because `esp-phy` depends on `esp-wifi-sys-esp32 = "0.4.0"` (and `esp-wifi-sys-esp32s3 = "0.4.0"`) from crates.io, consumer workspaces targeting `xtensa-esp32-none-elf` or `xtensa-esp32s3-none-elf` **must** add a `[patch.crates-io]` override in their root `Cargo.toml` pointing to the seam crates (`esp32s2`, `esp32c2`, `esp32c3`, and `esp32c6` features are preserved in `esp32-wifi-mac` but do not yet have `libphy`-only seam crates):

```toml
[dependencies]
esp32-wifi-mac = { git = "https://github.com/Mr-Molina/esp32-wifi-mac-rs", tag = "v0.1.0" }

[patch.crates-io]
esp-wifi-sys-esp32 = { git = "https://github.com/Mr-Molina/esp32-wifi-mac-rs", tag = "v0.1.0" }
esp-wifi-sys-esp32s3 = { git = "https://github.com/Mr-Molina/esp32-wifi-mac-rs", tag = "v0.1.0" }
```

### Recommended Consumer Cargo Profiles

Software AES, CCMP, and PBKDF2-HMAC-SHA1 run orders of magnitude slower at `opt-level = 0`. Add these profile overrides in your consumer `Cargo.toml`:

```toml
[profile.dev.package.esp32-wpa2]
opt-level = 3

[profile.dev.package.esp32-wifi-mac]
opt-level = "s"

[profile.release]
opt-level = 3
lto = "fat"
codegen-units = 1
```

## Development Setup

```bash
scripts/setup-dev.sh        # idempotent: installs only what is missing
source ~/export-esp.sh      # per shell, before Xtensa builds
```

`setup-dev.sh` installs rustup and the stable toolchain (rustfmt, clippy, rust-analyzer),
`cargo-deny`, `espup` with the pinned `esp` Xtensa toolchain selected by `rust-toolchain.toml`,
and a checksum-verified copy of upstream `esp-wifi-sys-esp32` 0.4.0 into `.cache/`, which the
seam crate's build script needs (`[patch.crates-io]` stops cargo from downloading it). Claude Code
runs it automatically through the SessionStart hook in `.claude/settings.json`; other agents are
pointed to it by `AGENTS.md`.

## Verification

Host checks:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check
```

Xtensa (`xtensa-esp32-none-elf`) build check (`rust-toolchain.toml` selects the `esp` toolchain):

```bash
cargo check --target xtensa-esp32-none-elf -Zbuild-std=core,alloc -p esp32-wifi-mac --release
```

## License

Licensed under either of Apache License, Version 2.0 or MIT license, at your option.
