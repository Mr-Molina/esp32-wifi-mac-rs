//! Seam crate patching `esp-wifi-sys-esp32` v0.3.0 with pure-Rust RF/clock,
//! regulatory, NVS, and `printf` shims from `esp32-rf-clock` linking only
//! `libphy`.

#![no_std]
#![doc(html_logo_url = "https://avatars.githubusercontent.com/u/46717278")]
#![allow(unnecessary_transmutes)]

extern crate esp32_rf_clock;

mod printf_shim;
mod upstream_bindings;

pub use self::printf_shim::force_rf_clock_link;
pub use self::upstream_bindings::c_types;
#[allow(unused_imports)]
pub(crate) use self::upstream_bindings::fmt;
pub use self::upstream_bindings::include;

/// Optional FFI declarations for `libcoexist.a` when the `libcoexist` feature is enabled.
#[cfg(feature = "libcoexist")]
pub mod coexist_ffi {
    extern "C" {
        /// Initializes the binary coexistence core.
        pub fn coex_core_init() -> i32;
        /// Sets the runtime coexistence preference (`0` = Wi-Fi, `1` = BT, `2` = Balance).
        pub fn coex_preference_set(prefer: u8) -> i32;
        /// Requests a coexistence RF slot for Wi-Fi.
        pub fn coex_wifi_request(event: u32, latency: u32, duration: u32) -> i32;
        /// Requests a coexistence RF slot for Bluetooth.
        pub fn coex_bt_request(event: u32, latency: u32, duration: u32) -> i32;
    }
}
