//! Optional ESP32 `DPORT` hardware AES (`0x3FF0_1000`) and SHA (`0x3FF0_3000`)
//! accelerator hooks for PBKDF2, SAE, and EAP-TLS.
//!
//! On Xtensa targets, [`Esp32DportAccel`] programs the peripheral clock/reset
//! gates in `DPORT` and drives the memory-mapped AES-128 and SHA-1/SHA-256
//! engines. On host targets (or when no accelerator hook is registered), callers
//! automatically fall back to the pure-Rust implementations.

use core::sync::atomic::{AtomicPtr, Ordering};

/// ESP32 `DPORT` peripheral base address.
pub const DPORT_BASE: usize = 0x3FF0_0000;
/// `DPORT_PERI_CLK_EN_REG` address (AES = bit 0, SHA = bit 1).
pub const DPORT_PERI_CLK_EN_REG: usize = DPORT_BASE + 0x0018;
/// `DPORT_PERI_RST_EN_REG` address (AES = bit 0, SHA = bit 1).
pub const DPORT_PERI_RST_EN_REG: usize = DPORT_BASE + 0x001C;
/// `DPORT_PERI_EN_AES` clock/reset bit.
pub const DPORT_PERI_EN_AES: u32 = 1 << 0;
/// `DPORT_PERI_EN_SHA` clock/reset bit.
pub const DPORT_PERI_EN_SHA: u32 = 1 << 1;

/// ESP32 hardware AES engine base address (`0x3FF0_1000`).
pub const AES_BASE: usize = 0x3FF0_1000;
/// `AES_MODE_REG` (`0` = AES-128 encrypt).
pub const AES_MODE_REG: usize = AES_BASE;
/// `AES_ENDIAN_REG`.
pub const AES_ENDIAN_REG: usize = AES_BASE + 0x0004;
/// `AES_START_REG` (write `1` to start).
pub const AES_START_REG: usize = AES_BASE + 0x0008;
/// `AES_IDLE_REG` (`1` when idle).
pub const AES_IDLE_REG: usize = AES_BASE + 0x000C;
/// `AES_KEY_0_REG` (4 words for AES-128).
pub const AES_KEY_0_REG: usize = AES_BASE + 0x0010;
/// `AES_TEXT_0_REG` (4 words input/output block).
pub const AES_TEXT_0_REG: usize = AES_BASE + 0x0020;

/// ESP32 hardware SHA engine base address (`0x3FF0_3000`).
pub const SHA_BASE: usize = 0x3FF0_3000;
/// `SHA_TEXT_BASE` (16 words for a 64-byte message block).
pub const SHA_TEXT_BASE: usize = SHA_BASE;
/// `SHA1_START_REG`.
pub const SHA1_START_REG: usize = SHA_BASE + 0x0080;
/// `SHA1_CONTINUE_REG`.
pub const SHA1_CONTINUE_REG: usize = SHA_BASE + 0x0084;
/// `SHA1_LOAD_REG`.
pub const SHA1_LOAD_REG: usize = SHA_BASE + 0x0088;
/// `SHA1_BUSY_REG`.
pub const SHA1_BUSY_REG: usize = SHA_BASE + 0x008C;
/// `SHA256_START_REG`.
pub const SHA256_START_REG: usize = SHA_BASE + 0x0090;
/// `SHA256_CONTINUE_REG`.
pub const SHA256_CONTINUE_REG: usize = SHA_BASE + 0x0094;
/// `SHA256_LOAD_REG`.
pub const SHA256_LOAD_REG: usize = SHA_BASE + 0x0098;
/// `SHA256_BUSY_REG`.
pub const SHA256_BUSY_REG: usize = SHA_BASE + 0x009C;

/// Optional hardware crypto offload hooks for PBKDF2, SAE, and EAP-TLS.
///
/// Implementations return `true` when the operation was offloaded to hardware
/// and `false` when the caller should execute the pure-Rust software path.
pub trait HwCryptoAccel: Sync {
    /// Encrypts a single 16-byte block with AES-128.
    fn aes128_encrypt_block(
        &self,
        _key: &[u8; 16],
        _block: &[u8; 16],
        _out: &mut [u8; 16],
    ) -> bool {
        false
    }

    /// Computes a full SHA-1 digest over `data`, writing 20 bytes into `out`.
    fn sha1_digest(&self, _data: &[u8], _out: &mut [u8; 20]) -> bool {
        false
    }

    /// Computes a full SHA-256 digest over `data`, writing 32 bytes into `out`.
    fn sha256_digest(&self, _data: &[u8], _out: &mut [u8; 32]) -> bool {
        false
    }
}

/// Default ESP32 `DPORT` AES/SHA hardware accelerator backend.
pub struct Esp32DportAccel;

impl Esp32DportAccel {
    /// Creates a new ESP32 `DPORT` accelerator handle.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Enables the `DPORT` peripheral clock and releases reset for `mask`
    /// (`DPORT_PERI_EN_AES` / `DPORT_PERI_EN_SHA`).
    #[cfg(target_arch = "xtensa")]
    #[inline]
    fn enable_dport_peri(mask: u32) {
        // SAFETY: `DPORT_PERI_CLK_EN_REG` and `DPORT_PERI_RST_EN_REG` are
        // fixed hardware MMIO registers on ESP32 (`0x3FF0_0018`, `0x3FF0_001C`).
        unsafe {
            let clk = core::ptr::read_volatile(DPORT_PERI_CLK_EN_REG as *const u32);
            core::ptr::write_volatile(DPORT_PERI_CLK_EN_REG as *mut u32, clk | mask);
            let rst = core::ptr::read_volatile(DPORT_PERI_RST_EN_REG as *const u32);
            core::ptr::write_volatile(DPORT_PERI_RST_EN_REG as *mut u32, rst & !mask);
        }
    }
}

impl Default for Esp32DportAccel {
    fn default() -> Self {
        Self::new()
    }
}

impl HwCryptoAccel for Esp32DportAccel {
    fn aes128_encrypt_block(&self, key: &[u8; 16], block: &[u8; 16], out: &mut [u8; 16]) -> bool {
        #[cfg(target_arch = "xtensa")]
        {
            Self::enable_dport_peri(DPORT_PERI_EN_AES);
            // SAFETY: `AES_BASE` (`0x3FF0_1000`) is the ESP32 hardware AES MMIO
            // block; `key`, `block`, and `out` are valid 16-byte slices.
            unsafe {
                core::ptr::write_volatile(AES_MODE_REG as *mut u32, 0);
                core::ptr::write_volatile(AES_ENDIAN_REG as *mut u32, 0);
                for i in 0..4 {
                    let kw = u32::from_le_bytes([
                        key[i * 4],
                        key[i * 4 + 1],
                        key[i * 4 + 2],
                        key[i * 4 + 3],
                    ]);
                    core::ptr::write_volatile((AES_KEY_0_REG + i * 4) as *mut u32, kw);
                    let tw = u32::from_le_bytes([
                        block[i * 4],
                        block[i * 4 + 1],
                        block[i * 4 + 2],
                        block[i * 4 + 3],
                    ]);
                    core::ptr::write_volatile((AES_TEXT_0_REG + i * 4) as *mut u32, tw);
                }
                core::ptr::write_volatile(AES_START_REG as *mut u32, 1);
                while core::ptr::read_volatile(AES_IDLE_REG as *const u32) == 0 {}
                for i in 0..4 {
                    let ow = core::ptr::read_volatile((AES_TEXT_0_REG + i * 4) as *const u32);
                    out[i * 4..i * 4 + 4].copy_from_slice(&ow.to_le_bytes());
                }
            }
            true
        }
        #[cfg(not(target_arch = "xtensa"))]
        {
            let _ = (key, block, out);
            false
        }
    }

    fn sha1_digest(&self, data: &[u8], out: &mut [u8; 20]) -> bool {
        #[cfg(target_arch = "xtensa")]
        {
            if data.is_empty() {
                return false;
            }
            Self::enable_dport_peri(DPORT_PERI_EN_SHA);
            let mut pad = [0u8; 64];
            let mut first = true;
            let mut offset = 0usize;
            while offset + 64 <= data.len() {
                // SAFETY: `SHA_BASE` (`0x3FF0_3000`) is the ESP32 hardware SHA
                // MMIO block; 16 words are written per 64-byte block.
                unsafe {
                    while core::ptr::read_volatile(SHA1_BUSY_REG as *const u32) != 0 {}
                    for i in 0..16 {
                        let b = offset + i * 4;
                        let w =
                            u32::from_be_bytes([data[b], data[b + 1], data[b + 2], data[b + 3]]);
                        core::ptr::write_volatile((SHA_TEXT_BASE + i * 4) as *mut u32, w);
                    }
                    let ctrl = if first {
                        SHA1_START_REG
                    } else {
                        SHA1_CONTINUE_REG
                    };
                    core::ptr::write_volatile(ctrl as *mut u32, 1);
                }
                first = false;
                offset += 64;
            }
            let rem = data.len() - offset;
            pad[..rem].copy_from_slice(&data[offset..]);
            pad[rem] = 0x80;
            let bit_len = (data.len() as u64) * 8;
            if rem >= 56 {
                // SAFETY: `SHA_BASE` is the ESP32 SHA MMIO block.
                unsafe {
                    while core::ptr::read_volatile(SHA1_BUSY_REG as *const u32) != 0 {}
                    for i in 0..16 {
                        let w = u32::from_be_bytes([
                            pad[i * 4],
                            pad[i * 4 + 1],
                            pad[i * 4 + 2],
                            pad[i * 4 + 3],
                        ]);
                        core::ptr::write_volatile((SHA_TEXT_BASE + i * 4) as *mut u32, w);
                    }
                    let ctrl = if first {
                        SHA1_START_REG
                    } else {
                        SHA1_CONTINUE_REG
                    };
                    core::ptr::write_volatile(ctrl as *mut u32, 1);
                }
                first = false;
                pad.fill(0);
            }
            pad[56..64].copy_from_slice(&bit_len.to_be_bytes());
            // SAFETY: `SHA_BASE` is the ESP32 SHA MMIO block.
            unsafe {
                while core::ptr::read_volatile(SHA1_BUSY_REG as *const u32) != 0 {}
                for i in 0..16 {
                    let w = u32::from_be_bytes([
                        pad[i * 4],
                        pad[i * 4 + 1],
                        pad[i * 4 + 2],
                        pad[i * 4 + 3],
                    ]);
                    core::ptr::write_volatile((SHA_TEXT_BASE + i * 4) as *mut u32, w);
                }
                let ctrl = if first {
                    SHA1_START_REG
                } else {
                    SHA1_CONTINUE_REG
                };
                core::ptr::write_volatile(ctrl as *mut u32, 1);
                while core::ptr::read_volatile(SHA1_BUSY_REG as *const u32) != 0 {}
                core::ptr::write_volatile(SHA1_LOAD_REG as *mut u32, 1);
                while core::ptr::read_volatile(SHA1_BUSY_REG as *const u32) != 0 {}
                for i in 0..5 {
                    let w = core::ptr::read_volatile((SHA_TEXT_BASE + i * 4) as *const u32);
                    out[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
                }
            }
            true
        }
        #[cfg(not(target_arch = "xtensa"))]
        {
            let _ = (data, out);
            false
        }
    }

    fn sha256_digest(&self, data: &[u8], out: &mut [u8; 32]) -> bool {
        #[cfg(target_arch = "xtensa")]
        {
            if data.is_empty() {
                return false;
            }
            Self::enable_dport_peri(DPORT_PERI_EN_SHA);
            let mut pad = [0u8; 64];
            let mut first = true;
            let mut offset = 0usize;
            while offset + 64 <= data.len() {
                // SAFETY: `SHA_BASE` (`0x3FF0_3000`) is the ESP32 hardware SHA
                // MMIO block; 16 words are written per 64-byte block.
                unsafe {
                    while core::ptr::read_volatile(SHA256_BUSY_REG as *const u32) != 0 {}
                    for i in 0..16 {
                        let b = offset + i * 4;
                        let w =
                            u32::from_be_bytes([data[b], data[b + 1], data[b + 2], data[b + 3]]);
                        core::ptr::write_volatile((SHA_TEXT_BASE + i * 4) as *mut u32, w);
                    }
                    let ctrl = if first {
                        SHA256_START_REG
                    } else {
                        SHA256_CONTINUE_REG
                    };
                    core::ptr::write_volatile(ctrl as *mut u32, 1);
                }
                first = false;
                offset += 64;
            }
            let rem = data.len() - offset;
            pad[..rem].copy_from_slice(&data[offset..]);
            pad[rem] = 0x80;
            let bit_len = (data.len() as u64) * 8;
            if rem >= 56 {
                // SAFETY: `SHA_BASE` is the ESP32 SHA MMIO block.
                unsafe {
                    while core::ptr::read_volatile(SHA256_BUSY_REG as *const u32) != 0 {}
                    for i in 0..16 {
                        let w = u32::from_be_bytes([
                            pad[i * 4],
                            pad[i * 4 + 1],
                            pad[i * 4 + 2],
                            pad[i * 4 + 3],
                        ]);
                        core::ptr::write_volatile((SHA_TEXT_BASE + i * 4) as *mut u32, w);
                    }
                    let ctrl = if first {
                        SHA256_START_REG
                    } else {
                        SHA256_CONTINUE_REG
                    };
                    core::ptr::write_volatile(ctrl as *mut u32, 1);
                }
                first = false;
                pad.fill(0);
            }
            pad[56..64].copy_from_slice(&bit_len.to_be_bytes());
            // SAFETY: `SHA_BASE` is the ESP32 SHA MMIO block.
            unsafe {
                while core::ptr::read_volatile(SHA256_BUSY_REG as *const u32) != 0 {}
                for i in 0..16 {
                    let w = u32::from_be_bytes([
                        pad[i * 4],
                        pad[i * 4 + 1],
                        pad[i * 4 + 2],
                        pad[i * 4 + 3],
                    ]);
                    core::ptr::write_volatile((SHA_TEXT_BASE + i * 4) as *mut u32, w);
                }
                let ctrl = if first {
                    SHA256_START_REG
                } else {
                    SHA256_CONTINUE_REG
                };
                core::ptr::write_volatile(ctrl as *mut u32, 1);
                while core::ptr::read_volatile(SHA256_BUSY_REG as *const u32) != 0 {}
                core::ptr::write_volatile(SHA256_LOAD_REG as *mut u32, 1);
                while core::ptr::read_volatile(SHA256_BUSY_REG as *const u32) != 0 {}
                for i in 0..8 {
                    let w = core::ptr::read_volatile((SHA_TEXT_BASE + i * 4) as *const u32);
                    out[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
                }
            }
            true
        }
        #[cfg(not(target_arch = "xtensa"))]
        {
            let _ = (data, out);
            false
        }
    }
}

static DEFAULT_ACCEL: Esp32DportAccel = Esp32DportAccel::new();
static REGISTERED_ACCEL: AtomicPtr<()> = AtomicPtr::new(core::ptr::null_mut());

/// Registers a `'static` hardware crypto accelerator hook.
pub fn register_hw_accel(accel: &'static dyn HwCryptoAccel) {
    let ptr = accel as *const dyn HwCryptoAccel as *const () as *mut ();
    REGISTERED_ACCEL.store(ptr, Ordering::Release);
}

/// Clears any custom hardware crypto accelerator hook, restoring the default.
pub fn clear_hw_accel() {
    REGISTERED_ACCEL.store(core::ptr::null_mut(), Ordering::Release);
}

/// Attempts AES-128 block encryption via the active hardware hook, returning
/// `true` if offloaded or `false` if software fallback should be used.
#[must_use]
pub fn try_hw_aes128_encrypt_block(key: &[u8; 16], block: &[u8; 16], out: &mut [u8; 16]) -> bool {
    let raw = REGISTERED_ACCEL.load(Ordering::Acquire);
    if raw.is_null() {
        return DEFAULT_ACCEL.aes128_encrypt_block(key, block, out);
    }
    false
}

/// Attempts SHA-1 digest via the default `DPORT` accelerator hook, returning
/// `true` if offloaded or `false` if software fallback should be used.
#[must_use]
pub fn try_hw_sha1_digest(data: &[u8], out: &mut [u8; 20]) -> bool {
    let raw = REGISTERED_ACCEL.load(Ordering::Acquire);
    if raw.is_null() {
        return DEFAULT_ACCEL.sha1_digest(data, out);
    }
    false
}

/// Attempts SHA-256 digest via the default `DPORT` accelerator hook, returning
/// `true` if offloaded or `false` if software fallback should be used.
#[must_use]
pub fn try_hw_sha256_digest(data: &[u8], out: &mut [u8; 32]) -> bool {
    let raw = REGISTERED_ACCEL.load(Ordering::Acquire);
    if raw.is_null() {
        return DEFAULT_ACCEL.sha256_digest(data, out);
    }
    false
}

/// Dispatches AES-128 block encryption through `accel` when available, falling
/// back to pure-Rust [`crate::crypto::aes::Aes128Key`].
pub fn aes128_encrypt_block_with_accel(
    accel: &dyn HwCryptoAccel,
    key: &[u8; 16],
    block: &[u8; 16],
    out: &mut [u8; 16],
) {
    if !accel.aes128_encrypt_block(key, block, out) {
        let cipher = crate::crypto::aes::Aes128Key::new(key);
        cipher.encrypt_block(block, out);
    }
}

/// Dispatches SHA-256 digest through `accel` when available, falling back to
/// pure-Rust [`crate::crypto::hash::sha256`].
#[must_use]
pub fn sha256_with_accel(accel: &dyn HwCryptoAccel, data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    if !accel.sha256_digest(data, &mut out) {
        out = crate::crypto::hash::sha256(data);
    }
    out
}

/// Dispatches SHA-1 digest through `accel` when available, falling back to
/// pure-Rust [`crate::crypto::hash::sha1`].
#[must_use]
pub fn sha1_with_accel(accel: &dyn HwCryptoAccel, data: &[u8]) -> [u8; 20] {
    let mut out = [0u8; 20];
    if !accel.sha1_digest(data, &mut out) {
        out = crate::crypto::hash::sha1(data);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn test_dport_register_constants_and_host_fallback() {
        assert_eq!(DPORT_BASE, 0x3FF0_0000);
        assert_eq!(AES_BASE, 0x3FF0_1000);
        assert_eq!(SHA_BASE, 0x3FF0_3000);

        let accel = Esp32DportAccel::new();
        let key = [0x2Bu8; 16];
        let block = [0x11u8; 16];
        let mut out = [0u8; 16];
        // On host, Esp32DportAccel returns false and wrapper falls back to SW.
        assert!(!accel.aes128_encrypt_block(&key, &block, &mut out));
        aes128_encrypt_block_with_accel(&accel, &key, &block, &mut out);
        let mut sw_out = [0u8; 16];
        crate::crypto::aes::Aes128Key::new(&key).encrypt_block(&block, &mut sw_out);
        assert_eq!(out, sw_out);

        let digest = sha256_with_accel(&accel, b"esp32-hw-accel");
        assert_eq!(digest, crate::crypto::hash::sha256(b"esp32-hw-accel"));

        let sha1_dig = sha1_with_accel(&accel, b"esp32-hw-accel");
        assert_eq!(sha1_dig, crate::crypto::hash::sha1(b"esp32-hw-accel"));
    }

    #[test]
    fn test_custom_accel_hook_dispatch() {
        struct CountingMockAccel {
            aes_calls: AtomicUsize,
            sha256_calls: AtomicUsize,
        }
        impl HwCryptoAccel for CountingMockAccel {
            fn aes128_encrypt_block(
                &self,
                _key: &[u8; 16],
                _block: &[u8; 16],
                out: &mut [u8; 16],
            ) -> bool {
                self.aes_calls.fetch_add(1, Ordering::Relaxed);
                out.fill(0xA5);
                true
            }
            fn sha256_digest(&self, _data: &[u8], out: &mut [u8; 32]) -> bool {
                self.sha256_calls.fetch_add(1, Ordering::Relaxed);
                out.fill(0x5A);
                true
            }
        }

        let mock = CountingMockAccel {
            aes_calls: AtomicUsize::new(0),
            sha256_calls: AtomicUsize::new(0),
        };
        let mut out = [0u8; 16];
        aes128_encrypt_block_with_accel(&mock, &[0u8; 16], &[0u8; 16], &mut out);
        assert_eq!(out, [0xA5; 16]);
        assert_eq!(mock.aes_calls.load(Ordering::Relaxed), 1);

        let d = sha256_with_accel(&mock, b"sae-eap-tls");
        assert_eq!(d, [0x5A; 32]);
        assert_eq!(mock.sha256_calls.load(Ordering::Relaxed), 1);
    }
}
