//! Chip-family HAL abstraction for ESP32 Wi-Fi LMAC silicon variants.
//!
//! Defines [`ChipFamily`] and [`ChipLmacProfile`] (`GAP-17`) so upper MAC and
//! DMA layers can parameterize LMAC base addresses, TX/key slot counts, and
//! architecture-specific memory barriers across ESP32, ESP32-S3, ESP32-C3, and
//! ESP32-C6 targets.

use core::sync::atomic::{fence, Ordering};

/// Supported Espressif SoC families for the pure-Rust Wi-Fi LMAC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChipFamily {
    /// Classic ESP32 (Xtensa LX6).
    Esp32,
    /// ESP32-S3 (Xtensa LX7).
    Esp32S3,
    /// ESP32-C3 (RISC-V).
    Esp32C3,
    /// ESP32-C6 (RISC-V).
    Esp32C6,
}

/// Hardware LMAC profile constants and bus-ordering primitives for an SoC family.
pub trait ChipLmacProfile {
    /// Target SoC family identifier.
    const FAMILY: ChipFamily;
    /// Base MMIO address of the Wi-Fi LMAC peripheral.
    const LMAC_BASE: usize;
    /// Number of hardware TX queue slots.
    const TX_SLOTS: usize;
    /// Number of hardware crypto key table slots.
    const KEY_SLOTS: usize;
    /// `true` if the target CPU architecture is RISC-V, `false` for Xtensa.
    const IS_RISCV: bool;

    /// Issues an architecture-appropriate memory barrier for DMA / MMIO ordering.
    fn memory_barrier();
}

/// LMAC profile for classic ESP32 (Xtensa LX6).
#[derive(Debug, Clone, Copy, Default)]
pub struct Esp32Profile;

/// LMAC profile for ESP32-S3 (Xtensa LX7).
#[derive(Debug, Clone, Copy, Default)]
pub struct Esp32S3Profile;

/// LMAC profile for ESP32-C3 (RISC-V).
#[derive(Debug, Clone, Copy, Default)]
pub struct Esp32C3Profile;

/// LMAC profile for ESP32-C6 (RISC-V).
#[derive(Debug, Clone, Copy, Default)]
pub struct Esp32C6Profile;

#[inline]
fn xtensa_or_seqcst_barrier() {
    #[cfg(target_arch = "xtensa")]
    {
        // JUSTIFICATION: Xtensa bus ordering requires `memw` to drain write buffers.
        // SAFETY: `memw` only orders memory/MMIO operations and has no memory operands.
        unsafe {
            core::arch::asm!("memw", options(nostack, preserves_flags));
        }
    }
    fence(Ordering::SeqCst);
}

#[inline]
fn riscv_or_seqcst_barrier() {
    fence(Ordering::SeqCst);
}

impl ChipLmacProfile for Esp32Profile {
    const FAMILY: ChipFamily = ChipFamily::Esp32;
    const LMAC_BASE: usize = 0x3FF7_3000;
    const TX_SLOTS: usize = 5;
    const KEY_SLOTS: usize = 25;
    const IS_RISCV: bool = false;

    #[inline]
    fn memory_barrier() {
        xtensa_or_seqcst_barrier();
    }
}

impl ChipLmacProfile for Esp32S3Profile {
    const FAMILY: ChipFamily = ChipFamily::Esp32S3;
    const LMAC_BASE: usize = 0x6003_3000;
    const TX_SLOTS: usize = 5;
    const KEY_SLOTS: usize = 25;
    const IS_RISCV: bool = false;

    #[inline]
    fn memory_barrier() {
        xtensa_or_seqcst_barrier();
    }
}

impl ChipLmacProfile for Esp32C3Profile {
    const FAMILY: ChipFamily = ChipFamily::Esp32C3;
    const LMAC_BASE: usize = 0x6003_3000;
    const TX_SLOTS: usize = 5;
    const KEY_SLOTS: usize = 25;
    const IS_RISCV: bool = true;

    #[inline]
    fn memory_barrier() {
        riscv_or_seqcst_barrier();
    }
}

impl ChipLmacProfile for Esp32C6Profile {
    const FAMILY: ChipFamily = ChipFamily::Esp32C6;
    const LMAC_BASE: usize = 0x600A_3000;
    const TX_SLOTS: usize = 5;
    const KEY_SLOTS: usize = 25;
    const IS_RISCV: bool = true;

    #[inline]
    fn memory_barrier() {
        riscv_or_seqcst_barrier();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn esp32_profile_constants_match_silicon() {
        assert_eq!(Esp32Profile::FAMILY, ChipFamily::Esp32);
        assert_eq!(Esp32Profile::LMAC_BASE, 0x3FF7_3000);
        assert_eq!(Esp32Profile::TX_SLOTS, 5);
        assert_eq!(Esp32Profile::KEY_SLOTS, 25);
        const { assert!(!Esp32Profile::IS_RISCV) };
        Esp32Profile::memory_barrier();
    }

    #[test]
    fn esp32_s3_profile_constants_match_silicon() {
        assert_eq!(Esp32S3Profile::FAMILY, ChipFamily::Esp32S3);
        assert_eq!(Esp32S3Profile::LMAC_BASE, 0x6003_3000);
        assert_eq!(Esp32S3Profile::TX_SLOTS, 5);
        assert_eq!(Esp32S3Profile::KEY_SLOTS, 25);
        const { assert!(!Esp32S3Profile::IS_RISCV) };
        Esp32S3Profile::memory_barrier();
    }

    #[test]
    fn esp32_c3_and_c6_profiles_are_riscv() {
        assert_eq!(Esp32C3Profile::FAMILY, ChipFamily::Esp32C3);
        assert_eq!(Esp32C3Profile::LMAC_BASE, 0x6003_3000);
        assert_eq!(Esp32C3Profile::TX_SLOTS, 5);
        assert_eq!(Esp32C3Profile::KEY_SLOTS, 25);
        const { assert!(Esp32C3Profile::IS_RISCV) };
        Esp32C3Profile::memory_barrier();

        assert_eq!(Esp32C6Profile::FAMILY, ChipFamily::Esp32C6);
        assert_eq!(Esp32C6Profile::LMAC_BASE, 0x600A_3000);
        assert_eq!(Esp32C6Profile::TX_SLOTS, 5);
        assert_eq!(Esp32C6Profile::KEY_SLOTS, 25);
        const { assert!(Esp32C6Profile::IS_RISCV) };
        Esp32C6Profile::memory_barrier();
    }
}
