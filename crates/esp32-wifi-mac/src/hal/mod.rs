//! Multi-silicon Hardware Abstraction Layer (HAL) for Espressif Wi-Fi LMACs.
//!
//! Defines the sealed [`ChipLmacHal`] trait and [`ChipRegOffsets`] table so
//! [`LmacHal`](crate::lmac_mmio::LmacHal) and
//! [`WifiController`](crate::controller::WifiController) parameterize over
//! silicon targets (`Esp32Chip`, and future S2/S3/C2/C3/C6 backends) with
//! zero runtime dispatch overhead.

use core::ops::RangeInclusive;

use crate::lmac_mmio::WifiMmioBus;

pub mod esp32;
pub mod esp32c2;
pub mod esp32c3;
pub mod esp32c6;
pub mod esp32s2;
pub mod esp32s3;

pub use esp32::Esp32Chip;
pub use esp32c2::Esp32C2Chip;
pub use esp32c3::Esp32C3Chip;
pub use esp32c6::Esp32C6Chip;
pub use esp32s2::Esp32S2Chip;
pub use esp32s3::Esp32S3Chip;

// Enforce mutually exclusive chip features on bare-metal (`target_os = "none"`)
// while allowing `--all-features` host test builds to compile all 6 backends.
#[cfg(all(
    target_os = "none",
    any(
        all(
            feature = "esp32",
            any(
                feature = "esp32s2",
                feature = "esp32s3",
                feature = "esp32c2",
                feature = "esp32c3",
                feature = "esp32c6"
            )
        ),
        all(
            feature = "esp32s2",
            any(
                feature = "esp32s3",
                feature = "esp32c2",
                feature = "esp32c3",
                feature = "esp32c6"
            )
        ),
        all(
            feature = "esp32s3",
            any(feature = "esp32c2", feature = "esp32c3", feature = "esp32c6")
        ),
        all(feature = "esp32c2", any(feature = "esp32c3", feature = "esp32c6")),
        all(feature = "esp32c3", feature = "esp32c6"),
    )
))]
compile_error!("Select at most one silicon chip feature (`esp32`, `esp32s2`, `esp32s3`, `esp32c2`, `esp32c3`, `esp32c6`) when building for target_os = \"none\".");

#[cfg(all(
    target_os = "none",
    not(any(
        feature = "esp32",
        feature = "esp32s2",
        feature = "esp32s3",
        feature = "esp32c2",
        feature = "esp32c3",
        feature = "esp32c6",
    ))
))]
compile_error!("Enable one silicon chip feature (`esp32`, `esp32s2`, `esp32s3`, `esp32c2`, `esp32c3`, `esp32c6`) when building for target_os = \"none\".");

/// Issues an architecture-appropriate RISC-V `fence iorw, iorw` + atomic barrier.
#[inline]
pub(crate) fn riscv_memory_fence() {
    #[cfg(target_arch = "riscv32")]
    {
        // JUSTIFICATION: RISC-V I/O and DMA ordering requires `fence iorw, iorw`.
        // SAFETY: `fence` only orders memory/MMIO operations and has no operands.
        unsafe {
            core::arch::asm!("fence iorw, iorw", options(nostack, preserves_flags));
        }
    }
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
}

/// Reads a monotonic microsecond timestamp from RISC-V `SYSTIMER` or `mcycle`.
#[inline]
pub(crate) fn riscv_read_cycle_us(
    #[cfg_attr(not(target_arch = "riscv32"), allow(unused_variables))] systimer_lo_reg: u32,
    #[cfg_attr(not(target_arch = "riscv32"), allow(unused_variables))] ticks_per_us: u32,
) -> u64 {
    #[cfg(target_arch = "riscv32")]
    {
        // JUSTIFICATION: Reading `SYSTIMER` unit0 value provides monotonic ticks at 16 MHz.
        // SAFETY: `systimer_lo_reg` is a 4-byte aligned read-only SYSTIMER MMIO register.
        let lo = unsafe { core::ptr::read_volatile(systimer_lo_reg as *const u32) };
        let mcycle_lo: u32;
        // JUSTIFICATION: Reading `mcycle` CSR is non-privileged/M-mode cycle counter.
        // SAFETY: `csrr` reads `mcycle` without side effects.
        unsafe {
            core::arch::asm!("csrr {0}, mcycle", out(reg) mcycle_lo, options(nomem, nostack, preserves_flags));
        }
        let ticks = if lo != 0 { lo } else { mcycle_lo };
        u64::from(ticks) / u64::from(ticks_per_us.max(1))
    }
    #[cfg(not(target_arch = "riscv32"))]
    {
        0
    }
}

/// Validates 4-byte alignment and membership in a chip's MAC/TSF/clock MMIO windows.
#[inline]
pub(crate) const fn is_valid_chip_mmio_addr(
    addr: u32,
    mac_start: u32,
    mac_end: u32,
    tsf_start: u32,
    tsf_end: u32,
    clk_start: u32,
    clk_end: u32,
) -> bool {
    (addr & 0x3) == 0
        && ((addr >= mac_start && addr <= mac_end)
            || (addr >= tsf_start && addr <= tsf_end)
            || (addr >= clk_start && addr <= clk_end))
}

/// Returns `true` if `addr` is a valid readable MMIO register on any supported silicon target.
#[inline]
pub(crate) fn is_valid_any_chip_mmio_read_addr(addr: u32) -> bool {
    Esp32Chip::is_valid_mmio_read_addr(addr)
        || Esp32S2Chip::is_valid_mmio_read_addr(addr)
        || Esp32S3Chip::is_valid_mmio_read_addr(addr)
        || Esp32C2Chip::is_valid_mmio_read_addr(addr)
        || Esp32C3Chip::is_valid_mmio_read_addr(addr)
        || Esp32C6Chip::is_valid_mmio_read_addr(addr)
}

/// Returns `true` if `addr` is a valid writable MMIO register on any supported silicon target.
#[inline]
pub(crate) fn is_valid_any_chip_mmio_write_addr(addr: u32) -> bool {
    Esp32Chip::is_valid_mmio_write_addr(addr)
        || Esp32S2Chip::is_valid_mmio_write_addr(addr)
        || Esp32S3Chip::is_valid_mmio_write_addr(addr)
        || Esp32C2Chip::is_valid_mmio_write_addr(addr)
        || Esp32C3Chip::is_valid_mmio_write_addr(addr)
        || Esp32C6Chip::is_valid_mmio_write_addr(addr)
}

mod private {
    pub trait Sealed {}
}

/// Register address table for a silicon target's Wi-Fi LMAC and PTA blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChipRegOffsets {
    /// Base address of BSSID filter address low registers (slots 0..=2).
    pub bssid_filter_base_low: u32,
    /// Base address of BSSID filter address high registers (slots 0..=2).
    pub bssid_filter_base_high: u32,
    /// Base address of BSSID filter mask low registers (slots 0..=2).
    pub bssid_mask_base_low: u32,
    /// Base address of BSSID filter mask high / control registers (slots 0..=2).
    pub bssid_mask_base_high_ctrl: u32,
    /// Stride between successive BSSID filter entries.
    pub bssid_filter_stride: u32,

    /// Base address of STA MAC filter address low registers (slots 0..=2).
    pub sta_mac_base_low: u32,
    /// Base address of STA MAC filter address high registers (slots 0..=2).
    pub sta_mac_base_high: u32,
    /// Base address of STA MAC filter mask low registers (slots 0..=2).
    pub sta_mac_mask_base_low: u32,
    /// Base address of STA MAC filter mask high / control registers (slots 0..=2).
    pub sta_mac_mask_base_high_ctrl: u32,
    /// Stride between successive STA MAC filter entries.
    pub sta_mac_stride: u32,

    /// RX DMA control register.
    pub rx_ctrl: u32,
    /// RX DMA base descriptor address register.
    pub rx_base_dscr: u32,
    /// RX DMA next descriptor address register.
    pub rx_next_dscr: u32,
    /// RX DMA last descriptor address register.
    pub rx_last_dscr: u32,
    /// Base address of RX policy registers (slots 0..=3).
    pub rx_policy_base: u32,
    /// Sniffer mode hardware control register.
    pub rx_sniffer_ctrl: u32,

    /// RX BlockAck scoreboard control register base (`base - slot * stride`).
    pub rx_ba_ctrl_base: u32,
    /// RX BlockAck TA upper 16 bits + VIF register base.
    pub rx_ba_ta_hi_vif_base: u32,
    /// RX BlockAck TA lower 32 bits register base.
    pub rx_ba_ta_lo_base: u32,
    /// RX BlockAck window size + SSN register base.
    pub rx_ba_win_ssn_base: u32,
    /// RX BlockAck scoreboard bitmap low word register base.
    pub rx_ba_bitmap_lo_base: u32,
    /// RX BlockAck scoreboard bitmap high word register base.
    pub rx_ba_bitmap_hi_base: u32,
    /// Stride between RX BlockAck scoreboard slots.
    pub rx_ba_slot_stride: u32,

    /// TX PLCP0 / trigger registers for hardware slots `0..=4`.
    pub tx_plcp0_trig_slots: [u32; 5],
    /// TX timeout / EDCA parameter registers for hardware slots `0..=4`.
    pub tx_timeout_edca_slots: [u32; 5],
    /// TX PLCP1 registers for hardware slots `0..=4`.
    pub tx_plcp1_slots: [u32; 5],
    /// TX duration registers for hardware slots `0..=4`.
    pub tx_duration_slots: [u32; 5],
    /// TX PMD / completion status registers for hardware slots `0..=4`.
    pub tx_pmd_slots: [u32; 5],
    /// TX PLCP2 / HT-SIG2 register.
    pub tx_plcp2: u32,

    /// Primary Wi-Fi MAC interrupt enable register.
    pub int_enable: u32,
    /// Secondary Wi-Fi MAC interrupt enable register.
    pub int_enable_sec: u32,
    /// Wi-Fi MAC interrupt status register.
    pub int_status: u32,
    /// Wi-Fi MAC interrupt clear (W1C) register.
    pub int_clear: u32,

    /// Hardware microsecond cycle timer register.
    pub mac_timer_us: u32,
    /// TSF control / latch register.
    pub tsf_ctrl: u32,
    /// TSF 64-bit counter low 32 bits register.
    pub tsf_lo: u32,
    /// TSF 64-bit counter high 32 bits register.
    pub tsf_hi: u32,

    /// Hardware PTA Wi-Fi coexistence control register.
    pub coex_wifi_ctrl: u32,
    /// Hardware PTA Wi-Fi coexistence status register.
    pub coex_wifi_status: u32,
    /// Hardware PTA priority / slot timing register.
    pub coex_pta_prio: u32,
    /// Hardware PTA BT/BLE coexistence register.
    pub coex_bt_pta: u32,

    /// Start address of hardware crypto bypass control registers.
    pub hw_crypto_disable_start: u32,
    /// End address of hardware crypto bypass control registers.
    pub hw_crypto_disable_end: u32,
}

/// Sealed silicon-specific LMAC hardware abstraction trait.
pub trait ChipLmacHal: private::Sealed + Copy + Send + Sync + 'static {
    /// Human-readable silicon target name.
    const CHIP_NAME: &'static str;
    /// Base MMIO address of the Wi-Fi MAC peripheral.
    const MAC_BASE: u32;
    /// Base MMIO address of the hardware crypto key table.
    const KEY_TABLE_BASE: u32;
    /// Total number of hardware crypto key slots.
    const KEY_SLOT_COUNT: u8;
    /// Byte stride between hardware crypto key slots.
    const KEY_SLOT_STRIDE: u32;
    /// Inclusive internal DRAM address range valid for Wi-Fi DMA descriptors/buffers.
    const DMA_DRAM_RANGE: RangeInclusive<usize>;
    /// Complete register offset table for RX, TX slots 0..4, BSSID, STA_MAC, BA, TSF, and PTA.
    const REG_MAP: ChipRegOffsets;

    /// Enables Wi-Fi peripheral clocks and pulses the Wi-Fi MAC core reset.
    fn enable_wifi_clocks_and_reset<B: WifiMmioBus>(bus: &mut B);

    /// Reads a monotonic microsecond timestamp from the silicon cycle/timer source.
    fn read_cycle_us() -> u64;

    /// Issues an architecture-appropriate memory barrier for DMA and MMIO ordering.
    fn memory_fence();

    /// Returns `true` if `addr` is a 4-byte aligned readable MMIO register for this chip.
    fn is_valid_mmio_read_addr(addr: u32) -> bool;

    /// Returns `true` if `addr` is a 4-byte aligned writable MMIO register for this chip.
    fn is_valid_mmio_write_addr(addr: u32) -> bool;

    /// Returns `true` if `addr` is 4-byte aligned and inside [`Self::DMA_DRAM_RANGE`].
    #[inline]
    fn is_valid_dma_addr(addr: u32) -> bool {
        (addr & 0x3) == 0 && Self::DMA_DRAM_RANGE.contains(&(addr as usize))
    }
}
