//! Lock-free Wi-Fi MAC interrupt notification and async [`Waker`] bridge.
//!
//! Provides an ISR-safe, `#![no_std]` notification primitive ([`WifiIrqNotify`])
//! that records RX, TX, and scan completion events from hardware interrupts and
//! wakes a registered `core::task::Waker` without taking a mutex or critical
//! section.

use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::ptr::NonNull;
use core::sync::atomic::Ordering;
#[cfg(target_has_atomic = "32")]
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU8};
use core::task::Waker;
#[cfg(not(target_has_atomic = "32"))]
use portable_atomic::{AtomicBool, AtomicU32, AtomicU8};

use crate::dma_ring::RxPop;
use crate::dma_ring::WifiRxRing;
use crate::lmac_mmio::VifId;
use crate::lmac_mmio::WifiMmioBus;
use crate::regs;
use crate::smoltcp_phy::ExternalRxSpillQueue;

/// Interrupt status bit indicating scan completion (`1 << 12`).
pub const INT_SCAN_DONE: u32 = 1 << 12;

/// Waker slot state: no waker stored.
const WAKER_IDLE: u8 = 0;
/// Waker slot state: exclusive access held by a writer or waker consumer.
const WAKER_WRITING: u8 = 1;
/// Waker slot state: valid [`Waker`] is stored and ready to be woken.
const WAKER_READY: u8 = 2;

/// Global Wi-Fi MAC IRQ notification state shared between [`on_wifi_mac_isr`]
/// and async / polling network drivers.
pub static WIFI_IRQ_NOTIFY: WifiIrqNotify = WifiIrqNotify::new();

/// Lock-free 3-state (`IDLE` / `WRITING` / `READY`) atomic [`Waker`] slot.
///
/// [`Self::wake`] never spins if the slot is `WAKER_IDLE` or `WAKER_WRITING`,
/// making it safe to invoke directly from an interrupt handler.
pub struct AtomicWakerSlot {
    state: AtomicU8,
    slot: UnsafeCell<MaybeUninit<Waker>>,
}

// JUSTIFICATION: `state` is atomic and `slot` is accessed exclusively by the
// caller that atomically transitions `state` to `WAKER_WRITING`; `Waker` is
// `Send + Sync`.
// SAFETY: Exclusive access to `slot` is enforced by the `state` atomic state
// machine (`WAKER_IDLE` <-> `WAKER_WRITING` <-> `WAKER_READY`).
unsafe impl Sync for AtomicWakerSlot {}

impl AtomicWakerSlot {
    /// Creates an empty [`AtomicWakerSlot`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: AtomicU8::new(WAKER_IDLE),
            slot: UnsafeCell::new(MaybeUninit::uninit()),
        }
    }

    /// Registers `waker` to be notified on the next [`Self::wake`] call.
    ///
    /// Replaces any previously registered waker if it differs according to
    /// [`Waker::will_wake`].
    pub fn register(&self, waker: &Waker) {
        loop {
            match self.state.compare_exchange_weak(
                WAKER_IDLE,
                WAKER_WRITING,
                Ordering::Acquire,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    // JUSTIFICATION: State transitioned `IDLE -> WRITING`,
                    // granting exclusive write access to `slot`.
                    // SAFETY: No other reader or writer can access `slot`
                    // while `state == WAKER_WRITING`.
                    unsafe {
                        (*self.slot.get()).write(waker.clone());
                    }
                    self.state.store(WAKER_READY, Ordering::Release);
                    return;
                }
                Err(WAKER_READY) => {
                    if self
                        .state
                        .compare_exchange_weak(
                            WAKER_READY,
                            WAKER_WRITING,
                            Ordering::Acquire,
                            Ordering::Relaxed,
                        )
                        .is_ok()
                    {
                        // JUSTIFICATION: State transitioned `READY -> WRITING`,
                        // so `slot` holds an initialized `Waker` owned
                        // exclusively by this caller.
                        // SAFETY: `slot` was initialized before entering
                        // `WAKER_READY`, and `WAKER_WRITING` prevents aliasing.
                        let old = unsafe { (*self.slot.get()).assume_init_read() };
                        if old.will_wake(waker) {
                            // JUSTIFICATION: Re-store existing `Waker` without
                            // cloning when `will_wake` reports equivalence.
                            // SAFETY: `state == WAKER_WRITING` gives exclusive
                            // access to `slot`.
                            unsafe {
                                (*self.slot.get()).write(old);
                            }
                        } else {
                            drop(old);
                            // JUSTIFICATION: Replace stale `Waker` with the
                            // newly registered one under `WAKER_WRITING`.
                            // SAFETY: `state == WAKER_WRITING` gives exclusive
                            // access to `slot`.
                            unsafe {
                                (*self.slot.get()).write(waker.clone());
                            }
                        }
                        self.state.store(WAKER_READY, Ordering::Release);
                        return;
                    }
                }
                Err(_) => {
                    core::hint::spin_loop();
                }
            }
        }
    }

    /// Wakes the registered [`Waker`], if one is currently stored.
    ///
    /// Never spins if the slot is `WAKER_IDLE` or `WAKER_WRITING`, making this
    /// safe to call directly from an interrupt handler.
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    pub fn wake(&self) {
        if self
            .state
            .compare_exchange(
                WAKER_READY,
                WAKER_WRITING,
                Ordering::Acquire,
                Ordering::Relaxed,
            )
            .is_ok()
        {
            // JUSTIFICATION: State transitioned `READY -> WRITING`, so `slot`
            // holds an initialized `Waker` and we hold exclusive ownership to
            // move it out before returning to `WAKER_IDLE`.
            // SAFETY: `slot` was initialized before `WAKER_READY` was
            // published, and `WAKER_WRITING` prevents concurrent access.
            let waker = unsafe { (*self.slot.get()).assume_init_read() };
            self.state.store(WAKER_IDLE, Ordering::Release);
            waker.wake();
        }
    }

    /// Drops any stored [`Waker`] without waking it.
    pub fn reset(&self) {
        if self
            .state
            .compare_exchange(
                WAKER_READY,
                WAKER_WRITING,
                Ordering::Acquire,
                Ordering::Relaxed,
            )
            .is_ok()
        {
            // JUSTIFICATION: State transitioned `READY -> WRITING`, granting
            // exclusive ownership to drop the stored `Waker`.
            // SAFETY: `slot` was initialized before `WAKER_READY`.
            let old = unsafe { (*self.slot.get()).assume_init_read() };
            self.state.store(WAKER_IDLE, Ordering::Release);
            drop(old);
        }
    }
}

impl Default for AtomicWakerSlot {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for AtomicWakerSlot {
    fn drop(&mut self) {
        if *self.state.get_mut() == WAKER_READY {
            // JUSTIFICATION: `&mut self` guarantees exclusive access and
            // `state == WAKER_READY` guarantees `slot` is initialized.
            // SAFETY: Dropping the initialized `Waker` once on struct drop.
            unsafe {
                self.slot.get_mut().assume_init_drop();
            }
            *self.state.get_mut() = WAKER_IDLE;
        }
    }
}

/// Per-VIF async waker slots for RX frame arrival, TX buffer availability,
/// and link state transitions.
pub struct VifWakers {
    /// Waker notified when an RX Ethernet frame is ready for this VIF.
    pub rx_waker: AtomicWakerSlot,
    /// Waker notified when TX capacity becomes available for this VIF.
    pub tx_waker: AtomicWakerSlot,
    /// Waker notified when this VIF's link state changes.
    pub link_waker: AtomicWakerSlot,
}

impl VifWakers {
    /// Creates a new [`VifWakers`] with all three slots empty.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            rx_waker: AtomicWakerSlot::new(),
            tx_waker: AtomicWakerSlot::new(),
            link_waker: AtomicWakerSlot::new(),
        }
    }

    /// Clears all three waker slots without waking them.
    pub fn reset(&self) {
        self.rx_waker.reset();
        self.tx_waker.reset();
        self.link_waker.reset();
    }
}

impl Default for VifWakers {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

/// Lock-free ISR-to-task notification state for Wi-Fi MAC interrupts.
///
/// Uses atomic flags and counters for event signaling alongside 3-state
/// (`IDLE` / `WRITING` / `READY`) lock-free [`Waker`] slots so [`Self::wake`]
/// never spins or deadlocks when invoked from an interrupt handler.
pub struct WifiIrqNotify {
    rx_pending: AtomicBool,
    tx_done: AtomicBool,
    scan_done: AtomicBool,
    rx_count: AtomicU32,
    tx_count: AtomicU32,
    waker: AtomicWakerSlot,
    vifs: [VifWakers; 2],
}

impl WifiIrqNotify {
    /// Creates a new [`WifiIrqNotify`] with all flags cleared and no wakers.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            rx_pending: AtomicBool::new(false),
            tx_done: AtomicBool::new(false),
            scan_done: AtomicBool::new(false),
            rx_count: AtomicU32::new(0),
            tx_count: AtomicU32::new(0),
            waker: AtomicWakerSlot::new(),
            vifs: [VifWakers::new(), VifWakers::new()],
        }
    }

    /// Returns the per-VIF waker slots for `vif`.
    #[inline]
    #[must_use]
    pub const fn vif_wakers(&self, vif: VifId) -> &VifWakers {
        &self.vifs[vif as usize]
    }

    /// Registers `waker` on the global slot to be notified on the next [`Self::wake`] call.
    pub fn register_waker(&self, waker: &Waker) {
        self.waker.register(waker);
    }

    /// Wakes the global registered [`Waker`], if one is currently stored.
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    pub fn wake(&self) {
        self.waker.wake();
    }

    /// Registers `waker` for RX readiness notifications on `vif`.
    #[inline]
    pub fn register_vif_rx_waker(&self, vif: VifId, waker: &Waker) {
        self.vif_wakers(vif).rx_waker.register(waker);
    }

    /// Registers `waker` for TX readiness notifications on `vif`.
    #[inline]
    pub fn register_vif_tx_waker(&self, vif: VifId, waker: &Waker) {
        self.vif_wakers(vif).tx_waker.register(waker);
    }

    /// Registers `waker` for link state change notifications on `vif`.
    #[inline]
    pub fn register_vif_link_waker(&self, vif: VifId, waker: &Waker) {
        self.vif_wakers(vif).link_waker.register(waker);
    }

    /// Wakes the RX waker for `vif`, if one is registered.
    #[inline]
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    pub fn wake_vif_rx(&self, vif: VifId) {
        self.vif_wakers(vif).rx_waker.wake();
    }

    /// Wakes the TX waker for `vif`, if one is registered.
    #[inline]
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    pub fn wake_vif_tx(&self, vif: VifId) {
        self.vif_wakers(vif).tx_waker.wake();
    }

    /// Wakes the link waker for `vif`, if one is registered.
    #[inline]
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    pub fn wake_vif_link(&self, vif: VifId) {
        self.vif_wakers(vif).link_waker.wake();
    }

    /// Records MAC interrupt events from `irq_bits` and wakes any registered
    /// [`Waker`]s.
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    pub fn record_isr(&self, irq_bits: u32) {
        if (irq_bits & regs::INT_RX_MASK) != 0 {
            self.rx_pending.store(true, Ordering::Release);
            self.rx_count.fetch_add(1, Ordering::Relaxed);
            self.vifs[0].rx_waker.wake();
            self.vifs[1].rx_waker.wake();
        }
        if (irq_bits & (regs::INT_TX_DONE | regs::INT_TX_COLL | regs::INT_TX_TIMEOUT)) != 0 {
            self.tx_done.store(true, Ordering::Release);
            self.tx_count.fetch_add(1, Ordering::Relaxed);
            self.vifs[0].tx_waker.wake();
            self.vifs[1].tx_waker.wake();
        }
        if (irq_bits & INT_SCAN_DONE) != 0 {
            self.scan_done.store(true, Ordering::Release);
        }
        if irq_bits != 0 {
            self.wake();
        }
    }

    /// Returns `true` if an RX interrupt is pending without clearing it.
    #[inline]
    #[must_use]
    pub fn is_rx_pending(&self) -> bool {
        self.rx_pending.load(Ordering::Acquire)
    }

    /// Returns `true` if a TX completion interrupt is pending without clearing it.
    #[inline]
    #[must_use]
    pub fn is_tx_done(&self) -> bool {
        self.tx_done.load(Ordering::Acquire)
    }

    /// Returns `true` if a scan completion interrupt is pending without clearing it.
    #[inline]
    #[must_use]
    pub fn is_scan_done(&self) -> bool {
        self.scan_done.load(Ordering::Acquire)
    }

    /// Atomically reads and clears the `rx_pending` flag.
    #[inline]
    pub fn take_rx_pending(&self) -> bool {
        self.rx_pending.swap(false, Ordering::AcqRel)
    }

    /// Atomically reads and clears the `tx_done` flag.
    #[inline]
    pub fn take_tx_done(&self) -> bool {
        self.tx_done.swap(false, Ordering::AcqRel)
    }

    /// Atomically reads and clears the `scan_done` flag.
    #[inline]
    pub fn take_scan_done(&self) -> bool {
        self.scan_done.swap(false, Ordering::AcqRel)
    }

    /// Returns the cumulative number of RX interrupt events recorded.
    #[inline]
    #[must_use]
    pub fn rx_count(&self) -> u32 {
        self.rx_count.load(Ordering::Relaxed)
    }

    /// Returns the cumulative number of TX interrupt events recorded.
    #[inline]
    #[must_use]
    pub fn tx_count(&self) -> u32 {
        self.tx_count.load(Ordering::Relaxed)
    }

    /// Clears all pending flags, resets counters, and drops any stored wakers.
    pub fn reset(&self) {
        self.rx_pending.store(false, Ordering::Release);
        self.tx_done.store(false, Ordering::Release);
        self.scan_done.store(false, Ordering::Release);
        self.rx_count.store(0, Ordering::Release);
        self.tx_count.store(0, Ordering::Release);
        self.waker.reset();
        self.vifs[0].reset();
        self.vifs[1].reset();
    }
}

impl Default for WifiIrqNotify {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

/// Top-level Wi-Fi MAC interrupt service routine handler.
///
/// Records RX, TX, and scan completion events into [`WIFI_IRQ_NOTIFY`] and
/// wakes any registered async [`Waker`]. Placed in `.iram1.text` on Xtensa so
/// it remains executable while SPI flash cache is disabled.
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
pub fn on_wifi_mac_isr(irq_bits: u32) {
    WIFI_IRQ_NOTIFY.record_isr(irq_bits);
}

/// Maximum number of RX descriptors drained per [`wifi_mac_hard_isr`] invocation.
const ISR_MAX_RX_DRAIN: usize = 16;

/// Maximum poll iterations waiting for `RX_CTRL_BIT_RELOAD` inside [`wifi_mac_hard_isr`].
const ISR_MAX_RX_RELOAD_POLLS: u32 = 10_000;

/// Maximum Ethernet-II frame size staged by [`wifi_mac_hard_isr`] when
/// decapsulating 802.11 Data frames into an attached [`ExternalRxSpillQueue`].
const ISR_ETH_STAGING_MAX: usize = 1536;

/// Context passed to [`wifi_mac_hard_isr`] for IRAM-only RX DMA draining,
/// TX slot completion acknowledgement, and interrupt clearing.
pub struct WifiIsrContext {
    rx_ring: *mut WifiRxRing<8, 1600>,
    rx_spill: Option<NonNull<dyn ExternalRxSpillQueue>>,
    bus: *mut dyn WifiMmioBus,
}

impl WifiIsrContext {
    /// Creates a new [`WifiIsrContext`] bound to `rx_ring`, optional `rx_spill`,
    /// and MMIO `bus`.
    ///
    /// # Safety
    ///
    /// All non-null pointers (`rx_ring`, `rx_spill`, `bus`) must remain valid
    /// and unaliased for the entire lifetime of this [`WifiIsrContext`] and
    /// any [`wifi_mac_hard_isr`] invocations using it.
    #[must_use]
    pub unsafe fn new<'a>(
        rx_ring: *mut WifiRxRing<8, 1600>,
        rx_spill: Option<&'a mut (dyn ExternalRxSpillQueue + 'a)>,
        bus: *mut (dyn WifiMmioBus + 'a),
    ) -> Self {
        let rx_spill = rx_spill.map(|q| {
            let ptr: *mut (dyn ExternalRxSpillQueue + 'a) = q;
            // JUSTIFICATION: `WifiIsrContext` is passed as `*mut WifiIsrContext` to
            // an `extern "C"` ISR and cannot carry a lifetime parameter.
            // SAFETY: Caller guarantees `rx_spill` outlives `WifiIsrContext`.
            let erased: *mut (dyn ExternalRxSpillQueue + 'static) =
                unsafe { core::mem::transmute(ptr) };
            // JUSTIFICATION: `erased` was derived from `&mut dyn ExternalRxSpillQueue`.
            // SAFETY: Mutable reference is guaranteed non-null.
            unsafe { NonNull::new_unchecked(erased) }
        });
        // JUSTIFICATION: Erase lifetime on `bus` trait-object pointer for C ABI context.
        // SAFETY: Caller guarantees `bus` outlives `WifiIsrContext`.
        let erased_bus: *mut (dyn WifiMmioBus + 'static) = unsafe { core::mem::transmute(bus) };
        Self {
            rx_ring,
            rx_spill,
            bus: erased_bus,
        }
    }

    /// Attaches or detaches an [`ExternalRxSpillQueue`] for ISR RX draining.
    ///
    /// # Safety
    ///
    /// If `Some`, `rx_spill` must remain valid for the remaining lifetime of
    /// this [`WifiIsrContext`].
    pub unsafe fn set_rx_spill<'a>(
        &mut self,
        rx_spill: Option<&'a mut (dyn ExternalRxSpillQueue + 'a)>,
    ) {
        self.rx_spill = rx_spill.map(|q| {
            let ptr: *mut (dyn ExternalRxSpillQueue + 'a) = q;
            // JUSTIFICATION: Erase lifetime on `rx_spill` for C ABI context.
            // SAFETY: Caller guarantees `rx_spill` outlives `WifiIsrContext`.
            let erased: *mut (dyn ExternalRxSpillQueue + 'static) =
                unsafe { core::mem::transmute(ptr) };
            // JUSTIFICATION: `erased` was derived from `&mut dyn ExternalRxSpillQueue`.
            // SAFETY: Mutable reference is guaranteed non-null.
            unsafe { NonNull::new_unchecked(erased) }
        });
    }
}

/// Reloads the hardware RX DMA descriptor pointer from IRAM without taking
/// non-IRAM locks.
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
fn reload_rx_dma_iram(bus: &mut dyn WifiMmioBus) {
    let r = bus.read_reg(regs::RX_CTRL_REG);
    bus.write_reg(regs::RX_CTRL_REG, r | regs::RX_CTRL_BIT_RELOAD);
    bus.mem_barrier();
    let mut poll = 0u32;
    while poll < ISR_MAX_RX_RELOAD_POLLS {
        if (bus.read_reg(regs::RX_CTRL_REG) & regs::RX_CTRL_BIT_RELOAD) == 0 {
            break;
        }
        core::hint::spin_loop();
        poll += 1;
    }
}

/// Copies `len` bytes from `src` to `dst` without invoking `memcpy` or panic paths.
#[inline(always)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
unsafe fn copy_bytes_iram(dst: *mut u8, src: *const u8, len: usize) {
    let mut i = 0usize;
    while i < len {
        // SAFETY: Caller guarantees `src[..len]` and `dst[..len]` are valid and non-overlapping.
        unsafe {
            dst.add(i).write(src.add(i).read());
        }
        i += 1;
    }
}

/// Decapsulates an unprotected or hardware-decrypted 802.11 Data MPDU
/// (without FCS) into an Ethernet-II frame inside `out` using only IRAM-safe
/// operations.
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
fn decapsulate_data_mpdu_iram(mpdu_no_fcs: &[u8], out: &mut [u8]) -> Option<usize> {
    if mpdu_no_fcs.len() < 24 + 8 {
        return None;
    }
    let b0 = *mpdu_no_fcs.first()?;
    let b1 = *mpdu_no_fcs.get(1)?;
    let fc = u16::from_le_bytes([b0, b1]);
    // Protocol version 0, Data type (2), Data (0x0) or QoS Data (0x8).
    if (fc & 0x0003) != 0 {
        return None;
    }
    let type_val = (fc >> 2) & 0x03;
    let subtype = (fc >> 4) & 0x0F;
    if type_val != 2 || (subtype != 0x00 && subtype != 0x08) {
        return None;
    }
    // Reject fragmented frames.
    let seq0 = *mpdu_no_fcs.get(22)?;
    if (fc & 0x0400) != 0 || (seq0 & 0x0F) != 0 {
        return None;
    }

    let is_qos = subtype == 0x08;
    let has_htc = is_qos && (fc & 0x8000) != 0;
    let hdr_len = 24 + if is_qos { 2 } else { 0 } + if has_htc { 4 } else { 0 };
    if mpdu_no_fcs.len() < hdr_len + 8 {
        return None;
    }
    if is_qos {
        let qos_ctrl = *mpdu_no_fcs.get(24)?;
        if (qos_ctrl & 0x80) != 0 {
            return None;
        }
    }

    // Determine DA/SA from ToDS/FromDS bits.
    let ds = fc & 0x0300;
    let (da_off, sa_off) = if ds == 0x0200 {
        // FromDS=1, ToDS=0 (AP -> STA): DA=Addr1(4..10), SA=Addr3(16..22)
        (4usize, 16usize)
    } else if ds == 0x0100 {
        // FromDS=0, ToDS=1 (STA -> AP): DA=Addr3(16..22), SA=Addr2(10..16)
        (16usize, 10usize)
    } else {
        return None;
    };

    // Check LLC/SNAP header [AA, AA, 03, 00, 00, 00].
    let snap = mpdu_no_fcs.get(hdr_len..hdr_len + 6)?;
    if snap[0] != 0xAA
        || snap[1] != 0xAA
        || snap[2] != 0x03
        || snap[3] != 0x00
        || snap[4] != 0x00
        || snap[5] != 0x00
    {
        return None;
    }
    let ethertype = mpdu_no_fcs.get(hdr_len + 6..hdr_len + 8)?;
    let payload = mpdu_no_fcs.get(hdr_len + 8..)?;
    let eth_len = 14usize.checked_add(payload.len())?;
    if eth_len > out.len() {
        return None;
    }

    let da = mpdu_no_fcs.get(da_off..da_off + 6)?;
    let sa = mpdu_no_fcs.get(sa_off..sa_off + 6)?;
    let out_ptr = out.as_mut_ptr();
    // JUSTIFICATION: All offsets and lengths were bounds-checked via `.get(...)` and `eth_len <= out.len()`.
    // SAFETY: `out_ptr` is valid for `eth_len` bytes and does not overlap `mpdu_no_fcs`.
    unsafe {
        copy_bytes_iram(out_ptr, da.as_ptr(), 6);
        copy_bytes_iram(out_ptr.add(6), sa.as_ptr(), 6);
        copy_bytes_iram(out_ptr.add(12), ethertype.as_ptr(), 2);
        copy_bytes_iram(out_ptr.add(14), payload.as_ptr(), payload.len());
    }
    Some(eth_len)
}

/// Hardware Wi-Fi MAC interrupt service routine placed in `.iram1.text` on Xtensa.
///
/// Clears handled interrupt bits in `INT_STATUS_REG`/`INT_CLEAR_REG`,
/// acknowledges completed TX slots, drains the 8-slot RX DMA ring into an
/// attached [`ExternalRxSpillQueue`] (reloading `RX_DMA`), and notifies
/// [`WIFI_IRQ_NOTIFY`].
///
/// # Safety
///
/// `ctx` must either be null or point to a valid, exclusively accessible
/// [`WifiIsrContext`] whose internal pointers remain valid for the duration of
/// the ISR call.
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
pub unsafe extern "C" fn wifi_mac_hard_isr(ctx: *mut WifiIsrContext) {
    if ctx.is_null() {
        return;
    }
    // JUSTIFICATION: Caller guarantees `ctx` is non-null and valid for ISR duration.
    // SAFETY: Exclusive ISR access to `WifiIsrContext` checked non-null above.
    let ctx_ref = unsafe { &mut *ctx };
    if ctx_ref.bus.is_null() {
        return;
    }
    // JUSTIFICATION: `ctx_ref.bus` was checked non-null and points to a valid MMIO bus.
    // SAFETY: Caller guarantees `bus` outlives the ISR invocation.
    let bus = unsafe { &mut *ctx_ref.bus };

    let status = bus.read_reg(regs::INT_STATUS_REG);
    let handled = status & regs::INT_HANDLED_MASK;
    if handled != 0 {
        bus.write_reg(regs::INT_CLEAR_REG, handled);
        bus.mem_barrier();
        let _ = bus.read_reg(regs::INT_STATUS_REG);
    }

    if (status & (regs::INT_TX_DONE | regs::INT_TX_COLL | regs::INT_TX_TIMEOUT)) != 0 {
        let tx_done = bus.read_reg(regs::TX_DONE_STATUS_REG);
        if tx_done != 0 {
            bus.write_reg(regs::TX_DONE_CLEAR_REG, tx_done);
            bus.mem_barrier();
        }
    }

    if let Some(mut spill_ptr) = ctx_ref.rx_spill {
        if !ctx_ref.rx_ring.is_null() {
            // JUSTIFICATION: `rx_ring` is non-null and exclusively accessed by ISR.
            // SAFETY: Caller guarantees `rx_ring` is valid for the ISR duration.
            let rx_ring = unsafe { &mut *ctx_ref.rx_ring };
            // JUSTIFICATION: `spill_ptr` came from `NonNull::from` on `&mut dyn ExternalRxSpillQueue`.
            // SAFETY: Caller guarantees the spill queue outlives the ISR invocation.
            let spill = unsafe { spill_ptr.as_mut() };
            let mut eth_buf_uninit = MaybeUninit::<[u8; ISR_ETH_STAGING_MAX]>::uninit();
            let mut drained = 0usize;
            let mut recycled = 0usize;

            while drained < ISR_MAX_RX_DRAIN {
                let is_frame = match rx_ring.pop_received() {
                    RxPop::Empty => break,
                    RxPop::Malformed => false,
                    RxPop::Frame(ctrl, mpdu) => {
                        let sig_len = usize::from(ctrl.sig_len);
                        let is_hw_decap =
                            ctrl.rx_state == 0 && mpdu.get(1).is_some_and(|b| (b & 0x40) != 0);
                        let payload_no_fcs_len = if is_hw_decap {
                            sig_len.saturating_sub(12)
                        } else {
                            sig_len.saturating_sub(4)
                        };
                        if let Some(mpdu_no_fcs) = mpdu.get(..payload_no_fcs_len) {
                            // JUSTIFICATION: `decapsulate_data_mpdu_iram` writes `0..eth_len`
                            // before we read `eth_buf[..eth_len]`.
                            // SAFETY: `eth_buf_uninit` is stack-allocated with `ISR_ETH_STAGING_MAX` bytes.
                            let eth_buf = unsafe {
                                core::slice::from_raw_parts_mut(
                                    eth_buf_uninit.as_mut_ptr().cast::<u8>(),
                                    ISR_ETH_STAGING_MAX,
                                )
                            };
                            if let Some(eth_len) = decapsulate_data_mpdu_iram(mpdu_no_fcs, eth_buf)
                            {
                                if let Some(eth_slice) = eth_buf.get(..eth_len) {
                                    let _ = spill.push(eth_slice);
                                }
                            }
                        }
                        true
                    }
                };
                drained += 1;
                if rx_ring.recycle_current_scrub(is_frame).is_ok() {
                    recycled += 1;
                }
            }

            if recycled > 0 {
                reload_rx_dma_iram(bus);
            }
        }
    }

    WIFI_IRQ_NOTIFY.record_isr(status);
}

#[cfg(test)]
mod tests {
    use core::sync::atomic::AtomicUsize;
    use core::sync::atomic::Ordering;
    use core::task::RawWaker;
    use core::task::RawWakerVTable;
    use core::task::Waker;

    use super::*;

    unsafe fn raw_clone(ptr: *const ()) -> RawWaker {
        RawWaker::new(ptr, &TEST_VTABLE)
    }

    unsafe fn raw_wake(ptr: *const ()) {
        // JUSTIFICATION: Test waker increments a caller-owned `AtomicUsize`.
        // SAFETY: `ptr` points to a live `AtomicUsize` for the test's lifetime.
        let counter = unsafe { &*ptr.cast::<AtomicUsize>() };
        counter.fetch_add(1, Ordering::SeqCst);
    }

    unsafe fn raw_wake_by_ref(ptr: *const ()) {
        // JUSTIFICATION: Test waker increments a caller-owned `AtomicUsize`.
        // SAFETY: `ptr` points to a live `AtomicUsize` for the test's lifetime.
        let counter = unsafe { &*ptr.cast::<AtomicUsize>() };
        counter.fetch_add(1, Ordering::SeqCst);
    }

    unsafe fn raw_drop(_ptr: *const ()) {}

    static TEST_VTABLE: RawWakerVTable =
        RawWakerVTable::new(raw_clone, raw_wake, raw_wake_by_ref, raw_drop);

    fn make_test_waker(counter: &AtomicUsize) -> Waker {
        let raw = RawWaker::new(core::ptr::from_ref(counter).cast::<()>(), &TEST_VTABLE);
        // JUSTIFICATION: `TEST_VTABLE` upholds all `RawWakerVTable` invariants.
        // SAFETY: `counter` outlives all `Waker` clones created in the test.
        unsafe { Waker::from_raw(raw) }
    }

    #[test]
    fn test_wifi_irq_notify_waker_and_flags() {
        let notify = WifiIrqNotify::new();
        let wakes = AtomicUsize::new(0);
        let waker = make_test_waker(&wakes);

        // Waking without a registered waker is a safe no-op.
        notify.wake();
        assert_eq!(wakes.load(Ordering::SeqCst), 0);

        notify.register_waker(&waker);
        // Re-registering an equivalent waker keeps it ready.
        notify.register_waker(&waker);

        notify.record_isr(regs::INT_RX_MASK);
        assert!(notify.is_rx_pending());
        assert!(!notify.is_tx_done());
        assert!(!notify.is_scan_done());
        assert_eq!(notify.rx_count(), 1);
        assert_eq!(notify.tx_count(), 0);
        assert_eq!(wakes.load(Ordering::SeqCst), 1);

        // Second wake without re-registering is a no-op since waker was consumed.
        notify.record_isr(regs::INT_TX_DONE);
        assert!(notify.is_tx_done());
        assert_eq!(notify.tx_count(), 1);
        assert_eq!(wakes.load(Ordering::SeqCst), 1);

        assert!(notify.take_rx_pending());
        assert!(!notify.is_rx_pending());
        assert!(notify.take_tx_done());
        assert!(!notify.is_tx_done());
    }

    #[test]
    fn test_on_wifi_mac_isr_updates_counters_and_wakes() {
        WIFI_IRQ_NOTIFY.reset();
        let wakes = AtomicUsize::new(0);
        let waker = make_test_waker(&wakes);
        WIFI_IRQ_NOTIFY.register_waker(&waker);

        on_wifi_mac_isr(regs::INT_RX_MASK | regs::INT_TX_DONE | INT_SCAN_DONE);

        assert_eq!(wakes.load(Ordering::SeqCst), 1);
        assert_eq!(WIFI_IRQ_NOTIFY.rx_count(), 1);
        assert_eq!(WIFI_IRQ_NOTIFY.tx_count(), 1);
        assert!(WIFI_IRQ_NOTIFY.take_rx_pending());
        assert!(WIFI_IRQ_NOTIFY.take_tx_done());
        assert!(WIFI_IRQ_NOTIFY.take_scan_done());

        WIFI_IRQ_NOTIFY.reset();
    }

    #[test]
    fn test_per_vif_waker_slots_are_independent() {
        let notify = WifiIrqNotify::new();
        let sta_rx = AtomicUsize::new(0);
        let sta_tx = AtomicUsize::new(0);
        let sta_link = AtomicUsize::new(0);
        let ap_rx = AtomicUsize::new(0);

        let w_sta_rx = make_test_waker(&sta_rx);
        let w_sta_tx = make_test_waker(&sta_tx);
        let w_sta_link = make_test_waker(&sta_link);
        let w_ap_rx = make_test_waker(&ap_rx);

        notify.register_vif_rx_waker(VifId::Sta, &w_sta_rx);
        notify.register_vif_tx_waker(VifId::Sta, &w_sta_tx);
        notify.register_vif_link_waker(VifId::Sta, &w_sta_link);
        notify.register_vif_rx_waker(VifId::Ap, &w_ap_rx);

        notify.wake_vif_rx(VifId::Sta);
        assert_eq!(sta_rx.load(Ordering::SeqCst), 1);
        assert_eq!(sta_tx.load(Ordering::SeqCst), 0);
        assert_eq!(sta_link.load(Ordering::SeqCst), 0);
        assert_eq!(ap_rx.load(Ordering::SeqCst), 0);

        notify.wake_vif_tx(VifId::Sta);
        notify.wake_vif_link(VifId::Sta);
        assert_eq!(sta_tx.load(Ordering::SeqCst), 1);
        assert_eq!(sta_link.load(Ordering::SeqCst), 1);
        assert_eq!(ap_rx.load(Ordering::SeqCst), 0);

        notify.wake_vif_rx(VifId::Ap);
        assert_eq!(ap_rx.load(Ordering::SeqCst), 1);
    }
}
