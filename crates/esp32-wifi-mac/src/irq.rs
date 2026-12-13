//! Lock-free Wi-Fi MAC interrupt notification and async [`Waker`] bridge.
//!
//! Provides an ISR-safe, `#![no_std]` notification primitive ([`WifiIrqNotify`])
//! that records RX, TX, and scan completion events from hardware interrupts and
//! wakes a registered `core::task::Waker` without taking a mutex or critical
//! section.

use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::sync::atomic::AtomicBool;
use core::sync::atomic::AtomicU32;
use core::sync::atomic::AtomicU8;
use core::sync::atomic::Ordering;
use core::task::Waker;

use crate::lmac_mmio::VifId;
use crate::regs;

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
