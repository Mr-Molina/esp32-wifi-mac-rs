//! Runtime Bluetooth / BLE coexistence Packet Traffic Arbitration (PTA) scheduler.
//!
//! Provides a pure-Rust time-slicing arbiter (`GAP-16`) and hardware PTA MMIO
//! driver (register sequence verified from `libcoexist.a::coexist_hw.o`) that
//! coordinates shared 2.4 GHz RF access between Wi-Fi and Bluetooth/BLE based
//! on [`CoexPreference`] and [`CoexState`].

use crate::lmac_mmio::WifiMmioBus;
use crate::regs::{
    COEX_BT_PTA_BALANCED_BIAS, COEX_BT_PTA_LOW_MASK, COEX_BT_PTA_REG, COEX_BT_PTA_WIFI_BIAS,
    COEX_PTA_PRIO_MASK, COEX_PTA_PRIO_REG, COEX_PTA_SLOT_MASK, COEX_PTA_SLOT_REG,
    COEX_PTA_SLOT_WIFI_FORCE,
};

/// Superframe period in microseconds for PTA time-slicing (20 ms).
pub const PTA_PERIOD_US: u64 = 20_000;

/// Wi-Fi window duration in microseconds when [`CoexPreference::Wifi`] is active (80%).
const WIFI_WINDOW_WIFI_PREF_US: u64 = 16_000;

/// Wi-Fi window duration in microseconds when [`CoexPreference::Balance`] is active (50%).
const WIFI_WINDOW_BALANCE_PREF_US: u64 = 10_000;

/// Wi-Fi window duration in microseconds when [`CoexPreference::Bt`] is active (20%).
const WIFI_WINDOW_BT_PREF_US: u64 = 4_000;

/// Radio priority preference for the coexistence PTA arbiter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CoexPreference {
    /// Favor Wi-Fi traffic (80% Wi-Fi / 20% BT time-slice).
    Wifi,
    /// Favor Bluetooth / BLE traffic (20% Wi-Fi / 80% BT time-slice).
    Bt,
    /// Balanced sharing between Wi-Fi and Bluetooth (50% Wi-Fi / 50% BT time-slice).
    #[default]
    Balance,
}

/// Current owner of the shared 2.4 GHz RF chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CoexOwner {
    /// Neither radio currently holds an active grant.
    #[default]
    None,
    /// Wi-Fi currently holds the RF grant.
    Wifi,
    /// Bluetooth / BLE currently holds the RF grant.
    Bt,
}

/// Wi-Fi / BT coexistence lifecycle state driving hardware PTA priority and slot MMIO.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CoexState {
    /// Radio idle / disconnected.
    #[default]
    Idle,
    /// Active or passive channel scanning (Wi-Fi priority).
    Scan,
    /// Association / authentication / 4-way handshake (Wi-Fi priority).
    Connect,
    /// Associated but idle (balanced Wi-Fi / BT sharing).
    ConnectedIdle,
    /// DHCP / IP acquisition phase (Wi-Fi priority).
    Dhcp,
    /// Active Wi-Fi data transfer phase (Wi-Fi-biased PTA).
    Data,
    /// Balanced coexistence with active BT A2DP / BLE traffic.
    A2dpBalance,
}

/// Serializes coexistence PTA MMIO read-modify-write sequences under `COEX_LOCK`.
#[inline]
fn with_coex_lock<R>(f: impl FnOnce() -> R) -> R {
    crate::phy_bridge::with_mmio_rmw_lock(f)
}

/// Packet Traffic Arbitration (PTA) time-slicing arbiter for Wi-Fi / BT coexistence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoexArbiter {
    pref: CoexPreference,
    state: CoexState,
    owner: CoexOwner,
    wifi_grants: u32,
    bt_grants: u32,
}

impl CoexArbiter {
    /// Creates a new [`CoexArbiter`] with the given [`CoexPreference`].
    #[must_use]
    pub const fn new(pref: CoexPreference) -> Self {
        Self {
            pref,
            state: CoexState::Idle,
            owner: CoexOwner::None,
            wifi_grants: 0,
            bt_grants: 0,
        }
    }

    /// Programs the ESP32 hardware PTA priority and slot MMIO registers for `state`
    /// under `COEX_LOCK`.
    pub fn apply_hardware_pta<B: WifiMmioBus>(bus: &mut B, state: CoexState) {
        let (prio_bits, slot_bits, bt_bias) = match state {
            CoexState::Scan | CoexState::Connect | CoexState::Dhcp => (
                COEX_PTA_PRIO_MASK,
                COEX_PTA_SLOT_WIFI_FORCE,
                COEX_BT_PTA_WIFI_BIAS,
            ),
            CoexState::Data => (0x0000_0080, 0x0000_0080, COEX_BT_PTA_WIFI_BIAS),
            CoexState::ConnectedIdle | CoexState::A2dpBalance => {
                (0x0000_0040, 0x0000_0000, COEX_BT_PTA_BALANCED_BIAS)
            }
            CoexState::Idle => (0x0000_0000, 0x0000_0000, 0x0000_0000),
        };

        with_coex_lock(|| {
            let prio = bus.read_reg(COEX_PTA_PRIO_REG);
            bus.write_reg(COEX_PTA_PRIO_REG, (prio & !COEX_PTA_PRIO_MASK) | prio_bits);

            let slot = bus.read_reg(COEX_PTA_SLOT_REG);
            bus.write_reg(COEX_PTA_SLOT_REG, (slot & !COEX_PTA_SLOT_MASK) | slot_bits);

            let bt_pta = bus.read_reg(COEX_BT_PTA_REG);
            bus.write_reg(COEX_BT_PTA_REG, (bt_pta & COEX_BT_PTA_LOW_MASK) | bt_bias);
        });
    }

    /// Transitions the arbiter to `state`, updates [`CoexPreference`], and applies
    /// the corresponding hardware PTA MMIO configuration.
    pub fn set_state<B: WifiMmioBus>(&mut self, bus: &mut B, state: CoexState) {
        self.state = state;
        self.pref = match state {
            CoexState::Scan | CoexState::Connect | CoexState::Dhcp | CoexState::Data => {
                CoexPreference::Wifi
            }
            CoexState::Idle | CoexState::ConnectedIdle | CoexState::A2dpBalance => {
                CoexPreference::Balance
            }
        };
        Self::apply_hardware_pta(bus, state);
    }

    /// Returns the active [`CoexState`].
    #[must_use]
    pub const fn state(&self) -> CoexState {
        self.state
    }

    /// Updates the runtime coexistence priority preference.
    pub fn set_preference(&mut self, pref: CoexPreference) {
        self.pref = pref;
    }

    /// Returns the active coexistence preference.
    #[must_use]
    pub const fn preference(&self) -> CoexPreference {
        self.pref
    }

    /// Returns the current RF grant owner.
    #[must_use]
    pub const fn active_owner(&self) -> CoexOwner {
        self.owner
    }

    /// Requests an RF grant for Wi-Fi at timestamp `now_us`.
    ///
    /// Returns `true` if Wi-Fi is granted access (either already holding the grant
    /// or acquiring it within the Wi-Fi PTA time-slice window), or `false` if BT
    /// holds the grant or `now_us` falls outside the Wi-Fi window.
    pub fn request_wifi_grant(&mut self, now_us: u64) -> bool {
        if self.owner == CoexOwner::Bt {
            return false;
        }
        if !self.in_wifi_window(now_us) {
            return false;
        }
        if self.owner == CoexOwner::None {
            self.owner = CoexOwner::Wifi;
            self.wifi_grants = self.wifi_grants.saturating_add(1);
        }
        true
    }

    /// Requests an RF grant for Bluetooth / BLE at timestamp `now_us`.
    ///
    /// Returns `true` if BT is granted access (either already holding the grant
    /// or acquiring it within the BT PTA time-slice window), or `false` if Wi-Fi
    /// holds the grant or `now_us` falls outside the BT window.
    pub fn request_bt_grant(&mut self, now_us: u64) -> bool {
        if self.owner == CoexOwner::Wifi {
            return false;
        }
        if self.in_wifi_window(now_us) {
            return false;
        }
        if self.owner == CoexOwner::None {
            self.owner = CoexOwner::Bt;
            self.bt_grants = self.bt_grants.saturating_add(1);
        }
        true
    }

    /// Releases the RF grant if `owner` matches the current active owner.
    pub fn release_grant(&mut self, owner: CoexOwner) {
        if owner != CoexOwner::None && self.owner == owner {
            self.owner = CoexOwner::None;
        }
    }

    /// Returns `(wifi_grants, bt_grants)` cumulative grant counters.
    #[must_use]
    pub const fn stats(&self) -> (u32, u32) {
        (self.wifi_grants, self.bt_grants)
    }

    const fn wifi_window_us(&self) -> u64 {
        match self.pref {
            CoexPreference::Wifi => WIFI_WINDOW_WIFI_PREF_US,
            CoexPreference::Balance => WIFI_WINDOW_BALANCE_PREF_US,
            CoexPreference::Bt => WIFI_WINDOW_BT_PREF_US,
        }
    }

    const fn in_wifi_window(&self, now_us: u64) -> bool {
        (now_us % PTA_PERIOD_US) < self.wifi_window_us()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn balance_preference_splits_period_evenly() {
        let mut arbiter = CoexArbiter::new(CoexPreference::Balance);

        // First half [0, 10_000) belongs to Wi-Fi.
        assert!(arbiter.request_wifi_grant(0));
        assert_eq!(arbiter.active_owner(), CoexOwner::Wifi);
        // BT cannot preempt while Wi-Fi holds grant or in Wi-Fi window.
        assert!(!arbiter.request_bt_grant(5_000));
        assert!(!arbiter.request_bt_grant(12_000));

        // Wrong owner cannot release Wi-Fi's grant.
        arbiter.release_grant(CoexOwner::Bt);
        assert_eq!(arbiter.active_owner(), CoexOwner::Wifi);

        // Wi-Fi releases, then BT acquires in second half [10_000, 20_000).
        arbiter.release_grant(CoexOwner::Wifi);
        assert_eq!(arbiter.active_owner(), CoexOwner::None);
        assert!(!arbiter.request_wifi_grant(12_000));
        assert!(arbiter.request_bt_grant(12_000));
        assert_eq!(arbiter.active_owner(), CoexOwner::Bt);

        arbiter.release_grant(CoexOwner::Bt);
        assert_eq!(arbiter.stats(), (1, 1));
    }

    #[test]
    fn wifi_preference_expands_wifi_window() {
        let mut arbiter = CoexArbiter::new(CoexPreference::Wifi);

        // 12_000 us is inside Wi-Fi's 80% window [0, 16_000).
        assert!(!arbiter.request_bt_grant(12_000));
        assert!(arbiter.request_wifi_grant(12_000));
        arbiter.release_grant(CoexOwner::Wifi);

        // 17_000 us is in BT's 20% tail [16_000, 20_000).
        assert!(!arbiter.request_wifi_grant(17_000));
        assert!(arbiter.request_bt_grant(17_000));
        arbiter.release_grant(CoexOwner::Bt);
        assert_eq!(arbiter.stats(), (1, 1));
    }

    #[test]
    fn bt_preference_expands_bt_window_and_allows_runtime_switch() {
        let mut arbiter = CoexArbiter::new(CoexPreference::Balance);
        arbiter.set_preference(CoexPreference::Bt);
        assert_eq!(arbiter.preference(), CoexPreference::Bt);

        // 5_000 us is in BT's 80% window [4_000, 20_000).
        assert!(!arbiter.request_wifi_grant(5_000));
        assert!(arbiter.request_bt_grant(5_000));
        arbiter.release_grant(CoexOwner::Bt);

        // Next superframe [20_000, 24_000) grants Wi-Fi.
        assert!(arbiter.request_wifi_grant(21_000));
        // Re-requesting while already owner succeeds without double counting.
        assert!(arbiter.request_wifi_grant(22_000));
        arbiter.release_grant(CoexOwner::Wifi);
        assert_eq!(arbiter.stats(), (1, 1));
    }

    #[test]
    fn hardware_pta_programs_libcoexist_registers() {
        use crate::lmac_mmio::{MockWifiMmioBus, WifiMmioBus};
        use crate::regs::{
            COEX_BT_PTA_BALANCED_BIAS, COEX_BT_PTA_REG, COEX_BT_PTA_WIFI_BIAS, COEX_PTA_PRIO_MASK,
            COEX_PTA_PRIO_REG, COEX_PTA_SLOT_MASK, COEX_PTA_SLOT_REG, COEX_PTA_SLOT_WIFI_FORCE,
        };

        let mut bus = MockWifiMmioBus::new();
        bus.write_reg(COEX_PTA_PRIO_REG, 0x0000_0003);
        bus.write_reg(COEX_PTA_SLOT_REG, 0x0000_0005);
        bus.write_reg(COEX_BT_PTA_REG, 0x0000_1234);

        CoexArbiter::apply_hardware_pta(&mut bus, CoexState::Scan);
        assert_eq!(bus.read_reg(COEX_PTA_PRIO_REG) & COEX_PTA_PRIO_MASK, 0xC0);
        assert_eq!(
            bus.read_reg(COEX_PTA_SLOT_REG) & COEX_PTA_SLOT_MASK,
            COEX_PTA_SLOT_WIFI_FORCE
        );
        assert_eq!(
            bus.read_reg(COEX_BT_PTA_REG),
            COEX_BT_PTA_WIFI_BIAS | 0x1234
        );

        CoexArbiter::apply_hardware_pta(&mut bus, CoexState::Connect);
        assert_eq!(bus.read_reg(COEX_PTA_PRIO_REG) & COEX_PTA_PRIO_MASK, 0xC0);
        assert_eq!(
            bus.read_reg(COEX_PTA_SLOT_REG) & COEX_PTA_SLOT_MASK,
            COEX_PTA_SLOT_WIFI_FORCE
        );

        CoexArbiter::apply_hardware_pta(&mut bus, CoexState::ConnectedIdle);
        assert_eq!(bus.read_reg(COEX_PTA_PRIO_REG) & COEX_PTA_PRIO_MASK, 0x40);
        assert_eq!(bus.read_reg(COEX_PTA_SLOT_REG) & COEX_PTA_SLOT_MASK, 0x00);
        assert_eq!(
            bus.read_reg(COEX_BT_PTA_REG),
            COEX_BT_PTA_BALANCED_BIAS | 0x1234
        );

        CoexArbiter::apply_hardware_pta(&mut bus, CoexState::A2dpBalance);
        assert_eq!(bus.read_reg(COEX_PTA_PRIO_REG) & COEX_PTA_PRIO_MASK, 0x40);
        assert_eq!(bus.read_reg(COEX_PTA_SLOT_REG) & COEX_PTA_SLOT_MASK, 0x00);
        assert_eq!(
            bus.read_reg(COEX_BT_PTA_REG),
            COEX_BT_PTA_BALANCED_BIAS | 0x1234
        );
    }
}
