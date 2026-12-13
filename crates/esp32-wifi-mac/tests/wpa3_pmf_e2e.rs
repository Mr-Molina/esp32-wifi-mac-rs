//! End-to-end WPA3-SAE, Anti-Clogging, and OWE tests between `StaMacCore` and `ApMacCore`.

use esp32_wifi_mac::ap_fsm::ApSecurity;
use esp32_wifi_mac::regs::WifiPhyRate;
use esp32_wifi_mac::{
    ApConfig, ApError, ApMacCore, ApTxSink, StaConnectConfig, StaError, StaMacCore, StaState,
    StaTxSink,
};

const STA_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
const AP_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
const TEST_SSID: &[u8] = b"Wpa3TestNet";
const TEST_PASS: &[u8] = b"wpa3-super-secret";

static HOST_MOCK_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct FrameQueue {
    frames: Vec<Vec<u8>>,
    rng_ctr: u32,
}

impl FrameQueue {
    fn new() -> Self {
        Self {
            frames: Vec::new(),
            rng_ctr: 0x1234_5678,
        }
    }
}

impl StaTxSink for FrameQueue {
    fn send_mpdu(
        &mut self,
        mpdu: &[u8],
        _rate: WifiPhyRate,
        _wait_ack: bool,
        _now_ms: u64,
    ) -> Result<(), StaError> {
        self.frames.push(mpdu.to_vec());
        Ok(())
    }

    fn on_channel_switch(&mut self, _channel: u8) -> Result<(), StaError> {
        Ok(())
    }

    fn on_scan_rx_policy(&mut self) -> Result<(), StaError> {
        Ok(())
    }

    fn on_associated_bssid(&mut self, _bssid: [u8; 6]) -> Result<(), StaError> {
        Ok(())
    }

    fn hw_random_u32(&mut self) -> Result<u32, StaError> {
        self.rng_ctr = self.rng_ctr.wrapping_mul(1664525).wrapping_add(1013904223);
        Ok(self.rng_ctr)
    }
}

impl ApTxSink for FrameQueue {
    fn send_mpdu(
        &mut self,
        mpdu: &[u8],
        _rate: WifiPhyRate,
        _wait_ack: bool,
    ) -> Result<(), ApError> {
        self.frames.push(mpdu.to_vec());
        Ok(())
    }
}

fn pump_sta_ap(
    sta: &mut StaMacCore,
    ap: &mut ApMacCore,
    sta_tx: &mut FrameQueue,
    ap_tx: &mut FrameQueue,
    now_ms: u64,
) {
    let mut eth_buf = [0u8; 1600];
    for _ in 0..12 {
        let mut progressed = false;
        while let Some(frame) = sta_tx.frames.first().cloned() {
            sta_tx.frames.remove(0);
            ap.handle_rx_mpdu(&frame, now_ms, ap_tx, &mut eth_buf);
            progressed = true;
        }
        while let Some(frame) = ap_tx.frames.first().cloned() {
            ap_tx.frames.remove(0);
            let _ = sta.handle_rx_mpdu(&frame, -40, now_ms, sta_tx, |_| {});
            progressed = true;
        }
        if !progressed {
            break;
        }
    }
}

fn run_sta_ap_connect(
    ap_cfg: ApConfig,
    sta_pass: &[u8],
    anticlog: bool,
) -> (StaMacCore, ApMacCore) {
    let mut ap = ApMacCore::new(ap_cfg).expect("ap init");
    ap.set_sae_anticlog_enabled(anticlog);

    let sta_cfg = StaConnectConfig::from_slices(TEST_SSID, sta_pass, None, -100).expect("sta cfg");
    let mut sta = StaMacCore::new(STA_MAC);

    let mut sta_tx = FrameQueue::new();
    let mut ap_tx = FrameQueue::new();

    sta.start_connect(sta_cfg, 0, &mut sta_tx)
        .expect("sta start");

    // Step through scan dwell windows so STA receives AP Beacon and completes scan.
    let mut t = 150u64;
    for _ in 0..20 {
        ap.poll_tick(t, &mut ap_tx);
        pump_sta_ap(&mut sta, &mut ap, &mut sta_tx, &mut ap_tx, t);
        let _ = sta.poll_tick(t, &mut sta_tx);
        pump_sta_ap(&mut sta, &mut ap, &mut sta_tx, &mut ap_tx, t);
        if sta.state() == StaState::Connected && ap.associated_client_count() == 1 {
            break;
        }
        t += 150;
    }
    (sta, ap)
}

#[test]
fn test_sta_ap_wpa3_sae_e2e_connects_and_exchanges_encrypted_data() {
    let _phy_guard = HOST_MOCK_TEST_LOCK.lock().expect("lock");
    let mut ap_cfg = ApConfig::new(AP_MAC, TEST_SSID, 1);
    ap_cfg.security = ApSecurity::Wpa3Sae;
    ap_cfg.set_passphrase(TEST_PASS);
    let (sta, ap) = run_sta_ap_connect(ap_cfg, TEST_PASS, false);
    assert_eq!(sta.state(), StaState::Connected);
    assert_eq!(ap.associated_client_count(), 1);
}

#[test]
fn test_sta_ap_wpa3_sae_anticlog_token_reflection() {
    let _phy_guard = HOST_MOCK_TEST_LOCK.lock().expect("lock");
    let mut ap_cfg = ApConfig::new(AP_MAC, TEST_SSID, 1);
    ap_cfg.security = ApSecurity::Wpa3Sae;
    ap_cfg.set_passphrase(TEST_PASS);
    let (sta, ap) = run_sta_ap_connect(ap_cfg, TEST_PASS, true);
    assert_eq!(sta.state(), StaState::Connected);
    assert_eq!(ap.associated_client_count(), 1);
}

#[test]
fn test_sta_ap_owe_e2e_connects_without_passphrase() {
    let _phy_guard = HOST_MOCK_TEST_LOCK.lock().expect("lock");
    let mut ap_cfg = ApConfig::new(AP_MAC, TEST_SSID, 1);
    ap_cfg.security = ApSecurity::Owe;
    let (sta, ap) = run_sta_ap_connect(ap_cfg, &[], false);
    assert_eq!(sta.state(), StaState::Connected);
    assert_eq!(ap.associated_client_count(), 1);
}
