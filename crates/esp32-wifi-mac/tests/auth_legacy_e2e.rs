//! End-to-end tests for Task 3.3:
//! - Open STA captive-portal connect + `StaAuthThreshold` downgrade protection
//! - SoftAP Msg 2 RSN-downgrade rejection + byte-exact `KeyInfo` validation
//! - SoftAP GTK rotation (`GM1`/`GM2` toggling `gtk_key_id` `1 <-> 2` on client leave and `gtk_rekey_interval_s`)
//! - `MAX_AP_CLIENTS == 10` concurrent SoftAP associations
//! - `legacy-crypto` WEP40/104 + TKIP (RC4 + Michael MIC + 2-failure 60 s countermeasure lockout)

use esp32_wifi_mac::ap_fsm::ApSecurity;
use esp32_wifi_mac::frames_80211::build_deauth_frame;
use esp32_wifi_mac::regs::WifiPhyRate;
use esp32_wifi_mac::{
    ApConfig, ApMacCore, ApTxSink, StaAuthThreshold, StaConnectConfig, StaError, StaMacCore,
    StaState, StaTxSink, MAX_AP_CLIENTS,
};
use esp32_wpa2::ie::{gen_rsn_ie_multi_akm, WPA_CIPHER_TKIP, WPA_KEY_MGMT_PSK};

static HOST_MOCK_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

const AP_MAC: [u8; 6] = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01];

struct TestSink {
    frames: Vec<Vec<u8>>,
    rng: u32,
}

impl TestSink {
    fn new() -> Self {
        Self {
            frames: Vec::new(),
            rng: 0xACE1_1234,
        }
    }
}

impl StaTxSink for TestSink {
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
        self.rng = self.rng.wrapping_mul(1664525).wrapping_add(1013904223);
        Ok(self.rng)
    }
}

impl ApTxSink for TestSink {
    fn send_mpdu(
        &mut self,
        mpdu: &[u8],
        _rate: WifiPhyRate,
        _wait_ack: bool,
    ) -> Result<(), esp32_wifi_mac::ApError> {
        self.frames.push(mpdu.to_vec());
        Ok(())
    }
}

fn pump_sta_to_ap(
    sta: &mut StaMacCore,
    ap: &mut ApMacCore,
    sta_sink: &mut TestSink,
    ap_sink: &mut TestSink,
    now_ms: u64,
    rx_eth: &mut Vec<Vec<u8>>,
) {
    let mut eth_buf = [0u8; 1600];
    for _ in 0..16 {
        let mut moved = false;
        while !sta_sink.frames.is_empty() {
            let f = sta_sink.frames.remove(0);
            ap.handle_rx_mpdu(&f, now_ms, ap_sink, &mut eth_buf);
            moved = true;
        }
        while !ap_sink.frames.is_empty() {
            let f = ap_sink.frames.remove(0);
            let _ = sta.handle_rx_mpdu(&f, -40, now_ms, sta_sink, |eth| {
                rx_eth.push(eth.to_vec());
            });
            moved = true;
        }
        if !moved {
            break;
        }
    }
}

fn build_test_eth_frame(dst: [u8; 6], src: [u8; 6], payload: &[u8]) -> Vec<u8> {
    let mut eth = Vec::with_capacity(14 + payload.len());
    eth.extend_from_slice(&dst);
    eth.extend_from_slice(&src);
    eth.extend_from_slice(&0x0800u16.to_be_bytes());
    eth.extend_from_slice(payload);
    eth
}

#[test]
fn open_sta_captive_portal_connect_and_threshold_no_downgrade() {
    let _guard = HOST_MOCK_TEST_LOCK.lock().expect("lock");
    let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
    let ssid = b"CaptivePortal";

    let mut ap_cfg = ApConfig::new(AP_MAC, ssid, 1);
    ap_cfg.security = ApSecurity::Open;
    let mut ap = ApMacCore::new(ap_cfg).expect("open ap");

    let mut sta_sink = TestSink::new();
    let mut ap_sink = TestSink::new();
    let mut now_ms = 150u64;

    // 1. StaAuthThreshold::Wpa2Psk must NEVER silently downgrade to Open AP.
    let mut strict_cfg = StaConnectConfig::from_slices(ssid, b"", None, -90).expect("cfg");
    strict_cfg.auth_threshold = StaAuthThreshold::Wpa2Psk;
    let mut strict_sta = StaMacCore::new(sta_mac);
    strict_sta
        .start_connect(strict_cfg, 0, &mut sta_sink)
        .expect("scan");
    for _ in 0..20 {
        ap.poll_tick(now_ms, &mut ap_sink);
        let mut dummy = Vec::new();
        pump_sta_to_ap(
            &mut strict_sta,
            &mut ap,
            &mut sta_sink,
            &mut ap_sink,
            now_ms,
            &mut dummy,
        );
        let _ = strict_sta.poll_tick(now_ms, &mut sta_sink);
        now_ms += 150;
    }
    assert_ne!(strict_sta.state(), StaState::Connected);

    // 2. StaAuthThreshold::Open connects to Open AP and bridges unencrypted frames.
    let open_cfg = StaConnectConfig::from_slices(ssid, b"", None, -90).expect("open cfg");
    assert_eq!(open_cfg.auth_threshold, StaAuthThreshold::Open);
    let mut open_sta = StaMacCore::new(sta_mac);
    open_sta
        .start_connect(open_cfg, now_ms, &mut sta_sink)
        .expect("open scan");

    let mut rx_eth = Vec::new();
    for _ in 0..25 {
        now_ms += 150;
        ap.poll_tick(now_ms, &mut ap_sink);
        pump_sta_to_ap(
            &mut open_sta,
            &mut ap,
            &mut sta_sink,
            &mut ap_sink,
            now_ms,
            &mut rx_eth,
        );
        let _ = open_sta.poll_tick(now_ms, &mut sta_sink);
        pump_sta_to_ap(
            &mut open_sta,
            &mut ap,
            &mut sta_sink,
            &mut ap_sink,
            now_ms,
            &mut rx_eth,
        );
        if open_sta.state() == StaState::Connected && ap.associated_client_count() == 1 {
            break;
        }
    }
    assert_eq!(open_sta.state(), StaState::Connected);
    assert_eq!(ap.associated_client_count(), 1);

    // Pass unencrypted Ethernet frame STA -> AP and AP -> STA.
    let eth_up = build_test_eth_frame(AP_MAC, sta_mac, b"GET /generate_204 HTTP/1.1");
    open_sta
        .transmit_eth(&eth_up, now_ms, &mut sta_sink)
        .expect("open sta tx");
    let mut ap_rx = Vec::new();
    let mut eth_buf = [0u8; 1600];
    for f in sta_sink.frames.drain(..) {
        if let Some(len) = ap.handle_rx_mpdu(&f, now_ms, &mut ap_sink, &mut eth_buf) {
            ap_rx.push(eth_buf[..len].to_vec());
        }
    }
    assert_eq!(ap_rx.len(), 1);
    assert_eq!(ap_rx[0], eth_up);

    let eth_down = build_test_eth_frame(sta_mac, AP_MAC, b"HTTP/1.1 302 Found");
    ap.transmit_eth(&eth_down, &mut ap_sink)
        .expect("open ap tx");
    pump_sta_to_ap(
        &mut open_sta,
        &mut ap,
        &mut sta_sink,
        &mut ap_sink,
        now_ms,
        &mut rx_eth,
    );
    assert_eq!(rx_eth.len(), 1);
    assert_eq!(rx_eth[0], eth_down);
}

#[test]
fn softap_rejects_msg2_rsn_downgrade_and_bad_key_info() {
    let _guard = HOST_MOCK_TEST_LOCK.lock().expect("lock");
    let sta_mac = [0x02, 0x33, 0x44, 0x55, 0x66, 0x01];
    let ssid = b"HardenedAP";
    let pass = b"supersecret123";

    let ap_cfg = ApConfig::new_wpa2(AP_MAC, ssid, pass, 1);
    let mut ap = ApMacCore::new(ap_cfg).expect("ap");
    let sta_cfg = StaConnectConfig::from_slices(ssid, pass, None, -90).expect("sta cfg");
    let mut sta = StaMacCore::new(sta_mac);

    let mut sta_sink = TestSink::new();
    let mut ap_sink = TestSink::new();
    let mut now_ms = 150u64;
    let mut eth_buf = [0u8; 1600];

    sta.start_connect(sta_cfg, 0, &mut sta_sink).expect("scan");

    // Advance until STA sends M2 (FourWayWait).
    let mut captured_m2: Option<Vec<u8>> = None;
    for _ in 0..30 {
        ap.poll_tick(now_ms, &mut ap_sink);
        while !sta_sink.frames.is_empty() {
            let f = sta_sink.frames.remove(0);
            if f.len() >= 32 + 99 && f[0] == 0x08 && f[30] == 0x88 && f[31] == 0x8E {
                captured_m2 = Some(f);
                break;
            }
            ap.handle_rx_mpdu(&f, now_ms, &mut ap_sink, &mut eth_buf);
        }
        if captured_m2.is_some() {
            break;
        }
        while !ap_sink.frames.is_empty() {
            let f = ap_sink.frames.remove(0);
            let _ = sta.handle_rx_mpdu(&f, -35, now_ms, &mut sta_sink, |_| {});
        }
        let _ = sta.poll_tick(now_ms, &mut sta_sink);
        now_ms += 150;
    }
    let orig_m2 = captured_m2.expect("captured M2");

    // 1. Bad KeyInfo (Install bit set on M2) must be rejected by SoftAP.
    ap_sink.frames.clear();
    let mut bad_ki_m2 = orig_m2.clone();
    bad_ki_m2[32 + 6] |= 0x40; // Install bit
    ap.handle_rx_mpdu(&bad_ki_m2, now_ms, &mut ap_sink, &mut eth_buf);
    assert!(
        ap_sink.frames.is_empty(),
        "SoftAP must reject M2 with Install bit set"
    );

    // 2. Downgraded RSN IE (TKIP pairwise) in M2 KeyData must be rejected by SoftAP.
    let mut tkip_m2 = orig_m2.clone();
    let mut tkip_rsn = [0u8; 64];
    let tkip_len = gen_rsn_ie_multi_akm(
        WPA_CIPHER_TKIP,
        WPA_CIPHER_TKIP,
        &[WPA_KEY_MGMT_PSK],
        0,
        0,
        &mut tkip_rsn,
    )
    .expect("tkip rsn");
    let kd_off = 32 + 99;
    if tkip_m2.len() >= kd_off + tkip_len {
        tkip_m2[kd_off..kd_off + tkip_len].copy_from_slice(&tkip_rsn[..tkip_len]);
        ap.handle_rx_mpdu(&tkip_m2, now_ms, &mut ap_sink, &mut eth_buf);
        assert!(
            ap_sink.frames.is_empty(),
            "SoftAP must reject M2 with TKIP RSN downgrade"
        );
    }
}

#[test]
fn softap_10_clients_and_gtk_rotation_on_leave_and_timer() {
    let _guard = HOST_MOCK_TEST_LOCK.lock().expect("lock");
    assert_eq!(MAX_AP_CLIENTS, 10);

    let ssid = b"TenClientAP";
    let pass = b"tenclients-psk";
    let mut ap_cfg = ApConfig::new_wpa2(AP_MAC, ssid, pass, 1);
    ap_cfg.gtk_rekey_interval_s = 60;
    let mut ap = ApMacCore::new(ap_cfg).expect("ap");
    assert_eq!(ap.gtk_key_id(), 1);
    let initial_gtk = *ap.gtk();

    let mut ap_sink = TestSink::new();
    let mut sta_sink = TestSink::new();
    let mut now_ms = 150u64;
    let mut eth_buf = [0u8; 1600];
    let mut rx_eth = Vec::new();

    // Connect 10 STAs concurrently!
    let mut stas: Vec<StaMacCore> = (1..=10u8)
        .map(|i| {
            let mac = [0x02, 0x00, 0x00, 0x00, 0x10, i];
            StaMacCore::new(mac)
        })
        .collect();

    for sta in &mut stas {
        let cfg = StaConnectConfig::from_slices(ssid, pass, None, -90).expect("cfg");
        sta.start_connect(cfg, now_ms, &mut sta_sink).expect("scan");
        for _ in 0..25 {
            now_ms += 150;
            ap.poll_tick(now_ms, &mut ap_sink);
            pump_sta_to_ap(
                sta,
                &mut ap,
                &mut sta_sink,
                &mut ap_sink,
                now_ms,
                &mut rx_eth,
            );
            let _ = sta.poll_tick(now_ms, &mut sta_sink);
            pump_sta_to_ap(
                sta,
                &mut ap,
                &mut sta_sink,
                &mut ap_sink,
                now_ms,
                &mut rx_eth,
            );
            if sta.state() == StaState::Connected {
                break;
            }
        }
        assert_eq!(sta.state(), StaState::Connected);
    }
    assert_eq!(ap.associated_client_count(), 10);

    // Client #10 sends Deauth -> SoftAP rotates GTK and toggles gtk_key_id 1 -> 2,
    // sending GM1 to remaining 9 clients, which reply with GM2.
    let mut deauth = [0u8; 64];
    let sta10_mac = [0x02, 0x00, 0x00, 0x00, 0x10, 10];
    let dlen = build_deauth_frame(&mut deauth, AP_MAC, sta10_mac, AP_MAC, 3, 1).expect("deauth");
    ap.handle_rx_mpdu(&deauth[..dlen], now_ms, &mut ap_sink, &mut eth_buf);

    assert_eq!(ap.associated_client_count(), 9);
    assert_eq!(ap.gtk_key_id(), 2);
    assert_ne!(*ap.gtk(), initial_gtk);
    // 9 GM1 frames should have been queued.
    assert_eq!(ap_sink.frames.len(), 9);

    // Deliver GM1s to STA 1..=9 and pump GM2s back.
    for sta in &mut stas[..9] {
        for f in &ap_sink.frames {
            let _ = sta.handle_rx_mpdu(f, -35, now_ms, &mut sta_sink, |_| {});
        }
    }
    ap_sink.frames.clear();
    while !sta_sink.frames.is_empty() {
        let f = sta_sink.frames.remove(0);
        ap.handle_rx_mpdu(&f, now_ms, &mut ap_sink, &mut eth_buf);
    }

    // Advance by 60 s (`gtk_rekey_interval_s = 60`) -> periodic GTK rotation toggles 2 -> 1!
    let gtk_after_leave = *ap.gtk();
    now_ms += 60_000;
    ap.poll_tick(now_ms, &mut ap_sink);
    assert_eq!(ap.gtk_key_id(), 1);
    assert_ne!(*ap.gtk(), gtk_after_leave);
}

#[cfg(feature = "legacy-crypto")]
#[test]
fn legacy_crypto_wep_and_tkip_countermeasure_lockout() {
    use esp32_wpa2::legacy_cipher::{
        tkip_decrypt_mpdu, tkip_encrypt_mpdu, wep_decrypt_mpdu, wep_encrypt_mpdu,
        LegacyCipherError, TkipCountermeasure, WepKey,
    };

    let hdr = [0x08u8; 24];
    let mut mpdu = [0u8; 128];
    let mut dec = [0u8; 128];

    let wep = WepKey::Wep40([1, 2, 3, 4, 5]);
    let wlen = wep_encrypt_mpdu(&wep, 0, [0xAA, 0xBB, 0xCC], &hdr, b"wep-test", &mut mpdu)
        .expect("wep enc");
    let (_, dlen) = wep_decrypt_mpdu(&wep, &mpdu[..wlen], &mut dec).expect("wep dec");
    assert_eq!(&dec[..dlen], b"wep-test");

    let tk = [0x55u8; 16];
    let mic = [0x66u8; 8];
    let da = [0x02, 0, 0, 0, 0, 1];
    let sa = [0x02, 0, 0, 0, 0, 2];
    let tlen = tkip_encrypt_mpdu(&tk, &mic, &hdr, &da, &sa, 0, 1, b"tkip-data", &mut mpdu)
        .expect("tkip enc");
    let mut cm = TkipCountermeasure::new();
    assert!(
        tkip_decrypt_mpdu(
            &tk,
            &[0u8; 8],
            &mpdu[..tlen],
            &da,
            &sa,
            1_000,
            &mut cm,
            &mut dec
        ) == Err(LegacyCipherError::IntegrityCheckFailed)
    );
    assert!(
        tkip_decrypt_mpdu(
            &tk,
            &[0u8; 8],
            &mpdu[..tlen],
            &da,
            &sa,
            5_000,
            &mut cm,
            &mut dec
        ) == Err(LegacyCipherError::CountermeasureLockout)
    );
    assert!(cm.is_locked_out(64_999));
    assert!(!cm.is_locked_out(65_000));
}
