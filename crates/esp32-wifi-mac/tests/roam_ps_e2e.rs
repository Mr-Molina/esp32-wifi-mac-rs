//! End-to-end tests for STA Modem Sleep (PowerSaveMode::Minimum/Maximum, DTIM, PS-Poll, U-APSD)
//! and roaming/SoftAP power-save lifecycles.

use core::pin::Pin;
use esp32_wifi_mac::frames_80211::parse_80211_header;
use esp32_wifi_mac::frames_80211::PowerSaveMode;
use esp32_wifi_mac::phy_bridge::host_mock_reset;
use esp32_wifi_mac::phy_bridge::host_mock_set_phy_enabled;
use esp32_wifi_mac::phy_bridge::host_mock_snapshot;
use esp32_wifi_mac::regs;
use esp32_wifi_mac::MockWifiMmioBus;
use esp32_wifi_mac::StaConnectConfig;
use esp32_wifi_mac::StaState;
use esp32_wifi_mac::WifiController;
use esp32_wpa2::crypto::aes::aes_wrap;
use esp32_wpa2::crypto::ccm::ccmp_encrypt_mpdu;
use esp32_wpa2::crypto::hash::hmac_sha1_vector;
use esp32_wpa2::ie::gen_wpa_ie;
use esp32_wpa2::ie::WPA_CIPHER_CCMP;
use esp32_wpa2::ie::WPA_KEY_MGMT_PSK;
use esp32_wpa2::ie::WPA_PROTO_RSN;
use esp32_wpa2::kdf::pbkdf2_hmac_sha1;
use esp32_wpa2::kdf::wpa_pmk_to_ptk;
use esp32_wpa2::kdf::Ptk;
use smoltcp::phy::Device;
use smoltcp::phy::RxToken;
use smoltcp::phy::TxToken;
use smoltcp::time::Instant;

const STA_MAC: [u8; 6] = [0xD4, 0xD4, 0xDA, 0x5B, 0xD4, 0xEC];
const AP_BSSID: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
const PEER_MAC: [u8; 6] = [0x02, 0x99, 0x88, 0x77, 0x66, 0x55];
const SSID: &[u8] = b"SleepNet";

static HOST_MOCK_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn set_mock_tsf_us(ctrl: &mut WifiController<MockWifiMmioBus>, tsf_us: u64) {
    ctrl.lmac_mut()
        .bus_mut()
        .set_reg(regs::TSF_LO_REG, tsf_us as u32);
    ctrl.lmac_mut()
        .bus_mut()
        .set_reg(regs::TSF_HI_REG, (tsf_us >> 32) as u32);
}

fn read_tx_mpdu(ctrl: &WifiController<MockWifiMmioBus>) -> &[u8] {
    let frame_len = ctrl.tx_slot().desc().payload_len() as usize;
    assert!(frame_len >= 4, "TX DMA frame must include 4-byte FCS");
    let mpdu_len = frame_len - 4;
    &ctrl.tx_slot().buffer_slice()[..mpdu_len]
}

fn build_beacon_with_tim(
    bssid: [u8; 6],
    ssid: &[u8],
    ch: u8,
    rsn: &[u8],
    tsf_us: u64,
    beacon_interval_tu: u16,
    tim: Option<(u8, u8, bool, u16)>,
) -> ([u8; 160], usize) {
    let mut buf = [0u8; 160];
    buf[0] = 0x80;
    buf[1] = 0x00;
    buf[4..10].fill(0xFF);
    buf[10..16].copy_from_slice(&bssid);
    buf[16..22].copy_from_slice(&bssid);
    buf[24..32].copy_from_slice(&tsf_us.to_le_bytes());
    buf[32..34].copy_from_slice(&beacon_interval_tu.to_le_bytes());
    buf[34] = 0x11;
    buf[35] = 0x04;
    let mut pos = 36;
    buf[pos] = 0x00;
    buf[pos + 1] = ssid.len() as u8;
    buf[pos + 2..pos + 2 + ssid.len()].copy_from_slice(ssid);
    pos += 2 + ssid.len();
    buf[pos] = 0x03;
    buf[pos + 1] = 0x01;
    buf[pos + 2] = ch;
    pos += 3;
    buf[pos..pos + rsn.len()].copy_from_slice(rsn);
    pos += rsn.len();
    if let Some((dtim_count, dtim_period, bcast, aid_if_set)) = tim {
        buf[pos] = 0x05;
        buf[pos + 1] = 0x04;
        buf[pos + 2] = dtim_count;
        buf[pos + 3] = dtim_period;
        buf[pos + 4] = if bcast { 0x01 } else { 0x00 };
        buf[pos + 5] = if aid_if_set > 0 && aid_if_set < 8 {
            1u8 << aid_if_set
        } else {
            0x00
        };
        pos += 6;
    }
    (buf, pos)
}

fn build_auth_resp(bssid: [u8; 6], sta: [u8; 6]) -> [u8; 30] {
    let mut buf = [0u8; 30];
    buf[0] = 0xB0;
    buf[4..10].copy_from_slice(&sta);
    buf[10..16].copy_from_slice(&bssid);
    buf[16..22].copy_from_slice(&bssid);
    buf[26] = 0x02;
    buf
}

fn build_assoc_resp(bssid: [u8; 6], sta: [u8; 6], aid: u16) -> [u8; 30] {
    let mut buf = [0u8; 30];
    buf[0] = 0x10;
    buf[4..10].copy_from_slice(&sta);
    buf[10..16].copy_from_slice(&bssid);
    buf[16..22].copy_from_slice(&bssid);
    buf[24] = 0x11;
    buf[25] = 0x04;
    buf[28..30].copy_from_slice(&(aid | 0xC000).to_le_bytes());
    buf
}

fn wrap_fromds_eapol(bssid: [u8; 6], sta: [u8; 6], seq: u16, eapol: &[u8]) -> ([u8; 256], usize) {
    let mut buf = [0u8; 256];
    buf[0] = 0x08;
    buf[1] = 0x02;
    buf[4..10].copy_from_slice(&sta);
    buf[10..16].copy_from_slice(&bssid);
    buf[16..22].copy_from_slice(&bssid);
    buf[22..24].copy_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());
    buf[24..32].copy_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8E]);
    let total = 32 + eapol.len();
    buf[32..total].copy_from_slice(eapol);
    (buf, total)
}

fn build_eapol_m1(anonce: &[u8; 32], replay: u64) -> ([u8; 99], usize) {
    let mut eapol = [0u8; 99];
    eapol[0] = 0x02;
    eapol[1] = 0x03;
    eapol[2..4].copy_from_slice(&95u16.to_be_bytes());
    eapol[4] = 0x02;
    eapol[5..7].copy_from_slice(&0x008Au16.to_be_bytes());
    eapol[7..9].copy_from_slice(&16u16.to_be_bytes());
    eapol[9..17].copy_from_slice(&replay.to_be_bytes());
    eapol[17..49].copy_from_slice(anonce);
    (eapol, 99)
}

fn build_eapol_m3(
    anonce: &[u8; 32],
    replay: u64,
    ap_rsn: &[u8],
    gtk: &[u8; 16],
    gtk_id: u8,
    ptk: &Ptk,
) -> ([u8; 160], usize) {
    let mut plain = [0u8; 48];
    plain[..ap_rsn.len()].copy_from_slice(ap_rsn);
    let mut kde_off = ap_rsn.len();
    plain[kde_off] = 0xDD;
    plain[kde_off + 1] = 22;
    plain[kde_off + 2..kde_off + 5].copy_from_slice(&[0x00, 0x0F, 0xAC]);
    plain[kde_off + 5] = 0x01;
    plain[kde_off + 6] = gtk_id & 0x03;
    plain[kde_off + 7] = 0x00;
    plain[kde_off + 8..kde_off + 24].copy_from_slice(gtk);
    kde_off += 24;
    plain[kde_off] = 0xDD;
    let mut wrapped = [0u8; 56];
    aes_wrap(&ptk.kek, &plain, &mut wrapped).expect("AES key wrap");

    let total = 99 + wrapped.len();
    let mut eapol = [0u8; 160];
    eapol[0] = 0x02;
    eapol[1] = 0x03;
    eapol[2..4].copy_from_slice(&((total - 4) as u16).to_be_bytes());
    eapol[4] = 0x02;
    eapol[5..7].copy_from_slice(&0x13CAu16.to_be_bytes());
    eapol[7..9].copy_from_slice(&16u16.to_be_bytes());
    eapol[9..17].copy_from_slice(&replay.to_be_bytes());
    eapol[17..49].copy_from_slice(anonce);
    eapol[97..99].copy_from_slice(&(wrapped.len() as u16).to_be_bytes());
    eapol[99..total].copy_from_slice(&wrapped);

    let full_mic = hmac_sha1_vector(&ptk.kck, &[&eapol[..total]]);
    eapol[81..97].copy_from_slice(&full_mic[..16]);
    (eapol, total)
}

fn wrap_fromds_ccmp_more_data(
    addrs: ([u8; 6], [u8; 6], [u8; 6]),
    seq: u16,
    more_data: bool,
    key: &[u8; 16],
    key_id: u8,
    pn: u64,
    ip_payload: &[u8],
) -> ([u8; 256], usize) {
    let (da, bssid, sa) = addrs;
    let mut hdr = [0u8; 24];
    hdr[0] = 0x08;
    hdr[1] = 0x42 | if more_data { 0x20 } else { 0x00 };
    hdr[4..10].copy_from_slice(&da);
    hdr[10..16].copy_from_slice(&bssid);
    hdr[16..22].copy_from_slice(&sa);
    hdr[22..24].copy_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());

    let mut llc = [0u8; 128];
    llc[0..8].copy_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00]);
    let pt_len = 8 + ip_payload.len();
    llc[8..pt_len].copy_from_slice(ip_payload);

    let mut out = [0u8; 256];
    let len =
        ccmp_encrypt_mpdu(key, key_id, pn, &hdr, &llc[..pt_len], &mut out).expect("CCMP encrypt");
    (out, len)
}

fn associate_wpa2_sta(
    ctrl: &mut WifiController<MockWifiMmioBus>,
    now: &mut u64,
) -> (Ptk, [u8; 16], [u8; 32], usize) {
    let mut pmk = [0u8; 32];
    pbkdf2_hmac_sha1(b"supersecretpsk", SSID, 4096, &mut pmk).expect("PMK");

    let mut ap_rsn = [0u8; 32];
    let ap_rsn_len = gen_wpa_ie(
        WPA_PROTO_RSN,
        WPA_CIPHER_CCMP,
        WPA_CIPHER_CCMP,
        WPA_KEY_MGMT_PSK,
        0,
        0,
        &mut ap_rsn,
    )
    .expect("RSN IE");

    let cfg = StaConnectConfig::from_slices(SSID, b"supersecretpsk", None, -90).expect("cfg");
    ctrl.connect(cfg, *now).expect("start connect");

    let (bcn, bcn_len) =
        build_beacon_with_tim(AP_BSSID, SSID, 1, &ap_rsn[..ap_rsn_len], 0, 100, None);
    for step in 0..15 {
        if step == 0 {
            ctrl.push_mock_rx_mpdu(&bcn[..bcn_len], -50)
                .expect("beacon");
        }
        *now += 150;
        ctrl.poll(*now).expect("scan poll");
        if ctrl.state() == StaState::AuthWait {
            break;
        }
    }
    assert_eq!(ctrl.state(), StaState::AuthWait);

    ctrl.push_mock_rx_mpdu(&build_auth_resp(AP_BSSID, STA_MAC), -50)
        .expect("auth resp");
    ctrl.poll(*now).expect("poll auth");
    assert_eq!(ctrl.state(), StaState::AssocWait);

    ctrl.push_mock_rx_mpdu(&build_assoc_resp(AP_BSSID, STA_MAC, 1), -50)
        .expect("assoc resp");
    ctrl.poll(*now).expect("poll assoc");
    assert_eq!(ctrl.state(), StaState::FourWayWait);

    let anonce = [0xAAu8; 32];
    let (m1, m1_len) = build_eapol_m1(&anonce, 1);
    let (m1_mpdu, m1_mpdu_len) = wrap_fromds_eapol(AP_BSSID, STA_MAC, 1, &m1[..m1_len]);
    ctrl.push_mock_rx_mpdu(&m1_mpdu[..m1_mpdu_len], -50)
        .expect("M1");
    *now += 10;
    ctrl.poll(*now).expect("poll M1");

    let m2_mpdu = read_tx_mpdu(ctrl);
    let m2_parsed = parse_80211_header(m2_mpdu).expect("parse M2");
    let snonce: [u8; 32] = m2_parsed.payload[25..57].try_into().expect("snonce");
    let ptk = wpa_pmk_to_ptk(
        &pmk,
        b"Pairwise key expansion",
        &STA_MAC,
        &AP_BSSID,
        &snonce,
        &anonce,
        false,
    );

    let gtk = [0x55u8; 16];
    let (m3, m3_len) = build_eapol_m3(&anonce, 2, &ap_rsn[..ap_rsn_len], &gtk, 1, &ptk);
    let (m3_mpdu, m3_mpdu_len) = wrap_fromds_eapol(AP_BSSID, STA_MAC, 2, &m3[..m3_len]);
    ctrl.push_mock_rx_mpdu(&m3_mpdu[..m3_mpdu_len], -50)
        .expect("M3");
    *now += 10;
    ctrl.poll(*now).expect("poll M3");
    assert_eq!(ctrl.state(), StaState::Connected);

    (ptk, gtk, ap_rsn, ap_rsn_len)
}

#[test]
fn modem_sleep_minimum_null_data_pm1_tbtt_wake_dtim_bcast_and_ps_poll() {
    let _guard = HOST_MOCK_TEST_LOCK.lock().expect("lock host phy");
    host_mock_reset();
    host_mock_set_phy_enabled(true);

    let mut bus = MockWifiMmioBus::new();
    bus.auto_init_3d24 = true;
    bus.auto_tx_done = true;
    bus.auto_tx_status = 0;

    let mut boxed = Box::<WifiController<MockWifiMmioBus>>::new_uninit();
    WifiController::init_in_place(&mut boxed, bus);
    // SAFETY: `boxed` is fully initialized and stays at a fixed heap address.
    let mut ctrl_box = unsafe { boxed.assume_init() };
    let ctrl = &mut *ctrl_box;
    // SAFETY: `ctrl` heap allocation is never moved for the duration of this test.
    unsafe { Pin::new_unchecked(&mut *ctrl) }
        .init_pinned(Some(STA_MAC))
        .expect("init");

    let mut now = 1_000u64;
    let (ptk, gtk, ap_rsn, ap_rsn_len) = associate_wpa2_sta(ctrl, &mut now);
    set_mock_tsf_us(ctrl, 10_000);

    // Enable Minimum power save mode.
    ctrl.set_power_save_mode(PowerSaveMode::Minimum);
    // Advance past active traffic hold so STA enters sleep.
    now += 100;
    ctrl.poll(now).expect("poll enter sleep");

    // Assert STA transmitted Null-Data (PM=1) before disabling RX.
    let null_pm1 = read_tx_mpdu(ctrl);
    assert_eq!(null_pm1[0], 0x48, "expected Null-Data subtype");
    assert_eq!(null_pm1[1] & 0x10, 0x10, "expected PM=1 bit set");
    assert!(
        !host_mock_snapshot().rx_enabled,
        "phy_disable_rx() must be called after Null-Data(PM=1) ACK"
    );

    let armed_tbtt = ctrl
        .lmac()
        .tbtt_target_tsf_us()
        .expect("TBTT wake timer must be armed");
    assert!(
        armed_tbtt > 10_000,
        "armed TBTT wake target must be in the future"
    );

    // Advance TSF to armed wake time (2 ms before TBTT) and poll -> RX re-enabled.
    set_mock_tsf_us(ctrl, armed_tbtt);
    now += 100;
    ctrl.poll(now).expect("poll tbtt wakeup");
    assert!(
        host_mock_snapshot().rx_enabled,
        "phy_enable_rx() must be called on TBTT wakeup"
    );

    // 1. DTIM broadcast burst: beacon with dtim_count=0, dtim_period=2, bcast=true.
    let beacon_tsf = armed_tbtt + 2_000;
    set_mock_tsf_us(ctrl, beacon_tsf);
    let (dtim_bcn, dtim_bcn_len) = build_beacon_with_tim(
        AP_BSSID,
        SSID,
        1,
        &ap_rsn[..ap_rsn_len],
        beacon_tsf,
        100,
        Some((0, 2, true, 0)),
    );
    ctrl.push_mock_rx_mpdu(&dtim_bcn[..dtim_bcn_len], -50)
        .expect("dtim beacon");
    now += 2;
    ctrl.poll(now).expect("poll dtim beacon");
    assert!(
        host_mock_snapshot().rx_enabled,
        "STA must stay awake for DTIM multicast burst"
    );

    // Multicast frame 1 with More Data = 1 -> stay awake.
    let (mcast1, mcast1_len) = wrap_fromds_ccmp_more_data(
        ([0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF], AP_BSSID, PEER_MAC),
        10,
        true,
        &gtk,
        1,
        1,
        b"MCAST1",
    );
    ctrl.push_mock_rx_mpdu(&mcast1[..mcast1_len], -50)
        .expect("mcast1");
    now += 1;
    ctrl.poll(now).expect("poll mcast1");
    assert!(
        host_mock_snapshot().rx_enabled,
        "STA must stay awake while More Data == 1 on DTIM multicast"
    );

    // Multicast frame 2 with More Data = 0 -> return to sleep.
    let (mcast2, mcast2_len) = wrap_fromds_ccmp_more_data(
        ([0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF], AP_BSSID, PEER_MAC),
        11,
        false,
        &gtk,
        1,
        2,
        b"MCAST2",
    );
    ctrl.push_mock_rx_mpdu(&mcast2[..mcast2_len], -50)
        .expect("mcast2");
    now += 1;
    ctrl.poll(now).expect("poll mcast2");
    assert!(
        !host_mock_snapshot().rx_enabled,
        "STA must return to sleep after DTIM More Data == 0"
    );

    // 2. Next TBTT wakeup -> TIM unicast buffered for AID 1 -> PS-Poll loop until More Data == 0.
    let next_wake = ctrl.lmac().tbtt_target_tsf_us().expect("next TBTT armed");
    set_mock_tsf_us(ctrl, next_wake);
    now += 100;
    ctrl.poll(now).expect("poll wake 2");
    assert!(host_mock_snapshot().rx_enabled);

    let bcn2_tsf = next_wake + 2_000;
    set_mock_tsf_us(ctrl, bcn2_tsf);
    let (ucast_bcn, ucast_bcn_len) = build_beacon_with_tim(
        AP_BSSID,
        SSID,
        1,
        &ap_rsn[..ap_rsn_len],
        bcn2_tsf,
        100,
        Some((1, 2, false, 1)),
    );
    ctrl.push_mock_rx_mpdu(&ucast_bcn[..ucast_bcn_len], -50)
        .expect("unicast tim beacon");
    now += 2;
    ctrl.poll(now).expect("poll unicast tim");

    let ps_poll_1 = read_tx_mpdu(ctrl);
    assert_eq!(ps_poll_1[0], 0xA4, "expected PS-Poll control frame");
    assert_eq!(ps_poll_1[1] & 0x10, 0x10, "PS-Poll must have PM=1");

    // Unicast frame 1 with More Data = 1 -> STA sends second PS-Poll.
    let (uc1, uc1_len) = wrap_fromds_ccmp_more_data(
        (STA_MAC, AP_BSSID, PEER_MAC),
        20,
        true,
        &ptk.tk,
        0,
        1,
        b"UCAST1",
    );
    ctrl.push_mock_rx_mpdu(&uc1[..uc1_len], -50).expect("uc1");
    now += 1;
    ctrl.poll(now).expect("poll uc1");
    assert!(host_mock_snapshot().rx_enabled);
    let ps_poll_2 = read_tx_mpdu(ctrl);
    assert_eq!(
        ps_poll_2[0], 0xA4,
        "STA must loop PS-Poll when More Data == 1"
    );

    // Unicast frame 2 with More Data = 0 -> STA returns to sleep.
    let (uc2, uc2_len) = wrap_fromds_ccmp_more_data(
        (STA_MAC, AP_BSSID, PEER_MAC),
        21,
        false,
        &ptk.tk,
        0,
        2,
        b"UCAST2",
    );
    ctrl.push_mock_rx_mpdu(&uc2[..uc2_len], -50).expect("uc2");
    now += 1;
    ctrl.poll(now).expect("poll uc2");
    assert!(
        !host_mock_snapshot().rx_enabled,
        "STA must return to sleep after unicast More Data == 0"
    );

    // Drain RX frames on StaNetDevice to confirm delivery.
    let mut rx_count = 0usize;
    {
        let (mut dev, _ap_dev) = ctrl.split_devices();
        while let Some((rx, _tx)) = dev.receive(Instant::from_millis(now as i64)) {
            rx.consume(|buf| {
                assert!(!buf.is_empty());
                rx_count += 1;
            });
        }
    }
    assert_eq!(rx_count, 4, "expected 2 multicast + 2 unicast frames");

    // 3. Outgoing TX while sleeping wakes PHY and sends Null-Data(PM=0).
    {
        let (mut dev, _ap_dev) = ctrl.split_devices();
        let tx_tok = dev
            .transmit(Instant::from_millis(now as i64))
            .expect("tx token");
        tx_tok.consume(42, |buf| {
            buf[0..6].copy_from_slice(&PEER_MAC);
            buf[6..12].copy_from_slice(&STA_MAC);
            buf[12..14].copy_from_slice(&[0x08, 0x00]);
        });
    }
    now += 1;
    ctrl.poll(now).expect("poll tx wakeup");
    assert!(
        host_mock_snapshot().rx_enabled,
        "TX while sleeping must wake PHY"
    );

    ctrl.shutdown();
}

#[test]
fn modem_sleep_maximum_listen_interval_and_uapsd_trigger() {
    let _guard = HOST_MOCK_TEST_LOCK.lock().expect("lock host phy");
    host_mock_reset();
    host_mock_set_phy_enabled(true);

    let mut bus = MockWifiMmioBus::new();
    bus.auto_init_3d24 = true;
    bus.auto_tx_done = true;
    bus.auto_tx_status = 0;

    let mut boxed = Box::<WifiController<MockWifiMmioBus>>::new_uninit();
    WifiController::init_in_place(&mut boxed, bus);
    // SAFETY: `boxed` is fully initialized and stays at a fixed heap address.
    let mut ctrl_box = unsafe { boxed.assume_init() };
    let ctrl = &mut *ctrl_box;
    // SAFETY: `ctrl` heap allocation is never moved for the duration of this test.
    unsafe { Pin::new_unchecked(&mut *ctrl) }
        .init_pinned(Some(STA_MAC))
        .expect("init");

    let mut now = 1_000u64;
    let (ptk, _gtk, ap_rsn, ap_rsn_len) = associate_wpa2_sta(ctrl, &mut now);
    set_mock_tsf_us(ctrl, 0);

    // Configure Maximum power save with listen_interval = 3 and U-APSD AC_VO (mask 0x01).
    ctrl.set_power_save_mode(PowerSaveMode::Maximum);
    ctrl.set_ps_listen_interval(3);
    ctrl.set_uapsd_ac_mask(0x01);

    now += 100;
    ctrl.poll(now).expect("poll max sleep");
    let null_pm1 = read_tx_mpdu(ctrl);
    assert_eq!(null_pm1[0], 0x48);
    assert_eq!(null_pm1[1] & 0x10, 0x10);
    assert!(!host_mock_snapshot().rx_enabled);

    // Wake target in Maximum mode with listen_interval=3 should be ~3 * 102_400 - 2_000 = 305_200 us.
    let armed_tbtt = ctrl.lmac().tbtt_target_tsf_us().expect("armed TBTT");
    assert_eq!(armed_tbtt, 3 * 102_400 - 2_000);

    set_mock_tsf_us(ctrl, armed_tbtt);
    now += 300;
    ctrl.poll(now).expect("poll wake");
    assert!(host_mock_snapshot().rx_enabled);

    // Beacon with unicast buffered -> U-APSD enabled -> QoS Null-Data (PM=1, subtype 0xC8) trigger!
    let bcn_tsf = armed_tbtt + 2_000;
    set_mock_tsf_us(ctrl, bcn_tsf);
    let (bcn, bcn_len) = build_beacon_with_tim(
        AP_BSSID,
        SSID,
        1,
        &ap_rsn[..ap_rsn_len],
        bcn_tsf,
        100,
        Some((0, 3, false, 1)),
    );
    ctrl.push_mock_rx_mpdu(&bcn[..bcn_len], -50)
        .expect("beacon");
    now += 2;
    ctrl.poll(now).expect("poll uapsd trigger");

    let trigger = read_tx_mpdu(ctrl);
    assert_eq!(
        trigger[0], 0xC8,
        "U-APSD trigger must be QoS Null-Data (FC0=0xC8)"
    );
    assert_eq!(trigger[1] & 0x10, 0x10, "U-APSD trigger must have PM=1");
    assert_eq!(
        trigger[24] & 0x0F,
        6,
        "AC_VO U-APSD trigger must carry TID 6"
    );

    // Deliver unicast frame with More Data = 0 -> return to sleep.
    let (uc, uc_len) = wrap_fromds_ccmp_more_data(
        (STA_MAC, AP_BSSID, PEER_MAC),
        30,
        false,
        &ptk.tk,
        0,
        1,
        b"UAPSD_DATA",
    );
    ctrl.push_mock_rx_mpdu(&uc[..uc_len], -50).expect("uc");
    now += 1;
    ctrl.poll(now).expect("poll uc");
    assert!(!host_mock_snapshot().rx_enabled);

    ctrl.shutdown();
}
