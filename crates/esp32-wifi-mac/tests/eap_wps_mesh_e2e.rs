//! End-to-end integration tests for 802.1X EAP-TLS/PEAP/TTLS -> `set_pmk`,
//! WPS, DPP, WAPI, and `esp32-wifi-mesh` tree routing/self-healing.

#[cfg(any(feature = "enterprise-eap", feature = "wps-dpp", feature = "wapi"))]
use esp32_wifi_mac::frames_80211::parse_80211_header;
use esp32_wifi_mac::phy_bridge::{host_mock_reset, host_mock_snapshot};
use esp32_wifi_mac::regs::WifiPhyRate;
use esp32_wifi_mac::{ApConfig, ApError, ApMacCore, ApTxSink};
#[cfg(any(feature = "enterprise-eap", feature = "wps-dpp", feature = "wapi"))]
use esp32_wifi_mac::{
    StaAuthThreshold, StaConnectConfig, StaError, StaMacCore, StaState, StaTxSink,
};

#[cfg(feature = "enterprise-eap")]
use esp32_eap::{
    eap_peap::PeapServer,
    eap_tls::EapTlsSession,
    eap_ttls::EapTtlsServer,
    eapol::{
        build_eap, build_eapol, parse_eap, parse_eapol, EapCode, EapType, EapolPacketType,
        EAPOL_VERSION_1,
    },
    tls_min::{TlsConfig, TlsRole},
    EapClientConfig, EapMethod, TtlsPhase2,
};
#[cfg(feature = "enterprise-eap")]
use esp32_wpa2::{
    crypto::aes::aes_wrap,
    crypto::hash::hmac_sha1_vector,
    ie::{gen_wpa_ie, WPA_CIPHER_CCMP, WPA_KEY_MGMT_IEEE8021X, WPA_PROTO_RSN},
    kdf::{wpa_pmk_to_ptk, Ptk},
};

#[cfg(feature = "wps-dpp")]
use esp32_wpa2::wps_dpp::{
    build_dpp_action_frame, parse_dpp_action_frame, DppBootstrapInfo, DppConfigObject,
    DppConfigurator, DppEnrollee, DppFrameType, WpsCredential, WpsMode, WpsRegistrar,
};

#[cfg(feature = "wapi")]
use esp32_wpa2::{
    crypto::hash::sha256_vector,
    wapi::{build_wai_packet, parse_wai_packet, wapi_derive_bk_psk, WaiSubtype},
};

use esp32_wifi_mesh::{
    MeshDirection, MeshFrame, MeshFrameHeader, MeshIe, MeshRole, MeshRouter, MeshTopology,
    NeighborCandidate, NodeState, RouteAction,
};

#[cfg(any(feature = "enterprise-eap", feature = "wps-dpp", feature = "wapi"))]
const STA_MAC: [u8; 6] = [0xD4, 0xD4, 0xDA, 0x5B, 0xD4, 0xEC];
#[cfg(any(feature = "enterprise-eap", feature = "wps-dpp", feature = "wapi"))]
const AP_BSSID: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
#[cfg(any(feature = "enterprise-eap", feature = "wps-dpp", feature = "wapi"))]
const TEST_SSID: &[u8] = b"EnterpriseMeshNet";

static HOST_MOCK_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(any(feature = "enterprise-eap", feature = "wps-dpp", feature = "wapi"))]
struct CaptureStaSink {
    tx_frames: Vec<Vec<u8>>,
    channel: u8,
    rng: u32,
}

#[cfg(any(feature = "enterprise-eap", feature = "wps-dpp", feature = "wapi"))]
impl CaptureStaSink {
    fn new() -> Self {
        Self {
            tx_frames: Vec::new(),
            channel: 1,
            rng: 0x1357_2468,
        }
    }
}

#[cfg(any(feature = "enterprise-eap", feature = "wps-dpp", feature = "wapi"))]
impl StaTxSink for CaptureStaSink {
    fn send_mpdu(
        &mut self,
        mpdu: &[u8],
        _rate: WifiPhyRate,
        _wait_ack: bool,
        _now_ms: u64,
    ) -> Result<(), StaError> {
        self.tx_frames.push(mpdu.to_vec());
        Ok(())
    }

    fn on_channel_switch(&mut self, channel: u8) -> Result<(), StaError> {
        self.channel = channel;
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

struct CaptureApSink {
    tx_frames: Vec<Vec<u8>>,
}

impl CaptureApSink {
    fn new() -> Self {
        Self {
            tx_frames: Vec::new(),
        }
    }
}

impl ApTxSink for CaptureApSink {
    fn send_mpdu(
        &mut self,
        mpdu: &[u8],
        _rate: WifiPhyRate,
        _wait_ack: bool,
    ) -> Result<(), ApError> {
        self.tx_frames.push(mpdu.to_vec());
        Ok(())
    }
}

#[cfg(any(feature = "enterprise-eap", feature = "wps-dpp", feature = "wapi"))]
fn build_beacon(bssid: [u8; 6], ssid: &[u8], ch: u8, rsn: &[u8]) -> ([u8; 160], usize) {
    let mut buf = [0u8; 160];
    buf[0] = 0x80;
    buf[4..10].fill(0xFF);
    buf[10..16].copy_from_slice(&bssid);
    buf[16..22].copy_from_slice(&bssid);
    buf[32] = 0x64;
    buf[34] = if rsn.is_empty() { 0x01 } else { 0x11 };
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
    (buf, pos)
}

#[cfg(any(feature = "enterprise-eap", feature = "wps-dpp", feature = "wapi"))]
fn build_auth_resp(bssid: [u8; 6], sta: [u8; 6]) -> [u8; 30] {
    let mut buf = [0u8; 30];
    buf[0] = 0xB0;
    buf[4..10].copy_from_slice(&sta);
    buf[10..16].copy_from_slice(&bssid);
    buf[16..22].copy_from_slice(&bssid);
    buf[26] = 0x02;
    buf
}

#[cfg(any(feature = "enterprise-eap", feature = "wps-dpp", feature = "wapi"))]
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

#[cfg(any(feature = "enterprise-eap", feature = "wps-dpp", feature = "wapi"))]
fn wrap_fromds_llc(
    bssid: [u8; 6],
    sta: [u8; 6],
    seq: u16,
    ethertype: [u8; 2],
    payload: &[u8],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(32 + payload.len());
    buf.push(0x08);
    buf.push(0x02); // FromDS
    buf.extend_from_slice(&[0x00, 0x00]);
    buf.extend_from_slice(&sta);
    buf.extend_from_slice(&bssid);
    buf.extend_from_slice(&bssid);
    buf.extend_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());
    buf.extend_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00]);
    buf.extend_from_slice(&ethertype);
    buf.extend_from_slice(payload);
    buf
}

#[cfg(any(feature = "enterprise-eap", feature = "wps-dpp", feature = "wapi"))]
fn associate_sta(
    sta: &mut StaMacCore,
    cfg: StaConnectConfig,
    rsn_ie: &[u8],
    sink: &mut CaptureStaSink,
) {
    let mut now = 1_000u64;
    sta.start_connect(cfg, now, sink).expect("start_connect");
    let (beacon, beacon_len) = build_beacon(AP_BSSID, TEST_SSID, 6, rsn_ie);
    for _step in 0..14 {
        now += 115;
        if sink.channel == 6 {
            let _ = sta.handle_rx_mpdu(&beacon[..beacon_len], -42, now, sink, |_| {});
        }
        sta.poll_tick(now, sink).expect("poll_tick");
        if sta.state() == StaState::AuthWait || sta.state() == StaState::AssocWait {
            break;
        }
    }
    assert_eq!(sta.state(), StaState::AuthWait);
    let auth = build_auth_resp(AP_BSSID, STA_MAC);
    let _ = sta.handle_rx_mpdu(&auth, -42, now + 10, sink, |_| {});
    assert_eq!(sta.state(), StaState::AssocWait);
    let assoc = build_assoc_resp(AP_BSSID, STA_MAC, 1);
    let _ = sta.handle_rx_mpdu(&assoc, -42, now + 20, sink, |_| {});
    let expected_state = if rsn_ie.is_empty() {
        StaState::Connected
    } else {
        StaState::FourWayWait
    };
    assert_eq!(sta.state(), expected_state);
    sink.tx_frames.clear();
}

#[cfg(feature = "enterprise-eap")]
fn complete_4way_with_pmk(
    sta: &mut StaMacCore,
    pmk: &[u8; 32],
    ap_rsn: &[u8],
    sink: &mut CaptureStaSink,
) {
    let anonce = [0xA1u8; 32];
    let mut m1 = [0u8; 99];
    m1[0] = 0x02;
    m1[1] = 0x03;
    m1[2..4].copy_from_slice(&95u16.to_be_bytes());
    m1[4] = 0x02;
    m1[5..7].copy_from_slice(&0x008Au16.to_be_bytes());
    m1[7..9].copy_from_slice(&16u16.to_be_bytes());
    m1[9..17].copy_from_slice(&1u64.to_be_bytes());
    m1[17..49].copy_from_slice(&anonce);

    let m1_mpdu = wrap_fromds_llc(AP_BSSID, STA_MAC, 100, [0x88, 0x8E], &m1);
    let _ = sta.handle_rx_mpdu(&m1_mpdu, -42, 2500, sink, |_| {});
    let m2_mpdu = sink.tx_frames.pop().expect("STA should emit EAPOL M2");
    let m2_parsed = parse_80211_header(&m2_mpdu).expect("M2 802.11 header");
    let m2_eapol = &m2_parsed.payload[8..];
    let mut snonce = [0u8; 32];
    snonce.copy_from_slice(&m2_eapol[17..49]);

    let ptk: Ptk = wpa_pmk_to_ptk(
        pmk,
        b"Pairwise key expansion",
        &STA_MAC,
        &AP_BSSID,
        &snonce,
        &anonce,
        false,
    );

    let gtk = [0x5Au8; 16];
    let mut kde = [0u8; 48];
    kde[..ap_rsn.len()].copy_from_slice(ap_rsn);
    let mut p = ap_rsn.len();
    kde[p..p + 24].copy_from_slice(&[
        0xDD, 22, 0x00, 0x0F, 0xAC, 0x01, 0x01, 0x00, gtk[0], gtk[1], gtk[2], gtk[3], gtk[4],
        gtk[5], gtk[6], gtk[7], gtk[8], gtk[9], gtk[10], gtk[11], gtk[12], gtk[13], gtk[14],
        gtk[15],
    ]);
    p += 24;
    if !p.is_multiple_of(8) {
        kde[p] = 0xDD;
        p += 1;
        while !p.is_multiple_of(8) {
            kde[p] = 0x00;
            p += 1;
        }
    }
    let wrapped_len = p + 8;
    let mut wrapped = [0u8; 64];
    aes_wrap(&ptk.kek, &kde[..p], &mut wrapped[..wrapped_len]).expect("aes_wrap");

    let total_eapol = 99 + wrapped_len;
    let mut m3 = vec![0u8; total_eapol];
    m3[0] = 0x02;
    m3[1] = 0x03;
    m3[2..4].copy_from_slice(&((total_eapol - 4) as u16).to_be_bytes());
    m3[4] = 0x02;
    m3[5..7].copy_from_slice(&0x13CAu16.to_be_bytes());
    m3[7..9].copy_from_slice(&16u16.to_be_bytes());
    m3[9..17].copy_from_slice(&2u64.to_be_bytes());
    m3[17..49].copy_from_slice(&anonce);
    m3[97..99].copy_from_slice(&(wrapped_len as u16).to_be_bytes());
    m3[99..total_eapol].copy_from_slice(&wrapped[..wrapped_len]);
    let mic = hmac_sha1_vector(&ptk.kck, &[&m3]);
    m3[81..97].copy_from_slice(&mic[..16]);

    let m3_mpdu = wrap_fromds_llc(AP_BSSID, STA_MAC, 101, [0x88, 0x8E], &m3);
    let _ = sta.handle_rx_mpdu(&m3_mpdu, -42, 2520, sink, |_| {});
    assert_eq!(sta.state(), StaState::Connected);
}

#[cfg(feature = "enterprise-eap")]
#[test]
fn e2e_enterprise_eap_tls_peap_ttls_set_pmk_and_4way_connect() {
    let _guard = HOST_MOCK_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    host_mock_reset();

    let mut rsn_ie = [0u8; 64];
    let rsn_len = gen_wpa_ie(
        WPA_PROTO_RSN,
        WPA_CIPHER_CCMP,
        WPA_CIPHER_CCMP,
        WPA_KEY_MGMT_IEEE8021X,
        0,
        0,
        &mut rsn_ie,
    )
    .expect("gen_wpa_ie");
    let rsn = &rsn_ie[..rsn_len];

    // 1) EAP-TLS -> set_pmk -> 4-way handshake -> Connected
    {
        let mut sta = StaMacCore::new(STA_MAC);
        let mut sink = CaptureStaSink::new();
        let eap_cfg = EapClientConfig {
            method: EapMethod::EapTls,
            identity: b"device@example.com",
            client_cert_der: Some(b"\x30\x00"),
            client_key_der: Some(b"\x30\x00"),
            seed_entropy: [0x11; 32],
            ..Default::default()
        };
        sta.set_eap_config(&eap_cfg);
        let mut sta_cfg = StaConnectConfig::from_slices(TEST_SSID, b"unused-eap-pass", None, -100)
            .expect("sta_cfg");
        sta_cfg.auth_threshold = StaAuthThreshold::Enterprise;
        associate_sta(&mut sta, sta_cfg, rsn, &mut sink);

        let srv_tls = TlsConfig {
            require_client_cert: true,
            seed_entropy: [0x22; 32],
            ..Default::default()
        };
        let mut srv = EapTlsSession::new(TlsRole::Server, &srv_tls);

        let id_req = build_eapol(
            EAPOL_VERSION_1,
            EapolPacketType::EapPacket,
            &build_eap(EapCode::Request, 1, Some(EapType::Identity), &[]),
        );
        let id_mpdu = wrap_fromds_llc(AP_BSSID, STA_MAC, 1, [0x88, 0x8E], &id_req);
        let _ = sta.handle_rx_mpdu(&id_mpdu, -42, 2100, &mut sink, |_| {});
        assert!(!sink.tx_frames.is_empty());
        sink.tx_frames.clear();

        let mut msg = build_eapol(
            EAPOL_VERSION_1,
            EapolPacketType::EapPacket,
            &srv.build_start_request(2),
        );
        for step in 0..16u16 {
            let mpdu = wrap_fromds_llc(AP_BSSID, STA_MAC, 10 + step, [0x88, 0x8E], &msg);
            let _ = sta.handle_rx_mpdu(&mpdu, -42, 2110 + u64::from(step), &mut sink, |_| {});
            let Some(resp_mpdu) = sink.tx_frames.pop() else {
                break;
            };
            let parsed = parse_80211_header(&resp_mpdu).expect("resp hdr");
            let eapol = parse_eapol(&parsed.payload[8..]).expect("resp eapol");
            let eap = parse_eap(eapol.body).expect("resp eap");
            let srv_eap = srv.step((3 + step) as u8, eap.data).expect("srv step");
            msg = build_eapol(EAPOL_VERSION_1, EapolPacketType::EapPacket, &srv_eap);
        }

        let msk = srv.msk().expect("EAP-TLS server MSK");
        let mut pmk = [0u8; 32];
        pmk.copy_from_slice(&msk[..32]);
        complete_4way_with_pmk(&mut sta, &pmk, rsn, &mut sink);
    }

    // 2) PEAPv0 (MSCHAPv2) -> set_pmk -> 4-way handshake -> Connected
    {
        let mut sta = StaMacCore::new(STA_MAC);
        let mut sink = CaptureStaSink::new();
        let eap_cfg = EapClientConfig {
            method: EapMethod::Peap,
            identity: b"anonymous",
            username: b"alice",
            password: b"s3cr3tPass!",
            seed_entropy: [0x33; 32],
            ..Default::default()
        };
        sta.set_eap_config(&eap_cfg);
        let mut sta_cfg = StaConnectConfig::from_slices(TEST_SSID, b"unused-eap-pass", None, -100)
            .expect("sta_cfg");
        sta_cfg.auth_threshold = StaAuthThreshold::Enterprise;
        associate_sta(&mut sta, sta_cfg, rsn, &mut sink);

        let srv_tls = TlsConfig {
            seed_entropy: [0x44; 32],
            ..Default::default()
        };
        let mut srv = PeapServer::new(&srv_tls, b"alice", b"s3cr3tPass!", [0x99; 16]);
        let mut msg = build_eapol(
            EAPOL_VERSION_1,
            EapolPacketType::EapPacket,
            &srv.build_start_request(1),
        );
        for step in 0..24u16 {
            let mpdu = wrap_fromds_llc(AP_BSSID, STA_MAC, 20 + step, [0x88, 0x8E], &msg);
            let _ = sta.handle_rx_mpdu(&mpdu, -42, 2200 + u64::from(step), &mut sink, |_| {});
            let Some(resp_mpdu) = sink.tx_frames.pop() else {
                break;
            };
            let parsed = parse_80211_header(&resp_mpdu).expect("resp hdr");
            let eapol = parse_eapol(&parsed.payload[8..]).expect("resp eapol");
            let eap = parse_eap(eapol.body).expect("resp eap");
            let srv_eap = srv.step((2 + step) as u8, eap.data).expect("peap step");
            msg = build_eapol(EAPOL_VERSION_1, EapolPacketType::EapPacket, &srv_eap);
        }

        let msk = srv.msk().expect("PEAP server MSK");
        let mut pmk = [0u8; 32];
        pmk.copy_from_slice(&msk[..32]);
        complete_4way_with_pmk(&mut sta, &pmk, rsn, &mut sink);
    }

    // 3) EAP-TTLS (MSCHAPv2) -> set_pmk -> 4-way handshake -> Connected
    {
        let mut sta = StaMacCore::new(STA_MAC);
        let mut sink = CaptureStaSink::new();
        let eap_cfg = EapClientConfig {
            method: EapMethod::EapTtls,
            identity: b"anonymous",
            username: b"bob",
            password: b"ttlsSecret42",
            ttls_phase2: TtlsPhase2::MschapV2,
            seed_entropy: [0x55; 32],
            ..Default::default()
        };
        sta.set_eap_config(&eap_cfg);
        let mut sta_cfg = StaConnectConfig::from_slices(TEST_SSID, b"unused-eap-pass", None, -100)
            .expect("sta_cfg");
        sta_cfg.auth_threshold = StaAuthThreshold::Enterprise;
        associate_sta(&mut sta, sta_cfg, rsn, &mut sink);

        let srv_tls = TlsConfig {
            seed_entropy: [0x66; 32],
            ..Default::default()
        };
        let mut srv = EapTtlsServer::new(&srv_tls, b"bob", b"ttlsSecret42");
        let mut msg = build_eapol(
            EAPOL_VERSION_1,
            EapolPacketType::EapPacket,
            &srv.build_start_request(1),
        );
        for step in 0..20u16 {
            let mpdu = wrap_fromds_llc(AP_BSSID, STA_MAC, 40 + step, [0x88, 0x8E], &msg);
            let _ = sta.handle_rx_mpdu(&mpdu, -42, 2300 + u64::from(step), &mut sink, |_| {});
            let Some(resp_mpdu) = sink.tx_frames.pop() else {
                break;
            };
            let parsed = parse_80211_header(&resp_mpdu).expect("resp hdr");
            let eapol = parse_eapol(&parsed.payload[8..]).expect("resp eapol");
            let eap = parse_eap(eapol.body).expect("resp eap");
            let srv_eap = srv.step((2 + step) as u8, eap.data).expect("ttls step");
            msg = build_eapol(EAPOL_VERSION_1, EapolPacketType::EapPacket, &srv_eap);
        }

        let msk = srv.msk().expect("TTLS server MSK");
        let mut pmk = [0u8; 32];
        pmk.copy_from_slice(&msk[..32]);
        complete_4way_with_pmk(&mut sta, &pmk, rsn, &mut sink);
    }
}

#[cfg(feature = "wps-dpp")]
#[test]
fn e2e_wps_pbc_enrollee_registrar_provisioning() {
    let _guard = HOST_MOCK_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    host_mock_reset();

    let mut sta = StaMacCore::new(STA_MAC);
    let mut sink = CaptureStaSink::new();
    sta.start_wps(WpsMode::Pbc, &[0x31; 32]).expect("start_wps");

    let mut ie_buf = [0u8; 64];
    let ie_len = sta.build_wps_probe_ie(false, &mut ie_buf).expect("wps ie");
    assert!(ie_len >= 6);
    assert_eq!(ie_buf[0], 0xDD);

    let sta_cfg = StaConnectConfig::from_slices(TEST_SSID, b"", None, -100).expect("sta_cfg");
    associate_sta(&mut sta, sta_cfg, &[], &mut sink);

    let mut cred = WpsCredential {
        ssid: [0u8; 32],
        ssid_len: b"ProvisionedSSID".len(),
        network_key: [0u8; 64],
        network_key_len: b"WpsProvisionedKey!".len(),
        auth_type: 0x0020,
        enc_type: 0x0008,
    };
    cred.ssid[..cred.ssid_len].copy_from_slice(b"ProvisionedSSID");
    cred.network_key[..cred.network_key_len].copy_from_slice(b"WpsProvisionedKey!");

    let mut registrar =
        WpsRegistrar::new(WpsMode::Pbc, [0x77; 16], &[0x42; 32], cred).expect("registrar");

    // 1. AP sends EAP-Request/Identity -> STA replies with WSC M1
    let mut id_req = vec![0u8; 9];
    id_req[0] = 0x01; // version
    id_req[1] = 0x00; // EAP-Packet
    id_req[2..4].copy_from_slice(&5u16.to_be_bytes());
    id_req[4] = 0x01; // EAP-Request
    id_req[5] = 0x01; // id
    id_req[6..8].copy_from_slice(&5u16.to_be_bytes());
    id_req[8] = 0x01; // Identity

    let mut next_eapol = id_req;
    for step in 0..10u16 {
        let mpdu = wrap_fromds_llc(AP_BSSID, STA_MAC, 60 + step, [0x88, 0x8E], &next_eapol);
        let _ = sta.handle_rx_mpdu(&mpdu, -42, 3000 + u64::from(step), &mut sink, |_| {});
        if sta.wps_connect_config().is_some() {
            break;
        }
        let resp_mpdu = sink.tx_frames.pop().expect("STA should emit WSC EAPOL");
        let parsed = parse_80211_header(&resp_mpdu).expect("resp hdr");
        let eapol = &parsed.payload[8..];
        let wsc_in = &eapol[18..];
        let mut wsc_out = [0u8; 512];
        let out_len = registrar
            .handle_message(wsc_in, &mut wsc_out)
            .expect("registrar handle_message");
        let total_eap = 14 + out_len;
        let mut eapol_req = vec![0u8; 4 + total_eap];
        eapol_req[0] = 0x01;
        eapol_req[1] = 0x00;
        eapol_req[2..4].copy_from_slice(&(total_eap as u16).to_be_bytes());
        eapol_req[4] = 0x01; // Request
        eapol_req[5] = (step + 2) as u8;
        eapol_req[6..8].copy_from_slice(&(total_eap as u16).to_be_bytes());
        eapol_req[8] = 254; // Expanded WSC
        eapol_req[9..12].copy_from_slice(&[0x00, 0x37, 0x2A]);
        eapol_req[12..16].copy_from_slice(&1u32.to_be_bytes());
        eapol_req[18..18 + out_len].copy_from_slice(&wsc_out[..out_len]);
        next_eapol = eapol_req;
    }

    let provisioned = sta
        .wps_connect_config()
        .expect("WPS should provision StaConnectConfig");
    assert_eq!(
        &provisioned.ssid[..provisioned.ssid_len],
        b"ProvisionedSSID"
    );
    assert_eq!(
        &provisioned.passphrase[..provisioned.passphrase_len],
        b"WpsProvisionedKey!"
    );
}

#[cfg(feature = "wps-dpp")]
#[test]
fn e2e_dpp_easy_connect_qr_auth_and_config() {
    let _guard = HOST_MOCK_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    host_mock_reset();

    let enrollee = DppEnrollee::new(&[0x51; 32], &[0x52; 32]).expect("DppEnrollee");
    let boot = enrollee.bootstrap_info(Some(STA_MAC), 6);
    let mut qr_buf = [0u8; 256];
    let qr_len = boot.to_qr_uri(&mut qr_buf).expect("to_qr_uri");
    let qr_str = core::str::from_utf8(&qr_buf[..qr_len]).expect("UTF-8 QR");
    let parsed_boot = DppBootstrapInfo::from_qr_uri(qr_str).expect("from_qr_uri");

    let mut cfgtr = DppConfigurator::new(&[0x61; 32], &parsed_boot).expect("DppConfigurator");

    let mut sta = StaMacCore::new(STA_MAC);
    let mut sink = CaptureStaSink::new();
    sta.set_dpp_enrollee(enrollee);

    let wrap_dpp_mgmt = |ftype: DppFrameType, payload: &[u8], seq: u16| -> Vec<u8> {
        let mut action = [0u8; 264];
        let alen = build_dpp_action_frame(ftype, payload, &mut action).expect("dpp action");
        let mut mpdu = vec![0u8; 24 + alen];
        mpdu[0] = 0xD0; // Management Action
        mpdu[4..10].copy_from_slice(&STA_MAC);
        mpdu[10..16].copy_from_slice(&AP_BSSID);
        mpdu[16..22].copy_from_slice(&AP_BSSID);
        mpdu[22..24].copy_from_slice(&(seq << 4).to_le_bytes());
        mpdu[24..24 + alen].copy_from_slice(&action[..alen]);
        mpdu
    };

    // 1. AuthRequest -> STA emits AuthResponse
    let mut buf = [0u8; 256];
    let req_len = cfgtr.build_auth_req(&mut buf).expect("build_auth_req");
    let _ = sta.handle_rx_mpdu(
        &wrap_dpp_mgmt(DppFrameType::AuthRequest, &buf[..req_len], 1),
        -40,
        100,
        &mut sink,
        |_| {},
    );
    let auth_resp_mpdu = sink.tx_frames.pop().expect("STA AuthResponse");
    let auth_resp_hdr = parse_80211_header(&auth_resp_mpdu).expect("hdr");
    let (ftype, resp_body) = parse_dpp_action_frame(auth_resp_hdr.payload).expect("dpp resp");
    assert_eq!(ftype, DppFrameType::AuthResponse);

    // 2. AuthConfirm -> STA emits ConfigRequest
    let mut conf_buf = [0u8; 256];
    let conf_len = cfgtr
        .handle_auth_resp(resp_body, &mut conf_buf)
        .expect("handle_auth_resp");
    let _ = sta.handle_rx_mpdu(
        &wrap_dpp_mgmt(DppFrameType::AuthConfirm, &conf_buf[..conf_len], 2),
        -40,
        110,
        &mut sink,
        |_| {},
    );
    let cfg_req_mpdu = sink.tx_frames.pop().expect("STA ConfigRequest");
    let cfg_req_hdr = parse_80211_header(&cfg_req_mpdu).expect("hdr");
    let (ftype, cfg_req_body) = parse_dpp_action_frame(cfg_req_hdr.payload).expect("dpp cfg req");
    assert_eq!(ftype, DppFrameType::ConfigRequest);

    let mut dpp_cfg_obj = DppConfigObject {
        ssid: [0u8; 32],
        ssid_len: b"DppEasyNet".len(),
        passphrase: [0u8; 64],
        passphrase_len: b"DppPassphrase99".len(),
    };
    dpp_cfg_obj.ssid[..dpp_cfg_obj.ssid_len].copy_from_slice(b"DppEasyNet");
    dpp_cfg_obj.passphrase[..dpp_cfg_obj.passphrase_len].copy_from_slice(b"DppPassphrase99");

    // 3. ConfigResponse -> STA stores DppConfigObject
    let mut cfg_resp_buf = [0u8; 256];
    let cfg_resp_len = cfgtr
        .handle_config_req(cfg_req_body, &dpp_cfg_obj, &mut cfg_resp_buf)
        .expect("handle_config_req");
    let _ = sta.handle_rx_mpdu(
        &wrap_dpp_mgmt(
            DppFrameType::ConfigResponse,
            &cfg_resp_buf[..cfg_resp_len],
            3,
        ),
        -40,
        120,
        &mut sink,
        |_| {},
    );

    let dpp_cfg = sta.dpp_config().expect("DPP config object");
    assert_eq!(dpp_cfg.ssid_bytes(), b"DppEasyNet");
    assert_eq!(dpp_cfg.passphrase_bytes(), b"DppPassphrase99");
}

#[cfg(feature = "wapi")]
#[test]
fn e2e_wapi_psk_wai_key_negotiation_and_connect() {
    let _guard = HOST_MOCK_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    host_mock_reset();

    let psk = b"wapi-psk-secret-123";
    let mut sta = StaMacCore::new(STA_MAC);
    let mut sink = CaptureStaSink::new();
    sta.set_wapi_psk(psk, AP_BSSID);

    let sta_cfg = StaConnectConfig::from_slices(TEST_SSID, b"", None, -100).expect("sta_cfg");
    associate_sta(&mut sta, sta_cfg, &[], &mut sink);

    let bk = wapi_derive_bk_psk(psk);
    let bkid_hash = sha256_vector(&[&bk, &AP_BSSID, &STA_MAC]);
    let mut bkaid = [0u8; 16];
    bkaid.copy_from_slice(&bkid_hash[..16]);

    // Build UnicastKeyNegReq: flags(1)+bkid(16)+usk_id(1)+addid(12)+ap_challenge(32)
    let ap_nonce = [0xABu8; 32];
    let mut ureq = [0u8; 62];
    ureq[1..17].copy_from_slice(&bkaid);
    ureq[17] = 0; // usk_id
    ureq[18..24].copy_from_slice(&AP_BSSID);
    ureq[24..30].copy_from_slice(&STA_MAC);
    ureq[30..62].copy_from_slice(&ap_nonce);

    let mut wai_buf = [0u8; 256];
    let wai_len = build_wai_packet(WaiSubtype::UnicastKeyNegReq, 1, &ureq, &mut wai_buf)
        .expect("build_wai_packet");
    let mpdu = wrap_fromds_llc(AP_BSSID, STA_MAC, 80, [0x88, 0xB4], &wai_buf[..wai_len]);
    let _ = sta.handle_rx_mpdu(&mpdu, -42, 4000, &mut sink, |_| {});

    let resp_mpdu = sink.tx_frames.pop().expect("STA UnicastKeyNegResp");
    let resp_hdr = parse_80211_header(&resp_mpdu).expect("resp hdr");
    let (hdr, _) = parse_wai_packet(&resp_hdr.payload[8..]).expect("parse WAI resp");
    assert_eq!(hdr.subtype, WaiSubtype::UnicastKeyNegResp);

    let conf_len = build_wai_packet(
        WaiSubtype::UnicastKeyNegConfirm,
        2,
        &[0u8; 20],
        &mut wai_buf,
    )
    .expect("build confirm");
    let conf_mpdu = wrap_fromds_llc(AP_BSSID, STA_MAC, 81, [0x88, 0xB4], &wai_buf[..conf_len]);
    let _ = sta.handle_rx_mpdu(&conf_mpdu, -42, 4010, &mut sink, |_| {});

    assert!(sta.wapi_unicast_key().is_some());
    assert_eq!(sta.state(), StaState::Connected);
}

#[test]
fn e2e_esp32_wifi_mesh_tree_routing_and_self_healing() {
    let _guard = HOST_MOCK_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    host_mock_reset();

    let mesh_id = [0x4D, 0x45, 0x53, 0x48, 0x01, 0x02];
    let root_mac = [0x02, 0x00, 0x00, 0x00, 0x01, 0x01];
    let node_mac = [0x02, 0x00, 0x00, 0x00, 0x01, 0x02];
    let leaf_mac = [0x02, 0x00, 0x00, 0x00, 0x01, 0x03];
    let ext_dst = [0x02, 0x00, 0x00, 0x00, 0x09, 0x99];

    // Drive SoftAP + MeshTopology + MeshRouter together.
    let ap_cfg = ApConfig::new_wpa2(root_mac, b"MeshRootAP", b"mesh-root-passphrase", 6);
    let mut root_ap = ApMacCore::new(ap_cfg).expect("ApMacCore::new");
    let mut ap_sink = CaptureApSink::new();
    root_ap.poll_tick(100, &mut ap_sink);
    assert!(!ap_sink.tx_frames.is_empty(), "Root AP should emit beacon");

    let mut root = MeshTopology::new(root_mac, mesh_id, 6, 4).expect("root topology");
    root.set_router_rssi(Some(-45)).expect("set_router_rssi");
    assert_eq!(
        root.elect_root_or_attach().expect("elect root"),
        MeshRole::Root
    );
    assert_eq!(root.state(), NodeState::Connected);

    let root_ie: MeshIe = root.build_ie(0).expect("build_ie");
    let mut ie_bytes = [0u8; 32];
    let ie_len = root_ie.encode(&mut ie_bytes).expect("encode MeshIe");
    let decoded_ie = MeshIe::decode(&ie_bytes[..ie_len]).expect("decode MeshIe");
    assert_eq!(decoded_ie.layer, 1);

    let mut node = MeshTopology::new(node_mac, mesh_id, 6, 4).expect("node topology");
    node.upsert_neighbor(NeighborCandidate {
        bssid: root_mac,
        mesh_id,
        layer: decoded_ie.layer,
        max_layer: decoded_ie.max_layer,
        rssi: -50,
        router_rssi: decoded_ie.root_rssi,
        root_addr: decoded_ie.root_addr,
        assoc_ap_count: decoded_ie.assoc_ap_count,
        capacity: decoded_ie.capacity,
    })
    .expect("observe root");
    assert_eq!(
        node.elect_root_or_attach().expect("attach root"),
        MeshRole::Node
    );
    assert_eq!(node.layer(), 2);

    // Register leaf as descendant on node and root, then verify upstream + downstream routing.
    node.add_descendant(leaf_mac, leaf_mac)
        .expect("node descendant");
    root.add_descendant(leaf_mac, node_mac)
        .expect("root descendant");

    let node_router = MeshRouter::new();
    let mut up_frame = MeshFrame::new(
        MeshFrameHeader {
            direction: MeshDirection::ToDS,
            src_mac: leaf_mac,
            dst_mac: node_mac,
            mesh_src: leaf_mac,
            mesh_dst: ext_dst,
            ttl: 8,
            seq: 1,
        },
        b"telemetry-up",
    )
    .expect("up_frame");
    assert_eq!(
        node_router.route_frame(&node, &mut up_frame),
        Ok(RouteAction::ForwardToParent { next_hop: root_mac })
    );

    let root_router = MeshRouter::new();
    let mut down_frame = MeshFrame::new(
        MeshFrameHeader {
            direction: MeshDirection::FromDS,
            src_mac: ext_dst,
            dst_mac: root_mac,
            mesh_src: ext_dst,
            mesh_dst: leaf_mac,
            ttl: 8,
            seq: 2,
        },
        b"command-down",
    )
    .expect("down_frame");
    assert_eq!(
        root_router.route_frame(&root, &mut down_frame),
        Ok(RouteAction::ForwardToChild { next_hop: node_mac })
    );

    // Self-healing on parent loss: node observes backup root, drops primary, and re-attaches.
    let backup_root = [0x02, 0x00, 0x00, 0x00, 0x01, 0x04];
    node.upsert_neighbor(NeighborCandidate {
        bssid: backup_root,
        mesh_id,
        layer: 1,
        max_layer: 6,
        rssi: -55,
        router_rssi: -48,
        root_addr: backup_root,
        assoc_ap_count: 0,
        capacity: 4,
    })
    .expect("observe backup");
    assert_eq!(
        node.handle_parent_disconnect().expect("parent disconnect"),
        MeshRole::Node
    );
    assert_eq!(node.parent_mac(), Some(backup_root));
    assert_eq!(node.state(), NodeState::Connected);

    let _snap = host_mock_snapshot();
}
