//! Pure-Rust `no_std` 802.1X EAPOL and EAP-TLS / PEAPv0 / EAP-TTLS / MSCHAPv2 supplicant.
//!
//! Produces a 64-byte Master Session Key (`MSK`), whose first 32 bytes (`&msk[..32]`) serve as
//! the WPA2/WPA3-Enterprise PMK.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod eap_peap;
pub mod eap_tls;
pub mod eap_ttls;
pub mod eapol;
pub mod mschapv2;
pub mod tls_min;
pub mod x509_min;

use alloc::vec::Vec;

use eap_peap::PeapClient;
use eap_tls::EapTlsSession;
use eap_ttls::EapTtlsClient;
use eapol::{
    build_eap_identity_response, build_eap_nak, build_eapol, build_eapol_start, parse_eap,
    parse_eapol, EapCode, EapType, EapolPacketType, EAPOL_VERSION_1,
};
use tls_min::{TlsConfig, TlsRole};

/// Errors returned by the 802.1X EAP supplicant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EapError {
    MalformedPacket,
    UnsupportedMethod,
    TlsHandshakeFailed,
    InvalidCertificate,
    CertificateExpired,
    DomainMismatch,
    AuthenticationFailed,
    NotEstablished,
}

/// Inner Phase-2 authentication method for EAP-TTLS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TtlsPhase2 {
    Pap,
    Chap,
    #[default]
    MschapV2,
}

/// Preferred outer EAP method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EapMethod {
    #[default]
    EapTls,
    Peap,
    EapTtls,
}

/// Configuration for the 802.1X EAP client, matching `esp_eap_client_*` semantics.
#[derive(Debug, Clone)]
pub struct EapClientConfig<'a> {
    pub method: EapMethod,
    pub identity: &'a [u8],
    pub username: &'a [u8],
    pub password: &'a [u8],
    pub ca_cert_der: Option<&'a [u8]>,
    pub client_cert_der: Option<&'a [u8]>,
    pub client_key_der: Option<&'a [u8]>,
    pub domain_match: Option<&'a str>,
    pub disable_time_check: bool,
    pub ttls_phase2: TtlsPhase2,
    pub suite_b_192: bool,
    pub now_unix: Option<u64>,
    pub seed_entropy: [u8; 32],
}

impl<'a> Default for EapClientConfig<'a> {
    fn default() -> Self {
        Self {
            method: EapMethod::EapTls,
            identity: b"anonymous",
            username: b"",
            password: b"",
            ca_cert_der: None,
            client_cert_der: None,
            client_key_der: None,
            domain_match: None,
            disable_time_check: true,
            ttls_phase2: TtlsPhase2::MschapV2,
            suite_b_192: false,
            now_unix: None,
            seed_entropy: [0x3C; 32],
        }
    }
}

#[derive(Debug, Clone)]
enum ActiveMethod {
    None,
    Tls(EapTlsSession),
    Peap(PeapClient),
    Ttls(EapTtlsClient),
}

/// High-level 802.1X EAP supplicant state machine.
#[derive(Debug, Clone)]
pub struct EapClient {
    preferred_method: EapMethod,
    identity: Vec<u8>,
    username: Vec<u8>,
    password: Vec<u8>,
    ca_cert_der: Option<Vec<u8>>,
    client_cert_der: Option<Vec<u8>>,
    client_key_der: Option<Vec<u8>>,
    domain_match: Option<alloc::string::String>,
    disable_time_check: bool,
    ttls_phase2: TtlsPhase2,
    suite_b_192: bool,
    now_unix: Option<u64>,
    seed_entropy: [u8; 32],
    active: ActiveMethod,
    msk: Option<[u8; 64]>,
    succeeded: bool,
    failed: bool,
}

impl EapClient {
    /// Create a new 802.1X EAP supplicant from `EapClientConfig`.
    pub fn new(cfg: &EapClientConfig<'_>) -> Self {
        Self {
            preferred_method: cfg.method,
            identity: cfg.identity.to_vec(),
            username: cfg.username.to_vec(),
            password: cfg.password.to_vec(),
            ca_cert_der: cfg.ca_cert_der.map(|b| b.to_vec()),
            client_cert_der: cfg.client_cert_der.map(|b| b.to_vec()),
            client_key_der: cfg.client_key_der.map(|b| b.to_vec()),
            domain_match: cfg.domain_match.map(alloc::string::String::from),
            disable_time_check: cfg.disable_time_check,
            ttls_phase2: cfg.ttls_phase2,
            suite_b_192: cfg.suite_b_192,
            now_unix: cfg.now_unix,
            seed_entropy: cfg.seed_entropy,
            active: ActiveMethod::None,
            msk: None,
            succeeded: false,
            failed: false,
        }
    }

    /// Build an initial `EAPOL-Start` frame.
    pub fn start_eapol(&self) -> Vec<u8> {
        build_eapol_start()
    }

    /// Process an incoming raw EAPOL frame (EtherType `0x888E` payload) and optionally
    /// return an outgoing EAPOL response frame.
    pub fn handle_eapol(&mut self, eapol_bytes: &[u8]) -> Result<Option<Vec<u8>>, EapError> {
        let frame = parse_eapol(eapol_bytes)?;
        if frame.packet_type != EapolPacketType::EapPacket {
            return Ok(None);
        }
        let resp_eap = self.handle_eap(frame.body)?;
        Ok(resp_eap.map(|body| build_eapol(EAPOL_VERSION_1, EapolPacketType::EapPacket, &body)))
    }

    /// Process an incoming raw EAP packet and optionally return an outgoing EAP packet.
    pub fn handle_eap(&mut self, eap_bytes: &[u8]) -> Result<Option<Vec<u8>>, EapError> {
        let pkt = parse_eap(eap_bytes)?;
        match pkt.code {
            EapCode::Success => {
                self.sync_msk();
                self.succeeded = true;
                Ok(None)
            }
            EapCode::Failure => {
                self.failed = true;
                Err(EapError::AuthenticationFailed)
            }
            EapCode::Request => {
                let Some(eap_type) = pkt.eap_type else {
                    return Err(EapError::MalformedPacket);
                };
                match eap_type {
                    EapType::Identity => Ok(Some(build_eap_identity_response(
                        pkt.identifier,
                        &self.identity,
                    ))),
                    EapType::EapTls => {
                        if !matches!(self.active, ActiveMethod::Tls(_)) {
                            if self.preferred_method != EapMethod::EapTls {
                                return Ok(Some(build_eap_nak(
                                    pkt.identifier,
                                    self.preferred_eap_type(),
                                )));
                            }
                            let tls_cfg = self.make_tls_config();
                            self.active =
                                ActiveMethod::Tls(EapTlsSession::new(TlsRole::Client, &tls_cfg));
                        }
                        let ActiveMethod::Tls(ref mut sess) = self.active else {
                            return Err(EapError::UnsupportedMethod);
                        };
                        let resp = sess.step(pkt.identifier, pkt.data)?;
                        self.sync_msk();
                        Ok(Some(resp))
                    }
                    EapType::Peap => {
                        if !matches!(self.active, ActiveMethod::Peap(_)) {
                            let tls_cfg = self.make_tls_config();
                            let peer_ch = esp32_wpa2::crypto::sha256(&self.seed_entropy);
                            let mut ch16 = [0u8; 16];
                            ch16.copy_from_slice(&peer_ch[..16]);
                            self.active = ActiveMethod::Peap(PeapClient::new(
                                &tls_cfg,
                                &self.username,
                                &self.password,
                                ch16,
                            ));
                        }
                        let ActiveMethod::Peap(ref mut sess) = self.active else {
                            return Err(EapError::UnsupportedMethod);
                        };
                        let resp = sess.step(pkt.identifier, pkt.data)?;
                        self.sync_msk();
                        Ok(Some(resp))
                    }
                    EapType::EapTtls => {
                        if !matches!(self.active, ActiveMethod::Ttls(_)) {
                            let tls_cfg = self.make_tls_config();
                            let peer_ch = esp32_wpa2::crypto::sha256(&self.seed_entropy);
                            let mut ch16 = [0u8; 16];
                            ch16.copy_from_slice(&peer_ch[..16]);
                            self.active = ActiveMethod::Ttls(EapTtlsClient::new(
                                &tls_cfg,
                                self.ttls_phase2,
                                &self.username,
                                &self.password,
                                ch16,
                            ));
                        }
                        let ActiveMethod::Ttls(ref mut sess) = self.active else {
                            return Err(EapError::UnsupportedMethod);
                        };
                        let resp = sess.step(pkt.identifier, pkt.data)?;
                        self.sync_msk();
                        Ok(Some(resp))
                    }
                    _ => Ok(Some(build_eap_nak(
                        pkt.identifier,
                        self.preferred_eap_type(),
                    ))),
                }
            }
            EapCode::Response => Err(EapError::MalformedPacket),
        }
    }

    fn preferred_eap_type(&self) -> EapType {
        match self.preferred_method {
            EapMethod::EapTls => EapType::EapTls,
            EapMethod::Peap => EapType::Peap,
            EapMethod::EapTtls => EapType::EapTtls,
        }
    }

    fn make_tls_config(&self) -> TlsConfig<'_> {
        TlsConfig {
            ca_cert_der: self.ca_cert_der.as_deref(),
            cert_der: self.client_cert_der.as_deref(),
            domain_match: self.domain_match.as_deref(),
            disable_time_check: self.disable_time_check,
            now_unix: self.now_unix,
            require_client_cert: false,
            suite_b_192: self.suite_b_192,
            seed_entropy: self.seed_entropy,
        }
    }

    fn sync_msk(&mut self) {
        let msk = match &self.active {
            ActiveMethod::Tls(s) => s.msk().copied(),
            ActiveMethod::Peap(s) => s.msk().copied(),
            ActiveMethod::Ttls(s) => s.msk().copied(),
            ActiveMethod::None => None,
        };
        if msk.is_some() {
            self.msk = msk;
        }
    }

    /// Return the 64-byte Master Session Key (`MSK`) once derived.
    pub fn msk(&self) -> Option<&[u8; 64]> {
        self.msk.as_ref()
    }

    /// Return the 32-byte Pairwise Master Key (`&MSK[..32]`) for `WpaStaStateMachine::set_pmk`.
    pub fn pmk(&self) -> Option<[u8; 32]> {
        self.msk.map(|m| {
            let mut pmk = [0u8; 32];
            pmk.copy_from_slice(&m[..32]);
            pmk
        })
    }

    pub fn is_succeeded(&self) -> bool {
        self.succeeded
    }

    pub fn is_failed(&self) -> bool {
        self.failed
    }

    /// Reference client private key DER if configured.
    pub fn has_client_key(&self) -> bool {
        self.client_key_der.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eap_peap::PeapServer;
    use crate::eap_ttls::EapTtlsServer;
    use crate::eapol::build_eap;

    #[test]
    fn eap_tls_loopback_msk_derivation() {
        let client_cfg = EapClientConfig {
            method: EapMethod::EapTls,
            identity: b"device@example.com",
            client_cert_der: Some(b"\x30\x00"),
            client_key_der: Some(b"\x30\x00"),
            seed_entropy: [0x11; 32],
            ..Default::default()
        };
        let mut supplicant = EapClient::new(&client_cfg);

        let srv_tls_cfg = TlsConfig {
            require_client_cert: true,
            seed_entropy: [0x22; 32],
            ..Default::default()
        };
        let mut authenticator = EapTlsSession::new(TlsRole::Server, &srv_tls_cfg);

        // 1. Supplicant sends EAPOL-Start
        let start = supplicant.start_eapol();
        assert_eq!(
            parse_eapol(&start).expect("start").packet_type,
            EapolPacketType::Start
        );

        // 2. Authenticator sends EAP-Request/Identity
        let id_req = build_eapol(
            EAPOL_VERSION_1,
            EapolPacketType::EapPacket,
            &build_eap(EapCode::Request, 1, Some(EapType::Identity), &[]),
        );
        let id_resp = supplicant
            .handle_eapol(&id_req)
            .expect("id req")
            .expect("id resp");
        let parsed_id = parse_eap(parse_eapol(&id_resp).expect("eapol").body).expect("eap");
        assert_eq!(parsed_id.data, b"device@example.com");

        // 3. Authenticator sends EAP-TLS Start -> loop until EAP-Success
        let mut msg_from_srv = build_eapol(
            EAPOL_VERSION_1,
            EapolPacketType::EapPacket,
            &authenticator.build_start_request(2),
        );
        let mut next_id = 3u8;

        for _ in 0..16 {
            let resp_opt = supplicant.handle_eapol(&msg_from_srv).expect("client step");
            let Some(resp_eapol) = resp_opt else {
                break;
            };
            let resp_eap = parse_eap(parse_eapol(&resp_eapol).expect("eapol").body).expect("eap");
            let srv_eap = authenticator
                .step(next_id, resp_eap.data)
                .expect("server step");
            next_id = next_id.wrapping_add(1);
            msg_from_srv = build_eapol(EAPOL_VERSION_1, EapolPacketType::EapPacket, &srv_eap);
        }

        assert!(supplicant.is_succeeded());
        let client_msk = supplicant.msk().expect("client MSK");
        let server_msk = authenticator.msk().expect("server MSK");
        assert_eq!(client_msk, server_msk);
        assert_eq!(supplicant.pmk().expect("PMK"), client_msk[..32]);
    }

    #[test]
    fn peapv0_mschapv2_loopback_msk_derivation() {
        let client_cfg = EapClientConfig {
            method: EapMethod::Peap,
            identity: b"anonymous",
            username: b"alice",
            password: b"s3cr3tPass!",
            seed_entropy: [0x33; 32],
            ..Default::default()
        };
        let mut supplicant = EapClient::new(&client_cfg);

        let srv_tls_cfg = TlsConfig {
            seed_entropy: [0x44; 32],
            ..Default::default()
        };
        let mut authenticator = PeapServer::new(&srv_tls_cfg, b"alice", b"s3cr3tPass!", [0x99; 16]);

        let mut msg_from_srv = authenticator.build_start_request(1);
        let mut next_id = 2u8;

        for _ in 0..24 {
            let resp_opt = supplicant.handle_eap(&msg_from_srv).expect("peap client");
            let Some(resp_eap) = resp_opt else {
                break;
            };
            let parsed = parse_eap(&resp_eap).expect("eap");
            msg_from_srv = authenticator
                .step(next_id, parsed.data)
                .expect("peap server");
            next_id = next_id.wrapping_add(1);
        }

        assert!(supplicant.is_succeeded());
        assert_eq!(
            supplicant.msk().expect("client PEAP MSK"),
            authenticator.msk().expect("server PEAP MSK")
        );
    }

    #[test]
    fn eap_ttls_pap_chap_mschapv2_loopback_msk_derivation() {
        for phase2 in [TtlsPhase2::Pap, TtlsPhase2::Chap, TtlsPhase2::MschapV2] {
            let client_cfg = EapClientConfig {
                method: EapMethod::EapTtls,
                identity: b"anonymous",
                username: b"bob",
                password: b"ttlsSecret42",
                ttls_phase2: phase2,
                seed_entropy: [0x55; 32],
                ..Default::default()
            };
            let mut supplicant = EapClient::new(&client_cfg);

            let srv_tls_cfg = TlsConfig {
                seed_entropy: [0x66; 32],
                ..Default::default()
            };
            let mut authenticator = EapTtlsServer::new(&srv_tls_cfg, b"bob", b"ttlsSecret42");

            let mut msg_from_srv = authenticator.build_start_request(1);
            let mut next_id = 2u8;

            for _ in 0..20 {
                let resp_opt = supplicant.handle_eap(&msg_from_srv).expect("ttls client");
                let Some(resp_eap) = resp_opt else {
                    break;
                };
                let parsed = parse_eap(&resp_eap).expect("eap");
                msg_from_srv = authenticator
                    .step(next_id, parsed.data)
                    .expect("ttls server");
                next_id = next_id.wrapping_add(1);
            }

            assert!(supplicant.is_succeeded(), "TTLS failed for {phase2:?}");
            assert_eq!(
                supplicant.msk().expect("client TTLS MSK"),
                authenticator.msk().expect("server TTLS MSK"),
                "MSK mismatch for {phase2:?}"
            );
        }
    }
}
