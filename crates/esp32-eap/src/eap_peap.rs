//! PEAPv0 (Protected EAP) supplicant and loopback authenticator with inner EAP-MSCHAPv2.
#![deny(unsafe_code)]

use alloc::vec::Vec;

use crate::eap_tls::{build_tls_eap_payload, EapTlsSession, TlsEapTunnel, FLAG_START};
use crate::eapol::{build_eap, build_eap_identity_response, parse_eap, EapCode, EapType};
use crate::mschapv2::{
    build_mschapv2_challenge_request, build_mschapv2_response, build_mschapv2_success_request,
    generate_authenticator_response, generate_nt_response, parse_mschapv2_challenge,
    verify_authenticator_response, MschapV2OpCode,
};
use crate::tls_min::{TlsConfig, TlsRole};
use crate::EapError;

// PEAPv0 Result TLV (RFC 5281 / draft-kamath-pppext-peapv0):
// Mandatory bit (0x8000) | Type 3 (Result TLV) -> 0x8003, Length 2, Value: 1 = Success, 2 = Failure.
const PEAP_TLV_RESULT: u16 = 0x8003;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PeapPhase {
    TlsTunnel,
    InnerAuth,
    TlvResult,
    Complete,
}

/// PEAPv0 client session.
#[derive(Debug, Clone)]
pub struct PeapClient {
    tunnel: TlsEapTunnel,
    phase: PeapPhase,
    username: Vec<u8>,
    password: Vec<u8>,
    peer_challenge: [u8; 16],
    last_auth_challenge: Option<[u8; 16]>,
    last_nt_response: Option<[u8; 24]>,
    msk: Option<[u8; 64]>,
}

impl PeapClient {
    pub fn new(
        cfg: &TlsConfig<'_>,
        username: &[u8],
        password: &[u8],
        peer_challenge: [u8; 16],
    ) -> Self {
        Self {
            tunnel: TlsEapTunnel::new(TlsRole::Client, cfg),
            phase: PeapPhase::TlsTunnel,
            username: username.to_vec(),
            password: password.to_vec(),
            peer_challenge,
            last_auth_challenge: None,
            last_nt_response: None,
            msk: None,
        }
    }

    /// Process an incoming `EAP-Request/PEAP` body and produce `EAP-Response/PEAP`.
    pub fn step(&mut self, identifier: u8, data: &[u8]) -> Result<Vec<u8>, EapError> {
        let complete = self.tunnel.feed_rx_payload(data)?;
        if !complete {
            let ack = build_tls_eap_payload(0, None, &[]);
            return Ok(build_eap(
                EapCode::Response,
                identifier,
                Some(EapType::Peap),
                &ack,
            ));
        }

        if self.phase == PeapPhase::TlsTunnel {
            self.tunnel.queue_outgoing_tls();
            if self.tunnel.tls.is_established() {
                let exported =
                    self.tunnel
                        .tls
                        .export_keying_material(b"client EAP encryption", None, 64)?;
                let mut msk = [0u8; 64];
                msk.copy_from_slice(&exported);
                self.msk = Some(msk);
                self.phase = PeapPhase::InnerAuth;
            }
        }

        let app_rx = self.tunnel.tls.take_app_data();
        if !app_rx.is_empty() {
            let inner_resp = self.handle_inner_eap(&app_rx)?;
            self.tunnel.tls.send_app_data(&inner_resp)?;
            self.tunnel.queue_outgoing_tls();
        }

        let payload = self.tunnel.next_tx_payload();
        Ok(build_eap(
            EapCode::Response,
            identifier,
            Some(EapType::Peap),
            &payload,
        ))
    }

    fn handle_inner_eap(&mut self, inner: &[u8]) -> Result<Vec<u8>, EapError> {
        // Check for PEAPv0 Result TLV (Type 33 = 0x21 or raw TLV)
        if inner.len() >= 6 && inner[0] == 0x21 {
            // Full EAP packet wrapping TLV: [code, id, len_hi, len_lo, 33, ...]
            return self.handle_tlv_payload(&inner[5..]);
        }
        if let Ok(pkt) = parse_eap(inner) {
            match pkt.eap_type {
                Some(EapType::Identity) => {
                    return Ok(build_eap_identity_response(pkt.identifier, &self.username));
                }
                Some(EapType::MschapV2) => {
                    return self.handle_inner_mschapv2(pkt.identifier, pkt.data);
                }
                Some(EapType::Other(33)) => {
                    return self.handle_tlv_payload(pkt.data);
                }
                _ => return Err(EapError::UnsupportedMethod),
            }
        }
        // PEAPv0 abbreviated inner EAP (starts directly with EAP Type byte)
        if !inner.is_empty() && inner[0] == u8::from(EapType::Identity) {
            return Ok(build_eap_identity_response(0, &self.username));
        }
        Err(EapError::MalformedPacket)
    }

    fn handle_inner_mschapv2(&mut self, id: u8, data: &[u8]) -> Result<Vec<u8>, EapError> {
        if data.is_empty() {
            return Err(EapError::MalformedPacket);
        }
        match MschapV2OpCode::try_from(data[0])? {
            MschapV2OpCode::Challenge => {
                let ch = parse_mschapv2_challenge(data)?;
                let nt_resp = generate_nt_response(
                    &ch.challenge,
                    &self.peer_challenge,
                    &self.username,
                    &self.password,
                );
                self.last_auth_challenge = Some(ch.challenge);
                self.last_nt_response = Some(nt_resp);
                let resp_body = build_mschapv2_response(
                    ch.ms_chap_v2_id,
                    &self.peer_challenge,
                    &nt_resp,
                    &self.username,
                );
                Ok(build_eap(
                    EapCode::Response,
                    id,
                    Some(EapType::MschapV2),
                    &resp_body,
                ))
            }
            MschapV2OpCode::Success => {
                if data.len() < 4 + 42 {
                    return Err(EapError::MalformedPacket);
                }
                let auth_ch = self
                    .last_auth_challenge
                    .as_ref()
                    .ok_or(EapError::AuthenticationFailed)?;
                let nt_resp = self
                    .last_nt_response
                    .as_ref()
                    .ok_or(EapError::AuthenticationFailed)?;
                if !verify_authenticator_response(
                    &data[4..46],
                    &self.password,
                    nt_resp,
                    &self.peer_challenge,
                    auth_ch,
                    &self.username,
                ) {
                    return Err(EapError::AuthenticationFailed);
                }
                self.phase = PeapPhase::TlvResult;
                // Acknowledge MSCHAPv2 Success with 1-byte OpCode 3.
                Ok(build_eap(
                    EapCode::Response,
                    id,
                    Some(EapType::MschapV2),
                    &[MschapV2OpCode::Success as u8],
                ))
            }
            MschapV2OpCode::Failure => Err(EapError::AuthenticationFailed),
            _ => Err(EapError::MalformedPacket),
        }
    }

    fn handle_tlv_payload(&mut self, tlv: &[u8]) -> Result<Vec<u8>, EapError> {
        if tlv.len() < 6 {
            return Err(EapError::MalformedPacket);
        }
        let tlv_type = u16::from_be_bytes([tlv[0], tlv[1]]);
        let tlv_len = u16::from_be_bytes([tlv[2], tlv[3]]) as usize;
        if tlv_type != PEAP_TLV_RESULT || tlv_len != 2 || tlv.len() < 6 {
            return Err(EapError::AuthenticationFailed);
        }
        let status = u16::from_be_bytes([tlv[4], tlv[5]]);
        if status != 1 {
            return Err(EapError::AuthenticationFailed);
        }
        self.phase = PeapPhase::Complete;
        let ack_tlv = [0x80, 0x03, 0x00, 0x02, 0x00, 0x01];
        Ok(build_eap(
            EapCode::Response,
            0,
            Some(EapType::Other(33)),
            &ack_tlv,
        ))
    }

    pub fn is_complete(&self) -> bool {
        self.phase == PeapPhase::Complete
    }

    pub fn msk(&self) -> Option<&[u8; 64]> {
        self.msk.as_ref()
    }
}

/// Loopback PEAPv0 server for integration testing.
#[derive(Debug, Clone)]
pub struct PeapServer {
    tunnel: TlsEapTunnel,
    expected_user: Vec<u8>,
    expected_pass: Vec<u8>,
    auth_challenge: [u8; 16],
    step_idx: u8,
    msk: Option<[u8; 64]>,
}

impl PeapServer {
    pub fn new(
        cfg: &TlsConfig<'_>,
        expected_user: &[u8],
        expected_pass: &[u8],
        auth_challenge: [u8; 16],
    ) -> Self {
        Self {
            tunnel: TlsEapTunnel::new(TlsRole::Server, cfg),
            expected_user: expected_user.to_vec(),
            expected_pass: expected_pass.to_vec(),
            auth_challenge,
            step_idx: 0,
            msk: None,
        }
    }

    pub fn build_start_request(&self, identifier: u8) -> Vec<u8> {
        let payload = build_tls_eap_payload(FLAG_START, None, &[]);
        build_eap(EapCode::Request, identifier, Some(EapType::Peap), &payload)
    }

    pub fn step(&mut self, identifier: u8, data: &[u8]) -> Result<Vec<u8>, EapError> {
        let complete = self.tunnel.feed_rx_payload(data)?;
        if !complete {
            let ack = build_tls_eap_payload(0, None, &[]);
            return Ok(build_eap(
                EapCode::Request,
                identifier,
                Some(EapType::Peap),
                &ack,
            ));
        }

        self.tunnel.queue_outgoing_tls();
        if self.tunnel.tls.is_established() && self.msk.is_none() {
            let exported =
                self.tunnel
                    .tls
                    .export_keying_material(b"client EAP encryption", None, 64)?;
            let mut msk = [0u8; 64];
            msk.copy_from_slice(&exported);
            self.msk = Some(msk);

            // Send inner EAP-Request/Identity
            let id_req = build_eap(EapCode::Request, 1, Some(EapType::Identity), &[]);
            self.tunnel.tls.send_app_data(&id_req)?;
            self.tunnel.queue_outgoing_tls();
            self.step_idx = 1;
        } else {
            let app_rx = self.tunnel.tls.take_app_data();
            if !app_rx.is_empty() {
                let pkt = parse_eap(&app_rx)?;
                match (self.step_idx, pkt.eap_type) {
                    (1, Some(EapType::Identity)) => {
                        if pkt.data != self.expected_user.as_slice() {
                            return Err(EapError::AuthenticationFailed);
                        }
                        let ch = build_mschapv2_challenge_request(
                            1,
                            &self.auth_challenge,
                            b"esp32-eap-srv",
                        );
                        let req = build_eap(EapCode::Request, 2, Some(EapType::MschapV2), &ch);
                        self.tunnel.tls.send_app_data(&req)?;
                        self.tunnel.queue_outgoing_tls();
                        self.step_idx = 2;
                    }
                    (2, Some(EapType::MschapV2)) => {
                        if pkt.data.len() < 54 || pkt.data[0] != MschapV2OpCode::Response as u8 {
                            return Err(EapError::AuthenticationFailed);
                        }
                        let mut peer_ch = [0u8; 16];
                        peer_ch.copy_from_slice(&pkt.data[5..21]);
                        let mut nt_resp = [0u8; 24];
                        nt_resp.copy_from_slice(&pkt.data[29..53]);
                        let expected_nt = generate_nt_response(
                            &self.auth_challenge,
                            &peer_ch,
                            &self.expected_user,
                            &self.expected_pass,
                        );
                        if !esp32_wpa2::crypto::ct_eq(&nt_resp, &expected_nt) {
                            return Err(EapError::AuthenticationFailed);
                        }
                        let auth_resp = generate_authenticator_response(
                            &self.expected_pass,
                            &nt_resp,
                            &peer_ch,
                            &self.auth_challenge,
                            &self.expected_user,
                        );
                        let succ = build_mschapv2_success_request(pkt.data[1], &auth_resp);
                        let req = build_eap(EapCode::Request, 3, Some(EapType::MschapV2), &succ);
                        self.tunnel.tls.send_app_data(&req)?;
                        self.tunnel.queue_outgoing_tls();
                        self.step_idx = 3;
                    }
                    (3, Some(EapType::MschapV2)) => {
                        let tlv = [0x80, 0x03, 0x00, 0x02, 0x00, 0x01];
                        let req = build_eap(EapCode::Request, 4, Some(EapType::Other(33)), &tlv);
                        self.tunnel.tls.send_app_data(&req)?;
                        self.tunnel.queue_outgoing_tls();
                        self.step_idx = 4;
                    }
                    (4, Some(EapType::Other(33))) => {
                        return Ok(build_eap(EapCode::Success, identifier, None, &[]));
                    }
                    _ => return Err(EapError::AuthenticationFailed),
                }
            }
        }

        let payload = self.tunnel.next_tx_payload();
        Ok(build_eap(
            EapCode::Request,
            identifier,
            Some(EapType::Peap),
            &payload,
        ))
    }

    pub fn msk(&self) -> Option<&[u8; 64]> {
        self.msk.as_ref()
    }
}

// Keep EapTlsSession referenced cleanly if needed by callers.
#[allow(dead_code)]
fn _check_tls_session_type(_: &EapTlsSession) {}
