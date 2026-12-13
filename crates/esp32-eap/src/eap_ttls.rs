//! RFC 5281 EAP-TTLSv0 supplicant and loopback authenticator with PAP, CHAP, and MSCHAPv2 AVPs.
#![deny(unsafe_code)]

use alloc::vec::Vec;
use esp32_wpa2::crypto::{ct_eq, md5_vector};

use crate::eap_tls::{build_tls_eap_payload, TlsEapTunnel, FLAG_START};
use crate::eapol::{build_eap, EapCode, EapType};
use crate::mschapv2::{generate_authenticator_response, generate_nt_response};
use crate::tls_min::{TlsConfig, TlsRole};
use crate::{EapError, TtlsPhase2};

// Diameter / RADIUS AVP codes (RFC 5281 Section 10).
const AVP_USER_NAME: u32 = 1;
const AVP_USER_PASSWORD: u32 = 2;
const AVP_CHAP_PASSWORD: u32 = 3;
const AVP_CHAP_CHALLENGE: u32 = 60;

// Microsoft Vendor-Id = 311, MS-CHAP-Challenge = 11, MS-CHAP2-Response = 25.
const VENDOR_MICROSOFT: u32 = 311;
const AVP_MS_CHAP_CHALLENGE: u32 = 11;
const AVP_MS_CHAP2_RESPONSE: u32 = 25;

const AVP_FLAG_VENDOR: u8 = 0x80;
const AVP_FLAG_MANDATORY: u8 = 0x40;

/// Encode a Diameter AVP with 4-byte padding.
pub fn encode_avp(code: u32, vendor_id: Option<u32>, data: &[u8]) -> Vec<u8> {
    let hdr_len = if vendor_id.is_some() { 12 } else { 8 };
    let total_len = hdr_len + data.len();
    let padded_len = (total_len + 3) & !3;
    let mut out = Vec::with_capacity(padded_len);
    out.extend_from_slice(&code.to_be_bytes());
    let flags = AVP_FLAG_MANDATORY
        | if vendor_id.is_some() {
            AVP_FLAG_VENDOR
        } else {
            0
        };
    out.push(flags);
    out.push(((total_len >> 16) & 0xFF) as u8);
    out.push(((total_len >> 8) & 0xFF) as u8);
    out.push((total_len & 0xFF) as u8);
    if let Some(vid) = vendor_id {
        out.extend_from_slice(&vid.to_be_bytes());
    }
    out.extend_from_slice(data);
    while out.len() < padded_len {
        out.push(0);
    }
    out
}

/// Parsed Diameter AVP.
#[derive(Debug, Clone, Copy)]
pub struct Avp<'a> {
    pub code: u32,
    pub vendor_id: Option<u32>,
    pub data: &'a [u8],
}

/// Parse all Diameter AVPs from a TTLS Phase 2 payload.
pub fn parse_avps(mut buf: &[u8]) -> Result<Vec<Avp<'_>>, EapError> {
    let mut out = Vec::new();
    while !buf.is_empty() {
        if buf.len() < 8 {
            return Err(EapError::MalformedPacket);
        }
        let code = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let flags = buf[4];
        let len = (usize::from(buf[5]) << 16) | (usize::from(buf[6]) << 8) | usize::from(buf[7]);
        let has_vendor = (flags & AVP_FLAG_VENDOR) != 0;
        let hdr_len = if has_vendor { 12 } else { 8 };
        if len < hdr_len || buf.len() < len {
            return Err(EapError::MalformedPacket);
        }
        let vendor_id = if has_vendor {
            Some(u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]))
        } else {
            None
        };
        let data = &buf[hdr_len..len];
        out.push(Avp {
            code,
            vendor_id,
            data,
        });
        let padded = (len + 3) & !3;
        if buf.len() < padded {
            break;
        }
        buf = &buf[padded..];
    }
    Ok(out)
}

/// EAP-TTLSv0 client session.
#[derive(Debug, Clone)]
pub struct EapTtlsClient {
    tunnel: TlsEapTunnel,
    phase2: TtlsPhase2,
    username: Vec<u8>,
    password: Vec<u8>,
    peer_challenge: [u8; 16],
    phase2_sent: bool,
    msk: Option<[u8; 64]>,
}

impl EapTtlsClient {
    pub fn new(
        cfg: &TlsConfig<'_>,
        phase2: TtlsPhase2,
        username: &[u8],
        password: &[u8],
        peer_challenge: [u8; 16],
    ) -> Self {
        Self {
            tunnel: TlsEapTunnel::new(TlsRole::Client, cfg),
            phase2,
            username: username.to_vec(),
            password: password.to_vec(),
            peer_challenge,
            phase2_sent: false,
            msk: None,
        }
    }

    pub fn step(&mut self, identifier: u8, data: &[u8]) -> Result<Vec<u8>, EapError> {
        let complete = self.tunnel.feed_rx_payload(data)?;
        if !complete {
            let ack = build_tls_eap_payload(0, None, &[]);
            return Ok(build_eap(
                EapCode::Response,
                identifier,
                Some(EapType::EapTtls),
                &ack,
            ));
        }

        self.tunnel.queue_outgoing_tls();

        if self.tunnel.tls.is_established() && !self.phase2_sent {
            let exported =
                self.tunnel
                    .tls
                    .export_keying_material(b"ttls keying material", None, 64)?;
            let mut msk = [0u8; 64];
            msk.copy_from_slice(&exported);
            self.msk = Some(msk);

            let avps = self.build_phase2_avps()?;
            self.tunnel.tls.send_app_data(&avps)?;
            self.tunnel.queue_outgoing_tls();
            self.phase2_sent = true;
        }

        let _app_rx = self.tunnel.tls.take_app_data();
        let payload = self.tunnel.next_tx_payload();
        Ok(build_eap(
            EapCode::Response,
            identifier,
            Some(EapType::EapTtls),
            &payload,
        ))
    }

    fn build_phase2_avps(&self) -> Result<Vec<u8>, EapError> {
        let mut out = encode_avp(AVP_USER_NAME, None, &self.username);
        match self.phase2 {
            TtlsPhase2::Pap => {
                out.extend_from_slice(&encode_avp(AVP_USER_PASSWORD, None, &self.password));
            }
            TtlsPhase2::Chap => {
                // RFC 5281 Section 11.2: 17-byte ttls challenge (16-byte challenge || 1-byte CHAP ID)
                let ttls_ch =
                    self.tunnel
                        .tls
                        .export_keying_material(b"ttls challenge", None, 17)?;
                let chap_challenge = &ttls_ch[..16];
                let chap_id = ttls_ch[16];
                let md5_resp = md5_vector(&[&[chap_id], &self.password, chap_challenge]);
                let mut chap_pw = Vec::with_capacity(17);
                chap_pw.push(chap_id);
                chap_pw.extend_from_slice(&md5_resp);
                out.extend_from_slice(&encode_avp(AVP_CHAP_CHALLENGE, None, chap_challenge));
                out.extend_from_slice(&encode_avp(AVP_CHAP_PASSWORD, None, &chap_pw));
            }
            TtlsPhase2::MschapV2 => {
                // RFC 5281 Section 11.4: 17-byte ttls challenge (16-byte challenge || 1-byte ident)
                let ttls_ch =
                    self.tunnel
                        .tls
                        .export_keying_material(b"ttls challenge", None, 17)?;
                let mut auth_ch = [0u8; 16];
                auth_ch.copy_from_slice(&ttls_ch[..16]);
                let ident = ttls_ch[16];
                let nt_resp = generate_nt_response(
                    &auth_ch,
                    &self.peer_challenge,
                    &self.username,
                    &self.password,
                );
                let mut ms_resp = Vec::with_capacity(50);
                ms_resp.push(ident);
                ms_resp.push(0); // Flags
                ms_resp.extend_from_slice(&self.peer_challenge);
                ms_resp.extend_from_slice(&[0u8; 8]); // Reserved
                ms_resp.extend_from_slice(&nt_resp);
                out.extend_from_slice(&encode_avp(
                    AVP_MS_CHAP_CHALLENGE,
                    Some(VENDOR_MICROSOFT),
                    &auth_ch,
                ));
                out.extend_from_slice(&encode_avp(
                    AVP_MS_CHAP2_RESPONSE,
                    Some(VENDOR_MICROSOFT),
                    &ms_resp,
                ));
            }
        }
        Ok(out)
    }

    pub fn is_established(&self) -> bool {
        self.tunnel.tls.is_established()
    }

    pub fn msk(&self) -> Option<&[u8; 64]> {
        self.msk.as_ref()
    }
}

/// Loopback EAP-TTLSv0 server for integration testing.
#[derive(Debug, Clone)]
pub struct EapTtlsServer {
    tunnel: TlsEapTunnel,
    expected_user: Vec<u8>,
    expected_pass: Vec<u8>,
    msk: Option<[u8; 64]>,
}

impl EapTtlsServer {
    pub fn new(cfg: &TlsConfig<'_>, expected_user: &[u8], expected_pass: &[u8]) -> Self {
        Self {
            tunnel: TlsEapTunnel::new(TlsRole::Server, cfg),
            expected_user: expected_user.to_vec(),
            expected_pass: expected_pass.to_vec(),
            msk: None,
        }
    }

    pub fn build_start_request(&self, identifier: u8) -> Vec<u8> {
        let payload = build_tls_eap_payload(FLAG_START, None, &[]);
        build_eap(
            EapCode::Request,
            identifier,
            Some(EapType::EapTtls),
            &payload,
        )
    }

    pub fn step(&mut self, identifier: u8, data: &[u8]) -> Result<Vec<u8>, EapError> {
        let complete = self.tunnel.feed_rx_payload(data)?;
        if !complete {
            let ack = build_tls_eap_payload(0, None, &[]);
            return Ok(build_eap(
                EapCode::Request,
                identifier,
                Some(EapType::EapTtls),
                &ack,
            ));
        }

        self.tunnel.queue_outgoing_tls();
        if self.tunnel.tls.is_established() && self.msk.is_none() {
            let exported =
                self.tunnel
                    .tls
                    .export_keying_material(b"ttls keying material", None, 64)?;
            let mut msk = [0u8; 64];
            msk.copy_from_slice(&exported);
            self.msk = Some(msk);
        }

        let app_rx = self.tunnel.tls.take_app_data();
        if !app_rx.is_empty() {
            self.verify_phase2_avps(&app_rx)?;
            return Ok(build_eap(EapCode::Success, identifier, None, &[]));
        }

        let payload = self.tunnel.next_tx_payload();
        Ok(build_eap(
            EapCode::Request,
            identifier,
            Some(EapType::EapTtls),
            &payload,
        ))
    }

    fn verify_phase2_avps(&self, data: &[u8]) -> Result<(), EapError> {
        let avps = parse_avps(data)?;
        let mut user_ok = false;
        let mut auth_ok = false;
        let ttls_ch = self
            .tunnel
            .tls
            .export_keying_material(b"ttls challenge", None, 17)?;

        for avp in &avps {
            match (avp.vendor_id, avp.code) {
                (None, AVP_USER_NAME) => {
                    user_ok = avp.data == self.expected_user.as_slice();
                }
                (None, AVP_USER_PASSWORD) => {
                    let trimmed = avp
                        .data
                        .iter()
                        .position(|&b| b == 0)
                        .map_or(avp.data, |pos| &avp.data[..pos]);
                    auth_ok = ct_eq(trimmed, &self.expected_pass);
                }
                (None, AVP_CHAP_PASSWORD) => {
                    if avp.data.len() == 17 && avp.data[0] == ttls_ch[16] {
                        let expected =
                            md5_vector(&[&[ttls_ch[16]], &self.expected_pass, &ttls_ch[..16]]);
                        auth_ok = ct_eq(&avp.data[1..], &expected);
                    }
                }
                (Some(VENDOR_MICROSOFT), AVP_MS_CHAP2_RESPONSE)
                    if avp.data.len() == 50 && avp.data[0] == ttls_ch[16] =>
                {
                    let mut auth_ch = [0u8; 16];
                    auth_ch.copy_from_slice(&ttls_ch[..16]);
                    let mut peer_ch = [0u8; 16];
                    peer_ch.copy_from_slice(&avp.data[2..18]);
                    let nt_resp = &avp.data[26..50];
                    let expected_nt = generate_nt_response(
                        &auth_ch,
                        &peer_ch,
                        &self.expected_user,
                        &self.expected_pass,
                    );
                    if ct_eq(nt_resp, &expected_nt) {
                        let _ = generate_authenticator_response(
                            &self.expected_pass,
                            &expected_nt,
                            &peer_ch,
                            &auth_ch,
                            &self.expected_user,
                        );
                        auth_ok = true;
                    }
                }
                _ => {}
            }
        }

        if user_ok && auth_ok {
            Ok(())
        } else {
            Err(EapError::AuthenticationFailed)
        }
    }

    pub fn msk(&self) -> Option<&[u8; 64]> {
        self.msk.as_ref()
    }
}
