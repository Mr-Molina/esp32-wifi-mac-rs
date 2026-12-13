//! RFC 5216 EAP-TLS supplicant and loopback authenticator.
#![deny(unsafe_code)]

use alloc::vec::Vec;

use crate::eapol::{build_eap, EapCode, EapType};
use crate::tls_min::{TlsConfig, TlsRole, TlsSession};
use crate::EapError;

pub const FLAG_LENGTH_INCLUDED: u8 = 0x80;
pub const FLAG_MORE_FRAGMENTS: u8 = 0x40;
pub const FLAG_START: u8 = 0x20;
const DEFAULT_MAX_FRAG: usize = 1020;

/// Parsed EAP-TLS / PEAP / TTLS header inside an EAP packet body.
#[derive(Debug, Clone, Copy)]
pub struct TlsEapHeader<'a> {
    pub flags: u8,
    pub total_len: Option<u32>,
    pub payload: &'a [u8],
}

/// Parse EAP-TLS flags and optional 4-byte length field.
pub fn parse_tls_eap_header(data: &[u8]) -> Result<TlsEapHeader<'_>, EapError> {
    if data.is_empty() {
        return Err(EapError::MalformedPacket);
    }
    let flags = data[0];
    if (flags & FLAG_LENGTH_INCLUDED) != 0 {
        if data.len() < 5 {
            return Err(EapError::MalformedPacket);
        }
        let total_len = u32::from_be_bytes([data[1], data[2], data[3], data[4]]);
        Ok(TlsEapHeader {
            flags,
            total_len: Some(total_len),
            payload: &data[5..],
        })
    } else {
        Ok(TlsEapHeader {
            flags,
            total_len: None,
            payload: &data[1..],
        })
    }
}

/// Build an EAP-TLS / PEAP / TTLS packet payload (without the outer EAP header).
pub fn build_tls_eap_payload(flags: u8, total_len: Option<u32>, fragment: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + fragment.len());
    out.push(flags);
    if let Some(len) = total_len {
        out.extend_from_slice(&len.to_be_bytes());
    }
    out.extend_from_slice(fragment);
    out
}

/// Fragmentation & reassembly helper shared by EAP-TLS, PEAPv0, and EAP-TTLS.
#[derive(Debug, Clone)]
pub struct TlsEapTunnel {
    pub tls: TlsSession,
    rx_reasm: Vec<u8>,
    rx_expected_len: Option<usize>,
    tx_queue: Vec<u8>,
    tx_offset: usize,
    tx_total_len: usize,
    max_frag: usize,
}

impl TlsEapTunnel {
    pub fn new(role: TlsRole, cfg: &TlsConfig<'_>) -> Self {
        Self {
            tls: TlsSession::new(role, cfg),
            rx_reasm: Vec::new(),
            rx_expected_len: None,
            tx_queue: Vec::new(),
            tx_offset: 0,
            tx_total_len: 0,
            max_frag: DEFAULT_MAX_FRAG,
        }
    }

    pub fn has_pending_tx(&self) -> bool {
        self.tx_offset < self.tx_queue.len()
    }

    pub fn queue_outgoing_tls(&mut self) {
        let out = self.tls.take_outgoing();
        if !out.is_empty() {
            self.tx_queue.extend_from_slice(&out);
            self.tx_total_len = self.tx_queue.len().saturating_sub(self.tx_offset);
        }
    }

    /// Pop the next EAP-TLS/PEAP/TTLS payload fragment (or empty ACK if nothing to send).
    pub fn next_tx_payload(&mut self) -> Vec<u8> {
        if self.tx_offset >= self.tx_queue.len() {
            return build_tls_eap_payload(0, None, &[]);
        }
        let rem = self.tx_queue.len() - self.tx_offset;
        let chunk_len = rem.min(self.max_frag);
        let is_first = self.tx_offset == 0;
        let has_more = self.tx_offset + chunk_len < self.tx_queue.len();
        let mut flags = 0u8;
        let total_len = if is_first && has_more {
            flags |= FLAG_LENGTH_INCLUDED;
            Some(self.tx_total_len as u32)
        } else {
            None
        };
        if has_more {
            flags |= FLAG_MORE_FRAGMENTS;
        }
        let chunk = &self.tx_queue[self.tx_offset..self.tx_offset + chunk_len];
        let payload = build_tls_eap_payload(flags, total_len, chunk);
        self.tx_offset += chunk_len;
        if self.tx_offset >= self.tx_queue.len() {
            self.tx_queue.clear();
            self.tx_offset = 0;
            self.tx_total_len = 0;
        }
        payload
    }

    /// Feed an incoming EAP-TLS/PEAP/TTLS payload. Returns `true` if a complete TLS flight
    /// was reassembled and fed into `self.tls` (or `false` if waiting for more fragments).
    pub fn feed_rx_payload(&mut self, data: &[u8]) -> Result<bool, EapError> {
        let hdr = parse_tls_eap_header(data)?;
        if (hdr.flags & FLAG_START) != 0 && hdr.payload.is_empty() {
            return Ok(true);
        }
        if let Some(tlen) = hdr.total_len {
            if self.rx_reasm.is_empty() {
                self.rx_expected_len = Some(tlen as usize);
            }
        }
        self.rx_reasm.extend_from_slice(hdr.payload);

        if (hdr.flags & FLAG_MORE_FRAGMENTS) != 0 {
            return Ok(false);
        }

        if let Some(expected) = self.rx_expected_len.take() {
            if self.rx_reasm.len() < expected {
                return Err(EapError::MalformedPacket);
            }
        }
        let full = core::mem::take(&mut self.rx_reasm);
        if !full.is_empty() {
            self.tls.feed_incoming(&full)?;
        }
        Ok(true)
    }
}

/// EAP-TLS session (client or server).
#[derive(Debug, Clone)]
pub struct EapTlsSession {
    tunnel: TlsEapTunnel,
    role: TlsRole,
    msk: Option<[u8; 64]>,
}

impl EapTlsSession {
    pub fn new(role: TlsRole, cfg: &TlsConfig<'_>) -> Self {
        Self {
            tunnel: TlsEapTunnel::new(role, cfg),
            role,
            msk: None,
        }
    }

    /// Start packet for server role (`EAP-Request/EAP-TLS` with `S=1`).
    pub fn build_start_request(&self, identifier: u8) -> Vec<u8> {
        let payload = build_tls_eap_payload(FLAG_START, None, &[]);
        build_eap(
            EapCode::Request,
            identifier,
            Some(EapType::EapTls),
            &payload,
        )
    }

    /// Process an incoming EAP-TLS packet body (after the EAP type byte) and return
    /// an outgoing EAP packet (`Response` for client, `Request` or `Success` for server).
    pub fn step(&mut self, identifier: u8, data: &[u8]) -> Result<Vec<u8>, EapError> {
        let complete = self.tunnel.feed_rx_payload(data)?;
        if !complete {
            // Acknowledge fragment.
            let ack = build_tls_eap_payload(0, None, &[]);
            let code = match self.role {
                TlsRole::Client => EapCode::Response,
                TlsRole::Server => EapCode::Request,
            };
            return Ok(build_eap(code, identifier, Some(EapType::EapTls), &ack));
        }

        if self.tunnel.has_pending_tx() {
            let payload = self.tunnel.next_tx_payload();
            let code = match self.role {
                TlsRole::Client => EapCode::Response,
                TlsRole::Server => EapCode::Request,
            };
            return Ok(build_eap(code, identifier, Some(EapType::EapTls), &payload));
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
        }

        if self.role == TlsRole::Server
            && self.tunnel.tls.is_established()
            && !self.tunnel.has_pending_tx()
        {
            return Ok(build_eap(EapCode::Success, identifier, None, &[]));
        }

        let payload = self.tunnel.next_tx_payload();
        let code = match self.role {
            TlsRole::Client => EapCode::Response,
            TlsRole::Server => EapCode::Request,
        };
        Ok(build_eap(code, identifier, Some(EapType::EapTls), &payload))
    }

    pub fn is_established(&self) -> bool {
        self.tunnel.tls.is_established()
    }

    pub fn msk(&self) -> Option<&[u8; 64]> {
        self.msk.as_ref()
    }
}
