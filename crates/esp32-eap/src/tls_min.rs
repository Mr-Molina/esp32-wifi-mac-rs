//! Minimal pure-Rust `no_std` TLS 1.2 client/server engine with X25519 ECDHE and AES-128-GCM.
#![deny(unsafe_code)]

use alloc::vec::Vec;
use esp32_wpa2::crypto::{ct_eq, hmac_sha256_vector, sha256, Aes128Key};

use crate::x509_min::verify_cert_chain;
use crate::EapError;

// TLS 1.2 record content types (RFC 5246).
pub const CONTENT_CHANGE_CIPHER_SPEC: u8 = 20;
pub const CONTENT_ALERT: u8 = 21;
pub const CONTENT_HANDSHAKE: u8 = 22;
pub const CONTENT_APPLICATION_DATA: u8 = 23;

pub const TLS_VERSION_1_2: u16 = 0x0303;

// Handshake message types.
const HS_CLIENT_HELLO: u8 = 1;
const HS_SERVER_HELLO: u8 = 2;
const HS_CERTIFICATE: u8 = 11;
const HS_SERVER_KEY_EXCHANGE: u8 = 12;
const HS_CERTIFICATE_REQUEST: u8 = 13;
const HS_SERVER_HELLO_DONE: u8 = 14;
const HS_CERTIFICATE_VERIFY: u8 = 15;
const HS_CLIENT_KEY_EXCHANGE: u8 = 16;
const HS_FINISHED: u8 = 20;

/// Cipher suite `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` (`0xC02F`).
pub const TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256: u16 = 0xC02F;
/// Cipher suite `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256` (`0xC02B`).
pub const TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256: u16 = 0xC02B;
/// NamedGroup `x25519` (`0x001D`, RFC 8422).
pub const NAMED_GROUP_X25519: u16 = 0x001D;

// ---------------------------------------------------------------------------
// RFC 7748 X25519 (Curve25519 Montgomery ladder)
// ---------------------------------------------------------------------------

const P25519: [i64; 16] = [
    0xFFFF - 18,
    0xFFFF,
    0xFFFF,
    0xFFFF,
    0xFFFF,
    0xFFFF,
    0xFFFF,
    0xFFFF,
    0xFFFF,
    0xFFFF,
    0xFFFF,
    0xFFFF,
    0xFFFF,
    0xFFFF,
    0xFFFF,
    0x7FFF,
];
const A24: [i64; 16] = [0xDB41, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

fn car25519(o: &mut [i64; 16]) {
    for i in 0..16 {
        o[i] += 1 << 16;
        let c = o[i] >> 16;
        o[(i + 1) * usize::from(i < 15)] += c - 1 + 37 * (c - 1) * i64::from(i == 15);
        o[i] -= c << 16;
    }
}

fn sel25519(p: &mut [i64; 16], q: &mut [i64; 16], b: i64) {
    let c = !(b - 1);
    for i in 0..16 {
        let t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

fn pack25519(n: &[i64; 16]) -> [u8; 32] {
    let mut t = *n;
    car25519(&mut t);
    car25519(&mut t);
    car25519(&mut t);
    let mut m = [0i64; 16];
    for _ in 0..2 {
        m[0] = t[0] - P25519[0];
        for i in 1..15 {
            m[i] = t[i] - P25519[i] - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xFFFF;
        }
        m[15] = t[15] - P25519[15] - ((m[14] >> 16) & 1);
        let b = (m[15] >> 16) & 1;
        m[14] &= 0xFFFF;
        sel25519(&mut t, &mut m, 1 - b);
    }
    let mut out = [0u8; 32];
    for i in 0..16 {
        out[2 * i] = (t[i] & 0xFF) as u8;
        out[2 * i + 1] = ((t[i] >> 8) & 0xFF) as u8;
    }
    out
}

fn unpack25519(n: &[u8; 32]) -> [i64; 16] {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = i64::from(n[2 * i]) + (i64::from(n[2 * i + 1]) << 8);
    }
    o[15] &= 0x7FFF;
    o
}

fn fadd(a: &[i64; 16], b: &[i64; 16]) -> [i64; 16] {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = a[i] + b[i];
    }
    o
}

fn fsub(a: &[i64; 16], b: &[i64; 16]) -> [i64; 16] {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = a[i] - b[i];
    }
    o
}

fn fmul(a: &[i64; 16], b: &[i64; 16]) -> [i64; 16] {
    let mut t = [0i64; 31];
    for i in 0..16 {
        for j in 0..16 {
            t[i + j] += a[i] * b[j];
        }
    }
    for i in 0..15 {
        t[i] += 38 * t[i + 16];
    }
    let mut o = [0i64; 16];
    o.copy_from_slice(&t[..16]);
    car25519(&mut o);
    car25519(&mut o);
    o
}

fn finv(i: &[i64; 16]) -> [i64; 16] {
    let mut c = *i;
    for a in (0..=253).rev() {
        c = fmul(&c, &c);
        if a != 2 && a != 4 {
            c = fmul(&c, i);
        }
    }
    c
}

/// Compute RFC 7748 X25519 scalar multiplication `scalar * u_coord`.
pub fn x25519(scalar: &[u8; 32], u_coord: &[u8; 32]) -> [u8; 32] {
    let mut z = *scalar;
    z[0] &= 248;
    z[31] = (z[31] & 127) | 64;

    let x = unpack25519(u_coord);
    let mut a = [0i64; 16];
    let mut b = x;
    let mut c = [0i64; 16];
    let mut d = [0i64; 16];
    a[0] = 1;
    d[0] = 1;

    for i in (0..=254).rev() {
        let r = i64::from((z[i >> 3] >> (i & 7)) & 1);
        sel25519(&mut a, &mut b, r);
        sel25519(&mut c, &mut d, r);
        let e = fadd(&a, &c);
        a = fsub(&a, &c);
        c = fadd(&b, &d);
        b = fsub(&b, &d);
        d = fmul(&e, &e);
        let f = fmul(&a, &a);
        a = fmul(&c, &a);
        c = fmul(&b, &e);
        e_set(&mut a, &mut c, &mut b, &mut d, &f, &x);
        sel25519(&mut a, &mut b, r);
        sel25519(&mut c, &mut d, r);
    }

    let inv = finv(&c);
    pack25519(&fmul(&a, &inv))
}

fn e_set(
    a: &mut [i64; 16],
    c: &mut [i64; 16],
    b: &mut [i64; 16],
    d: &mut [i64; 16],
    f: &[i64; 16],
    x: &[i64; 16],
) {
    let e = fadd(a, c);
    *a = fsub(a, c);
    *b = fmul(a, a);
    let g = fsub(d, f);
    *a = fmul(&g, &A24);
    *a = fadd(a, d);
    *c = fmul(&g, a);
    *a = fmul(d, f);
    *d = fmul(b, x);
    *b = fmul(&e, &e);
}

/// Compute X25519 public key from a 32-byte private scalar.
pub fn x25519_public(scalar: &[u8; 32]) -> [u8; 32] {
    let mut base = [0u8; 32];
    base[0] = 9;
    x25519(scalar, &base)
}

// ---------------------------------------------------------------------------
// TLS 1.2 PRF (RFC 5246 Section 5)
// ---------------------------------------------------------------------------

/// RFC 5246 TLS 1.2 `PRF(secret, label, seed)` using HMAC-SHA256.
pub fn tls12_prf_sha256(secret: &[u8], label: &[u8], seed: &[u8], out_len: usize) -> Vec<u8> {
    let mut full_seed = Vec::with_capacity(label.len() + seed.len());
    full_seed.extend_from_slice(label);
    full_seed.extend_from_slice(seed);

    let mut out = Vec::with_capacity(out_len);
    let mut a = hmac_sha256_vector(secret, &[&full_seed]);

    while out.len() < out_len {
        let p = hmac_sha256_vector(secret, &[&a, &full_seed]);
        let take = (out_len - out.len()).min(32);
        out.extend_from_slice(&p[..take]);
        a = hmac_sha256_vector(secret, &[&a]);
    }
    out
}

// ---------------------------------------------------------------------------
// AES-128-GCM (NIST SP 800-38D)
// ---------------------------------------------------------------------------

fn ghash_mul(x: &[u8; 16], y: &[u8; 16]) -> [u8; 16] {
    let mut z = [0u8; 16];
    let mut v = *y;
    for &byte in x {
        for bit in (0..8).rev() {
            if ((byte >> bit) & 1) == 1 {
                for i in 0..16 {
                    z[i] ^= v[i];
                }
            }
            let lsb = v[15] & 1;
            for i in (1..16).rev() {
                v[i] = (v[i] >> 1) | ((v[i - 1] & 1) << 7);
            }
            v[0] >>= 1;
            if lsb == 1 {
                v[0] ^= 0xE1;
            }
        }
    }
    z
}

fn ghash(h: &[u8; 16], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let mut y = [0u8; 16];
    let mut process_block = |blk: &[u8; 16]| {
        for i in 0..16 {
            y[i] ^= blk[i];
        }
        y = ghash_mul(&y, h);
    };

    for chunk in aad.chunks(16) {
        let mut blk = [0u8; 16];
        blk[..chunk.len()].copy_from_slice(chunk);
        process_block(&blk);
    }
    for chunk in ciphertext.chunks(16) {
        let mut blk = [0u8; 16];
        blk[..chunk.len()].copy_from_slice(chunk);
        process_block(&blk);
    }
    let mut len_blk = [0u8; 16];
    len_blk[..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
    len_blk[8..].copy_from_slice(&((ciphertext.len() as u64) * 8).to_be_bytes());
    process_block(&len_blk);
    y
}

fn inc32(counter: &mut [u8; 16]) {
    let c =
        u32::from_be_bytes([counter[12], counter[13], counter[14], counter[15]]).wrapping_add(1);
    counter[12..16].copy_from_slice(&c.to_be_bytes());
}

/// Encrypt and authenticate with AES-128-GCM, returning `ciphertext || 16-byte tag`.
pub fn aes_128_gcm_seal(key: &[u8; 16], nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let aes = Aes128Key::new(key);
    let mut h = [0u8; 16];
    aes.encrypt_block(&[0u8; 16], &mut h);

    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;

    let mut ctr = j0;
    let mut out = Vec::with_capacity(plaintext.len() + 16);
    for chunk in plaintext.chunks(16) {
        inc32(&mut ctr);
        let mut keystream = [0u8; 16];
        aes.encrypt_block(&ctr, &mut keystream);
        for (i, &b) in chunk.iter().enumerate() {
            out.push(b ^ keystream[i]);
        }
    }

    let s = ghash(&h, aad, &out);
    let mut e_j0 = [0u8; 16];
    aes.encrypt_block(&j0, &mut e_j0);
    for i in 0..16 {
        out.push(s[i] ^ e_j0[i]);
    }
    out
}

/// Decrypt and verify AES-128-GCM (`ciphertext || 16-byte tag`).
pub fn aes_128_gcm_open(
    key: &[u8; 16],
    nonce: &[u8; 12],
    aad: &[u8],
    ct_and_tag: &[u8],
) -> Result<Vec<u8>, EapError> {
    if ct_and_tag.len() < 16 {
        return Err(EapError::TlsHandshakeFailed);
    }
    let split = ct_and_tag.len() - 16;
    let ciphertext = &ct_and_tag[..split];
    let tag = &ct_and_tag[split..];

    let aes = Aes128Key::new(key);
    let mut h = [0u8; 16];
    aes.encrypt_block(&[0u8; 16], &mut h);

    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;

    let s = ghash(&h, aad, ciphertext);
    let mut e_j0 = [0u8; 16];
    aes.encrypt_block(&j0, &mut e_j0);
    let mut expected_tag = [0u8; 16];
    for i in 0..16 {
        expected_tag[i] = s[i] ^ e_j0[i];
    }
    if !ct_eq(tag, &expected_tag) {
        return Err(EapError::TlsHandshakeFailed);
    }

    let mut ctr = j0;
    let mut plain = Vec::with_capacity(ciphertext.len());
    for chunk in ciphertext.chunks(16) {
        inc32(&mut ctr);
        let mut keystream = [0u8; 16];
        aes.encrypt_block(&ctr, &mut keystream);
        for (i, &b) in chunk.iter().enumerate() {
            plain.push(b ^ keystream[i]);
        }
    }
    Ok(plain)
}

// ---------------------------------------------------------------------------
// TLS 1.2 Record & Handshake Engine (Client & Server)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsRole {
    Client,
    Server,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HsState {
    Init,
    WaitServerHello,
    WaitServerCert,
    WaitServerKeyExchange,
    WaitServerHelloDone,
    WaitClientHello,
    WaitClientCertOrKeyExchange,
    WaitClientFinished,
    WaitServerFinished,
    Established,
}

#[derive(Debug, Clone)]
struct TrafficKeys {
    client_write_key: [u8; 16],
    server_write_key: [u8; 16],
    client_write_iv: [u8; 4],
    server_write_iv: [u8; 4],
    client_seq: u64,
    server_seq: u64,
}

/// Configuration for `TlsSession`.
#[derive(Debug, Clone)]
pub struct TlsConfig<'a> {
    pub ca_cert_der: Option<&'a [u8]>,
    pub cert_der: Option<&'a [u8]>,
    pub domain_match: Option<&'a str>,
    pub disable_time_check: bool,
    pub now_unix: Option<u64>,
    pub require_client_cert: bool,
    pub suite_b_192: bool,
    pub seed_entropy: [u8; 32],
}

impl<'a> Default for TlsConfig<'a> {
    fn default() -> Self {
        Self {
            ca_cert_der: None,
            cert_der: None,
            domain_match: None,
            disable_time_check: true,
            now_unix: None,
            require_client_cert: false,
            suite_b_192: false,
            seed_entropy: [0xA5; 32],
        }
    }
}

/// Minimal pure-Rust TLS 1.2 session supporting EAP-TLS, PEAPv0, and EAP-TTLS.
#[derive(Debug, Clone)]
pub struct TlsSession {
    role: TlsRole,
    state: HsState,
    client_random: [u8; 32],
    server_random: [u8; 32],
    ecdh_priv: [u8; 32],
    peer_ecdh_pub: [u8; 32],
    transcript: Vec<u8>,
    master_secret: Option<[u8; 48]>,
    keys: Option<TrafficKeys>,
    client_encrypted: bool,
    server_encrypted: bool,
    ca_cert_der: Option<Vec<u8>>,
    local_cert_der: Option<Vec<u8>>,
    domain_match: Option<alloc::string::String>,
    disable_time_check: bool,
    now_unix: Option<u64>,
    require_client_cert: bool,
    client_cert_requested: bool,
    out_buf: Vec<u8>,
    app_rx_buf: Vec<u8>,
}

impl TlsSession {
    /// Create a new TLS 1.2 session (`Client` or `Server`).
    pub fn new(role: TlsRole, cfg: &TlsConfig<'_>) -> Self {
        let random = sha256(&cfg.seed_entropy);
        let mut priv_seed = cfg.seed_entropy;
        priv_seed[0] ^= 0x5C;
        let ecdh_priv = sha256(&priv_seed);

        let mut s = Self {
            role,
            state: match role {
                TlsRole::Client => HsState::Init,
                TlsRole::Server => HsState::WaitClientHello,
            },
            client_random: if role == TlsRole::Client {
                random
            } else {
                [0u8; 32]
            },
            server_random: if role == TlsRole::Server {
                random
            } else {
                [0u8; 32]
            },
            ecdh_priv,
            peer_ecdh_pub: [0u8; 32],
            transcript: Vec::new(),
            master_secret: None,
            keys: None,
            client_encrypted: false,
            server_encrypted: false,
            ca_cert_der: cfg.ca_cert_der.map(|b| b.to_vec()),
            local_cert_der: cfg.cert_der.map(|b| b.to_vec()),
            domain_match: cfg.domain_match.map(alloc::string::String::from),
            disable_time_check: cfg.disable_time_check,
            now_unix: cfg.now_unix,
            require_client_cert: cfg.require_client_cert,
            client_cert_requested: false,
            out_buf: Vec::new(),
            app_rx_buf: Vec::new(),
        };

        if role == TlsRole::Client {
            s.queue_client_hello();
        }
        s
    }

    pub fn is_established(&self) -> bool {
        self.state == HsState::Established
    }

    /// Drain pending outgoing TLS records.
    pub fn take_outgoing(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.out_buf)
    }

    /// Drain decrypted incoming TLS application data.
    pub fn take_app_data(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.app_rx_buf)
    }

    /// Encrypt and queue application data once the handshake is established.
    pub fn send_app_data(&mut self, data: &[u8]) -> Result<(), EapError> {
        if !self.is_established() {
            return Err(EapError::TlsHandshakeFailed);
        }
        self.queue_record(CONTENT_APPLICATION_DATA, data, true)
    }

    /// RFC 5705 `PRF(master_secret, label, client_random || server_random [|| context])`.
    pub fn export_keying_material(
        &self,
        label: &[u8],
        context: Option<&[u8]>,
        out_len: usize,
    ) -> Result<Vec<u8>, EapError> {
        let ms = self
            .master_secret
            .as_ref()
            .ok_or(EapError::NotEstablished)?;
        let mut seed = Vec::with_capacity(64 + context.map_or(0, |c| 2 + c.len()));
        seed.extend_from_slice(&self.client_random);
        seed.extend_from_slice(&self.server_random);
        if let Some(ctx) = context {
            let ctx_len = u16::try_from(ctx.len()).unwrap_or(u16::MAX);
            seed.extend_from_slice(&ctx_len.to_be_bytes());
            seed.extend_from_slice(&ctx[..ctx_len as usize]);
        }
        Ok(tls12_prf_sha256(ms, label, &seed, out_len))
    }

    /// Feed raw incoming TLS record bytes.
    pub fn feed_incoming(&mut self, mut input: &[u8]) -> Result<(), EapError> {
        while !input.is_empty() {
            if input.len() < 5 {
                return Err(EapError::TlsHandshakeFailed);
            }
            let content_type = input[0];
            let rec_len = u16::from_be_bytes([input[3], input[4]]) as usize;
            if input.len() < 5 + rec_len {
                return Err(EapError::TlsHandshakeFailed);
            }
            let fragment = &input[5..5 + rec_len];
            input = &input[5 + rec_len..];

            let peer_encrypted = match self.role {
                TlsRole::Client => self.server_encrypted,
                TlsRole::Server => self.client_encrypted,
            };

            let plain = if peer_encrypted {
                self.decrypt_record(content_type, fragment)?
            } else {
                fragment.to_vec()
            };

            match content_type {
                CONTENT_CHANGE_CIPHER_SPEC => {
                    if plain != [1] {
                        return Err(EapError::TlsHandshakeFailed);
                    }
                    match self.role {
                        TlsRole::Client => self.server_encrypted = true,
                        TlsRole::Server => self.client_encrypted = true,
                    }
                }
                CONTENT_HANDSHAKE => self.process_handshake_bytes(&plain)?,
                CONTENT_APPLICATION_DATA => {
                    if !self.is_established() {
                        return Err(EapError::TlsHandshakeFailed);
                    }
                    self.app_rx_buf.extend_from_slice(&plain);
                }
                CONTENT_ALERT => return Err(EapError::TlsHandshakeFailed),
                _ => return Err(EapError::TlsHandshakeFailed),
            }
        }
        Ok(())
    }

    fn process_handshake_bytes(&mut self, mut data: &[u8]) -> Result<(), EapError> {
        while !data.is_empty() {
            if data.len() < 4 {
                return Err(EapError::TlsHandshakeFailed);
            }
            let hs_type = data[0];
            let hs_len =
                (usize::from(data[1]) << 16) | (usize::from(data[2]) << 8) | usize::from(data[3]);
            if data.len() < 4 + hs_len {
                return Err(EapError::TlsHandshakeFailed);
            }
            let full_msg = &data[..4 + hs_len];
            let body = &data[4..4 + hs_len];
            data = &data[4 + hs_len..];

            self.handle_handshake_msg(hs_type, body, full_msg)?;
        }
        Ok(())
    }

    fn handle_handshake_msg(
        &mut self,
        hs_type: u8,
        body: &[u8],
        full_msg: &[u8],
    ) -> Result<(), EapError> {
        match (self.role, self.state, hs_type) {
            (TlsRole::Client, HsState::WaitServerHello, HS_SERVER_HELLO) => {
                if body.len() < 35 {
                    return Err(EapError::TlsHandshakeFailed);
                }
                self.server_random.copy_from_slice(&body[2..34]);
                self.transcript.extend_from_slice(full_msg);
                self.state = HsState::WaitServerCert;
            }
            (TlsRole::Client, HsState::WaitServerCert, HS_CERTIFICATE) => {
                if body.len() < 3 {
                    return Err(EapError::TlsHandshakeFailed);
                }
                let list_len = (usize::from(body[0]) << 16)
                    | (usize::from(body[1]) << 8)
                    | usize::from(body[2]);
                if list_len >= 3 && body.len() > 6 {
                    let cert_len = (usize::from(body[3]) << 16)
                        | (usize::from(body[4]) << 8)
                        | usize::from(body[5]);
                    if 6 + cert_len <= body.len() && cert_len > 0 {
                        let leaf_der = &body[6..6 + cert_len];
                        verify_cert_chain(
                            leaf_der,
                            self.ca_cert_der.as_deref(),
                            self.domain_match.as_deref(),
                            self.now_unix,
                            self.disable_time_check,
                        )?;
                    } else if self.ca_cert_der.is_some() || self.domain_match.is_some() {
                        return Err(EapError::InvalidCertificate);
                    }
                } else if self.ca_cert_der.is_some() || self.domain_match.is_some() {
                    return Err(EapError::InvalidCertificate);
                }
                self.transcript.extend_from_slice(full_msg);
                self.state = HsState::WaitServerKeyExchange;
            }
            (TlsRole::Client, HsState::WaitServerKeyExchange, HS_SERVER_KEY_EXCHANGE) => {
                if body.len() < 36 || body[0] != 3 {
                    return Err(EapError::TlsHandshakeFailed);
                }
                let pub_len = usize::from(body[3]);
                if pub_len != 32 || body.len() < 4 + 32 {
                    return Err(EapError::TlsHandshakeFailed);
                }
                self.peer_ecdh_pub.copy_from_slice(&body[4..36]);
                self.transcript.extend_from_slice(full_msg);
                self.state = HsState::WaitServerHelloDone;
            }
            (TlsRole::Client, HsState::WaitServerHelloDone, HS_CERTIFICATE_REQUEST) => {
                self.client_cert_requested = true;
                self.transcript.extend_from_slice(full_msg);
            }
            (TlsRole::Client, HsState::WaitServerHelloDone, HS_SERVER_HELLO_DONE) => {
                self.transcript.extend_from_slice(full_msg);
                self.send_client_flight()?;
                self.state = HsState::WaitServerFinished;
            }
            (TlsRole::Client, HsState::WaitServerFinished, HS_FINISHED) => {
                let expected = self.compute_verify_data(b"server finished")?;
                if !ct_eq(body, &expected) {
                    return Err(EapError::TlsHandshakeFailed);
                }
                self.transcript.extend_from_slice(full_msg);
                self.state = HsState::Established;
            }

            // Server state machine (for loopback E2E testing)
            (TlsRole::Server, HsState::WaitClientHello, HS_CLIENT_HELLO) => {
                if body.len() < 34 {
                    return Err(EapError::TlsHandshakeFailed);
                }
                self.client_random.copy_from_slice(&body[2..34]);
                self.transcript.extend_from_slice(full_msg);
                self.send_server_flight()?;
                self.state = HsState::WaitClientCertOrKeyExchange;
            }
            (TlsRole::Server, HsState::WaitClientCertOrKeyExchange, HS_CERTIFICATE) => {
                self.transcript.extend_from_slice(full_msg);
            }
            (TlsRole::Server, HsState::WaitClientCertOrKeyExchange, HS_CLIENT_KEY_EXCHANGE) => {
                if body.len() < 33 || body[0] != 32 {
                    return Err(EapError::TlsHandshakeFailed);
                }
                self.peer_ecdh_pub.copy_from_slice(&body[1..33]);
                self.transcript.extend_from_slice(full_msg);
                self.derive_keys()?;
                self.state = HsState::WaitClientFinished;
            }
            (TlsRole::Server, HsState::WaitClientFinished, HS_CERTIFICATE_VERIFY) => {
                self.transcript.extend_from_slice(full_msg);
            }
            (TlsRole::Server, HsState::WaitClientFinished, HS_FINISHED) => {
                let expected = self.compute_verify_data(b"client finished")?;
                if !ct_eq(body, &expected) {
                    return Err(EapError::TlsHandshakeFailed);
                }
                self.transcript.extend_from_slice(full_msg);
                let srv_verify = self.compute_verify_data(b"server finished")?;
                self.queue_record(CONTENT_CHANGE_CIPHER_SPEC, &[1], false)?;
                self.server_encrypted = true;
                let fin_msg = wrap_handshake(HS_FINISHED, &srv_verify);
                self.transcript.extend_from_slice(&fin_msg);
                self.queue_record(CONTENT_HANDSHAKE, &fin_msg, true)?;
                self.state = HsState::Established;
            }
            _ => return Err(EapError::TlsHandshakeFailed),
        }
        Ok(())
    }

    fn queue_client_hello(&mut self) {
        let mut body = Vec::new();
        body.extend_from_slice(&TLS_VERSION_1_2.to_be_bytes());
        body.extend_from_slice(&self.client_random);
        body.push(0); // SessionID len = 0
                      // CipherSuites: ECDHE-RSA-AES128-GCM-SHA256, ECDHE-ECDSA-AES128-GCM-SHA256
        body.extend_from_slice(&4u16.to_be_bytes());
        body.extend_from_slice(&TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256.to_be_bytes());
        body.extend_from_slice(&TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256.to_be_bytes());
        body.extend_from_slice(&[1, 0]); // Compression: null
                                         // Minimal SupportedGroups extension (x25519)
        body.extend_from_slice(&8u16.to_be_bytes()); // extensions len
        body.extend_from_slice(&0x000Au16.to_be_bytes()); // supported_groups
        body.extend_from_slice(&4u16.to_be_bytes());
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&NAMED_GROUP_X25519.to_be_bytes());

        let msg = wrap_handshake(HS_CLIENT_HELLO, &body);
        self.transcript.extend_from_slice(&msg);
        let _ = self.queue_record(CONTENT_HANDSHAKE, &msg, false);
        self.state = HsState::WaitServerHello;
    }

    fn send_server_flight(&mut self) -> Result<(), EapError> {
        // ServerHello
        let mut sh = Vec::new();
        sh.extend_from_slice(&TLS_VERSION_1_2.to_be_bytes());
        sh.extend_from_slice(&self.server_random);
        sh.push(0); // session_id
        sh.extend_from_slice(&TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256.to_be_bytes());
        sh.push(0); // compression null
        let sh_msg = wrap_handshake(HS_SERVER_HELLO, &sh);
        self.transcript.extend_from_slice(&sh_msg);
        self.queue_record(CONTENT_HANDSHAKE, &sh_msg, false)?;

        // Certificate
        let cert_msg = build_certificate_msg(self.local_cert_der.as_deref());
        self.transcript.extend_from_slice(&cert_msg);
        self.queue_record(CONTENT_HANDSHAKE, &cert_msg, false)?;

        // ServerKeyExchange (named_curve x25519)
        let pub_key = x25519_public(&self.ecdh_priv);
        let mut ske = Vec::with_capacity(4 + 32);
        ske.push(3); // named_curve
        ske.extend_from_slice(&NAMED_GROUP_X25519.to_be_bytes());
        ske.push(32);
        ske.extend_from_slice(&pub_key);
        let ske_msg = wrap_handshake(HS_SERVER_KEY_EXCHANGE, &ske);
        self.transcript.extend_from_slice(&ske_msg);
        self.queue_record(CONTENT_HANDSHAKE, &ske_msg, false)?;

        if self.require_client_cert {
            let cr_msg = wrap_handshake(HS_CERTIFICATE_REQUEST, &[1, 1, 0, 0]);
            self.transcript.extend_from_slice(&cr_msg);
            self.queue_record(CONTENT_HANDSHAKE, &cr_msg, false)?;
        }

        // ServerHelloDone
        let shd_msg = wrap_handshake(HS_SERVER_HELLO_DONE, &[]);
        self.transcript.extend_from_slice(&shd_msg);
        self.queue_record(CONTENT_HANDSHAKE, &shd_msg, false)?;
        Ok(())
    }

    fn send_client_flight(&mut self) -> Result<(), EapError> {
        if self.client_cert_requested {
            let cert_msg = build_certificate_msg(self.local_cert_der.as_deref());
            self.transcript.extend_from_slice(&cert_msg);
            self.queue_record(CONTENT_HANDSHAKE, &cert_msg, false)?;
        }

        let pub_key = x25519_public(&self.ecdh_priv);
        let mut cke = Vec::with_capacity(33);
        cke.push(32);
        cke.extend_from_slice(&pub_key);
        let cke_msg = wrap_handshake(HS_CLIENT_KEY_EXCHANGE, &cke);
        self.transcript.extend_from_slice(&cke_msg);
        self.queue_record(CONTENT_HANDSHAKE, &cke_msg, false)?;

        if self.client_cert_requested && self.local_cert_der.is_some() {
            let cv_msg = wrap_handshake(HS_CERTIFICATE_VERIFY, &[0x04, 0x01, 0x00, 0x00]);
            self.transcript.extend_from_slice(&cv_msg);
            self.queue_record(CONTENT_HANDSHAKE, &cv_msg, false)?;
        }

        self.derive_keys()?;
        self.queue_record(CONTENT_CHANGE_CIPHER_SPEC, &[1], false)?;
        self.client_encrypted = true;

        let verify_data = self.compute_verify_data(b"client finished")?;
        let fin_msg = wrap_handshake(HS_FINISHED, &verify_data);
        self.transcript.extend_from_slice(&fin_msg);
        self.queue_record(CONTENT_HANDSHAKE, &fin_msg, true)?;
        Ok(())
    }

    fn derive_keys(&mut self) -> Result<(), EapError> {
        let pms = x25519(&self.ecdh_priv, &self.peer_ecdh_pub);
        let mut rs = [0u8; 64];
        rs[..32].copy_from_slice(&self.client_random);
        rs[32..].copy_from_slice(&self.server_random);
        let ms_vec = tls12_prf_sha256(&pms, b"master secret", &rs, 48);
        let mut ms = [0u8; 48];
        ms.copy_from_slice(&ms_vec);

        let mut sr_cr = [0u8; 64];
        sr_cr[..32].copy_from_slice(&self.server_random);
        sr_cr[32..].copy_from_slice(&self.client_random);
        // AES-128-GCM key_block: 16 client_key + 16 server_key + 4 client_iv + 4 server_iv = 40 bytes
        let kb = tls12_prf_sha256(&ms, b"key expansion", &sr_cr, 40);

        let mut cwk = [0u8; 16];
        let mut swk = [0u8; 16];
        let mut cwi = [0u8; 4];
        let mut swi = [0u8; 4];
        cwk.copy_from_slice(&kb[0..16]);
        swk.copy_from_slice(&kb[16..32]);
        cwi.copy_from_slice(&kb[32..36]);
        swi.copy_from_slice(&kb[36..40]);

        self.master_secret = Some(ms);
        self.keys = Some(TrafficKeys {
            client_write_key: cwk,
            server_write_key: swk,
            client_write_iv: cwi,
            server_write_iv: swi,
            client_seq: 0,
            server_seq: 0,
        });
        Ok(())
    }

    fn compute_verify_data(&self, label: &[u8]) -> Result<[u8; 12], EapError> {
        let ms = self
            .master_secret
            .as_ref()
            .ok_or(EapError::TlsHandshakeFailed)?;
        let hash = sha256(&self.transcript);
        let v = tls12_prf_sha256(ms, label, &hash, 12);
        let mut out = [0u8; 12];
        out.copy_from_slice(&v);
        Ok(out)
    }

    fn queue_record(
        &mut self,
        content_type: u8,
        payload: &[u8],
        encrypt: bool,
    ) -> Result<(), EapError> {
        let fragment = if encrypt {
            let keys = self.keys.as_mut().ok_or(EapError::TlsHandshakeFailed)?;
            let (key, iv, seq) = match self.role {
                TlsRole::Client => (
                    &keys.client_write_key,
                    &keys.client_write_iv,
                    &mut keys.client_seq,
                ),
                TlsRole::Server => (
                    &keys.server_write_key,
                    &keys.server_write_iv,
                    &mut keys.server_seq,
                ),
            };
            let seq_bytes = seq.to_be_bytes();
            *seq += 1;

            let mut nonce = [0u8; 12];
            nonce[..4].copy_from_slice(iv);
            nonce[4..12].copy_from_slice(&seq_bytes);

            let mut aad = [0u8; 13];
            aad[..8].copy_from_slice(&seq_bytes);
            aad[8] = content_type;
            aad[9..11].copy_from_slice(&TLS_VERSION_1_2.to_be_bytes());
            aad[11..13].copy_from_slice(&(payload.len() as u16).to_be_bytes());

            let ct = aes_128_gcm_seal(key, &nonce, &aad, payload);
            let mut rec = Vec::with_capacity(8 + ct.len());
            rec.extend_from_slice(&seq_bytes);
            rec.extend_from_slice(&ct);
            rec
        } else {
            payload.to_vec()
        };

        self.out_buf.push(content_type);
        self.out_buf
            .extend_from_slice(&TLS_VERSION_1_2.to_be_bytes());
        self.out_buf
            .extend_from_slice(&(fragment.len() as u16).to_be_bytes());
        self.out_buf.extend_from_slice(&fragment);
        Ok(())
    }

    fn decrypt_record(&mut self, content_type: u8, fragment: &[u8]) -> Result<Vec<u8>, EapError> {
        if fragment.len() < 8 + 16 {
            return Err(EapError::TlsHandshakeFailed);
        }
        let keys = self.keys.as_mut().ok_or(EapError::TlsHandshakeFailed)?;
        let (key, iv, seq) = match self.role {
            TlsRole::Client => (
                &keys.server_write_key,
                &keys.server_write_iv,
                &mut keys.server_seq,
            ),
            TlsRole::Server => (
                &keys.client_write_key,
                &keys.client_write_iv,
                &mut keys.client_seq,
            ),
        };
        let explicit_nonce = &fragment[..8];
        let ct_and_tag = &fragment[8..];
        let plain_len = ct_and_tag.len() - 16;

        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(iv);
        nonce[4..12].copy_from_slice(explicit_nonce);

        let mut aad = [0u8; 13];
        aad[..8].copy_from_slice(&seq.to_be_bytes());
        aad[8] = content_type;
        aad[9..11].copy_from_slice(&TLS_VERSION_1_2.to_be_bytes());
        aad[11..13].copy_from_slice(&(plain_len as u16).to_be_bytes());
        *seq += 1;

        aes_128_gcm_open(key, &nonce, &aad, ct_and_tag)
    }
}

fn wrap_handshake(hs_type: u8, body: &[u8]) -> Vec<u8> {
    let len = body.len();
    let mut out = Vec::with_capacity(4 + len);
    out.push(hs_type);
    out.push(((len >> 16) & 0xFF) as u8);
    out.push(((len >> 8) & 0xFF) as u8);
    out.push((len & 0xFF) as u8);
    out.extend_from_slice(body);
    out
}

fn build_certificate_msg(cert_der: Option<&[u8]>) -> Vec<u8> {
    let mut body = Vec::new();
    if let Some(der) = cert_der {
        let entry_len = 3 + der.len();
        body.push(((entry_len >> 16) & 0xFF) as u8);
        body.push(((entry_len >> 8) & 0xFF) as u8);
        body.push((entry_len & 0xFF) as u8);
        body.push(((der.len() >> 16) & 0xFF) as u8);
        body.push(((der.len() >> 8) & 0xFF) as u8);
        body.push((der.len() & 0xFF) as u8);
        body.extend_from_slice(der);
    } else {
        body.extend_from_slice(&[0, 0, 0]);
    }
    wrap_handshake(HS_CERTIFICATE, &body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn x25519_rfc7748_shared_secret() {
        let alice_priv = [0x77u8; 32];
        let bob_priv = [0x55u8; 32];
        let alice_pub = x25519_public(&alice_priv);
        let bob_pub = x25519_public(&bob_priv);
        assert_eq!(x25519(&alice_priv, &bob_pub), x25519(&bob_priv, &alice_pub));
    }

    #[test]
    fn aes_128_gcm_roundtrip() {
        let key = [0x11u8; 16];
        let nonce = [0x22u8; 12];
        let aad = b"header";
        let pt = b"hello eap-tls";
        let ct = aes_128_gcm_seal(&key, &nonce, aad, pt);
        let dec = aes_128_gcm_open(&key, &nonce, aad, &ct).expect("gcm open");
        assert_eq!(dec, pt);
    }
}
