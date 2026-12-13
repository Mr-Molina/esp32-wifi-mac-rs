//! Minimal pure-Rust ASN.1 DER X.509 v3 certificate parser and verifier.
#![deny(unsafe_code)]

use alloc::vec;
use alloc::vec::Vec;
use esp32_wpa2::crypto::sha256;

use crate::EapError;

// ASN.1 DER universal & context tags.
const TAG_INTEGER: u8 = 0x02;
const TAG_BIT_STRING: u8 = 0x03;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_OID: u8 = 0x06;
const TAG_UTF8_STRING: u8 = 0x0C;
const TAG_PRINTABLE_STRING: u8 = 0x13;
const TAG_IA5_STRING: u8 = 0x16;
const TAG_UTC_TIME: u8 = 0x17;
const TAG_GENERALIZED_TIME: u8 = 0x18;
const TAG_SEQUENCE: u8 = 0x30;
const TAG_SET: u8 = 0x31;

// Well-known OIDs (DER value bytes).
const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
const OID_RSA_ENCRYPTION: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
const OID_SHA256_WITH_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B];
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
const OID_P256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
const OID_P384: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x22];
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1D, 0x13];
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1D, 0x11];

/// A parsed ASN.1 DER TLV element.
#[derive(Debug, Clone, Copy)]
pub struct DerTlv<'a> {
    pub tag: u8,
    pub value: &'a [u8],
    pub full_tlv: &'a [u8],
}

/// Cursor-based ASN.1 DER reader.
#[derive(Debug, Clone, Copy)]
pub struct DerReader<'a> {
    buf: &'a [u8],
}

impl<'a> DerReader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn remaining(&self) -> &'a [u8] {
        self.buf
    }

    pub fn read_tlv(&mut self) -> Result<DerTlv<'a>, EapError> {
        if self.buf.len() < 2 {
            return Err(EapError::InvalidCertificate);
        }
        let tag = self.buf[0];
        let len_byte = self.buf[1];
        let (len, hdr_len) = if (len_byte & 0x80) == 0 {
            (usize::from(len_byte), 2usize)
        } else {
            let num_octets = usize::from(len_byte & 0x7F);
            if num_octets == 0 || num_octets > 4 || self.buf.len() < 2 + num_octets {
                return Err(EapError::InvalidCertificate);
            }
            let mut l = 0usize;
            for &b in &self.buf[2..2 + num_octets] {
                l = (l << 8) | usize::from(b);
            }
            (l, 2 + num_octets)
        };
        let end = hdr_len
            .checked_add(len)
            .ok_or(EapError::InvalidCertificate)?;
        if end > self.buf.len() {
            return Err(EapError::InvalidCertificate);
        }
        let full_tlv = &self.buf[..end];
        let value = &self.buf[hdr_len..end];
        self.buf = &self.buf[end..];
        Ok(DerTlv {
            tag,
            value,
            full_tlv,
        })
    }

    pub fn read_tag(&mut self, expected_tag: u8) -> Result<DerTlv<'a>, EapError> {
        let tlv = self.read_tlv()?;
        if tlv.tag != expected_tag {
            return Err(EapError::InvalidCertificate);
        }
        Ok(tlv)
    }

    pub fn read_sequence(&mut self) -> Result<DerReader<'a>, EapError> {
        let tlv = self.read_tag(TAG_SEQUENCE)?;
        Ok(DerReader::new(tlv.value))
    }
}

/// Subject public key extracted from an X.509 certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubjectPublicKey<'a> {
    Rsa { n: &'a [u8], e: &'a [u8] },
    EcP256 { point: &'a [u8] },
    EcP384 { point: &'a [u8] },
    Unknown,
}

/// Parsed X.509 v3 certificate fields.
#[derive(Debug, Clone)]
pub struct X509Cert<'a> {
    pub tbs_raw: &'a [u8],
    pub serial: &'a [u8],
    pub sig_alg_oid: &'a [u8],
    pub issuer_raw: &'a [u8],
    pub subject_raw: &'a [u8],
    pub not_before: u64,
    pub not_after: u64,
    pub pub_key: SubjectPublicKey<'a>,
    pub san_dns_names: Vec<&'a str>,
    pub common_name: Option<&'a str>,
    pub is_ca: bool,
    pub signature_bytes: &'a [u8],
}

/// Parse an X.509 DER certificate.
pub fn parse_x509_der(der: &[u8]) -> Result<X509Cert<'_>, EapError> {
    let mut top = DerReader::new(der);
    let mut cert_seq = top.read_sequence()?;

    let tbs_tlv = cert_seq.read_tag(TAG_SEQUENCE)?;
    let tbs_raw = tbs_tlv.full_tlv;
    let mut tbs = DerReader::new(tbs_tlv.value);

    // Optional [0] EXPLICIT Version
    if let Some(&first) = tbs.remaining().first() {
        if first == 0xA0 {
            let _ver = tbs.read_tlv()?;
        }
    }

    let serial = tbs.read_tag(TAG_INTEGER)?.value;
    let mut sig_alg_seq = tbs.read_sequence()?;
    let sig_alg_oid = sig_alg_seq.read_tag(TAG_OID)?.value;

    let issuer_tlv = tbs.read_tag(TAG_SEQUENCE)?;
    let issuer_raw = issuer_tlv.full_tlv;

    let mut validity_seq = tbs.read_sequence()?;
    let not_before = parse_asn1_time(validity_seq.read_tlv()?)?;
    let not_after = parse_asn1_time(validity_seq.read_tlv()?)?;

    let subject_tlv = tbs.read_tag(TAG_SEQUENCE)?;
    let subject_raw = subject_tlv.full_tlv;
    let common_name = extract_cn_from_name(subject_tlv.value);

    let spki_seq = tbs.read_sequence()?;
    let pub_key = parse_spki(spki_seq)?;

    let mut san_dns_names = Vec::new();
    let mut is_ca = false;

    while !tbs.is_empty() {
        let field = tbs.read_tlv()?;
        // [3] EXPLICIT Extensions
        if field.tag == 0xA3 {
            let mut ext_outer = DerReader::new(field.value);
            let mut exts = ext_outer.read_sequence()?;
            while !exts.is_empty() {
                let mut ext = exts.read_sequence()?;
                let oid = ext.read_tag(TAG_OID)?.value;
                // Optional critical BOOLEAN
                let next = ext.read_tlv()?;
                let octets = if next.tag == 0x01 {
                    ext.read_tag(TAG_OCTET_STRING)?.value
                } else if next.tag == TAG_OCTET_STRING {
                    next.value
                } else {
                    return Err(EapError::InvalidCertificate);
                };

                if oid == OID_BASIC_CONSTRAINTS {
                    is_ca = parse_basic_constraints_is_ca(octets).unwrap_or(false);
                } else if oid == OID_SUBJECT_ALT_NAME {
                    parse_san_dns(octets, &mut san_dns_names);
                }
            }
        }
    }

    let _outer_sig_alg = cert_seq.read_sequence()?;
    let sig_bit_str = cert_seq.read_tag(TAG_BIT_STRING)?;
    if sig_bit_str.value.is_empty() {
        return Err(EapError::InvalidCertificate);
    }
    let signature_bytes = &sig_bit_str.value[1..];

    Ok(X509Cert {
        tbs_raw,
        serial,
        sig_alg_oid,
        issuer_raw,
        subject_raw,
        not_before,
        not_after,
        pub_key,
        san_dns_names,
        common_name,
        is_ca,
        signature_bytes,
    })
}

fn parse_spki<'a>(mut spki: DerReader<'a>) -> Result<SubjectPublicKey<'a>, EapError> {
    let mut alg_seq = spki.read_sequence()?;
    let alg_oid = alg_seq.read_tag(TAG_OID)?.value;
    let param_oid = if !alg_seq.is_empty() {
        alg_seq.read_tlv().ok().and_then(|t| {
            if t.tag == TAG_OID {
                Some(t.value)
            } else {
                None
            }
        })
    } else {
        None
    };

    let key_bits = spki.read_tag(TAG_BIT_STRING)?;
    if key_bits.value.is_empty() {
        return Err(EapError::InvalidCertificate);
    }
    let raw_key = &key_bits.value[1..];

    if alg_oid == OID_RSA_ENCRYPTION {
        let mut rsa_seq = DerReader::new(raw_key).read_sequence()?;
        let n_raw = rsa_seq.read_tag(TAG_INTEGER)?.value;
        let e_raw = rsa_seq.read_tag(TAG_INTEGER)?.value;
        let n = strip_leading_zeros(n_raw);
        let e = strip_leading_zeros(e_raw);
        Ok(SubjectPublicKey::Rsa { n, e })
    } else if alg_oid == OID_EC_PUBLIC_KEY {
        match param_oid {
            Some(oid) if oid == OID_P256 => Ok(SubjectPublicKey::EcP256 { point: raw_key }),
            Some(oid) if oid == OID_P384 => Ok(SubjectPublicKey::EcP384 { point: raw_key }),
            _ => Ok(SubjectPublicKey::Unknown),
        }
    } else {
        Ok(SubjectPublicKey::Unknown)
    }
}

fn strip_leading_zeros(bytes: &[u8]) -> &[u8] {
    let mut idx = 0;
    while idx < bytes.len() && bytes[idx] == 0 {
        idx += 1;
    }
    &bytes[idx..]
}

fn extract_cn_from_name(name_seq: &[u8]) -> Option<&str> {
    let mut rdns = DerReader::new(name_seq);
    while !rdns.is_empty() {
        let set_tlv = rdns.read_tag(TAG_SET).ok()?;
        let mut set_r = DerReader::new(set_tlv.value);
        while !set_r.is_empty() {
            let mut atv = set_r.read_sequence().ok()?;
            let oid = atv.read_tag(TAG_OID).ok()?.value;
            let val = atv.read_tlv().ok()?;
            if oid == OID_CN
                && matches!(
                    val.tag,
                    TAG_UTF8_STRING | TAG_PRINTABLE_STRING | TAG_IA5_STRING
                )
            {
                return core::str::from_utf8(val.value).ok();
            }
        }
    }
    None
}

fn parse_basic_constraints_is_ca(octets: &[u8]) -> Result<bool, EapError> {
    let mut seq = DerReader::new(octets).read_sequence()?;
    if seq.is_empty() {
        return Ok(false);
    }
    let first = seq.read_tlv()?;
    if first.tag == 0x01 && !first.value.is_empty() {
        Ok(first.value[0] != 0)
    } else {
        Ok(false)
    }
}

fn parse_san_dns<'a>(octets: &'a [u8], out: &mut Vec<&'a str>) {
    let Ok(mut seq) = DerReader::new(octets).read_sequence() else {
        return;
    };
    while !seq.is_empty() {
        let Ok(gn) = seq.read_tlv() else {
            break;
        };
        // GeneralName dNSName [2] IMPLICIT IA5String -> tag 0x82
        if gn.tag == 0x82 {
            if let Ok(s) = core::str::from_utf8(gn.value) {
                out.push(s);
            }
        }
    }
}

fn parse_asn1_time(tlv: DerTlv<'_>) -> Result<u64, EapError> {
    let s = core::str::from_utf8(tlv.value).map_err(|_| EapError::InvalidCertificate)?;
    let b = s.as_bytes();
    let (year, rest) = match tlv.tag {
        TAG_UTC_TIME => {
            if b.len() < 13 {
                return Err(EapError::InvalidCertificate);
            }
            let yy = parse_2d(&b[0..2])?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (year, &b[2..])
        }
        TAG_GENERALIZED_TIME => {
            if b.len() < 15 {
                return Err(EapError::InvalidCertificate);
            }
            let yyyy = parse_2d(&b[0..2])? * 100 + parse_2d(&b[2..4])?;
            (yyyy, &b[4..])
        }
        _ => return Err(EapError::InvalidCertificate),
    };
    let month = parse_2d(&rest[0..2])?;
    let day = parse_2d(&rest[2..4])?;
    let hour = parse_2d(&rest[4..6])?;
    let min = parse_2d(&rest[6..8])?;
    let sec = parse_2d(&rest[8..10])?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return Err(EapError::InvalidCertificate);
    }
    Ok(ymd_hms_to_unix(year, month, day, hour, min, sec))
}

fn parse_2d(b: &[u8]) -> Result<u64, EapError> {
    if b.len() < 2 || !b[0].is_ascii_digit() || !b[1].is_ascii_digit() {
        return Err(EapError::InvalidCertificate);
    }
    Ok(u64::from(b[0] - b'0') * 10 + u64::from(b[1] - b'0'))
}

fn ymd_hms_to_unix(year: u64, month: u64, day: u64, hour: u64, min: u64, sec: u64) -> u64 {
    // Civil-from-days algorithm (Howard Hinnant) adapted for u64 >= 1970.
    let y = if month <= 2 { year - 1 } else { year };
    let era = y / 400;
    let yoe = y - era * 400;
    let m = month;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    days * 86_400 + hour * 3600 + min * 60 + sec
}

/// Check whether `cert` matches `expected_domain` (SAN dNSName preferred, fallback to CN).
pub fn matches_domain(cert: &X509Cert<'_>, expected_domain: &str) -> bool {
    if !cert.san_dns_names.is_empty() {
        return cert
            .san_dns_names
            .iter()
            .any(|san| dns_pattern_matches(san, expected_domain));
    }
    if let Some(cn) = cert.common_name {
        return dns_pattern_matches(cn, expected_domain);
    }
    false
}

fn dns_pattern_matches(pattern: &str, host: &str) -> bool {
    if pattern.eq_ignore_ascii_case(host) {
        return true;
    }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        if let Some(dot_pos) = host.find('.') {
            let host_rest = &host[dot_pos + 1..];
            return !host_rest.is_empty() && host_rest.eq_ignore_ascii_case(suffix);
        }
    }
    false
}

/// Verify an X.509 leaf certificate against an optional CA DER certificate, domain, and time.
pub fn verify_cert_chain<'a>(
    leaf_der: &'a [u8],
    ca_der: Option<&[u8]>,
    domain_match: Option<&str>,
    now_unix: Option<u64>,
    disable_time_check: bool,
) -> Result<X509Cert<'a>, EapError> {
    let leaf = parse_x509_der(leaf_der)?;

    if !disable_time_check {
        if let Some(now) = now_unix {
            if now < leaf.not_before || now > leaf.not_after {
                return Err(EapError::CertificateExpired);
            }
        }
    }

    if let Some(domain) = domain_match {
        if !matches_domain(&leaf, domain) {
            return Err(EapError::DomainMismatch);
        }
    }

    if let Some(ca_bytes) = ca_der {
        let ca = parse_x509_der(ca_bytes)?;
        if !ca.is_ca {
            return Err(EapError::InvalidCertificate);
        }
        if leaf.issuer_raw != ca.subject_raw {
            return Err(EapError::InvalidCertificate);
        }
        if !disable_time_check {
            if let Some(now) = now_unix {
                if now < ca.not_before || now > ca.not_after {
                    return Err(EapError::CertificateExpired);
                }
            }
        }
        if leaf.sig_alg_oid == OID_SHA256_WITH_RSA {
            if let SubjectPublicKey::Rsa { n, e } = ca.pub_key {
                if !rsa_pkcs1_v15_sha256_verify(n, e, leaf.tbs_raw, leaf.signature_bytes) {
                    return Err(EapError::InvalidCertificate);
                }
            } else {
                return Err(EapError::InvalidCertificate);
            }
        }
    }

    Ok(leaf)
}

// ---------------------------------------------------------------------------
// Minimal Pure-Rust RSA PKCS#1 v1.5 SHA-256 Verification
// ---------------------------------------------------------------------------

/// Verify an RSA PKCS#1 v1.5 SHA-256 signature.
pub fn rsa_pkcs1_v15_sha256_verify(n: &[u8], e: &[u8], message: &[u8], sig: &[u8]) -> bool {
    let k = n.len();
    if k < 64 || sig.len() != k || e.is_empty() {
        return false;
    }
    let Some(em) = modexp_be(sig, e, n) else {
        return false;
    };
    if em.len() != k || em[0] != 0x00 || em[1] != 0x01 {
        return false;
    }
    // DigestInfo prefix for SHA-256 (19 bytes) + 32-byte digest = 51 bytes.
    const SHA256_DIGEST_INFO: [u8; 19] = [
        0x30, 0x31, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        0x05, 0x00, 0x04, 0x20,
    ];
    let t_len = SHA256_DIGEST_INFO.len() + 32;
    if k < t_len + 11 {
        return false;
    }
    let ps_end = k - t_len - 1;
    if em[2..ps_end].iter().any(|&b| b != 0xFF) || em[ps_end] != 0x00 {
        return false;
    }
    let t = &em[ps_end + 1..];
    if t[..19] != SHA256_DIGEST_INFO {
        return false;
    }
    let digest = sha256(message);
    esp32_wpa2::crypto::ct_eq(&t[19..], &digest)
}

/// Big-endian modular exponentiation `base^exp mod modulus` (returned zero-padded to `modulus.len()`).
fn modexp_be(base: &[u8], exp: &[u8], modulus: &[u8]) -> Option<Vec<u8>> {
    let n_len = modulus.len();
    if n_len == 0 || modulus.iter().all(|&b| b == 0) {
        return None;
    }
    let n_limbs = bytes_to_limbs(modulus);
    let b_limbs = mod_reduce(&bytes_to_limbs(base), &n_limbs);

    let mut result = vec![0u32; n_limbs.len()];
    result[0] = 1;

    for &byte in exp {
        for bit_idx in (0..8).rev() {
            result = mod_mul(&result, &result, &n_limbs);
            if ((byte >> bit_idx) & 1) == 1 {
                result = mod_mul(&result, &b_limbs, &n_limbs);
            }
        }
    }

    Some(limbs_to_bytes_padded(&result, n_len))
}

fn bytes_to_limbs(bytes: &[u8]) -> Vec<u32> {
    let limb_count = bytes.len().div_ceil(4).max(1);
    let mut limbs = vec![0u32; limb_count];
    for (i, &b) in bytes.iter().rev().enumerate() {
        limbs[i / 4] |= u32::from(b) << ((i % 4) * 8);
    }
    limbs
}

fn limbs_to_bytes_padded(limbs: &[u32], len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    for (i, byte) in out.iter_mut().rev().enumerate() {
        let limb_idx = i / 4;
        if limb_idx < limbs.len() {
            *byte = ((limbs[limb_idx] >> ((i % 4) * 8)) & 0xFF) as u8;
        }
    }
    out
}

fn cmp_limbs(a: &[u32], b: &[u32]) -> core::cmp::Ordering {
    let max_len = a.len().max(b.len());
    for i in (0..max_len).rev() {
        let av = a.get(i).copied().unwrap_or(0);
        let bv = b.get(i).copied().unwrap_or(0);
        match av.cmp(&bv) {
            core::cmp::Ordering::Equal => continue,
            ord => return ord,
        }
    }
    core::cmp::Ordering::Equal
}

fn sub_limbs(a: &[u32], b: &[u32]) -> Vec<u32> {
    let mut out = vec![0u32; a.len()];
    let mut borrow: u64 = 0;
    for i in 0..a.len() {
        let av = u64::from(a[i]);
        let bv = u64::from(b.get(i).copied().unwrap_or(0)) + borrow;
        if av >= bv {
            out[i] = (av - bv) as u32;
            borrow = 0;
        } else {
            out[i] = ((1u64 << 32) + av - bv) as u32;
            borrow = 1;
        }
    }
    out
}

fn mod_reduce(a: &[u32], m: &[u32]) -> Vec<u32> {
    let mut rem = vec![0u32; m.len() + 1];
    let total_bits = a.len() * 32;
    for bit_idx in (0..total_bits).rev() {
        // Shift rem left by 1
        let mut carry = (a[bit_idx / 32] >> (bit_idx % 32)) & 1;
        for limb in &mut rem {
            let next_carry = *limb >> 31;
            *limb = (*limb << 1) | carry;
            carry = next_carry;
        }
        if cmp_limbs(&rem, m) != core::cmp::Ordering::Less {
            rem = sub_limbs(&rem, m);
        }
    }
    rem.truncate(m.len());
    rem
}

fn mod_mul(a: &[u32], b: &[u32], m: &[u32]) -> Vec<u32> {
    let mut prod = vec![0u32; a.len() + b.len()];
    for (i, &av) in a.iter().enumerate() {
        let mut carry = 0u64;
        for (j, &bv) in b.iter().enumerate() {
            let cur = u64::from(prod[i + j]) + u64::from(av) * u64::from(bv) + carry;
            prod[i + j] = cur as u32;
            carry = cur >> 32;
        }
        prod[i + b.len()] = prod[i + b.len()].wrapping_add(carry as u32);
    }
    mod_reduce(&prod, m)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_and_exact_domain_match() {
        assert!(dns_pattern_matches(
            "radius.example.com",
            "radius.example.com"
        ));
        assert!(dns_pattern_matches("*.example.com", "radius.example.com"));
        assert!(!dns_pattern_matches("*.example.com", "example.com"));
        assert!(!dns_pattern_matches("*.example.com", "a.b.example.com"));
    }
}
