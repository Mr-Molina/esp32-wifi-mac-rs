//! SoftAP 802.11i Authenticator Helpers, CSPRNG, and Group Key Rotation.
//!
//! Provides hardware TRNG (`RNG_DATA_REG = 0x3FF7_5144` on Xtensa) and
//! deterministic host-test CSPRNG sources, byte-exact EAPOL-Key `KeyInfo` and
//! Msg 2 RSN IE downgrade validation, and Group Key Handshake (`GM1`/`GM2`)
//! frame construction with `gtk_key_id` `1 <-> 2` rotation.

use crate::crypto::aes::{aes_wrap, omac1_aes_128};
use crate::crypto::hash::{ct_eq, hmac_sha1_vector, hmac_sha256_vector, sha256_vector};
use crate::ie::{parse_rsn_ie, WPA_CIPHER_CCMP};

/// ESP32 hardware TRNG data register address (`RNG_DATA_REG`).
pub const RNG_DATA_REG: usize = 0x3FF7_5144;

/// EAPOL-Key `KeyInfo` bitmask for Key Descriptor Version (`0..=2`).
pub const KEY_INFO_VERSION_MASK: u16 = 0x0007;
/// EAPOL-Key `KeyInfo` Pairwise key flag (`bit 3`).
pub const KEY_INFO_PAIRWISE: u16 = 0x0008;
/// EAPOL-Key `KeyInfo` Install flag (`bit 6`).
pub const KEY_INFO_INSTALL: u16 = 0x0040;
/// EAPOL-Key `KeyInfo` Key Ack flag (`bit 7`).
pub const KEY_INFO_ACK: u16 = 0x0080;
/// EAPOL-Key `KeyInfo` Key MIC flag (`bit 8`).
pub const KEY_INFO_MIC: u16 = 0x0100;
/// EAPOL-Key `KeyInfo` Secure flag (`bit 9`).
pub const KEY_INFO_SECURE: u16 = 0x0200;
/// EAPOL-Key `KeyInfo` Error flag (`bit 10`).
pub const KEY_INFO_ERROR: u16 = 0x0400;
/// EAPOL-Key `KeyInfo` Request flag (`bit 11`).
pub const KEY_INFO_REQUEST: u16 = 0x0800;
/// EAPOL-Key `KeyInfo` Encrypted Key Data flag (`bit 12`).
pub const KEY_INFO_ENC_KEY_DATA: u16 = 0x1000;
/// EAPOL-Key `KeyInfo` SMK Message flag (`bit 13`).
pub const KEY_INFO_SMK: u16 = 0x2000;

/// RSN Capability bit for Management Frame Protection Capable (`MFPC`).
const RSN_CAP_MFPC: u16 = 0x0080;
/// RSN Capability bit for Management Frame Protection Required (`MFPR`).
const RSN_CAP_MFPR: u16 = 0x0040;

/// Reason an authenticator rejected an incoming EAPOL-Key message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthRejectReason {
    /// Key descriptor type is not RSN (`2`).
    InvalidDescriptorType,
    /// `KeyInfo` flags or key descriptor version do not match the expected message.
    InvalidKeyInfo,
    /// Replay counter does not match the expected value.
    ReplayMismatch,
    /// Msg 2 RSN IE is missing or malformed.
    MissingRsnIe,
    /// Msg 2 RSN IE attempted a cipher, AKM, or PMF downgrade.
    RsnDowngrade,
    /// EAPOL-Key MIC verification failed.
    MicFailure,
    /// Output buffer is too small for the requested frame.
    BufferTooSmall,
    /// AES Key Wrap failed.
    KeyWrapFailed,
}

/// Cryptographically secure pseudo-random number generator source for nonces and keys.
pub trait CsprngSource {
    /// Fills `out` with random bytes.
    fn fill_bytes(&mut self, out: &mut [u8]);
}

/// Hardware TRNG entropy source backed by ESP32 `RNG_DATA_REG` on Xtensa,
/// with a counter-mixed SHA-256 CSPRNG fallback on host targets.
#[derive(Debug, Clone)]
pub struct HardwareTrng {
    #[cfg(not(target_arch = "xtensa"))]
    fallback_state: [u8; 32],
    #[cfg(not(target_arch = "xtensa"))]
    counter: u64,
}

impl HardwareTrng {
    /// Creates a new [`HardwareTrng`] instance seeded with `seed`.
    #[must_use]
    pub fn new(#[cfg_attr(target_arch = "xtensa", allow(unused_variables))] seed: &[u8]) -> Self {
        #[cfg(not(target_arch = "xtensa"))]
        {
            let state = sha256_vector(&[b"esp32-trng-init", seed]);
            Self {
                fallback_state: state,
                counter: 1,
            }
        }
        #[cfg(target_arch = "xtensa")]
        {
            Self {}
        }
    }

    #[cfg(target_arch = "xtensa")]
    fn read_hw_word() -> u32 {
        // SAFETY: `RNG_DATA_REG` (0x3FF7_5144) is the read-only ESP32 hardware
        // random number generator data register mapped in peripheral MMIO space.
        unsafe { core::ptr::read_volatile(RNG_DATA_REG as *const u32) }
    }
}

impl Default for HardwareTrng {
    fn default() -> Self {
        Self::new(b"default-seed")
    }
}

impl CsprngSource for HardwareTrng {
    fn fill_bytes(&mut self, out: &mut [u8]) {
        #[cfg(target_arch = "xtensa")]
        {
            let mut idx = 0;
            while idx < out.len() {
                let word = Self::read_hw_word().to_le_bytes();
                let take = (out.len() - idx).min(4);
                out[idx..idx + take].copy_from_slice(&word[..take]);
                idx += take;
            }
        }
        #[cfg(not(target_arch = "xtensa"))]
        {
            let mut idx = 0;
            while idx < out.len() {
                let ctr = self.counter.to_le_bytes();
                self.counter = self.counter.wrapping_add(1);
                let block = sha256_vector(&[&self.fallback_state, &ctr]);
                self.fallback_state = sha256_vector(&[&block, b"reseed"]);
                let take = (out.len() - idx).min(32);
                out[idx..idx + take].copy_from_slice(&block[..take]);
                idx += take;
            }
        }
    }
}

/// Deterministic SHA-256-CTR CSPRNG for reproducible host tests.
#[derive(Debug, Clone)]
pub struct DeterministicCsprng {
    state: [u8; 32],
    counter: u64,
}

impl DeterministicCsprng {
    /// Creates a deterministic CSPRNG from `seed`.
    #[must_use]
    pub fn new(seed: &[u8]) -> Self {
        Self {
            state: sha256_vector(&[b"esp32-det-csprng", seed]),
            counter: 0,
        }
    }
}

impl CsprngSource for DeterministicCsprng {
    fn fill_bytes(&mut self, out: &mut [u8]) {
        let mut idx = 0;
        while idx < out.len() {
            let ctr = self.counter.to_le_bytes();
            self.counter = self.counter.wrapping_add(1);
            let block = sha256_vector(&[&self.state, &ctr]);
            let take = (out.len() - idx).min(32);
            out[idx..idx + take].copy_from_slice(&block[..take]);
            idx += take;
        }
    }
}

/// Generates a fresh 32-byte ANonce or SNonce from `rng`.
pub fn generate_nonce<R: CsprngSource>(rng: &mut R) -> [u8; 32] {
    let mut nonce = [0u8; 32];
    rng.fill_bytes(&mut nonce);
    nonce
}

/// Generates a fresh 16-byte Group Temporal Key (GTK) from `rng`.
pub fn generate_gtk<R: CsprngSource>(rng: &mut R) -> [u8; 16] {
    let mut gtk = [0u8; 16];
    rng.fill_bytes(&mut gtk);
    gtk
}

/// Generates a fresh 16-byte Integrity Group Temporal Key (IGTK) from `rng`.
pub fn generate_igtk<R: CsprngSource>(rng: &mut R) -> [u8; 16] {
    let mut igtk = [0u8; 16];
    rng.fill_bytes(&mut igtk);
    igtk
}

/// Toggles the SoftAP GTK key ID between `1` and `2`.
#[must_use]
pub const fn toggle_gtk_key_id(current: u8) -> u8 {
    if current == 1 {
        2
    } else {
        1
    }
}

/// Performs byte-exact `KeyInfo` validation for 4-Way Handshake Message 2.
pub const fn validate_msg2_key_info(
    key_info: u16,
    expected_kver: u16,
) -> Result<(), AuthRejectReason> {
    let kver = key_info & KEY_INFO_VERSION_MASK;
    if kver != (expected_kver & KEY_INFO_VERSION_MASK) {
        return Err(AuthRejectReason::InvalidKeyInfo);
    }
    let required = KEY_INFO_PAIRWISE | KEY_INFO_MIC;
    let forbidden = KEY_INFO_INSTALL
        | KEY_INFO_ACK
        | KEY_INFO_SECURE
        | KEY_INFO_ERROR
        | KEY_INFO_REQUEST
        | KEY_INFO_ENC_KEY_DATA
        | KEY_INFO_SMK;
    if (key_info & required) != required || (key_info & forbidden) != 0 {
        return Err(AuthRejectReason::InvalidKeyInfo);
    }
    Ok(())
}

/// Performs byte-exact `KeyInfo` validation for 4-Way Handshake Message 4.
pub const fn validate_msg4_key_info(
    key_info: u16,
    expected_kver: u16,
) -> Result<(), AuthRejectReason> {
    let kver = key_info & KEY_INFO_VERSION_MASK;
    if kver != (expected_kver & KEY_INFO_VERSION_MASK) {
        return Err(AuthRejectReason::InvalidKeyInfo);
    }
    let required = KEY_INFO_PAIRWISE | KEY_INFO_MIC | KEY_INFO_SECURE;
    let forbidden = KEY_INFO_INSTALL
        | KEY_INFO_ACK
        | KEY_INFO_ERROR
        | KEY_INFO_REQUEST
        | KEY_INFO_ENC_KEY_DATA
        | KEY_INFO_SMK;
    if (key_info & required) != required || (key_info & forbidden) != 0 {
        return Err(AuthRejectReason::InvalidKeyInfo);
    }
    Ok(())
}

/// Performs byte-exact `KeyInfo` validation for Group Key Handshake Message 2 (`GM2`).
pub const fn validate_group_m2_key_info(
    key_info: u16,
    expected_kver: u16,
) -> Result<(), AuthRejectReason> {
    let kver = key_info & KEY_INFO_VERSION_MASK;
    if kver != (expected_kver & KEY_INFO_VERSION_MASK) {
        return Err(AuthRejectReason::InvalidKeyInfo);
    }
    let required = KEY_INFO_MIC | KEY_INFO_SECURE;
    let forbidden = KEY_INFO_PAIRWISE
        | KEY_INFO_INSTALL
        | KEY_INFO_ACK
        | KEY_INFO_ERROR
        | KEY_INFO_REQUEST
        | KEY_INFO_ENC_KEY_DATA
        | KEY_INFO_SMK;
    if (key_info & required) != required || (key_info & forbidden) != 0 {
        return Err(AuthRejectReason::InvalidKeyInfo);
    }
    Ok(())
}

/// Validates Message 2 `KeyData` RSN IE against the negotiated AKM, ciphers, PMF
/// state, and (optionally) the exact RSN IE bytes sent in Association Request.
pub fn validate_msg2_rsn_ie(
    key_data: &[u8],
    expected_akm: u32,
    expected_pairwise: u32,
    expected_group: u32,
    require_pmf: bool,
    expected_assoc_rsn_ie: Option<&[u8]>,
) -> Result<(), AuthRejectReason> {
    if key_data.len() < 2 || key_data[0] != 0x30 {
        return Err(AuthRejectReason::MissingRsnIe);
    }
    let ie_len = 2usize + usize::from(key_data[1]);
    if ie_len > key_data.len() {
        return Err(AuthRejectReason::MissingRsnIe);
    }
    let rsn_slice = &key_data[..ie_len];

    if let Some(assoc_ie) = expected_assoc_rsn_ie {
        if assoc_ie.len() != rsn_slice.len() || !ct_eq(assoc_ie, rsn_slice) {
            return Err(AuthRejectReason::RsnDowngrade);
        }
    }

    let parsed = parse_rsn_ie(rsn_slice).map_err(|_| AuthRejectReason::MissingRsnIe)?;
    if (parsed.key_mgmt & expected_akm) == 0 {
        return Err(AuthRejectReason::RsnDowngrade);
    }
    if (parsed.pairwise_cipher & expected_pairwise) == 0 {
        return Err(AuthRejectReason::RsnDowngrade);
    }
    if parsed.group_cipher != expected_group {
        return Err(AuthRejectReason::RsnDowngrade);
    }
    if expected_pairwise == WPA_CIPHER_CCMP && parsed.pairwise_cipher != WPA_CIPHER_CCMP {
        return Err(AuthRejectReason::RsnDowngrade);
    }
    if require_pmf && (parsed.capabilities & (RSN_CAP_MFPC | RSN_CAP_MFPR)) == 0 {
        return Err(AuthRejectReason::RsnDowngrade);
    }
    Ok(())
}

/// Builds an EAPOL-Key Group Key Handshake Message 1 (`GM1`) frame into `out`.
///
/// Returns the total EAPOL frame length in bytes (`99 + wrapped_kd_len`).
pub fn build_group_m1(
    kver: u16,
    replay_counter: u64,
    gtk_key_id: u8,
    gtk: &[u8; 16],
    kck: &[u8; 16],
    kek: &[u8; 16],
    out: &mut [u8],
) -> Result<usize, AuthRejectReason> {
    // GTK KDE: 0xDD, len=22, OUI=00:0F:AC, type=0x01, key_id|tx=0, reserved=0, GTK(16).
    let mut kd_plain = [0u8; 24];
    kd_plain[0] = 0xDD;
    kd_plain[1] = 22;
    kd_plain[2..6].copy_from_slice(&[0x00, 0x0F, 0xAC, 0x01]);
    kd_plain[6] = gtk_key_id & 0x03;
    kd_plain[7] = 0x00;
    kd_plain[8..24].copy_from_slice(gtk);

    let wrapped_len = 32usize;
    let total_eapol = 99 + wrapped_len;
    if out.len() < total_eapol {
        return Err(AuthRejectReason::BufferTooSmall);
    }

    let mut kd_wrapped = [0u8; 32];
    if aes_wrap(kek, &kd_plain, &mut kd_wrapped).is_err() {
        return Err(AuthRejectReason::KeyWrapFailed);
    }

    out[..total_eapol].fill(0);
    out[0] = 2; // EAPOL version
    out[1] = 3; // EAPOL-Key
    out[2..4].copy_from_slice(&((95 + wrapped_len) as u16).to_be_bytes());
    out[4] = 2; // RSN Key Descriptor
    let ki = KEY_INFO_ACK
        | KEY_INFO_MIC
        | KEY_INFO_SECURE
        | KEY_INFO_ENC_KEY_DATA
        | (kver & KEY_INFO_VERSION_MASK);
    out[5..7].copy_from_slice(&ki.to_be_bytes());
    out[7..9].copy_from_slice(&16u16.to_be_bytes());
    out[9..17].copy_from_slice(&replay_counter.to_be_bytes());
    out[97..99].copy_from_slice(&(wrapped_len as u16).to_be_bytes());
    out[99..total_eapol].copy_from_slice(&kd_wrapped);

    let mic = if (kver & KEY_INFO_VERSION_MASK) == 2 {
        let d = hmac_sha1_vector(kck, &[&out[..total_eapol]]);
        let mut m = [0u8; 16];
        m.copy_from_slice(&d[..16]);
        m
    } else if (kver & KEY_INFO_VERSION_MASK) == 3 {
        omac1_aes_128(kck, &out[..total_eapol])
    } else {
        let d = hmac_sha256_vector(kck, &[&out[..total_eapol]]);
        let mut m = [0u8; 16];
        m.copy_from_slice(&d[..16]);
        m
    };
    out[81..97].copy_from_slice(&mic);
    Ok(total_eapol)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ie::{gen_rsn_ie_multi_akm, WPA_CIPHER_TKIP, WPA_KEY_MGMT_PSK, WPA_KEY_MGMT_SAE};

    #[test]
    fn test_csprng_and_gtk_toggle() {
        let mut rng = DeterministicCsprng::new(b"test-seed");
        let n1 = generate_nonce(&mut rng);
        let n2 = generate_nonce(&mut rng);
        assert_ne!(n1, n2);
        assert_eq!(toggle_gtk_key_id(1), 2);
        assert_eq!(toggle_gtk_key_id(2), 1);
    }

    #[test]
    fn test_validate_msg2_key_info_byte_exact() {
        assert_eq!(validate_msg2_key_info(0x010A, 2), Ok(()));
        // Reject Install bit set on Msg 2.
        assert_eq!(
            validate_msg2_key_info(0x014A, 2),
            Err(AuthRejectReason::InvalidKeyInfo)
        );
        // Reject Ack bit set on Msg 2.
        assert_eq!(
            validate_msg2_key_info(0x018A, 2),
            Err(AuthRejectReason::InvalidKeyInfo)
        );
        // Reject version mismatch.
        assert_eq!(
            validate_msg2_key_info(0x010B, 2),
            Err(AuthRejectReason::InvalidKeyInfo)
        );
    }

    #[test]
    fn test_validate_msg2_rsn_ie_rejects_downgrade() {
        let mut sae_ie = [0u8; 64];
        let sae_len = gen_rsn_ie_multi_akm(
            WPA_CIPHER_CCMP,
            WPA_CIPHER_CCMP,
            &[WPA_KEY_MGMT_SAE],
            RSN_CAP_MFPC | RSN_CAP_MFPR,
            0,
            &mut sae_ie,
        )
        .expect("sae rsn ie");

        let mut tkip_ie = [0u8; 64];
        let tkip_len = gen_rsn_ie_multi_akm(
            WPA_CIPHER_TKIP,
            WPA_CIPHER_TKIP,
            &[WPA_KEY_MGMT_PSK],
            0,
            0,
            &mut tkip_ie,
        )
        .expect("tkip rsn ie");

        assert_eq!(
            validate_msg2_rsn_ie(
                &sae_ie[..sae_len],
                WPA_KEY_MGMT_SAE,
                WPA_CIPHER_CCMP,
                WPA_CIPHER_CCMP,
                true,
                Some(&sae_ie[..sae_len]),
            ),
            Ok(())
        );
        assert_eq!(
            validate_msg2_rsn_ie(
                &tkip_ie[..tkip_len],
                WPA_KEY_MGMT_SAE,
                WPA_CIPHER_CCMP,
                WPA_CIPHER_CCMP,
                true,
                Some(&sae_ie[..sae_len]),
            ),
            Err(AuthRejectReason::RsnDowngrade)
        );
    }

    #[test]
    fn test_build_group_m1_sets_exact_flags() {
        let mut out = [0u8; 160];
        let gtk = [0xAAu8; 16];
        let kck = [0x11u8; 16];
        let kek = [0x22u8; 16];
        let len = build_group_m1(2, 5, 2, &gtk, &kck, &kek, &mut out).expect("gm1");
        assert_eq!(len, 131);
        let ki = u16::from_be_bytes([out[5], out[6]]);
        assert_eq!(ki, 0x1382);
    }
}
