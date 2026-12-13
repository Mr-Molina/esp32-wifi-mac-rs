//! Pure-Rust WPA3-SAE (RFC 7664 / IEEE 802.11-2020) P-256 Dragonfly Key Exchange.
//!
//! Provides `#![no_std]`, zero-`unsafe`, constant-time NIST P-256 modular and
//! elliptic-curve arithmetic for WPA3-SAE Hash-to-Element (H2E) PWE derivation
//! and Commit/Confirm authentication yielding a 32-byte PMK.

use crate::crypto::hash::{ct_eq, hmac_sha256_vector, sha256_vector, zeroize_bytes, zeroize_u32s};

/// Errors returned by WPA3-SAE operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SaeError {
    /// Randomness or mask scalar was zero or invalid modulo curve order `q`.
    InvalidScalar,
    /// Peer commit scalar is out of range `[2, q-1]`.
    InvalidPeerScalar,
    /// Peer commit element is not a valid point on NIST P-256.
    InvalidPeerElement,
    /// Peer commit echoed our own scalar and element (reflection attack).
    ReflectionDetected,
    /// Derived shared secret point `K` is the point at infinity.
    DegenerateSharedSecret,
    /// Hash-to-Element failed to find a valid curve point within the iteration bound.
    PweDerivationFailed,
    /// SAE operation invoked in an invalid protocol state.
    InvalidState,
    /// Peer confirm tag did not match expected HMAC-SHA256 value.
    ConfirmMismatch,
}

/// 256-bit unsigned integer in little-endian `[u64; 4]` limb representation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct U256([u64; 4]);

/// NIST P-256 prime modulus:
/// `p = 2^256 - 2^224 + 2^192 + 2^96 - 1`.
const P256_P: U256 = U256([
    0xFFFF_FFFF_FFFF_FFFF,
    0x0000_0000_FFFF_FFFF,
    0x0000_0000_0000_0000,
    0xFFFF_FFFF_0000_0001,
]);

/// `(p + 1) / 4` for constant-time modular square root (`p ≡ 3 (mod 4)`).
const P256_P_PLUS_1_DIV_4: U256 = U256([
    0x0000_0000_0000_0000,
    0x0000_0000_4000_0000,
    0x4000_0000_0000_0000,
    0x3FFF_FFFF_C000_0000,
]);

/// NIST P-256 curve order `q`.
const P256_Q: U256 = U256([
    0xF3B9_CAC2_FC63_2551,
    0xBCE6_FAAD_A717_9E84,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_0000_0000,
]);

/// NIST P-256 curve coefficient `b`.
const P256_B: U256 = U256([
    0x3BCE_3C3E_27D2_604B,
    0x651D_06B0_CC53_B0F6,
    0xB3EB_BD55_7698_86BC,
    0x5AC6_35D8_AA3A_93E7,
]);

impl U256 {
    const ZERO: Self = Self([0, 0, 0, 0]);
    const ONE: Self = Self([1, 0, 0, 0]);

    fn from_be_bytes(bytes: &[u8; 32]) -> Self {
        let mut limbs = [0u64; 4];
        let mut i = 0usize;
        while i < 4 {
            let off = (3 - i) * 8;
            limbs[i] = u64::from_be_bytes([
                bytes[off],
                bytes[off + 1],
                bytes[off + 2],
                bytes[off + 3],
                bytes[off + 4],
                bytes[off + 5],
                bytes[off + 6],
                bytes[off + 7],
            ]);
            i += 1;
        }
        Self(limbs)
    }

    fn to_be_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        let mut i = 0usize;
        while i < 4 {
            let off = (3 - i) * 8;
            let b = self.0[i].to_be_bytes();
            out[off..off + 8].copy_from_slice(&b);
            i += 1;
        }
        out
    }

    /// Returns `1` if `self == 0`, else `0`, in constant time.
    fn ct_is_zero(self) -> u64 {
        let acc = self.0[0] | self.0[1] | self.0[2] | self.0[3];
        // High bit of `(acc | acc.wrapping_neg())` is 1 iff acc != 0.
        let nz = (acc | acc.wrapping_neg()) >> 63;
        nz ^ 1
    }

    /// Returns `1` if `self == other`, else `0`, in constant time.
    fn ct_eq(self, other: Self) -> u64 {
        let diff = (self.0[0] ^ other.0[0])
            | (self.0[1] ^ other.0[1])
            | (self.0[2] ^ other.0[2])
            | (self.0[3] ^ other.0[3]);
        let nz = (diff | diff.wrapping_neg()) >> 63;
        nz ^ 1
    }

    /// Constant-time selection: returns `a` if `choice == 0`, `b` if `choice == 1`.
    fn ct_select(a: Self, b: Self, choice: u64) -> Self {
        let mask = 0u64.wrapping_sub(choice & 1);
        Self([
            a.0[0] ^ ((a.0[0] ^ b.0[0]) & mask),
            a.0[1] ^ ((a.0[1] ^ b.0[1]) & mask),
            a.0[2] ^ ((a.0[2] ^ b.0[2]) & mask),
            a.0[3] ^ ((a.0[3] ^ b.0[3]) & mask),
        ])
    }

    /// Adds `self + rhs`, returning `(sum, carry_out)` in constant time.
    fn adc(self, rhs: Self) -> (Self, u64) {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        let mut i = 0usize;
        while i < 4 {
            let s = (self.0[i] as u128) + (rhs.0[i] as u128) + carry;
            out[i] = s as u64;
            carry = s >> 64;
            i += 1;
        }
        (Self(out), carry as u64)
    }

    /// Subtracts `self - rhs`, returning `(diff, borrow_out)` in constant time.
    fn sbb(self, rhs: Self) -> (Self, u64) {
        let mut out = [0u64; 4];
        let mut borrow = 0u128;
        let mut i = 0usize;
        while i < 4 {
            let a = self.0[i] as u128;
            let b = (rhs.0[i] as u128) + borrow;
            let d = a.wrapping_sub(b);
            out[i] = d as u64;
            borrow = (a < b) as u128;
            i += 1;
        }
        (Self(out), borrow as u64)
    }

    /// Returns `1` if `self < rhs`, else `0`, in constant time.
    fn ct_lt(self, rhs: Self) -> u64 {
        let (_, borrow) = self.sbb(rhs);
        borrow
    }

    /// Reduces `self` modulo `m` assuming `self < 2*m`.
    fn reduce_once(self, m: Self) -> Self {
        let (sub, borrow) = self.sbb(m);
        Self::ct_select(sub, self, borrow)
    }

    /// `(self + rhs) mod m` assuming `self, rhs < m`.
    fn add_mod(self, rhs: Self, m: Self) -> Self {
        let (sum, carry) = self.adc(rhs);
        let (sub, borrow) = sum.sbb(m);
        // Use `sub` if `carry == 1 || borrow == 0`.
        let use_sum = (carry ^ 1) & borrow;
        Self::ct_select(sub, sum, use_sum)
    }

    /// `(self - rhs) mod m` assuming `self, rhs < m`.
    fn sub_mod(self, rhs: Self, m: Self) -> Self {
        let (diff, borrow) = self.sbb(rhs);
        let (fixed, _) = diff.adc(m);
        Self::ct_select(diff, fixed, borrow)
    }

    /// Constant-time `(self * rhs) mod m` via 256-step double-and-add.
    fn mul_mod(self, rhs: Self, m: Self) -> Self {
        let mut acc = Self::ZERO;
        let mut bit_idx = 256usize;
        while bit_idx > 0 {
            bit_idx -= 1;
            acc = acc.add_mod(acc, m);
            let word = bit_idx / 64;
            let bit = (rhs.0[word] >> (bit_idx % 64)) & 1;
            let added = acc.add_mod(self, m);
            acc = Self::ct_select(acc, added, bit);
        }
        acc
    }

    /// Constant-time `self^exp mod m`.
    fn pow_mod(self, exp: Self, m: Self) -> Self {
        let mut base = self.reduce_once(m);
        let mut acc = Self::ONE;
        let mut bit_idx = 0usize;
        while bit_idx < 256 {
            let word = bit_idx / 64;
            let bit = (exp.0[word] >> (bit_idx % 64)) & 1;
            let prod = acc.mul_mod(base, m);
            acc = Self::ct_select(acc, prod, bit);
            base = base.mul_mod(base, m);
            bit_idx += 1;
        }
        acc
    }

    /// Modular inverse `self^(m - 2) mod m` for prime `m`.
    fn inv_mod_prime(self, m: Self) -> Self {
        let (exp, _) = m.sbb(Self::from_be_bytes(&[
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 2,
        ]));
        self.pow_mod(exp, m)
    }
}

/// Affine point on NIST P-256.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EcPoint {
    x: U256,
    y: U256,
}

impl EcPoint {
    /// Returns the 32-byte big-endian x-coordinate.
    pub fn x_bytes(&self) -> [u8; 32] {
        self.x.to_be_bytes()
    }

    /// Returns the 32-byte big-endian y-coordinate.
    pub fn y_bytes(&self) -> [u8; 32] {
        self.y.to_be_bytes()
    }

    /// Constructs a point from big-endian coordinates, validating that it lies on P-256.
    pub fn from_be_bytes(x_bytes: &[u8; 32], y_bytes: &[u8; 32]) -> Result<Self, SaeError> {
        let x = U256::from_be_bytes(x_bytes);
        let y = U256::from_be_bytes(y_bytes);
        if x.ct_lt(P256_P) == 0 || y.ct_lt(P256_P) == 0 {
            return Err(SaeError::InvalidPeerElement);
        }
        let pt = Self { x, y };
        if !pt.is_on_curve() {
            return Err(SaeError::InvalidPeerElement);
        }
        Ok(pt)
    }

    /// Checks `y^2 == x^3 - 3x + b (mod p)`.
    fn is_on_curve(&self) -> bool {
        let lhs = self.y.mul_mod(self.y, P256_P);
        let rhs = rhs_curve_eq(self.x);
        lhs.ct_eq(rhs) == 1
    }
}

/// Evaluates `x^3 - 3x + b (mod p)`.
fn rhs_curve_eq(x: U256) -> U256 {
    let x2 = x.mul_mod(x, P256_P);
    let x3 = x2.mul_mod(x, P256_P);
    let two_x = x.add_mod(x, P256_P);
    let three_x = two_x.add_mod(x, P256_P);
    x3.sub_mod(three_x, P256_P).add_mod(P256_B, P256_P)
}

/// Jacobian projective point `(X, Y, Z)` representing `(X/Z^2, Y/Z^3)` or infinity (`Z == 0`).
#[derive(Clone, Copy)]
struct JacobianPoint {
    x: U256,
    y: U256,
    z: U256,
}

impl JacobianPoint {
    const INFINITY: Self = Self {
        x: U256::ONE,
        y: U256::ONE,
        z: U256::ZERO,
    };

    fn from_affine(p: EcPoint) -> Self {
        Self {
            x: p.x,
            y: p.y,
            z: U256::ONE,
        }
    }

    fn to_affine(self) -> Option<EcPoint> {
        if self.z.ct_is_zero() == 1 {
            return None;
        }
        let z_inv = self.z.inv_mod_prime(P256_P);
        let z_inv2 = z_inv.mul_mod(z_inv, P256_P);
        let z_inv3 = z_inv2.mul_mod(z_inv, P256_P);
        let x = self.x.mul_mod(z_inv2, P256_P);
        let y = self.y.mul_mod(z_inv3, P256_P);
        Some(EcPoint { x, y })
    }

    fn ct_select(a: Self, b: Self, choice: u64) -> Self {
        Self {
            x: U256::ct_select(a.x, b.x, choice),
            y: U256::ct_select(a.y, b.y, choice),
            z: U256::ct_select(a.z, b.z, choice),
        }
    }

    /// Jacobian point doubling for `a = -3` (Cohen-Miyaji-Ono-Takagi).
    fn double(self) -> Self {
        let is_inf = self.z.ct_is_zero() | self.y.ct_is_zero();
        let z2 = self.z.mul_mod(self.z, P256_P);
        let y2 = self.y.mul_mod(self.y, P256_P);
        let y4 = y2.mul_mod(y2, P256_P);

        // S = 4 * X * Y^2
        let xy2 = self.x.mul_mod(y2, P256_P);
        let two_xy2 = xy2.add_mod(xy2, P256_P);
        let s = two_xy2.add_mod(two_xy2, P256_P);

        // M = 3 * (X - Z^2) * (X + Z^2)
        let x_minus_z2 = self.x.sub_mod(z2, P256_P);
        let x_plus_z2 = self.x.add_mod(z2, P256_P);
        let prod = x_minus_z2.mul_mod(x_plus_z2, P256_P);
        let m = prod.add_mod(prod, P256_P).add_mod(prod, P256_P);

        // X' = M^2 - 2*S
        let m2 = m.mul_mod(m, P256_P);
        let two_s = s.add_mod(s, P256_P);
        let x3 = m2.sub_mod(two_s, P256_P);

        // Y' = M * (S - X') - 8 * Y^4
        let two_y4 = y4.add_mod(y4, P256_P);
        let four_y4 = two_y4.add_mod(two_y4, P256_P);
        let eight_y4 = four_y4.add_mod(four_y4, P256_P);
        let y3 = m
            .mul_mod(s.sub_mod(x3, P256_P), P256_P)
            .sub_mod(eight_y4, P256_P);

        // Z' = 2 * Y * Z
        let yz = self.y.mul_mod(self.z, P256_P);
        let z3 = yz.add_mod(yz, P256_P);

        let doubled = Self {
            x: x3,
            y: y3,
            z: z3,
        };
        Self::ct_select(doubled, Self::INFINITY, is_inf)
    }

    /// Jacobian point addition handling infinity and `P == ±Q` safely.
    fn add(self, rhs: Self) -> Self {
        let p_inf = self.z.ct_is_zero();
        let q_inf = rhs.z.ct_is_zero();

        let z1z1 = self.z.mul_mod(self.z, P256_P);
        let z2z2 = rhs.z.mul_mod(rhs.z, P256_P);
        let u1 = self.x.mul_mod(z2z2, P256_P);
        let u2 = rhs.x.mul_mod(z1z1, P256_P);

        let z1z1z1 = z1z1.mul_mod(self.z, P256_P);
        let z2z2z2 = z2z2.mul_mod(rhs.z, P256_P);
        let s1 = self.y.mul_mod(z2z2z2, P256_P);
        let s2 = rhs.y.mul_mod(z1z1z1, P256_P);

        let h = u2.sub_mod(u1, P256_P);
        let r = s2.sub_mod(s1, P256_P);

        let h_zero = h.ct_is_zero();
        let r_zero = r.ct_is_zero();

        let hh = h.mul_mod(h, P256_P);
        let hhh = hh.mul_mod(h, P256_P);
        let v = u1.mul_mod(hh, P256_P);

        let r2 = r.mul_mod(r, P256_P);
        let two_v = v.add_mod(v, P256_P);
        let x3 = r2.sub_mod(hhh, P256_P).sub_mod(two_v, P256_P);
        let y3 = r
            .mul_mod(v.sub_mod(x3, P256_P), P256_P)
            .sub_mod(s1.mul_mod(hhh, P256_P), P256_P);
        let z3 = self.z.mul_mod(rhs.z, P256_P).mul_mod(h, P256_P);

        let mut res = Self {
            x: x3,
            y: y3,
            z: z3,
        };
        // If u1 == u2 and s1 == s2, P == Q -> double(P).
        let is_double = h_zero & r_zero & (p_inf ^ 1) & (q_inf ^ 1);
        res = Self::ct_select(res, self.double(), is_double);
        // If u1 == u2 and s1 != s2, P == -Q -> infinity.
        let is_neg = h_zero & (r_zero ^ 1) & (p_inf ^ 1) & (q_inf ^ 1);
        res = Self::ct_select(res, Self::INFINITY, is_neg);
        // Handle infinity inputs.
        res = Self::ct_select(res, rhs, p_inf);
        res = Self::ct_select(res, self, q_inf);
        res
    }
}

/// Constant-time scalar multiplication `k * P`.
fn scalar_mul(k: U256, p: EcPoint) -> Option<EcPoint> {
    let base = JacobianPoint::from_affine(p);
    let mut acc = JacobianPoint::INFINITY;
    let mut bit_idx = 256usize;
    while bit_idx > 0 {
        bit_idx -= 1;
        acc = acc.double();
        let word = bit_idx / 64;
        let bit = (k.0[word] >> (bit_idx % 64)) & 1;
        let added = acc.add(base);
        acc = JacobianPoint::ct_select(acc, added, bit);
    }
    acc.to_affine()
}

/// Derives the P-256 Password Element (PWE) via WPA3-SAE Hash-to-Element (H2E).
///
/// Uses `hmac_sha256_vector` to compute `pwd-seed` from `ssid`, `password`, and optional
/// `identifier`, then deterministically maps to a valid P-256 curve point using
/// `sha256_vector` with a bounded counter loop.
pub fn derive_pwe_h2e(
    ssid: &[u8],
    password: &[u8],
    identifier: Option<&[u8]>,
) -> Result<EcPoint, SaeError> {
    let id_slice = identifier.unwrap_or(&[]);
    let mut pwd_seed = hmac_sha256_vector(ssid, &[password, id_slice]);
    let parity = pwd_seed[31] & 1;

    let mut counter = 1u8;
    while counter <= 64 {
        let ctr_bytes = [counter];
        let mut digest = sha256_vector(&[&pwd_seed, b"SAE Hash to Element", &ctr_bytes]);
        let x = U256::from_be_bytes(&digest);
        zeroize_bytes(&mut digest);

        if x.ct_lt(P256_P) == 1 && x.ct_is_zero() == 0 {
            let rhs = rhs_curve_eq(x);
            let y_cand = rhs.pow_mod(P256_P_PLUS_1_DIV_4, P256_P);
            if y_cand.mul_mod(y_cand, P256_P).ct_eq(rhs) == 1 {
                let y_lsb = y_cand.0[0] & 1;
                let neg_y = P256_P.sub_mod(y_cand, P256_P);
                let y = U256::ct_select(y_cand, neg_y, y_lsb ^ (parity as u64));
                zeroize_bytes(&mut pwd_seed);
                return Ok(EcPoint { x, y });
            }
        }
        counter += 1;
    }

    zeroize_bytes(&mut pwd_seed);
    Err(SaeError::PweDerivationFailed)
}

/// WPA3-SAE Commit message payload (group 19: P-256).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SaeCommit {
    pub scalar: [u8; 32],
    pub element_x: [u8; 32],
    pub element_y: [u8; 32],
}

/// WPA3-SAE Confirm message payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SaeConfirm {
    pub send_confirm: u16,
    pub confirm: [u8; 32],
}

/// Internal protocol phase of [`SaeState`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SaePhase {
    Init,
    Committed,
    Confirmed,
    Accepted,
}

/// WPA3-SAE P-256 Dragonfly peer state machine.
pub struct SaeState {
    phase: SaePhase,
    pwe: EcPoint,
    rand: U256,
    own_scalar: U256,
    own_element: EcPoint,
    peer_scalar: U256,
    peer_element: EcPoint,
    kck: [u8; 32],
    pmk: [u8; 32],
    send_confirm: u16,
}

impl SaeState {
    /// Creates a new SAE state machine initialized with a derived PWE.
    pub fn new(pwe: EcPoint) -> Self {
        Self {
            phase: SaePhase::Init,
            pwe,
            rand: U256::ZERO,
            own_scalar: U256::ZERO,
            own_element: pwe,
            peer_scalar: U256::ZERO,
            peer_element: pwe,
            kck: [0u8; 32],
            pmk: [0u8; 32],
            send_confirm: 0,
        }
    }

    /// Builds the local SAE Commit message using caller-supplied `rand_bytes` and `mask_bytes`.
    pub fn build_commit(
        &mut self,
        rand_bytes: &[u8; 32],
        mask_bytes: &[u8; 32],
    ) -> Result<SaeCommit, SaeError> {
        let rand = parse_nonzero_scalar(rand_bytes)?;
        let mask = parse_nonzero_scalar(mask_bytes)?;
        let scalar = rand.add_mod(mask, P256_Q);
        if scalar.ct_is_zero() == 1 || scalar.ct_eq(U256::ONE) == 1 {
            return Err(SaeError::InvalidScalar);
        }

        // element = -(mask * PWE) = (q - mask) * PWE
        let neg_mask = P256_Q.sub_mod(mask, P256_Q);
        let element = scalar_mul(neg_mask, self.pwe).ok_or(SaeError::InvalidScalar)?;

        self.rand = rand;
        self.own_scalar = scalar;
        self.own_element = element;
        self.phase = SaePhase::Committed;

        Ok(SaeCommit {
            scalar: scalar.to_be_bytes(),
            element_x: element.x_bytes(),
            element_y: element.y_bytes(),
        })
    }

    /// Processes a peer's SAE Commit message and derives `KCK` and `PMK`.
    pub fn process_commit(&mut self, peer: &SaeCommit) -> Result<(), SaeError> {
        if self.phase != SaePhase::Committed {
            return Err(SaeError::InvalidState);
        }

        let peer_scalar = U256::from_be_bytes(&peer.scalar);
        if peer_scalar.ct_lt(P256_Q) == 0
            || peer_scalar.ct_is_zero() == 1
            || peer_scalar.ct_eq(U256::ONE) == 1
        {
            return Err(SaeError::InvalidPeerScalar);
        }

        let peer_element = EcPoint::from_be_bytes(&peer.element_x, &peer.element_y)?;
        if peer_scalar.ct_eq(self.own_scalar) == 1 && peer_element == self.own_element {
            return Err(SaeError::ReflectionDetected);
        }

        // K = rand * (peer_scalar * PWE + peer_element)
        let sp = scalar_mul(peer_scalar, self.pwe).ok_or(SaeError::DegenerateSharedSecret)?;
        let sum_jac = JacobianPoint::from_affine(sp).add(JacobianPoint::from_affine(peer_element));
        let sum_aff = sum_jac
            .to_affine()
            .ok_or(SaeError::DegenerateSharedSecret)?;
        let k_pt = scalar_mul(self.rand, sum_aff).ok_or(SaeError::DegenerateSharedSecret)?;

        let mut k_bytes = k_pt.x_bytes();
        let mut keyseed = hmac_sha256_vector(&[0u8; 32], &[&k_bytes]);
        zeroize_bytes(&mut k_bytes);

        let context = self.own_scalar.add_mod(peer_scalar, P256_Q).to_be_bytes();
        // KDF-512(keyseed, "SAE KCK and PMK", context) -> 32B KCK || 32B PMK
        let len_bits: [u8; 2] = 512u16.to_le_bytes();
        self.kck = hmac_sha256_vector(
            &keyseed,
            &[&1u16.to_le_bytes(), b"SAE KCK and PMK", &context, &len_bits],
        );
        self.pmk = hmac_sha256_vector(
            &keyseed,
            &[&2u16.to_le_bytes(), b"SAE KCK and PMK", &context, &len_bits],
        );
        zeroize_bytes(&mut keyseed);

        self.peer_scalar = peer_scalar;
        self.peer_element = peer_element;
        self.phase = SaePhase::Confirmed;
        Ok(())
    }

    /// Builds the local SAE Confirm message.
    pub fn build_confirm(&mut self) -> Result<SaeConfirm, SaeError> {
        if self.phase != SaePhase::Confirmed && self.phase != SaePhase::Accepted {
            return Err(SaeError::InvalidState);
        }
        self.send_confirm = self.send_confirm.wrapping_add(1);
        let confirm = compute_confirm_tag(
            &self.kck,
            self.send_confirm,
            self.own_scalar,
            self.own_element,
            self.peer_scalar,
            self.peer_element,
        );
        Ok(SaeConfirm {
            send_confirm: self.send_confirm,
            confirm,
        })
    }

    /// Verifies the peer's SAE Confirm message and returns the 32-byte `PMK` on success.
    pub fn process_confirm(&mut self, peer_confirm: &SaeConfirm) -> Result<[u8; 32], SaeError> {
        if self.phase != SaePhase::Confirmed && self.phase != SaePhase::Accepted {
            return Err(SaeError::InvalidState);
        }
        let expected = compute_confirm_tag(
            &self.kck,
            peer_confirm.send_confirm,
            self.peer_scalar,
            self.peer_element,
            self.own_scalar,
            self.own_element,
        );
        if !ct_eq(&expected, &peer_confirm.confirm) {
            return Err(SaeError::ConfirmMismatch);
        }
        self.phase = SaePhase::Accepted;
        Ok(self.pmk)
    }
}

impl Drop for SaeState {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.kck);
        zeroize_bytes(&mut self.pmk);
        let mut r_lo = [self.rand.0[0] as u32, (self.rand.0[0] >> 32) as u32];
        zeroize_u32s(&mut r_lo);
        self.rand = U256::ZERO;
    }
}

fn parse_nonzero_scalar(bytes: &[u8; 32]) -> Result<U256, SaeError> {
    let val = U256::from_be_bytes(bytes);
    if val.ct_lt(P256_Q) == 0 || val.ct_is_zero() == 1 {
        return Err(SaeError::InvalidScalar);
    }
    Ok(val)
}

fn compute_confirm_tag(
    kck: &[u8; 32],
    send_confirm: u16,
    first_scalar: U256,
    first_element: EcPoint,
    second_scalar: U256,
    second_element: EcPoint,
) -> [u8; 32] {
    hmac_sha256_vector(
        kck,
        &[
            &send_confirm.to_le_bytes(),
            &first_scalar.to_be_bytes(),
            &first_element.x_bytes(),
            &first_element.y_bytes(),
            &second_scalar.to_be_bytes(),
            &second_element.x_bytes(),
            &second_element.y_bytes(),
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sae_p256_key_exchange_matches_and_rejects_bad_password_or_tamper() {
        let ssid = b"TestWPA3Network";
        let sta_pwe = derive_pwe_h2e(ssid, b"correct-horse-battery", None).expect("sta pwe");
        let ap_pwe = derive_pwe_h2e(ssid, b"correct-horse-battery", None).expect("ap pwe");
        assert_eq!(sta_pwe, ap_pwe);
        assert!(sta_pwe.is_on_curve());

        let mut sta = SaeState::new(sta_pwe);
        let mut ap = SaeState::new(ap_pwe);

        let sta_rand = [0x11u8; 32];
        let sta_mask = [0x22u8; 32];
        let ap_rand = [0x33u8; 32];
        let ap_mask = [0x44u8; 32];

        let sta_commit = sta.build_commit(&sta_rand, &sta_mask).expect("sta commit");
        let ap_commit = ap.build_commit(&ap_rand, &ap_mask).expect("ap commit");

        sta.process_commit(&ap_commit).expect("sta process commit");
        ap.process_commit(&sta_commit).expect("ap process commit");

        let sta_confirm = sta.build_confirm().expect("sta confirm");
        let ap_confirm = ap.build_confirm().expect("ap confirm");

        let sta_pmk = sta.process_confirm(&ap_confirm).expect("sta pmk");
        let ap_pmk = ap.process_confirm(&sta_confirm).expect("ap pmk");
        assert_eq!(sta_pmk, ap_pmk);
        assert_ne!(sta_pmk, [0u8; 32]);

        // Tampered confirm must be rejected.
        let mut bad_confirm = ap_confirm;
        bad_confirm.confirm[0] ^= 0xFF;
        assert_eq!(
            sta.process_confirm(&bad_confirm),
            Err(SaeError::ConfirmMismatch)
        );

        // Wrong password must fail confirm verification.
        let wrong_pwe = derive_pwe_h2e(ssid, b"wrong-password", None).expect("wrong pwe");
        let mut rogue = SaeState::new(wrong_pwe);
        let rogue_commit = rogue
            .build_commit(&[0x55u8; 32], &[0x66u8; 32])
            .expect("rogue commit");
        let mut ap2 = SaeState::new(ap_pwe);
        let ap2_commit = ap2.build_commit(&ap_rand, &ap_mask).expect("ap2 commit");
        rogue.process_commit(&ap2_commit).expect("rogue process");
        ap2.process_commit(&rogue_commit).expect("ap2 process");
        let rogue_confirm = rogue.build_confirm().expect("rogue confirm");
        assert_eq!(
            ap2.process_confirm(&rogue_confirm),
            Err(SaeError::ConfirmMismatch)
        );
    }
}
