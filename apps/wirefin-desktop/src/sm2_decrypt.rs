//! Pure-Rust, `unsafe_code = "forbid"` SM2 (GM/T 0003.2 / 0003.4-2012) elliptic-curve
//! decryption, private-key loader, and endpoint binding matcher.
//!
//! Uses only `std`, `sm3`, and `hex` (zero additional Cargo dependencies).

use sm3::{Digest, Sm3};
use std::cmp::Ordering;
use std::fs;
use std::path::Path;

// ---------------------------------------------------------------------------
// SM2P256V1 domain parameters (GM/T 0003.2-2012), little-endian [u64; 4]
// ---------------------------------------------------------------------------

/// Prime field modulus:
/// `p = FFFFFFFE FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF 00000000 FFFFFFFF FFFFFFFF`
const SM2_P: [u64; 4] = [
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_0000_0000,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFE_FFFF_FFFF,
];

/// `p - 2` for Fermat inversion in `F_p`.
const SM2_P_MINUS_2: [u64; 4] = [
    0xFFFF_FFFF_FFFF_FFFD,
    0xFFFF_FFFF_0000_0000,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFE_FFFF_FFFF,
];

/// Curve coefficient `a = p - 3`:
/// `a = FFFFFFFE FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF 00000000 FFFFFFFF FFFFFFFC`
const SM2_A: [u64; 4] = [
    0xFFFF_FFFF_FFFF_FFFC,
    0xFFFF_FFFF_0000_0000,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFE_FFFF_FFFF,
];

/// Curve coefficient `b`:
/// `b = 28E9FA9E 9D9F5E34 4D5A9E4B CF6509A7 F39789F5 15AB8F92 DDBCBD41 4D940E93`
const SM2_B: [u64; 4] = [
    0xDDBC_BD41_4D94_0E93,
    0xF397_89F5_15AB_8F92,
    0x4D5A_9E4B_CF65_09A7,
    0x28E9_FA9E_9D9F_5E34,
];

/// Group order `n`:
/// `n = FFFFFFFE FFFFFFFF FFFFFFFF FFFFFFFF 7203DF6B 21C6052B 53BBF409 39D54123`
const SM2_N: [u64; 4] = [
    0x53BB_F409_39D5_4123,
    0x7203_DF6B_21C6_052B,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFE_FFFF_FFFF,
];

/// Base point `G_x`:
/// `G_x = 32C4AE2C 1F198119 5F990446 6A39C994 8FE30BBF F2660BE1 715A4589 334C74C7`
const SM2_GX: [u64; 4] = [
    0x715A_4589_334C_74C7,
    0x8FE3_0BBF_F266_0BE1,
    0x5F99_0446_6A39_C994,
    0x32C4_AE2C_1F19_8119,
];

/// Base point `G_y`:
/// `G_y = BC3736A2 F4F6779C 59BDCEE3 6B692153 D0A9877C C62A4740 02DF32E5 2139F0A0`
const SM2_GY: [u64; 4] = [
    0x02DF_32E5_2139_F0A0,
    0xD0A9_877C_C62A_4740,
    0x59BD_CEE3_6B69_2153,
    0xBC37_36A2_F4F6_779C,
];

const FE_ZERO: [u64; 4] = [0, 0, 0, 0];
const FE_ONE: [u64; 4] = [1, 0, 0, 0];

type Fe = [u64; 4];

// ---------------------------------------------------------------------------
// Public key struct
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sm2PrivateKey {
    pub scalar: [u8; 32],
    pub source_path: String,
}

impl Sm2PrivateKey {
    /// Computes the uncompressed public key `[d]G` encoded as `0x04 || x(32) || y(32)`.
    pub fn public_key_uncompressed(&self) -> [u8; 65] {
        let d = u256_from_be_bytes(&self.scalar);
        let g = JacPoint::from_affine(SM2_GX, SM2_GY);
        let (x, y) = point_mul(&d, &g)
            .to_affine()
            .expect("valid SM2 private scalar produces a non-infinity public key");
        let mut out = [0u8; 65];
        out[0] = 0x04;
        out[1..33].copy_from_slice(&u256_to_be_bytes(&x));
        out[33..65].copy_from_slice(&u256_to_be_bytes(&y));
        out
    }

    /// Returns the first 12 lowercase hex characters of `SM3(public_key_uncompressed)`.
    pub fn fingerprint_short(&self) -> String {
        let pubkey = self.public_key_uncompressed();
        let digest = Sm3::digest(pubkey);
        hex::encode(&digest[..6])
    }
}

// ---------------------------------------------------------------------------
// 256-bit unsigned integer & F_p arithmetic
// ---------------------------------------------------------------------------

#[inline]
fn u256_is_zero(a: &Fe) -> bool {
    (a[0] | a[1] | a[2] | a[3]) == 0
}

#[inline]
fn u256_cmp(a: &Fe, b: &Fe) -> Ordering {
    for i in (0..4).rev() {
        match a[i].cmp(&b[i]) {
            Ordering::Equal => continue,
            ord => return ord,
        }
    }
    Ordering::Equal
}

fn u256_from_be_bytes(bytes: &[u8; 32]) -> Fe {
    let w3 = u64::from_be_bytes(bytes[0..8].try_into().unwrap());
    let w2 = u64::from_be_bytes(bytes[8..16].try_into().unwrap());
    let w1 = u64::from_be_bytes(bytes[16..24].try_into().unwrap());
    let w0 = u64::from_be_bytes(bytes[24..32].try_into().unwrap());
    [w0, w1, w2, w3]
}

fn u256_to_be_bytes(a: &Fe) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&a[3].to_be_bytes());
    out[8..16].copy_from_slice(&a[2].to_be_bytes());
    out[16..24].copy_from_slice(&a[1].to_be_bytes());
    out[24..32].copy_from_slice(&a[0].to_be_bytes());
    out
}

#[inline]
fn u256_add(a: &Fe, b: &Fe) -> (Fe, u64) {
    let mut r = [0u64; 4];
    let mut carry = 0u128;
    for i in 0..4 {
        let s = (a[i] as u128) + (b[i] as u128) + carry;
        r[i] = s as u64;
        carry = s >> 64;
    }
    (r, carry as u64)
}

#[inline]
fn u256_sub(a: &Fe, b: &Fe) -> (Fe, u64) {
    let mut r = [0u64; 4];
    let mut borrow = 0u64;
    for i in 0..4 {
        let (d1, b1) = a[i].overflowing_sub(b[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        r[i] = d2;
        borrow = (b1 as u64) | (b2 as u64);
    }
    (r, borrow)
}

#[inline]
fn fe_add(a: &Fe, b: &Fe) -> Fe {
    let (sum, carry) = u256_add(a, b);
    if carry != 0 || u256_cmp(&sum, &SM2_P) != Ordering::Less {
        u256_sub(&sum, &SM2_P).0
    } else {
        sum
    }
}

#[inline]
fn fe_sub(a: &Fe, b: &Fe) -> Fe {
    let (diff, borrow) = u256_sub(a, b);
    if borrow != 0 {
        u256_add(&diff, &SM2_P).0
    } else {
        diff
    }
}

#[inline]
fn fe_double(a: &Fe) -> Fe {
    fe_add(a, a)
}

/// Schoolbook 256×256 -> 512-bit multiplication.
fn u256_mul_wide(a: &Fe, b: &Fe) -> [u64; 8] {
    let mut t = [0u64; 8];
    for i in 0..4 {
        let mut carry = 0u128;
        for j in 0..4 {
            let prod = (a[i] as u128) * (b[j] as u128) + (t[i + j] as u128) + carry;
            t[i + j] = prod as u64;
            carry = prod >> 64;
        }
        t[i + 4] = carry as u64;
    }
    t
}

/// Reduces a 512-bit little-endian product modulo `SM2_P`.
///
/// Uses the exact identity:
/// `2^256 ≡ 2^224 + 2^96 - 2^64 + 1 (mod p)`
/// applied in 32-bit word indices: `w[k] -> +w[k-1], +w[k-5], -w[k-6], +w[k-8]`.
fn fe_reduce_wide(t: &[u64; 8]) -> Fe {
    const BASE: i128 = 1i128 << 32;

    let mut w = [0i128; 16];
    for i in 0..8 {
        w[2 * i] = (t[i] & 0xFFFF_FFFF) as i128;
        w[2 * i + 1] = (t[i] >> 32) as i128;
    }

    for k in (8..16).rev() {
        let v = w[k];
        w[k] = 0;
        w[k - 1] += v;
        w[k - 5] += v;
        w[k - 6] -= v;
        w[k - 8] += v;
    }

    let mut carry = 0i128;
    for slot in &mut w[..8] {
        let s = *slot + carry;
        *slot = s.rem_euclid(BASE);
        carry = s.div_euclid(BASE);
    }

    let mut r = [
        (w[0] as u64) | ((w[1] as u64) << 32),
        (w[2] as u64) | ((w[3] as u64) << 32),
        (w[4] as u64) | ((w[5] as u64) << 32),
        (w[6] as u64) | ((w[7] as u64) << 32),
    ];

    // `carry` is strictly bounded to a small signed integer; adjust by ±p
    // until the represented value `carry * 2^256 + r` lies in `[0, p)`.
    while carry > 0 {
        let (next, borrow) = u256_sub(&r, &SM2_P);
        r = next;
        carry -= borrow as i128;
    }
    while carry < 0 {
        let (next, c) = u256_add(&r, &SM2_P);
        r = next;
        carry += c as i128;
    }
    if u256_cmp(&r, &SM2_P) != Ordering::Less {
        r = u256_sub(&r, &SM2_P).0;
    }
    r
}

#[inline]
fn fe_mul(a: &Fe, b: &Fe) -> Fe {
    fe_reduce_wide(&u256_mul_wide(a, b))
}

#[inline]
fn fe_sqr(a: &Fe) -> Fe {
    fe_mul(a, a)
}

/// Computes `a^(p-2) mod p` using Fermat's Little Theorem.
fn fe_inv(a: &Fe) -> Fe {
    if u256_is_zero(a) {
        return FE_ZERO;
    }
    let mut result = FE_ONE;
    for limb_idx in (0..4).rev() {
        let limb = SM2_P_MINUS_2[limb_idx];
        for bit in (0..64).rev() {
            result = fe_sqr(&result);
            if ((limb >> bit) & 1) != 0 {
                result = fe_mul(&result, a);
            }
        }
    }
    result
}

#[inline]
fn is_valid_scalar(s: &Fe) -> bool {
    !u256_is_zero(s) && u256_cmp(s, &SM2_N) == Ordering::Less
}

#[inline]
fn is_field_elem(x: &Fe) -> bool {
    u256_cmp(x, &SM2_P) == Ordering::Less
}

/// Returns true iff `(x, y)` lies on `y^2 = x^3 + a*x + b (mod p)`.
fn is_on_curve(x: &Fe, y: &Fe) -> bool {
    if !is_field_elem(x) || !is_field_elem(y) {
        return false;
    }
    let lhs = fe_sqr(y);
    let x2 = fe_sqr(x);
    let x3 = fe_mul(&x2, x);
    let ax = fe_mul(&SM2_A, x);
    let rhs = fe_add(&fe_add(&x3, &ax), &SM2_B);
    lhs == rhs
}

// ---------------------------------------------------------------------------
// Jacobian elliptic curve point arithmetic (a = -3)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct JacPoint {
    x: Fe,
    y: Fe,
    z: Fe,
}

impl JacPoint {
    const INFINITY: Self = Self {
        x: FE_ONE,
        y: FE_ONE,
        z: FE_ZERO,
    };

    #[inline]
    fn from_affine(x: Fe, y: Fe) -> Self {
        Self { x, y, z: FE_ONE }
    }

    #[inline]
    fn is_infinity(&self) -> bool {
        u256_is_zero(&self.z)
    }

    fn to_affine(self) -> Option<(Fe, Fe)> {
        if self.is_infinity() {
            return None;
        }
        let z_inv = fe_inv(&self.z);
        let z_inv2 = fe_sqr(&z_inv);
        let z_inv3 = fe_mul(&z_inv2, &z_inv);
        Some((fe_mul(&self.x, &z_inv2), fe_mul(&self.y, &z_inv3)))
    }
}

/// Jacobian point doubling optimized for `a = p - 3`.
fn point_double(p: &JacPoint) -> JacPoint {
    if p.is_infinity() || u256_is_zero(&p.y) {
        return JacPoint::INFINITY;
    }
    let delta = fe_sqr(&p.z);
    let gamma = fe_sqr(&p.y);
    let beta = fe_mul(&p.x, &gamma);
    // alpha = 3 * (x - delta) * (x + delta) = 3 * (x^2 - z^4)
    let t1 = fe_sub(&p.x, &delta);
    let t2 = fe_add(&p.x, &delta);
    let t3 = fe_mul(&t1, &t2);
    let alpha = fe_add(&fe_double(&t3), &t3);

    let four_beta = fe_double(&fe_double(&beta));
    let eight_beta = fe_double(&four_beta);
    let x3 = fe_sub(&fe_sqr(&alpha), &eight_beta);

    let y_plus_z = fe_add(&p.y, &p.z);
    let z3 = fe_sub(&fe_sub(&fe_sqr(&y_plus_z), &gamma), &delta);

    let eight_gamma2 = fe_double(&fe_double(&fe_double(&fe_sqr(&gamma))));
    let y3 = fe_sub(&fe_mul(&alpha, &fe_sub(&four_beta, &x3)), &eight_gamma2);

    JacPoint {
        x: x3,
        y: y3,
        z: z3,
    }
}

/// Jacobian point addition.
fn point_add(p: &JacPoint, q: &JacPoint) -> JacPoint {
    if p.is_infinity() {
        return *q;
    }
    if q.is_infinity() {
        return *p;
    }

    let z1z1 = fe_sqr(&p.z);
    let z2z2 = fe_sqr(&q.z);
    let u1 = fe_mul(&p.x, &z2z2);
    let u2 = fe_mul(&q.x, &z1z1);
    let s1 = fe_mul(&p.y, &fe_mul(&q.z, &z2z2));
    let s2 = fe_mul(&q.y, &fe_mul(&p.z, &z1z1));

    if u1 == u2 {
        return if s1 == s2 {
            point_double(p)
        } else {
            JacPoint::INFINITY
        };
    }

    let h = fe_sub(&u2, &u1);
    let r = fe_sub(&s2, &s1);
    let hh = fe_sqr(&h);
    let hhh = fe_mul(&h, &hh);
    let v = fe_mul(&u1, &hh);

    let x3 = fe_sub(&fe_sub(&fe_sqr(&r), &hhh), &fe_double(&v));
    let y3 = fe_sub(&fe_mul(&r, &fe_sub(&v, &x3)), &fe_mul(&s1, &hhh));
    let z3 = fe_mul(&fe_mul(&p.z, &q.z), &h);

    JacPoint {
        x: x3,
        y: y3,
        z: z3,
    }
}

/// Scalar multiplication `[k]P` via left-to-right double-and-add.
fn point_mul(k: &Fe, p: &JacPoint) -> JacPoint {
    let mut acc = JacPoint::INFINITY;
    for limb_idx in (0..4).rev() {
        let limb = k[limb_idx];
        for bit in (0..64).rev() {
            acc = point_double(&acc);
            if ((limb >> bit) & 1) != 0 {
                acc = point_add(&acc, p);
            }
        }
    }
    acc
}

// ---------------------------------------------------------------------------
// SM2 KDF (GM/T 0003.4-2012) & constant-time equality
// ---------------------------------------------------------------------------

/// Key derivation function based on SM3 with counter `ct` starting at `1u32.to_be_bytes()`.
pub fn sm2_kdf_sm3(z: &[u8], klen: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(klen);
    let mut ct: u32 = 1;
    while out.len() < klen {
        let mut hasher = Sm3::new();
        hasher.update(z);
        hasher.update(ct.to_be_bytes());
        let digest = hasher.finalize();
        let take = (klen - out.len()).min(digest.len());
        out.extend_from_slice(&digest[..take]);
        ct = ct.wrapping_add(1);
    }
    out
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

// ---------------------------------------------------------------------------
// Minimal pure-Rust Base64 & ASN.1 DER helpers
// ---------------------------------------------------------------------------

fn decode_base64(input: &str) -> Result<Vec<u8>, String> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }

    let cleaned: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if cleaned.is_empty() {
        return Err("PEM Base64 content is empty".to_string());
    }
    if cleaned.len() % 4 != 0 {
        return Err("Invalid PEM Base64 length".to_string());
    }

    let mut out = Vec::with_capacity((cleaned.len() / 4) * 3);
    for (idx, chunk) in cleaned.chunks_exact(4).enumerate() {
        let is_last = idx + 1 == cleaned.len() / 4;
        let a = val(chunk[0]).ok_or_else(|| "Invalid Base64 character".to_string())?;
        let b = val(chunk[1]).ok_or_else(|| "Invalid Base64 character".to_string())?;
        out.push((a << 2) | (b >> 4));

        match (chunk[2], chunk[3]) {
            (b'=', b'=') if is_last => {}
            (c2, b'=') if is_last => {
                let c = val(c2).ok_or_else(|| "Invalid Base64 character".to_string())?;
                out.push(((b & 0x0F) << 4) | (c >> 2));
            }
            (c2, c3) => {
                let c = val(c2).ok_or_else(|| "Invalid Base64 character".to_string())?;
                let d = val(c3).ok_or_else(|| "Invalid Base64 character".to_string())?;
                out.push(((b & 0x0F) << 4) | (c >> 2));
                out.push(((c & 0x03) << 6) | d);
            }
        }
    }
    Ok(out)
}

struct DerReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> DerReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn is_empty(&self) -> bool {
        self.pos >= self.data.len()
    }

    fn read_tlv(&mut self) -> Option<(u8, &'a [u8])> {
        let tag = *self.data.get(self.pos)?;
        let len_byte = *self.data.get(self.pos + 1)?;
        let mut cursor = self.pos + 2;

        let len: usize = if (len_byte & 0x80) == 0 {
            len_byte as usize
        } else {
            let num_bytes = (len_byte & 0x7F) as usize;
            if num_bytes == 0 || num_bytes > 4 {
                return None;
            }
            let len_slice = self.data.get(cursor..cursor + num_bytes)?;
            // Enforce minimal DER length encoding.
            if len_slice[0] == 0 {
                return None;
            }
            let mut val = 0usize;
            for &b in len_slice {
                val = (val << 8) | (b as usize);
            }
            if val < 0x80 {
                return None;
            }
            cursor += num_bytes;
            val
        };

        let end = cursor.checked_add(len)?;
        let body = self.data.get(cursor..end)?;
        self.pos = end;
        Some((tag, body))
    }

    fn read_sequence(&mut self) -> Option<&'a [u8]> {
        let (tag, body) = self.read_tlv()?;
        (tag == 0x30).then_some(body)
    }

    fn read_octet_string(&mut self) -> Option<&'a [u8]> {
        let (tag, body) = self.read_tlv()?;
        (tag == 0x04).then_some(body)
    }

    fn read_integer(&mut self) -> Option<&'a [u8]> {
        let (tag, body) = self.read_tlv()?;
        if tag != 0x02 || body.is_empty() || (body[0] & 0x80) != 0 {
            return None;
        }
        Some(body)
    }

    fn read_integer_be32(&mut self) -> Option<[u8; 32]> {
        let raw = self.read_integer()?;
        be_int_to_32(raw)
    }
}

fn be_int_to_32(raw: &[u8]) -> Option<[u8; 32]> {
    if raw.is_empty() || (raw[0] & 0x80) != 0 {
        return None;
    }
    let mut s = raw;
    while s.len() > 1 && s[0] == 0x00 {
        s = &s[1..];
    }
    if s.len() > 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out[32 - s.len()..].copy_from_slice(s);
    Some(out)
}

#[cfg(test)]
fn der_write_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xFFFF {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x83);
        let bytes = (len as u32).to_be_bytes();
        out.extend_from_slice(&bytes[1..]);
    }
}

#[cfg(test)]
fn der_write_tlv(out: &mut Vec<u8>, tag: u8, body: &[u8]) {
    out.push(tag);
    der_write_len(out, body.len());
    out.extend_from_slice(body);
}

#[cfg(test)]
fn der_write_integer_be32(out: &mut Vec<u8>, val: &[u8; 32]) {
    let mut start = 0;
    while start < 31 && val[start] == 0 {
        start += 1;
    }
    let slice = &val[start..];
    if (slice[0] & 0x80) != 0 {
        out.push(0x02);
        der_write_len(out, slice.len() + 1);
        out.push(0x00);
        out.extend_from_slice(slice);
    } else {
        der_write_tlv(out, 0x02, slice);
    }
}

// ---------------------------------------------------------------------------
// Private key parsing & loading
// ---------------------------------------------------------------------------

fn validate_and_build_key(scalar: [u8; 32], source_path: &str) -> Result<Sm2PrivateKey, String> {
    let d = u256_from_be_bytes(&scalar);
    if !is_valid_scalar(&d) {
        return Err("SM2 private scalar is out of range (must satisfy 1 <= d < n)".to_string());
    }
    Ok(Sm2PrivateKey {
        scalar,
        source_path: source_path.to_string(),
    })
}

/// Parses SEC1 `ECPrivateKey ::= SEQUENCE { version INTEGER(1), privateKey OCTET STRING, ... }`.
fn parse_sec1_ec_private_key(der: &[u8]) -> Result<[u8; 32], String> {
    let mut outer = DerReader::new(der);
    let seq = outer
        .read_sequence()
        .ok_or_else(|| "Invalid SEC1 ECPrivateKey SEQUENCE".to_string())?;
    let mut r = DerReader::new(seq);
    let version = r
        .read_integer()
        .ok_or_else(|| "Missing SEC1 version INTEGER".to_string())?;
    if version != [1] {
        return Err("Unsupported SEC1 ECPrivateKey version (expected 1)".to_string());
    }
    let priv_bytes = r
        .read_octet_string()
        .ok_or_else(|| "Missing SEC1 privateKey OCTET STRING".to_string())?;
    if !(31..=33).contains(&priv_bytes.len()) {
        return Err(format!(
            "Unexpected SM2 private key length: {} bytes (expected 31..=33)",
            priv_bytes.len()
        ));
    }
    be_int_to_32(priv_bytes).ok_or_else(|| "Invalid SM2 private scalar encoding".to_string())
}

/// Parses PKCS#8 `PrivateKeyInfo` wrapping a SEC1 `ECPrivateKey`.
fn parse_pkcs8_private_key(der: &[u8]) -> Result<[u8; 32], String> {
    let mut outer = DerReader::new(der);
    let seq = outer
        .read_sequence()
        .ok_or_else(|| "Invalid PKCS#8 PrivateKeyInfo SEQUENCE".to_string())?;
    let mut r = DerReader::new(seq);
    let version = r
        .read_integer()
        .ok_or_else(|| "Missing PKCS#8 version INTEGER".to_string())?;
    if version != [0] {
        return Err("Unsupported PKCS#8 PrivateKeyInfo version (expected 0)".to_string());
    }
    let _alg_id = r
        .read_sequence()
        .ok_or_else(|| "Missing PKCS#8 privateKeyAlgorithm SEQUENCE".to_string())?;
    let inner = r
        .read_octet_string()
        .ok_or_else(|| "Missing PKCS#8 privateKey OCTET STRING".to_string())?;
    parse_sec1_ec_private_key(inner)
}

fn parse_sm2_private_key_der(der: &[u8]) -> Result<[u8; 32], String> {
    let mut outer = DerReader::new(der);
    let seq = outer
        .read_sequence()
        .ok_or_else(|| "Input is not a valid ASN.1 DER SEQUENCE".to_string())?;
    let mut r = DerReader::new(seq);
    let version = r
        .read_integer()
        .ok_or_else(|| "Missing ASN.1 version INTEGER in private key".to_string())?;
    match version {
        [1] => parse_sec1_ec_private_key(der),
        [0] => parse_pkcs8_private_key(der),
        _ => Err("Unsupported ASN.1 private key structure (expected PKCS#8 v0 or SEC1 v1)".to_string()),
    }
}

fn extract_pem_body(text: &str) -> Result<String, String> {
    const LABELS: [&str; 3] = ["PRIVATE KEY", "EC PRIVATE KEY", "SM2 PRIVATE KEY"];
    for label in LABELS {
        let begin = format!("-----BEGIN {label}-----");
        let end = format!("-----END {label}-----");
        if let Some(start_idx) = text.find(&begin) {
            let after_begin = start_idx + begin.len();
            let rest = &text[after_begin..];
            let end_idx = rest
                .find(&end)
                .ok_or_else(|| format!("Unterminated PEM block: missing {end}"))?;
            return Ok(rest[..end_idx].to_string());
        }
    }
    if text.contains("-----BEGIN ENCRYPTED PRIVATE KEY-----") {
        return Err("Encrypted PKCS#8 PEM private keys are not supported".to_string());
    }
    Err("Unsupported PEM private key label (expected PRIVATE KEY, EC PRIVATE KEY, or SM2 PRIVATE KEY)".to_string())
}

/// Parses an SM2 private key from PEM text, raw 64-char hex text, or ASN.1 DER (PKCS#8 / SEC1).
pub fn parse_sm2_private_key_bytes(raw: &[u8], source_path: &str) -> Result<Sm2PrivateKey, String> {
    if raw.is_empty() {
        return Err("SM2 private key input is empty".to_string());
    }

    if let Ok(text) = std::str::from_utf8(raw) {
        let trimmed = text.trim();
        if trimmed.contains("-----BEGIN ") {
            let b64 = extract_pem_body(trimmed)?;
            let der = decode_base64(&b64)?;
            let scalar = parse_sm2_private_key_der(&der)?;
            return validate_and_build_key(scalar, source_path);
        }

        // Raw 64-hex ASCII (optional 0x/0X prefix, optional whitespace/newlines).
        let compact: String = trimmed
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        let hex_str = compact
            .strip_prefix("0x")
            .or_else(|| compact.strip_prefix("0X"))
            .unwrap_or(&compact);
        if hex_str.len() == 64 && hex_str.bytes().all(|b| b.is_ascii_hexdigit()) {
            let mut scalar = [0u8; 32];
            hex::decode_to_slice(hex_str, &mut scalar)
                .map_err(|e| format!("Failed to decode hex SM2 private key: {e}"))?;
            return validate_and_build_key(scalar, source_path);
        }
    }

    // Fallback: binary ASN.1 DER (PKCS#8 or SEC1).
    let scalar = parse_sm2_private_key_der(raw)?;
    validate_and_build_key(scalar, source_path)
}

/// Loads an SM2 private key from a file path (expanding leading `~/` to `$HOME`).
pub fn load_sm2_private_key_file(path: &str) -> Result<Sm2PrivateKey, String> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err("SM2 private key file path is empty".to_string());
    }
    let expanded = if let Some(rest) = trimmed.strip_prefix("~/") {
        if let Ok(home) = std::env::var("HOME") {
            format!("{home}/{rest}")
        } else {
            trimmed.to_string()
        }
    } else {
        trimmed.to_string()
    };
    let p = Path::new(&expanded);
    if !p.exists() {
        return Err(format!("文件不存在：{expanded}"));
    }
    let raw = fs::read(p).map_err(|e| format!("读取失败：{e}"))?;
    parse_sm2_private_key_bytes(&raw, &expanded)
}

// ---------------------------------------------------------------------------
// SM2 decryption & deterministic encryption (GM/T 0003.4-2012 & GM/T 0009)
// ---------------------------------------------------------------------------

/// Decrypts explicit SM2 ciphertext components `(c1_x, c1_y, c3, c2)` using `priv_key`.
pub fn sm2_decrypt_parts(
    priv_key: &Sm2PrivateKey,
    c1_x: &[u8; 32],
    c1_y: &[u8; 32],
    c3: &[u8; 32],
    c2: &[u8],
) -> Result<Vec<u8>, String> {
    let d = u256_from_be_bytes(&priv_key.scalar);
    if !is_valid_scalar(&d) {
        return Err("Invalid SM2 private key scalar".to_string());
    }

    let x1 = u256_from_be_bytes(c1_x);
    let y1 = u256_from_be_bytes(c1_y);
    if !is_on_curve(&x1, &y1) {
        return Err("SM2 C1 point is not on curve".to_string());
    }

    let c1 = JacPoint::from_affine(x1, y1);
    let (x2, y2) = point_mul(&d, &c1)
        .to_affine()
        .ok_or_else(|| "SM2 shared point [d]C1 is at infinity".to_string())?;
    let x2_bytes = u256_to_be_bytes(&x2);
    let y2_bytes = u256_to_be_bytes(&y2);

    let mut z = Vec::with_capacity(64);
    z.extend_from_slice(&x2_bytes);
    z.extend_from_slice(&y2_bytes);

    let t = sm2_kdf_sm3(&z, c2.len());
    if !c2.is_empty() && t.iter().all(|&b| b == 0) {
        return Err("SM2 KDF derived an all-zero mask".to_string());
    }

    let mut plaintext = Vec::with_capacity(c2.len());
    for (ct_byte, mask_byte) in c2.iter().zip(t.iter()) {
        plaintext.push(ct_byte ^ mask_byte);
    }

    let mut hasher = Sm3::new();
    hasher.update(x2_bytes);
    hasher.update(&plaintext);
    hasher.update(y2_bytes);
    let digest = hasher.finalize();
    let u: [u8; 32] = digest.into();

    if !ct_eq_32(&u, c3) {
        return Err("SM2 C3 integrity check failed".to_string());
    }
    Ok(plaintext)
}

/// Parses a GM/T 0009 ASN.1 DER `SM2Cipher`:
/// ```asn1
/// SM2Cipher ::= SEQUENCE {
///     x          INTEGER,
///     y          INTEGER,
///     hash       OCTET STRING (SIZE(32)),
///     cipherText OCTET STRING
/// }
/// ```
/// Returns `(c1_x, c1_y, c3, c2)` on success.
pub fn parse_sm2_asn1_cipher(der: &[u8]) -> Option<([u8; 32], [u8; 32], [u8; 32], Vec<u8>)> {
    let mut outer = DerReader::new(der);
    let seq = outer.read_sequence()?;
    if !outer.is_empty() {
        return None;
    }
    let mut r = DerReader::new(seq);
    let c1_x = r.read_integer_be32()?;
    let c1_y = r.read_integer_be32()?;
    let hash_slice = r.read_octet_string()?;
    if hash_slice.len() != 32 {
        return None;
    }
    let mut c3 = [0u8; 32];
    c3.copy_from_slice(hash_slice);
    let c2 = r.read_octet_string()?.to_vec();
    if !r.is_empty() {
        return None;
    }
    Some((c1_x, c1_y, c3, c2))
}

fn decrypt_raw_c1c3c2_or_legacy(
    priv_key: &Sm2PrivateKey,
    body: &[u8],
) -> Result<Vec<u8>, String> {
    if body.len() < 96 {
        return Err(format!(
            "Raw SM2 ciphertext too short: {} bytes (expected >= 96)",
            body.len()
        ));
    }
    let c1_x: [u8; 32] = body[0..32].try_into().unwrap();
    let c1_y: [u8; 32] = body[32..64].try_into().unwrap();

    // Standard GM/T 0003.4-2012 order: C1 || C3 || C2
    let c3_std: [u8; 32] = body[64..96].try_into().unwrap();
    let c2_std = &body[96..];
    if let Ok(pt) = sm2_decrypt_parts(priv_key, &c1_x, &c1_y, &c3_std, c2_std) {
        return Ok(pt);
    }

    // Legacy fallback order: C1 || C2 || C3
    let c2_end = body.len() - 32;
    let c2_leg = &body[64..c2_end];
    let c3_leg: [u8; 32] = body[c2_end..].try_into().unwrap();
    sm2_decrypt_parts(priv_key, &c1_x, &c1_y, &c3_leg, c2_leg)
}

/// Automatically detects and decrypts an SM2 ciphertext in any of:
/// 1. ASN.1 DER `SM2Cipher` (standard in TLCP `ClientKeyExchange`),
/// 2. Raw `0x04 || C1(64) || C3(32) || C2` (GM/T 0003.4-2012),
/// 3. Raw `C1(64) || C3(32) || C2`,
/// 4. Legacy raw `0x04 || C1(64) || C2 || C3(32)` or `C1(64) || C2 || C3(32)`.
pub fn sm2_decrypt_ciphertext(
    priv_key: &Sm2PrivateKey,
    ciphertext: &[u8],
) -> Result<Vec<u8>, String> {
    if ciphertext.is_empty() {
        return Err("SM2 ciphertext is empty".to_string());
    }

    if ciphertext[0] == 0x30
        && let Some((c1_x, c1_y, c3, c2)) = parse_sm2_asn1_cipher(ciphertext)
    {
        return sm2_decrypt_parts(priv_key, &c1_x, &c1_y, &c3, &c2);
    }

    if ciphertext[0] == 0x04 && ciphertext.len() >= 97 {
        return decrypt_raw_c1c3c2_or_legacy(priv_key, &ciphertext[1..]);
    }

    decrypt_raw_c1c3c2_or_legacy(priv_key, ciphertext)
}

/// Deterministic SM2 encryption returning GM/T 0009 ASN.1 DER `SM2Cipher` (for tests).
#[cfg(test)]
pub fn sm2_encrypt_asn1_with_k(
    pub_x: &[u8; 32],
    pub_y: &[u8; 32],
    k: &[u8; 32],
    plaintext: &[u8],
) -> Result<Vec<u8>, String> {
    let k_fe = u256_from_be_bytes(k);
    if !is_valid_scalar(&k_fe) {
        return Err("SM2 ephemeral scalar k is out of range (must satisfy 1 <= k < n)".to_string());
    }
    let px = u256_from_be_bytes(pub_x);
    let py = u256_from_be_bytes(pub_y);
    if !is_on_curve(&px, &py) {
        return Err("SM2 public key is not on curve".to_string());
    }

    let g = JacPoint::from_affine(SM2_GX, SM2_GY);
    let (c1_x_fe, c1_y_fe) = point_mul(&k_fe, &g)
        .to_affine()
        .ok_or_else(|| "SM2 C1 point is at infinity".to_string())?;
    let c1_x = u256_to_be_bytes(&c1_x_fe);
    let c1_y = u256_to_be_bytes(&c1_y_fe);

    let p = JacPoint::from_affine(px, py);
    let (x2_fe, y2_fe) = point_mul(&k_fe, &p)
        .to_affine()
        .ok_or_else(|| "SM2 shared point [k]P is at infinity".to_string())?;
    let x2_bytes = u256_to_be_bytes(&x2_fe);
    let y2_bytes = u256_to_be_bytes(&y2_fe);

    let mut z = Vec::with_capacity(64);
    z.extend_from_slice(&x2_bytes);
    z.extend_from_slice(&y2_bytes);

    let t = sm2_kdf_sm3(&z, plaintext.len());
    if !plaintext.is_empty() && t.iter().all(|&b| b == 0) {
        return Err("SM2 KDF derived an all-zero mask".to_string());
    }

    let mut c2 = Vec::with_capacity(plaintext.len());
    for (pt_byte, mask_byte) in plaintext.iter().zip(t.iter()) {
        c2.push(pt_byte ^ mask_byte);
    }

    let mut hasher = Sm3::new();
    hasher.update(x2_bytes);
    hasher.update(plaintext);
    hasher.update(y2_bytes);
    let c3: [u8; 32] = hasher.finalize().into();

    let mut body = Vec::with_capacity(80 + c2.len());
    der_write_integer_be32(&mut body, &c1_x);
    der_write_integer_be32(&mut body, &c1_y);
    der_write_tlv(&mut body, 0x04, &c3);
    der_write_tlv(&mut body, 0x04, &c2);

    let mut out = Vec::with_capacity(body.len() + 6);
    der_write_tlv(&mut out, 0x30, &body);
    Ok(out)
}

// ---------------------------------------------------------------------------
// Endpoint binding matching
// ---------------------------------------------------------------------------

fn split_host_port(s: &str) -> (&str, Option<&str>) {
    if let Some(rest) = s.strip_prefix('[')
        && let Some(end) = rest.find(']')
    {
        let host = &rest[..end];
        let after = &rest[end + 1..];
        if let Some(port) = after.strip_prefix(':') {
            return (host, Some(port));
        }
        return (host, None);
    }
    if let Some((host, port)) = s.rsplit_once(':')
        && !host.contains(':')
    {
        return (host, Some(port));
    }
    (s, None)
}

/// Returns true iff `server_addr` matches a binding pattern:
/// - `"*"` or `""`: matches everything
/// - `"ip:port"`: exact match (case-insensitive)
/// - `"*:port"`: matches any host on that port
/// - `"ip:*"` or `"ip"`: matches any port on that host
pub fn endpoint_matches_binding(pattern: &str, server_addr: &str) -> bool {
    let pat = pattern.trim();
    if pat.is_empty() || pat == "*" {
        return true;
    }
    let addr = server_addr.trim();
    if pat.eq_ignore_ascii_case(addr) {
        return true;
    }

    let (pat_host, pat_port) = split_host_port(pat);
    let (addr_host, addr_port) = split_host_port(addr);

    let host_ok = pat_host == "*" || pat_host.eq_ignore_ascii_case(addr_host);
    let port_ok = match pat_port {
        None | Some("*") => true,
        Some(p) => addr_port == Some(p),
    };
    host_ok && port_ok
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn hex32(s: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        hex::decode_to_slice(s, &mut out).expect("valid 64-hex string");
        out
    }

    fn encode_base64(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
        for chunk in input.chunks(3) {
            let b0 = chunk[0];
            let b1 = *chunk.get(1).unwrap_or(&0);
            let b2 = *chunk.get(2).unwrap_or(&0);
            out.push(TABLE[(b0 >> 2) as usize] as char);
            out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
            if chunk.len() > 1 {
                out.push(TABLE[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char);
            } else {
                out.push('=');
            }
            if chunk.len() > 2 {
                out.push(TABLE[(b2 & 0x3F) as usize] as char);
            } else {
                out.push('=');
            }
        }
        out
    }

    fn build_sec1_der(scalar: &[u8; 32]) -> Vec<u8> {
        let mut body = Vec::new();
        der_write_tlv(&mut body, 0x02, &[1]);
        der_write_tlv(&mut body, 0x04, scalar);
        let mut der = Vec::new();
        der_write_tlv(&mut der, 0x30, &body);
        der
    }

    fn build_pkcs8_der(scalar: &[u8; 32]) -> Vec<u8> {
        let sec1 = build_sec1_der(scalar);
        // AlgorithmIdentifier with id-ecPublicKey (1.2.840.10045.2.1) + sm2 (1.2.156.10197.1.301)
        let mut alg = Vec::new();
        der_write_tlv(&mut alg, 0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]);
        der_write_tlv(
            &mut alg,
            0x06,
            &[0x2A, 0x81, 0x1C, 0xCF, 0x55, 0x01, 0x82, 0x2D],
        );

        let mut body = Vec::new();
        der_write_tlv(&mut body, 0x02, &[0]);
        der_write_tlv(&mut body, 0x30, &alg);
        der_write_tlv(&mut body, 0x04, &sec1);
        let mut der = Vec::new();
        der_write_tlv(&mut der, 0x30, &body);
        der
    }

    #[test]
    fn generator_group_law_holds() {
        assert!(is_on_curve(&SM2_GX, &SM2_GY));

        let g = JacPoint::from_affine(SM2_GX, SM2_GY);
        // [1]G == G
        let (x1, y1) = point_mul(&[1, 0, 0, 0], &g).to_affine().unwrap();
        assert_eq!((x1, y1), (SM2_GX, SM2_GY));

        // [2]G == G + G
        let (x2_mul, y2_mul) = point_mul(&[2, 0, 0, 0], &g).to_affine().unwrap();
        let (x2_add, y2_add) = point_add(&g, &g).to_affine().unwrap();
        assert_eq!((x2_mul, y2_mul), (x2_add, y2_add));
        assert!(is_on_curve(&x2_mul, &y2_mul));

        // [n]G == infinity
        assert!(point_mul(&SM2_N, &g).is_infinity());
    }

    #[test]
    fn encrypt_decrypt_round_trip_all_formats_and_rejections() {
        let d = hex32("1649AB77A00637BD5E2EFE283FBF353534AA7F7CB89463F208DDBC2920BB0DA0");
        let k = hex32("4C62EEFD6ECFC2B95B92FD6C3D9575148AFA17425546D49018E5388D49DD7B4F");
        let priv_key = parse_sm2_private_key_bytes(&d_to_hex_bytes(&d), "test-key").unwrap();
        let pub_uncompressed = priv_key.public_key_uncompressed();
        let pub_x: [u8; 32] = pub_uncompressed[1..33].try_into().unwrap();
        let pub_y: [u8; 32] = pub_uncompressed[33..65].try_into().unwrap();
        assert_eq!(priv_key.fingerprint_short().len(), 12);

        let message = b"encryption standard";
        let asn1_ct = sm2_encrypt_asn1_with_k(&pub_x, &pub_y, &k, message).unwrap();
        assert_eq!(
            sm2_decrypt_ciphertext(&priv_key, &asn1_ct).unwrap(),
            message
        );

        let (c1_x, c1_y, c3, c2) = parse_sm2_asn1_cipher(&asn1_ct).unwrap();

        // Raw 0x04 || C1 || C3 || C2
        let mut raw_04_c1c3c2 = Vec::with_capacity(1 + 64 + 32 + c2.len());
        raw_04_c1c3c2.push(0x04);
        raw_04_c1c3c2.extend_from_slice(&c1_x);
        raw_04_c1c3c2.extend_from_slice(&c1_y);
        raw_04_c1c3c2.extend_from_slice(&c3);
        raw_04_c1c3c2.extend_from_slice(&c2);
        assert_eq!(
            sm2_decrypt_ciphertext(&priv_key, &raw_04_c1c3c2).unwrap(),
            message
        );
        // Without 0x04 prefix
        assert_eq!(
            sm2_decrypt_ciphertext(&priv_key, &raw_04_c1c3c2[1..]).unwrap(),
            message
        );

        // Legacy raw 0x04 || C1 || C2 || C3 and without 0x04
        let mut raw_04_c1c2c3 = Vec::with_capacity(1 + 64 + c2.len() + 32);
        raw_04_c1c2c3.push(0x04);
        raw_04_c1c2c3.extend_from_slice(&c1_x);
        raw_04_c1c2c3.extend_from_slice(&c1_y);
        raw_04_c1c2c3.extend_from_slice(&c2);
        raw_04_c1c2c3.extend_from_slice(&c3);
        assert_eq!(
            sm2_decrypt_ciphertext(&priv_key, &raw_04_c1c2c3).unwrap(),
            message
        );
        assert_eq!(
            sm2_decrypt_ciphertext(&priv_key, &raw_04_c1c2c3[1..]).unwrap(),
            message
        );

        // Wrong key rejection
        let wrong_d = hex32("3945208F7B2144B13F36E38AC6D39F95889393692860B51A42FB81EF4DF7C5B8");
        let wrong_key = Sm2PrivateKey {
            scalar: wrong_d,
            source_path: "wrong".to_string(),
        };
        assert!(sm2_decrypt_ciphertext(&wrong_key, &asn1_ct).is_err());

        // Tampered C3 rejection
        let mut bad_c3 = c3;
        bad_c3[0] ^= 0xFF;
        assert!(sm2_decrypt_parts(&priv_key, &c1_x, &c1_y, &bad_c3, &c2).is_err());
    }

    fn d_to_hex_bytes(d: &[u8; 32]) -> Vec<u8> {
        hex::encode(d).into_bytes()
    }

    #[test]
    fn parse_private_key_all_formats() {
        let d = hex32("3945208F7B2144B13F36E38AC6D39F95889393692860B51A42FB81EF4DF7C5B8");

        // 1. Raw 64-hex (with 0x prefix and newline)
        let hex_raw = format!("  0x{}\n", hex::encode_upper(d));
        let k_hex = parse_sm2_private_key_bytes(hex_raw.as_bytes(), "hex").unwrap();
        assert_eq!(k_hex.scalar, d);

        // 2. SEC1 DER
        let sec1_der = build_sec1_der(&d);
        let k_sec1_der = parse_sm2_private_key_bytes(&sec1_der, "sec1.der").unwrap();
        assert_eq!(k_sec1_der.scalar, d);

        // 3. PKCS#8 DER
        let pkcs8_der = build_pkcs8_der(&d);
        let k_pkcs8_der = parse_sm2_private_key_bytes(&pkcs8_der, "pkcs8.der").unwrap();
        assert_eq!(k_pkcs8_der.scalar, d);

        // 4. SEC1 PEM & SM2 PEM
        let sec1_pem = format!(
            "-----BEGIN EC PRIVATE KEY-----\n{}\n-----END EC PRIVATE KEY-----\n",
            encode_base64(&sec1_der)
        );
        assert_eq!(
            parse_sm2_private_key_bytes(sec1_pem.as_bytes(), "sec1.pem")
                .unwrap()
                .scalar,
            d
        );
        let sm2_pem = format!(
            "-----BEGIN SM2 PRIVATE KEY-----\n{}\n-----END SM2 PRIVATE KEY-----\n",
            encode_base64(&sec1_der)
        );
        assert_eq!(
            parse_sm2_private_key_bytes(sm2_pem.as_bytes(), "sm2.pem")
                .unwrap()
                .scalar,
            d
        );

        // 5. PKCS#8 PEM
        let pkcs8_pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            encode_base64(&pkcs8_der)
        );
        assert_eq!(
            parse_sm2_private_key_bytes(pkcs8_pem.as_bytes(), "pkcs8.pem")
                .unwrap()
                .scalar,
            d
        );

        // 6. Out-of-range scalar rejected (0 and n)
        assert!(parse_sm2_private_key_bytes(&[b'0'; 64], "zero").is_err());
        let n_hex = hex::encode(u256_to_be_bytes(&SM2_N));
        assert!(parse_sm2_private_key_bytes(n_hex.as_bytes(), "n").is_err());
    }

    #[test]
    fn endpoint_matching_rules() {
        assert!(endpoint_matches_binding("*", "10.0.0.1:443"));
        assert!(endpoint_matches_binding("", "10.0.0.1:443"));
        assert!(endpoint_matches_binding("*:443", "10.0.0.1:443"));
        assert!(!endpoint_matches_binding("*:443", "10.0.0.1:8443"));
        assert!(endpoint_matches_binding("10.0.0.1:443", "10.0.0.1:443"));
        assert!(!endpoint_matches_binding("10.0.0.1:443", "10.0.0.2:443"));
        assert!(endpoint_matches_binding("10.0.0.1", "10.0.0.1:443"));
        assert!(endpoint_matches_binding("10.0.0.1:*", "10.0.0.1:8443"));
        assert!(!endpoint_matches_binding("10.0.0.1", "10.0.0.2:443"));
        assert!(endpoint_matches_binding("[::1]:443", "[::1]:443"));
        assert!(endpoint_matches_binding("*:443", "[::1]:443"));
    }
}
