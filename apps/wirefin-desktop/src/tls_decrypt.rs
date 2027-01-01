//! Pure-Rust TLS 1.3, TLS 1.2, and TLCP (GM/T 0024) symmetric record decryption using session
//! secrets imported from NSS `SSLKEYLOGFILE`, with per-direction cross-TCP-segment reassembly.
//!
//! Supported cipher suites:
//! - TLS 1.3:
//!   - `TLS_AES_128_GCM_SHA256` (0x1301)
//!   - `TLS_AES_256_GCM_SHA384` (0x1302)
//!   - `TLS_CHACHA20_POLY1305_SHA256` (0x1303)
//!   - `TLS_SM4_GCM_SM3` (0x00C6, RFC 8998)
//! - TLS 1.2 (via `CLIENT_RANDOM` + SHA-256/SHA-384 PRF):
//!   - `AES_128_GCM_SHA256` (0x009C / 0xC02B / 0xC02F)
//!   - `AES_256_GCM_SHA384` (0x009D / 0xC02C / 0xC030)
//!   - `CHACHA20_POLY1305_SHA256` (0xCCA8 / 0xCCA9, RFC 7905)
//! - TLCP (GM/T 0024, via `CLIENT_RANDOM` + SM3-PRF):
//!   - `ECC_SM4_GCM_SM3` (0xE053)
//!   - `ECC_SM4_CBC_SM3` (0xE013)

use std::collections::HashMap;

use aes_gcm::aead::consts::U12;
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm, AesGcm, KeyInit, Nonce};
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Sha256, Sha384};
use sm3::Sm3;
use sm4::Sm4;
use sm4::cipher::{BlockDecrypt, BlockEncrypt, generic_array::GenericArray};
use wirefin_core::{DecodedPacket, Direction, FlowChain, LayerLevel, PacketId};

use crate::sm2_decrypt::{Sm2PrivateKey, endpoint_matches_binding, sm2_decrypt_ciphertext};
use crate::sslkeylog::{KeyLogLabel, SslKeyLog, find_flow_client_random};

/// Pure-Rust `SM4-GCM` constructed via `aes_gcm::AesGcm<Sm4, U12>`.
pub type Sm4Gcm = AesGcm<Sm4, U12>;

const MAX_REASM_BUF: usize = 128 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tls13Cipher {
    Aes128GcmSha256,
    Aes256GcmSha384,
    ChaCha20Poly1305Sha256,
    Sm4GcmSm3,
}

impl Tls13Cipher {
    pub fn from_iana_id(id: u16) -> Option<Self> {
        match id {
            0x1301 => Some(Self::Aes128GcmSha256),
            0x1302 => Some(Self::Aes256GcmSha384),
            0x1303 => Some(Self::ChaCha20Poly1305Sha256),
            0x00C6 => Some(Self::Sm4GcmSm3),
            _ => None,
        }
    }

    pub fn from_secret_len(len: usize) -> Option<Self> {
        match len {
            32 => Some(Self::Aes128GcmSha256),
            48 => Some(Self::Aes256GcmSha384),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Aes128GcmSha256 => "TLS_AES_128_GCM_SHA256",
            Self::Aes256GcmSha384 => "TLS_AES_256_GCM_SHA384",
            Self::ChaCha20Poly1305Sha256 => "TLS_CHACHA20_POLY1305_SHA256",
            Self::Sm4GcmSm3 => "TLS_SM4_GCM_SM3",
        }
    }

    pub fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 | Self::Sm4GcmSm3 => 16,
            Self::Aes256GcmSha384 | Self::ChaCha20Poly1305Sha256 => 32,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tls12Cipher {
    Aes128GcmSha256,
    Aes256GcmSha384,
    ChaCha20Poly1305Sha256,
}

impl Tls12Cipher {
    pub fn from_iana_id(id: u16) -> Option<Self> {
        match id {
            0x009C | 0xC02B | 0xC02F => Some(Self::Aes128GcmSha256),
            0x009D | 0xC02C | 0xC030 => Some(Self::Aes256GcmSha384),
            0xCCA8 | 0xCCA9 => Some(Self::ChaCha20Poly1305Sha256),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Aes128GcmSha256 => "TLS1.2_AES_128_GCM_SHA256",
            Self::Aes256GcmSha384 => "TLS1.2_AES_256_GCM_SHA384",
            Self::ChaCha20Poly1305Sha256 => "TLS1.2_CHACHA20_POLY1305_SHA256",
        }
    }

    pub fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 => 16,
            Self::Aes256GcmSha384 | Self::ChaCha20Poly1305Sha256 => 32,
        }
    }

    pub fn iv_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 | Self::Aes256GcmSha384 => 4,
            Self::ChaCha20Poly1305Sha256 => 12,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlcpCipher {
    EccSm4CbcSm3, // 0xE013
    EccSm4GcmSm3, // 0xE053
}

impl TlcpCipher {
    pub fn from_id(id: u16) -> Option<Self> {
        match id {
            0xE013 => Some(Self::EccSm4CbcSm3),
            0xE053 => Some(Self::EccSm4GcmSm3),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::EccSm4CbcSm3 => "ECC_SM4_CBC_SM3",
            Self::EccSm4GcmSm3 => "ECC_SM4_GCM_SM3",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Tls13TrafficKeys {
    pub cipher: Tls13Cipher,
    pub key: Vec<u8>,
    pub iv: [u8; 12],
}

#[derive(Debug, Clone)]
pub struct TlsDecryptResult {
    #[allow(dead_code)]
    pub client_random: String,
    pub cipher_name: &'static str,
    pub decrypted_count: usize,
    pub failed_count: usize,
    pub by_packet: HashMap<PacketId, Vec<u8>>,
}

/// RFC 8446 §7.1 / RFC 8998 `HKDF-Expand-Label(Secret, Label, Context, Length)`
pub fn hkdf_expand_label(
    cipher: Tls13Cipher,
    secret: &[u8],
    label: &[u8],
    out_len: usize,
) -> Vec<u8> {
    let mut full_label = Vec::with_capacity(6 + label.len());
    full_label.extend_from_slice(b"tls13 ");
    full_label.extend_from_slice(label);

    let mut info = Vec::with_capacity(2 + 1 + full_label.len() + 1);
    info.extend_from_slice(&(out_len as u16).to_be_bytes());
    info.push(full_label.len() as u8);
    info.extend_from_slice(&full_label);
    info.push(0); // empty context

    let mut okm = vec![0u8; out_len];
    match cipher {
        Tls13Cipher::Aes128GcmSha256 | Tls13Cipher::ChaCha20Poly1305Sha256 => {
            let hk = Hkdf::<Sha256>::from_prk(secret).expect("valid HKDF-SHA256 secret len");
            hk.expand(&info, &mut okm)
                .expect("valid HKDF expand length");
        }
        Tls13Cipher::Aes256GcmSha384 => {
            let hk = Hkdf::<Sha384>::from_prk(secret).expect("valid HKDF-SHA384 secret len");
            hk.expand(&info, &mut okm)
                .expect("valid HKDF expand length");
        }
        Tls13Cipher::Sm4GcmSm3 => {
            let hk = Hkdf::<Sm3>::from_prk(secret).expect("valid HKDF-SM3 secret len");
            hk.expand(&info, &mut okm)
                .expect("valid HKDF expand length");
        }
    }
    okm
}

pub fn derive_traffic_keys(cipher: Tls13Cipher, secret: &[u8]) -> Option<Tls13TrafficKeys> {
    let min_secret = match cipher {
        Tls13Cipher::Aes128GcmSha256
        | Tls13Cipher::ChaCha20Poly1305Sha256
        | Tls13Cipher::Sm4GcmSm3 => 32,
        Tls13Cipher::Aes256GcmSha384 => 48,
    };
    if secret.len() < min_secret {
        return None;
    }
    let key = hkdf_expand_label(cipher, secret, b"key", cipher.key_len());
    let iv_vec = hkdf_expand_label(cipher, secret, b"iv", 12);
    let mut iv = [0u8; 12];
    iv.copy_from_slice(&iv_vec);
    Some(Tls13TrafficKeys { cipher, key, iv })
}

fn make_nonce(iv: &[u8; 12], seq: u64) -> [u8; 12] {
    let mut nonce = *iv;
    let seq_bytes = seq.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= seq_bytes[i];
    }
    nonce
}

/// Decrypts a single TLS 1.3 outer Application Data record (`0x17`).
/// Returns `(inner_content_type, plaintext)`.
pub fn decrypt_tls13_record(
    keys: &Tls13TrafficKeys,
    seq: u64,
    record_header: &[u8; 5],
    encrypted_body: &[u8],
) -> Option<(u8, Vec<u8>)> {
    if encrypted_body.len() < 17 {
        return None;
    }
    let nonce_bytes = make_nonce(&keys.iv, seq);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let payload = Payload {
        msg: encrypted_body,
        aad: record_header,
    };
    let mut plain = match keys.cipher {
        Tls13Cipher::Aes128GcmSha256 => Aes128Gcm::new_from_slice(&keys.key)
            .ok()?
            .decrypt(nonce, payload)
            .ok()?,
        Tls13Cipher::Aes256GcmSha384 => Aes256Gcm::new_from_slice(&keys.key)
            .ok()?
            .decrypt(nonce, payload)
            .ok()?,
        Tls13Cipher::ChaCha20Poly1305Sha256 => ChaCha20Poly1305::new_from_slice(&keys.key)
            .ok()?
            .decrypt(nonce, payload)
            .ok()?,
        Tls13Cipher::Sm4GcmSm3 => Sm4Gcm::new_from_slice(&keys.key)
            .ok()?
            .decrypt(nonce, payload)
            .ok()?,
    };
    while let Some(&0) = plain.last() {
        plain.pop();
    }
    let inner_type = plain.pop()?;
    Some((inner_type, plain))
}

fn prf_hmac_sha256(secret: &[u8], label: &[u8], seed: &[u8], out_len: usize) -> Vec<u8> {
    let mut label_seed = Vec::with_capacity(label.len() + seed.len());
    label_seed.extend_from_slice(label);
    label_seed.extend_from_slice(seed);

    let mut out = Vec::with_capacity(out_len);
    let mut a = label_seed.clone();
    while out.len() < out_len {
        let mut mac_a = <Hmac<Sha256> as Mac>::new_from_slice(secret).expect("HMAC-SHA256 key");
        mac_a.update(&a);
        a = mac_a.finalize().into_bytes().to_vec();

        let mut mac_p = <Hmac<Sha256> as Mac>::new_from_slice(secret).expect("HMAC-SHA256 key");
        mac_p.update(&a);
        mac_p.update(&label_seed);
        out.extend_from_slice(&mac_p.finalize().into_bytes());
    }
    out.truncate(out_len);
    out
}

fn prf_hmac_sha384(secret: &[u8], label: &[u8], seed: &[u8], out_len: usize) -> Vec<u8> {
    let mut label_seed = Vec::with_capacity(label.len() + seed.len());
    label_seed.extend_from_slice(label);
    label_seed.extend_from_slice(seed);

    let mut out = Vec::with_capacity(out_len);
    let mut a = label_seed.clone();
    while out.len() < out_len {
        let mut mac_a = <Hmac<Sha384> as Mac>::new_from_slice(secret).expect("HMAC-SHA384 key");
        mac_a.update(&a);
        a = mac_a.finalize().into_bytes().to_vec();

        let mut mac_p = <Hmac<Sha384> as Mac>::new_from_slice(secret).expect("HMAC-SHA384 key");
        mac_p.update(&a);
        mac_p.update(&label_seed);
        out.extend_from_slice(&mac_p.finalize().into_bytes());
    }
    out.truncate(out_len);
    out
}

/// RFC 5246 TLS 1.2 PRF (SHA-256 or SHA-384 depending on negotiated cipher suite).
pub fn tls12_prf(
    cipher: Tls12Cipher,
    secret: &[u8],
    label: &[u8],
    seed: &[u8],
    out_len: usize,
) -> Vec<u8> {
    match cipher {
        Tls12Cipher::Aes128GcmSha256 | Tls12Cipher::ChaCha20Poly1305Sha256 => {
            prf_hmac_sha256(secret, label, seed, out_len)
        }
        Tls12Cipher::Aes256GcmSha384 => prf_hmac_sha384(secret, label, seed, out_len),
    }
}

/// Decrypts a single TLS 1.2 AEAD record body (`AES-128/256-GCM` or RFC 7905 `ChaCha20-Poly1305`).
pub fn decrypt_tls12_aead_record(
    cipher: Tls12Cipher,
    key: &[u8],
    iv: &[u8],
    seq: u64,
    content_type: u8,
    version: [u8; 2],
    body: &[u8],
) -> Option<Vec<u8>> {
    match cipher {
        Tls12Cipher::Aes128GcmSha256 | Tls12Cipher::Aes256GcmSha384 => {
            if body.len() < 8 + 16 || iv.len() < 4 {
                return None;
            }
            let mut nonce_bytes = [0u8; 12];
            nonce_bytes[..4].copy_from_slice(&iv[..4]);
            nonce_bytes[4..12].copy_from_slice(&body[..8]);
            let ct = &body[8..];
            let plain_len = ct.len() - 16;

            let mut aad = [0u8; 13];
            aad[..8].copy_from_slice(&seq.to_be_bytes());
            aad[8] = content_type;
            aad[9..11].copy_from_slice(&version);
            aad[11..13].copy_from_slice(&(plain_len as u16).to_be_bytes());

            let payload = Payload { msg: ct, aad: &aad };
            let nonce = Nonce::from_slice(&nonce_bytes);
            match cipher {
                Tls12Cipher::Aes128GcmSha256 => Aes128Gcm::new_from_slice(key)
                    .ok()?
                    .decrypt(nonce, payload)
                    .ok(),
                Tls12Cipher::Aes256GcmSha384 => Aes256Gcm::new_from_slice(key)
                    .ok()?
                    .decrypt(nonce, payload)
                    .ok(),
                Tls12Cipher::ChaCha20Poly1305Sha256 => unreachable!(),
            }
        }
        Tls12Cipher::ChaCha20Poly1305Sha256 => {
            if body.len() < 16 || iv.len() < 12 {
                return None;
            }
            let mut iv_arr = [0u8; 12];
            iv_arr.copy_from_slice(&iv[..12]);
            let nonce_bytes = make_nonce(&iv_arr, seq);
            let plain_len = body.len() - 16;

            let mut aad = [0u8; 13];
            aad[..8].copy_from_slice(&seq.to_be_bytes());
            aad[8] = content_type;
            aad[9..11].copy_from_slice(&version);
            aad[11..13].copy_from_slice(&(plain_len as u16).to_be_bytes());

            ChaCha20Poly1305::new_from_slice(key)
                .ok()?
                .decrypt(
                    Nonce::from_slice(&nonce_bytes),
                    Payload {
                        msg: body,
                        aad: &aad,
                    },
                )
                .ok()
        }
    }
}

/// GM/T 0024 / RFC 5246 style `PRF(secret, label, seed)` using `HMAC-SM3`.
pub fn sm3_prf(secret: &[u8], label: &[u8], seed: &[u8], out_len: usize) -> Vec<u8> {
    let mut label_seed = Vec::with_capacity(label.len() + seed.len());
    label_seed.extend_from_slice(label);
    label_seed.extend_from_slice(seed);

    let mut out = Vec::with_capacity(out_len);
    let mut a = label_seed.clone();
    while out.len() < out_len {
        let mut mac_a = <Hmac<Sm3> as Mac>::new_from_slice(secret).expect("HMAC-SM3 key");
        mac_a.update(&a);
        a = mac_a.finalize().into_bytes().to_vec();

        let mut mac_p = <Hmac<Sm3> as Mac>::new_from_slice(secret).expect("HMAC-SM3 key");
        mac_p.update(&a);
        mac_p.update(&label_seed);
        out.extend_from_slice(&mac_p.finalize().into_bytes());
    }
    out.truncate(out_len);
    out
}

/// Decrypts a single TLCP `ECC_SM4_GCM_SM3` (0xE053) record body (`explicit_nonce(8) || ct || tag(16)`).
pub fn decrypt_tlcp_sm4_gcm_record(
    key: &[u8; 16],
    implicit_iv: &[u8; 4],
    seq: u64,
    content_type: u8,
    version: [u8; 2],
    body: &[u8],
) -> Option<Vec<u8>> {
    if body.len() < 8 + 16 {
        return None;
    }
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes[..4].copy_from_slice(implicit_iv);
    nonce_bytes[4..12].copy_from_slice(&body[..8]);
    let ciphertext = &body[8..];
    let plain_len = ciphertext.len() - 16;

    let mut aad = [0u8; 13];
    aad[..8].copy_from_slice(&seq.to_be_bytes());
    aad[8] = content_type;
    aad[9..11].copy_from_slice(&version);
    aad[11..13].copy_from_slice(&(plain_len as u16).to_be_bytes());

    let cipher = Sm4Gcm::new_from_slice(key).ok()?;
    cipher
        .decrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .ok()
}

/// Decrypts a single TLCP `ECC_SM4_CBC_SM3` (0xE013) record body (`explicit_iv(16) || cbc_blocks`),
/// strips TLS padding, and verifies/strips trailing 32-byte HMAC-SM3 tag.
pub fn decrypt_tlcp_sm4_cbc_record(
    key: &[u8; 16],
    mac_key: &[u8],
    seq: u64,
    content_type: u8,
    version: [u8; 2],
    body: &[u8],
) -> Option<Vec<u8>> {
    if body.len() < 16 + 48 || (body.len() - 16) % 16 != 0 {
        return None;
    }
    let cipher = Sm4::new(GenericArray::from_slice(key));
    let mut prev = [0u8; 16];
    prev.copy_from_slice(&body[..16]);

    let ct = &body[16..];
    let mut plain = vec![0u8; ct.len()];
    for (chunk_in, chunk_out) in ct.chunks_exact(16).zip(plain.chunks_exact_mut(16)) {
        let mut block = GenericArray::clone_from_slice(chunk_in);
        cipher.decrypt_block(&mut block);
        for i in 0..16 {
            chunk_out[i] = block[i] ^ prev[i];
        }
        prev.copy_from_slice(chunk_in);
    }

    let pad_len = *plain.last()? as usize;
    if plain.len() < pad_len + 1 + 32 {
        return None;
    }
    let pad_start = plain.len() - pad_len - 1;
    if !plain[pad_start..].iter().all(|&b| b as usize == pad_len) {
        return None;
    }
    plain.truncate(pad_start);
    if plain.len() < 32 {
        return None;
    }
    let mac_off = plain.len() - 32;
    let recv_mac = &plain[mac_off..];
    let payload = &plain[..mac_off];

    let mut mac = <Hmac<Sm3> as Mac>::new_from_slice(mac_key).ok()?;
    mac.update(&seq.to_be_bytes());
    mac.update(&[content_type, version[0], version[1]]);
    mac.update(&(payload.len() as u16).to_be_bytes());
    mac.update(payload);
    mac.verify_slice(recv_mac).ok()?;

    Some(payload.to_vec())
}

#[allow(dead_code)]
fn sm4_cbc_encrypt_blocks(key: &[u8; 16], iv: &[u8; 16], plaintext: &[u8]) -> Vec<u8> {
    let cipher = Sm4::new(GenericArray::from_slice(key));
    let mut prev = *iv;
    let mut out = Vec::with_capacity(16 + plaintext.len());
    out.extend_from_slice(iv);
    for chunk in plaintext.chunks_exact(16) {
        let mut block = [0u8; 16];
        for i in 0..16 {
            block[i] = chunk[i] ^ prev[i];
        }
        let mut ga = GenericArray::clone_from_slice(&block);
        cipher.encrypt_block(&mut ga);
        out.extend_from_slice(&ga);
        prev.copy_from_slice(&ga);
    }
    out
}

fn extract_server_hello_info(tls_payload: &[u8]) -> Option<(u16, [u8; 32])> {
    let mut off = 0usize;
    while off + 5 <= tls_payload.len() {
        let rec_type = tls_payload[off];
        let rec_len = u16::from_be_bytes([tls_payload[off + 3], tls_payload[off + 4]]) as usize;
        let start = off + 5;
        let end = start + rec_len;
        if end > tls_payload.len() {
            break;
        }
        let body = &tls_payload[start..end];
        if rec_type == 0x16 && body.len() >= 4 + 2 + 32 + 1 && body[0] == 0x02 {
            let mut srv_rand = [0u8; 32];
            srv_rand.copy_from_slice(&body[6..38]);
            let sid_len = body[38] as usize;
            let cs_off = 39 + sid_len;
            if cs_off + 2 <= body.len() {
                let cs_id = u16::from_be_bytes([body[cs_off], body[cs_off + 1]]);
                return Some((cs_id, srv_rand));
            }
        }
        off = end;
    }
    None
}

fn find_flow_server_hello<'a>(
    packets: impl IntoIterator<Item = &'a DecodedPacket>,
) -> Option<(u16, [u8; 32])> {
    for pkt in packets {
        let Some(l7) = pkt.layers.iter().find(|l| l.level == LayerLevel::L7) else {
            continue;
        };
        let range = l7.byte_range.start..l7.byte_range.end;
        if let Some(slice) = pkt.raw_bytes.get(range)
            && let Some(info) = extract_server_hello_info(slice)
        {
            return Some(info);
        }
    }
    None
}

/// Scans outbound TLCP handshake records for a `ClientKeyExchange` (0x10) message and returns
/// its encrypted PreMasterSecret ciphertext slice (unwrapping the 2-byte length prefix when present).
fn find_flow_client_key_exchange<'a>(
    packets: impl IntoIterator<Item = &'a DecodedPacket>,
) -> Option<Vec<u8>> {
    let mut rec_buf: Vec<u8> = Vec::new();
    let mut hs_buf: Vec<u8> = Vec::new();
    for pkt in packets {
        if pkt.direction != Direction::Outbound {
            continue;
        }
        let Some(l7) = pkt.layers.iter().find(|l| l.level == LayerLevel::L7) else {
            continue;
        };
        let Some(slice) = pkt.raw_bytes.get(l7.byte_range.start..l7.byte_range.end) else {
            continue;
        };
        if slice.is_empty() {
            continue;
        }
        if rec_buf.len() + slice.len() > MAX_REASM_BUF {
            rec_buf.clear();
        }
        rec_buf.extend_from_slice(slice);

        let mut off = 0usize;
        while off + 5 <= rec_buf.len() {
            let rec_type = rec_buf[off];
            let rec_len = u16::from_be_bytes([rec_buf[off + 3], rec_buf[off + 4]]) as usize;
            let end = off + 5 + rec_len;
            if end > rec_buf.len() {
                break;
            }
            if rec_type == 0x16 {
                hs_buf.extend_from_slice(&rec_buf[off + 5..end]);
            }
            off = end;
        }
        if off > 0 {
            rec_buf.drain(..off);
        }

        let mut hs_off = 0usize;
        while hs_off + 4 <= hs_buf.len() {
            let msg_type = hs_buf[hs_off];
            let msg_len = ((hs_buf[hs_off + 1] as usize) << 16)
                | ((hs_buf[hs_off + 2] as usize) << 8)
                | (hs_buf[hs_off + 3] as usize);
            let msg_end = hs_off + 4 + msg_len;
            if msg_end > hs_buf.len() {
                break;
            }
            if msg_type == 0x10 && msg_len > 0 {
                let body = &hs_buf[hs_off + 4..msg_end];
                if body.len() >= 2 {
                    let vec_len = u16::from_be_bytes([body[0], body[1]]) as usize;
                    if vec_len + 2 == body.len() {
                        return Some(body[2..].to_vec());
                    }
                }
                return Some(body.to_vec());
            }
            hs_off = msg_end;
        }
        if hs_off > 0 {
            hs_buf.drain(..hs_off);
        }
    }
    None
}

/// Attempts offline static-SM2 TLCP decryption (`ECC_SM4_CBC_SM3` / `ECC_SM4_GCM_SM3`) using
/// configured server SM2 encryption private keys (`(endpoint_pattern, &Sm2PrivateKey)`), without
/// requiring any client-side `SSLKEYLOGFILE`.
pub fn decrypt_flow_tlcp_with_sm2_keys(
    flow: &FlowChain,
    sm2_keys: &[(String, &Sm2PrivateKey)],
) -> Option<TlsDecryptResult> {
    if sm2_keys.is_empty() {
        return None;
    }
    let (cs_id, srv_rand) =
        find_flow_server_hello(flow.stages.iter().flat_map(|s| s.packets.iter()))?;
    let tlcp_cipher = TlcpCipher::from_id(cs_id)?;
    let client_random = find_flow_client_random(flow.stages.iter().flat_map(|s| s.packets.iter()))?;
    let cli_rand = hex::decode(&client_random).ok()?;
    if cli_rand.len() != 32 {
        return None;
    }
    let cke_ct = find_flow_client_key_exchange(flow.stages.iter().flat_map(|s| s.packets.iter()))?;
    let server_addr = flow.key.server.to_string();

    for (pattern, key) in sm2_keys {
        if !endpoint_matches_binding(pattern, &server_addr) {
            continue;
        }
        if let Ok(pms) = sm2_decrypt_ciphertext(key, &cke_ct)
            && pms.len() == 48
        {
            let mut ms_seed = [0u8; 64];
            ms_seed[..32].copy_from_slice(&cli_rand);
            ms_seed[32..].copy_from_slice(&srv_rand);
            let master_secret = sm3_prf(&pms, b"master secret", &ms_seed, 48);
            return decrypt_flow_tlcp(
                flow,
                client_random,
                tlcp_cipher,
                &master_secret,
                &cli_rand,
                &srv_rand,
            );
        }
    }
    None
}

/// Attempts to decrypt TLS 1.3 (`AES-128/256-GCM`, `ChaCha20-Poly1305`, RFC 8998 `SM4-GCM-SM3`),
/// TLS 1.2 (`AES-128/256-GCM`, `ChaCha20-Poly1305`), or TLCP (`ECC_SM4_GCM_SM3`, `ECC_SM4_CBC_SM3`)
/// Application Data records across a `FlowChain` using `keylog`.
pub fn decrypt_flow_tls13(flow: &FlowChain, keylog: &SslKeyLog) -> Option<TlsDecryptResult> {
    let client_random = find_flow_client_random(flow.stages.iter().flat_map(|s| s.packets.iter()))?;
    let entries = keylog.by_client_random.get(&client_random)?;
    let sh_info = find_flow_server_hello(flow.stages.iter().flat_map(|s| s.packets.iter()));

    if let Some((cs_id, srv_rand)) = sh_info
        && let Some(master_secret) = entries
            .iter()
            .find(|e| e.label == KeyLogLabel::ClientRandom)
            .and_then(|e| hex::decode(&e.secret_hex).ok())
        && let Ok(cli_rand) = hex::decode(&client_random)
        && cli_rand.len() == 32
    {
        if let Some(tlcp_cipher) = TlcpCipher::from_id(cs_id) {
            return decrypt_flow_tlcp(
                flow,
                client_random,
                tlcp_cipher,
                &master_secret,
                &cli_rand,
                &srv_rand,
            );
        }
        if let Some(tls12_cipher) = Tls12Cipher::from_iana_id(cs_id) {
            return decrypt_flow_tls12(
                flow,
                client_random,
                tls12_cipher,
                &master_secret,
                &cli_rand,
                &srv_rand,
            );
        }
    }

    let client_secret = entries
        .iter()
        .find(|e| e.label == KeyLogLabel::ClientTrafficSecret0)
        .and_then(|e| hex::decode(&e.secret_hex).ok());
    let server_secret = entries
        .iter()
        .find(|e| e.label == KeyLogLabel::ServerTrafficSecret0)
        .and_then(|e| hex::decode(&e.secret_hex).ok());

    if client_secret.is_none() && server_secret.is_none() {
        return None;
    }

    let sample_len = client_secret
        .as_ref()
        .or(server_secret.as_ref())
        .map(|s| s.len())
        .unwrap_or(0);
    let cipher = sh_info
        .and_then(|(id, _)| Tls13Cipher::from_iana_id(id))
        .or_else(|| Tls13Cipher::from_secret_len(sample_len))?;

    let client_keys = client_secret
        .as_deref()
        .and_then(|s| derive_traffic_keys(cipher, s));
    let server_keys = server_secret
        .as_deref()
        .and_then(|s| derive_traffic_keys(cipher, s));

    let mut client_seq: u64 = 0;
    let mut server_seq: u64 = 0;
    let mut cli_buf: Vec<u8> = Vec::new();
    let mut srv_buf: Vec<u8> = Vec::new();
    let mut decrypted_count = 0usize;
    let mut failed_count = 0usize;
    let mut by_packet: HashMap<PacketId, Vec<u8>> = HashMap::new();

    for st in &flow.stages {
        for pkt in &st.packets {
            let Some(l7) = pkt.layers.iter().find(|l| l.level == LayerLevel::L7) else {
                continue;
            };
            let Some(slice) = pkt.raw_bytes.get(l7.byte_range.start..l7.byte_range.end) else {
                continue;
            };
            if slice.is_empty() {
                continue;
            }
            let (keys_opt, seq_ref, buf_ref) = match pkt.direction {
                Direction::Outbound => (client_keys.as_ref(), &mut client_seq, &mut cli_buf),
                Direction::Inbound => (server_keys.as_ref(), &mut server_seq, &mut srv_buf),
                _ => continue,
            };
            let Some(keys) = keys_opt else {
                continue;
            };
            if buf_ref.len() + slice.len() > MAX_REASM_BUF {
                buf_ref.clear();
            }
            buf_ref.extend_from_slice(slice);

            let mut off = 0usize;
            while off + 5 <= buf_ref.len() {
                let rec_type = buf_ref[off];
                let rec_len = u16::from_be_bytes([buf_ref[off + 3], buf_ref[off + 4]]) as usize;
                let end = off + 5 + rec_len;
                if end > buf_ref.len() {
                    break;
                }
                if rec_type == 0x17 {
                    let hdr: [u8; 5] = [
                        buf_ref[off],
                        buf_ref[off + 1],
                        buf_ref[off + 2],
                        buf_ref[off + 3],
                        buf_ref[off + 4],
                    ];
                    let body = &buf_ref[off + 5..end];
                    let cur_seq = *seq_ref;
                    *seq_ref += 1;
                    match decrypt_tls13_record(keys, cur_seq, &hdr, body) {
                        Some((0x17, plain)) if !plain.is_empty() => {
                            decrypted_count += 1;
                            by_packet
                                .entry(pkt.id)
                                .or_default()
                                .extend_from_slice(&plain);
                        }
                        Some(_) => {}
                        None => {
                            failed_count += 1;
                        }
                    }
                }
                off = end;
            }
            if off > 0 {
                buf_ref.drain(..off);
            }
        }
    }

    Some(TlsDecryptResult {
        client_random,
        cipher_name: cipher.name(),
        decrypted_count,
        failed_count,
        by_packet,
    })
}

fn decrypt_flow_tls12(
    flow: &FlowChain,
    client_random: String,
    cipher: Tls12Cipher,
    master_secret: &[u8],
    cli_rand: &[u8],
    srv_rand: &[u8; 32],
) -> Option<TlsDecryptResult> {
    let mut seed = [0u8; 64];
    seed[..32].copy_from_slice(srv_rand);
    seed[32..].copy_from_slice(cli_rand);

    let key_len = cipher.key_len();
    let iv_len = cipher.iv_len();
    let block = tls12_prf(
        cipher,
        master_secret,
        b"key expansion",
        &seed,
        2 * key_len + 2 * iv_len,
    );
    let cli_key = &block[0..key_len];
    let srv_key = &block[key_len..2 * key_len];
    let iv_off = 2 * key_len;
    let cli_iv = &block[iv_off..iv_off + iv_len];
    let srv_iv = &block[iv_off + iv_len..iv_off + 2 * iv_len];

    let mut client_seq: u64 = 0;
    let mut server_seq: u64 = 0;
    let mut cli_buf: Vec<u8> = Vec::new();
    let mut srv_buf: Vec<u8> = Vec::new();
    let mut decrypted_count = 0usize;
    let mut failed_count = 0usize;
    let mut by_packet: HashMap<PacketId, Vec<u8>> = HashMap::new();

    for st in &flow.stages {
        for pkt in &st.packets {
            let Some(l7) = pkt.layers.iter().find(|l| l.level == LayerLevel::L7) else {
                continue;
            };
            let Some(slice) = pkt.raw_bytes.get(l7.byte_range.start..l7.byte_range.end) else {
                continue;
            };
            if slice.is_empty() {
                continue;
            }
            let (key, iv, seq_ref, buf_ref) = match pkt.direction {
                Direction::Outbound => (cli_key, cli_iv, &mut client_seq, &mut cli_buf),
                Direction::Inbound => (srv_key, srv_iv, &mut server_seq, &mut srv_buf),
                _ => continue,
            };
            if buf_ref.len() + slice.len() > MAX_REASM_BUF {
                buf_ref.clear();
            }
            buf_ref.extend_from_slice(slice);

            let mut off = 0usize;
            while off + 5 <= buf_ref.len() {
                let rec_type = buf_ref[off];
                let version = [buf_ref[off + 1], buf_ref[off + 2]];
                let rec_len = u16::from_be_bytes([buf_ref[off + 3], buf_ref[off + 4]]) as usize;
                let end = off + 5 + rec_len;
                if end > buf_ref.len() {
                    break;
                }
                if rec_type == 0x17 {
                    let body = &buf_ref[off + 5..end];
                    let cur_seq = *seq_ref;
                    *seq_ref += 1;
                    match decrypt_tls12_aead_record(
                        cipher, key, iv, cur_seq, rec_type, version, body,
                    ) {
                        Some(plain) if !plain.is_empty() => {
                            decrypted_count += 1;
                            by_packet
                                .entry(pkt.id)
                                .or_default()
                                .extend_from_slice(&plain);
                        }
                        Some(_) => {}
                        None => {
                            failed_count += 1;
                        }
                    }
                }
                off = end;
            }
            if off > 0 {
                buf_ref.drain(..off);
            }
        }
    }

    Some(TlsDecryptResult {
        client_random,
        cipher_name: cipher.name(),
        decrypted_count,
        failed_count,
        by_packet,
    })
}

fn decrypt_flow_tlcp(
    flow: &FlowChain,
    client_random: String,
    cipher: TlcpCipher,
    master_secret: &[u8],
    cli_rand: &[u8],
    srv_rand: &[u8; 32],
) -> Option<TlsDecryptResult> {
    let mut seed = [0u8; 64];
    seed[..32].copy_from_slice(srv_rand);
    seed[32..].copy_from_slice(cli_rand);

    let (mac_len, iv_len) = match cipher {
        TlcpCipher::EccSm4CbcSm3 => (32usize, 16usize),
        TlcpCipher::EccSm4GcmSm3 => (0usize, 4usize),
    };
    let key_len = 16usize;
    let total = 2 * mac_len + 2 * key_len + 2 * iv_len;
    let block = sm3_prf(master_secret, b"key expansion", &seed, total);

    let cli_mac = &block[0..mac_len];
    let srv_mac = &block[mac_len..2 * mac_len];
    let mut cli_key = [0u8; 16];
    let mut srv_key = [0u8; 16];
    let k_off = 2 * mac_len;
    cli_key.copy_from_slice(&block[k_off..k_off + 16]);
    srv_key.copy_from_slice(&block[k_off + 16..k_off + 32]);
    let iv_off = k_off + 32;
    let cli_iv = &block[iv_off..iv_off + iv_len];
    let srv_iv = &block[iv_off + iv_len..iv_off + 2 * iv_len];

    let mut client_seq: u64 = 0;
    let mut server_seq: u64 = 0;
    let mut cli_buf: Vec<u8> = Vec::new();
    let mut srv_buf: Vec<u8> = Vec::new();
    let mut decrypted_count = 0usize;
    let mut failed_count = 0usize;
    let mut by_packet: HashMap<PacketId, Vec<u8>> = HashMap::new();

    for st in &flow.stages {
        for pkt in &st.packets {
            let Some(l7) = pkt.layers.iter().find(|l| l.level == LayerLevel::L7) else {
                continue;
            };
            let Some(slice) = pkt.raw_bytes.get(l7.byte_range.start..l7.byte_range.end) else {
                continue;
            };
            if slice.is_empty() {
                continue;
            }
            let (key, mac_key, iv, seq_ref, buf_ref) = match pkt.direction {
                Direction::Outbound => (&cli_key, cli_mac, cli_iv, &mut client_seq, &mut cli_buf),
                Direction::Inbound => (&srv_key, srv_mac, srv_iv, &mut server_seq, &mut srv_buf),
                _ => continue,
            };
            if buf_ref.len() + slice.len() > MAX_REASM_BUF {
                buf_ref.clear();
            }
            buf_ref.extend_from_slice(slice);

            let mut off = 0usize;
            while off + 5 <= buf_ref.len() {
                let rec_type = buf_ref[off];
                let version = [buf_ref[off + 1], buf_ref[off + 2]];
                let rec_len = u16::from_be_bytes([buf_ref[off + 3], buf_ref[off + 4]]) as usize;
                let end = off + 5 + rec_len;
                if end > buf_ref.len() {
                    break;
                }
                if rec_type == 0x17 {
                    let body = &buf_ref[off + 5..end];
                    let cur_seq = *seq_ref;
                    *seq_ref += 1;
                    let dec = match cipher {
                        TlcpCipher::EccSm4GcmSm3 => {
                            let mut imp = [0u8; 4];
                            imp.copy_from_slice(&iv[..4]);
                            decrypt_tlcp_sm4_gcm_record(key, &imp, cur_seq, rec_type, version, body)
                        }
                        TlcpCipher::EccSm4CbcSm3 => decrypt_tlcp_sm4_cbc_record(
                            key, mac_key, cur_seq, rec_type, version, body,
                        ),
                    };
                    match dec {
                        Some(plain) if !plain.is_empty() => {
                            decrypted_count += 1;
                            by_packet
                                .entry(pkt.id)
                                .or_default()
                                .extend_from_slice(&plain);
                        }
                        Some(_) => {}
                        None => {
                            failed_count += 1;
                        }
                    }
                }
                off = end;
            }
            if off > 0 {
                buf_ref.drain(..off);
            }
        }
    }

    Some(TlsDecryptResult {
        client_random,
        cipher_name: cipher.name(),
        decrypted_count,
        failed_count,
        by_packet,
    })
}

/// Converts decrypted bytes into readable UTF-8 text (lossy replacement for binary segments).
pub fn format_decrypted_text(bytes: &[u8], max_chars: usize) -> String {
    let mut s = String::with_capacity(bytes.len().min(max_chars));
    let lossy = String::from_utf8_lossy(bytes);
    for (idx, ch) in lossy.chars().enumerate() {
        if idx >= max_chars {
            s.push_str("\n… (已截断)");
            break;
        }
        if ch == '\n' || ch == '\r' || ch == '\t' || !ch.is_control() {
            s.push(ch);
        } else {
            s.push('.');
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip_tls13(cipher: Tls13Cipher, secret: &[u8], plaintext: &[u8]) {
        let keys = derive_traffic_keys(cipher, secret).expect("derive keys");
        let seq = 3u64;
        let nonce_bytes = make_nonce(&keys.iv, seq);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let mut inner = plaintext.to_vec();
        inner.push(0x17);
        inner.extend_from_slice(&[0u8; 4]);

        let enc_len = inner.len() + 16;
        let header: [u8; 5] = [
            0x17,
            0x03,
            0x03,
            ((enc_len >> 8) & 0xff) as u8,
            (enc_len & 0xff) as u8,
        ];

        let ciphertext = match cipher {
            Tls13Cipher::Aes128GcmSha256 => Aes128Gcm::new_from_slice(&keys.key)
                .unwrap()
                .encrypt(
                    nonce,
                    Payload {
                        msg: &inner,
                        aad: &header,
                    },
                )
                .unwrap(),
            Tls13Cipher::Aes256GcmSha384 => Aes256Gcm::new_from_slice(&keys.key)
                .unwrap()
                .encrypt(
                    nonce,
                    Payload {
                        msg: &inner,
                        aad: &header,
                    },
                )
                .unwrap(),
            Tls13Cipher::ChaCha20Poly1305Sha256 => ChaCha20Poly1305::new_from_slice(&keys.key)
                .unwrap()
                .encrypt(
                    nonce,
                    Payload {
                        msg: &inner,
                        aad: &header,
                    },
                )
                .unwrap(),
            Tls13Cipher::Sm4GcmSm3 => Sm4Gcm::new_from_slice(&keys.key)
                .unwrap()
                .encrypt(
                    nonce,
                    Payload {
                        msg: &inner,
                        aad: &header,
                    },
                )
                .unwrap(),
        };

        let (inner_type, decrypted) =
            decrypt_tls13_record(&keys, seq, &header, &ciphertext).expect("decrypt record");
        assert_eq!(inner_type, 0x17);
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn roundtrips_all_tls13_ciphers() {
        let http = b"GET /health HTTP/1.1\r\nHost: example.com\r\n\r\n";
        roundtrip_tls13(Tls13Cipher::Aes128GcmSha256, &[0x42u8; 32], http);
        roundtrip_tls13(Tls13Cipher::Aes256GcmSha384, &[0x99u8; 48], http);
        roundtrip_tls13(Tls13Cipher::ChaCha20Poly1305Sha256, &[0x33u8; 32], http);
        roundtrip_tls13(Tls13Cipher::Sm4GcmSm3, &[0x77u8; 32], http);
    }

    #[test]
    fn roundtrips_all_tls12_aead_ciphers() {
        let http = b"GET /v1/ping HTTP/1.1\r\nHost: tls12.local\r\n\r\n";
        let master = [0x66u8; 48];
        let seed = [0x12u8; 64];
        let seq = 7u64;
        let version = [0x03, 0x03];

        for cipher in [
            Tls12Cipher::Aes128GcmSha256,
            Tls12Cipher::Aes256GcmSha384,
            Tls12Cipher::ChaCha20Poly1305Sha256,
        ] {
            let block = tls12_prf(
                cipher,
                &master,
                b"key expansion",
                &seed,
                cipher.key_len() + cipher.iv_len(),
            );
            let key = &block[..cipher.key_len()];
            let iv = &block[cipher.key_len()..];

            let mut aad = [0u8; 13];
            aad[..8].copy_from_slice(&seq.to_be_bytes());
            aad[8] = 0x17;
            aad[9..11].copy_from_slice(&version);
            aad[11..13].copy_from_slice(&(http.len() as u16).to_be_bytes());

            let body = match cipher {
                Tls12Cipher::Aes128GcmSha256 => {
                    let exp = [0xABu8; 8];
                    let mut n = [0u8; 12];
                    n[..4].copy_from_slice(iv);
                    n[4..].copy_from_slice(&exp);
                    let ct = Aes128Gcm::new_from_slice(key)
                        .unwrap()
                        .encrypt(
                            Nonce::from_slice(&n),
                            Payload {
                                msg: http,
                                aad: &aad,
                            },
                        )
                        .unwrap();
                    [exp.as_slice(), ct.as_slice()].concat()
                }
                Tls12Cipher::Aes256GcmSha384 => {
                    let exp = [0xCDu8; 8];
                    let mut n = [0u8; 12];
                    n[..4].copy_from_slice(iv);
                    n[4..].copy_from_slice(&exp);
                    let ct = Aes256Gcm::new_from_slice(key)
                        .unwrap()
                        .encrypt(
                            Nonce::from_slice(&n),
                            Payload {
                                msg: http,
                                aad: &aad,
                            },
                        )
                        .unwrap();
                    [exp.as_slice(), ct.as_slice()].concat()
                }
                Tls12Cipher::ChaCha20Poly1305Sha256 => {
                    let mut iv_arr = [0u8; 12];
                    iv_arr.copy_from_slice(iv);
                    let n = make_nonce(&iv_arr, seq);
                    ChaCha20Poly1305::new_from_slice(key)
                        .unwrap()
                        .encrypt(
                            Nonce::from_slice(&n),
                            Payload {
                                msg: http,
                                aad: &aad,
                            },
                        )
                        .unwrap()
                }
            };

            let plain = decrypt_tls12_aead_record(cipher, key, iv, seq, 0x17, version, &body)
                .expect("decrypt tls12 aead");
            assert_eq!(plain, http);
        }
    }

    #[test]
    fn roundtrips_tlcp_sm4_gcm_sm3() {
        let http = b"GET /gm HTTP/1.1\r\nHost: gm.example.cn\r\n\r\n";
        let key = [0x11u8; 16];
        let implicit_iv = [0x22u8; 4];
        let explicit_nonce = [0x33u8; 8];
        let seq = 5u64;
        let version = [0x01, 0x01];

        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(&implicit_iv);
        nonce[4..].copy_from_slice(&explicit_nonce);

        let mut aad = [0u8; 13];
        aad[..8].copy_from_slice(&seq.to_be_bytes());
        aad[8] = 0x17;
        aad[9..11].copy_from_slice(&version);
        aad[11..13].copy_from_slice(&(http.len() as u16).to_be_bytes());

        let ct = Sm4Gcm::new_from_slice(&key)
            .unwrap()
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: http,
                    aad: &aad,
                },
            )
            .unwrap();
        let mut body = explicit_nonce.to_vec();
        body.extend_from_slice(&ct);

        let plain = decrypt_tlcp_sm4_gcm_record(&key, &implicit_iv, seq, 0x17, version, &body)
            .expect("decrypt tlcp sm4-gcm");
        assert_eq!(plain, http);
    }

    #[test]
    fn roundtrips_tlcp_sm4_cbc_sm3() {
        let http = b"POST /api HTTP/1.1\r\n\r\n{\"ok\":true}";
        let key = [0xAAu8; 16];
        let mac_key = [0xBBu8; 32];
        let iv = [0xCCu8; 16];
        let seq = 2u64;
        let version = [0x01, 0x01];

        let mut mac = <Hmac<Sm3> as Mac>::new_from_slice(&mac_key).unwrap();
        mac.update(&seq.to_be_bytes());
        mac.update(&[0x17, version[0], version[1]]);
        mac.update(&(http.len() as u16).to_be_bytes());
        mac.update(http);
        let tag = mac.finalize().into_bytes();

        let mut buf = http.to_vec();
        buf.extend_from_slice(&tag);
        let pad_len = 15 - (buf.len() % 16);
        buf.extend(std::iter::repeat_n(pad_len as u8, pad_len + 1));
        let body = sm4_cbc_encrypt_blocks(&key, &iv, &buf);

        let plain = decrypt_tlcp_sm4_cbc_record(&key, &mac_key, seq, 0x17, version, &body)
            .expect("decrypt tlcp sm4-cbc");
        assert_eq!(plain, http);
    }

    #[test]
    fn reassembles_split_tcp_segments_before_tls13_decrypt() {
        let secret = [0x55u8; 32];
        let keys = derive_traffic_keys(Tls13Cipher::Aes128GcmSha256, &secret).unwrap();
        let http = b"GET /split HTTP/1.1\r\nHost: test.local\r\n\r\n";
        let mut inner = http.to_vec();
        inner.push(0x17);
        let enc_len = inner.len() + 16;
        let hdr: [u8; 5] = [
            0x17,
            0x03,
            0x03,
            ((enc_len >> 8) & 0xff) as u8,
            (enc_len & 0xff) as u8,
        ];
        let ct = Aes128Gcm::new_from_slice(&keys.key)
            .unwrap()
            .encrypt(
                Nonce::from_slice(&make_nonce(&keys.iv, 0)),
                Payload {
                    msg: &inner,
                    aad: &hdr,
                },
            )
            .unwrap();
        let mut full = hdr.to_vec();
        full.extend_from_slice(&ct);

        let mid = full.len() / 2;
        let mut buf = Vec::new();
        buf.extend_from_slice(&full[..mid]);
        assert!(buf.len() < 5 + enc_len);
        buf.extend_from_slice(&full[mid..]);
        let (it, plain) = decrypt_tls13_record(&keys, 0, &hdr, &buf[5..5 + enc_len])
            .expect("reassembled decrypt");
        assert_eq!(it, 0x17);
        assert_eq!(plain, http);
    }

    #[test]
    fn decrypts_static_sm2_tlcp_flow_without_keylog() {
        use std::net::{IpAddr, Ipv4Addr};
        use std::sync::Arc;
        use wirefin_core::{
            AppProto, ByteRange, ByteSource, Endpoint, FlowId, FlowKey, FlowStage, LayerNode,
            Severity, StageId, StageKind, TransportProto,
        };

        let mut priv_scalar = [0u8; 32];
        priv_scalar[31] = 0x29;
        priv_scalar[0] = 0x15;
        let sm2_key = Sm2PrivateKey {
            scalar: priv_scalar,
            source_path: "/tmp/test_sm2_enc.pem".to_string(),
        };
        let pub_uncomp = sm2_key.public_key_uncompressed();
        let mut pub_x = [0u8; 32];
        let mut pub_y = [0u8; 32];
        pub_x.copy_from_slice(&pub_uncomp[1..33]);
        pub_y.copy_from_slice(&pub_uncomp[33..65]);

        let cli_rand = [0x11u8; 32];
        let srv_rand = [0x22u8; 32];
        let mut pms = [0x33u8; 48];
        pms[0] = 0x01;
        pms[1] = 0x01;

        let mut k = [0u8; 32];
        k[31] = 0x07;
        k[15] = 0x42;
        let enc_pms = crate::sm2_decrypt::sm2_encrypt_asn1_with_k(&pub_x, &pub_y, &k, &pms)
            .expect("sm2 encrypt pms");

        // 1. ClientHello (TLCP 0x0101)
        let mut ch_body = vec![0x01, 0x01];
        ch_body.extend_from_slice(&cli_rand);
        ch_body.push(0x00);
        let mut ch_hs = vec![0x01, 0x00, 0x00, ch_body.len() as u8];
        ch_hs.extend_from_slice(&ch_body);
        let mut ch_rec = vec![0x16, 0x01, 0x01, 0x00, ch_hs.len() as u8];
        ch_rec.extend_from_slice(&ch_hs);

        // 2. ServerHello (TLCP 0x0101, cipher ECC_SM4_GCM_SM3 = 0xE053)
        let mut sh_body = vec![0x01, 0x01];
        sh_body.extend_from_slice(&srv_rand);
        sh_body.push(0x00);
        sh_body.extend_from_slice(&0xE053u16.to_be_bytes());
        sh_body.push(0x00);
        let mut sh_hs = vec![0x02, 0x00, 0x00, sh_body.len() as u8];
        sh_hs.extend_from_slice(&sh_body);
        let mut sh_rec = vec![0x16, 0x01, 0x01, 0x00, sh_hs.len() as u8];
        sh_rec.extend_from_slice(&sh_hs);

        // 3. ClientKeyExchange (2-byte length prefix + ASN.1 SM2Cipher)
        let mut cke_body = (enc_pms.len() as u16).to_be_bytes().to_vec();
        cke_body.extend_from_slice(&enc_pms);
        let mut cke_hs = vec![
            0x10,
            ((cke_body.len() >> 16) & 0xff) as u8,
            ((cke_body.len() >> 8) & 0xff) as u8,
            (cke_body.len() & 0xff) as u8,
        ];
        cke_hs.extend_from_slice(&cke_body);
        let mut cke_rec = vec![
            0x16,
            0x01,
            0x01,
            ((cke_hs.len() >> 8) & 0xff) as u8,
            (cke_hs.len() & 0xff) as u8,
        ];
        cke_rec.extend_from_slice(&cke_hs);

        // 4. Encrypted Application Data using master_secret derived from PMS
        let mut ms_seed = [0u8; 64];
        ms_seed[..32].copy_from_slice(&cli_rand);
        ms_seed[32..].copy_from_slice(&srv_rand);
        let master_secret = sm3_prf(&pms, b"master secret", &ms_seed, 48);

        let mut ke_seed = [0u8; 64];
        ke_seed[..32].copy_from_slice(&srv_rand);
        ke_seed[32..].copy_from_slice(&cli_rand);
        let key_block = sm3_prf(&master_secret, b"key expansion", &ke_seed, 40);
        let cli_key = &key_block[0..16];
        let cli_iv = &key_block[32..36];

        let plaintext = b"GET /tlcp-sm2-offline HTTP/1.1\r\nHost: bank.example\r\n\r\n";
        let explicit_nonce = [0x01u8; 8];
        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(cli_iv);
        nonce[4..].copy_from_slice(&explicit_nonce);
        let mut aad = [0u8; 13];
        aad[..8].copy_from_slice(&0u64.to_be_bytes());
        aad[8] = 0x17;
        aad[9] = 0x01;
        aad[10] = 0x01;
        aad[11..13].copy_from_slice(&(plaintext.len() as u16).to_be_bytes());
        let ct = Sm4Gcm::new_from_slice(cli_key)
            .unwrap()
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .unwrap();
        let mut app_body = explicit_nonce.to_vec();
        app_body.extend_from_slice(&ct);
        let mut app_rec = vec![
            0x17,
            0x01,
            0x01,
            ((app_body.len() >> 8) & 0xff) as u8,
            (app_body.len() & 0xff) as u8,
        ];
        app_rec.extend_from_slice(&app_body);

        let mk_pkt = |id: u64, dir: Direction, raw: Vec<u8>| DecodedPacket {
            id: PacketId(id),
            frame_no: id,
            timestamp_ns: id * 1_000_000,
            rel_ns: id * 1_000_000,
            delta_prev_ns: 1_000_000,
            link_type: wirefin_core::LinkType::Ethernet,
            wire_len: raw.len() as u32,
            direction: dir,
            pair_id: None,
            summary: "TLCP".to_string(),
            layers: vec![LayerNode {
                level: LayerLevel::L7,
                title: "TLCP 1.1".to_string(),
                byte_range: ByteRange {
                    start: 0,
                    end: raw.len(),
                },
                source: ByteSource::Frame,
                fields: Vec::new(),
            }]
            .into(),
            raw_bytes: Arc::from(raw),
            payload_preview: None,
            curl: None,
            capture_node: None,
        };

        let flow = FlowChain {
            iface: None,
            id: FlowId(1),
            key: FlowKey {
                proto: TransportProto::Tcp,
                client: Endpoint {
                    ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 10)),
                    port: 52000,
                },
                server: Endpoint {
                    ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                    port: 443,
                },
            },
            title: "bank.example".to_string(),
            service_name: "bank.example".to_string(),
            app_proto: AppProto::Tls,
            process: None,
            severity: Severity::Ok,
            flag_text: None,
            start_ns: 0,
            end_ns: 4_000_000,
            stages: vec![FlowStage {
                id: StageId(1),
                kind: StageKind::TlsHandshake,
                title: "TLCP".to_string(),
                start_ns: 0,
                end_ns: 4_000_000,
                break_event: None,
                packets: vec![
                    mk_pkt(1, Direction::Outbound, ch_rec),
                    mk_pkt(2, Direction::Inbound, sh_rec),
                    mk_pkt(3, Direction::Outbound, cke_rec),
                    mk_pkt(4, Direction::Outbound, app_rec),
                ],
            }],
            ai_summary: String::new(),
            traces: Vec::new(),
            capture_node: None,
        };

        let res = decrypt_flow_tlcp_with_sm2_keys(&flow, &[("*:443".to_string(), &sm2_key)])
            .expect("should decrypt TLCP flow using SM2 server private key");
        assert_eq!(res.cipher_name, "ECC_SM4_GCM_SM3");
        assert_eq!(res.decrypted_count, 1);
        assert_eq!(res.failed_count, 0);
        assert_eq!(
            res.by_packet.get(&PacketId(4)).map(Vec::as_slice),
            Some(plaintext.as_slice())
        );
    }
}
