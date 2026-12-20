//! Pure-Rust TLS 1.3 AEAD record decryption (`TLS_AES_128_GCM_SHA256` & `TLS_AES_256_GCM_SHA384`)
//! using session traffic secrets imported from NSS `SSLKEYLOGFILE`.

use std::collections::HashMap;

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm, KeyInit, Nonce};
use hkdf::Hkdf;
use sha2::{Sha256, Sha384};
use wirefin_core::{DecodedPacket, Direction, FlowChain, LayerLevel, PacketId};

use crate::sslkeylog::{KeyLogLabel, SslKeyLog, find_flow_client_random};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tls13Cipher {
    Aes128GcmSha256,
    Aes256GcmSha384,
}

impl Tls13Cipher {
    pub fn from_iana_id(id: u16) -> Option<Self> {
        match id {
            0x1301 => Some(Self::Aes128GcmSha256),
            0x1302 => Some(Self::Aes256GcmSha384),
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
        }
    }

    pub fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 => 16,
            Self::Aes256GcmSha384 => 32,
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
    pub client_random: String,
    pub cipher_name: &'static str,
    pub decrypted_count: usize,
    pub failed_count: usize,
    pub by_packet: HashMap<PacketId, Vec<u8>>,
}

/// RFC 8446 §7.1 `HKDF-Expand-Label(Secret, Label, Context, Length)`
pub fn hkdf_expand_label(cipher: Tls13Cipher, secret: &[u8], label: &[u8], out_len: usize) -> Vec<u8> {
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
        Tls13Cipher::Aes128GcmSha256 => {
            let hk = Hkdf::<Sha256>::from_prk(secret).expect("valid HKDF-SHA256 secret len");
            hk.expand(&info, &mut okm).expect("valid HKDF expand length");
        }
        Tls13Cipher::Aes256GcmSha384 => {
            let hk = Hkdf::<Sha384>::from_prk(secret).expect("valid HKDF-SHA384 secret len");
            hk.expand(&info, &mut okm).expect("valid HKDF expand length");
        }
    }
    okm
}

pub fn derive_traffic_keys(cipher: Tls13Cipher, secret: &[u8]) -> Option<Tls13TrafficKeys> {
    let min_secret = match cipher {
        Tls13Cipher::Aes128GcmSha256 => 32,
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
        Tls13Cipher::Aes128GcmSha256 => {
            let cipher = Aes128Gcm::new_from_slice(&keys.key).ok()?;
            cipher.decrypt(nonce, payload).ok()?
        }
        Tls13Cipher::Aes256GcmSha384 => {
            let cipher = Aes256Gcm::new_from_slice(&keys.key).ok()?;
            cipher.decrypt(nonce, payload).ok()?
        }
    };
    // Strip trailing zero padding (RFC 8446 §5.4) and pop inner content type byte.
    while let Some(&0) = plain.last() {
        plain.pop();
    }
    let inner_type = plain.pop()?;
    Some((inner_type, plain))
}

/// Scans a packet's L7 TLS payload for a `ServerHello` handshake record and extracts its cipher suite ID.
fn extract_server_hello_cipher(tls_payload: &[u8]) -> Option<Tls13Cipher> {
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
            // ServerHello: msg_type(1) + len(3) + legacy_version(2) + random(32) + session_id_len(1)
            let sid_len = body[38] as usize;
            let cs_off = 39 + sid_len;
            if cs_off + 2 <= body.len() {
                let cs_id = u16::from_be_bytes([body[cs_off], body[cs_off + 1]]);
                if let Some(c) = Tls13Cipher::from_iana_id(cs_id) {
                    return Some(c);
                }
            }
        }
        off = end;
    }
    None
}

fn find_flow_cipher<'a>(packets: impl IntoIterator<Item = &'a DecodedPacket>) -> Option<Tls13Cipher> {
    for pkt in packets {
        let Some(l7) = pkt.layers.iter().find(|l| l.level == LayerLevel::L7) else {
            continue;
        };
        let range = l7.byte_range.start..l7.byte_range.end;
        if let Some(slice) = pkt.raw_bytes.get(range)
            && let Some(c) = extract_server_hello_cipher(slice)
        {
            return Some(c);
        }
    }
    None
}

/// Attempts to decrypt TLS 1.3 Application Data records across a `FlowChain` using `keylog`.
pub fn decrypt_flow_tls13(flow: &FlowChain, keylog: &SslKeyLog) -> Option<TlsDecryptResult> {
    let client_random = find_flow_client_random(flow.stages.iter().flat_map(|s| s.packets.iter()))?;
    let entries = keylog.by_client_random.get(&client_random)?;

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
    let cipher = find_flow_cipher(flow.stages.iter().flat_map(|s| s.packets.iter()))
        .or_else(|| Tls13Cipher::from_secret_len(sample_len))?;

    let client_keys = client_secret
        .as_deref()
        .and_then(|s| derive_traffic_keys(cipher, s));
    let server_keys = server_secret
        .as_deref()
        .and_then(|s| derive_traffic_keys(cipher, s));

    let mut client_seq: u64 = 0;
    let mut server_seq: u64 = 0;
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
            let (keys_opt, seq_ref) = match pkt.direction {
                Direction::Outbound => (client_keys.as_ref(), &mut client_seq),
                Direction::Inbound => (server_keys.as_ref(), &mut server_seq),
                _ => continue,
            };
            let Some(keys) = keys_opt else {
                continue;
            };

            let mut off = 0usize;
            while off + 5 <= slice.len() {
                let rec_type = slice[off];
                let rec_len = u16::from_be_bytes([slice[off + 3], slice[off + 4]]) as usize;
                let end = off + 5 + rec_len;
                if end > slice.len() {
                    break;
                }
                if rec_type == 0x17 {
                    let hdr: [u8; 5] = [
                        slice[off],
                        slice[off + 1],
                        slice[off + 2],
                        slice[off + 3],
                        slice[off + 4],
                    ];
                    let body = &slice[off + 5..end];
                    let cur_seq = *seq_ref;
                    *seq_ref += 1;
                    match decrypt_tls13_record(keys, cur_seq, &hdr, body) {
                        Some((0x17, plain)) if !plain.is_empty() => {
                            decrypted_count += 1;
                            by_packet.entry(pkt.id).or_default().extend_from_slice(&plain);
                        }
                        Some(_) => {}
                        None => {
                            failed_count += 1;
                        }
                    }
                }
                off = end;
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

    fn roundtrip_cipher(cipher: Tls13Cipher, secret: &[u8], plaintext: &[u8]) {
        let keys = derive_traffic_keys(cipher, secret).expect("derive keys");
        let seq = 3u64;
        let nonce_bytes = make_nonce(&keys.iv, seq);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let mut inner = plaintext.to_vec();
        inner.push(0x17); // inner content type: Application Data
        inner.extend_from_slice(&[0u8; 4]); // optional zero padding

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
                .encrypt(nonce, Payload { msg: &inner, aad: &header })
                .unwrap(),
            Tls13Cipher::Aes256GcmSha384 => Aes256Gcm::new_from_slice(&keys.key)
                .unwrap()
                .encrypt(nonce, Payload { msg: &inner, aad: &header })
                .unwrap(),
        };

        let (inner_type, decrypted) =
            decrypt_tls13_record(&keys, seq, &header, &ciphertext).expect("decrypt record");
        assert_eq!(inner_type, 0x17);
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn roundtrips_tls13_aes128_and_aes256_gcm() {
        let http = b"GET /health HTTP/1.1\r\nHost: example.com\r\n\r\n";
        roundtrip_cipher(Tls13Cipher::Aes128GcmSha256, &[0x42u8; 32], http);
        roundtrip_cipher(Tls13Cipher::Aes256GcmSha384, &[0x99u8; 48], http);
    }
}
