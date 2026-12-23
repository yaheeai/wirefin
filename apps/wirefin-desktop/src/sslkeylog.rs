//! Zero-dependency NSS `SSLKEYLOGFILE` parser and session-secret index for TLS decryption.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyLogLabel {
    ClientRandom,
    ClientHandshakeTrafficSecret,
    ServerHandshakeTrafficSecret,
    ClientTrafficSecret0,
    ServerTrafficSecret0,
    ExporterSecret,
    Other,
}

impl KeyLogLabel {
    fn parse(s: &str) -> Self {
        match s {
            "CLIENT_RANDOM" => Self::ClientRandom,
            "CLIENT_HANDSHAKE_TRAFFIC_SECRET" => Self::ClientHandshakeTrafficSecret,
            "SERVER_HANDSHAKE_TRAFFIC_SECRET" => Self::ServerHandshakeTrafficSecret,
            "CLIENT_TRAFFIC_SECRET_0" => Self::ClientTrafficSecret0,
            "SERVER_TRAFFIC_SECRET_0" => Self::ServerTrafficSecret0,
            "EXPORTER_SECRET" => Self::ExporterSecret,
            _ => Self::Other,
        }
    }

    pub fn is_tls12(self) -> bool {
        matches!(self, Self::ClientRandom)
    }

    pub fn is_tls13(self) -> bool {
        matches!(
            self,
            Self::ClientHandshakeTrafficSecret
                | Self::ServerHandshakeTrafficSecret
                | Self::ClientTrafficSecret0
                | Self::ServerTrafficSecret0
                | Self::ExporterSecret
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyLogEntry {
    pub label: KeyLogLabel,
    pub label_raw: String,
    pub client_random: String,
    pub secret_hex: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SslKeyLog {
    pub path: String,
    pub entry_count: usize,
    pub tls12_count: usize,
    pub tls13_count: usize,
    pub by_client_random: BTreeMap<String, Vec<KeyLogEntry>>,
}

impl SslKeyLog {
    pub fn unique_sessions(&self) -> usize {
        self.by_client_random.len()
    }

    /// Merges entries from another `SslKeyLog` into `self` (used for combining multiple PCAPNG DSB blocks).
    pub fn merge_from(&mut self, other: &SslKeyLog) {
        self.entry_count += other.entry_count;
        self.tls12_count += other.tls12_count;
        self.tls13_count += other.tls13_count;
        for (cr, entries) in &other.by_client_random {
            self.by_client_random
                .entry(cr.clone())
                .or_default()
                .extend(entries.iter().cloned());
        }
    }
}

fn is_hex(s: &str) -> bool {
    !s.is_empty() && s.len() % 2 == 0 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn parse_sslkeylog_text(text: &str, source_path: &str) -> SslKeyLog {
    let mut log = SslKeyLog {
        path: source_path.to_string(),
        ..Default::default()
    };

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let (Some(label_raw), Some(client_random), Some(secret_hex)) =
            (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if !is_hex(client_random) || !is_hex(secret_hex) {
            continue;
        }
        let label = KeyLogLabel::parse(label_raw);
        let cr_lower = client_random.to_ascii_lowercase();
        let secret_lower = secret_hex.to_ascii_lowercase();
        if label.is_tls12() {
            log.tls12_count += 1;
        } else if label.is_tls13() {
            log.tls13_count += 1;
        }
        log.entry_count += 1;
        log.by_client_random
            .entry(cr_lower.clone())
            .or_default()
            .push(KeyLogEntry {
                label,
                label_raw: label_raw.to_string(),
                client_random: cr_lower,
                secret_hex: secret_lower,
            });
    }

    log
}

pub fn load_sslkeylog(path: &str) -> Result<SslKeyLog, String> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err(crate::i18n::tr("请输入 SSLKEYLOGFILE 文件路径").to_string());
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
    let content = fs::read_to_string(p).map_err(|e| format!("读取失败：{e}"))?;
    let log = parse_sslkeylog_text(&content, &expanded);
    if log.entry_count == 0 {
        return Err(crate::i18n::tr("未在该文件中解析到有效的 TLS 密钥记录").to_string());
    }
    Ok(log)
}

/// Extracts the 32-byte `ClientHello.random` (lowercase 64-hex string) from a TLS record slice.
pub fn extract_client_random_hex(tls_payload: &[u8]) -> Option<String> {
    // TLS record header: type(1) + version(2) + length(2)
    // Handshake header: msg_type(1) + len(3)
    // ClientHello: legacy_version(2) + random(32)
    if tls_payload.len() < 5 + 4 + 2 + 32 {
        return None;
    }
    if tls_payload[0] != 0x16 {
        return None;
    }
    let rec_len = u16::from_be_bytes([tls_payload[3], tls_payload[4]]) as usize;
    let body = tls_payload.get(5..5 + rec_len.min(tls_payload.len() - 5))?;
    if body.len() < 4 + 2 + 32 || body[0] != 0x01 {
        return None;
    }
    let random = &body[6..38];
    let mut out = String::with_capacity(64);
    for b in random {
        out.push_str(&format!("{b:02x}"));
    }
    Some(out)
}

/// Scans a list of `(l7_byte_range, raw_bytes)` tuples from a flow and returns the first
/// matched `ClientHello.random` found.
pub fn find_flow_client_random<'a>(
    packets: impl IntoIterator<Item = &'a wirefin_core::DecodedPacket>,
) -> Option<String> {
    for pkt in packets {
        let Some(l7) = pkt
            .layers
            .iter()
            .find(|l| l.level == wirefin_core::LayerLevel::L7)
        else {
            continue;
        };
        let range = l7.byte_range.start..l7.byte_range.end;
        if let Some(slice) = pkt.raw_bytes.get(range)
            && let Some(cr) = extract_client_random_hex(slice)
        {
            return Some(cr);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tls12_and_tls13_lines() {
        let sample = r#"
# NSS key log comment
CLIENT_RANDOM aabbccdd 11223344
CLIENT_TRAFFIC_SECRET_0 aabbccdd 55667788
SERVER_TRAFFIC_SECRET_0 00112233 99aabbcc
INVALID LINE
"#;
        let log = parse_sslkeylog_text(sample, "/tmp/ssl.log");
        assert_eq!(log.entry_count, 3);
        assert_eq!(log.tls12_count, 1);
        assert_eq!(log.tls13_count, 2);
        assert_eq!(log.unique_sessions(), 2);
    }

    #[test]
    fn extracts_client_random_from_tls_client_hello() {
        let mut raw = vec![0x16, 0x03, 0x01, 0x00, 0x26]; // TLS record header (38 bytes)
        raw.extend_from_slice(&[0x01, 0x00, 0x00, 0x22]); // Handshake ClientHello (34 bytes)
        raw.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
        raw.extend((0u8..32).map(|i| i));
        let cr = extract_client_random_hex(&raw).expect("should extract client_random");
        assert_eq!(cr.len(), 64);
        assert!(cr.starts_with("000102030405"));
    }
}
