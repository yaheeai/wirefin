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
        return Err("请输入 SSLKEYLOGFILE 文件路径".to_string());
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
        return Err("未在该文件中解析到有效的 TLS 密钥记录".to_string());
    }
    Ok(log)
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
}
