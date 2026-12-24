//! Secret redaction applied before packet/header data is sent to cloud LLM providers.

const SENSITIVE_HEADERS: [&str; 5] = [
    "authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "proxy-authorization",
];

/// Masks sensitive HTTP headers, Bearer tokens, and JWT strings.
#[derive(Debug, Clone)]
pub struct SecretRedactor {
    pub enabled: bool,
}

impl Default for SecretRedactor {
    fn default() -> Self {
        Self { enabled: true }
    }
}

impl SecretRedactor {
    pub fn new(enabled: bool) -> Self {
        Self { enabled }
    }

    pub fn redact_header(&self, name: &str, value: &str) -> String {
        if !self.enabled {
            return value.to_string();
        }
        let lower = name
            .trim()
            .trim_matches(|c: char| matches!(c, '"' | '\''))
            .to_ascii_lowercase();
        if SENSITIVE_HEADERS.contains(&lower.as_str()) {
            return "[REDACTED]".to_string();
        }
        self.redact_text(value)
    }

    pub fn redact_text(&self, input: &str) -> String {
        if !self.enabled {
            return input.to_string();
        }
        let mut lines = Vec::new();
        for line in input.lines() {
            if let Some((k, v)) = line.split_once(':') {
                let raw_key = k.trim();
                let unquoted_key = raw_key.trim_matches(|c: char| matches!(c, '"' | '\''));
                let lower = unquoted_key.to_ascii_lowercase();
                if SENSITIVE_HEADERS.contains(&lower.as_str()) {
                    let is_json_pair = raw_key.starts_with('"')
                        && raw_key.ends_with('"')
                        && v.trim_start().starts_with('"');
                    if is_json_pair {
                        let trailing_comma = if v.trim_end().ends_with(',') { "," } else { "" };
                        lines.push(format!("{}: \"[REDACTED]\"{trailing_comma}", k.trim_end()));
                    } else {
                        lines.push(format!("{}: [REDACTED]", k.trim_end()));
                    }
                    continue;
                }
            }
            lines.push(redact_tokens_in_line(line));
        }
        lines.join("\n")
    }
}

fn redact_tokens_in_line(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut i = 0usize;
    let bytes = line.as_bytes();
    while i < bytes.len() {
        // Case-insensitive "Bearer <token>" even after quotes or JSON punctuation.
        if bytes[i..].len() >= 6
            && line[i..].is_char_boundary(6)
            && line[i..i + 6].eq_ignore_ascii_case("bearer")
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
        {
            let after_bearer = i + 6;
            let mut ws_end = after_bearer;
            while ws_end < bytes.len() && bytes[ws_end].is_ascii_whitespace() {
                ws_end += 1;
            }
            if ws_end > after_bearer && ws_end < bytes.len() {
                let mut tok_end = ws_end;
                while tok_end < bytes.len()
                    && !bytes[tok_end].is_ascii_whitespace()
                    && !matches!(bytes[tok_end], b'"' | b'\'' | b',' | b';' | b'}' | b']')
                {
                    tok_end += 1;
                }
                if tok_end > ws_end {
                    out.push_str(&line[i..ws_end]);
                    out.push_str("[REDACTED]");
                    i = tok_end;
                    continue;
                }
            }
        }

        // SDP SRTP inline keying material (`a=crypto:... inline:<base64key>`).
        if bytes[i..].len() >= 7
            && line[i..].is_char_boundary(7)
            && line[i..i + 7].eq_ignore_ascii_case("inline:")
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
        {
            let key_start = i + 7;
            let mut key_end = key_start;
            while key_end < bytes.len()
                && !bytes[key_end].is_ascii_whitespace()
                && !matches!(
                    bytes[key_end],
                    b'"' | b'\'' | b'|' | b';' | b',' | b'}' | b']'
                )
            {
                key_end += 1;
            }
            if key_end > key_start {
                out.push_str(&line[i..key_start]);
                out.push_str("[REDACTED]");
                i = key_end;
                continue;
            }
        }

        // SIP Digest auth response proof (`response="<hex>"`) if present outside redacted headers.
        if bytes[i..].len() >= 10
            && line[i..].is_char_boundary(10)
            && line[i..i + 10].eq_ignore_ascii_case("response=\"")
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
        {
            let val_start = i + 10;
            if let Some(rel_end) = line[val_start..].find('"')
                && rel_end >= 8
            {
                out.push_str(&line[i..val_start]);
                out.push_str("[REDACTED]\"");
                i = val_start + rel_end + 1;
                continue;
            }
        }

        // Inline JWT starting with `eyJ` anywhere (URL query, JSON string, key=value, etc.).
        if bytes[i..].starts_with(b"eyJ")
            && (i == 0 || !is_jwt_char(bytes[i - 1]))
            && let Some(jwt_end) = match_jwt_prefix(&line[i..])
        {
            out.push_str("[REDACTED_JWT]");
            i += jwt_end;
            continue;
        }

        let ch = line[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn is_jwt_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')
}

fn match_jwt_prefix(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut end = 0usize;
    while end < bytes.len() && is_jwt_char(bytes[end]) {
        end += 1;
    }
    let candidate = &s[..end];
    if looks_like_jwt(candidate) {
        Some(end)
    } else {
        None
    }
}

fn looks_like_jwt(token: &str) -> bool {
    let trimmed = token.trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';'));
    if !trimmed.starts_with("eyJ") {
        return false;
    }
    let parts: Vec<&str> = trimmed.split('.').collect();
    parts.len() == 3 && parts.iter().all(|p| p.len() >= 8)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_json_quoted_headers_bearer_and_inline_jwts() {
        let r = SecretRedactor::default();
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";

        // JSON-quoted Authorization and x-api-key headers
        let json_hdr = r#"  "Authorization": "Bearer super_secret_tok","#;
        let out_hdr = r.redact_text(json_hdr);
        assert!(!out_hdr.contains("super_secret_tok"));
        assert!(out_hdr.contains("[REDACTED]"));

        assert_eq!(r.redact_header("\"x-api-key\"", "sk-123456"), "[REDACTED]");

        // Quoted Bearer token inside JSON value
        let quoted_bearer = r#"{"auth":"Bearer my_quoted_secret"}"#;
        let out_qb = r.redact_text(quoted_bearer);
        assert!(!out_qb.contains("my_quoted_secret"));
        assert!(out_qb.contains("Bearer [REDACTED]"));

        // Inline JWT inside URL query and JSON string
        let url = format!("GET /api/me?token={jwt}&page=1 HTTP/1.1");
        let out_url = r.redact_text(&url);
        assert!(!out_url.contains("eyJhbGci"));
        assert!(out_url.contains("token=[REDACTED_JWT]&page=1"));

        let json_jwt = format!(r#"{{"token":"{jwt}"}}"#);
        let out_jj = r.redact_text(&json_jwt);
        assert!(!out_jj.contains("eyJhbGci"));
        assert!(out_jj.contains(r#"{"token":"[REDACTED_JWT]"}"#));

        // SIP Digest auth & SDP SRTP inline keying material
        let sip_auth = "Authorization: Digest username=\"1002\", realm=\"pbx.local\", nonce=\"abc123\", response=\"deadbeef0123456789abcdef01234567\"";
        let out_sip = r.redact_text(sip_auth);
        assert!(!out_sip.contains("deadbeef"));
        assert!(out_sip.contains("Authorization: [REDACTED]"));

        let sdp_crypto = "a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:WVNfX19zZW1jdGwgKCkgewkyMjA7fQp9CnVubGVz|2^20";
        let out_sdp = r.redact_text(sdp_crypto);
        assert!(!out_sdp.contains("WVNfX19"));
        assert!(out_sdp.contains("inline:[REDACTED]|2^20"));

        let inline_digest =
            "Digest username=\"alice\", response=\"0123456789abcdef0123456789abcdef\"";
        let out_digest = r.redact_text(inline_digest);
        assert!(!out_digest.contains("0123456789abcdef"));
        assert!(out_digest.contains("response=\"[REDACTED]\""));
    }
}
