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
        let lower = name.trim().to_ascii_lowercase();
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
            if let Some((k, _)) = line.split_once(':') {
                let lower = k.trim().to_ascii_lowercase();
                if SENSITIVE_HEADERS.contains(&lower.as_str()) {
                    lines.push(format!("{}: [REDACTED]", k.trim_end()));
                    continue;
                }
            }
            lines.push(redact_tokens_in_line(line));
        }
        lines.join("\n")
    }
}

fn redact_tokens_in_line(line: &str) -> String {
    let mut out = Vec::new();
    let mut iter = line.split_whitespace().peekable();
    while let Some(word) = iter.next() {
        if word.eq_ignore_ascii_case("bearer") {
            out.push(word.to_string());
            if iter.peek().is_some() {
                let _ = iter.next();
                out.push("[REDACTED]".to_string());
            }
            continue;
        }
        if looks_like_jwt(word) {
            out.push("[REDACTED_JWT]".to_string());
            continue;
        }
        out.push(word.to_string());
    }
    out.join(" ")
}

fn looks_like_jwt(token: &str) -> bool {
    let trimmed = token.trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';'));
    if !trimmed.starts_with("eyJ") {
        return false;
    }
    let parts: Vec<&str> = trimmed.split('.').collect();
    parts.len() == 3 && parts.iter().all(|p| p.len() >= 8)
}
