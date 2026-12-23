//! Zero-dependency JSON persistence for `AiSettings`.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use crate::config::{
    AiSettings, ApiProtocol, CliAgentConfig, CliAgentKind, EndpointSpec, ProviderConfig,
    ProviderPreset,
};

/// Returns the default user config path (`$XDG_CONFIG_HOME/wirefin/ai_settings.json`
/// or `$HOME/.config/wirefin/ai_settings.json`).
pub fn default_settings_path() -> Option<PathBuf> {
    if let Ok(xdg) = env::var("XDG_CONFIG_HOME")
        && !xdg.trim().is_empty()
    {
        return Some(PathBuf::from(xdg).join("wirefin").join("ai_settings.json"));
    }
    env::var("HOME")
        .ok()
        .filter(|h| !h.trim().is_empty())
        .map(|h| {
            PathBuf::from(h)
                .join(".config")
                .join("wirefin")
                .join("ai_settings.json")
        })
}

/// Loads `AiSettings` from the given JSON file path.
pub fn load_settings(path: &Path) -> Result<AiSettings, String> {
    let text = fs::read_to_string(path).map_err(|e| e.to_string())?;
    from_json(&text)
}

/// Saves `AiSettings` atomically-ish to the given JSON file path (creates parent directories).
pub fn save_settings(path: &Path, settings: &AiSettings) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let json = to_json(settings);
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, json).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, path).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

/// Serializes `AiSettings` to pretty-printed JSON.
pub fn to_json(settings: &AiSettings) -> String {
    let mut out = String::from("{\n");
    out.push_str(&format!(
        "  \"redaction_enabled\": {},\n",
        if settings.redaction_enabled {
            "true"
        } else {
            "false"
        }
    ));
    out.push_str(&format!(
        "  \"selected_provider_id\": {},\n",
        opt_str_json(settings.selected_provider_id.as_deref())
    ));
    match settings.default_reply_model {
        Some((ref pid, ref model)) => {
            out.push_str(&format!(
                "  \"default_reply_model\": [{}, {}],\n",
                json_str(pid),
                json_str(model)
            ));
        }
        None => out.push_str("  \"default_reply_model\": null,\n"),
    }

    out.push_str("  \"providers\": [\n");
    for (i, p) in settings.providers.iter().enumerate() {
        let comma = if i + 1 < settings.providers.len() {
            ","
        } else {
            ""
        };
        out.push_str("    {\n");
        out.push_str(&format!("      \"id\": {},\n", json_str(&p.id)));
        out.push_str(&format!(
            "      \"display_name\": {},\n",
            json_str(&p.display_name)
        ));
        out.push_str(&format!(
            "      \"preset\": {},\n",
            json_str(preset_key(p.preset))
        ));
        out.push_str(&format!(
            "      \"protocol\": {},\n",
            json_str(protocol_key(p.protocol))
        ));
        out.push_str(&format!("      \"endpoint_tls\": {},\n", p.endpoint.tls));
        out.push_str(&format!(
            "      \"endpoint_host\": {},\n",
            json_str(&p.endpoint.host)
        ));
        match p.endpoint.port {
            Some(port) => out.push_str(&format!("      \"endpoint_port\": {port},\n")),
            None => out.push_str("      \"endpoint_port\": null,\n"),
        }
        out.push_str(&format!(
            "      \"endpoint_path\": {},\n",
            json_str(&p.endpoint.path)
        ));
        out.push_str(&format!(
            "      \"models_url\": {},\n",
            opt_str_json(p.models_url.as_deref())
        ));
        out.push_str(&format!(
            "      \"proxy_url\": {},\n",
            opt_str_json(p.proxy_url.as_deref())
        ));
        out.push_str(&format!(
            "      \"api_key\": {},\n",
            opt_str_json(p.api_key.as_deref())
        ));
        let headers_json = p
            .extra_headers
            .iter()
            .map(|(k, v)| format!("[{}, {}]", json_str(k), json_str(v)))
            .collect::<Vec<_>>()
            .join(", ");
        out.push_str(&format!("      \"extra_headers\": [{headers_json}],\n"));
        match p.timeout_secs {
            Some(secs) => out.push_str(&format!("      \"timeout_secs\": {secs},\n")),
            None => out.push_str("      \"timeout_secs\": null,\n"),
        }
        let models_json = p
            .models
            .iter()
            .map(|m| json_str(m))
            .collect::<Vec<_>>()
            .join(", ");
        out.push_str(&format!("      \"models\": [{models_json}],\n"));
        out.push_str(&format!(
            "      \"api_key_env\": {},\n",
            opt_str_json(p.api_key_env.as_deref())
        ));
        out.push_str(&format!("      \"enabled\": {}\n", p.enabled));
        out.push_str(&format!("    }}{comma}\n"));
    }
    out.push_str("  ],\n");

    out.push_str("  \"cli_agents\": [\n");
    for (i, a) in settings.cli_agents.iter().enumerate() {
        let comma = if i + 1 < settings.cli_agents.len() {
            ","
        } else {
            ""
        };
        let args_json = a
            .extra_args
            .iter()
            .map(|s| json_str(s))
            .collect::<Vec<_>>()
            .join(", ");
        out.push_str("    {\n");
        out.push_str(&format!("      \"id\": {},\n", json_str(&a.id)));
        out.push_str(&format!("      \"kind\": {},\n", json_str(cli_key(a.kind))));
        out.push_str(&format!(
            "      \"display_name\": {},\n",
            json_str(&a.display_name)
        ));
        out.push_str(&format!(
            "      \"executable\": {},\n",
            json_str(&a.executable)
        ));
        out.push_str(&format!("      \"extra_args\": [{args_json}],\n"));
        out.push_str(&format!(
            "      \"selected_model\": {},\n",
            opt_str_json(a.selected_model.as_deref())
        ));
        out.push_str(&format!("      \"enabled\": {}\n", a.enabled));
        out.push_str(&format!("    }}{comma}\n"));
    }
    out.push_str("  ]\n}\n");
    out
}

/// Deserializes `AiSettings` from JSON produced by [`to_json`].
pub fn from_json(input: &str) -> Result<AiSettings, String> {
    let mut parser = Parser::new(input);
    let root = parser.parse_value()?;
    parser.skip_ws();
    if !parser.is_eof() {
        return Err("trailing characters after JSON root".to_string());
    }
    let obj = root
        .as_object()
        .ok_or_else(|| "root JSON value must be an object".to_string())?;

    let redaction_enabled = get_bool(obj, "redaction_enabled").unwrap_or(true);
    let selected_provider_id = get_opt_str(obj, "selected_provider_id");
    let default_reply_model = match get_field(obj, "default_reply_model") {
        Some(Val::Arr(items)) if items.len() == 2 => match (items[0].as_str(), items[1].as_str()) {
            (Some(pid), Some(m)) => Some((pid.to_string(), m.to_string())),
            _ => None,
        },
        _ => None,
    };

    let mut providers = Vec::new();
    if let Some(Val::Arr(arr)) = get_field(obj, "providers") {
        for item in arr {
            let p = item
                .as_object()
                .ok_or_else(|| "provider entry must be an object".to_string())?;
            let id = get_str(p, "id").ok_or_else(|| "provider missing id".to_string())?;
            let preset = get_str(p, "preset")
                .as_deref()
                .map(parse_preset)
                .unwrap_or(ProviderPreset::Custom);
            let protocol = get_str(p, "protocol")
                .as_deref()
                .map(parse_protocol)
                .unwrap_or_else(|| preset.default_protocol());
            let display_name =
                get_str(p, "display_name").unwrap_or_else(|| preset.label().to_string());
            let endpoint_tls = get_bool(p, "endpoint_tls").unwrap_or(true);
            let endpoint_host =
                get_str(p, "endpoint_host").unwrap_or_else(|| preset.default_endpoint().host);
            let endpoint_port = match get_field(p, "endpoint_port") {
                Some(Val::Num(n)) if *n >= 0 && *n <= u16::MAX as i64 => Some(*n as u16),
                _ => None,
            };
            let endpoint_path =
                get_str(p, "endpoint_path").unwrap_or_else(|| protocol.default_path().to_string());
            let models_url = get_opt_str(p, "models_url");
            let proxy_url = get_opt_str(p, "proxy_url");
            let api_key = get_opt_str(p, "api_key");
            let extra_headers = match get_field(p, "extra_headers") {
                Some(Val::Arr(pairs)) => pairs
                    .iter()
                    .filter_map(|pair| match pair {
                        Val::Arr(items) if items.len() == 2 => {
                            Some((items[0].as_str()?.to_string(), items[1].as_str()?.to_string()))
                        }
                        _ => None,
                    })
                    .collect(),
                _ => Vec::new(),
            };
            let timeout_secs = match get_field(p, "timeout_secs") {
                Some(Val::Num(n)) if *n >= 1 && *n <= 3600 => Some(*n as u32),
                _ => None,
            };
            let models = get_str_vec(p, "models");
            let api_key_env = get_opt_str(p, "api_key_env");
            let enabled = get_bool(p, "enabled").unwrap_or(true);

            providers.push(ProviderConfig {
                id,
                display_name,
                preset,
                protocol,
                endpoint: EndpointSpec::new(
                    endpoint_tls,
                    endpoint_host,
                    endpoint_port,
                    endpoint_path,
                ),
                models_url,
                proxy_url,
                api_key,
                api_key_env,
                extra_headers,
                timeout_secs,
                models,
                enabled,
            });
        }
    }

    let mut cli_agents = Vec::new();
    if let Some(Val::Arr(arr)) = get_field(obj, "cli_agents") {
        for item in arr {
            let a = item
                .as_object()
                .ok_or_else(|| "cli_agent entry must be an object".to_string())?;
            let id = get_str(a, "id").ok_or_else(|| "cli_agent missing id".to_string())?;
            let kind = get_str(a, "kind")
                .as_deref()
                .map(parse_cli_kind)
                .unwrap_or(CliAgentKind::Custom);
            let display_name = get_str(a, "display_name").unwrap_or_else(|| id.clone());
            let executable = get_str(a, "executable").unwrap_or_default();
            let extra_args = get_str_vec(a, "extra_args");
            let selected_model = get_opt_str(a, "selected_model");
            let enabled = get_bool(a, "enabled").unwrap_or(true);

            cli_agents.push(CliAgentConfig {
                id,
                kind,
                display_name,
                executable,
                extra_args,
                selected_model,
                enabled,
            });
        }
    }

    Ok(AiSettings {
        providers,
        cli_agents,
        selected_provider_id,
        default_reply_model,
        model_search: String::new(),
        model_filter: String::new(),
        redaction_enabled,
    })
}

fn preset_key(p: ProviderPreset) -> &'static str {
    match p {
        ProviderPreset::OpenAi => "openai",
        ProviderPreset::Anthropic => "anthropic",
        ProviderPreset::GoogleGemini => "google_gemini",
        ProviderPreset::DeepSeek => "deepseek",
        ProviderPreset::Ollama => "ollama",
        ProviderPreset::Custom => "custom",
    }
}

fn parse_preset(s: &str) -> ProviderPreset {
    match s {
        "openai" => ProviderPreset::OpenAi,
        "anthropic" => ProviderPreset::Anthropic,
        "google_gemini" => ProviderPreset::GoogleGemini,
        "deepseek" => ProviderPreset::DeepSeek,
        "ollama" => ProviderPreset::Ollama,
        _ => ProviderPreset::Custom,
    }
}

fn protocol_key(p: ApiProtocol) -> &'static str {
    match p {
        ApiProtocol::OpenAiChatCompletions => "openai_chat_completions",
        ApiProtocol::OpenAiResponses => "openai_responses",
        ApiProtocol::AnthropicMessages => "anthropic_messages",
        ApiProtocol::GeminiGenerateContent => "gemini_generate_content",
    }
}

fn parse_protocol(s: &str) -> ApiProtocol {
    match s {
        "openai_responses" => ApiProtocol::OpenAiResponses,
        "anthropic_messages" => ApiProtocol::AnthropicMessages,
        "gemini_generate_content" => ApiProtocol::GeminiGenerateContent,
        _ => ApiProtocol::OpenAiChatCompletions,
    }
}

fn cli_key(k: CliAgentKind) -> &'static str {
    match k {
        CliAgentKind::ClaudeCode => "claude_code",
        CliAgentKind::Codex => "codex",
        CliAgentKind::GeminiCli => "gemini_cli",
        CliAgentKind::Custom => "custom",
    }
}

fn parse_cli_kind(s: &str) -> CliAgentKind {
    match s {
        "claude_code" => CliAgentKind::ClaudeCode,
        "codex" => CliAgentKind::Codex,
        "gemini_cli" => CliAgentKind::GeminiCli,
        _ => CliAgentKind::Custom,
    }
}

fn opt_str_json(opt: Option<&str>) -> String {
    match opt {
        Some(s) => json_str(s),
        None => "null".to_string(),
    }
}

fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[derive(Debug)]
enum Val {
    Null,
    Bool(bool),
    Num(i64),
    Str(String),
    Arr(Vec<Val>),
    Obj(Vec<(String, Val)>),
}

impl Val {
    fn as_str(&self) -> Option<&str> {
        match self {
            Val::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_object(&self) -> Option<&[(String, Val)]> {
        match self {
            Val::Obj(entries) => Some(entries.as_slice()),
            _ => None,
        }
    }
}

fn get_field<'a>(obj: &'a [(String, Val)], key: &str) -> Option<&'a Val> {
    obj.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn get_str(obj: &[(String, Val)], key: &str) -> Option<String> {
    get_field(obj, key)?.as_str().map(str::to_string)
}

fn get_opt_str(obj: &[(String, Val)], key: &str) -> Option<String> {
    match get_field(obj, key) {
        Some(Val::Str(s)) => Some(s.clone()),
        _ => None,
    }
}

fn get_bool(obj: &[(String, Val)], key: &str) -> Option<bool> {
    match get_field(obj, key) {
        Some(Val::Bool(b)) => Some(*b),
        _ => None,
    }
}

fn get_str_vec(obj: &[(String, Val)], key: &str) -> Vec<String> {
    match get_field(obj, key) {
        Some(Val::Arr(items)) => items
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect(),
        _ => Vec::new(),
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn expect(&mut self, ch: u8) -> Result<(), String> {
        if self.peek() == Some(ch) {
            self.pos += 1;
            Ok(())
        } else {
            Err(format!("expected '{}' at offset {}", ch as char, self.pos))
        }
    }

    fn parse_value(&mut self) -> Result<Val, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(),
            Some(b'[') => self.parse_array(),
            Some(b'"') => self.parse_string().map(Val::Str),
            Some(b't') => self.parse_literal(b"true", Val::Bool(true)),
            Some(b'f') => self.parse_literal(b"false", Val::Bool(false)),
            Some(b'n') => self.parse_literal(b"null", Val::Null),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            Some(b) => Err(format!(
                "unexpected byte '{}' at offset {}",
                b as char, self.pos
            )),
            None => Err("unexpected end of JSON".to_string()),
        }
    }

    fn parse_literal(&mut self, lit: &[u8], val: Val) -> Result<Val, String> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(format!("invalid literal at offset {}", self.pos))
        }
    }

    fn parse_number(&mut self) -> Result<Val, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        while let Some(b'0'..=b'9') = self.peek() {
            self.pos += 1;
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid utf8 in number".to_string())?;
        let n = s
            .parse::<i64>()
            .map_err(|e| format!("invalid integer '{s}': {e}"))?;
        Ok(Val::Num(n))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.expect(b'"')?;
        let mut out = String::new();
        while let Some(b) = self.peek() {
            self.pos += 1;
            if b == b'"' {
                return Ok(out);
            }
            if b == b'\\' {
                let esc = self
                    .peek()
                    .ok_or_else(|| "unterminated escape sequence".to_string())?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let hex = self
                            .bytes
                            .get(self.pos..self.pos + 4)
                            .ok_or_else(|| "truncated unicode escape".to_string())?;
                        let hex_str = std::str::from_utf8(hex)
                            .map_err(|_| "invalid unicode escape".to_string())?;
                        let code = u32::from_str_radix(hex_str, 16)
                            .map_err(|_| "invalid hex in unicode escape".to_string())?;
                        let ch = char::from_u32(code)
                            .ok_or_else(|| "invalid unicode scalar".to_string())?;
                        out.push(ch);
                        self.pos += 4;
                    }
                    other => return Err(format!("unknown escape '\\{}'", other as char)),
                }
            } else if b < 0x80 {
                out.push(b as char);
            } else {
                // Decode single UTF-8 sequence starting at self.pos - 1
                let len = match b {
                    0xC0..=0xDF => 2,
                    0xE0..=0xEF => 3,
                    0xF0..=0xF7 => 4,
                    _ => return Err("invalid utf8 leading byte".to_string()),
                };
                let slice = self
                    .bytes
                    .get(self.pos - 1..self.pos - 1 + len)
                    .ok_or_else(|| "truncated utf8 character".to_string())?;
                let ch_str =
                    std::str::from_utf8(slice).map_err(|_| "invalid utf8 sequence".to_string())?;
                out.push_str(ch_str);
                self.pos += len - 1;
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn parse_array(&mut self) -> Result<Val, String> {
        self.expect(b'[')?;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Val::Arr(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Val::Arr(items));
                }
                _ => return Err(format!("expected ',' or ']' at offset {}", self.pos)),
            }
        }
    }

    fn parse_object(&mut self) -> Result<Val, String> {
        self.expect(b'{')?;
        let mut entries = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Val::Obj(entries));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            self.expect(b':')?;
            let val = self.parse_value()?;
            entries.push((key, val));
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Val::Obj(entries));
                }
                _ => return Err(format!("expected ',' or '}}' at offset {}", self.pos)),
            }
        }
    }
}
