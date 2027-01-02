//! Zero-dependency JSON persistence for `AiSettings`.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use crate::config::{
    AiSettings, ApiProtocol, CliAgentConfig, CliAgentKind, DefaultAiTarget, EndpointSpec,
    ProviderConfig, ProviderPreset,
};
use crate::json::{JsonVal, parse_json};

/// Returns the default user config path:
/// - `$XDG_CONFIG_HOME/wirefin/ai_settings.json` when `XDG_CONFIG_HOME` is set
/// - Windows: `%APPDATA%\wirefin\ai_settings.json` or `%USERPROFILE%\.config\wirefin\ai_settings.json`
/// - Unix: `$HOME/.config/wirefin/ai_settings.json`
pub fn default_settings_path() -> Option<PathBuf> {
    default_settings_path_from(
        env::var("XDG_CONFIG_HOME").ok().as_deref(),
        env::var("HOME").ok().as_deref(),
        env::var("APPDATA").ok().as_deref(),
        env::var("USERPROFILE").ok().as_deref(),
        cfg!(target_os = "windows"),
    )
}

fn default_settings_path_from(
    xdg: Option<&str>,
    home: Option<&str>,
    appdata: Option<&str>,
    userprofile: Option<&str>,
    is_windows: bool,
) -> Option<PathBuf> {
    if let Some(x) = xdg.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(x).join("wirefin").join("ai_settings.json"));
    }
    if is_windows {
        if let Some(ad) = appdata.map(str::trim).filter(|s| !s.is_empty()) {
            return Some(PathBuf::from(ad).join("wirefin").join("ai_settings.json"));
        }
        if let Some(up) = userprofile.map(str::trim).filter(|s| !s.is_empty()) {
            return Some(
                PathBuf::from(up)
                    .join(".config")
                    .join("wirefin")
                    .join("ai_settings.json"),
            );
        }
    }
    home.map(str::trim).filter(|s| !s.is_empty()).map(|h| {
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
    write_private_file(path, to_json(settings).as_bytes(), true)
}

/// Atomically publish a private file. A new vault key must never replace an existing key.
pub fn write_private_file(path: &Path, bytes: &[u8], replace: bool) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut tmp = tempfile::NamedTempFile::new_in(parent).map_err(|e| e.to_string())?;
    std::io::Write::write_all(&mut tmp, bytes).map_err(|e| e.to_string())?;
    tmp.as_file().sync_all().map_err(|e| e.to_string())?;
    if replace {
        tmp.persist(path).map_err(|e| e.to_string())?;
    } else {
        tmp.persist_noclobber(path).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Serializes `AiSettings` to pretty-printed JSON.
pub fn to_json(settings: &AiSettings) -> String {
    let mut out = String::from("{\n");
    out.push_str(&format!(
        "  \"strict_privacy\": {},\n",
        settings.strict_privacy
    ));
    out.push_str(&format!(
        "  \"schema_version\": {},\n",
        settings
            .schema_version
            .max(AiSettings::CURRENT_SCHEMA_VERSION)
    ));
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
    match settings.default_target {
        Some(DefaultAiTarget::Api {
            ref provider_id,
            ref model,
        }) => {
            out.push_str(&format!(
                "  \"default_target\": {{\"kind\": \"api\", \"provider_id\": {}, \"model\": {}}},\n",
                json_str(provider_id),
                json_str(model)
            ));
        }
        Some(DefaultAiTarget::Cli { ref agent_id }) => {
            out.push_str(&format!(
                "  \"default_target\": {{\"kind\": \"cli\", \"agent_id\": {}}},\n",
                json_str(agent_id)
            ));
        }
        None => out.push_str("  \"default_target\": null,\n"),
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
        out.push_str(&format!("      \"verified\": {},\n", p.verified));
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
    let root = parse_json(input)?;
    let obj = root
        .as_object()
        .ok_or_else(|| "root JSON value must be an object".to_string())?;

    let schema_version = get_field(obj, "schema_version")
        .and_then(JsonVal::as_i64)
        .filter(|v| *v >= 1 && *v <= u32::MAX as i64)
        .map(|v| v as u32)
        .unwrap_or(1);
    let strict_privacy = get_bool(obj, "strict_privacy").unwrap_or(false);
    let redaction_enabled = strict_privacy || get_bool(obj, "redaction_enabled").unwrap_or(true);
    let selected_provider_id = get_opt_str(obj, "selected_provider_id");
    let default_target = match get_field(obj, "default_target").and_then(JsonVal::as_object) {
        Some(t_obj) => match get_str(t_obj, "kind").as_deref() {
            Some("api") => match (get_str(t_obj, "provider_id"), get_str(t_obj, "model")) {
                (Some(provider_id), Some(model)) => {
                    Some(DefaultAiTarget::Api { provider_id, model })
                }
                _ => None,
            },
            Some("cli") => {
                get_str(t_obj, "agent_id").map(|agent_id| DefaultAiTarget::Cli { agent_id })
            }
            _ => None,
        },
        None => match get_field(obj, "default_reply_model") {
            Some(JsonVal::Arr(items)) if items.len() == 2 => {
                match (items[0].as_str(), items[1].as_str()) {
                    (Some(pid), Some(m)) => Some(DefaultAiTarget::Api {
                        provider_id: pid.to_string(),
                        model: m.to_string(),
                    }),
                    _ => None,
                }
            }
            _ => None,
        },
    };

    let mut providers = Vec::new();
    if let Some(JsonVal::Arr(arr)) = get_field(obj, "providers") {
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
            let endpoint_port = get_field(p, "endpoint_port")
                .and_then(JsonVal::as_i64)
                .filter(|n| *n >= 0 && *n <= u16::MAX as i64)
                .map(|n| n as u16);
            let endpoint_path =
                get_str(p, "endpoint_path").unwrap_or_else(|| protocol.default_path().to_string());
            let models_url = get_opt_str(p, "models_url");
            let proxy_url = get_opt_str(p, "proxy_url");
            let api_key = get_opt_str(p, "api_key");
            let extra_headers = match get_field(p, "extra_headers") {
                Some(JsonVal::Arr(pairs)) => pairs
                    .iter()
                    .filter_map(|pair| match pair {
                        JsonVal::Arr(items) if items.len() == 2 => Some((
                            items[0].as_str()?.to_string(),
                            items[1].as_str()?.to_string(),
                        )),
                        _ => None,
                    })
                    .collect(),
                _ => Vec::new(),
            };
            let timeout_secs = get_field(p, "timeout_secs")
                .and_then(JsonVal::as_i64)
                .filter(|n| (1..=3600).contains(n))
                .map(|n| n as u32);
            let models = get_str_vec(p, "models");
            let api_key_env = get_opt_str(p, "api_key_env");
            // Legacy files without `verified` treat providers with already-populated models as verified.
            let verified = get_bool(p, "verified").unwrap_or(!models.is_empty());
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
                verified,
                enabled,
            });
        }
    }

    let mut cli_agents = Vec::new();
    if let Some(JsonVal::Arr(arr)) = get_field(obj, "cli_agents") {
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
        schema_version,
        providers,
        cli_agents,
        selected_provider_id,
        default_target,
        model_search: String::new(),
        model_filter: String::new(),
        strict_privacy,
        redaction_enabled,
    })
}

fn preset_key(p: ProviderPreset) -> &'static str {
    match p {
        ProviderPreset::OpenAi => "openai",
        ProviderPreset::Anthropic => "anthropic",
        ProviderPreset::GoogleGemini => "google_gemini",
        ProviderPreset::DeepSeek => "deepseek",
        ProviderPreset::OpenRouter => "openrouter",
        ProviderPreset::SiliconFlow => "siliconflow",
        ProviderPreset::QwenDashScope => "qwen_dashscope",
        ProviderPreset::ZhipuGlm => "zhipu_glm",
        ProviderPreset::Moonshot => "moonshot",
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
        "openrouter" => ProviderPreset::OpenRouter,
        "siliconflow" => ProviderPreset::SiliconFlow,
        "qwen_dashscope" => ProviderPreset::QwenDashScope,
        "zhipu_glm" => ProviderPreset::ZhipuGlm,
        "moonshot" => ProviderPreset::Moonshot,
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
        CliAgentKind::Antigravity => "antigravity",
        CliAgentKind::ClaudeCode => "claude_code",
        CliAgentKind::Codex => "codex",
        CliAgentKind::GeminiCli => "gemini_cli",
        CliAgentKind::Custom => "custom",
    }
}

fn parse_cli_kind(s: &str) -> CliAgentKind {
    match s {
        "antigravity" => CliAgentKind::Antigravity,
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

fn get_field<'a>(obj: &'a [(String, JsonVal)], key: &str) -> Option<&'a JsonVal> {
    obj.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn get_str(obj: &[(String, JsonVal)], key: &str) -> Option<String> {
    get_field(obj, key)?.as_str().map(str::to_string)
}

fn get_opt_str(obj: &[(String, JsonVal)], key: &str) -> Option<String> {
    match get_field(obj, key) {
        Some(JsonVal::Str(s)) => Some(s.clone()),
        _ => None,
    }
}

fn get_bool(obj: &[(String, JsonVal)], key: &str) -> Option<bool> {
    get_field(obj, key).and_then(JsonVal::as_bool)
}

fn get_str_vec(obj: &[(String, JsonVal)], key: &str) -> Vec<String> {
    match get_field(obj, key) {
        Some(JsonVal::Arr(items)) => items
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect(),
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_windows_and_unix_settings_paths() {
        let win_appdata = default_settings_path_from(
            None,
            None,
            Some(r"C:\Users\alice\AppData\Roaming"),
            Some(r"C:\Users\alice"),
            true,
        )
        .unwrap();
        assert_eq!(
            win_appdata,
            PathBuf::from(r"C:\Users\alice\AppData\Roaming")
                .join("wirefin")
                .join("ai_settings.json")
        );

        let win_profile =
            default_settings_path_from(None, None, None, Some(r"C:\Users\alice"), true).unwrap();
        assert_eq!(
            win_profile,
            PathBuf::from(r"C:\Users\alice")
                .join(".config")
                .join("wirefin")
                .join("ai_settings.json")
        );

        let xdg = default_settings_path_from(
            Some("/tmp/xdg"),
            Some("/home/alice"),
            Some(r"C:\AppData"),
            None,
            true,
        )
        .unwrap();
        assert_eq!(
            xdg,
            PathBuf::from("/tmp/xdg")
                .join("wirefin")
                .join("ai_settings.json")
        );

        let unix =
            default_settings_path_from(None, Some("/home/alice"), None, None, false).unwrap();
        assert_eq!(
            unix,
            PathBuf::from("/home/alice")
                .join(".config")
                .join("wirefin")
                .join("ai_settings.json")
        );
    }
}
#[test]
fn strict_privacy_is_opt_in_and_persisted_privately() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("settings.json");
    let mut settings = from_json("{}").unwrap();
    assert!(!settings.strict_privacy);
    settings.strict_privacy = true;
    save_settings(&p, &settings).unwrap();
    assert!(load_settings(&p).unwrap().strict_privacy);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(p).unwrap().permissions().mode() & 0o777, 0o600);
    }
}
