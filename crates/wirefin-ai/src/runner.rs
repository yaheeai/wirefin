//! Zero-dependency LLM HTTP request builders and external CLI agent command runners.

use std::io::Write;
use std::process::{Command, Stdio};

use crate::config::{ApiProtocol, CliAgentConfig, CliAgentKind, ProviderConfig};

/// Prepared HTTP request specification for a direct LLM API call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpChatRequest {
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body_json: String,
    pub proxy_url: Option<String>,
    pub timeout_secs: u32,
    pub missing_api_key_env: Option<String>,
}

/// Prepared subprocess invocation for an external CLI agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliInvocation {
    pub program: String,
    pub args: Vec<String>,
}

/// Builds a protocol-specific HTTP JSON request from a [`ProviderConfig`] and prompt pair.
///
/// Resolves credentials from `provider.api_key` (direct key or `$ENV_VAR`) with fallback to
/// `provider.api_key_env`, merges `extra_headers`, and carries `proxy_url` & `timeout_secs`.
pub fn build_http_request(
    provider: &ProviderConfig,
    model: &str,
    system_prompt: &str,
    user_prompt: &str,
) -> HttpChatRequest {
    let (resolved_key, missing_api_key_env) = provider.resolve_api_key();
    let url = provider.chat_url(model);
    let proxy_url = provider
        .proxy_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let timeout_secs = provider.effective_timeout_secs();
    let mut headers = vec![("Content-Type".to_string(), "application/json".to_string())];

    let body_json = match provider.protocol {
        ApiProtocol::OpenAiChatCompletions => {
            if let Some(ref key) = resolved_key {
                headers.push(("Authorization".to_string(), format!("Bearer {key}")));
            }
            format!(
                "{{\"model\":{},\"messages\":[{{\"role\":\"system\",\"content\":{}}},{{\"role\":\"user\",\"content\":{}}}]}}",
                json_escape(model),
                json_escape(system_prompt),
                json_escape(user_prompt),
            )
        }
        ApiProtocol::OpenAiResponses => {
            if let Some(ref key) = resolved_key {
                headers.push(("Authorization".to_string(), format!("Bearer {key}")));
            }
            format!(
                "{{\"model\":{},\"instructions\":{},\"input\":{}}}",
                json_escape(model),
                json_escape(system_prompt),
                json_escape(user_prompt),
            )
        }
        ApiProtocol::AnthropicMessages => {
            headers.push(("anthropic-version".to_string(), "2023-06-01".to_string()));
            if let Some(ref key) = resolved_key {
                headers.push(("x-api-key".to_string(), key.clone()));
            }
            format!(
                "{{\"model\":{},\"max_tokens\":1024,\"system\":{},\"messages\":[{{\"role\":\"user\",\"content\":{}}}]}}",
                json_escape(model),
                json_escape(system_prompt),
                json_escape(user_prompt),
            )
        }
        ApiProtocol::GeminiGenerateContent => {
            if let Some(ref key) = resolved_key {
                headers.push(("x-goog-api-key".to_string(), key.clone()));
            }
            format!(
                "{{\"systemInstruction\":{{\"parts\":[{{\"text\":{}}}]}},\"contents\":[{{\"role\":\"user\",\"parts\":[{{\"text\":{}}}]}}]}}",
                json_escape(system_prompt),
                json_escape(user_prompt),
            )
        }
    };

    for (k, v) in &provider.extra_headers {
        let key = k.trim();
        let val = v.trim();
        if !key.is_empty() && !val.is_empty() {
            headers.push((key.to_string(), val.to_string()));
        }
    }

    HttpChatRequest {
        url,
        headers,
        body_json,
        proxy_url,
        timeout_secs,
        missing_api_key_env,
    }
}

/// Builds a safe, shell-free subprocess invocation for a configured external CLI agent.
pub fn build_cli_command(agent: &CliAgentConfig, prompt: &str) -> CliInvocation {
    let mut args = agent.extra_args.clone();
    let explicit_model = agent
        .selected_model
        .as_deref()
        .map(str::trim)
        .filter(|m| !m.is_empty() && !m.eq_ignore_ascii_case("default"));

    match agent.kind {
        CliAgentKind::ClaudeCode => {
            if let Some(m) = explicit_model {
                args.push("--model".to_string());
                args.push(m.to_string());
            }
            args.push("-p".to_string());
            args.push(prompt.to_string());
        }
        CliAgentKind::Codex => {
            args.push("exec".to_string());
            if let Some(m) = explicit_model {
                args.push("--model".to_string());
                args.push(m.to_string());
            }
            args.push(prompt.to_string());
        }
        CliAgentKind::GeminiCli => {
            if let Some(m) = explicit_model {
                args.push("-m".to_string());
                args.push(m.to_string());
            }
            args.push("-p".to_string());
            args.push(prompt.to_string());
        }
        CliAgentKind::Custom => {
            args.push(prompt.to_string());
        }
    }

    CliInvocation {
        program: agent.executable.clone(),
        args,
    }
}

/// Executes an enabled external CLI agent without invoking a shell and returns trimmed stdout.
pub fn run_cli_agent(agent: &CliAgentConfig, prompt: &str) -> Result<String, String> {
    if !agent.enabled {
        return Err(format!("CLI Agent「{}」已禁用", agent.display_name));
    }
    if agent.executable.trim().is_empty() {
        return Err(format!(
            "CLI Agent「{}」未配置可执行文件路径",
            agent.display_name
        ));
    }
    let inv = build_cli_command(agent, prompt);
    let output = Command::new(&inv.program)
        .args(&inv.args)
        .output()
        .map_err(|e| format!("启动 `{}` 失败：{e}", inv.program))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let detail = stderr.trim();
        return Err(if detail.is_empty() {
            format!("`{}` 退出码异常：{:?}", inv.program, output.status.code())
        } else {
            format!("`{}` 执行失败：{detail}", inv.program)
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

/// Executes a prepared HTTP LLM request via system `curl`, passing headers and optional proxy
/// over stdin (`-K -`) so secret API keys and proxy credentials never appear in process arguments.
pub fn run_http_request(protocol: ApiProtocol, req: &HttpChatRequest) -> Result<String, String> {
    if let Some(ref env_var) = req.missing_api_key_env {
        return Err(format!("缺少 API 密钥（环境变量 {env_var} 未设置），请在设置中填写 API 密钥"));
    }
    let mut curl_cfg = String::new();
    for (k, v) in &req.headers {
        curl_cfg.push_str(&format!(
            "header = {}\n",
            curl_config_quote(&format!("{k}: {v}"))
        ));
    }
    if let Some(ref proxy) = req.proxy_url
        && !proxy.trim().is_empty()
    {
        curl_cfg.push_str(&format!("proxy = {}\n", curl_config_quote(proxy.trim())));
    }
    let timeout_str = req.timeout_secs.clamp(5, 600).to_string();
    let mut child = Command::new("curl")
        .args([
            "-sS",
            "--max-time",
            &timeout_str,
            "-X",
            "POST",
            "-K",
            "-",
            "--data-binary",
            &req.body_json,
            &req.url,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("启动 curl 失败：{e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(curl_cfg.as_bytes())
            .map_err(|e| format!("写入请求配置失败：{e}"))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|e| format!("等待 curl 响应失败：{e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("HTTP 请求失败：{}", stderr.trim()));
    }
    let body = String::from_utf8_lossy(&output.stdout);
    parse_http_response(protocol, &body)
}

fn curl_config_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' | '\r' => out.push(' '),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

/// Extracts the assistant reply text from a JSON response body across all 4 supported protocols.
pub fn parse_http_response(protocol: ApiProtocol, body_json: &str) -> Result<String, String> {
    let trimmed = body_json.trim();
    if trimmed.is_empty() {
        return Err("服务端返回空响应".to_string());
    }
    // Check explicit API error message first.
    if trimmed.contains("\"error\"")
        && let Some(msg) = extract_json_string_after_key(trimmed, "\"message\"")
        && !msg.is_empty()
    {
        return Err(format!("API 返回错误：{msg}"));
    }

    let extracted = match protocol {
        ApiProtocol::OpenAiChatCompletions => extract_json_string_after_key(trimmed, "\"content\""),
        ApiProtocol::OpenAiResponses => extract_json_string_after_key(trimmed, "\"output_text\"")
            .or_else(|| extract_json_string_after_key(trimmed, "\"text\"")),
        ApiProtocol::AnthropicMessages => extract_json_string_after_key(trimmed, "\"text\""),
        ApiProtocol::GeminiGenerateContent => extract_json_string_after_key(trimmed, "\"text\""),
    };

    extracted
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "未能从响应 JSON 中提取回复文本".to_string())
}

fn extract_json_string_after_key(json: &str, quoted_key: &str) -> Option<String> {
    let key_pos = json.find(quoted_key)?;
    let after_key = json.get(key_pos + quoted_key.len()..)?;
    let colon_pos = after_key.find(':')?;
    let rest = after_key.get(colon_pos + 1..)?.trim_start();
    let content = rest.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = content.chars();
    while let Some(ch) = chars.next() {
        if ch == '"' {
            return Some(out);
        }
        if ch == '\\' {
            match chars.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                '/' => out.push('/'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                'u' => {
                    let mut hex = String::with_capacity(4);
                    for _ in 0..4 {
                        hex.push(chars.next()?);
                    }
                    let code = u32::from_str_radix(&hex, 16).ok()?;
                    out.push(char::from_u32(code)?);
                }
                other => out.push(other),
            }
        } else {
            out.push(ch);
        }
    }
    None
}

fn json_escape(s: &str) -> String {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{EndpointSpec, ProviderPreset};

    #[test]
    fn builds_protocol_specific_requests() {
        let mut p =
            ProviderConfig::from_preset("oa", ProviderPreset::OpenAi, vec!["gpt-5".to_string()]);
        p.api_key_env = None;

        let chat = build_http_request(&p, "gpt-5", "sys", "hello \"wirefin\"");
        assert!(chat.missing_api_key_env.is_none());
        assert!(chat.url.ends_with("/v1/chat/completions"));
        assert!(chat.body_json.contains("\"messages\""));
        assert!(chat.body_json.contains("hello \\\"wirefin\\\""));

        p.set_protocol(ApiProtocol::OpenAiResponses);
        let resp = build_http_request(&p, "gpt-5", "sys", "ping");
        assert!(resp.url.ends_with("/v1/responses"));
        assert!(resp.body_json.contains("\"instructions\":\"sys\""));

        let mut ant = ProviderConfig::from_preset(
            "ant",
            ProviderPreset::Anthropic,
            vec!["claude-sonnet-4".to_string()],
        );
        ant.api_key_env = None;
        let msg = build_http_request(&ant, "claude-sonnet-4", "sys", "analyze");
        assert!(msg.headers.iter().any(|(k, _)| k == "anthropic-version"));
        assert!(msg.body_json.contains("\"max_tokens\":1024"));

        let mut gem = ProviderConfig::from_preset(
            "gem",
            ProviderPreset::GoogleGemini,
            vec!["gemini-2.5-pro".to_string()],
        );
        gem.api_key_env = None;
        let gem_req = build_http_request(&gem, "gemini-2.5-pro", "sys", "trace");
        assert!(
            gem_req
                .url
                .ends_with("/v1beta/models/gemini-2.5-pro:generateContent")
        );
        assert!(gem_req.body_json.contains("\"systemInstruction\""));
    }

    #[test]
    fn builds_cli_invocations_without_shell() {
        let claude = CliAgentConfig {
            id: "claude".to_string(),
            kind: CliAgentKind::ClaudeCode,
            display_name: "Claude Code".to_string(),
            executable: "claude".to_string(),
            extra_args: Vec::new(),
            selected_model: Some("default".to_string()),
            enabled: true,
        };
        let inv = build_cli_command(&claude, "explain RST");
        assert_eq!(inv.program, "claude");
        assert_eq!(inv.args, vec!["-p", "explain RST"]);

        let codex = CliAgentConfig {
            id: "codex".to_string(),
            kind: CliAgentKind::Codex,
            display_name: "Codex".to_string(),
            executable: "codex".to_string(),
            extra_args: Vec::new(),
            selected_model: Some("o4-mini".to_string()),
            enabled: true,
        };
        let cinv = build_cli_command(&codex, "compare flows");
        assert_eq!(
            cinv.args,
            vec!["exec", "--model", "o4-mini", "compare flows"]
        );
    }

    #[test]
    fn parses_responses_for_all_four_protocols() {
        let openai =
            r#"{"choices":[{"message":{"role":"assistant","content":"TCP RST\nCheck server"}}]}"#;
        assert_eq!(
            parse_http_response(ApiProtocol::OpenAiChatCompletions, openai).expect("openai ok"),
            "TCP RST\nCheck server"
        );

        let responses = r#"{"output_text":"Keep-Alive reset"}"#;
        assert_eq!(
            parse_http_response(ApiProtocol::OpenAiResponses, responses).expect("responses ok"),
            "Keep-Alive reset"
        );

        let anthropic = r#"{"content":[{"type":"text","text":"DNS timeout"}]}"#;
        assert_eq!(
            parse_http_response(ApiProtocol::AnthropicMessages, anthropic).expect("anthropic ok"),
            "DNS timeout"
        );

        let gemini = r#"{"candidates":[{"content":{"parts":[{"text":"TLS alert 40"}]}}]}"#;
        assert_eq!(
            parse_http_response(ApiProtocol::GeminiGenerateContent, gemini).expect("gemini ok"),
            "TLS alert 40"
        );

        let api_err = r#"{"error":{"message":"invalid api key"}}"#;
        let err = parse_http_response(ApiProtocol::OpenAiChatCompletions, api_err).unwrap_err();
        assert!(err.contains("invalid api key"));
    }

    #[test]
    fn resolves_base_urls_direct_key_proxy_and_extra_headers() {
        let mut p = ProviderConfig::from_preset(
            "ds",
            ProviderPreset::DeepSeek,
            vec!["deepseek-chat".to_string()],
        );
        p.endpoint = EndpointSpec::parse_endpoint("https://api.deepseek.com/v1").unwrap();
        p.protocol = ApiProtocol::OpenAiResponses;
        p.api_key = Some("sk-direct-secret".to_string());
        p.models_url = Some("https://proxy.corp.local/v1/models".to_string());
        p.proxy_url = Some("socks5://user:pass@127.0.0.1:1080".to_string());
        p.extra_headers = vec![("X-Title".to_string(), "Wirefin".to_string())];
        p.timeout_secs = Some(120);

        assert_eq!(p.display_base_url(), "https://api.deepseek.com/v1");
        assert_eq!(p.resolved_models_url(), "https://proxy.corp.local/v1/models");

        let req = build_http_request(&p, "deepseek-chat", "sys", "hi");
        assert_eq!(req.url, "https://api.deepseek.com/v1/responses");
        assert!(req.missing_api_key_env.is_none());
        assert_eq!(
            req.proxy_url.as_deref(),
            Some("socks5://user:pass@127.0.0.1:1080")
        );
        assert_eq!(req.timeout_secs, 120);
        assert!(req
            .headers
            .iter()
            .any(|(k, v)| k == "Authorization" && v == "Bearer sk-direct-secret"));
        assert!(req
            .headers
            .iter()
            .any(|(k, v)| k == "X-Title" && v == "Wirefin"));
    }
}
