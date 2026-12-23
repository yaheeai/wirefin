//! Zero-dependency LLM HTTP request builders and external CLI agent command runners.

use std::env;
use std::io::Write;
use std::process::{Command, Stdio};

use crate::cli_detect::cli_search_dirs;
use crate::config::{ApiProtocol, CliAgentConfig, CliAgentKind, ProviderConfig};
use crate::json::{JsonVal, parse_json};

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
        CliAgentKind::Antigravity => {
            if let Some(m) = explicit_model {
                args.push("--model".to_string());
                args.push(m.to_string());
            }
            args.push("--disable-slash-commands".to_string());
            args.push("-p".to_string());
            args.push(prompt.to_string());
        }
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
    let mut cmd = Command::new(&inv.program);
    cmd.args(&inv.args);
    if let Ok(joined_path) = env::join_paths(cli_search_dirs()) {
        cmd.env("PATH", joined_path);
    }
    let output = cmd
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
            "-w",
            "\n%{http_code}",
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
    let raw_out = String::from_utf8_lossy(&output.stdout);
    let (body, status_code) = split_curl_body_and_status(&raw_out);
    parse_http_response_with_status(protocol, status_code, body)
}

fn split_curl_body_and_status(raw: &str) -> (&str, Option<u16>) {
    let trimmed = raw.trim_end_matches(['\r', '\n']);
    if let Some((body, code_str)) = trimmed.rsplit_once('\n')
        && let Ok(code) = code_str.trim().parse::<u16>()
        && (100..=599).contains(&code)
    {
        return (body, Some(code));
    }
    if let Ok(code) = trimmed.trim().parse::<u16>()
        && (100..=599).contains(&code)
    {
        return ("", Some(code));
    }
    (raw, None)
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
    parse_http_response_with_status(protocol, None, body_json)
}

/// Parses an HTTP response body together with an optional HTTP status code using a real JSON AST.
///
/// Properly ignores `"error": null` fields (standard in OpenAI Responses API 200 OK payloads),
/// extracts structured text across Chat Completions / Responses / Anthropic / Gemini formats,
/// and surfaces actionable diagnostics when an endpoint returns an HTTP error.
pub fn parse_http_response_with_status(
    protocol: ApiProtocol,
    status_code: Option<u16>,
    body_json: &str,
) -> Result<String, String> {
    let trimmed = body_json.trim();
    let is_http_err = status_code.is_some_and(|c| c >= 400);

    if trimmed.is_empty() {
        if let Some(code) = status_code
            && code >= 400
        {
            return Err(format_http_error(protocol, code, None));
        }
        return Err("服务端返回空响应".to_string());
    }

    let root = match parse_json(trimmed) {
        Ok(v) => v,
        Err(_) => {
            if let Some(code) = status_code
                && code >= 400
            {
                return Err(format_http_error(
                    protocol,
                    code,
                    Some(&truncate_snippet(trimmed, 240)),
                ));
            }
            return Err(format!(
                "服务端未返回有效 JSON：{}",
                truncate_snippet(trimmed, 200)
            ));
        }
    };

    // 1. Check real non-null top-level `error` field (never misclassify `"error": null`).
    if let Some(err_msg) = extract_api_error(&root) {
        return Err(match status_code {
            Some(code) if code >= 400 => format_http_error(protocol, code, Some(&err_msg)),
            _ => format!("API 返回错误：{err_msg}"),
        });
    }

    // 2. Check OpenAI Responses explicit failed status.
    if root.get("status").and_then(JsonVal::as_str) == Some("failed") {
        let reason = root
            .get("incomplete_details")
            .and_then(|d| d.get("reason"))
            .and_then(JsonVal::as_str)
            .unwrap_or("status=failed");
        return Err(format!("API 返回错误：{reason}"));
    }

    // 3. Non-2xx HTTP status without a structured `error` field.
    if is_http_err {
        let code = status_code.unwrap_or(500);
        let detail = root
            .get("message")
            .or_else(|| root.get("detail"))
            .or_else(|| root.get("msg"))
            .and_then(JsonVal::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| truncate_snippet(trimmed, 240));
        return Err(format_http_error(protocol, code, Some(&detail)));
    }

    // 4. Protocol-specific structured reply extraction.
    let extracted = match protocol {
        ApiProtocol::OpenAiChatCompletions => extract_openai_chat_text(&root),
        ApiProtocol::OpenAiResponses => {
            extract_openai_responses_text(&root).or_else(|| extract_openai_chat_text(&root))
        }
        ApiProtocol::AnthropicMessages => extract_anthropic_text(&root),
        ApiProtocol::GeminiGenerateContent => extract_gemini_text(&root),
    };

    extracted
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            format!(
                "未能从响应 JSON 中提取回复文本：{}",
                truncate_snippet(trimmed, 200)
            )
        })
}

fn format_http_error(protocol: ApiProtocol, code: u16, detail: Option<&str>) -> String {
    let hint = if protocol == ApiProtocol::OpenAiResponses && matches!(code, 400 | 404 | 405 | 422)
    {
        "（提示：当前请求格式为 Responses，若该服务商仅支持 Chat Completions，请在服务商配置中切换请求格式）"
    } else {
        ""
    };
    match detail.map(str::trim).filter(|s| !s.is_empty()) {
        Some(msg) => format!("HTTP {code}：{msg}{hint}"),
        None => format!("HTTP {code} 请求失败{hint}"),
    }
}

fn extract_api_error(root: &JsonVal) -> Option<String> {
    let err = root.get("error")?;
    if err.is_null() || err.as_bool() == Some(false) {
        return None;
    }
    if let Some(s) = err.as_str() {
        let t = s.trim();
        if !t.is_empty() {
            return Some(t.to_string());
        }
    }
    if err.as_object().is_some() {
        let msg = err
            .get("message")
            .or_else(|| err.get("msg"))
            .or_else(|| err.get("detail"))
            .and_then(JsonVal::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let code_or_type = err
            .get("code")
            .or_else(|| err.get("type"))
            .and_then(JsonVal::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        return match (msg, code_or_type) {
            (Some(m), Some(c)) if !m.contains(c) => Some(format!("{m} ({c})")),
            (Some(m), _) => Some(m.to_string()),
            (None, Some(c)) => Some(c.to_string()),
            (None, None) => Some("未知 API 错误".to_string()),
        };
    }
    None
}

fn extract_openai_chat_text(root: &JsonVal) -> Option<String> {
    let choice = root.get("choices")?.as_array()?.first()?;
    let msg = choice.get("message").or_else(|| choice.get("delta"))?;

    if let Some(content) = msg.get("content") {
        if let Some(s) = content.as_str()
            && !s.trim().is_empty()
        {
            return Some(s.to_string());
        }
        if let Some(parts) = content.as_array() {
            let joined = join_text_parts(parts, &["text", "output_text"]);
            if !joined.is_empty() {
                return Some(joined);
            }
        }
    }
    // Fallback for reasoning models when final `content` is empty/null.
    if let Some(reasoning) = msg.get("reasoning_content").and_then(JsonVal::as_str)
        && !reasoning.trim().is_empty()
    {
        return Some(reasoning.to_string());
    }
    // Legacy completions shape (`choices[0].text`)
    choice
        .get("text")
        .and_then(JsonVal::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string)
}

fn extract_openai_responses_text(root: &JsonVal) -> Option<String> {
    if let Some(top) = root.get("output_text").and_then(JsonVal::as_str)
        && !top.trim().is_empty()
    {
        return Some(top.to_string());
    }
    let output = root.get("output")?.as_array()?;
    let mut texts: Vec<String> = Vec::new();
    let mut refusals: Vec<String> = Vec::new();

    for item in output {
        let item_type = item.get("type").and_then(JsonVal::as_str).unwrap_or("");
        if item_type == "reasoning" {
            continue;
        }
        if let Some(content) = item.get("content") {
            if let Some(s) = content.as_str()
                && !s.trim().is_empty()
            {
                texts.push(s.to_string());
            } else if let Some(parts) = content.as_array() {
                for part in parts {
                    let ptype = part.get("type").and_then(JsonVal::as_str).unwrap_or("");
                    if matches!(ptype, "output_text" | "text" | "")
                        && let Some(t) = part.get("text").and_then(JsonVal::as_str)
                        && !t.trim().is_empty()
                    {
                        texts.push(t.to_string());
                    } else if ptype == "refusal"
                        && let Some(r) = part.get("refusal").and_then(JsonVal::as_str)
                        && !r.trim().is_empty()
                    {
                        refusals.push(r.to_string());
                    }
                }
            }
        } else if let Some(t) = item.get("text").and_then(JsonVal::as_str)
            && !t.trim().is_empty()
        {
            texts.push(t.to_string());
        }
    }

    if !texts.is_empty() {
        return Some(texts.join("\n"));
    }
    if !refusals.is_empty() {
        return Some(refusals.join("\n"));
    }
    None
}

fn extract_anthropic_text(root: &JsonVal) -> Option<String> {
    let content = root.get("content")?.as_array()?;
    let mut texts: Vec<String> = Vec::new();
    let mut fallback: Vec<String> = Vec::new();
    for block in content {
        let btype = block.get("type").and_then(JsonVal::as_str).unwrap_or("");
        if btype == "text"
            && let Some(t) = block.get("text").and_then(JsonVal::as_str)
            && !t.trim().is_empty()
        {
            texts.push(t.to_string());
        } else if btype != "thinking"
            && let Some(t) = block.get("text").and_then(JsonVal::as_str)
            && !t.trim().is_empty()
        {
            fallback.push(t.to_string());
        }
    }
    if !texts.is_empty() {
        Some(texts.join("\n"))
    } else if !fallback.is_empty() {
        Some(fallback.join("\n"))
    } else {
        None
    }
}

fn extract_gemini_text(root: &JsonVal) -> Option<String> {
    let parts = root
        .get("candidates")?
        .as_array()?
        .first()?
        .get("content")?
        .get("parts")?
        .as_array()?;
    let mut normal: Vec<String> = Vec::new();
    let mut all_text: Vec<String> = Vec::new();
    for part in parts {
        if let Some(t) = part.get("text").and_then(JsonVal::as_str)
            && !t.trim().is_empty()
        {
            let is_thought = part.get("thought").and_then(JsonVal::as_bool) == Some(true);
            if !is_thought {
                normal.push(t.to_string());
            }
            all_text.push(t.to_string());
        }
    }
    if !normal.is_empty() {
        Some(normal.join("\n"))
    } else if !all_text.is_empty() {
        Some(all_text.join("\n"))
    } else {
        None
    }
}

fn join_text_parts(parts: &[JsonVal], allowed_types: &[&str]) -> String {
    let mut out = Vec::new();
    for part in parts {
        let ptype = part.get("type").and_then(JsonVal::as_str).unwrap_or("");
        if (ptype.is_empty() || allowed_types.contains(&ptype))
            && let Some(t) = part.get("text").and_then(JsonVal::as_str)
            && !t.trim().is_empty()
        {
            out.push(t);
        }
    }
    out.join("\n")
}

fn truncate_snippet(s: &str, max_chars: usize) -> String {
    let clean: String = s.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut out = String::new();
    for (idx, ch) in clean.chars().enumerate() {
        if idx >= max_chars {
            out.push('…');
            break;
        }
        out.push(ch);
    }
    out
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

        let agy = CliAgentConfig {
            id: "agy-cli".to_string(),
            kind: CliAgentKind::Antigravity,
            display_name: "Antigravity CLI (agy)".to_string(),
            executable: "/Users/test/.local/bin/agy".to_string(),
            extra_args: Vec::new(),
            selected_model: None,
            enabled: true,
        };
        let ainv = build_cli_command(&agy, "analyze handshake");
        assert_eq!(
            ainv.args,
            vec!["--disable-slash-commands", "-p", "analyze handshake"]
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

        // Real OpenAI/DeepSeek Responses wire format with `"error": null`, float temperature,
        // top-level `"text": {"format": ...}`, and `"type":"message","id":"<uuid>"`.
        let real_responses = r#"{
            "id": "resp_123",
            "object": "response",
            "status": "completed",
            "error": null,
            "temperature": 1.0,
            "text": {"format": {"type": "text"}},
            "output": [
                {"type": "reasoning", "id": "rs_1", "summary": []},
                {
                    "type": "message",
                    "id": "f59c6c98-8000-466d-9c67-8a2f3313af0d",
                    "role": "assistant",
                    "content": [
                        {"type": "output_text", "text": "TLS handshake succeeded \uD83D\uDE80"}
                    ]
                }
            ]
        }"#;
        assert_eq!(
            parse_http_response_with_status(
                ApiProtocol::OpenAiResponses,
                Some(200),
                real_responses
            )
            .expect("real responses wire format ok"),
            "TLS handshake succeeded 🚀"
        );

        // Reply text mentioning `"error"` and `"message"` must not false-positive as API error.
        let reply_with_error_word = r#"{"choices":[{"message":{"role":"assistant","content":"Check \"error\" and \"message\" fields"}}]}"#;
        assert_eq!(
            parse_http_response(ApiProtocol::OpenAiChatCompletions, reply_with_error_word)
                .expect("should not misclassify reply text"),
            "Check \"error\" and \"message\" fields"
        );

        // HTTP 404 on Responses gives a clear status + Chat Completions hint.
        let err_404 = parse_http_response_with_status(
            ApiProtocol::OpenAiResponses,
            Some(404),
            r#"{"error":{"message":"Not Found","type":"not_found"}}"#,
        )
        .unwrap_err();
        assert!(err_404.contains("HTTP 404"));
        assert!(err_404.contains("Chat Completions"));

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
