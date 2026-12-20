//! Zero-dependency LLM HTTP request builders and external CLI agent command runners.

use std::env;
use std::process::Command;

use crate::config::{ApiProtocol, CliAgentConfig, CliAgentKind, ProviderConfig};

/// Prepared HTTP request specification for a direct LLM API call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpChatRequest {
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body_json: String,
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
/// The API key is resolved only from the environment variable named in `provider.api_key_env`
/// and is never written to config files or logs.
pub fn build_http_request(
    provider: &ProviderConfig,
    model: &str,
    system_prompt: &str,
    user_prompt: &str,
) -> HttpChatRequest {
    let resolved_key = provider
        .api_key_env
        .as_deref()
        .and_then(|var| env::var(var).ok().filter(|v| !v.trim().is_empty()));
    let missing_api_key_env = match provider.api_key_env.as_deref() {
        Some(var) if resolved_key.is_none() => Some(var.to_string()),
        _ => None,
    };

    let base_url = provider.endpoint.format_endpoint();
    let mut headers = vec![("Content-Type".to_string(), "application/json".to_string())];

    match provider.protocol {
        ApiProtocol::OpenAiChatCompletions => {
            if let Some(ref key) = resolved_key {
                headers.push(("Authorization".to_string(), format!("Bearer {key}")));
            }
            let body_json = format!(
                "{{\"model\":{},\"messages\":[{{\"role\":\"system\",\"content\":{}}},{{\"role\":\"user\",\"content\":{}}}]}}",
                json_escape(model),
                json_escape(system_prompt),
                json_escape(user_prompt),
            );
            HttpChatRequest {
                url: base_url,
                headers,
                body_json,
                missing_api_key_env,
            }
        }
        ApiProtocol::OpenAiResponses => {
            if let Some(ref key) = resolved_key {
                headers.push(("Authorization".to_string(), format!("Bearer {key}")));
            }
            let body_json = format!(
                "{{\"model\":{},\"instructions\":{},\"input\":{}}}",
                json_escape(model),
                json_escape(system_prompt),
                json_escape(user_prompt),
            );
            HttpChatRequest {
                url: base_url,
                headers,
                body_json,
                missing_api_key_env,
            }
        }
        ApiProtocol::AnthropicMessages => {
            headers.push(("anthropic-version".to_string(), "2023-06-01".to_string()));
            if let Some(ref key) = resolved_key {
                headers.push(("x-api-key".to_string(), key.clone()));
            }
            let body_json = format!(
                "{{\"model\":{},\"max_tokens\":1024,\"system\":{},\"messages\":[{{\"role\":\"user\",\"content\":{}}}]}}",
                json_escape(model),
                json_escape(system_prompt),
                json_escape(user_prompt),
            );
            HttpChatRequest {
                url: base_url,
                headers,
                body_json,
                missing_api_key_env,
            }
        }
        ApiProtocol::GeminiGenerateContent => {
            if let Some(ref key) = resolved_key {
                headers.push(("x-goog-api-key".to_string(), key.clone()));
            }
            let url = if base_url.ends_with(":generateContent") {
                base_url
            } else {
                format!("{}/{model}:generateContent", base_url.trim_end_matches('/'))
            };
            let body_json = format!(
                "{{\"systemInstruction\":{{\"parts\":[{{\"text\":{}}}]}},\"contents\":[{{\"role\":\"user\",\"parts\":[{{\"text\":{}}}]}}]}}",
                json_escape(system_prompt),
                json_escape(user_prompt),
            );
            HttpChatRequest {
                url,
                headers,
                body_json,
                missing_api_key_env,
            }
        }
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
        return Err(format!("CLI Agent「{}」未配置可执行文件路径", agent.display_name));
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
    use crate::config::ProviderPreset;

    #[test]
    fn builds_protocol_specific_requests() {
        let mut p = ProviderConfig::from_preset(
            "oa",
            ProviderPreset::OpenAi,
            vec!["gpt-5".to_string()],
        );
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
        assert!(gem_req.url.ends_with("/v1beta/models/gemini-2.5-pro:generateContent"));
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
        assert_eq!(cinv.args, vec!["exec", "--model", "o4-mini", "compare flows"]);
    }
}
