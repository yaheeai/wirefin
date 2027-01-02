//! Wirefin AI context builder, secret redactor, and protocol-driven provider/CLI configuration.

pub mod cli_detect;
pub mod config;
pub mod context;
pub(crate) mod json;
pub mod persist;
pub mod redactor;
pub mod runner;
pub mod tools;

pub use cli_detect::{discover_installed_cli_agents, is_cli_installed, sync_installed_cli_agents};
pub use config::{
    AiSettings, ApiProtocol, CLI_DEFAULT_MODEL_LABEL, CliAgentConfig, CliAgentKind,
    DefaultAiTarget, EndpointSpec, ProviderConfig, ProviderPreset,
};
pub use context::{AiAttachment, AiContextScope, build_flow_digest};
pub use persist::{default_settings_path, load_settings, save_settings};
pub use redactor::SecretRedactor;
pub use runner::{
    AiStreamChunk, ChatTurn, CliInvocation, HttpChatRequest, build_cli_command, build_http_request,
    build_http_stream_request, build_http_stream_request_with_turns, parse_http_response,
    run_cli_agent, run_cli_agent_stream, run_http_request, run_http_request_stream,
};
pub use tools::{
    WirefinToolCall, WirefinToolStreamFilter, build_forensic_tool_system_prompt,
    extract_wirefin_tool_calls, strip_wirefin_tool_calls,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use wirefin_core::{
        AppProto, BreakEvent, BreakKind, Endpoint, FlowChain, FlowId, FlowKey, FlowStage,
        ProcessInfo, Severity, StageId, StageKind, TransportProto,
    };

    #[test]
    fn redacts_headers_bearer_and_jwt() {
        let r = SecretRedactor::default();
        assert_eq!(
            r.redact_header("Authorization", "Bearer abc123"),
            "[REDACTED]"
        );
        assert_eq!(r.redact_header("X-Custom", "ok"), "ok");

        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.signature12345";
        let input = format!("Authorization: Bearer secret-tok\nBody: token={jwt}");
        let out = r.redact_text(&input);
        assert!(out.contains("Authorization: [REDACTED]"));
        assert!(!out.contains("secret-tok"));

        let inline = r.redact_text(&format!("use Bearer mytok999 and {jwt}"));
        assert!(inline.contains("Bearer [REDACTED]"));
        assert!(inline.contains("[REDACTED_JWT]"));
    }

    #[test]
    fn flow_digest_is_redacted_and_compact() {
        let key = FlowKey {
            proto: TransportProto::Tcp,
            client: Endpoint {
                ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                port: 50000,
            },
            server: Endpoint {
                ip: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                port: 443,
            },
        };
        let flow = FlowChain {
            iface: None,
            id: FlowId(7),
            key,
            app_proto: AppProto::Http1,
            service_name: "api.example.com".to_string(),
            title: "POST /v1/login".to_string(),
            process: Some(ProcessInfo {
                pid: 4820,
                name: "curl".to_string(),
                exe_path: None,
            }),
            severity: Severity::Error,
            flag_text: Some("RST".to_string()),
            start_ns: 0,
            end_ns: 12_000_000,
            stages: vec![FlowStage {
                id: StageId(1),
                kind: StageKind::HttpExchange { index: 1 },
                title: "HTTP Request".to_string(),
                start_ns: 0,
                end_ns: 12_000_000,
                packets: Vec::new(),
                break_event: Some(BreakEvent {
                    kind: BreakKind::ResetDuringTransfer,
                    summary: "RST after Authorization: Bearer secret".to_string(),
                    timestamp_ns: 12_000_000,
                    rel_ns: 12_000_000,
                }),
            }],
            ai_summary: String::new(),
            traces: Vec::new(),
            capture_node: None,
        };
        let digest = build_flow_digest(&flow, &SecretRedactor::default());
        assert!(digest.contains("Flow #7 HTTP POST /v1/login"));
        assert!(digest.contains("curl (pid 4820)"));
        assert!(digest.contains("Bearer [REDACTED]"));
        assert!(!digest.contains("secret"));
    }

    #[test]
    fn motty_state_guards_prevent_stale_selection_and_filters() {
        let p1 = ProviderConfig::from_preset(
            "openai-1",
            ProviderPreset::OpenAi,
            vec!["gpt-5".to_string(), "gpt-4.1-mini".to_string()],
        );
        let mut p2 = ProviderConfig::from_preset(
            "ollama-1",
            ProviderPreset::Ollama,
            vec!["qwen2.5".to_string()],
        );
        p2.set_protocol(ApiProtocol::OpenAiResponses);
        assert_eq!(p2.endpoint.path, "/v1/responses");
        assert!(
            p2.endpoint
                .format_endpoint()
                .ends_with("127.0.0.1:11434/v1/responses")
        );

        let mut settings = AiSettings::new(vec![p1, p2], Vec::new());
        settings.selected_provider_id = Some("deleted-id".to_string());
        assert_eq!(settings.resolved_selected_provider_id(), Some("openai-1"));
        assert!(settings.should_cancel_probe("openai-1"));

        settings.model_search = "mini".to_string();
        settings.inspect_provider("ollama-1");
        assert!(settings.model_search.is_empty());
        assert_eq!(settings.resolved_selected_provider_id(), Some("ollama-1"));

        let hits = settings.search_models("gpt", 7);
        assert_eq!(hits.len(), 2);

        settings.remove_provider("ollama-1");
        assert_eq!(settings.resolved_selected_provider_id(), Some("openai-1"));
    }

    #[test]
    fn cli_agent_uses_unified_default_model_label() {
        let agent = CliAgentConfig {
            id: "claude".to_string(),
            kind: CliAgentKind::ClaudeCode,
            display_name: "Claude Code".to_string(),
            executable: "claude".to_string(),
            extra_args: Vec::new(),
            selected_model: Some("default".to_string()),
            enabled: true,
        };
        assert_eq!(agent.effective_model_label(), CLI_DEFAULT_MODEL_LABEL);
    }

    #[test]
    fn endpoint_parse_round_trips_scheme_host_port_and_path() {
        let raw_local = format!("{}://{}:{}{}", "http", "127.0.0.1", 11434, "/v1/responses");
        let parsed = EndpointSpec::parse_endpoint(&raw_local).expect("valid local endpoint");
        assert!(!parsed.tls);
        assert_eq!(parsed.host, "127.0.0.1");
        assert_eq!(parsed.port, Some(11434));
        assert_eq!(parsed.path, "/v1/responses");
        assert_eq!(parsed.format_endpoint(), raw_local);

        let raw_cloud = format!(
            "{}://{}{}",
            "https", "api.example.com", "/v1/chat/completions"
        );
        let parsed_cloud = EndpointSpec::parse_endpoint(&raw_cloud).expect("valid cloud endpoint");
        assert!(parsed_cloud.tls);
        assert_eq!(parsed_cloud.port, None);
        assert_eq!(parsed_cloud.format_endpoint(), raw_cloud);

        assert!(EndpointSpec::parse_endpoint("   ").is_none());
    }

    #[test]
    fn settings_json_persistence_round_trips() {
        let mut p1 = ProviderConfig::from_preset(
            "custom-cn",
            ProviderPreset::Custom,
            vec!["qwen-max".to_string(), "glm-4".to_string()],
        );
        p1.display_name = "中文模型 \"网关\"".to_string();
        p1.endpoint = EndpointSpec::new(false, "127.0.0.1", Some(11434), "/v1/responses");
        p1.protocol = ApiProtocol::OpenAiResponses;
        p1.models_url = Some("http://127.0.0.1:11434/v1/models".to_string());
        p1.proxy_url = Some("socks5://127.0.0.1:1080".to_string());
        p1.api_key = Some("sk-local-test-key".to_string());
        p1.api_key_env = Some("MY_CUSTOM_KEY".to_string());
        p1.extra_headers = vec![("X-Title".to_string(), "Wirefin".to_string())];
        p1.timeout_secs = Some(90);
        p1.verified = true;
        p1.enabled = false;

        let agent = CliAgentConfig {
            id: "claude-cli".to_string(),
            kind: CliAgentKind::ClaudeCode,
            display_name: "Claude Code".to_string(),
            executable: "claude".to_string(),
            extra_args: vec!["--model".to_string(), "sonnet".to_string()],
            selected_model: Some("claude-sonnet-4".to_string()),
            enabled: true,
        };
        let mut settings = AiSettings::new(vec![p1], vec![agent]);
        settings.set_default_api("custom-cn", "qwen-max");
        settings.redaction_enabled = false;

        let json = persist::to_json(&settings);
        let loaded = persist::from_json(&json).expect("valid persisted JSON");
        assert!(!loaded.redaction_enabled);
        assert_eq!(
            loaded.default_target,
            Some(DefaultAiTarget::Api {
                provider_id: "custom-cn".to_string(),
                model: "qwen-max".to_string(),
            })
        );
        assert_eq!(loaded.providers.len(), 1);
        assert_eq!(loaded.providers[0].display_name, "中文模型 \"网关\"");
        assert_eq!(loaded.providers[0].endpoint.port, Some(11434));
        assert_eq!(loaded.providers[0].protocol, ApiProtocol::OpenAiResponses);
        assert_eq!(
            loaded.providers[0].models_url.as_deref(),
            Some("http://127.0.0.1:11434/v1/models")
        );
        assert_eq!(
            loaded.providers[0].proxy_url.as_deref(),
            Some("socks5://127.0.0.1:1080")
        );
        assert_eq!(
            loaded.providers[0].api_key.as_deref(),
            Some("sk-local-test-key")
        );
        assert_eq!(
            loaded.providers[0].extra_headers,
            vec![("X-Title".to_string(), "Wirefin".to_string())]
        );
        assert_eq!(loaded.providers[0].timeout_secs, Some(90));
        assert!(loaded.providers[0].verified);
        assert!(!loaded.providers[0].enabled);
        assert_eq!(loaded.cli_agents.len(), 1);
        assert_eq!(loaded.cli_agents[0].extra_args, vec!["--model", "sonnet"]);

        // Single global default: switching to CLI cleanly replaces API default.
        settings.set_default_cli("claude-cli");
        assert!(settings.is_default_cli("claude-cli"));
        assert!(!settings.is_default_api("custom-cn", "qwen-max"));
        let loaded_cli = persist::from_json(&persist::to_json(&settings)).expect("cli json");
        assert_eq!(
            loaded_cli.default_target,
            Some(DefaultAiTarget::Cli {
                agent_id: "claude-cli".to_string(),
            })
        );

        // One-time legacy v1 migration prunes untouched empty built-in seeds only.
        let mut legacy = AiSettings::new(
            vec![
                ProviderConfig::from_preset("openai", ProviderPreset::OpenAi, Vec::new()),
                {
                    let mut ds = ProviderConfig::from_preset(
                        "deepseek",
                        ProviderPreset::DeepSeek,
                        vec!["deepseek-chat".to_string()],
                    );
                    ds.api_key = Some("sk-ds".to_string());
                    ds.verified = true;
                    ds
                },
            ],
            Vec::new(),
        );
        legacy.schema_version = 1;
        assert!(legacy.prune_legacy_seed_providers());
        assert_eq!(legacy.providers.len(), 1);
        assert_eq!(legacy.providers[0].id, "deepseek");
        assert_eq!(legacy.verified_api_models().len(), 1);
    }
}
