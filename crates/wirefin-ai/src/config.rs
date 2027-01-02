//! Protocol-driven AI provider & external CLI agent configuration (Motty-inspired).

/// Wire API protocol selected inside the two-level provider dropdown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ApiProtocol {
    #[default]
    OpenAiChatCompletions,
    OpenAiResponses,
    AnthropicMessages,
    GeminiGenerateContent,
}

impl ApiProtocol {
    pub const ALL: [Self; 4] = [
        Self::OpenAiChatCompletions,
        Self::OpenAiResponses,
        Self::AnthropicMessages,
        Self::GeminiGenerateContent,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::OpenAiChatCompletions => "OpenAI Chat Completions",
            Self::OpenAiResponses => "OpenAI Responses",
            Self::AnthropicMessages => "Anthropic Messages",
            Self::GeminiGenerateContent => "Gemini GenerateContent",
        }
    }

    pub fn default_path(self) -> &'static str {
        match self {
            Self::OpenAiChatCompletions => "/v1/chat/completions",
            Self::OpenAiResponses => "/v1/responses",
            Self::AnthropicMessages => "/v1/messages",
            Self::GeminiGenerateContent => "/v1beta/models",
        }
    }
}

/// Built-in provider templates shown in the "Add Provider" dropdown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProviderPreset {
    #[default]
    OpenAi,
    DeepSeek,
    Anthropic,
    GoogleGemini,
    OpenRouter,
    SiliconFlow,
    QwenDashScope,
    ZhipuGlm,
    Moonshot,
    Ollama,
    Custom,
}

impl ProviderPreset {
    pub const ALL: [Self; 11] = [
        Self::OpenAi,
        Self::DeepSeek,
        Self::Anthropic,
        Self::GoogleGemini,
        Self::OpenRouter,
        Self::SiliconFlow,
        Self::QwenDashScope,
        Self::ZhipuGlm,
        Self::Moonshot,
        Self::Ollama,
        Self::Custom,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::OpenAi => "OpenAI",
            Self::DeepSeek => "DeepSeek",
            Self::Anthropic => "Anthropic",
            Self::GoogleGemini => "Google Gemini",
            Self::OpenRouter => "OpenRouter",
            Self::SiliconFlow => "SiliconFlow (硅基流动)",
            Self::QwenDashScope => "阿里云百炼 (Qwen)",
            Self::ZhipuGlm => "智谱 AI (GLM)",
            Self::Moonshot => "Moonshot (Kimi)",
            Self::Ollama => "Ollama (本地)",
            Self::Custom => "自定义服务商",
        }
    }

    pub fn default_protocol(self) -> ApiProtocol {
        match self {
            Self::Anthropic => ApiProtocol::AnthropicMessages,
            Self::GoogleGemini => ApiProtocol::GeminiGenerateContent,
            Self::OpenAi
            | Self::DeepSeek
            | Self::OpenRouter
            | Self::SiliconFlow
            | Self::QwenDashScope
            | Self::ZhipuGlm
            | Self::Moonshot
            | Self::Ollama
            | Self::Custom => ApiProtocol::OpenAiChatCompletions,
        }
    }

    pub fn supported_protocols(self) -> &'static [ApiProtocol] {
        match self {
            Self::OpenAi | Self::DeepSeek | Self::OpenRouter => &[
                ApiProtocol::OpenAiChatCompletions,
                ApiProtocol::OpenAiResponses,
            ],
            Self::Anthropic => &[ApiProtocol::AnthropicMessages],
            Self::GoogleGemini => &[ApiProtocol::GeminiGenerateContent],
            Self::SiliconFlow
            | Self::QwenDashScope
            | Self::ZhipuGlm
            | Self::Moonshot
            | Self::Ollama => &[ApiProtocol::OpenAiChatCompletions],
            Self::Custom => &ApiProtocol::ALL,
        }
    }

    pub fn default_env_var(self) -> Option<&'static str> {
        match self {
            Self::OpenAi => Some("OPENAI_API_KEY"),
            Self::DeepSeek => Some("DEEPSEEK_API_KEY"),
            Self::Anthropic => Some("ANTHROPIC_API_KEY"),
            Self::GoogleGemini => Some("GEMINI_API_KEY"),
            Self::OpenRouter => Some("OPENROUTER_API_KEY"),
            Self::SiliconFlow => Some("SILICONFLOW_API_KEY"),
            Self::QwenDashScope => Some("DASHSCOPE_API_KEY"),
            Self::ZhipuGlm => Some("ZHIPU_API_KEY"),
            Self::Moonshot => Some("MOONSHOT_API_KEY"),
            Self::Ollama | Self::Custom => None,
        }
    }

    pub fn default_endpoint(self) -> EndpointSpec {
        match self {
            Self::OpenAi => EndpointSpec::new(true, "api.openai.com", None, "/v1/chat/completions"),
            Self::DeepSeek => {
                EndpointSpec::new(true, "api.deepseek.com", None, "/v1/chat/completions")
            }
            Self::Anthropic => EndpointSpec::new(true, "api.anthropic.com", None, "/v1/messages"),
            Self::GoogleGemini => EndpointSpec::new(
                true,
                "generativelanguage.googleapis.com",
                None,
                "/v1beta/models",
            ),
            Self::OpenRouter => {
                EndpointSpec::new(true, "openrouter.ai", None, "/api/v1/chat/completions")
            }
            Self::SiliconFlow => {
                EndpointSpec::new(true, "api.siliconflow.cn", None, "/v1/chat/completions")
            }
            Self::QwenDashScope => EndpointSpec::new(
                true,
                "dashscope.aliyuncs.com",
                None,
                "/compatible-mode/v1/chat/completions",
            ),
            Self::ZhipuGlm => EndpointSpec::new(
                true,
                "open.bigmodel.cn",
                None,
                "/api/paas/v4/chat/completions",
            ),
            Self::Moonshot => {
                EndpointSpec::new(true, "api.moonshot.cn", None, "/v1/chat/completions")
            }
            Self::Ollama => {
                EndpointSpec::new(false, "127.0.0.1", Some(11434), "/v1/chat/completions")
            }
            Self::Custom => EndpointSpec::new(true, "localhost", None, "/v1/chat/completions"),
        }
    }
}

/// Structured HTTP endpoint specification so scheme/host/port/path are validated separately.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointSpec {
    pub tls: bool,
    pub host: String,
    pub port: Option<u16>,
    pub path: String,
}

impl EndpointSpec {
    pub fn new(
        tls: bool,
        host: impl Into<String>,
        port: Option<u16>,
        path: impl Into<String>,
    ) -> Self {
        Self {
            tls,
            host: host.into(),
            port,
            path: path.into(),
        }
    }

    /// Formats the runtime endpoint string using the configured scheme, host, port, and path.
    pub fn format_endpoint(&self) -> String {
        let scheme = if self.tls { "https" } else { "http" };
        let path = if self.path.starts_with('/') {
            self.path.as_str()
        } else {
            ""
        };
        match self.port {
            Some(port) => format!("{scheme}://{}:{port}{path}", self.host),
            None => format!("{scheme}://{}{path}", self.host),
        }
    }

    /// Parses a user-edited endpoint string (`scheme://host[:port]/path`) into structured fields.
    pub fn parse_endpoint(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        let (tls, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = trimmed.strip_prefix("http://") {
            (false, r)
        } else {
            (true, trimmed)
        };
        let (authority, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], rest[idx..].to_string()),
            None => (rest, String::new()),
        };
        if authority.is_empty() {
            return None;
        }
        let (host, port) = if let Some((h, p_str)) = authority.rsplit_once(':') {
            if let Ok(port) = p_str.parse::<u16>() {
                (h.trim().to_string(), Some(port))
            } else {
                (authority.trim().to_string(), None)
            }
        } else {
            (authority.trim().to_string(), None)
        };
        if host.is_empty() {
            return None;
        }
        Some(Self {
            tls,
            host,
            port,
            path,
        })
    }
}

/// Configuration for a direct HTTP LLM provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderConfig {
    pub id: String,
    pub display_name: String,
    pub preset: ProviderPreset,
    pub protocol: ApiProtocol,
    pub endpoint: EndpointSpec,
    /// Optional custom URL for fetching the models list (defaults to deriving from `endpoint`).
    pub models_url: Option<String>,
    /// Optional HTTP / HTTPS / SOCKS5 proxy URL (e.g. `socks5://user:pass@127.0.0.1:1080`).
    pub proxy_url: Option<String>,
    /// Optional direct API key stored only on this computer (0600 permissions).
    pub api_key: Option<String>,
    /// Optional fallback environment variable name (e.g. `OPENAI_API_KEY`).
    pub api_key_env: Option<String>,
    /// Optional custom HTTP headers sent with chat and model-list requests.
    pub extra_headers: Vec<(String, String)>,
    /// Optional request timeout in seconds (defaults to 60s).
    pub timeout_secs: Option<u32>,
    pub models: Vec<String>,
    /// Whether this provider has passed a live connection test (or model refresh).
    pub verified: bool,
    pub enabled: bool,
}

impl ProviderConfig {
    pub fn from_preset(id: impl Into<String>, preset: ProviderPreset, models: Vec<String>) -> Self {
        let protocol = preset.default_protocol();
        Self {
            id: id.into(),
            display_name: preset.label().to_string(),
            preset,
            protocol,
            endpoint: preset.default_endpoint(),
            models_url: None,
            proxy_url: None,
            api_key: None,
            api_key_env: preset.default_env_var().map(str::to_string),
            extra_headers: Vec::new(),
            timeout_secs: None,
            models,
            verified: false,
            enabled: true,
        }
    }

    /// Updates protocol and keeps the endpoint path aligned when using the previous default path.
    pub fn set_protocol(&mut self, next: ApiProtocol) {
        let prev_default = self.protocol.default_path();
        self.protocol = next;
        if self.endpoint.path == prev_default || self.endpoint.path.is_empty() {
            self.endpoint.path = next.default_path().to_string();
        }
    }

    /// Resolves the runtime API key: direct `api_key` (supporting `$ENV` syntax) takes priority
    /// over `api_key_env`. Returns `(resolved_key, missing_env_var_name)`.
    pub fn resolve_api_key(&self) -> (Option<String>, Option<String>) {
        if let Some(raw) = self
            .api_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if let Some(var_name) = raw
                .strip_prefix('$')
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let val = std::env::var(var_name)
                    .ok()
                    .map(|v| v.trim().to_string())
                    .filter(|v| !v.is_empty());
                return if val.is_some() {
                    (val, None)
                } else {
                    (None, Some(var_name.to_string()))
                };
            }
            return (Some(raw.to_string()), None);
        }
        if let Some(var) = self
            .api_key_env
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let val = std::env::var(var)
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty());
            return if val.is_some() {
                (val, None)
            } else {
                (None, Some(var.to_string()))
            };
        }
        (None, None)
    }

    /// Returns a clean user-facing Base URL (e.g. `https://api.deepseek.com/v1`), stripping
    /// protocol leaf suffixes like `/chat/completions`, `/responses`, or `/messages`.
    pub fn display_base_url(&self) -> String {
        let full = self.endpoint.format_endpoint();
        let trimmed = full.trim_end_matches('/');
        for suffix in ["/chat/completions", "/responses", "/messages"] {
            if let Some(base) = trimmed.strip_suffix(suffix) {
                return base.to_string();
            }
        }
        if matches!(self.protocol, ApiProtocol::GeminiGenerateContent)
            && let Some(base) = trimmed.strip_suffix("/models")
        {
            return base.to_string();
        }
        trimmed.to_string()
    }

    /// Resolves the exact HTTP URL for a chat/generation request from either a base URL
    /// (`https://api.deepseek.com/v1`) or an explicit full endpoint URL.
    pub fn chat_url(&self, model: &str) -> String {
        let full = self.endpoint.format_endpoint();
        let trimmed = full.trim_end_matches('/');
        match self.protocol {
            ApiProtocol::OpenAiChatCompletions => {
                if trimmed.ends_with("/chat/completions") {
                    trimmed.to_string()
                } else if let Some(base) = trimmed.strip_suffix("/responses") {
                    format!("{base}/chat/completions")
                } else if trimmed.ends_with("/v1") || self.endpoint.path.len() > 1 {
                    format!("{trimmed}/chat/completions")
                } else {
                    format!("{trimmed}/v1/chat/completions")
                }
            }
            ApiProtocol::OpenAiResponses => {
                if trimmed.ends_with("/responses") {
                    trimmed.to_string()
                } else if let Some(base) = trimmed.strip_suffix("/chat/completions") {
                    format!("{base}/responses")
                } else if trimmed.ends_with("/v1") || self.endpoint.path.len() > 1 {
                    format!("{trimmed}/responses")
                } else {
                    format!("{trimmed}/v1/responses")
                }
            }
            ApiProtocol::AnthropicMessages => {
                if trimmed.ends_with("/messages") {
                    trimmed.to_string()
                } else if trimmed.ends_with("/v1") || self.endpoint.path.len() > 1 {
                    format!("{trimmed}/messages")
                } else {
                    format!("{trimmed}/v1/messages")
                }
            }
            ApiProtocol::GeminiGenerateContent => {
                if trimmed.ends_with(":generateContent") {
                    trimmed.to_string()
                } else if trimmed.ends_with("/models") {
                    format!("{trimmed}/{model}:generateContent")
                } else if trimmed.ends_with("/v1beta") || trimmed.ends_with("/v1") {
                    format!("{trimmed}/models/{model}:generateContent")
                } else {
                    format!("{trimmed}/v1beta/models/{model}:generateContent")
                }
            }
        }
    }

    /// Resolves the exact HTTP URL for a streaming chat/generation request.
    ///
    /// Identical to [`Self::chat_url`] for OpenAI/Anthropic, and switches Gemini
    /// from `:generateContent` to `:streamGenerateContent?alt=sse`.
    pub fn stream_chat_url(&self, model: &str) -> String {
        let base_url = self.chat_url(model);
        if self.protocol == ApiProtocol::GeminiGenerateContent
            && let Some(prefix) = base_url.strip_suffix(":generateContent")
        {
            return format!("{prefix}:streamGenerateContent?alt=sse");
        }
        base_url
    }

    /// Resolves the HTTP URL used to list available models (honoring explicit `models_url` override).
    pub fn resolved_models_url(&self) -> String {
        if let Some(custom) = self
            .models_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return custom.to_string();
        }
        let base = self.display_base_url();
        let trimmed = base.trim_end_matches('/');
        if self.preset == ProviderPreset::Ollama {
            let origin = trimmed
                .split("/v1")
                .next()
                .unwrap_or(trimmed)
                .trim_end_matches('/');
            return format!("{origin}/api/tags");
        }
        match self.protocol {
            ApiProtocol::AnthropicMessages => {
                if trimmed.ends_with("/v1") {
                    format!("{trimmed}/models")
                } else {
                    format!("{trimmed}/v1/models")
                }
            }
            ApiProtocol::GeminiGenerateContent => {
                if trimmed.ends_with("/models") {
                    trimmed.to_string()
                } else if trimmed.ends_with("/v1beta") || trimmed.ends_with("/v1") {
                    format!("{trimmed}/models")
                } else {
                    format!("{trimmed}/v1beta/models")
                }
            }
            ApiProtocol::OpenAiChatCompletions | ApiProtocol::OpenAiResponses => {
                if trimmed.ends_with("/models") {
                    trimmed.to_string()
                } else if trimmed.ends_with("/v1") || self.endpoint.path.len() > 1 {
                    format!("{trimmed}/models")
                } else {
                    format!("{trimmed}/v1/models")
                }
            }
        }
    }

    pub fn effective_timeout_secs(&self) -> u32 {
        self.timeout_secs.unwrap_or(60).clamp(5, 600)
    }

    /// Parses semicolon- or newline-delimited `Key: Value` custom header strings.
    pub fn parse_headers_input(raw: &str) -> Vec<(String, String)> {
        raw.split([';', '\n'])
            .filter_map(|entry| {
                let (k, v) = entry.split_once(':')?;
                let key = k.trim();
                let val = v.trim();
                if key.is_empty() || val.is_empty() {
                    None
                } else {
                    Some((key.to_string(), val.to_string()))
                }
            })
            .collect()
    }

    /// Formats `extra_headers` into a compact single-line `Key: Value; ...` representation.
    pub fn format_headers_input(headers: &[(String, String)]) -> String {
        headers
            .iter()
            .map(|(k, v)| format!("{k}: {v}"))
            .collect::<Vec<_>>()
            .join("; ")
    }
}

/// Independent external CLI agent runner kinds (separated from direct LLM providers).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CliAgentKind {
    Antigravity,
    ClaudeCode,
    Codex,
    GeminiCli,
    Custom,
}

/// Unified label for any CLI agent's implicit default model (avoids raw `"default"` strings).
pub const CLI_DEFAULT_MODEL_LABEL: &str = "CLI 默认模型";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliAgentConfig {
    pub id: String,
    pub kind: CliAgentKind,
    pub display_name: String,
    pub executable: String,
    pub extra_args: Vec<String>,
    pub selected_model: Option<String>,
    pub enabled: bool,
}

impl CliAgentConfig {
    pub fn effective_model_label(&self) -> &str {
        match self.selected_model.as_deref() {
            Some(m) if !m.trim().is_empty() && !m.eq_ignore_ascii_case("default") => m.trim(),
            _ => CLI_DEFAULT_MODEL_LABEL,
        }
    }
}

/// Single global default AI execution target shared across both API models and local CLI agents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DefaultAiTarget {
    Api { provider_id: String, model: String },
    Cli { agent_id: String },
}

/// Active AI settings state with guards preventing stale selection/filter/probe bugs.
#[derive(Debug, Clone)]
pub struct AiSettings {
    pub schema_version: u32,
    pub providers: Vec<ProviderConfig>,
    pub cli_agents: Vec<CliAgentConfig>,
    pub selected_provider_id: Option<String>,
    /// Single global default target (API model OR local Agent CLI; mutually exclusive).
    pub default_target: Option<DefaultAiTarget>,
    pub model_search: String,
    pub model_filter: String,
    pub redaction_enabled: bool,
    pub strict_privacy: bool,
}

impl Default for AiSettings {
    fn default() -> Self {
        Self::new(vec![], vec![])
    }
}

impl AiSettings {
    pub const CURRENT_SCHEMA_VERSION: u32 = 2;

    pub fn new(providers: Vec<ProviderConfig>, cli_agents: Vec<CliAgentConfig>) -> Self {
        let selected_provider_id = providers.first().map(|p| p.id.clone());
        Self {
            schema_version: Self::CURRENT_SCHEMA_VERSION,
            providers,
            cli_agents,
            selected_provider_id,
            default_target: None,
            model_search: String::new(),
            model_filter: String::new(),
            redaction_enabled: true,
            strict_privacy: false,
        }
    }

    /// Sets the single global default to an API `(provider_id, model)`, replacing any CLI default.
    pub fn set_default_api(&mut self, provider_id: impl Into<String>, model: impl Into<String>) {
        self.default_target = Some(DefaultAiTarget::Api {
            provider_id: provider_id.into(),
            model: model.into(),
        });
    }

    /// Sets the single global default to a local Agent CLI, replacing any API model default.
    pub fn set_default_cli(&mut self, agent_id: impl Into<String>) {
        self.default_target = Some(DefaultAiTarget::Cli {
            agent_id: agent_id.into(),
        });
    }

    pub fn is_default_api(&self, provider_id: &str, model: &str) -> bool {
        matches!(
            &self.default_target,
            Some(DefaultAiTarget::Api { provider_id: pid, model: m })
                if pid == provider_id && m == model
        )
    }

    pub fn is_default_cli(&self, agent_id: &str) -> bool {
        matches!(
            &self.default_target,
            Some(DefaultAiTarget::Cli { agent_id: aid }) if aid == agent_id
        )
    }

    /// Returns all `(provider, model)` pairs from enabled providers that passed connection testing.
    pub fn verified_api_models(&self) -> Vec<(&ProviderConfig, &str)> {
        let mut out = Vec::new();
        for p in self
            .providers
            .iter()
            .filter(|p| p.enabled && p.verified && !p.models.is_empty())
        {
            for m in &p.models {
                out.push((p, m.as_str()));
            }
        }
        out
    }

    /// Validates whether `target` currently points to an enabled verified API model or enabled CLI.
    pub fn is_target_available(&self, target: &DefaultAiTarget) -> bool {
        match target {
            DefaultAiTarget::Api { provider_id, model } => self.providers.iter().any(|p| {
                p.id == *provider_id
                    && p.enabled
                    && p.verified
                    && p.models.iter().any(|m| m == model)
            }),
            DefaultAiTarget::Cli { agent_id } => self
                .cli_agents
                .iter()
                .any(|a| a.id == *agent_id && a.enabled),
        }
    }

    /// Resolves the active default target: uses `default_target` if still available,
    /// otherwise falls back to the first verified API model, then the first enabled CLI.
    pub fn resolve_default_target(&self) -> Option<DefaultAiTarget> {
        if let Some(ref target) = self.default_target
            && self.is_target_available(target)
        {
            return Some(target.clone());
        }
        if let Some((prov, model)) = self.verified_api_models().into_iter().next() {
            return Some(DefaultAiTarget::Api {
                provider_id: prov.id.clone(),
                model: model.to_string(),
            });
        }
        self.cli_agents
            .iter()
            .find(|a| a.enabled)
            .map(|a| DefaultAiTarget::Cli {
                agent_id: a.id.clone(),
            })
    }

    /// One-time migration for legacy v1 configs: removes untouched empty built-in seed providers
    /// while preserving any provider the user actually configured or tested.
    pub fn prune_legacy_seed_providers(&mut self) -> bool {
        if self.schema_version >= Self::CURRENT_SCHEMA_VERSION {
            return false;
        }
        let legacy_ids = ["openai", "anthropic", "gemini", "deepseek", "ollama"];
        let before = self.providers.len();
        self.providers.retain(|p| {
            let is_legacy_seed = legacy_ids.contains(&p.id.as_str());
            let is_untouched = !p.verified
                && p.models.is_empty()
                && p.api_key.as_deref().is_none_or(|k| k.trim().is_empty())
                && p.proxy_url.as_deref().is_none_or(|u| u.trim().is_empty())
                && p.models_url.as_deref().is_none_or(|u| u.trim().is_empty())
                && p.extra_headers.is_empty();
            !(is_legacy_seed && is_untouched)
        });
        if self
            .selected_provider_id
            .as_deref()
            .is_some_and(|sel| !self.providers.iter().any(|p| p.id == sel))
        {
            self.selected_provider_id = self.providers.first().map(|p| p.id.clone());
        }
        self.schema_version = Self::CURRENT_SCHEMA_VERSION;
        self.providers.len() != before
    }

    /// Resolves the currently displayed provider ID, falling back to the first available provider.
    pub fn resolved_selected_provider_id(&self) -> Option<&str> {
        if let Some(ref sel) = self.selected_provider_id
            && self.providers.iter().any(|p| p.id == *sel)
        {
            return Some(sel.as_str());
        }
        self.providers.first().map(|p| p.id.as_str())
    }

    /// Selects a provider in the Master-Detail workbench and resets stale model filters.
    pub fn inspect_provider(&mut self, provider_id: &str) {
        if self.providers.iter().any(|p| p.id == provider_id) {
            self.selected_provider_id = Some(provider_id.to_string());
            self.model_search.clear();
            self.model_filter.clear();
        }
    }

    /// Removes a provider and resets stale selection/filters/default target if affected.
    pub fn remove_provider(&mut self, provider_id: &str) {
        self.providers.retain(|p| p.id != provider_id);
        if self.selected_provider_id.as_deref() == Some(provider_id) {
            self.selected_provider_id = self.providers.first().map(|p| p.id.clone());
            self.model_search.clear();
            self.model_filter.clear();
        }
        if matches!(
            &self.default_target,
            Some(DefaultAiTarget::Api { provider_id: pid, .. }) if pid == provider_id
        ) {
            self.default_target = None;
        }
    }

    /// Returns `true` when the probe being cancelled matches the resolved displayed provider.
    pub fn should_cancel_probe(&self, probing_provider_id: &str) -> bool {
        self.resolved_selected_provider_id() == Some(probing_provider_id)
    }

    /// Returns bounded combobox candidates `(provider, model_id)` matching the search query.
    pub fn search_models(&self, query: &str, limit: usize) -> Vec<(&ProviderConfig, &str)> {
        let q = query.trim().to_ascii_lowercase();
        let mut results = Vec::new();
        for provider in self.providers.iter().filter(|p| p.enabled) {
            for model in &provider.models {
                if q.is_empty()
                    || model.to_ascii_lowercase().contains(&q)
                    || provider.display_name.to_ascii_lowercase().contains(&q)
                {
                    results.push((provider, model.as_str()));
                    if results.len() >= limit {
                        return results;
                    }
                }
            }
        }
        results
    }
}
