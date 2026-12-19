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

/// Built-in provider presets for quick onboarding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProviderPreset {
    #[default]
    OpenAi,
    Anthropic,
    GoogleGemini,
    DeepSeek,
    Ollama,
    Custom,
}

impl ProviderPreset {
    pub fn label(self) -> &'static str {
        match self {
            Self::OpenAi => "OpenAI",
            Self::Anthropic => "Anthropic",
            Self::GoogleGemini => "Google Gemini",
            Self::DeepSeek => "DeepSeek",
            Self::Ollama => "Ollama (Local)",
            Self::Custom => "Custom",
        }
    }

    pub fn default_protocol(self) -> ApiProtocol {
        match self {
            Self::OpenAi | Self::DeepSeek | Self::Ollama | Self::Custom => {
                ApiProtocol::OpenAiChatCompletions
            }
            Self::Anthropic => ApiProtocol::AnthropicMessages,
            Self::GoogleGemini => ApiProtocol::GeminiGenerateContent,
        }
    }

    pub fn supported_protocols(self) -> &'static [ApiProtocol] {
        match self {
            Self::OpenAi => &[
                ApiProtocol::OpenAiChatCompletions,
                ApiProtocol::OpenAiResponses,
            ],
            Self::Anthropic => &[ApiProtocol::AnthropicMessages],
            Self::GoogleGemini => &[ApiProtocol::GeminiGenerateContent],
            Self::DeepSeek => &[ApiProtocol::OpenAiChatCompletions],
            Self::Ollama => &[ApiProtocol::OpenAiChatCompletions],
            Self::Custom => &ApiProtocol::ALL,
        }
    }

    pub fn default_endpoint(self) -> EndpointSpec {
        match self {
            Self::OpenAi => EndpointSpec::new(true, "api.openai.com", None, "/v1/chat/completions"),
            Self::Anthropic => EndpointSpec::new(true, "api.anthropic.com", None, "/v1/messages"),
            Self::GoogleGemini => EndpointSpec::new(
                true,
                "generativelanguage.googleapis.com",
                None,
                "/v1beta/models",
            ),
            Self::DeepSeek => {
                EndpointSpec::new(true, "api.deepseek.com", None, "/v1/chat/completions")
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
    pub models: Vec<String>,
    pub api_key_env: Option<String>,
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
            models,
            api_key_env: match preset {
                ProviderPreset::Ollama => None,
                ProviderPreset::OpenAi => Some("OPENAI_API_KEY".to_string()),
                ProviderPreset::Anthropic => Some("ANTHROPIC_API_KEY".to_string()),
                ProviderPreset::GoogleGemini => Some("GEMINI_API_KEY".to_string()),
                ProviderPreset::DeepSeek => Some("DEEPSEEK_API_KEY".to_string()),
                ProviderPreset::Custom => None,
            },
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
}

/// Independent external CLI agent runner kinds (separated from direct LLM providers).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CliAgentKind {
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

/// Active AI settings state with guards preventing stale selection/filter/probe bugs.
#[derive(Debug, Clone, Default)]
pub struct AiSettings {
    pub providers: Vec<ProviderConfig>,
    pub cli_agents: Vec<CliAgentConfig>,
    pub selected_provider_id: Option<String>,
    pub default_reply_model: Option<(String, String)>,
    pub model_search: String,
    pub model_filter: String,
    pub redaction_enabled: bool,
}

impl AiSettings {
    pub fn new(providers: Vec<ProviderConfig>, cli_agents: Vec<CliAgentConfig>) -> Self {
        let selected_provider_id = providers.first().map(|p| p.id.clone());
        Self {
            providers,
            cli_agents,
            selected_provider_id,
            default_reply_model: None,
            model_search: String::new(),
            model_filter: String::new(),
            redaction_enabled: true,
        }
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

    /// Removes a provider and resets stale selection/filters/default reply model if affected.
    pub fn remove_provider(&mut self, provider_id: &str) {
        self.providers.retain(|p| p.id != provider_id);
        if self.selected_provider_id.as_deref() == Some(provider_id) {
            self.selected_provider_id = self.providers.first().map(|p| p.id.clone());
            self.model_search.clear();
            self.model_filter.clear();
        }
        if let Some((ref pid, _)) = self.default_reply_model
            && pid == provider_id
        {
            self.default_reply_model = None;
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
