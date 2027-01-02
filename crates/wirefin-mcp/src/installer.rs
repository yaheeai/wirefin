//! Cross-client MCP installer and local HTTP MCP settings persistence.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};

use crate::http::DEFAULT_HTTP_PORT;

const STDIO_SERVER_NAME: &str = "wirefin";
const HTTP_SERVER_NAME: &str = "wirefin-live";

/// Which MCP transport entry to install or uninstall.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpTransportMode {
    Stdio,
    Http,
    Both,
}

impl McpTransportMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Stdio => "stdio",
            Self::Http => "http",
            Self::Both => "both",
        }
    }

    pub fn from_str_lossy(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "stdio" => Some(Self::Stdio),
            "http" | "streamable-http" => Some(Self::Http),
            "both" | "all" => Some(Self::Both),
            _ => None,
        }
    }
}

/// Supported external AI MCP clients.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpClientKind {
    DeepSeekHarness,
    ClaudeCode,
    Cursor,
    Codex,
    GeminiCli,
    Antigravity,
    ClaudeDesktop,
}

impl McpClientKind {
    pub const ALL: [McpClientKind; 7] = [
        Self::DeepSeekHarness,
        Self::ClaudeCode,
        Self::Cursor,
        Self::Codex,
        Self::GeminiCli,
        Self::Antigravity,
        Self::ClaudeDesktop,
    ];

    pub fn id(&self) -> &'static str {
        match self {
            Self::DeepSeekHarness => "dsh",
            Self::ClaudeCode => "claude-code",
            Self::Cursor => "cursor",
            Self::Codex => "codex",
            Self::GeminiCli => "gemini-cli",
            Self::Antigravity => "antigravity",
            Self::ClaudeDesktop => "claude-desktop",
        }
    }

    pub fn display_name(&self) -> &'static str {
        match self {
            Self::DeepSeekHarness => "DeepSeek Harness (DSH)",
            Self::ClaudeCode => "Claude Code",
            Self::Cursor => "Cursor",
            Self::Codex => "Codex",
            Self::GeminiCli => "Gemini CLI",
            Self::Antigravity => "Antigravity",
            Self::ClaudeDesktop => "Claude Desktop",
        }
    }

    pub fn from_id(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "dsh" | "deepseek-harness" | "deepseek_harness" | "deepseek" => {
                Some(Self::DeepSeekHarness)
            }
            "claude-code" | "claude_code" | "claude" => Some(Self::ClaudeCode),
            "cursor" => Some(Self::Cursor),
            "codex" => Some(Self::Codex),
            "gemini-cli" | "gemini_cli" | "gemini" => Some(Self::GeminiCli),
            "antigravity" | "agy" => Some(Self::Antigravity),
            "claude-desktop" | "claude_desktop" => Some(Self::ClaudeDesktop),
            _ => None,
        }
    }

    pub fn config_path(&self) -> Option<PathBuf> {
        let home = user_home_dir()?;
        Some(self.config_path_in_home(&home))
    }

    pub fn config_path_in_home(&self, home: &Path) -> PathBuf {
        match self {
            Self::DeepSeekHarness => home
                .join(".dsh")
                .join("profiles")
                .join("desktop")
                .join("cordis.patch.yml"),
            Self::ClaudeCode => home.join(".claude.json"),
            Self::Cursor => home.join(".cursor").join("mcp.json"),
            Self::Codex => home.join(".codex").join("config.toml"),
            Self::GeminiCli => home.join(".gemini").join("settings.json"),
            Self::Antigravity => home
                .join(".gemini")
                .join("antigravity")
                .join("mcp_config.json"),
            Self::ClaudeDesktop => {
                if cfg!(target_os = "macos") {
                    home.join("Library")
                        .join("Application Support")
                        .join("Claude")
                        .join("claude_desktop_config.json")
                } else if cfg!(target_os = "windows") {
                    home.join("AppData")
                        .join("Roaming")
                        .join("Claude")
                        .join("claude_desktop_config.json")
                } else {
                    home.join(".config")
                        .join("Claude")
                        .join("claude_desktop_config.json")
                }
            }
        }
    }

    fn detect_dir_in_home(&self, home: &Path) -> PathBuf {
        match self {
            Self::DeepSeekHarness => home.join(".dsh"),
            Self::ClaudeCode => home.join(".claude"),
            Self::Cursor => home.join(".cursor"),
            Self::Codex => home.join(".codex"),
            Self::GeminiCli => home.join(".gemini"),
            Self::Antigravity => home.join(".gemini").join("antigravity"),
            Self::ClaudeDesktop => self
                .config_path_in_home(home)
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| home.to_path_buf()),
        }
    }
}

/// Detection & installation status for one MCP client.
#[derive(Debug, Clone)]
pub struct McpClientStatus {
    pub kind: McpClientKind,
    pub config_path: PathBuf,
    pub detected: bool,
    pub stdio_installed: bool,
    pub http_installed: bool,
}

/// Options used when installing MCP entries or rendering copy-ready snippets.
#[derive(Debug, Clone)]
pub struct McpInstallOptions {
    pub mode: McpTransportMode,
    pub binary_path: String,
    pub http_url: String,
    pub auth_token: Option<String>,
}

/// Persisted local Wirefin MCP settings (`~/.config/wirefin/mcp.json`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpLocalSettings {
    pub http_port: u16,
    pub http_autostart: bool,
    pub http_token: String,
    pub stdio_enabled: bool,
    pub stdio_allow_capture: bool,
    pub redact_secrets: bool,
    pub custom_cli_path: String,
}

impl Default for McpLocalSettings {
    fn default() -> Self {
        Self {
            http_port: DEFAULT_HTTP_PORT,
            http_autostart: false,
            http_token: String::new(),
            stdio_enabled: true,
            stdio_allow_capture: false,
            redact_secrets: true,
            custom_cli_path: String::new(),
        }
    }
}

/// Returns `$XDG_CONFIG_HOME/wirefin/mcp.json` (if set) or `~/.config/wirefin/mcp.json`.
pub fn default_mcp_settings_path() -> Option<PathBuf> {
    default_mcp_settings_path_from(
        std::env::var("XDG_CONFIG_HOME").ok().as_deref(),
        user_home_dir(),
    )
}

fn default_mcp_settings_path_from(xdg: Option<&str>, home: Option<PathBuf>) -> Option<PathBuf> {
    if let Some(x) = xdg.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(x).join("wirefin").join("mcp.json"));
    }
    Some(home?.join(".config").join("wirefin").join("mcp.json"))
}

pub fn load_mcp_settings() -> McpLocalSettings {
    let Some(path) = default_mcp_settings_path() else {
        return McpLocalSettings::default();
    };
    load_mcp_settings_from(&path)
}

pub fn load_mcp_settings_from(path: &Path) -> McpLocalSettings {
    let Ok(raw) = fs::read_to_string(path) else {
        return McpLocalSettings::default();
    };
    let Ok(val) = serde_json::from_str::<Value>(&raw) else {
        return McpLocalSettings::default();
    };
    let mut settings = McpLocalSettings::default();
    if let Some(port) = val.get("http_port").and_then(Value::as_u64)
        && port > 0
        && port <= u16::MAX as u64
    {
        settings.http_port = port as u16;
    }
    if let Some(autostart) = val.get("http_autostart").and_then(Value::as_bool) {
        settings.http_autostart = autostart;
    }
    if let Some(token) = val.get("http_token").and_then(Value::as_str) {
        settings.http_token = token.to_string();
    }
    if let Some(stdio_enabled) = val.get("stdio_enabled").and_then(Value::as_bool) {
        settings.stdio_enabled = stdio_enabled;
    }
    if let Some(allow_cap) = val.get("stdio_allow_capture").and_then(Value::as_bool) {
        settings.stdio_allow_capture = allow_cap;
    }
    if let Some(redact) = val.get("redact_secrets").and_then(Value::as_bool) {
        settings.redact_secrets = redact;
    }
    if let Some(cli_path) = val.get("custom_cli_path").and_then(Value::as_str) {
        settings.custom_cli_path = cli_path.to_string();
    }
    settings
}

pub fn save_mcp_settings(settings: &McpLocalSettings) -> Result<PathBuf, String> {
    let path = default_mcp_settings_path()
        .ok_or_else(|| "could not determine home directory for Wirefin MCP settings".to_string())?;
    save_mcp_settings_to(&path, settings)?;
    Ok(path)
}

pub fn save_mcp_settings_to(path: &Path, settings: &McpLocalSettings) -> Result<(), String> {
    let payload = json!({
        "http_port": settings.http_port,
        "http_autostart": settings.http_autostart,
        "http_token": settings.http_token,
        "stdio_enabled": settings.stdio_enabled,
        "stdio_allow_capture": settings.stdio_allow_capture,
        "redact_secrets": settings.redact_secrets,
        "custom_cli_path": settings.custom_cli_path,
    });
    let pretty = serde_json::to_string_pretty(&payload)
        .map_err(|e| format!("failed to serialize MCP settings: {e}"))?;
    atomic_write_text(path, &format!("{pretty}\n"))
}

/// Strips Windows extended-length verbatim path prefixes (`\\?\UNC\` -> `\\`, `\\?\` -> ``).
pub fn strip_windows_verbatim_prefix(path: &str) -> String {
    if let Some(rest) = path.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = path.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        path.to_string()
    }
}

/// Resolves the best path to the `wirefin` CLI binary for stdio MCP installation.
pub fn resolve_wirefin_cli_path() -> String {
    let bin_name = if cfg!(target_os = "windows") {
        "wirefin.exe"
    } else {
        "wirefin"
    };

    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        candidates.push(dir.join(bin_name));
    }
    if let Some(home) = user_home_dir() {
        candidates.push(home.join(".local").join("bin").join(bin_name));
    }
    candidates.push(PathBuf::from("/opt/homebrew/bin").join(bin_name));
    candidates.push(PathBuf::from("/usr/local/bin").join(bin_name));

    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            candidates.push(dir.join(bin_name));
        }
    }

    for cand in candidates {
        if cand.is_file() {
            let resolved = cand
                .canonicalize()
                .unwrap_or(cand)
                .to_string_lossy()
                .into_owned();
            return strip_windows_verbatim_prefix(&resolved);
        }
    }

    "wirefin".to_string()
}

pub fn detect_mcp_clients() -> Vec<McpClientStatus> {
    let Some(home) = user_home_dir() else {
        return Vec::new();
    };
    detect_mcp_clients_in_home(&home)
}

pub fn detect_mcp_clients_in_home(home: &Path) -> Vec<McpClientStatus> {
    McpClientKind::ALL
        .into_iter()
        .map(|kind| {
            let config_path = kind.config_path_in_home(home);
            let detected = config_path.exists() || kind.detect_dir_in_home(home).exists();
            let (stdio_installed, http_installed) = inspect_installed_state(&config_path, kind);
            McpClientStatus {
                kind,
                config_path,
                detected,
                stdio_installed,
                http_installed,
            }
        })
        .collect()
}

pub fn install_mcp_for_client(
    kind: McpClientKind,
    opts: &McpInstallOptions,
) -> Result<PathBuf, String> {
    let path = kind
        .config_path()
        .ok_or_else(|| format!("could not resolve config path for {}", kind.display_name()))?;
    install_mcp_at(&path, kind, opts)?;
    Ok(path)
}

/// Shared error for a missing or malformed HTTP Bearer token.
pub const BEARER_TOKEN_REQUIRED: &str = "HTTP MCP requires a Bearer token of visible ASCII characters without spaces (--token or WIREFIN_MCP_TOKEN)";

pub fn install_mcp_at(
    path: &Path,
    kind: McpClientKind,
    opts: &McpInstallOptions,
) -> Result<(), String> {
    if !matches!(opts.mode, McpTransportMode::Stdio) && normalized_token(&opts.auth_token).is_none()
    {
        return Err(BEARER_TOKEN_REQUIRED.into());
    }
    backup_if_exists(path)?;
    match kind {
        McpClientKind::DeepSeekHarness => install_dsh_yaml(path, opts),
        McpClientKind::Codex => install_codex_toml(path, opts),
        _ => install_json_client(path, kind, opts),
    }
}

pub fn uninstall_mcp_for_client(
    kind: McpClientKind,
    mode: McpTransportMode,
) -> Result<PathBuf, String> {
    let path = kind
        .config_path()
        .ok_or_else(|| format!("could not resolve config path for {}", kind.display_name()))?;
    uninstall_mcp_at(&path, kind, mode)?;
    Ok(path)
}

pub fn uninstall_mcp_at(
    path: &Path,
    kind: McpClientKind,
    mode: McpTransportMode,
) -> Result<(), String> {
    if !path.exists() {
        return Ok(());
    }
    backup_if_exists(path)?;
    match kind {
        McpClientKind::DeepSeekHarness => uninstall_dsh_yaml(path, mode),
        McpClientKind::Codex => uninstall_codex_toml(path, mode),
        _ => uninstall_json_client(path, mode),
    }
}

/// Renders the exact format snippet (JSON, TOML, or YAML) for a specific client or generic JSON.
pub fn render_client_config_preview(
    kind: Option<McpClientKind>,
    opts: &McpInstallOptions,
) -> (&'static str, String) {
    match kind {
        Some(McpClientKind::DeepSeekHarness) => ("YAML", render_dsh_yaml_snippet(opts)),
        Some(McpClientKind::Codex) => ("TOML", render_codex_toml_snippet(opts)),
        Some(client) => {
            let mut servers = Map::new();
            if matches!(opts.mode, McpTransportMode::Stdio | McpTransportMode::Both) {
                servers.insert(STDIO_SERVER_NAME.to_string(), build_stdio_json_entry(opts));
            }
            if matches!(opts.mode, McpTransportMode::Http | McpTransportMode::Both) {
                servers.insert(
                    HTTP_SERVER_NAME.to_string(),
                    build_http_json_entry(client, opts),
                );
            }
            let text = serde_json::to_string_pretty(&json!({ "mcpServers": servers }))
                .unwrap_or_else(|_| "{}".to_string());
            ("JSON", text)
        }
        None => ("JSON", render_mcp_json_snippet(opts)),
    }
}

pub fn render_dsh_yaml_snippet(opts: &McpInstallOptions) -> String {
    let mut blocks = Vec::new();
    if matches!(opts.mode, McpTransportMode::Stdio | McpTransportMode::Both) {
        blocks.push(format!(
            "{DSH_STDIO_BEGIN}\n{}\n{DSH_STDIO_END}",
            build_dsh_stdio_yaml(opts)
        ));
    }
    if matches!(opts.mode, McpTransportMode::Http | McpTransportMode::Both) {
        blocks.push(format!(
            "{DSH_HTTP_BEGIN}\n{}\n{DSH_HTTP_END}",
            build_dsh_http_yaml(opts)
        ));
    }
    blocks.join("\n")
}

pub fn render_codex_toml_snippet(opts: &McpInstallOptions) -> String {
    let mut out = String::new();
    if matches!(opts.mode, McpTransportMode::Stdio | McpTransportMode::Both) {
        out.push_str("[mcp_servers.wirefin]\n");
        out.push_str(&format!(
            "command = \"{}\"\n",
            toml_escape(&opts.binary_path)
        ));
        out.push_str("args = [\"mcp\", \"--stdio\"]\n");
    }
    if matches!(opts.mode, McpTransportMode::Http | McpTransportMode::Both) {
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str("[mcp_servers.wirefin-live]\n");
        out.push_str(&format!("url = \"{}\"\n", toml_escape(&opts.http_url)));
        if let Some(tok) = normalized_token(&opts.auth_token) {
            out.push_str("\n[mcp_servers.wirefin-live.http_headers]\n");
            out.push_str(&format!(
                "Authorization = \"Bearer {}\"\n",
                toml_escape(tok)
            ));
        }
    }
    out.trim_end().to_string()
}

pub fn render_mcp_json_snippet(opts: &McpInstallOptions) -> String {
    let mut servers = Map::new();
    if matches!(opts.mode, McpTransportMode::Stdio | McpTransportMode::Both) {
        servers.insert(STDIO_SERVER_NAME.to_string(), build_stdio_json_entry(opts));
    }
    if matches!(opts.mode, McpTransportMode::Http | McpTransportMode::Both) {
        servers.insert(
            HTTP_SERVER_NAME.to_string(),
            build_http_json_entry(McpClientKind::ClaudeCode, opts),
        );
    }
    serde_json::to_string_pretty(&json!({ "mcpServers": servers }))
        .unwrap_or_else(|_| "{}".to_string())
}

pub fn render_claude_cli_commands(opts: &McpInstallOptions) -> String {
    render_claude_cli_commands_for_platform(opts, cfg!(target_os = "windows"))
}

fn render_claude_cli_commands_for_platform(opts: &McpInstallOptions, is_windows: bool) -> String {
    let quote = |s: &str| {
        if is_windows {
            windows_quote(s)
        } else {
            shell_quote(s)
        }
    };
    let mut lines = Vec::new();
    if matches!(opts.mode, McpTransportMode::Stdio | McpTransportMode::Both) {
        lines.push(format!(
            "claude mcp add {STDIO_SERVER_NAME} -- {} mcp --stdio",
            quote(&opts.binary_path)
        ));
    }
    if matches!(opts.mode, McpTransportMode::Http | McpTransportMode::Both) {
        let mut cmd = format!(
            "claude mcp add --transport http {HTTP_SERVER_NAME} {}",
            quote(&opts.http_url)
        );
        if let Some(tok) = normalized_token(&opts.auth_token) {
            cmd.push_str(&format!(
                " --header {}",
                quote(&format!("Authorization: Bearer {tok}"))
            ));
        }
        lines.push(cmd);
    }
    lines.join("\n")
}

fn windows_quote(s: &str) -> String {
    if s.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(b, b'/' | b'\\' | b'.' | b'_' | b'-' | b':' | b'[' | b']')
    }) {
        s.to_string()
    } else {
        format!("\"{}\"", s.replace('"', "\\\""))
    }
}

/// Generates 32 lowercase hexadecimal characters (128 bits of entropy on Unix via `/dev/urandom`).
pub fn generate_random_token() -> Result<String, String> {
    let mut bytes = [0u8; 16];
    getrandom::getrandom(&mut bytes).map_err(|_| "System randomness unavailable".to_string())?;
    let mut out = String::with_capacity(32);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    Ok(out)
}

// -----------------------------------------------------------------------------
// Internal helpers
// -----------------------------------------------------------------------------

fn user_home_dir() -> Option<PathBuf> {
    if let Some(home) = std::env::var_os("HOME")
        && !home.is_empty()
    {
        return Some(PathBuf::from(home));
    }
    if let Some(profile) = std::env::var_os("USERPROFILE")
        && !profile.is_empty()
    {
        return Some(PathBuf::from(profile));
    }
    None
}

/// Trims a Bearer token and rejects values the HTTP server would refuse
/// (empty, or containing whitespace, control or non-ASCII bytes).
pub fn normalize_bearer_token(token: &str) -> Option<&str> {
    let token = token.trim();
    (!token.is_empty() && token.bytes().all(|b| b.is_ascii_graphic())).then_some(token)
}

fn normalized_token(token: &Option<String>) -> Option<&str> {
    token.as_deref().and_then(normalize_bearer_token)
}

fn shell_quote(s: &str) -> String {
    if s.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b':' | b'[' | b']')
    }) {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

fn build_stdio_json_entry(opts: &McpInstallOptions) -> Value {
    json!({
        "command": opts.binary_path,
        "args": ["mcp", "--stdio"],
    })
}

fn build_http_json_entry(kind: McpClientKind, opts: &McpInstallOptions) -> Value {
    let mut obj = Map::new();
    match kind {
        McpClientKind::Antigravity => {
            obj.insert(
                "serverUrl".to_string(),
                Value::String(opts.http_url.clone()),
            );
        }
        _ => {
            obj.insert("type".to_string(), Value::String("http".to_string()));
            obj.insert("url".to_string(), Value::String(opts.http_url.clone()));
        }
    }
    if let Some(tok) = normalized_token(&opts.auth_token) {
        let mut headers = Map::new();
        headers.insert(
            "Authorization".to_string(),
            Value::String(format!("Bearer {tok}")),
        );
        obj.insert("headers".to_string(), Value::Object(headers));
    }
    Value::Object(obj)
}

fn inspect_installed_state(path: &Path, kind: McpClientKind) -> (bool, bool) {
    let Ok(raw) = fs::read_to_string(path) else {
        return (false, false);
    };
    match kind {
        McpClientKind::DeepSeekHarness => {
            let mut stdio = false;
            let mut http = false;
            for line in raw.lines() {
                let trimmed = line.trim();
                let after_dash = trimmed.strip_prefix('-').map(str::trim).unwrap_or(trimmed);
                if let Some(rest) = after_dash.strip_prefix("id:") {
                    let val = rest.trim().trim_matches('"').trim_matches('\'');
                    if val == "mcp-wirefin" {
                        stdio = true;
                    } else if val == "mcp-wirefin-live" {
                        http = true;
                    }
                }
            }
            (stdio, http)
        }
        McpClientKind::Codex => {
            let mut stdio = false;
            let mut http = false;
            for line in raw.lines() {
                if let Some(header) = parse_toml_table_header(line) {
                    if header == "mcp_servers.wirefin" || header == r#"mcp_servers."wirefin""# {
                        stdio = true;
                    }
                    if header == "mcp_servers.wirefin-live"
                        || header == r#"mcp_servers."wirefin-live""#
                    {
                        http = true;
                    }
                }
            }
            (stdio, http)
        }
        _ => {
            let Ok(val) = serde_json::from_str::<Value>(&raw) else {
                return (false, false);
            };
            let servers = val.get("mcpServers").and_then(Value::as_object);
            let stdio = servers.is_some_and(|m| m.contains_key(STDIO_SERVER_NAME));
            let http = servers.is_some_and(|m| m.contains_key(HTTP_SERVER_NAME));
            (stdio, http)
        }
    }
}

fn install_json_client(
    path: &Path,
    kind: McpClientKind,
    opts: &McpInstallOptions,
) -> Result<(), String> {
    let mut root = read_json_object_or_empty(path)?;
    let servers_val = root
        .entry("mcpServers".to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    let servers = servers_val
        .as_object_mut()
        .ok_or_else(|| format!("'mcpServers' in {} is not a JSON object", path.display()))?;

    if matches!(opts.mode, McpTransportMode::Stdio | McpTransportMode::Both) {
        servers.insert(STDIO_SERVER_NAME.to_string(), build_stdio_json_entry(opts));
    }
    if matches!(opts.mode, McpTransportMode::Http | McpTransportMode::Both) {
        servers.insert(
            HTTP_SERVER_NAME.to_string(),
            build_http_json_entry(kind, opts),
        );
    }

    let pretty = serde_json::to_string_pretty(&Value::Object(root))
        .map_err(|e| format!("failed to serialize JSON config: {e}"))?;
    atomic_write_text(path, &format!("{pretty}\n"))
}

fn uninstall_json_client(path: &Path, mode: McpTransportMode) -> Result<(), String> {
    let mut root = read_json_object_or_empty(path)?;
    if let Some(servers) = root.get_mut("mcpServers").and_then(Value::as_object_mut) {
        if matches!(mode, McpTransportMode::Stdio | McpTransportMode::Both) {
            servers.remove(STDIO_SERVER_NAME);
        }
        if matches!(mode, McpTransportMode::Http | McpTransportMode::Both) {
            servers.remove(HTTP_SERVER_NAME);
        }
    }
    let pretty = serde_json::to_string_pretty(&Value::Object(root))
        .map_err(|e| format!("failed to serialize JSON config: {e}"))?;
    atomic_write_text(path, &format!("{pretty}\n"))
}

fn read_json_object_or_empty(path: &Path) -> Result<Map<String, Value>, String> {
    if !path.exists() {
        return Ok(Map::new());
    }
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
    if raw.trim().is_empty() {
        return Ok(Map::new());
    }
    let val: Value = serde_json::from_str(&raw)
        .map_err(|e| format!("failed to parse JSON '{}': {e}", path.display()))?;
    match val {
        Value::Object(map) => Ok(map),
        _ => Err(format!("expected root JSON object in '{}'", path.display())),
    }
}

fn strip_toml_inline_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double {
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            '#' => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn parse_toml_table_header(line: &str) -> Option<&str> {
    let trimmed = strip_toml_inline_comment(line).trim();
    if let Some(inner) = trimmed
        .strip_prefix("[[")
        .and_then(|s| s.strip_suffix("]]"))
    {
        Some(inner.trim())
    } else if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        Some(inner.trim())
    } else {
        None
    }
}

fn is_wirefin_codex_section(header: &str, remove_stdio: bool, remove_http: bool) -> bool {
    if remove_stdio
        && (header == "mcp_servers.wirefin"
            || header == r#"mcp_servers."wirefin""#
            || header.starts_with("mcp_servers.wirefin.")
            || header.starts_with(r#"mcp_servers."wirefin"."#))
    {
        return true;
    }
    if remove_http
        && (header == "mcp_servers.wirefin-live"
            || header == r#"mcp_servers."wirefin-live""#
            || header.starts_with("mcp_servers.wirefin-live.")
            || header.starts_with(r#"mcp_servers."wirefin-live"."#))
    {
        return true;
    }
    false
}

fn strip_codex_sections(content: &str, remove_stdio: bool, remove_http: bool) -> String {
    let mut kept = Vec::new();
    let mut skipping = false;

    for line in content.lines() {
        if let Some(header) = parse_toml_table_header(line) {
            skipping = is_wirefin_codex_section(header, remove_stdio, remove_http);
            if skipping {
                continue;
            }
        }
        if !skipping {
            kept.push(line);
        }
    }

    // Trim trailing blank lines for clean appending.
    while kept.last().is_some_and(|l| l.trim().is_empty()) {
        kept.pop();
    }

    let mut out = kept.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    out
}

const DSH_STDIO_BEGIN: &str = "# wirefin-mcp:stdio:begin";
const DSH_STDIO_END: &str = "# wirefin-mcp:stdio:end";
const DSH_HTTP_BEGIN: &str = "# wirefin-mcp:http:begin";
const DSH_HTTP_END: &str = "# wirefin-mcp:http:end";

fn yaml_quote(s: &str) -> String {
    format!("\"{}\"", toml_escape(s))
}

fn build_dsh_stdio_yaml(opts: &McpInstallOptions) -> String {
    format!(
        "- insert:\n    - id: mcp-wirefin\n      name: '@deepseek-ai/dsh-mcp-client'\n      config:\n        serverName: wirefin\n        transport: stdio\n        command: {}\n        args: [\"mcp\", \"--stdio\"]",
        yaml_quote(&opts.binary_path)
    )
}

fn build_dsh_http_yaml(opts: &McpInstallOptions) -> String {
    let mut out = format!(
        "- insert:\n    - id: mcp-wirefin-live\n      name: '@deepseek-ai/dsh-mcp-client'\n      config:\n        serverName: wirefin-live\n        transport: streamable-http\n        url: {}",
        yaml_quote(&opts.http_url)
    );
    if let Some(tok) = normalized_token(&opts.auth_token) {
        out.push_str(&format!(
            "\n        headers:\n          Authorization: {}",
            yaml_quote(&format!("Bearer {tok}"))
        ));
    }
    out
}

fn strip_dsh_marked_blocks(content: &str, remove_stdio: bool, remove_http: bool) -> String {
    let lines: Vec<&str> = content.lines().collect();
    let mut out = String::new();
    let mut i = 0;

    while i < lines.len() {
        let trimmed = lines[i].trim();
        let end_marker = if remove_stdio && trimmed == DSH_STDIO_BEGIN {
            Some(DSH_STDIO_END)
        } else if remove_http && trimmed == DSH_HTTP_BEGIN {
            Some(DSH_HTTP_END)
        } else {
            None
        };
        if let Some(marker) = end_marker
            && let Some(rel_end) = lines[i + 1..].iter().position(|l| l.trim() == marker)
        {
            i = i + 1 + rel_end + 1;
            continue;
        }
        out.push_str(lines[i]);
        out.push('\n');
        i += 1;
    }

    while out.ends_with("\n\n\n") {
        out.pop();
    }
    let cleaned = strip_dsh_unmarked_blocks(&out, remove_stdio, remove_http);
    if cleaned.trim().is_empty() {
        String::new()
    } else {
        cleaned
    }
}

/// Strips legacy or manually pasted unmarked DSH `- insert:` YAML blocks whose only item is
/// `- id: mcp-wirefin` (stdio) or `- id: mcp-wirefin-live` (http), preserving all other blocks.
fn strip_dsh_unmarked_blocks(content: &str, remove_stdio: bool, remove_http: bool) -> String {
    if !remove_stdio && !remove_http {
        return content.to_string();
    }
    let lines: Vec<&str> = content.lines().collect();
    let mut out = String::new();
    let mut i = 0;

    while i < lines.len() {
        let trimmed = lines[i].trim();
        let is_top_insert =
            !lines[i].starts_with(' ') && !lines[i].starts_with('\t') && trimmed == "- insert:";
        if is_top_insert {
            // Find the end of this top-level `- insert:` block (next non-indented non-empty line).
            let mut end = i + 1;
            while end < lines.len() {
                let l = lines[end];
                if !l.trim().is_empty() && !l.starts_with(' ') && !l.starts_with('\t') {
                    break;
                }
                end += 1;
            }
            // Collect all `- id: ...` lines inside this block.
            let ids: Vec<&str> = lines[i + 1..end]
                .iter()
                .filter_map(|l| l.trim().strip_prefix("- id:").map(str::trim))
                .map(|id| id.trim_matches(['"', '\'']))
                .collect();
            let all_matching_wirefin = !ids.is_empty()
                && ids.iter().all(|id| {
                    (remove_stdio && *id == "mcp-wirefin")
                        || (remove_http && *id == "mcp-wirefin-live")
                });
            if all_matching_wirefin {
                i = end;
                continue;
            }
        }
        out.push_str(lines[i]);
        out.push('\n');
        i += 1;
    }

    while out.ends_with("\n\n\n") {
        out.pop();
    }
    out
}

fn install_dsh_yaml(path: &Path, opts: &McpInstallOptions) -> Result<(), String> {
    let existing = if path.exists() {
        fs::read_to_string(path).map_err(|e| format!("failed to read '{}': {e}", path.display()))?
    } else {
        String::new()
    };

    let write_stdio = matches!(opts.mode, McpTransportMode::Stdio | McpTransportMode::Both);
    let write_http = matches!(opts.mode, McpTransportMode::Http | McpTransportMode::Both);
    let mut out = strip_dsh_marked_blocks(&existing, write_stdio, write_http);

    if write_stdio {
        if !out.is_empty() && !out.ends_with("\n\n") {
            out.push('\n');
        }
        out.push_str(DSH_STDIO_BEGIN);
        out.push('\n');
        out.push_str(&build_dsh_stdio_yaml(opts));
        out.push('\n');
        out.push_str(DSH_STDIO_END);
        out.push('\n');
    }
    if write_http {
        if !out.is_empty() && !out.ends_with("\n\n") {
            out.push('\n');
        }
        out.push_str(DSH_HTTP_BEGIN);
        out.push('\n');
        out.push_str(&build_dsh_http_yaml(opts));
        out.push('\n');
        out.push_str(DSH_HTTP_END);
        out.push('\n');
    }

    atomic_write_text(path, &out)
}

fn uninstall_dsh_yaml(path: &Path, mode: McpTransportMode) -> Result<(), String> {
    let existing = fs::read_to_string(path)
        .map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
    let remove_stdio = matches!(mode, McpTransportMode::Stdio | McpTransportMode::Both);
    let remove_http = matches!(mode, McpTransportMode::Http | McpTransportMode::Both);
    let out = strip_dsh_marked_blocks(&existing, remove_stdio, remove_http);
    atomic_write_text(path, &out)
}

fn toml_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn install_codex_toml(path: &Path, opts: &McpInstallOptions) -> Result<(), String> {
    let existing = if path.exists() {
        fs::read_to_string(path).map_err(|e| format!("failed to read '{}': {e}", path.display()))?
    } else {
        String::new()
    };

    let remove_stdio = matches!(opts.mode, McpTransportMode::Stdio | McpTransportMode::Both);
    let remove_http = matches!(opts.mode, McpTransportMode::Http | McpTransportMode::Both);

    let mut out = strip_codex_sections(&existing, remove_stdio, remove_http);

    if remove_stdio {
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str("[mcp_servers.wirefin]\n");
        out.push_str(&format!(
            "command = \"{}\"\n",
            toml_escape(&opts.binary_path)
        ));
        out.push_str("args = [\"mcp\", \"--stdio\"]\n");
    }

    if remove_http {
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str("[mcp_servers.wirefin-live]\n");
        out.push_str(&format!("url = \"{}\"\n", toml_escape(&opts.http_url)));
        if let Some(tok) = normalized_token(&opts.auth_token) {
            out.push_str("\n[mcp_servers.wirefin-live.http_headers]\n");
            out.push_str(&format!(
                "Authorization = \"Bearer {}\"\n",
                toml_escape(tok)
            ));
        }
    }

    atomic_write_text(path, &out)
}

fn uninstall_codex_toml(path: &Path, mode: McpTransportMode) -> Result<(), String> {
    let existing = fs::read_to_string(path)
        .map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
    let remove_stdio = matches!(mode, McpTransportMode::Stdio | McpTransportMode::Both);
    let remove_http = matches!(mode, McpTransportMode::Http | McpTransportMode::Both);
    let out = strip_codex_sections(&existing, remove_stdio, remove_http);
    atomic_write_text(path, &out)
}

fn backup_if_exists(path: &Path) -> Result<(), String> {
    if !path.exists() {
        return Ok(());
    }
    let backup = PathBuf::from(format!("{}.wirefin.bak", path.display()));
    if backup.exists() {
        return Ok(());
    }
    let mut input = fs::File::open(path).map_err(|e| e.to_string())?;
    let mut tmp = tempfile::NamedTempFile::new_in(
        path.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new(".")),
    )
    .map_err(|e| e.to_string())?;
    std::io::copy(&mut input, &mut tmp).map_err(|e| e.to_string())?;
    tmp.persist_noclobber(&backup).map_err(|e| e.to_string())?;
    Ok(())
}

fn atomic_write_text(path: &Path, content: &str) -> Result<(), String> {
    use std::io::Write;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    // Client files may contain Bearer tokens. Create owner-only from the first byte.
    let mut tmp = tempfile::NamedTempFile::new_in(parent).map_err(|e| e.to_string())?;
    tmp.write_all(content.as_bytes())
        .map_err(|e| e.to_string())?;
    tmp.persist(path).map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_codex_preserves_array_tables_and_commented_headers() {
        let input = r#"[mcp_servers.wirefin]
command = "wirefin"
args = ["mcp", "--stdio"]

[[projects]]
path = "/work/app"

[profiles.work] # user comment
model = "o4-mini"
"#;
        let stripped = strip_codex_sections(input, true, true);
        assert!(!stripped.contains("[mcp_servers.wirefin]"));
        assert!(stripped.contains("[[projects]]"));
        assert!(stripped.contains("path = \"/work/app\""));
        assert!(stripped.contains("[profiles.work] # user comment"));
        assert!(stripped.contains("model = \"o4-mini\""));
    }

    #[test]
    fn strip_windows_verbatim_prefix_handles_drive_and_unc() {
        assert_eq!(
            strip_windows_verbatim_prefix(r"\\?\C:\Program Files\Wirefin\wirefin.exe"),
            r"C:\Program Files\Wirefin\wirefin.exe"
        );
        assert_eq!(
            strip_windows_verbatim_prefix(r"\\?\UNC\server\share\wirefin.exe"),
            r"\\server\share\wirefin.exe"
        );
        assert_eq!(
            strip_windows_verbatim_prefix("/usr/local/bin/wirefin"),
            "/usr/local/bin/wirefin"
        );
    }

    #[test]
    fn strip_dsh_unclosed_marker_does_not_wipe_rest_of_file() {
        let input = "- id: before\n# wirefin-mcp:stdio:begin\n- id: orphan\n- id: keep-me\n";
        let out = strip_dsh_marked_blocks(input, true, false);
        assert!(out.contains("- id: keep-me"));
        assert!(out.contains("- id: orphan"));

        let opts = McpInstallOptions {
            mode: McpTransportMode::Stdio,
            binary_path: "/usr/local/bin/wirefin".to_string(),
            http_url: "http://127.0.0.1:17890/mcp".to_string(),
            auth_token: None,
        };
        let snippet = render_dsh_yaml_snippet(&opts);
        assert!(snippet.contains(DSH_STDIO_BEGIN));
        assert!(snippet.contains(DSH_STDIO_END));
    }

    #[test]
    fn claude_cli_commands_use_double_quotes_on_windows() {
        let opts = McpInstallOptions {
            mode: McpTransportMode::Both,
            binary_path: r"C:\Program Files\Wirefin\wirefin.exe".to_string(),
            http_url: "http://127.0.0.1:17890/mcp".to_string(),
            auth_token: Some("tok123".to_string()),
        };
        let win_cmds = render_claude_cli_commands_for_platform(&opts, true);
        assert!(win_cmds.contains(r#""C:\Program Files\Wirefin\wirefin.exe""#));
        assert!(win_cmds.contains(r#""Authorization: Bearer tok123""#));
        assert!(!win_cmds.contains('\''));
    }

    #[test]
    fn mcp_settings_path_honors_xdg_config_home() {
        let p = default_mcp_settings_path_from(
            Some("/tmp/custom-xdg"),
            Some(PathBuf::from("/home/alice")),
        )
        .unwrap();
        assert_eq!(
            p,
            PathBuf::from("/tmp/custom-xdg")
                .join("wirefin")
                .join("mcp.json")
        );
    }

    #[test]
    fn strip_dsh_removes_legacy_unmarked_wirefin_blocks_without_touching_others() {
        let yaml = "\
- insert:
    - id: other-tool
      name: '@corp/other'

- insert:
    - id: mcp-wirefin
      name: '@deepseek-ai/dsh-mcp-client'
      config:
        serverName: wirefin
        transport: stdio

- insert:
    - id: keep-after
      name: '@corp/after'
";
        let out = strip_dsh_marked_blocks(yaml, true, false);
        assert!(out.contains("id: other-tool"));
        assert!(out.contains("id: keep-after"));
        assert!(!out.contains("id: mcp-wirefin"));
    }

    #[test]
    fn bearer_token_matches_what_the_http_server_accepts() {
        assert_eq!(normalize_bearer_token("  tok123\n"), Some("tok123"));
        for bad in ["", "   ", "tok 123", "tok\n123", "tok\t123", "令牌"] {
            assert_eq!(normalize_bearer_token(bad), None, "{bad:?}");
        }
        let dir = tempfile::tempdir().unwrap();
        let opts = McpInstallOptions {
            mode: McpTransportMode::Http,
            binary_path: "wirefin".to_string(),
            http_url: "http://127.0.0.1:17890/mcp".to_string(),
            auth_token: Some("tok 123".to_string()),
        };
        let path = dir.path().join("mcp.json");
        assert!(install_mcp_at(&path, McpClientKind::Cursor, &opts).is_err());
        assert!(!path.exists());
    }

    #[test]
    fn generate_random_token_produces_distinct_32_hex_tokens() {
        let a = generate_random_token().unwrap();
        let b = generate_random_token().unwrap();
        assert_eq!(a.len(), 32);
        assert_eq!(b.len(), 32);
        assert!(a.bytes().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
    }
}
