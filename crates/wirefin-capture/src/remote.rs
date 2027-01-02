//! Transport-agnostic zero-deployment SSH remote packet capture abstraction.
//!
//! Designed so external SSH hosts (such as Motty's session pool) can plug directly
//! into [`RemoteExecTransport`] without coupling to the local `ssh` CLI binary.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::io::Read;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use wirefin_core::{CoreError, HostContainerCatalog, RawPacket};

#[cfg(feature = "ebpf-remote")]
use crate::ebpf_remote::{
    EbpfEngineKind, MAX_KEYLOG_QUEUE_LINES, RemoteEbpfCapability, RemoteEbpfConfig,
    build_remote_ebpf_capture_command, cleanup_remote_temp_file, default_local_ebpf_probe_hint,
    discover_local_ebpf_probe, inject_ebpf_probe_to_shm, parse_kernel_version_ok,
};
#[cfg(not(feature = "ebpf-remote"))]
const MAX_KEYLOG_QUEUE_LINES: usize = 4096;
use crate::pcap_stream::StreamingPcapReader;
use crate::platform::InterfaceInfo;
use crate::source::{CaptureStatus, PacketSource};

const MAX_QUEUE_PACKETS: usize = 65_536;
const PROBE_TIMEOUT: Duration = Duration::from_secs(15);
const CONTAINER_CATALOG_TIMEOUT: Duration = Duration::from_secs(5);

/// Optional jump host (bastion) SSH connection parameters.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SshJumpConfig {
    pub host: String,
    pub port: Option<u16>,
    pub username: Option<String>,
    pub identity_file: Option<String>,
}

impl SshJumpConfig {
    /// Parses a jump spec such as `"bastion"`, `"ops@jump"`, or `"ops@jump:2222"`.
    pub fn from_spec(spec: &str) -> Option<Self> {
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            return None;
        }
        let parsed = SshTargetConfig::parse_target_spec(trimmed);
        if parsed.host.is_empty() {
            return None;
        }
        Some(Self {
            host: parsed.host,
            port: parsed.port,
            username: parsed.username,
            identity_file: None,
        })
    }

    /// Formats as `[user@]host[:port]` suitable for `-J`.
    pub fn to_jump_spec(&self) -> String {
        let mut out = String::new();
        if let Some(user) = self.username.as_deref().filter(|u| !u.is_empty()) {
            out.push_str(user);
            out.push('@');
        }
        if self.host.contains(':') && !self.host.starts_with('[') {
            out.push('[');
            out.push_str(&self.host);
            out.push(']');
        } else {
            out.push_str(&self.host);
        }
        if let Some(port) = self.port {
            out.push(':');
            out.push_str(&port.to_string());
        }
        out
    }
}

/// Target host connection parameters for a remote SSH capture session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshTargetConfig {
    pub host: String,
    pub port: Option<u16>,
    pub username: Option<String>,
    pub identity_file: Option<String>,
    pub proxy_jump: Option<String>,
    pub jump: Option<SshJumpConfig>,
    pub use_ssh_config: bool,
    pub label: Option<String>,
}

impl Default for SshTargetConfig {
    fn default() -> Self {
        Self {
            host: String::new(),
            port: None,
            username: None,
            identity_file: None,
            proxy_jump: None,
            jump: None,
            use_ssh_config: true,
            label: None,
        }
    }
}

impl SshTargetConfig {
    /// Parses a target spec such as `"host"`, `"user@host"`, `"user@host:2222"`, or `"[::1]:2222"`.
    pub fn parse_target_spec(spec: &str) -> Self {
        let trimmed = spec.trim();
        let (username, host_port) = match trimmed.rsplit_once('@') {
            Some((user, rest)) if !user.is_empty() && !rest.is_empty() => {
                (Some(user.to_string()), rest)
            }
            _ => (None, trimmed),
        };

        let (host, port) = if let Some(bracketed) = host_port.strip_prefix('[') {
            if let Some((ipv6, after)) = bracketed.split_once(']') {
                let port = after.strip_prefix(':').and_then(|p| p.parse::<u16>().ok());
                (ipv6.to_string(), port)
            } else {
                (host_port.to_string(), None)
            }
        } else if let Some((h, p_str)) = host_port.rsplit_once(':') {
            // Only treat trailing `:digits` as port if `h` has no other colons (avoid bare IPv6).
            if !h.contains(':')
                && let Ok(p) = p_str.parse::<u16>()
            {
                (h.to_string(), Some(p))
            } else {
                (host_port.to_string(), None)
            }
        } else {
            (host_port.to_string(), None)
        };

        Self {
            host,
            port,
            username,
            ..Self::default()
        }
    }

    /// Resolves structured jump host parameters, falling back to parsing `proxy_jump`.
    pub fn resolved_jump(&self) -> Option<SshJumpConfig> {
        if let Some(ref jump) = self.jump
            && !jump.host.trim().is_empty()
        {
            return Some(jump.clone());
        }
        self.proxy_jump
            .as_deref()
            .and_then(SshJumpConfig::from_spec)
    }

    /// Returns a human-readable display label for the target host.
    pub fn effective_label(&self) -> String {
        if let Some(label) = self.label.as_deref().map(str::trim)
            && !label.is_empty()
        {
            return label.to_string();
        }
        let mut out = String::new();
        if let Some(user) = self.username.as_deref().filter(|u| !u.is_empty()) {
            out.push_str(user);
            out.push('@');
        }
        out.push_str(&self.host);
        if let Some(port) = self.port
            && port != 22
        {
            out.push(':');
            out.push_str(&port.to_string());
        }
        out
    }
}

/// Ephemeral runtime credentials held only in memory (never serialized to disk).
#[derive(Clone, Default)]
pub struct SshRuntimeAuth {
    pub ssh_password: Option<String>,
    pub sudo_password: Option<String>,
    pub jump_password: Option<String>,
}

impl fmt::Debug for SshRuntimeAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshRuntimeAuth")
            .field("ssh_password", &self.ssh_password.as_ref().map(|_| "***"))
            .field("sudo_password", &self.sudo_password.as_ref().map(|_| "***"))
            .field("jump_password", &self.jump_password.as_ref().map(|_| "***"))
            .finish()
    }
}

/// Privilege escalation strategy used when launching the remote capture tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RemotePrivilegeMode {
    #[default]
    Auto,
    Direct,
    Sudo,
}

/// Configuration for a remote SSH packet capture session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteCaptureConfig {
    pub target: SshTargetConfig,
    pub iface: String,
    pub bpf_filter: String,
    pub snaplen: u32,
    pub max_packets: Option<u64>,
    pub privilege_mode: RemotePrivilegeMode,
    pub exclude_ssh_session: bool,
    #[cfg(feature = "ebpf-remote")]
    pub ebpf_tls: RemoteEbpfConfig,
}

impl Default for RemoteCaptureConfig {
    fn default() -> Self {
        Self {
            target: SshTargetConfig::default(),
            iface: "any".to_string(),
            bpf_filter: String::new(),
            snaplen: 2048,
            max_packets: None,
            privilege_mode: RemotePrivilegeMode::Auto,
            exclude_ssh_session: true,
            #[cfg(feature = "ebpf-remote")]
            ebpf_tls: RemoteEbpfConfig::default(),
        }
    }
}

/// Result of probing a remote host's OS, capture tools, privileges, and network interfaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteProbeResult {
    pub hostname: String,
    pub os_hint: String,
    pub capture_tool: Option<String>,
    pub is_root: bool,
    pub can_sudo_nopasswd: bool,
    pub interfaces: Vec<InterfaceInfo>,
    #[cfg(feature = "ebpf-remote")]
    pub ebpf: RemoteEbpfCapability,
    pub edge_probe: crate::probe_remote::RemoteEdgeProbeCapability,
    /// Remote Unix wall-clock timestamp in milliseconds captured during probe (if available).
    pub remote_epoch_ms: Option<i64>,
    /// Estimated clock offset in milliseconds (`local_mid_ms - remote_epoch_ms`).
    /// Add `clock_offset_ms * 1_000_000` to remote raw timestamps to align onto local wall-clock.
    pub clock_offset_ms: Option<i64>,
}

/// Active streaming handle returned by [`RemoteExecTransport::spawn_capture_stream`].
pub struct RemoteCaptureStream {
    pub reader: Box<dyn Read + Send>,
    pub stderr_tail: Arc<Mutex<String>>,
    pub keylog_queue: Arc<Mutex<VecDeque<String>>>,
    #[cfg(feature = "ebpf-remote")]
    pub ebpf_status: Arc<Mutex<Option<String>>>,
    pub stop_fn: Box<dyn FnOnce() + Send>,
}

/// Active bidirectional streaming handle returned by [`RemoteExecTransport::spawn_duplex_stream`].
///
/// Used by `wirefin-probe` (`WFP1`) to receive compressed incremental flow/trace/anomaly batches on
/// `reader` while sending `fetch_flow` / `flush` / `stop` control commands over `writer`.
pub struct RemoteDuplexStream {
    pub writer: Box<dyn std::io::Write + Send>,
    pub reader: Box<dyn Read + Send>,
    pub stderr_tail: Arc<Mutex<String>>,
    pub stop_fn: Box<dyn FnOnce() + Send>,
}

/// Pluggable non-interactive remote command execution backend.
pub trait RemoteExecTransport: Send + Sync {
    /// Executes a short read-only command and returns `(exit_code, stdout, stderr)`.
    fn exec_once(
        &self,
        target: &SshTargetConfig,
        auth: &SshRuntimeAuth,
        remote_command: &str,
        timeout: Duration,
    ) -> Result<(i32, String, String), CoreError>;

    /// Executes a command while streaming raw binary bytes into remote `stdin`.
    ///
    /// Returns `Ok(None)` if this transport does not implement raw stdin streaming
    /// (callers fall back to chunked Base64 over `exec_once`).
    fn exec_with_stdin(
        &self,
        _target: &SshTargetConfig,
        _auth: &SshRuntimeAuth,
        _remote_command: &str,
        _stdin_bytes: &[u8],
        _timeout: Duration,
    ) -> Result<Option<(i32, String, String)>, CoreError> {
        Ok(None)
    }

    /// Launches a long-running streaming capture command whose stdout emits PCAP/PCAPNG bytes.
    fn spawn_capture_stream(
        &self,
        target: &SshTargetConfig,
        auth: &SshRuntimeAuth,
        remote_command: &str,
        initial_stdin: Option<String>,
    ) -> Result<RemoteCaptureStream, CoreError>;

    /// Launches a long-running bidirectional SSH stream keeping both `stdin` and `stdout` open.
    ///
    /// Returns `Ok(None)` when a transport does not support interactive duplex pipes.
    fn spawn_duplex_stream(
        &self,
        _target: &SshTargetConfig,
        _auth: &SshRuntimeAuth,
        _remote_command: &str,
        _initial_stdin: Option<String>,
    ) -> Result<Option<RemoteDuplexStream>, CoreError> {
        Ok(None)
    }
}

/// Safely wraps a string in POSIX single quotes (`'` -> `'\''`).
pub fn posix_shell_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Validates a remote network interface name against shell/argument injection.
pub fn validate_remote_iface(iface: &str) -> Result<&str, CoreError> {
    if iface.is_empty() || iface.len() > 64 {
        return Err(CoreError::Capture(format!(
            "invalid remote interface name length: '{}'",
            iface
        )));
    }
    if !iface
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'@' | b'/' | b'-'))
    {
        return Err(CoreError::Capture(format!(
            "invalid characters in remote interface name: '{}'",
            iface
        )));
    }
    Ok(iface)
}

/// Parses a comma-separated remote interface list, trims whitespace, deduplicates preserving order,
/// and validates each entry with [`validate_remote_iface`].
///
/// - Returns `vec!["any"]` when empty (or when no valid interface names remain).
/// - When `"any"` is listed alongside specific interfaces, keeps only the specific interfaces.
pub fn parse_remote_iface_list(raw: &str) -> Vec<String> {
    let mut specifics = Vec::new();
    let mut saw_any = false;

    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() || validate_remote_iface(trimmed).is_err() {
            continue;
        }
        if trimmed == "any" {
            saw_any = true;
            continue;
        }
        if !specifics
            .iter()
            .any(|existing: &String| existing == trimmed)
        {
            specifics.push(trimmed.to_string());
        }
    }

    if !specifics.is_empty() {
        specifics
    } else if saw_any {
        vec!["any".to_string()]
    } else {
        vec!["any".to_string()]
    }
}

/// Strictly parses and validates a comma-separated remote interface list for shell command generation.
pub(crate) fn validate_and_parse_remote_ifaces(raw: &str) -> Result<Vec<String>, CoreError> {
    if raw.trim().is_empty() {
        return Err(CoreError::Capture(
            "invalid remote interface name length: ''".to_string(),
        ));
    }

    let mut specifics = Vec::new();
    let mut saw_any = false;

    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let valid = validate_remote_iface(trimmed)?;
        if valid == "any" {
            saw_any = true;
            continue;
        }
        if !specifics.iter().any(|existing: &String| existing == valid) {
            specifics.push(valid.to_string());
        }
    }

    if !specifics.is_empty() {
        Ok(specifics)
    } else if saw_any {
        Ok(vec!["any".to_string()])
    } else {
        Err(CoreError::Capture(
            "invalid remote interface name length: ''".to_string(),
        ))
    }
}

/// Filters out benign informational `tcpdump` / `dumpcap` stderr summary lines so only
/// actionable error diagnostics remain when classifying an unexpected mid-capture EOF.
pub(crate) fn filter_benign_capture_stderr(stderr: &str) -> String {
    stderr
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .filter(|line| {
            let lower = line.to_ascii_lowercase();
            !(lower.contains("listening on")
                || lower.contains("packets captured")
                || lower.contains("packets received by filter")
                || lower.contains("packets dropped by kernel")
                || lower.starts_with("capturing on "))
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Builds the fast, read-only POSIX `sh` probe script executed over `ssh -T`.
pub fn build_remote_probe_command() -> String {
    [
        "printf 'WF_HOST:%s\\n' \"$(hostname 2>/dev/null || uname -n)\"",
        "WF_MS=$(date +%s%3N 2>/dev/null); case \"$WF_MS\" in *[!0-9]*|\"\") WF_MS=\"$(date +%s 2>/dev/null)000\" ;; esac; printf 'WF_EPOCH_MS:%s\\n' \"$WF_MS\"",
        "printf 'WF_OS:%s %s\\n' \"$(uname -s 2>/dev/null)\" \"$(uname -r 2>/dev/null)\"",
        "printf 'WF_ARCH:%s\\n' \"$(uname -m 2>/dev/null)\"",
        "if [ -d /dev/shm ] && [ -w /dev/shm ]; then if grep -qsE '^[^ ]+ /dev/shm [^ ]+ ([^ ]*,)?noexec(,| |$)' /proc/mounts 2>/dev/null; then printf 'WF_SHM:noexec\\n'; else printf 'WF_SHM:yes\\n'; fi; else printf 'WF_SHM:no\\n'; fi",
        "WF_EP=$(command -v wirefin-probe 2>/dev/null || true); [ -z \"$WF_EP\" ] && [ -x /usr/local/bin/wirefin-probe ] && WF_EP=/usr/local/bin/wirefin-probe; [ -z \"$WF_EP\" ] && [ -n \"$HOME\" ] && [ -x \"$HOME/.local/bin/wirefin-probe\" ] && WF_EP=\"$HOME/.local/bin/wirefin-probe\"; printf 'WF_EDGE_PROBE:%s\\n' \"$WF_EP\"; if [ -n \"$WF_EP\" ]; then WF_EPV=$(\"$WF_EP\" --version 2>/dev/null | head -n 1 || true); printf 'WF_EDGE_PROBE_VER:%s\\n' \"$WF_EPV\"; fi",
        #[cfg(feature = "ebpf-remote")]
        "printf 'WF_KERNEL:%s\\n' \"$(uname -r 2>/dev/null)\"",
        #[cfg(feature = "ebpf-remote")]
        "if [ -r /sys/kernel/btf/vmlinux ]; then printf 'WF_BTF:yes\\n'; else printf 'WF_BTF:no\\n'; fi",
        #[cfg(feature = "ebpf-remote")]
        "WF_WE=$(command -v wirefin-ebpf 2>/dev/null || true); printf 'WF_WF_EBPF:%s\\n' \"$WF_WE\"",
        #[cfg(feature = "ebpf-remote")]
        "WF_EC=$(command -v ecapture 2>/dev/null || true); printf 'WF_ECAPTURE:%s\\n' \"$WF_EC\"",
        #[cfg(feature = "ebpf-remote")]
        "WF_SSL=\"\"; for p in /lib/x86_64-linux-gnu/libssl.so.3 /usr/lib/x86_64-linux-gnu/libssl.so.3 /lib/aarch64-linux-gnu/libssl.so.3 /usr/lib/aarch64-linux-gnu/libssl.so.3 /usr/lib64/libssl.so.3 /usr/lib/libssl.so.3 /lib/x86_64-linux-gnu/libssl.so.1.1 /usr/lib64/libssl.so.1.1; do if [ -f \"$p\" ]; then WF_SSL=\"$p\"; break; fi; done; printf 'WF_LIBSSL:%s\\n' \"$WF_SSL\"",
        "printf 'WF_UID:%s\\n' \"$(id -u 2>/dev/null)\"",
        "WF_TD=$(command -v tcpdump 2>/dev/null || true); [ -z \"$WF_TD\" ] && [ -x /usr/sbin/tcpdump ] && WF_TD=/usr/sbin/tcpdump; [ -z \"$WF_TD\" ] && [ -x /sbin/tcpdump ] && WF_TD=/sbin/tcpdump; printf 'WF_TCPDUMP:%s\\n' \"$WF_TD\"",
        "WF_DC=$(command -v dumpcap 2>/dev/null || true); printf 'WF_DUMPCAP:%s\\n' \"$WF_DC\"",
        "if sudo -n true 2>/dev/null; then printf 'WF_SUDO_NP:yes\\n'; else printf 'WF_SUDO_NP:no\\n'; fi",
        "printf 'WF_IP_LINK_BEGIN\\n'; ip -o link show 2>/dev/null || true; printf 'WF_IP_LINK_END\\n'",
        "printf 'WF_IP_ADDR_BEGIN\\n'; ip -o addr show 2>/dev/null || true; printf 'WF_IP_ADDR_END\\n'",
        "printf 'WF_TCPDUMP_D_BEGIN\\n'; (tcpdump -D 2>/dev/null || /usr/sbin/tcpdump -D 2>/dev/null || sudo -n tcpdump -D 2>/dev/null || true); printf 'WF_TCPDUMP_D_END\\n'",
    ]
    .join("; ")
}

/// Parses stdout produced by [`build_remote_probe_command`].
pub fn parse_remote_probe_output(stdout: &str) -> RemoteProbeResult {
    let mut hostname = String::new();
    let mut os_hint = String::new();
    let mut arch = String::new();
    let mut shm_writable = false;
    let mut shm_executable = false;
    let mut remote_edge_probe: Option<String> = None;
    let mut remote_edge_probe_ver: Option<String> = None;
    #[cfg(feature = "ebpf-remote")]
    let mut kernel_release = String::new();
    #[cfg(feature = "ebpf-remote")]
    let mut btf_available = false;
    #[cfg(feature = "ebpf-remote")]
    let mut remote_wirefin_ebpf: Option<String> = None;
    #[cfg(feature = "ebpf-remote")]
    let mut remote_ecapture: Option<String> = None;
    #[cfg(feature = "ebpf-remote")]
    let mut libssl_path: Option<String> = None;
    let mut is_root = false;
    let mut tcpdump_path = String::new();
    let mut dumpcap_path = String::new();
    let mut can_sudo_nopasswd = false;
    let mut remote_epoch_ms: Option<i64> = None;

    let mut section: Option<&str> = None;
    let mut ip_link_lines = Vec::new();
    let mut ip_addr_lines = Vec::new();
    let mut tcpdump_d_lines = Vec::new();

    for line in stdout.lines() {
        let trimmed = line.trim();
        match trimmed {
            "WF_IP_LINK_BEGIN" => {
                section = Some("ip_link");
                continue;
            }
            "WF_IP_LINK_END" | "WF_IP_ADDR_END" | "WF_TCPDUMP_D_END" => {
                section = None;
                continue;
            }
            "WF_IP_ADDR_BEGIN" => {
                section = Some("ip_addr");
                continue;
            }
            "WF_TCPDUMP_D_BEGIN" => {
                section = Some("tcpdump_d");
                continue;
            }
            _ => {}
        }

        match section {
            Some("ip_link") => {
                ip_link_lines.push(trimmed);
                continue;
            }
            Some("ip_addr") => {
                ip_addr_lines.push(trimmed);
                continue;
            }
            Some("tcpdump_d") => {
                tcpdump_d_lines.push(trimmed);
                continue;
            }
            _ => {}
        }

        if let Some(val) = trimmed.strip_prefix("WF_HOST:") {
            hostname = val.trim().to_string();
        } else if let Some(val) = trimmed.strip_prefix("WF_EPOCH_MS:") {
            remote_epoch_ms = val.trim().parse::<i64>().ok();
        } else if let Some(val) = trimmed.strip_prefix("WF_OS:") {
            os_hint = val.trim().to_string();
        } else if let Some(val) = trimmed.strip_prefix("WF_ARCH:") {
            arch = val.trim().to_string();
        } else if let Some(val) = trimmed.strip_prefix("WF_SHM:") {
            let v = val.trim();
            if v.eq_ignore_ascii_case("yes") {
                shm_writable = true;
                shm_executable = true;
            } else if v.eq_ignore_ascii_case("noexec") {
                shm_writable = true;
                shm_executable = false;
            } else {
                shm_writable = false;
                shm_executable = false;
            }
        } else if let Some(val) = trimmed.strip_prefix("WF_EDGE_PROBE:") {
            let v = val.trim();
            remote_edge_probe = (!v.is_empty()).then(|| v.to_string());
        } else if let Some(val) = trimmed.strip_prefix("WF_EDGE_PROBE_VER:") {
            let v = val.trim();
            remote_edge_probe_ver = (!v.is_empty()).then(|| v.to_string());
        } else if cfg!(feature = "ebpf-remote") && trimmed.starts_with("WF_KERNEL:") {
            #[cfg(feature = "ebpf-remote")]
            {
                kernel_release = trimmed
                    .strip_prefix("WF_KERNEL:")
                    .unwrap_or("")
                    .trim()
                    .to_string();
            }
        } else if cfg!(feature = "ebpf-remote") && trimmed.starts_with("WF_BTF:") {
            #[cfg(feature = "ebpf-remote")]
            {
                btf_available = trimmed
                    .strip_prefix("WF_BTF:")
                    .unwrap_or("")
                    .trim()
                    .eq_ignore_ascii_case("yes");
            }
        } else if cfg!(feature = "ebpf-remote") && trimmed.starts_with("WF_WF_EBPF:") {
            #[cfg(feature = "ebpf-remote")]
            {
                let v = trimmed.strip_prefix("WF_WF_EBPF:").unwrap_or("").trim();
                remote_wirefin_ebpf = (!v.is_empty()).then(|| v.to_string());
            }
        } else if cfg!(feature = "ebpf-remote") && trimmed.starts_with("WF_ECAPTURE:") {
            #[cfg(feature = "ebpf-remote")]
            {
                let v = trimmed.strip_prefix("WF_ECAPTURE:").unwrap_or("").trim();
                remote_ecapture = (!v.is_empty()).then(|| v.to_string());
            }
        } else if cfg!(feature = "ebpf-remote") && trimmed.starts_with("WF_LIBSSL:") {
            #[cfg(feature = "ebpf-remote")]
            {
                let v = trimmed.strip_prefix("WF_LIBSSL:").unwrap_or("").trim();
                libssl_path = (!v.is_empty()).then(|| v.to_string());
            }
        } else if let Some(val) = trimmed.strip_prefix("WF_UID:") {
            is_root = val.trim() == "0";
        } else if let Some(val) = trimmed.strip_prefix("WF_TCPDUMP:") {
            tcpdump_path = val.trim().to_string();
        } else if let Some(val) = trimmed.strip_prefix("WF_DUMPCAP:") {
            dumpcap_path = val.trim().to_string();
        } else if let Some(val) = trimmed.strip_prefix("WF_SUDO_NP:") {
            can_sudo_nopasswd = val.trim().eq_ignore_ascii_case("yes");
        }
    }

    let capture_tool = if !tcpdump_path.is_empty() {
        Some("tcpdump".to_string())
    } else if !dumpcap_path.is_empty() {
        Some("dumpcap".to_string())
    } else {
        None
    };

    let mut ifaces: BTreeMap<String, InterfaceInfo> = BTreeMap::new();

    // Parse `ip -o link show`: e.g. `2: eth0@if3: <BROADCAST,MULTICAST,UP,LOWER_UP> ...`
    for line in ip_link_lines {
        let Some((_, rest)) = line.split_once(':') else {
            continue;
        };
        let rest = rest.trim_start();
        let Some((raw_name, after_name)) = rest.split_once(':') else {
            continue;
        };
        let name = raw_name
            .trim()
            .split('@')
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        if name.is_empty() {
            continue;
        }
        let flags_str = after_name
            .split('<')
            .nth(1)
            .and_then(|s| s.split('>').next())
            .unwrap_or("");
        let is_up = flags_str.split(',').any(|f| f == "UP");
        let is_running = flags_str
            .split(',')
            .any(|f| f == "LOWER_UP" || f == "RUNNING");
        let is_loopback = flags_str.split(',').any(|f| f == "LOOPBACK") || name == "lo";
        let label = name.clone();
        ifaces.insert(
            name.clone(),
            InterfaceInfo {
                name,
                label,
                is_loopback,
                is_up,
                is_running: is_running || is_up,
                has_address: false,
                addresses: Vec::new(),
            },
        );
    }

    // Parse `ip -o addr show`: e.g. `2: eth0 inet 10.0.0.5/24 ...`
    for line in ip_addr_lines {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 4 {
            continue;
        }
        let name = parts[1].split('@').next().unwrap_or("").trim();
        let family = parts[2];
        if family != "inet" && family != "inet6" {
            continue;
        }
        let addr = parts[3].split('/').next().unwrap_or("").trim();
        if name.is_empty() || addr.is_empty() {
            continue;
        }
        let entry = ifaces
            .entry(name.to_string())
            .or_insert_with(|| InterfaceInfo {
                name: name.to_string(),
                label: name.to_string(),
                is_loopback: name == "lo" || name == "lo0",
                is_up: true,
                is_running: true,
                has_address: false,
                addresses: Vec::new(),
            });
        if !entry.addresses.iter().any(|existing| existing == addr) {
            entry.addresses.push(addr.to_string());
        }
        entry.has_address = !entry.addresses.is_empty();
    }

    // Parse `tcpdump -D`: e.g. `1.eth0 [Up, Running, Connected]` or `5.any (Pseudo-device ...)`
    let mut saw_any = false;
    for line in tcpdump_d_lines {
        let Some((_, rest)) = line.split_once('.') else {
            continue;
        };
        let rest = rest.trim();
        let name = rest.split_whitespace().next().unwrap_or("").trim();
        if name.is_empty() {
            continue;
        }
        if name == "any" {
            saw_any = true;
        }
        let lower = rest.to_ascii_lowercase();
        let is_up = lower.contains("up") || name == "any";
        let is_running = lower.contains("running") || name == "any";
        let is_loopback = lower.contains("loopback") || name == "lo" || name == "lo0";
        let desc = rest
            .split_once('(')
            .and_then(|(_, d)| d.split_once(')').map(|(inner, _)| inner.trim()))
            .filter(|s| !s.is_empty());

        let entry = ifaces
            .entry(name.to_string())
            .or_insert_with(|| InterfaceInfo {
                name: name.to_string(),
                label: match desc {
                    Some(d) => format!("{name} ({d})"),
                    None => name.to_string(),
                },
                is_loopback,
                is_up,
                is_running,
                has_address: false,
                addresses: Vec::new(),
            });
        if let Some(d) = desc
            && entry.label == entry.name
        {
            entry.label = format!("{name} ({d})");
        }
        if is_up {
            entry.is_up = true;
        }
        if is_running {
            entry.is_running = true;
        }
        if is_loopback {
            entry.is_loopback = true;
        }
    }

    // Always offer `"any"` on Linux when tcpdump -D or Linux OS is detected.
    if !saw_any && !ifaces.contains_key("any") && os_hint.to_ascii_lowercase().contains("linux") {
        ifaces.insert(
            "any".to_string(),
            InterfaceInfo {
                name: "any".to_string(),
                label: "any (Pseudo-device that captures on all interfaces)".to_string(),
                is_loopback: false,
                is_up: true,
                is_running: true,
                has_address: false,
                addresses: Vec::new(),
            },
        );
    }

    let mut interfaces: Vec<InterfaceInfo> = ifaces.into_values().collect();
    interfaces.sort_by(|a, b| {
        let rank = |iface: &InterfaceInfo| -> (u8, u8, u8) {
            let active_non_lo = u8::from(
                !(!iface.is_loopback && iface.name != "any" && iface.is_up && iface.is_running),
            );
            let is_any = u8::from(iface.name != "any");
            let is_lo = u8::from(iface.is_loopback);
            (active_non_lo, is_lo, is_any)
        };
        rank(a).cmp(&rank(b)).then_with(|| a.name.cmp(&b.name))
    });

    let is_linux = os_hint.to_ascii_lowercase().contains("linux");
    let edge_probe = crate::probe_remote::RemoteEdgeProbeCapability {
        is_linux,
        arch: arch.clone(),
        remote_probe_path: remote_edge_probe,
        remote_probe_version: remote_edge_probe_ver,
        shm_writable,
        shm_executable,
    };

    #[cfg(feature = "ebpf-remote")]
    let ebpf = {
        if kernel_release.is_empty()
            && let Some((_, rest)) = os_hint.split_once(' ')
        {
            kernel_release = rest.trim().to_string();
        }
        let kernel_supported = is_linux && parse_kernel_version_ok(&kernel_release);
        RemoteEbpfCapability {
            is_linux,
            arch,
            kernel_release,
            kernel_supported,
            btf_available,
            shm_writable,
            remote_wirefin_ebpf,
            remote_ecapture,
            libssl_path,
        }
    };

    RemoteProbeResult {
        hostname,
        os_hint,
        capture_tool,
        is_root,
        can_sudo_nopasswd,
        interfaces,
        #[cfg(feature = "ebpf-remote")]
        ebpf,
        edge_probe,
        remote_epoch_ms,
        clock_offset_ms: None,
    }
}

fn current_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Builds a lightweight, read-only POSIX shell command that discovers running Docker
/// containers, their bridge/overlay IP addresses, and published host ports on a remote host.
/// Silently succeeds with empty stdout when Docker is absent or inaccessible.
pub fn build_remote_container_catalog_command() -> String {
    r#"DCMD=""; if command -v docker >/dev/null 2>&1; then if docker ps -q >/dev/null 2>&1; then DCMD="docker"; elif sudo -n docker ps -q >/dev/null 2>&1; then DCMD="sudo -n docker"; fi; fi; if [ -n "$DCMD" ]; then IDS=$($DCMD ps -q 2>/dev/null); if [ -n "$IDS" ]; then $DCMD inspect --format '{{.Name}}|{{range .NetworkSettings.Networks}}{{.IPAddress}},{{end}}|{{range $p, $conf := .NetworkSettings.Ports}}{{if $conf}}{{range $conf}}{{$p}}={{.HostPort}},{{end}}{{end}}{{end}}' $IDS 2>/dev/null; fi; fi; true"#.to_string()
}

/// Parses stdout from [`build_remote_container_catalog_command`] into a [`HostContainerCatalog`].
pub fn parse_docker_inspect_catalog_output(node_label: &str, stdout: &str) -> HostContainerCatalog {
    let mut catalog = HostContainerCatalog {
        capture_node: node_label.to_string(),
        ..HostContainerCatalog::default()
    };
    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.splitn(3, '|');
        let Some(raw_name) = parts.next() else {
            continue;
        };
        let name = raw_name.trim().trim_start_matches('/');
        if name.is_empty() {
            continue;
        }
        let ips_part = parts.next().unwrap_or("");
        let ports_part = parts.next().unwrap_or("");

        for ip_raw in ips_part.split(',') {
            let ip = ip_raw.trim();
            if !ip.is_empty() && ip.parse::<std::net::IpAddr>().is_ok() {
                catalog
                    .ip_to_container
                    .entry(ip.to_string())
                    .or_insert_with(|| name.to_string());
            }
        }
        for binding in ports_part.split(',') {
            let b = binding.trim();
            let Some((cport_proto, hport_str)) = b.split_once('=') else {
                continue;
            };
            let cport: u16 = cport_proto
                .split('/')
                .next()
                .and_then(|s| s.trim().parse().ok())
                .unwrap_or(0);
            let hport: u16 = hport_str.trim().parse().unwrap_or(0);
            if cport > 0 && hport > 0 {
                catalog
                    .host_port_to_container
                    .entry(hport)
                    .or_insert_with(|| (name.to_string(), cport));
            }
        }
    }
    catalog
}

/// Fetches running Docker container IP and host-port mappings from a remote host over SSH.
/// Returns an empty catalog on timeout, permission denial, or when Docker is not installed.
pub fn fetch_remote_container_catalog(
    transport: &dyn RemoteExecTransport,
    target: &SshTargetConfig,
    auth: &SshRuntimeAuth,
    node_label: &str,
) -> HostContainerCatalog {
    let cmd = build_remote_container_catalog_command();
    match transport.exec_once(target, auth, &cmd, CONTAINER_CATALOG_TIMEOUT) {
        Ok((_, stdout, _)) => parse_docker_inspect_catalog_output(node_label, &stdout),
        Err(_) => HostContainerCatalog {
            capture_node: node_label.to_string(),
            ..HostContainerCatalog::default()
        },
    }
}

/// Probes a remote host over the provided transport.
pub fn probe_remote_host(
    transport: &dyn RemoteExecTransport,
    target: &SshTargetConfig,
    auth: &SshRuntimeAuth,
) -> Result<RemoteProbeResult, CoreError> {
    let cmd = build_remote_probe_command();
    let local_before_ms = current_epoch_ms();
    let (code, stdout, stderr) = transport.exec_once(target, auth, &cmd, PROBE_TIMEOUT)?;
    let local_after_ms = current_epoch_ms();
    let mut result = parse_remote_probe_output(&stdout);
    if let Some(remote_ms) = result.remote_epoch_ms
        && local_before_ms > 0
        && local_after_ms >= local_before_ms
    {
        let local_mid_ms = local_before_ms + (local_after_ms - local_before_ms) / 2;
        result.clock_offset_ms = Some(local_mid_ms - remote_ms);
    }
    if code != 0 && result.hostname.is_empty() && result.interfaces.is_empty() {
        let msg = if stderr.trim().is_empty() {
            format!("remote probe exited with status {code}")
        } else {
            stderr.trim().to_string()
        };
        return Err(CoreError::Capture(msg));
    }
    Ok(result)
}

/// Builds the non-interactive POSIX shell command that streams PCAP/PCAPNG bytes to stdout.
pub fn build_remote_capture_command(
    config: &RemoteCaptureConfig,
    has_sudo_password: bool,
) -> Result<String, CoreError> {
    let ifaces = validate_and_parse_remote_ifaces(&config.iface)?;
    // `tcpdump` accepts only a single `-i`; multi-interface workers are spawned at the desktop layer.
    let tcpdump_iface_flag = format!("-i {}", posix_shell_quote(&ifaces[0]));
    // `dumpcap` natively supports multiple `-i` flags.
    let dumpcap_iface_flags = ifaces
        .iter()
        .map(|iface| format!("-i {}", posix_shell_quote(iface)))
        .collect::<Vec<_>>()
        .join(" ");
    let quoted_bpf = posix_shell_quote(config.bpf_filter.trim());
    let snaplen = config.snaplen.max(64);
    let count_flag = config
        .max_packets
        .map(|n| format!(" -c {n}"))
        .unwrap_or_default();
    let ssh_port = config.target.port.unwrap_or(22);

    let privilege_snippet = match config.privilege_mode {
        RemotePrivilegeMode::Direct => "WF_SUDO=\"\"".to_string(),
        RemotePrivilegeMode::Sudo => {
            if has_sudo_password {
                "WF_SUDO=\"sudo -S -p ''\"".to_string()
            } else {
                "WF_SUDO=\"sudo -n\"".to_string()
            }
        }
        RemotePrivilegeMode::Auto => {
            let pw_branch = if has_sudo_password {
                "WF_SUDO=\"sudo -S -p ''\""
            } else {
                "WF_SUDO=\"sudo -n\""
            };
            format!(
                "if [ \"$(id -u)\" = \"0\" ]; then WF_SUDO=\"\"; \
elif [ \"{has_pw}\" = \"1\" ]; then {pw_branch}; \
elif sudo -n true 2>/dev/null; then WF_SUDO=\"sudo -n\"; \
else WF_SUDO=\"\"; fi",
                has_pw = u8::from(has_sudo_password)
            )
        }
    };

    let filter_snippet = if config.exclude_ssh_session {
        format!(
            "WF_USER_BPF={quoted_bpf}; \
WF_EXCL=\"not (tcp and port {ssh_port})\"; \
if [ -n \"$SSH_CONNECTION\" ]; then \
set -- $SSH_CONNECTION; \
if [ \"$#\" -ge 4 ]; then \
WF_EXCL=\"not (tcp and ((src host $1 and src port $2 and dst host $3 and dst port $4) or (src host $3 and src port $4 and dst host $1 and dst port $2)))\"; \
fi; \
fi; \
if [ -n \"$WF_USER_BPF\" ] && [ -n \"$WF_EXCL\" ]; then \
WF_BPF=\"($WF_USER_BPF) and ($WF_EXCL)\"; \
elif [ -n \"$WF_USER_BPF\" ]; then \
WF_BPF=\"$WF_USER_BPF\"; \
else \
WF_BPF=\"$WF_EXCL\"; \
fi"
        )
    } else {
        format!("WF_BPF={quoted_bpf}")
    };

    let cmd = format!(
        "WF_TOOL=tcpdump; \
WF_BIN=$(command -v tcpdump 2>/dev/null || true); \
if [ -z \"$WF_BIN\" ] && [ -x /usr/sbin/tcpdump ]; then WF_BIN=/usr/sbin/tcpdump; fi; \
if [ -z \"$WF_BIN\" ] && [ -x /sbin/tcpdump ]; then WF_BIN=/sbin/tcpdump; fi; \
if [ -z \"$WF_BIN\" ]; then WF_BIN=$(command -v dumpcap 2>/dev/null || true); WF_TOOL=dumpcap; fi; \
if [ -z \"$WF_BIN\" ]; then echo 'wirefin: neither tcpdump nor dumpcap found on remote host' >&2; exit 127; fi; \
WF_NICE=\"\"; if command -v nice >/dev/null 2>&1; then WF_NICE=\"nice -n 10\"; fi; \
{privilege_snippet}; \
{filter_snippet}; \
if [ \"$WF_TOOL\" = \"tcpdump\" ]; then \
if [ -n \"$WF_BPF\" ]; then \
exec $WF_NICE $WF_SUDO \"$WF_BIN\" -U -n -w - -s {snaplen}{count_flag} {tcpdump_iface_flag} \"$WF_BPF\"; \
else \
exec $WF_NICE $WF_SUDO \"$WF_BIN\" -U -n -w - -s {snaplen}{count_flag} {tcpdump_iface_flag}; \
fi; \
else \
if [ -n \"$WF_BPF\" ]; then \
exec $WF_NICE $WF_SUDO \"$WF_BIN\" -q -w - -s {snaplen}{count_flag} {dumpcap_iface_flags} -f \"$WF_BPF\"; \
else \
exec $WF_NICE $WF_SUDO \"$WF_BIN\" -q -w - -s {snaplen}{count_flag} {dumpcap_iface_flags}; \
fi; \
fi"
    );

    Ok(cmd)
}

struct CountingReader {
    inner: Box<dyn Read + Send>,
    bytes: Arc<AtomicU64>,
}

impl Read for CountingReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.bytes.fetch_add(n as u64, Ordering::Relaxed);
        }
        Ok(n)
    }
}

/// Live `PacketSource` backed by a streaming remote SSH capture command.
pub struct RemotePacketSource {
    name: String,
    node_label: Option<String>,
    transport: Arc<dyn RemoteExecTransport>,
    config: RemoteCaptureConfig,
    auth: SshRuntimeAuth,
    status: CaptureStatus,
    shared_status: Arc<Mutex<CaptureStatus>>,
    queue: Arc<Mutex<VecDeque<RawPacket>>>,
    keylog_queue: Arc<Mutex<VecDeque<String>>>,
    #[cfg(feature = "ebpf-remote")]
    ebpf_status: Arc<Mutex<Option<String>>>,
    #[cfg(feature = "ebpf-remote")]
    active_ebpf_engine: Option<EbpfEngineKind>,
    bytes_received: Arc<AtomicU64>,
    stop_flag: Arc<AtomicBool>,
    stop_fn: Option<Box<dyn FnOnce() + Send>>,
    reader_thread: Option<JoinHandle<()>>,
}

impl RemotePacketSource {
    pub fn new(
        transport: Arc<dyn RemoteExecTransport>,
        config: RemoteCaptureConfig,
        auth: SshRuntimeAuth,
    ) -> Self {
        let effective = config.target.effective_label();
        let name = format!("ssh:{effective}:{}", config.iface);
        Self {
            name,
            node_label: (!effective.is_empty()).then_some(effective),
            transport,
            config,
            auth,
            status: CaptureStatus::Idle,
            shared_status: Arc::new(Mutex::new(CaptureStatus::Idle)),
            queue: Arc::new(Mutex::new(VecDeque::new())),
            keylog_queue: Arc::new(Mutex::new(VecDeque::new())),
            #[cfg(feature = "ebpf-remote")]
            ebpf_status: Arc::new(Mutex::new(None)),
            #[cfg(feature = "ebpf-remote")]
            active_ebpf_engine: None,
            bytes_received: Arc::new(AtomicU64::new(0)),
            stop_flag: Arc::new(AtomicBool::new(false)),
            stop_fn: None,
            reader_thread: None,
        }
    }

    /// Overrides the multi-node capture vantage label stamped on every emitted packet.
    pub fn with_node_label(mut self, node_label: Option<String>) -> Self {
        self.node_label = node_label;
        self
    }

    /// Returns the multi-node capture vantage label stamped on packets from this source.
    pub fn node_label(&self) -> Option<&str> {
        self.node_label.as_deref()
    }

    /// Returns exact cumulative bytes received over the remote SSH capture stream.
    pub fn bytes_received(&self) -> u64 {
        self.bytes_received.load(Ordering::Relaxed)
    }

    /// Drains any live TLS keylog lines extracted via PCAPNG DSB or remote eBPF stderr.
    pub fn poll_keylog_lines(&self) -> Vec<String> {
        if let Ok(mut q) = self.keylog_queue.lock() {
            q.drain(..).collect()
        } else {
            Vec::new()
        }
    }

    /// Returns the most recent eBPF lifecycle status message emitted by the remote probe.
    #[cfg(feature = "ebpf-remote")]
    pub fn ebpf_status(&self) -> Option<String> {
        self.ebpf_status.lock().ok().and_then(|s| s.clone())
    }

    /// Returns the active eBPF engine strategy when `ebpf_tls.enabled` is active.
    #[cfg(feature = "ebpf-remote")]
    pub fn active_ebpf_engine(&self) -> Option<EbpfEngineKind> {
        self.active_ebpf_engine
    }

    fn sync_status(&mut self) {
        if let Ok(guard) = self.shared_status.lock() {
            self.status = guard.clone();
        }
    }
}

impl PacketSource for RemotePacketSource {
    fn name(&self) -> &str {
        &self.name
    }

    fn start(&mut self) -> Result<(), CoreError> {
        self.stop();

        let use_sudo_pw = matches!(
            self.config.privilege_mode,
            RemotePrivilegeMode::Auto | RemotePrivilegeMode::Sudo
        ) && self.auth.sudo_password.is_some();

        #[cfg(feature = "ebpf-remote")]
        let mut injected_path: Option<String> = None;
        #[cfg(feature = "ebpf-remote")]
        let command = if self.config.ebpf_tls.enabled {
            let ebpf_cap = if let Some(cached) = self.config.ebpf_tls.cached_capability.clone() {
                cached
            } else {
                probe_remote_host(self.transport.as_ref(), &self.config.target, &self.auth)?.ebpf
            };
            if !ebpf_cap.is_linux || !ebpf_cap.kernel_supported || !ebpf_cap.btf_available {
                return Err(CoreError::Capture(format!(
                    "remote eBPF TLS decryption unavailable: {}",
                    ebpf_cap.readiness_summary(false)
                )));
            }
            let (engine, engine_bin) = if let Some(ref bin) = ebpf_cap.remote_wirefin_ebpf {
                (EbpfEngineKind::RemoteWirefinEbpf, bin.clone())
            } else if let Some(ref bin) = ebpf_cap.remote_ecapture {
                (EbpfEngineKind::RemoteEcapture, bin.clone())
            } else if self.config.ebpf_tls.auto_inject {
                if !ebpf_cap.shm_writable {
                    return Err(CoreError::Capture(
                        "remote eBPF TLS decryption unavailable: no remote engine found and /dev/shm is not writable"
                            .to_string(),
                    ));
                }
                let local_probe = discover_local_ebpf_probe(
                    &ebpf_cap.arch,
                    self.config.ebpf_tls.local_probe_override.as_deref(),
                )
                .ok_or_else(|| {
                    let hint = default_local_ebpf_probe_hint(&ebpf_cap.arch);
                    CoreError::Capture(format!(
                        "remote eBPF TLS decryption unavailable: {} (expected local probe at '{}')",
                        ebpf_cap.readiness_summary(false),
                        hint.display()
                    ))
                })?;
                let tag = format!("{}-{}", std::process::id(), self.config.iface);
                let remote_bin = inject_ebpf_probe_to_shm(
                    self.transport.as_ref(),
                    &self.config.target,
                    &self.auth,
                    &local_probe,
                    &tag,
                )?;
                injected_path = Some(remote_bin.clone());
                (EbpfEngineKind::InjectedWirefinEbpf, remote_bin)
            } else {
                let hint = default_local_ebpf_probe_hint(&ebpf_cap.arch);
                return Err(CoreError::Capture(format!(
                    "remote eBPF TLS decryption unavailable: {} (auto-inject disabled; expected probe at '{}')",
                    ebpf_cap.readiness_summary(false),
                    hint.display()
                )));
            };
            self.active_ebpf_engine = Some(engine);
            match build_remote_ebpf_capture_command(
                &self.config,
                use_sudo_pw,
                engine,
                &engine_bin,
                injected_path.as_deref(),
            ) {
                Ok(cmd) => cmd,
                Err(err) => {
                    if let Some(ref path) = injected_path {
                        cleanup_remote_temp_file(
                            self.transport.as_ref(),
                            &self.config.target,
                            &self.auth,
                            path,
                        );
                    }
                    self.active_ebpf_engine = None;
                    return Err(err);
                }
            }
        } else {
            self.active_ebpf_engine = None;
            build_remote_capture_command(&self.config, use_sudo_pw)?
        };
        #[cfg(not(feature = "ebpf-remote"))]
        let command = build_remote_capture_command(&self.config, use_sudo_pw)?;

        let initial_stdin = if use_sudo_pw {
            self.auth.sudo_password.as_ref().map(|p| format!("{p}\n"))
        } else {
            None
        };

        let stream = match self.transport.spawn_capture_stream(
            &self.config.target,
            &self.auth,
            &command,
            initial_stdin,
        ) {
            Ok(s) => s,
            Err(err) => {
                #[cfg(feature = "ebpf-remote")]
                {
                    if let Some(ref path) = injected_path {
                        cleanup_remote_temp_file(
                            self.transport.as_ref(),
                            &self.config.target,
                            &self.auth,
                            path,
                        );
                    }
                    self.active_ebpf_engine = None;
                }
                return Err(err);
            }
        };

        self.stop_flag.store(false, Ordering::SeqCst);
        if let Ok(mut q) = self.queue.lock() {
            q.clear();
        }
        if let Ok(mut kq) = self.keylog_queue.lock() {
            kq.clear();
        }
        #[cfg(feature = "ebpf-remote")]
        {
            if let Ok(mut st) = self.ebpf_status.lock() {
                *st = None;
            }
            self.ebpf_status = Arc::clone(&stream.ebpf_status);
        }
        self.keylog_queue = Arc::clone(&stream.keylog_queue);

        let stop_flag = Arc::clone(&self.stop_flag);
        let queue = Arc::clone(&self.queue);
        let keylog_queue = Arc::clone(&self.keylog_queue);
        let shared_status = Arc::clone(&self.shared_status);
        // Keep the host identity in capture_node and interface names independently filterable.
        let iface_label = Some(parse_remote_iface_list(&self.config.iface).join(","));
        let capture_node = self.node_label.clone();
        let stderr_tail = stream.stderr_tail;
        self.bytes_received.store(0, Ordering::Relaxed);
        let bytes_counter = Arc::clone(&self.bytes_received);
        let reader: Box<dyn Read + Send> = Box::new(CountingReader {
            inner: stream.reader,
            bytes: bytes_counter,
        });
        self.stop_fn = Some(stream.stop_fn);

        if let Ok(mut s) = shared_status.lock() {
            *s = CaptureStatus::Running;
        }
        self.status = CaptureStatus::Running;

        let handle = thread::Builder::new()
            .name("wirefin-ssh-capture".to_string())
            .spawn(move || {
                let mut pcap = StreamingPcapReader::new(reader, 1, iface_label)
                    .with_capture_node(capture_node);
                let mut count: u64 = 0;

                let drain_dsb_keylogs = |pcap: &mut StreamingPcapReader<Box<dyn Read + Send>>| {
                    let secrets = pcap.drain_keylog_secrets();
                    if !secrets.is_empty()
                        && let Ok(mut kq) = keylog_queue.lock()
                    {
                        for line in secrets {
                            if kq.len() >= MAX_KEYLOG_QUEUE_LINES {
                                kq.pop_front();
                            }
                            kq.push_back(line);
                        }
                    }
                };

                let read_stderr_settled = |tail: &Arc<Mutex<String>>, wait_if_empty: bool| {
                    let read_now = || {
                        tail.lock()
                            .map(|s| s.trim().to_string())
                            .unwrap_or_default()
                    };
                    let mut msg = read_now();
                    if wait_if_empty && msg.is_empty() {
                        // Allow the concurrent stderr drain thread to collect final SSH diagnostics
                        // before classifying an early stdout EOF as an error vs clean stop.
                        for _ in 0..15 {
                            thread::sleep(Duration::from_millis(10));
                            msg = read_now();
                            if !msg.is_empty() {
                                break;
                            }
                        }
                    }
                    msg
                };

                loop {
                    if stop_flag.load(Ordering::SeqCst) {
                        break;
                    }
                    match pcap.next_packet() {
                        Ok(Some(pkt)) => {
                            drain_dsb_keylogs(&mut pcap);
                            count = count.saturating_add(1);
                            if let Ok(mut q) = queue.lock() {
                                if q.len() >= MAX_QUEUE_PACKETS {
                                    q.pop_front();
                                }
                                q.push_back(pkt);
                            }
                        }
                        Ok(None) => {
                            drain_dsb_keylogs(&mut pcap);
                            if stop_flag.load(Ordering::SeqCst) {
                                break;
                            }
                            let stderr_msg = read_stderr_settled(&stderr_tail, true);
                            let meaningful_err = filter_benign_capture_stderr(&stderr_msg);
                            if !meaningful_err.is_empty() {
                                if let Ok(mut s) = shared_status.lock() {
                                    *s = CaptureStatus::Error(meaningful_err);
                                }
                            } else if !pcap.has_header() {
                                if let Ok(mut s) = shared_status.lock() {
                                    *s = CaptureStatus::Error(
                                        "remote capture stream closed before PCAP header (check SSH login, tcpdump/dumpcap, or sudo privileges)"
                                            .to_string(),
                                    );
                                }
                            } else if let Ok(mut s) = shared_status.lock() {
                                *s = CaptureStatus::Stopped;
                            }
                            break;
                        }
                        Err(err) => {
                            drain_dsb_keylogs(&mut pcap);
                            if stop_flag.load(Ordering::SeqCst) {
                                break;
                            }
                            let stderr_msg = read_stderr_settled(&stderr_tail, count == 0);
                            let msg = if stderr_msg.is_empty() {
                                err.to_string()
                            } else {
                                format!("{err}: {stderr_msg}")
                            };
                            if let Ok(mut s) = shared_status.lock() {
                                *s = CaptureStatus::Error(msg);
                            }
                            break;
                        }
                    }
                }
            })
            .map_err(CoreError::Io)?;

        self.reader_thread = Some(handle);
        Ok(())
    }

    fn stop(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        if let Some(stop_fn) = self.stop_fn.take() {
            stop_fn();
        }
        if let Some(handle) = self.reader_thread.take() {
            let _ = handle.join();
        }
        if let Ok(mut s) = self.shared_status.lock() {
            *s = CaptureStatus::Stopped;
        }
        self.status = CaptureStatus::Stopped;
    }

    fn status(&self) -> &CaptureStatus {
        &self.status
    }

    fn poll_batch(&mut self, max_packets: usize) -> Vec<RawPacket> {
        let mut out = Vec::new();
        if max_packets > 0
            && let Ok(mut q) = self.queue.lock()
        {
            let take = max_packets.min(q.len());
            out.reserve(take);
            for _ in 0..take {
                if let Some(pkt) = q.pop_front() {
                    out.push(pkt);
                }
            }
        }
        self.sync_status();
        out
    }
}

impl Drop for RemotePacketSource {
    fn drop(&mut self) {
        if self.stop_fn.is_some() || self.reader_thread.is_some() {
            self.stop();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    struct MockRemoteTransport {
        stdout: Vec<u8>,
        stderr: String,
    }

    impl RemoteExecTransport for MockRemoteTransport {
        fn exec_once(
            &self,
            _target: &SshTargetConfig,
            _auth: &SshRuntimeAuth,
            _remote_command: &str,
            _timeout: Duration,
        ) -> Result<(i32, String, String), CoreError> {
            Ok((
                0,
                String::from_utf8_lossy(&self.stdout).into_owned(),
                self.stderr.clone(),
            ))
        }

        fn spawn_capture_stream(
            &self,
            _target: &SshTargetConfig,
            _auth: &SshRuntimeAuth,
            _remote_command: &str,
            _initial_stdin: Option<String>,
        ) -> Result<RemoteCaptureStream, CoreError> {
            Ok(RemoteCaptureStream {
                reader: Box::new(Cursor::new(self.stdout.clone())),
                stderr_tail: Arc::new(Mutex::new(self.stderr.clone())),
                keylog_queue: Arc::new(Mutex::new(VecDeque::new())),
                #[cfg(feature = "ebpf-remote")]
                ebpf_status: Arc::new(Mutex::new(None)),
                stop_fn: Box::new(|| {}),
            })
        }
    }

    fn sample_classic_pcap() -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&[0xd4, 0xc3, 0xb2, 0xa1]); // LE usec
        out.extend_from_slice(&2u16.to_le_bytes());
        out.extend_from_slice(&4u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&2048u32.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes()); // DLT_EN10MB

        for i in 0..2u32 {
            let payload = [0xaa, 0xbb, 0xcc, i as u8];
            out.extend_from_slice(&(10 + i).to_le_bytes());
            out.extend_from_slice(&500u32.to_le_bytes());
            out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            out.extend_from_slice(&payload);
        }
        out
    }

    #[test]
    fn parse_target_spec_handles_common_forms() {
        let t1 = SshTargetConfig::parse_target_spec("prod.example.com");
        assert_eq!(t1.host, "prod.example.com");
        assert_eq!(t1.username, None);
        assert_eq!(t1.port, None);

        let t2 = SshTargetConfig::parse_target_spec("root@10.0.0.2");
        assert_eq!(t2.username.as_deref(), Some("root"));
        assert_eq!(t2.host, "10.0.0.2");
        assert_eq!(t2.port, None);

        let t3 = SshTargetConfig::parse_target_spec("ops@bastion.internal:2222");
        assert_eq!(t3.username.as_deref(), Some("ops"));
        assert_eq!(t3.host, "bastion.internal");
        assert_eq!(t3.port, Some(2222));
        assert_eq!(t3.effective_label(), "ops@bastion.internal:2222");

        let t4 = SshTargetConfig::parse_target_spec("[::1]:2222");
        assert_eq!(t4.host, "::1");
        assert_eq!(t4.port, Some(2222));
    }

    #[test]
    fn auth_debug_redacts_passwords() {
        let auth = SshRuntimeAuth {
            ssh_password: Some("super-secret".into()),
            sudo_password: Some("root-secret".into()),
            jump_password: Some("jump-secret".into()),
        };
        let dbg = format!("{auth:?}");
        assert!(!dbg.contains("super-secret"));
        assert!(!dbg.contains("root-secret"));
        assert!(!dbg.contains("jump-secret"));
        assert!(dbg.contains("***"));
    }

    #[test]
    fn validate_remote_iface_blocks_injection() {
        assert!(validate_remote_iface("eth0").is_ok());
        assert!(validate_remote_iface("br-abc123").is_ok());
        assert!(validate_remote_iface("enp0s3.100").is_ok());
        assert!(validate_remote_iface("any").is_ok());
        assert!(validate_remote_iface("").is_err());
        assert!(validate_remote_iface("eth0; id").is_err());
        assert!(validate_remote_iface("eth0$(whoami)").is_err());
        assert!(validate_remote_iface("eth0'").is_err());
    }

    #[test]
    fn build_remote_capture_command_includes_anti_echo_and_quoting() {
        let cfg = RemoteCaptureConfig {
            target: SshTargetConfig::parse_target_spec("ops@10.0.0.5"),
            iface: "eth0".into(),
            bpf_filter: "tcp port 443 and host 'example'".into(),
            snaplen: 1024,
            max_packets: Some(100),
            privilege_mode: RemotePrivilegeMode::Sudo,
            exclude_ssh_session: true,
            #[cfg(feature = "ebpf-remote")]
            ebpf_tls: RemoteEbpfConfig::default(),
        };
        let cmd = build_remote_capture_command(&cfg, true).unwrap();
        assert!(cmd.contains("sudo -S -p ''"));
        assert!(cmd.contains("SSH_CONNECTION"));
        assert!(cmd.contains("not (tcp and port 22)"));
        assert!(cmd.contains("nice -n 10"));
        assert!(cmd.contains("-s 1024"));
        assert!(cmd.contains("-c 100"));
        assert!(cmd.contains("-i 'eth0'"));
        assert!(cmd.contains("'tcp port 443 and host '\\''example'\\'''"));
        assert!(cmd.contains("exec $WF_NICE $WF_SUDO"));
    }

    #[test]
    fn parse_remote_iface_list_trims_deduplicates_and_handles_any() {
        assert_eq!(parse_remote_iface_list(""), vec!["any"]);
        assert_eq!(parse_remote_iface_list(" ,  , "), vec!["any"]);
        assert_eq!(parse_remote_iface_list("any"), vec!["any"]);
        assert_eq!(parse_remote_iface_list("any, any"), vec!["any"]);
        assert_eq!(
            parse_remote_iface_list("eth0, lo, eth0, br-123"),
            vec!["eth0", "lo", "br-123"]
        );
        assert_eq!(parse_remote_iface_list("any, eth0, lo"), vec!["eth0", "lo"]);
        assert_eq!(
            parse_remote_iface_list("eth0, bad;iface, lo"),
            vec!["eth0", "lo"]
        );
    }

    #[test]
    fn build_remote_capture_command_handles_multi_iface_and_custom_ssh_port() {
        let cfg = RemoteCaptureConfig {
            target: SshTargetConfig::parse_target_spec("ops@10.0.0.5:2222"),
            iface: "eth0, lo, br-1".into(),
            exclude_ssh_session: true,
            ..RemoteCaptureConfig::default()
        };
        let cmd = build_remote_capture_command(&cfg, false).unwrap();
        assert!(cmd.contains("not (tcp and port 2222)"));
        assert!(cmd.contains("-i 'eth0' -i 'lo' -i 'br-1'"));
        assert!(cmd.contains("-i 'eth0' \"$WF_BPF\""));
    }

    #[test]
    fn remote_packet_source_reports_mid_capture_disconnect_error() {
        let transport = Arc::new(MockRemoteTransport {
            stdout: sample_classic_pcap(),
            stderr: "tcpdump: listening on eth0\n2 packets captured\nclient_loop: send disconnect: Broken pipe\n"
                .to_string(),
        });
        let cfg = RemoteCaptureConfig {
            target: SshTargetConfig::parse_target_spec("root@192.0.2.1"),
            iface: "eth0".into(),
            ..RemoteCaptureConfig::default()
        };
        let mut src = RemotePacketSource::new(transport, cfg, SshRuntimeAuth::default());
        src.start().unwrap();

        let mut received = Vec::new();
        let mut err_msg = None;
        for _ in 0..50 {
            received.extend(src.poll_batch(16));
            if let CaptureStatus::Error(msg) = src.status() {
                err_msg = Some(msg.clone());
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(received.len(), 2);
        let msg = err_msg.expect("expected mid-capture disconnect error");
        assert!(msg.contains("Broken pipe"));
        assert!(!msg.contains("packets captured"));
        src.stop();
    }

    #[test]
    fn remote_packet_source_treats_benign_summary_stderr_as_stopped() {
        let transport = Arc::new(MockRemoteTransport {
            stdout: sample_classic_pcap(),
            stderr: "tcpdump: listening on eth0\n2 packets captured\n2 packets received by filter\n0 packets dropped by kernel\n"
                .to_string(),
        });
        let cfg = RemoteCaptureConfig {
            target: SshTargetConfig::parse_target_spec("root@192.0.2.1"),
            iface: "eth0".into(),
            ..RemoteCaptureConfig::default()
        };
        let mut src = RemotePacketSource::new(transport, cfg, SshRuntimeAuth::default());
        src.start().unwrap();

        let mut received = Vec::new();
        let mut stopped = false;
        for _ in 0..50 {
            received.extend(src.poll_batch(16));
            if matches!(src.status(), CaptureStatus::Stopped) {
                stopped = true;
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(received.len(), 2);
        assert!(
            stopped,
            "expected benign summary EOF to report Stopped, got {:?}",
            src.status()
        );
        src.stop();
    }

    #[test]
    fn parse_remote_probe_output_merges_and_sorts_interfaces() {
        let sample = "\
WF_HOST:web-01
WF_OS:Linux 6.1.0-18-amd64
WF_UID:1000
WF_TCPDUMP:/usr/sbin/tcpdump
WF_DUMPCAP:
WF_SUDO_NP:yes
WF_IP_LINK_BEGIN
1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN mode DEFAULT group default
2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP mode DEFAULT group default
3: veth123@if2: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP
WF_IP_LINK_END
WF_IP_ADDR_BEGIN
1: lo    inet 127.0.0.1/8 scope host lo
2: eth0    inet 10.0.1.42/24 brd 10.0.1.255 scope global eth0
2: eth0    inet6 fe80::1/64 scope link
WF_IP_ADDR_END
WF_TCPDUMP_D_BEGIN
1.eth0 [Up, Running, Connected]
2.any (Pseudo-device that captures on all interfaces) [Up, Running]
3.lo [Up, Running, Loopback]
WF_TCPDUMP_D_END
";
        let res = parse_remote_probe_output(sample);
        assert_eq!(res.hostname, "web-01");
        assert_eq!(res.capture_tool.as_deref(), Some("tcpdump"));
        assert!(!res.is_root);
        assert!(res.can_sudo_nopasswd);
        assert_eq!(res.interfaces[0].name, "eth0");
        assert_eq!(res.interfaces[0].addresses, vec!["10.0.1.42", "fe80::1"]);
        assert!(res.interfaces.iter().any(|i| i.name == "veth123"));
        assert!(res.interfaces.iter().any(|i| i.name == "any"));
        assert_eq!(res.interfaces.last().unwrap().name, "lo");
    }

    #[test]
    fn remote_packet_source_streams_packets_from_mock_transport() {
        let transport = Arc::new(MockRemoteTransport {
            stdout: sample_classic_pcap(),
            stderr: String::new(),
        });
        let cfg = RemoteCaptureConfig {
            target: SshTargetConfig::parse_target_spec("root@192.0.2.1"),
            iface: "eth0".into(),
            ..RemoteCaptureConfig::default()
        };
        let mut src = RemotePacketSource::new(transport, cfg, SshRuntimeAuth::default());
        assert_eq!(src.name(), "ssh:root@192.0.2.1:eth0");
        src.start().unwrap();

        let mut received = Vec::new();
        for _ in 0..50 {
            received.extend(src.poll_batch(16));
            if received.len() == 2 {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(received.len(), 2);
        assert_eq!(received[0].data.as_ref(), &[0xaa, 0xbb, 0xcc, 0]);
        assert_eq!(received[1].data.as_ref(), &[0xaa, 0xbb, 0xcc, 1]);
        assert_eq!(src.bytes_received(), sample_classic_pcap().len() as u64);
        src.stop();
        assert_eq!(src.status(), &CaptureStatus::Stopped);
    }

    #[test]
    fn remote_packet_source_reports_error_on_empty_eof_before_header() {
        let transport = Arc::new(MockRemoteTransport {
            stdout: Vec::new(),
            stderr: String::new(),
        });
        let cfg = RemoteCaptureConfig {
            target: SshTargetConfig::parse_target_spec("root@192.0.2.1"),
            iface: "eth0".into(),
            ..RemoteCaptureConfig::default()
        };
        let mut src = RemotePacketSource::new(transport, cfg, SshRuntimeAuth::default());
        src.start().unwrap();

        let mut saw_error = false;
        for _ in 0..40 {
            let _ = src.poll_batch(16);
            if matches!(src.status(), CaptureStatus::Error(_)) {
                saw_error = true;
                break;
            }
            thread::sleep(Duration::from_millis(15));
        }
        assert!(
            saw_error,
            "expected early empty EOF before PCAP header to report Error, got {:?}",
            src.status()
        );
        src.stop();
    }

    #[cfg(feature = "ebpf-remote")]
    #[test]
    fn parse_remote_probe_output_extracts_ebpf_capabilities() {
        let linux_ready = "\
WF_HOST:prod-01
WF_OS:Linux 6.1.0-18-amd64
WF_ARCH:x86_64
WF_KERNEL:6.1.0-18-amd64
WF_BTF:yes
WF_SHM:yes
WF_WF_EBPF:/usr/local/bin/wirefin-ebpf
WF_ECAPTURE:
WF_LIBSSL:/usr/lib/x86_64-linux-gnu/libssl.so.3
";
        let res = parse_remote_probe_output(linux_ready);
        assert!(res.ebpf.is_linux);
        assert_eq!(res.ebpf.arch, "x86_64");
        assert_eq!(res.ebpf.kernel_release, "6.1.0-18-amd64");
        assert!(res.ebpf.kernel_supported);
        assert!(res.ebpf.btf_available);
        assert!(res.ebpf.shm_writable);
        assert_eq!(
            res.ebpf.remote_wirefin_ebpf.as_deref(),
            Some("/usr/local/bin/wirefin-ebpf")
        );
        assert!(res.ebpf.can_run(false));

        let old_linux = "\
WF_HOST:legacy-01
WF_OS:Linux 4.19.0-21-amd64
WF_ARCH:x86_64
WF_KERNEL:4.19.0-21-amd64
WF_BTF:no
WF_SHM:yes
";
        let res_old = parse_remote_probe_output(old_linux);
        assert!(res_old.ebpf.is_linux);
        assert!(!res_old.ebpf.kernel_supported);
        assert!(!res_old.ebpf.btf_available);
        assert!(!res_old.ebpf.can_run(true));

        let darwin = "\
WF_HOST:mac-01
WF_OS:Darwin 23.5.0
WF_ARCH:arm64
WF_KERNEL:23.5.0
WF_BTF:no
WF_SHM:no
";
        let res_mac = parse_remote_probe_output(darwin);
        assert!(!res_mac.ebpf.is_linux);
        assert!(!res_mac.ebpf.kernel_supported);
        assert!(!res_mac.ebpf.can_run(true));
    }

    #[cfg(feature = "ebpf-remote")]
    struct MockEbpfTransport {
        probe_stdout: String,
        pcap_bytes: Vec<u8>,
        stderr_chunks: Vec<Vec<u8>>,
        last_spawn_cmd: Mutex<Option<String>>,
    }

    #[cfg(feature = "ebpf-remote")]
    impl RemoteExecTransport for MockEbpfTransport {
        fn exec_once(
            &self,
            _target: &SshTargetConfig,
            _auth: &SshRuntimeAuth,
            _remote_command: &str,
            _timeout: Duration,
        ) -> Result<(i32, String, String), CoreError> {
            Ok((0, self.probe_stdout.clone(), String::new()))
        }

        fn spawn_capture_stream(
            &self,
            _target: &SshTargetConfig,
            _auth: &SshRuntimeAuth,
            remote_command: &str,
            _initial_stdin: Option<String>,
        ) -> Result<RemoteCaptureStream, CoreError> {
            *self.last_spawn_cmd.lock().unwrap() = Some(remote_command.to_string());
            let stderr_tail = Arc::new(Mutex::new(String::new()));
            let keylog_queue = Arc::new(Mutex::new(VecDeque::new()));
            let ebpf_status = Arc::new(Mutex::new(None));

            let mut router = crate::ebpf_remote::StderrKeylogRouter::new();
            for chunk in &self.stderr_chunks {
                router.push_chunk(chunk, &stderr_tail, &keylog_queue, &ebpf_status);
            }
            router.flush(&stderr_tail, &keylog_queue, &ebpf_status);

            Ok(RemoteCaptureStream {
                reader: Box::new(Cursor::new(self.pcap_bytes.clone())),
                stderr_tail,
                keylog_queue,
                ebpf_status,
                stop_fn: Box::new(|| {}),
            })
        }
    }

    #[cfg(feature = "ebpf-remote")]
    #[test]
    fn remote_packet_source_with_ebpf_streams_packets_and_keylogs() {
        let probe_stdout = "\
WF_HOST:web-ebpf
WF_OS:Linux 6.1.0-18-amd64
WF_ARCH:x86_64
WF_KERNEL:6.1.0-18-amd64
WF_BTF:yes
WF_SHM:yes
WF_WF_EBPF:/usr/local/bin/wirefin-ebpf
WF_UID:0
"
        .to_string();
        let transport = Arc::new(MockEbpfTransport {
            probe_stdout,
            pcap_bytes: sample_classic_pcap(),
            stderr_chunks: vec![
                b"WF_EBPF_STATUS:started:wirefin-ebpf\n".to_vec(),
                b"WF_KEYLOG:CLIENT_RANDOM aa11 bb22\n".to_vec(),
            ],
            last_spawn_cmd: Mutex::new(None),
        });
        let mut cfg = RemoteCaptureConfig {
            target: SshTargetConfig::parse_target_spec("root@192.0.2.10"),
            iface: "eth0".into(),
            ..RemoteCaptureConfig::default()
        };
        cfg.ebpf_tls.enabled = true;
        cfg.ebpf_tls.target_proc = "nginx".into();

        let mut src = RemotePacketSource::new(
            Arc::clone(&transport) as Arc<dyn RemoteExecTransport>,
            cfg,
            SshRuntimeAuth::default(),
        );
        src.start().unwrap();
        assert_eq!(
            src.active_ebpf_engine(),
            Some(EbpfEngineKind::RemoteWirefinEbpf)
        );
        assert_eq!(src.ebpf_status().as_deref(), Some("started:wirefin-ebpf"));

        let mut received = Vec::new();
        for _ in 0..50 {
            received.extend(src.poll_batch(16));
            if received.len() == 2 {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(received.len(), 2);

        let keylogs = src.poll_keylog_lines();
        assert_eq!(keylogs, vec!["CLIENT_RANDOM aa11 bb22".to_string()]);
        assert!(src.poll_keylog_lines().is_empty());

        let cmd = transport.last_spawn_cmd.lock().unwrap().clone().unwrap();
        assert!(cmd.contains("/usr/local/bin/wirefin-ebpf"));
        assert!(cmd.contains("--comm 'nginx'"));

        src.stop();
    }

    #[test]
    fn parse_docker_inspect_catalog_output_extracts_ips_and_published_ports() {
        let sample = "\
/nacos-server|172.27.0.3,|8848/tcp=8848,9848/tcp=9848,
/redis-cache|172.27.0.26,|6379/tcp=6379,
/uniops-worker|172.27.0.27,172.28.0.9,|
";
        let cat = parse_docker_inspect_catalog_output("root@192.40.0.232", sample);
        assert_eq!(cat.capture_node, "root@192.40.0.232");
        assert_eq!(
            cat.ip_to_container.get("172.27.0.3").map(String::as_str),
            Some("nacos-server")
        );
        assert_eq!(
            cat.ip_to_container.get("172.27.0.27").map(String::as_str),
            Some("uniops-worker")
        );
        assert_eq!(
            cat.ip_to_container.get("172.28.0.9").map(String::as_str),
            Some("uniops-worker")
        );
        assert_eq!(
            cat.host_port_to_container.get(&9848),
            Some(&("nacos-server".to_string(), 9848))
        );
        assert_eq!(
            cat.host_port_to_container.get(&6379),
            Some(&("redis-cache".to_string(), 6379))
        );
    }
}
