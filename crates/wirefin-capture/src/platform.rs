//! Cross-platform capture interface metadata and permission probing.

use std::collections::HashMap;

/// Metadata for a selectable network interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceInfo {
    pub name: String,
    pub label: String,
    pub is_loopback: bool,
    pub is_up: bool,
    pub is_running: bool,
    pub has_address: bool,
    pub addresses: Vec<String>,
}

impl InterfaceInfo {
    /// Returns `true` for non-loopback interfaces that are UP, RUNNING, and have an address
    /// (matching Wireshark's active-interface detection heuristic).
    pub fn is_active(&self) -> bool {
        !self.is_loopback && self.is_up && self.is_running && self.has_address
    }

    /// Returns the preferred display IP (IPv4 first, then non-link-local IPv6).
    /// Skips auto-assigned `fe80::` link-local IPv6 addresses to keep interface pickers clean.
    pub fn primary_address(&self) -> Option<&str> {
        self.addresses
            .iter()
            .find(|ip| !ip.contains(':'))
            .or_else(|| {
                self.addresses
                    .iter()
                    .find(|ip| !ip.to_ascii_lowercase().starts_with("fe80:"))
            })
            .map(String::as_str)
    }
}

/// Parses macOS `/Library/Preferences/SystemConfiguration/NetworkInterfaces.plist` XML
/// to map BSD interface names (e.g. `en0`, `en9`) to Apple's user-defined hardware port names
/// (e.g. `Wi-Fi`, `USB 10/100/1000 LAN`, `Thunderbolt 1`).
pub fn parse_macos_network_interfaces_plist(xml: &str) -> HashMap<String, String> {
    fn unescape_xml(s: &str) -> String {
        s.replace("&amp;", "&")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&apos;", "'")
    }

    let mut map = HashMap::new();
    let mut dict_depth: usize = 0;
    let mut cur_bsd: Option<String> = None;
    let mut cur_name: Option<String> = None;
    let mut pending_key: Option<&'static str> = None;

    let mut rest = xml;
    while let Some(lt) = rest.find('<') {
        rest = &rest[lt + 1..];
        let Some(gt) = rest.find('>') else {
            break;
        };
        let tag = rest[..gt].trim();
        rest = &rest[gt + 1..];

        if tag == "dict" {
            dict_depth += 1;
            if dict_depth == 2 {
                cur_bsd = None;
                cur_name = None;
            }
            pending_key = None;
        } else if tag == "/dict" {
            if dict_depth == 2
                && let (Some(bsd), Some(name)) = (cur_bsd.take(), cur_name.take())
            {
                map.entry(bsd).or_insert(name);
            }
            dict_depth = dict_depth.saturating_sub(1);
            pending_key = None;
        } else if tag == "key" {
            if let Some(end) = rest.find("</key>") {
                let key_text = rest[..end].trim();
                rest = &rest[end + 6..];
                pending_key = match (dict_depth, key_text) {
                    (2, "BSD Name") => Some("bsd"),
                    (3, "UserDefinedName") => Some("name"),
                    _ => None,
                };
            }
        } else if tag == "string" {
            if let Some(end) = rest.find("</string>") {
                let val_raw = rest[..end].trim();
                rest = &rest[end + 9..];
                if let Some(key) = pending_key.take() {
                    let val = unescape_xml(val_raw);
                    let clean = val.trim();
                    if !clean.is_empty() {
                        match key {
                            "bsd" => cur_bsd = Some(clean.to_string()),
                            "name" => cur_name = Some(clean.to_string()),
                            _ => {}
                        }
                    }
                }
            }
        } else if !tag.starts_with('/') {
            pending_key = None;
        }
    }
    map
}

/// Loads the macOS hardware-port name table directly from SystemConfiguration's plist
/// (no subprocess or authorization prompt required).
#[cfg(target_os = "macos")]
pub fn load_macos_hardware_port_map() -> HashMap<String, String> {
    match std::fs::read_to_string(
        "/Library/Preferences/SystemConfiguration/NetworkInterfaces.plist",
    ) {
        Ok(xml) => parse_macos_network_interfaces_plist(&xml),
        Err(_) => HashMap::new(),
    }
}

/// Builds a Wireshark-style friendly label (`<Category / Hardware Name>: <device>`) for Unix
/// interfaces on macOS and Linux.
pub fn friendly_unix_interface_label(
    name: &str,
    pcap_desc: &str,
    hw_map: &HashMap<String, String>,
    is_loopback: bool,
) -> String {
    if let Some(hw_name) = hw_map.get(name) {
        let trimmed = hw_name.trim();
        let suffix = format!("({name})");
        let clean = trimmed
            .strip_suffix(&suffix)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(trimmed);
        return format!("{clean}: {name}");
    }

    let desc_trim = pcap_desc.trim();
    if name == "any" {
        return "All Interfaces: any".to_string();
    }
    if is_loopback || name == "lo" || name.starts_with("lo") {
        return format!("Loopback: {name}");
    }

    let category = if name.starts_with("utun") {
        Some("Tunnel (System Services, VPN)")
    } else if name.starts_with("awdl") {
        Some("Apple Wireless Direct Link")
    } else if name.starts_with("llw") {
        Some("Low-Latency WLAN")
    } else if name.starts_with("anpi") {
        Some("Apple Network Peer Injection")
    } else if name.starts_with("anri") {
        Some("Apple Network Remote Interface")
    } else if name.starts_with("ap") && name[2..].bytes().all(|b| b.is_ascii_digit()) {
        Some("Access Point")
    } else if name == "bridge0" && cfg!(target_os = "macos") {
        Some("Thunderbolt Bridge")
    } else if name.starts_with("bridge") {
        Some("Bridge")
    } else if name.starts_with("ipsec") {
        Some("IPsec VPN")
    } else if name.starts_with("gif") {
        Some("Generic Tunnel")
    } else if name.starts_with("stf") {
        Some("6to4 Tunnel")
    } else if name.starts_with("feth") {
        Some("Fake Ethernet")
    } else if name.starts_with("vmenet") {
        Some("Virtual Machine Network")
    } else if name.starts_with("pktap") {
        Some("Packet Tap")
    } else if name.starts_with("iptap") {
        Some("IP Tap")
    } else if name.starts_with("XHC") || name.starts_with("VHC") {
        Some("USB Capture")
    } else if name.starts_with("wg")
        || name.starts_with("tailscale")
        || name.starts_with("tun")
        || name.starts_with("tap")
    {
        Some("Tunnel (VPN)")
    } else if name.starts_with("docker")
        || name.starts_with("br-")
        || name.starts_with("cni")
        || name.starts_with("flannel")
    {
        Some("Container Bridge")
    } else if name.starts_with("veth") {
        Some("Container Virtual Ethernet")
    } else if name.starts_with("virbr") || name.starts_with("vnet") {
        Some("Virtual Machine Bridge")
    } else if name.starts_with("wl")
        || (cfg!(target_os = "linux")
            && std::path::Path::new(&format!("/sys/class/net/{name}/wireless")).exists())
    {
        Some("Wi-Fi")
    } else if name.starts_with("eth")
        || name.starts_with("enp")
        || name.starts_with("eno")
        || name.starts_with("ens")
    {
        Some("Ethernet")
    } else {
        None
    };

    if let Some(cat) = category {
        format!("{cat}: {name}")
    } else if !desc_trim.is_empty() && desc_trim != name {
        format!("{desc_trim}: {name}")
    } else {
        name.to_string()
    }
}

/// Builds a Wireshark-style friendly label (`<Connection Name>: <Hardware Model>`) for Windows
/// Npcap interfaces.
pub fn format_windows_interface_label(
    name: &str,
    connection_name: Option<&str>,
    hardware_desc: &str,
    is_loopback: bool,
) -> String {
    let conn = connection_name.map(str::trim).filter(|s| !s.is_empty());
    let desc = hardware_desc.trim();
    match (conn, desc.is_empty()) {
        (Some(c), false) if !c.eq_ignore_ascii_case(desc) => format!("{c}: {desc}"),
        (Some(c), _) => c.to_string(),
        (None, false) if is_loopback => format!("Loopback: {desc}"),
        (None, false) => desc.to_string(),
        (None, true) if is_loopback => "Loopback (Npcap)".to_string(),
        (None, true) => name.to_string(),
    }
}

/// Result of checking whether live capture can start without elevating the GUI process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PermissionState {
    Ready,
    NeedsBpfAccess {
        device: String,
        install_hint: String,
    },
    NeedsCapNetRaw {
        install_hint: String,
    },
    NeedsNpcap {
        install_hint: String,
    },
}

impl PermissionState {
    pub fn is_ready(&self) -> bool {
        matches!(self, Self::Ready)
    }

    pub fn hint(&self) -> Option<&str> {
        match self {
            Self::Ready => None,
            Self::NeedsBpfAccess { install_hint, .. }
            | Self::NeedsCapNetRaw { install_hint }
            | Self::NeedsNpcap { install_hint } => Some(install_hint.as_str()),
        }
    }
}

/// Probes live capture permission on the current platform without modifying system state.
pub fn check_capture_permission() -> PermissionState {
    #[cfg(target_os = "macos")]
    {
        use std::fs::File;
        use std::io::ErrorKind;
        let mut saw_busy = false;
        let mut saw_perm_denied = false;
        for idx in 0..16 {
            let path = format!("/dev/bpf{idx}");
            match File::open(&path) {
                Ok(_) => return PermissionState::Ready,
                Err(err) if err.raw_os_error() == Some(16) => {
                    // EBUSY means the device exists and permission passed, just in use.
                    saw_busy = true;
                }
                Err(err) if err.kind() == ErrorKind::NotFound => continue,
                Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                    saw_perm_denied = true;
                }
                Err(_) => {}
            }
        }
        if saw_busy && !saw_perm_denied {
            return PermissionState::Ready;
        }
        let daemon_installed =
            std::path::Path::new("/Library/LaunchDaemons/com.wirefin.ChmodBPF.plist").exists()
                || std::path::Path::new("/Library/LaunchDaemons/org.wireshark.ChmodBPF.plist")
                    .exists();
        let install_hint = if daemon_installed {
            "ChmodBPF 已安装，但当前进程尚未获得 access_bpf 组；请重启应用/终端或重新登录后重试"
                .to_string()
        } else {
            "需 /dev/bpf 权限，点击「授权 BPF」可一键授权".to_string()
        };
        PermissionState::NeedsBpfAccess {
            device: "/dev/bpf0".to_string(),
            install_hint,
        }
    }
    #[cfg(target_os = "windows")]
    {
        if crate::windows::is_npcap_available() {
            PermissionState::Ready
        } else {
            PermissionState::NeedsNpcap {
                install_hint: "未检测到 Npcap 驱动：请安装 Npcap（建议取消勾选「仅管理员」以允许普通用户实时抓包）；离线 .pcapng 分析不受影响".to_string(),
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        if linux_has_capture_capability() {
            PermissionState::Ready
        } else {
            PermissionState::NeedsCapNetRaw {
                install_hint: "需要 CAP_NET_RAW 抓包权限：执行 `sudo setcap cap_net_raw,cap_net_admin=eip /path/to/wirefin-desktop`（或 `wirefin`）即可免 root 实时抓包".to_string(),
            }
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        PermissionState::Ready
    }
}

#[cfg(target_os = "linux")]
fn linux_has_capture_capability() -> bool {
    const CAP_NET_RAW_BIT: u64 = 1u64 << 13;
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return false;
    };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            if let Some(euid) = rest.split_whitespace().nth(1)
                && euid == "0"
            {
                return true;
            }
        } else if let Some(rest) = line.strip_prefix("CapEff:") {
            let hex = rest.trim();
            if let Ok(mask) = u64::from_str_radix(hex, 16)
                && (mask & CAP_NET_RAW_BIT) != 0
            {
                return true;
            }
        }
    }
    false
}

/// Returns default platform interface descriptors for the capture selector UI.
pub fn default_interfaces() -> Vec<InterfaceInfo> {
    #[cfg(target_os = "macos")]
    {
        vec![
            InterfaceInfo {
                name: "en0".to_string(),
                label: "Wi-Fi: en0".to_string(),
                is_loopback: false,
                is_up: true,
                is_running: true,
                has_address: true,
                addresses: Vec::new(),
            },
            InterfaceInfo {
                name: "lo0".to_string(),
                label: "Loopback: lo0".to_string(),
                is_loopback: true,
                is_up: true,
                is_running: true,
                has_address: true,
                addresses: vec!["127.0.0.1".to_string()],
            },
        ]
    }
    #[cfg(target_os = "windows")]
    {
        vec![InterfaceInfo {
            name: "\\Device\\NPF_Loopback".to_string(),
            label: "Loopback (Npcap)".to_string(),
            is_loopback: true,
            is_up: true,
            is_running: true,
            has_address: true,
            addresses: vec!["127.0.0.1".to_string()],
        }]
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        vec![InterfaceInfo {
            name: "any".to_string(),
            label: "All Interfaces: any".to_string(),
            is_loopback: false,
            is_up: true,
            is_running: true,
            has_address: true,
            addresses: Vec::new(),
        }]
    }
}

/// Installs a lightweight `com.wirefin.ChmodBPF` LaunchDaemon (~600B) via macOS native
/// administrator authorization so `/dev/bpf*` stays readable by `access_bpf` across reboots.
#[cfg(target_os = "macos")]
pub fn request_bpf_permission_persistent() -> Result<(), String> {
    use std::process::Command;

    let user = std::env::var("USER").unwrap_or_default();
    if user.is_empty()
        || !user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err("无法校验当前用户名".to_string());
    }

    let plist_path = "/Library/LaunchDaemons/com.wirefin.ChmodBPF.plist";
    let plist_content = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.wirefin.ChmodBPF</string>
  <key>ProgramArguments</key>
  <array>
    <string>/bin/sh</string>
    <string>-c</string>
    <string>chgrp access_bpf /dev/bpf* &amp;&amp; chmod 640 /dev/bpf*</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
</dict>
</plist>
"#;

    // Write directly to /Library/LaunchDaemons inside the elevated root script via single-line
    // base64 so there is no `/tmp` TOCTOU race and no AppleScript multiline quoting hazard.
    let plist_b64 = encode_base64(plist_content.as_bytes());
    let shell_cmd = format!(
        "dseditgroup -o read access_bpf >/dev/null 2>&1 || dseditgroup -o create access_bpf; \
         dseditgroup -o edit -a {user} -t user access_bpf; \
         printf %s '{plist_b64}' | /usr/bin/base64 -d > {plist_path}; \
         chown root:wheel {plist_path}; \
         chmod 644 {plist_path}; \
         chgrp access_bpf /dev/bpf* && chmod 640 /dev/bpf*; \
         launchctl bootstrap system {plist_path} >/dev/null 2>&1 || true"
    );
    let escaped = shell_cmd.replace('\\', "\\\\").replace('"', "\\\"");
    let script = format!("do shell script \"{escaped}\" with administrator privileges");
    let output = Command::new("osascript")
        .args(["-e", &script])
        .output()
        .map_err(|e| format!("拉起系统授权失败：{e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains("-128") {
            return Err("已取消系统授权".to_string());
        }
        return Err(format!("授权失败：{}", stderr.trim()));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}
