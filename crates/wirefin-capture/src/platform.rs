//! Cross-platform capture interface metadata and permission probing.

/// Metadata for a selectable network interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceInfo {
    pub name: String,
    pub label: String,
    pub is_loopback: bool,
    pub is_up: bool,
    pub is_running: bool,
    pub has_address: bool,
}

impl InterfaceInfo {
    /// Returns `true` for non-loopback interfaces that are UP, RUNNING, and have an address
    /// (matching Wireshark's active-interface detection heuristic).
    pub fn is_active(&self) -> bool {
        !self.is_loopback && self.is_up && self.is_running && self.has_address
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
                label: "en0 (Wi-Fi)".to_string(),
                is_loopback: false,
                is_up: true,
                is_running: true,
                has_address: true,
            },
            InterfaceInfo {
                name: "lo0".to_string(),
                label: "lo0 (Loopback)".to_string(),
                is_loopback: true,
                is_up: true,
                is_running: true,
                has_address: true,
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
        }]
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        vec![InterfaceInfo {
            name: "any".to_string(),
            label: "any".to_string(),
            is_loopback: false,
            is_up: true,
            is_running: true,
            has_address: true,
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

    let tmp_plist = "/tmp/com.wirefin.ChmodBPF.plist";
    std::fs::write(tmp_plist, plist_content).map_err(|e| format!("写入临时 plist 失败：{e}"))?;

    let shell_cmd = format!(
        "dseditgroup -o read access_bpf >/dev/null 2>&1 || dseditgroup -o create access_bpf;          dseditgroup -o edit -a {user} -t user access_bpf;          mv {tmp_plist} {plist_path};          chown root:wheel {plist_path};          chmod 644 {plist_path};          chgrp access_bpf /dev/bpf* && chmod 640 /dev/bpf*;          launchctl bootstrap system {plist_path} >/dev/null 2>&1 || true"
    );
    let escaped = shell_cmd.replace('\\', "\\\\").replace('"', "\\\"");
    let script = format!("do shell script \"{escaped}\" with administrator privileges");
    let output = Command::new("osascript")
        .args(["-e", &script])
        .output()
        .map_err(|e| format!("拉起系统授权失败：{e}"))?;
    let _ = std::fs::remove_file(tmp_plist);

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains("-128") {
            return Err("已取消系统授权".to_string());
        }
        return Err(format!("授权失败：{}", stderr.trim()));
    }
    Ok(())
}
