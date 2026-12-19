//! Cross-platform capture interface metadata and permission probing.

/// Metadata for a selectable network interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceInfo {
    pub name: String,
    pub label: String,
    pub is_loopback: bool,
}

/// Result of checking whether live capture can start without elevating the GUI process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PermissionState {
    Ready,
    NeedsBpfAccess {
        device: String,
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
            Self::NeedsBpfAccess { install_hint, .. } | Self::NeedsNpcap { install_hint } => {
                Some(install_hint.as_str())
            }
        }
    }
}

/// Probes live capture permission on the current platform without modifying system state.
pub fn check_capture_permission() -> PermissionState {
    #[cfg(target_os = "macos")]
    {
        use std::fs::File;
        match File::open("/dev/bpf0") {
            Ok(_) => PermissionState::Ready,
            Err(_) => PermissionState::NeedsBpfAccess {
                device: "/dev/bpf0".to_string(),
                install_hint: "Install ChmodBPF (one-time authorization) or grant read access to /dev/bpf* so Wirefin can capture without running the GUI as sudo.".to_string(),
            },
        }
    }
    #[cfg(target_os = "windows")]
    {
        PermissionState::NeedsNpcap {
            install_hint: "Install Npcap (enable non-admin capture mode) to start live capture. Offline .pcapng inspection works without Npcap.".to_string(),
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        PermissionState::Ready
    }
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
            },
            InterfaceInfo {
                name: "lo0".to_string(),
                label: "lo0 (Loopback)".to_string(),
                is_loopback: true,
            },
        ]
    }
    #[cfg(target_os = "windows")]
    {
        vec![InterfaceInfo {
            name: "\\Device\\NPF_Loopback".to_string(),
            label: "Loopback (Npcap)".to_string(),
            is_loopback: true,
        }]
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        vec![InterfaceInfo {
            name: "any".to_string(),
            label: "any".to_string(),
            is_loopback: false,
        }]
    }
}
