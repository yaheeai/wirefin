use std::path::PathBuf;

use gpui_kit::WindowAppearance;
use gpui_kit::component::ThemeMode;
use serde::{Deserialize, Serialize};

use crate::i18n::LanguagePreference;
use crate::layout_tree::{FloatingRect, LayoutNode};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum ThemePreference {
    #[default]
    System,
    Dark,
    Light,
}

impl ThemePreference {
    pub fn resolve(self, appearance: WindowAppearance) -> ThemeMode {
        match self {
            Self::System => match appearance {
                WindowAppearance::Dark | WindowAppearance::VibrantDark => ThemeMode::Dark,
                WindowAppearance::Light | WindowAppearance::VibrantLight => ThemeMode::Light,
            },
            Self::Dark => ThemeMode::Dark,
            Self::Light => ThemeMode::Light,
        }
    }
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Sm2KeyBinding {
    /// Target server endpoint pattern, e.g. `"10.0.0.1:443"`, `"*:443"`, or `"*"`.
    pub endpoint: String,
    /// Path to SM2 server encryption private key (PEM / DER / 64-hex).
    pub key_path: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct DecryptionSettings {
    /// Global TLS 1.2 / 1.3 NSS SSLKEYLOGFILE path.
    pub tls_keylog_path: String,
    /// When true, TLCP sessions also look up `CLIENT_RANDOM` entries from `tls_keylog_path`.
    #[serde(default = "default_true")]
    pub tlcp_share_tls_keylog: bool,
    /// Optional dedicated TLCP KeyLog path (Tongsuo / GmSSL / SM browsers).
    pub tlcp_keylog_path: String,
    /// Server SM2 encryption private keys for static-SM2 TLCP offline decryption (`ECC_SM4_*`).
    pub tlcp_sm2_keys: Vec<Sm2KeyBinding>,
}

impl Default for DecryptionSettings {
    fn default() -> Self {
        Self {
            tls_keylog_path: String::new(),
            tlcp_share_tls_keylog: true,
            tlcp_keylog_path: String::new(),
            tlcp_sm2_keys: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppSettings {
    pub theme: ThemePreference,
    pub language: LanguagePreference,
    #[serde(default)]
    pub update_feed_url: String,
    #[serde(default = "default_true")]
    pub auto_check_updates: bool,
    #[serde(default)]
    pub decryption: DecryptionSettings,
    #[serde(default)]
    pub workspace_layout: Option<LayoutNode>,
    #[serde(default)]
    pub ai_floating: bool,
    #[serde(default)]
    pub ai_float_rect: FloatingRect,
    /// Whether secondary/detail fields inside tall protocol layers (>7 fields) are expanded by default.
    #[serde(default)]
    pub expand_secondary_layer_fields: bool,
    /// Recent committed display filter expressions (MRU, up to 8 entries).
    #[serde(default)]
    pub filter_history: Vec<String>,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            theme: ThemePreference::default(),
            language: LanguagePreference::default(),
            update_feed_url: String::new(),
            auto_check_updates: true,
            decryption: DecryptionSettings::default(),
            workspace_layout: None,
            ai_floating: false,
            ai_float_rect: FloatingRect::default(),
            expand_secondary_layer_fields: false,
            filter_history: Vec::new(),
        }
    }
}

impl AppSettings {
    pub fn config_path() -> Option<PathBuf> {
        dirs::config_dir().map(|dir| dir.join("wirefin").join("settings.json"))
    }

    pub fn load() -> Self {
        let Some(path) = Self::config_path() else {
            return Self::default();
        };
        let Ok(content) = std::fs::read_to_string(path) else {
            return Self::default();
        };
        serde_json::from_str(&content).unwrap_or_default()
    }

    pub fn save(&self) -> Result<PathBuf, String> {
        let path = Self::config_path().ok_or_else(|| "unable to resolve config dir".to_string())?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("create config dir failed: {e}"))?;
        }
        let body = serde_json::to_string_pretty(self)
            .map_err(|e| format!("serialize settings failed: {e}"))?;
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, body).map_err(|e| format!("write settings failed: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
        }
        std::fs::rename(&tmp, &path).map_err(|e| format!("commit settings failed: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_settings_follow_system() {
        let s = AppSettings::default();
        assert_eq!(s.theme, ThemePreference::System);
        assert_eq!(s.language, LanguagePreference::Auto);
    }

    #[test]
    fn theme_resolution_matches_appearance() {
        assert_eq!(
            ThemePreference::System.resolve(WindowAppearance::Dark),
            ThemeMode::Dark
        );
        assert_eq!(
            ThemePreference::System.resolve(WindowAppearance::VibrantDark),
            ThemeMode::Dark
        );
        assert_eq!(
            ThemePreference::System.resolve(WindowAppearance::Light),
            ThemeMode::Light
        );
        assert_eq!(
            ThemePreference::System.resolve(WindowAppearance::VibrantLight),
            ThemeMode::Light
        );
        assert_eq!(
            ThemePreference::Dark.resolve(WindowAppearance::Light),
            ThemeMode::Dark
        );
        assert_eq!(
            ThemePreference::Light.resolve(WindowAppearance::Dark),
            ThemeMode::Light
        );
    }

    #[test]
    fn settings_round_trip_json() {
        let s = AppSettings {
            theme: ThemePreference::Light,
            language: LanguagePreference::EnUs,
            update_feed_url: "https://example.com/wirefin/latest.json".to_string(),
            auto_check_updates: false,
            decryption: DecryptionSettings {
                tls_keylog_path: "/tmp/tls.log".to_string(),
                tlcp_share_tls_keylog: false,
                tlcp_keylog_path: "/tmp/tlcp.log".to_string(),
                tlcp_sm2_keys: vec![Sm2KeyBinding {
                    endpoint: "*:443".to_string(),
                    key_path: "/tmp/sm2_enc.pem".to_string(),
                    enabled: true,
                }],
            },
            workspace_layout: Some(LayoutNode::default_workspace()),
            ai_floating: true,
            ai_float_rect: FloatingRect::default(),
            expand_secondary_layer_fields: true,
            filter_history: vec!["arp || icmp".to_string(), "duration > 500".to_string()],
        };
        let raw = serde_json::to_string(&s).unwrap();
        let parsed: AppSettings = serde_json::from_str(&raw).unwrap();
        assert_eq!(parsed.theme, ThemePreference::Light);
        assert_eq!(parsed.language, LanguagePreference::EnUs);
        assert_eq!(
            parsed.update_feed_url,
            "https://example.com/wirefin/latest.json"
        );
        assert_eq!(parsed.decryption.tls_keylog_path, "/tmp/tls.log");
        assert!(!parsed.decryption.tlcp_share_tls_keylog);
        assert_eq!(parsed.decryption.tlcp_sm2_keys.len(), 1);
        assert!(parsed.expand_secondary_layer_fields);
        assert_eq!(parsed.filter_history.len(), 2);
    }

    #[test]
    fn old_settings_json_without_update_feed_url_deserializes() {
        let raw = r#"{"theme":"dark","language":"zh-cn"}"#;
        let parsed: AppSettings = serde_json::from_str(raw).unwrap();
        assert_eq!(parsed.theme, ThemePreference::Dark);
        assert_eq!(parsed.language, LanguagePreference::ZhCn);
        assert!(parsed.update_feed_url.is_empty());
        assert!(parsed.auto_check_updates);
        assert!(parsed.decryption.tlcp_share_tls_keylog);
        assert!(parsed.decryption.tlcp_sm2_keys.is_empty());
        assert!(!parsed.expand_secondary_layer_fields);
        assert!(parsed.filter_history.is_empty());
    }
}
