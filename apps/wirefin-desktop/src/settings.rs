use std::path::PathBuf;

use gpui_kit::WindowAppearance;
use gpui_kit::component::ThemeMode;
use serde::{Deserialize, Serialize};

use crate::i18n::LanguagePreference;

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

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct AppSettings {
    pub theme: ThemePreference,
    pub language: LanguagePreference,
    #[serde(default)]
    pub update_feed_url: String,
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
            std::fs::create_dir_all(parent).map_err(|e| format!("create config dir failed: {e}"))?;
        }
        let body = serde_json::to_string_pretty(self)
            .map_err(|e| format!("serialize settings failed: {e}"))?;
        std::fs::write(&path, body).map_err(|e| format!("write settings failed: {e}"))?;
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
        };
        let raw = serde_json::to_string(&s).unwrap();
        let parsed: AppSettings = serde_json::from_str(&raw).unwrap();
        assert_eq!(parsed.theme, ThemePreference::Light);
        assert_eq!(parsed.language, LanguagePreference::EnUs);
        assert_eq!(
            parsed.update_feed_url,
            "https://example.com/wirefin/latest.json"
        );
    }

    #[test]
    fn old_settings_json_without_update_feed_url_deserializes() {
        let raw = r#"{"theme":"dark","language":"zh-cn"}"#;
        let parsed: AppSettings = serde_json::from_str(raw).unwrap();
        assert_eq!(parsed.theme, ThemePreference::Dark);
        assert_eq!(parsed.language, LanguagePreference::ZhCn);
        assert!(parsed.update_feed_url.is_empty());
    }
}
