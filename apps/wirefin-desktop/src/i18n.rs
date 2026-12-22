use std::collections::HashMap;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU8, Ordering};

use serde::{Deserialize, Serialize};

const ZH_CN_JSON: &str = include_str!("../locales/zh-CN.json");
const EN_US_JSON: &str = include_str!("../locales/en-US.json");
const ZH_TO_EN_JSON: &str = include_str!("../locales/zh-to-en.json");

static CURRENT_LANG: AtomicU8 = AtomicU8::new(1); // 0 = ZhCn, 1 = EnUs

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UiLang {
    ZhCn,
    EnUs,
}

impl UiLang {
    pub fn code(self) -> &'static str {
        match self {
            Self::ZhCn => "zh-CN",
            Self::EnUs => "en-US",
        }
    }
}

pub fn set_current_lang(lang: UiLang) {
    let val = match lang {
        UiLang::ZhCn => 0,
        UiLang::EnUs => 1,
    };
    CURRENT_LANG.store(val, Ordering::Relaxed);
}

pub fn current_lang() -> UiLang {
    if CURRENT_LANG.load(Ordering::Relaxed) == 0 {
        UiLang::ZhCn
    } else {
        UiLang::EnUs
    }
}

#[macro_export]
macro_rules! tr_fmt {
    ($zh:literal, $en:literal $(, $arg:expr)* $(,)?) => {
        if $crate::i18n::current_lang() == $crate::i18n::UiLang::EnUs {
            format!($en $(, $arg)*)
        } else {
            format!($zh $(, $arg)*)
        }
    };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum LanguagePreference {
    #[default]
    Auto,
    #[serde(alias = "zh-CN", alias = "zh_cn", alias = "zh_CN")]
    ZhCn,
    #[serde(alias = "en-US", alias = "en_us", alias = "en_US", alias = "en")]
    EnUs,
}

impl LanguagePreference {
    pub fn resolve(self) -> UiLang {
        match self {
            Self::Auto => detect_os_lang(),
            Self::ZhCn => UiLang::ZhCn,
            Self::EnUs => UiLang::EnUs,
        }
    }
}

fn zh_map() -> &'static HashMap<String, String> {
    static MAP: OnceLock<HashMap<String, String>> = OnceLock::new();
    MAP.get_or_init(|| serde_json::from_str(ZH_CN_JSON).expect("valid zh-CN.json"))
}

fn en_map() -> &'static HashMap<String, String> {
    static MAP: OnceLock<HashMap<String, String>> = OnceLock::new();
    MAP.get_or_init(|| serde_json::from_str(EN_US_JSON).expect("valid en-US.json"))
}

fn zh_to_en_map() -> &'static HashMap<String, String> {
    static MAP: OnceLock<HashMap<String, String>> = OnceLock::new();
    MAP.get_or_init(|| serde_json::from_str(ZH_TO_EN_JSON).expect("valid zh-to-en.json"))
}

pub fn lang_from_locale_tag(tag: &str) -> UiLang {
    let lower = tag.trim().to_ascii_lowercase();
    if lower.starts_with("zh") {
        UiLang::ZhCn
    } else {
        UiLang::EnUs
    }
}

pub fn detect_os_lang() -> UiLang {
    if let Some(locale) = sys_locale::get_locale() {
        return lang_from_locale_tag(&locale);
    }
    for var in ["LC_ALL", "LC_MESSAGES", "LANG"] {
        if let Ok(val) = std::env::var(var)
            && !val.trim().is_empty()
            && val != "C"
            && val != "POSIX"
        {
            return lang_from_locale_tag(&val);
        }
    }
    UiLang::EnUs
}

pub fn t<'a>(lang: UiLang, key: &'a str) -> &'a str {
    let primary = match lang {
        UiLang::ZhCn => zh_map(),
        UiLang::EnUs => en_map(),
    };
    if let Some(val) = primary.get(key) {
        return val.as_str();
    }
    if let Some(val) = en_map().get(key) {
        return val.as_str();
    }
    key
}

/// Looks up the English phrase for a static Chinese UI string when the active language is English.
pub fn tr(zh: &'static str) -> &'static str {
    if current_lang() == UiLang::EnUs {
        zh_to_en_map().get(zh).map(|s| s.as_str()).unwrap_or(zh)
    } else {
        zh
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locale_dictionaries_have_full_key_parity() {
        let zh = zh_map();
        let en = en_map();
        for key in zh.keys() {
            assert!(en.contains_key(key), "missing key in en-US.json: {key}");
        }
        for key in en.keys() {
            assert!(zh.contains_key(key), "missing key in zh-CN.json: {key}");
        }
    }

    #[test]
    fn lookup_falls_back_to_key_when_missing() {
        assert_eq!(t(UiLang::EnUs, "nonexistent.key"), "nonexistent.key");
        assert_eq!(t(UiLang::ZhCn, "menu.tools.tls_key"), "解密密钥配置…");
        assert_eq!(t(UiLang::EnUs, "menu.tools.tls_key"), "Decryption Keys…");
    }

    #[test]
    fn parses_os_locale_tags() {
        assert_eq!(lang_from_locale_tag("zh-CN"), UiLang::ZhCn);
        assert_eq!(lang_from_locale_tag("zh_Hans_CN"), UiLang::ZhCn);
        assert_eq!(lang_from_locale_tag("en-US"), UiLang::EnUs);
        assert_eq!(lang_from_locale_tag("ja-JP"), UiLang::EnUs);
    }

    #[test]
    fn phrase_map_translates_when_english() {
        set_current_lang(UiLang::EnUs);
        assert_eq!(tr("保存修改"), "Save Changes");
        set_current_lang(UiLang::ZhCn);
        assert_eq!(tr("保存修改"), "保存修改");
    }
}
