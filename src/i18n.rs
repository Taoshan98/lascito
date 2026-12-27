//! Centralized supported locale registry for Lascito (8 languages).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SupportedLocale {
    It,
    En,
    Es,
    Zh,
    De,
    Fr,
    Pt,
    Ja,
}

impl SupportedLocale {
    pub const ALL: [SupportedLocale; 8] = [
        Self::It,
        Self::En,
        Self::Es,
        Self::Zh,
        Self::De,
        Self::Fr,
        Self::Pt,
        Self::Ja,
    ];

    pub fn parse(raw: &str) -> Option<Self> {
        let base = raw
            .trim()
            .split(['-', '_'])
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        match base.as_str() {
            "it" => Some(Self::It),
            "en" => Some(Self::En),
            "es" => Some(Self::Es),
            "zh" => Some(Self::Zh),
            "de" => Some(Self::De),
            "fr" => Some(Self::Fr),
            "pt" => Some(Self::Pt),
            "ja" => Some(Self::Ja),
            _ => None,
        }
    }

    pub fn parse_or_default(raw: &str) -> Self {
        Self::parse(raw).unwrap_or(Self::It)
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::It => "it",
            Self::En => "en",
            Self::Es => "es",
            Self::Zh => "zh",
            Self::De => "de",
            Self::Fr => "fr",
            Self::Pt => "pt",
            Self::Ja => "ja",
        }
    }

    pub fn native_name(&self) -> &'static str {
        match self {
            Self::It => "Italiano",
            Self::En => "English",
            Self::Es => "Español",
            Self::Zh => "中文",
            Self::De => "Deutsch",
            Self::Fr => "Français",
            Self::Pt => "Português",
            Self::Ja => "日本語",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_regional_variants_and_rejects_unknown() {
        assert_eq!(SupportedLocale::parse("it-IT"), Some(SupportedLocale::It));
        assert_eq!(SupportedLocale::parse("zh-CN"), Some(SupportedLocale::Zh));
        assert_eq!(SupportedLocale::parse("zh_TW"), Some(SupportedLocale::Zh));
        assert_eq!(SupportedLocale::parse("pt-BR"), Some(SupportedLocale::Pt));
        assert_eq!(SupportedLocale::parse("es-MX"), Some(SupportedLocale::Es));
        assert_eq!(SupportedLocale::parse("de-DE"), Some(SupportedLocale::De));
        assert_eq!(SupportedLocale::parse("fr-FR"), Some(SupportedLocale::Fr));
        assert_eq!(SupportedLocale::parse("ja-JP"), Some(SupportedLocale::Ja));
        assert_eq!(SupportedLocale::parse("en-GB"), Some(SupportedLocale::En));
        assert_eq!(SupportedLocale::parse("xx"), None);
        assert_eq!(SupportedLocale::ALL.len(), 8);
    }
}
