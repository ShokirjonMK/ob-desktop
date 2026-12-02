//! Tray strings in the five site languages: uz (Latin), oz (Uzbek Cyrillic), ru, en, kp (Karakalpak, Latin).
//! The texts are the Windows ones (generated into `strings.rs` by `scripts/gen-i18n.py`), so both apps say the same thing.
//! Selection: the person's tray choice (saved) > config `lang` > LC_ALL > LC_MESSAGES > LANG; `uz_UZ@cyrillic` -> oz,
//! `kaa*` -> kp; default uz.

use crate::strings;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    Uz,
    Oz,
    Ru,
    En,
    Kp,
}

impl Lang {
    pub fn code(&self) -> &'static str {
        match self {
            Lang::Uz => "uz",
            Lang::Oz => "oz",
            Lang::Ru => "ru",
            Lang::En => "en",
            Lang::Kp => "kp",
        }
    }

    pub fn from_code(c: &str) -> Option<Lang> {
        Some(match c {
            "uz" => Lang::Uz,
            "oz" => Lang::Oz,
            "ru" => Lang::Ru,
            "en" => Lang::En,
            "kp" | "kaa" | "qq" => Lang::Kp,
            _ => return None,
        })
    }

    /// From a POSIX locale string (`uz_UZ.UTF-8@cyrillic`, `ru_RU.UTF-8`, `kaa_UZ`, `C.UTF-8`).
    pub fn from_locale(l: &str) -> Option<Lang> {
        let l = l.to_ascii_lowercase();
        if l.starts_with("uz") {
            return Some(if l.contains("cyrillic") || l.contains("cyrl") {
                Lang::Oz
            } else {
                Lang::Uz
            });
        }
        if l.starts_with("kaa") {
            return Some(Lang::Kp);
        }
        if l.starts_with("ru") {
            return Some(Lang::Ru);
        }
        if l.starts_with("en") {
            return Some(Lang::En);
        }
        None
    }

    pub fn detect(config: Option<&str>, env: impl Fn(&str) -> Option<String>) -> Lang {
        if let Some(l) = config.and_then(Lang::from_code) {
            return l;
        }
        for k in ["LC_ALL", "LC_MESSAGES", "LANG"] {
            if let Some(v) = env(k).filter(|v| !v.is_empty()) {
                return Lang::from_locale(&v).unwrap_or(Lang::Uz);
            }
        }
        Lang::Uz
    }
}

pub const ALL: [Lang; 5] = [Lang::Uz, Lang::Oz, Lang::Ru, Lang::En, Lang::Kp];

impl Lang {
    /// Name of the language in itself (tray "Til" submenu; same as Windows `LangNames`).
    pub fn native_name(&self) -> &'static str {
        match self {
            Lang::Uz => "O\u{2018}zbekcha",
            Lang::Oz => "Ўзбекча",
            Lang::Ru => "Русский",
            Lang::En => "English",
            Lang::Kp => "Qaraqalpaqsha",
        }
    }
}

/// Text by key (`strings.rs`); an unknown key gives "" (the tests make sure no key used by the app is missing).
pub fn text(lang: Lang, key: &str) -> &'static str {
    let table = match lang {
        Lang::Uz => strings::UZ,
        Lang::Oz => strings::OZ,
        Lang::Ru => strings::RU,
        Lang::En => strings::EN,
        Lang::Kp => strings::KP,
    };
    table
        .iter()
        .find(|(k, _)| *k == key)
        .map(|(_, v)| *v)
        .unwrap_or("")
}

/// Fixed (untranslated) product name for the tray title.
pub const APP_NAME: &str = "Open Budget";

/// Menu texts the app shows (the rest are `dk_*` reason-code texts, see `reason.rs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum K {
    StateLabel,
    MenuReconnect,
    MenuQuit,
    MenuLanguage,
    MenuAbout,
    AboutDesc,
    AboutSite,
    VersionLabel,
    VersionLatest,
    VersionNew,
    VersionRequired,
}

impl K {
    #[cfg(test)]
    pub const ALL: [K; 11] = [
        K::StateLabel,
        K::MenuReconnect,
        K::MenuQuit,
        K::MenuLanguage,
        K::MenuAbout,
        K::AboutDesc,
        K::AboutSite,
        K::VersionLabel,
        K::VersionLatest,
        K::VersionNew,
        K::VersionRequired,
    ];
    pub fn key(&self) -> &'static str {
        match self {
            K::StateLabel => "state_label",
            K::MenuReconnect => "menu_reconnect",
            K::MenuQuit => "menu_exit",
            K::MenuLanguage => "menu_language",
            K::MenuAbout => "menu_about",
            K::AboutDesc => "about_desc",
            K::AboutSite => "about_site",
            K::VersionLabel => "version_label",
            K::VersionLatest => "version_latest",
            K::VersionNew => "version_new",
            K::VersionRequired => "version_required",
        }
    }
}

pub fn tr(lang: Lang, k: K) -> &'static str {
    text(lang, k.key())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locale_detection() {
        assert_eq!(Lang::from_locale("uz_UZ.UTF-8@cyrillic"), Some(Lang::Oz));
        assert_eq!(Lang::from_locale("uz_UZ.UTF-8"), Some(Lang::Uz));
        assert_eq!(Lang::from_locale("ru_RU.UTF-8"), Some(Lang::Ru));
        assert_eq!(Lang::from_locale("kaa_UZ"), Some(Lang::Kp));
        assert_eq!(Lang::from_locale("C.UTF-8"), None);
        let env = |k: &str| (k == "LANG").then(|| "ru_RU.UTF-8".to_string());
        assert_eq!(Lang::detect(None, env), Lang::Ru);
        assert_eq!(Lang::detect(Some("kp"), env), Lang::Kp, "config wins");
        assert_eq!(Lang::detect(None, |_| None), Lang::Uz, "default uz");
        assert_eq!(
            Lang::detect(None, |k| (k == "LANG").then(|| "de_DE.UTF-8".into())),
            Lang::Uz
        );
    }

    #[test]
    fn every_key_has_a_text_in_every_language() {
        for l in ALL {
            for k in K::ALL {
                assert!(!tr(l, k).is_empty(), "{k:?} {l:?}");
            }
            for key in strings::KEYS {
                assert!(!text(l, key).is_empty(), "{key} {l:?}");
            }
            assert_eq!(Lang::from_code(l.code()), Some(l));
        }
        assert_eq!(tr(Lang::Uz, K::StateLabel), "Holat");
        assert_eq!(tr(Lang::En, K::MenuQuit), "Quit");
        assert_eq!(Lang::Kp.native_name(), "Qaraqalpaqsha");
    }

    #[test]
    fn cyrillic_languages_are_cyrillic() {
        let cyr = |s: &str| s.chars().any(|c| ('\u{0400}'..='\u{04FF}').contains(&c));
        assert!(cyr(text(Lang::Oz, "dk_ok_0")) && cyr(text(Lang::Ru, "dk_ok_0")));
        assert!(!cyr(text(Lang::Uz, "dk_ok_0")) && !cyr(text(Lang::En, "dk_ok_0")));
    }
}
