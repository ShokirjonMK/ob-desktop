//! Texts of the automatic-update menu (1.0.10) in the five site languages (uz Latin, oz Cyrillic, ru, en, kp). Linux's own:
//! the Windows string tables have no update menu (Windows opens the site). `{0}` = a version or a code.
use crate::i18n::Lang;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum U {
    Check,
    Apply,
    Checking,
    Available,
    Downloading,
    Installing,
    Current,
    Wait,
    Failed,
}

impl U {
    #[cfg(test)]
    pub const ALL: [U; 9] = [
        U::Check,
        U::Apply,
        U::Checking,
        U::Available,
        U::Downloading,
        U::Installing,
        U::Current,
        U::Wait,
        U::Failed,
    ];
}

/// (uz, oz, ru, en, kp)
fn row(k: U) -> [&'static str; 5] {
    match k {
        U::Check => [
            "Yangilanishni tekshirish",
            "Янгиланишни текшириш",
            "Проверить обновления",
            "Check for updates",
            "Jańalanıwdı tekseriw",
        ],
        U::Apply => [
            "Yangilash: {0}",
            "Янгилаш: {0}",
            "Обновить: {0}",
            "Update: {0}",
            "Jańalaw: {0}",
        ],
        U::Checking => [
            "Yangilanish tekshirilmoqda...",
            "Янгиланиш текширилмоқда...",
            "Проверка обновлений...",
            "Checking for updates...",
            "Jańalanıw tekserilmekte...",
        ],
        U::Available => [
            "Yangi versiya bor: {0}",
            "Янги версия бор: {0}",
            "Доступна новая версия: {0}",
            "New version available: {0}",
            "Jańa versiya bar: {0}",
        ],
        U::Downloading => [
            "Yangilanish yuklanmoqda: {0}",
            "Янгиланиш юкланмоқда: {0}",
            "Загрузка обновления: {0}",
            "Downloading the update: {0}",
            "Jańalanıw júklenbekte: {0}",
        ],
        U::Installing => [
            "Yangilanish o'rnatilmoqda: {0}",
            "Янгиланиш ўрнатилмоқда: {0}",
            "Установка обновления: {0}",
            "Installing the update: {0}",
            "Jańalanıw ornatılmaqta: {0}",
        ],
        U::Current => [
            "Eng so'nggi versiya o'rnatilgan",
            "Энг сўнгги версия ўрнатилган",
            "Установлена последняя версия",
            "You have the latest version",
            "Eń sońǵı versiya ornatılǵan",
        ],
        U::Wait => [
            "Yangilanish keyinroq ({0})",
            "Янгиланиш кейинроқ ({0})",
            "Обновление позже ({0})",
            "The update comes later ({0})",
            "Jańalanıw keyinirek ({0})",
        ],
        U::Failed => [
            "Yangilanmadi ({0})",
            "Янгиланмади ({0})",
            "Обновление не удалось ({0})",
            "Update failed ({0})",
            "Jańalanbadı ({0})",
        ],
    }
}

pub fn ut(lang: Lang, k: U, arg: &str) -> String {
    let i = match lang {
        Lang::Uz => 0,
        Lang::Oz => 1,
        Lang::Ru => 2,
        Lang::En => 3,
        Lang::Kp => 4,
    };
    row(k)[i].replace("{0}", arg)
}

/// The menu info line of a view's update state ("" = nothing to say).
pub fn status_text(lang: Lang, phase: &str, version: Option<&str>, code: Option<&str>) -> String {
    let v = version.unwrap_or("");
    let c = code.unwrap_or("?");
    match phase {
        "checking" => ut(lang, U::Checking, ""),
        "available" => ut(lang, U::Available, v),
        "downloading" => ut(lang, U::Downloading, v),
        "installing" => ut(lang, U::Installing, v),
        "current" => ut(lang, U::Current, ""),
        "wait" => ut(lang, U::Wait, c),
        "failed" => ut(lang, U::Failed, c),
        _ => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::ALL;

    #[test]
    fn every_text_exists_in_every_language_and_cyrillic_is_cyrillic() {
        let cyr = |s: &str| s.chars().any(|c| ('\u{0400}'..='\u{04FF}').contains(&c));
        for l in ALL {
            for k in U::ALL {
                let t = ut(l, k, "1.0.10");
                assert!(!t.is_empty() && !t.contains("{0}"), "{k:?} {l:?}");
                assert_eq!(
                    cyr(&t),
                    matches!(l, Lang::Oz | Lang::Ru),
                    "{k:?} {l:?}: {t}"
                );
            }
        }
        assert_eq!(
            status_text(Lang::En, "failed", None, Some("E-UP-3")),
            "Update failed (E-UP-3)"
        );
        assert_eq!(
            status_text(Lang::Uz, "available", Some("1.0.10"), None),
            "Yangi versiya bor: 1.0.10"
        );
        assert_eq!(status_text(Lang::Uz, "", None, None), "");
    }
}
