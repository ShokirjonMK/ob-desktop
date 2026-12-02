//! The person's own choices (not secrets, not trusted by the server): the tray language. One small file per user,
//! `~/.local/state/ob-companion/lang` (dir 0700, file 0600). Windows keeps the same choice in HKCU.
use crate::i18n::Lang;
use std::path::Path;

const FILE: &str = "lang";

/// The saved language, if any (a damaged or unknown value = None).
pub fn load_lang(state_dir: &Path) -> Option<Lang> {
    let t = std::fs::read_to_string(state_dir.join(FILE)).ok()?;
    let t = t.trim();
    (t.len() <= 8).then(|| Lang::from_code(t)).flatten()
}

/// Save atomically (temp file + rename); best effort.
pub fn save_lang(state_dir: &Path, lang: Lang) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = state_dir.join(format!("{FILE}.tmp"));
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(&tmp)?;
    f.write_all(lang.code().as_bytes())?;
    f.sync_all()?;
    std::fs::rename(tmp, state_dir.join(FILE))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saved_choice_round_trips_and_garbage_is_ignored() {
        let d = std::env::temp_dir().join(format!("ob-prefs-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        assert_eq!(load_lang(&d), None);
        for l in crate::i18n::ALL {
            save_lang(&d, l).unwrap();
            assert_eq!(load_lang(&d), Some(l));
        }
        std::fs::write(d.join(FILE), "klingon").unwrap();
        assert_eq!(load_lang(&d), None);
        std::fs::write(d.join(FILE), "../../etc").unwrap();
        assert_eq!(load_lang(&d), None);
        use std::os::unix::fs::PermissionsExt;
        save_lang(&d, Lang::Ru).unwrap();
        assert_eq!(
            std::fs::metadata(d.join(FILE))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        let _ = std::fs::remove_dir_all(d);
    }
}
