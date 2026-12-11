//! What the app exposes (tray colour + menu lines, `ob-companion status`). One source of truth, owned by the daemon.
//! No windows and no notifications: the site shows the details.
use crate::i18n::{text, tr, Lang, K};
use crate::reason;
use serde::ser::SerializeStruct;
use serde::{Serialize, Serializer};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UiState {
    /// config has no real server (placeholder): nothing is sent anywhere
    Unconfigured,
    NoTpm,
    TpmNoAccess,
    TpmError,
    Unregistered,
    Registering,
    /// the server refused the registration (e.g. tpm_untrusted, vm_detected): permanent until something changes
    Rejected,
    Connecting,
    Offline,
    Online,
    Outdated,
    Quarantined,
    Revoked,
    /// kill switch / desktop voting off in the panel
    Disabled,
}

impl UiState {
    /// PROTOCOL 7.1 state name (local-port `status.state`); Windows state-machine names.
    pub fn code(&self) -> &'static str {
        match self {
            UiState::Unconfigured
            | UiState::TpmNoAccess
            | UiState::TpmError
            | UiState::Unregistered => "starting",
            UiState::NoTpm => "no_tpm",
            UiState::Registering => "registering",
            UiState::Rejected => "unsupported",
            UiState::Connecting => "connecting",
            UiState::Offline => "offline",
            UiState::Online => "online",
            UiState::Outdated => "update_required",
            UiState::Quarantined => "quarantined",
            UiState::Revoked => "revoked",
            UiState::Disabled => "disabled",
        }
    }

    /// Tray colour: green online, amber transient, red blocked, grey unconfigured.
    pub fn colour(&self) -> [u8; 3] {
        match self {
            UiState::Online => [0x1e, 0x9e, 0x4a],
            UiState::Registering | UiState::Connecting | UiState::Unregistered => {
                [0xe0, 0x9b, 0x10]
            }
            UiState::Unconfigured => [0x80, 0x80, 0x80],
            _ => [0xd0, 0x2b, 0x2b],
        }
    }
}

/// `hb_ack.vote_block` / `tamper_blocked` details (TAMPER.md 5): voting refused by the server until `until` (server ms).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VoteBlockView {
    pub signals: Vec<String>,
    pub until: u64,
}

/// Automatic update progress (1.0.10): `phase` = "" | checking | available | downloading | installing | current | wait | failed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct UpdView {
    pub phase: &'static str,
    /// the version on offer / being installed (strict `X.Y.Z`)
    pub version: Option<String>,
    /// short code of a failure (`E-UP-3`, `upd_busy`, ...), never free text
    pub code: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct View {
    pub state: UiState,
    pub reg_number: Option<String>,
    pub version: String,
    /// newest released version according to the signed release manifest (`latest`), strict `X.Y.Z` only
    pub latest: Option<String>,
    /// last error code from the server (for support), never secrets
    pub last_error: Option<String>,
    pub vote_block: Option<VoteBlockView>,
    pub lang_code: &'static str,
    /// the official page that offers the new version: the held base URL (never anything a server frame sent)
    pub update_url: Option<String>,
    /// registration refused by the server (4xx): no new attempt before this wall-clock time (unix ms), 0 = none
    pub hold_until: u64,
    pub update: UpdView,
    /// the build has automatic update (config `update.enabled`): the tray shows its buttons
    pub update_on: bool,
}

/// `HH:mm` of a unix-ms instant in the user's local time zone (the wait text of the tray).
fn local_hhmm(unix_ms: u64) -> String {
    let t = (unix_ms / 1000) as libc::time_t;
    // SAFETY: `tm` is plain data fully written by localtime_r on success; localtime_r is thread-safe
    let tm = unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&t, &mut tm).is_null() {
            return String::new();
        }
        tm
    };
    format!("{:02}:{:02}", tm.tm_hour, tm.tm_min)
}

/// `latest` from a release document: only a strict `MAJOR.MINOR.PATCH` (<= 20 chars) is kept.
pub fn clean_latest(v: &str) -> Option<String> {
    (v.len() <= 20 && ob_core::version::parse(v).is_some()).then(|| v.to_string())
}

impl Serialize for View {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut o = s.serialize_struct("View", 12)?;
        o.serialize_field("state", &self.state)?;
        o.serialize_field("reg_number", &self.reg_number)?;
        o.serialize_field("version", &self.version)?;
        o.serialize_field("latest", &self.latest)?;
        o.serialize_field("last_error", &self.last_error)?;
        o.serialize_field("vote_block", &self.vote_block)?;
        o.serialize_field("dk", self.dk())?;
        o.serialize_field("lang", self.lang_code)?;
        o.serialize_field("update_url", &self.update_url)?;
        o.serialize_field("hold_s", &self.hold_s())?;
        o.serialize_field("update", &self.update)?;
        o.serialize_field("update_on", &self.update_on)?;
        o.end()
    }
}

impl View {
    pub fn new(lang: Lang) -> Self {
        View {
            state: UiState::Unregistered,
            reg_number: None,
            version: ob_core::APP_VERSION.into(),
            latest: None,
            last_error: None,
            vote_block: None,
            lang_code: lang.code(),
            update_url: None,
            hold_until: 0,
            update: UpdView::default(),
            update_on: false,
        }
    }

    /// Seconds left of the registration hold (0 = none), at most one day: `ob-companion status` `hold_s` (Windows pipe `hold_s`).
    pub fn hold_s(&self) -> u64 {
        self.hold_s_at(ob_core::replay::now_ms())
    }

    fn hold_s_at(&self, now_ms: u64) -> u64 {
        self.hold_until
            .saturating_sub(now_ms)
            .div_ceil(1000)
            .min(86_400)
    }

    pub fn lang(&self) -> Lang {
        Lang::from_code(self.lang_code).unwrap_or(Lang::Uz)
    }

    /// A newer version than this one exists (the signed manifest's `latest`).
    pub fn update_available(&self) -> bool {
        self.latest.as_deref().is_some_and(|l| {
            ob_core::version::cmp(l, &self.version) == Ok(std::cmp::Ordering::Greater)
        })
    }

    /// The reason code of this view (`DK-...`).
    pub fn dk(&self) -> &'static str {
        reason::of_view(
            self.state,
            self.last_error.as_deref(),
            self.vote_block.is_some(),
            self.update_available(),
        )
    }

    /// Tray colour: a server vote block shows red even while online.
    pub fn colour(&self) -> [u8; 3] {
        if self.state == UiState::Online && self.vote_block.is_some() {
            return UiState::Revoked.colour();
        }
        self.state.colour()
    }

    /// The one status line: reason text + code (`Proksi ruxsat bermadi (DK-NET-3)`); online shows no code.
    pub fn label(&self) -> String {
        self.label_at(ob_core::replay::now_ms(), local_hhmm)
    }

    /// `label` with the clock and the local-time formatter injected (tests).
    fn label_at(&self, now_ms: u64, hhmm: impl Fn(u64) -> String) -> String {
        let code = self.dk();
        let mut t = reason::code_text(self.lang(), code).to_string();
        // Windows 1.0.16 (W11): the registration limit is not "server busy" but an exact wait: "... after HH:mm"
        if code == reason::SERVER_BUSY && self.hold_s_at(now_ms) > 0 {
            t = text(self.lang(), "hold_wait").replace("{0}", &hhmm(self.hold_until));
        }
        if code == reason::OK {
            t
        } else {
            format!("{t} ({code})")
        }
    }

    /// Menu line `Holat: <label>`.
    pub fn status_line(&self) -> String {
        format!("{}: {}", tr(self.lang(), K::StateLabel), self.label())
    }

    /// Menu line `Versiya: 1.0.4 - oxirgi versiya` | `... - yangi versiya bor: 1.0.5` | `... - yangilash majburiy (1.0.5)`.
    pub fn version_line(&self) -> String {
        version_line(
            self.lang(),
            &self.version,
            self.latest.as_deref(),
            self.state == UiState::Outdated,
        )
    }

    /// Clicking the status / version line opens the official page only when there is something to update.
    pub fn update_page(&self) -> Option<&str> {
        (self.state == UiState::Outdated || self.update_available())
            .then_some(self.update_url.as_deref())
            .flatten()
    }
}

/// Windows `VersionText.Line` (same vectors): the version row of the tray menu.
pub fn version_line(lang: Lang, cur: &str, latest: Option<&str>, required: bool) -> String {
    let head = format!(
        "{}: {}",
        tr(lang, K::VersionLabel),
        if cur.is_empty() { "?" } else { cur }
    );
    let latest = latest.and_then(clean_latest);
    if required {
        return match &latest {
            Some(l) => format!("{head} - {} ({l})", tr(lang, K::VersionRequired)),
            None => format!("{head} - {}", tr(lang, K::VersionRequired)),
        };
    }
    match (latest.as_deref(), ob_core::version::parse(cur)) {
        (Some(l), Some(me)) => {
            if ob_core::version::parse(l).is_some_and(|l| l > me) {
                format!("{head} - {}: {l}", tr(lang, K::VersionNew))
            } else {
                format!("{head} - {}", tr(lang, K::VersionLatest))
            }
        }
        _ => head,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_tpm_label_and_colours() {
        let mut v = View::new(Lang::Uz);
        v.state = UiState::NoTpm;
        assert_eq!(v.label(), "TPM 2.0 topilmadi (DK-TPM-0)");
        assert_eq!(v.status_line(), "Holat: TPM 2.0 topilmadi (DK-TPM-0)");
        assert_eq!(v.colour(), [0xd0, 0x2b, 0x2b]);
        v.state = UiState::Online;
        assert_eq!(v.colour(), [0x1e, 0x9e, 0x4a]);
        assert_eq!(v.label(), "Onlayn", "online shows no code");
        v.vote_block = Some(VoteBlockView {
            signals: vec!["preload".into()],
            until: 0,
        });
        assert_eq!(v.colour(), [0xd0, 0x2b, 0x2b], "vote block = red");
        assert_eq!(v.label(), "Ovoz vaqtincha bloklangan (DK-VOTE-1)");
        let j = serde_json::to_string(&v).unwrap();
        assert!(
            j.contains(r#""state":"online""#)
                && j.contains(r#""vote_block":{"signals":["preload"]"#)
                && j.contains(r#""dk":"DK-VOTE-1""#),
            "{j}"
        );
    }

    /// Windows 1.0.16 W11: while a registration refusal holds, the status line names the time of the next attempt.
    #[test]
    fn hold_wait_in_the_status_line() {
        let mut v = View::new(Lang::En);
        v.state = UiState::Unregistered;
        v.last_error = Some("rate_limited".into());
        v.hold_until = 1_000_000 + 5 * 60_000;
        let at = |now| v.label_at(now, |_| "14:05".into());
        assert_eq!(
            at(1_000_000),
            "Too many attempts, the app will retry by itself after 14:05 (DK-SRV-2)"
        );
        assert_eq!(v.hold_s_at(1_000_000), 300);
        assert_eq!(v.hold_s_at(1_000_001), 300, "rounded up");
        // the wait is over: the ordinary text again
        assert_eq!(
            at(2_000_000),
            format!("{} (DK-SRV-2)", reason::code_text(Lang::En, "DK-SRV-2"))
        );
        assert_eq!(v.hold_s_at(2_000_000), 0);
        // other reasons keep their own text even with a hold
        v.last_error = Some("registration_paused".into());
        assert!(!v.label_at(1_000_000, |_| "14:05".into()).contains("14:05"));
        let mut u = View::new(Lang::Uz);
        u.last_error = Some("rate_limited".into());
        u.hold_until = u64::MAX;
        assert_eq!(u.hold_s_at(0), 86_400, "capped at a day");
        let j = serde_json::to_value(&v).unwrap();
        assert!(j["hold_s"].is_u64());
        // every language has the {0} placeholder
        for l in crate::i18n::ALL {
            assert!(text(l, "hold_wait").contains("{0}"), "{l:?}");
        }
        assert!(local_hhmm(1_700_000_000_000).len() == 5);
    }

    /// `ob-companion status --json`: version + latest + dk (LOCAL-PORT status / Windows pipe status fields).
    #[test]
    fn state_codes_are_the_protocol_names() {
        let allowed = [
            "starting",
            "no_tpm",
            "registering",
            "unsupported",
            "connecting",
            "online",
            "offline",
            "revoked",
            "quarantined",
            "update_required",
            "disabled",
        ];
        use UiState::*;
        for s in [
            Unconfigured,
            NoTpm,
            TpmNoAccess,
            TpmError,
            Unregistered,
            Registering,
            Rejected,
            Connecting,
            Offline,
            Online,
            Outdated,
            Quarantined,
            Revoked,
            Disabled,
        ] {
            assert!(allowed.contains(&s.code()), "{s:?}");
        }
    }

    #[test]
    fn status_json_has_version_latest_dk() {
        let mut v = View::new(Lang::En);
        v.state = UiState::Online;
        v.version = "1.0.4".into();
        v.latest = Some("1.0.5".into());
        let j: serde_json::Value = serde_json::to_value(&v).unwrap();
        assert_eq!(j["version"], "1.0.4");
        assert_eq!(j["latest"], "1.0.5");
        assert_eq!(j["dk"], "DK-OK-1");
        assert_eq!(j["lang"], "en");
        assert_eq!(v.label(), "Online, new version available (DK-OK-1)");
    }

    /// The same vectors as Windows `VersionText.Line` tests (SeniorTests.cs) + the "server has not said yet" cases.
    #[test]
    fn version_text_vectors() {
        let l = Lang::Uz;
        assert_eq!(
            version_line(l, "1.0.6", Some("1.0.6"), false),
            "Versiya: 1.0.6 - oxirgi versiya"
        );
        assert_eq!(
            version_line(l, "1.0.6", Some("1.0.7"), false),
            "Versiya: 1.0.6 - yangi versiya bor: 1.0.7"
        );
        assert_eq!(
            version_line(l, "1.0.6", Some("1.0.7"), true),
            "Versiya: 1.0.6 - yangilash majburiy (1.0.7)"
        );
        assert_eq!(version_line(l, "1.0.6", None, false), "Versiya: 1.0.6");
        assert_eq!(
            version_line(l, "1.0.6", None, true),
            "Versiya: 1.0.6 - yangilash majburiy"
        );
        assert_eq!(version_line(l, "", None, false), "Versiya: ?");
        assert_eq!(
            version_line(l, "1.0.10", Some("1.0.6"), false),
            "Versiya: 1.0.10 - oxirgi versiya",
            "newer than the published latest"
        );
        assert_eq!(
            version_line(l, "1.0.6", Some("<b>x</b>"), false),
            "Versiya: 1.0.6",
            "garbage latest is dropped"
        );
        assert_eq!(
            version_line(Lang::En, "1.0.6", Some("1.0.7"), false),
            "Version: 1.0.6 - new version available: 1.0.7"
        );
        assert_eq!(
            version_line(Lang::Ru, "1.0.6", Some("1.0.6"), false),
            "Версия: 1.0.6 - последняя версия"
        );
    }

    #[test]
    fn update_page_only_when_something_to_update() {
        let mut v = View::new(Lang::Uz);
        v.update_url = Some("https://openbudget.uz/".into());
        v.state = UiState::Online;
        v.latest = Some(v.version.clone());
        assert_eq!(v.update_page(), None);
        v.latest = Some("9.9.9".into());
        assert_eq!(v.update_page(), Some("https://openbudget.uz/"));
        v.latest = None;
        v.state = UiState::Outdated;
        assert_eq!(v.update_page(), Some("https://openbudget.uz/"));
    }
}
