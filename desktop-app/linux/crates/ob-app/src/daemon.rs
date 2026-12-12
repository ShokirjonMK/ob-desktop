//! The running app (one per user session): TPM check -> version policy -> registration -> signed config (+ base URL,
//! PROTOCOL.md 2.4) -> WebSocket presence with the random local port, the loopback link channel (LOCAL-PORT.md) and the
//! windowless vote intent (PROTOCOL.md 2.6). No dialogs, no notifications: the tray colour is the only UI, the site shows
//! the status. Everything that matters is decided by the server; the app carries TPM proofs.
use crate::ctl::{Cmd, Reply};
use crate::errors;
use crate::i18n::Lang;
use crate::store::StoreFile;
use crate::view::{clean_latest, UiState, View, VoteBlockView};
use ob_core::backoff::{jitter_random, registration_wait, Backoff, RETRY_AFTER_CAP_MS};
use ob_core::base::{self, Base, Decision};
use ob_core::config::Config;
use ob_core::docs::{self, KeyRing};
use ob_core::inv;
use ob_core::local::caller::{AllowAll, CallerCheck};
use ob_core::local::server::{LocalServer, OriginList};
use ob_core::local::{LinkResult, LocalBackend};
use ob_core::net::http::ServerApi;
use ob_core::net::ws::{self, After, End, Ready};
use ob_core::proto::{self, DskSigner as _};
use ob_core::{crypto, Error};
use ob_platform_linux::fs::Fs;
use ob_platform_linux::inventory::{self, Sections};
use ob_platform_linux::tamper::Probe;
use ob_platform_linux::{DskSigner, Tpm, TpmStatus};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use std::time::Instant;
use tokio::sync::{mpsc, watch, Notify};

mod updater;

pub struct App {
    pub cfg: Config,
    /// `~/.local/state/ob-companion` (the saved tray language lives here)
    state_dir: std::path::PathBuf,
    /// ordinary backoff of failed registrations (the 4xx floor and `registration_paused` are added on top, P-17)
    reg_backoff: Mutex<Backoff>,
    /// P-14: set when the installed binary was replaced under this process (package upgrade): the process exits with failure
    /// so the user unit restarts it with the new code
    pub stale: AtomicBool,
    /// hash of the signed config last handed to the policy helper (P-13)
    policy_sent: Mutex<String>,
    tpm: Arc<dyn Tpm>,
    api: ServerApi,
    store: StoreFile,
    pub view: watch::Sender<View>,
    ring: Mutex<KeyRing>,
    settings: Mutex<Option<Value>>,
    origins: OriginList,
    shutdown: watch::Sender<bool>,
    /// stops the current WebSocket session only ("Qayta ulash")
    conn_stop: Mutex<Option<watch::Sender<bool>>>,
    recheck: Notify,
    /// audit O-6: the server refused our protocol (`proto_unsupported`): OUTDATED, no retries until "Qayta ulash" / restart
    proto_refused: AtomicBool,
    fp_all: Mutex<String>,
    /// TAMPER.md signals of this process; reported in every hb and intent, never acted on locally
    probe: Probe,
    local: tokio::sync::Mutex<Option<LocalServer>>,
    /// the base URL in use (PROTOCOL.md 2.4): bootstrap from the package config or a signed-config base
    base: Mutex<Base>,
    /// consecutive transport failures on the current base (PROTOCOL 2.4 band 6: 2 = next base of the ring)
    failures: AtomicU32,
    /// after the ring left a config-moved base, the config's base is not applied again until a NEWER config (seq)
    fallback_seq: Mutex<Option<u64>>,
    offer_busy: AtomicBool,
    /// app frames of the live WS session (link_claim)
    outbox: Mutex<Option<mpsc::Sender<Value>>>,
    /// obvote://link (PROTOCOL 4.4): the latest URL waiting to be claimed, the claim awaiting its ack, the last send
    claim_pending: Mutex<Option<(String, String, Instant)>>,
    claim_in_flight: Mutex<Option<(String, Instant)>>,
    claim_last: Mutex<Option<Instant>>,
    /// `offer_cancel` of the offer that is being answered: its intent is not sent (again)
    cancelled_offer: Mutex<Option<String>>,
    /// consecutive `bad_signature` answers of background inventory reports (3 = register again, Windows W12)
    bad_sig: AtomicU32,
    /// `expires_at` (server ms) of the signed config held now; 0 = none
    config_expires: AtomicU64,
}

/// The signed config is asked for again this long before it expires (Windows 1.0.16 `ConfigRefreshAheadMs`); checked every 5 min.
const CONFIG_REFRESH_AHEAD_MS: u64 = 3 * 3_600_000;
const CONFIG_REFRESH_CHECK: Duration = Duration::from_secs(300);

/// An expired config falls back to the strictest defaults and drops `obvote://` requests: refresh it before that.
pub fn config_refresh_due(expires_at: u64, now_ms: u64, ahead_ms: u64) -> bool {
    expires_at != 0 && expires_at.saturating_sub(now_ms) < ahead_ms
}

/// W6 / V27 `intent_retry`: the waits before the 2nd and 3rd send of the same intent.
pub const INTENT_RETRY_DELAYS_MS: [u64; 2] = [300, 1000];

/// V27 `intent_retry`: the wait before sending the same intent again, or None (stop): only after a network failure / 5xx
/// (`retryable`), at most twice, while the offer is neither expired nor cancelled.
pub fn intent_retry_delay(
    retryable: bool,
    retries_done: usize,
    now_ms: u64,
    offer_expires: u64,
    cancelled: bool,
) -> Option<u64> {
    if !retryable || cancelled || now_ms >= offer_expires {
        return None;
    }
    INTENT_RETRY_DELAYS_MS.get(retries_done).copied()
}

/// Windows W6: a vote intent is sent again (same body, the server answers a repeat with the earlier result) after a network
/// failure or a 5xx; never after a server answer below 500.
pub fn intent_retryable(e: &Error) -> bool {
    match e {
        Error::Net(_) => true,
        Error::Server { status, .. } => *status >= 500,
        _ => false,
    }
}

fn details_of(e: &Error) -> Option<Value> {
    match e {
        Error::Server { details, .. } => details.clone(),
        _ => None,
    }
}

/// `vote_block` / `tamper_blocked` details -> view (only tamper-name shaped signals are kept).
fn vote_block_of(v: &Value) -> Option<VoteBlockView> {
    let signals: Vec<String> = v["signals"]
        .as_array()?
        .iter()
        .filter_map(Value::as_str)
        .filter(|s| {
            s.len() <= 32
                && s.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        })
        .map(String::from)
        .take(32)
        .collect();
    (!signals.is_empty()).then(|| VoteBlockView {
        signals,
        until: v["until"].as_u64().unwrap_or(0),
    })
}

/// "Forever" for the supervisor sleep after `proto_unsupported` (one year; the recheck notification ends it earlier).
const PROTO_REFUSED_WAIT_S: u64 = 365 * 24 * 3600;

fn code_of(e: &Error) -> String {
    match e {
        Error::Server { code, .. } => code.clone(),
        // the cause as a code (dns, timeout, refused, pin_mismatch, proxy_auth, ...): the tray's DK code is derived from it
        Error::Net(c)
            if !c.is_empty()
                && c.len() <= 32
                && c.bytes().all(|b| b.is_ascii_lowercase() || b == b'_') =>
        {
            c.clone()
        }
        Error::Net(_) => "network".into(),
        other => format!("{other}").chars().take(60).collect(),
    }
}

/// A short machine code (`ws_unavailable`), as opposed to a human message ("heartbeat not acknowledged").
fn is_code_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 41
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// PROTOCOL 2.4 band 6 transport failure of a REST call: no HTTP answer (network / TLS / pin), a Cloudflare 520..530 or
/// a 502/504 without a wait (`error.retry_after` / `Retry-After`; S9). The wait itself is unchanged (sync_time: 30 s).
fn is_transport(e: &Error) -> bool {
    match e {
        Error::Net(_) => true,
        Error::Server {
            status,
            retry_after_ms,
            ..
        } => base::transport_failure(*status, retry_after_ms.map_or(0, |ms| ms.div_ceil(1000))),
        _ => false,
    }
}

/// The official page that offers a new version: the held base (bootstrap or signed-config base), with a trailing slash.
pub fn update_page(base_url: &str) -> String {
    format!("{}/", base_url.trim_end_matches('/'))
}

fn wall_ms() -> u64 {
    ob_core::replay::now_ms()
}

/// A failed registration step: the code plus what decides how long to wait (P-17).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegFail {
    pub code: String,
    /// HTTP status of a server refusal (None = transport / local error)
    pub status: Option<u16>,
    pub retry_after_ms: Option<u64>,
    /// a PROTOCOL 2.4 band 6 transport failure (`is_transport`): counts toward the base ring rotation
    pub transport: bool,
}

impl RegFail {
    fn local(code: &str) -> Self {
        RegFail {
            code: code.into(),
            status: None,
            retry_after_ms: None,
            transport: false,
        }
    }
}

impl From<&Error> for RegFail {
    fn from(e: &Error) -> Self {
        match e {
            Error::Server {
                status,
                code,
                retry_after_ms,
                ..
            } => RegFail {
                code: code.clone(),
                status: Some(*status),
                retry_after_ms: *retry_after_ms,
                transport: is_transport(e),
            },
            other => RegFail {
                transport: is_transport(other),
                ..RegFail::local(&code_of(other))
            },
        }
    }
}

/// P-14: this process is older than the installed binary. `link` = `readlink /proc/self/exe`; `started_ino` = inode of that
/// executable at start; `now_ino` = inode of the file at the same path now.
pub fn is_stale(link: &str, started_ino: u64, now_ino: Option<u64>) -> bool {
    link.ends_with(" (deleted)") || now_ino.is_some_and(|i| i != started_ino)
}

impl App {
    pub fn new(
        cfg: Config,
        state_dir: &std::path::Path,
        lang: Lang,
        tpm: Arc<dyn Tpm>,
    ) -> ob_core::Result<Arc<App>> {
        let store = StoreFile::open_tpm(state_dir, tpm.as_ref());
        // the stored (moved) base, if any and still valid for this build; otherwise the bootstrap base
        let st = store.load();
        let boot = cfg.bootstrap();
        let held = match st.base_url.clone() {
            // a spare base of the bootstrap (band 6 ring): its pins come from the package config
            Some(u) if u != boot.url && cfg.ring().iter().any(|b| b.url == u) => {
                cfg.ring().into_iter().find(|b| b.url == u).unwrap_or(boot)
            }
            Some(u)
                if u != boot.url
                    && base::accept_pins(None, &u, &st.base_pins, cfg.prod, cfg.http_allowed())
                        == "ok" =>
            {
                Base {
                    url: u,
                    pins: st.base_pins.clone(),
                }
            }
            _ => boot,
        };
        let api = ServerApi::new(&cfg.with_base(&held), ob_platform_linux::arch())?;
        let (view, _) = watch::channel(View::new(lang));
        let (shutdown, _) = watch::channel(false);
        let ring = cfg.server_ring();
        let mut v0 = View::new(lang);
        v0.update_url = Some(update_page(&held.url));
        v0.update_on = cfg.update.enabled;
        let _ = view.send_replace(v0);
        Ok(Arc::new(App {
            store,
            reg_backoff: Mutex::new(Backoff::new(cfg.backoff_base_ms.max(5_000), 60_000)),
            stale: AtomicBool::new(false),
            policy_sent: Mutex::new(String::new()),
            state_dir: state_dir.to_path_buf(),
            cfg,
            tpm,
            api,
            view,
            ring: Mutex::new(ring),
            settings: Mutex::new(None),
            origins: Arc::new(std::sync::RwLock::new(vec![])),
            shutdown,
            conn_stop: Mutex::new(None),
            recheck: Notify::new(),
            proto_refused: AtomicBool::new(false),
            fp_all: Mutex::new(String::new()),
            probe: Probe::default(),
            local: tokio::sync::Mutex::new(None),
            base: Mutex::new(held),
            failures: AtomicU32::new(0),
            fallback_seq: Mutex::new(None),
            offer_busy: AtomicBool::new(false),
            outbox: Mutex::new(None),
            claim_pending: Mutex::new(None),
            claim_in_flight: Mutex::new(None),
            claim_last: Mutex::new(None),
            cancelled_offer: Mutex::new(None),
            bad_sig: AtomicU32::new(0),
            config_expires: AtomicU64::new(0),
        }))
    }

    pub fn set_state(&self, s: UiState) {
        self.view.send_modify(|v| v.state = s);
    }

    fn set_error(&self, code: Option<String>) {
        self.view.send_modify(|v| v.last_error = code);
    }

    pub fn stop(&self) {
        let _ = self.shutdown.send(true);
        self.end_session();
    }

    fn end_session(&self) {
        if let Some(tx) = self.conn_stop.lock().unwrap().as_ref() {
            let _ = tx.send(true);
        }
    }

    /// Tray "Qayta ulash": drop the channel and run the whole check again now.
    pub fn reconnect(&self) {
        // Windows W3: after a registration refusal "Qayta ulash" does not skip the wait (every attempt eats the daily quota)
        let st = self.store.load();
        if st.device_id.is_none() && st.reg_not_before > wall_ms() {
            log::info!(
                "reconnect: registration wait not over ({} s)",
                (st.reg_not_before - wall_ms()) / 1000
            );
            return;
        }
        self.store.update(|s| s.rejected = None);
        self.proto_refused.store(false, Ordering::Relaxed);
        self.end_session();
        self.recheck.notify_one();
    }

    /// Tray "Til" / `ob-companion lang`: the person's language, saved for this user; every tray text follows at once.
    pub fn set_lang(&self, code: &str) -> bool {
        let Some(l) = Lang::from_code(code) else {
            return false;
        };
        let _ = crate::prefs::save_lang(&self.state_dir, l);
        self.view.send_modify(|v| v.lang_code = l.code());
        true
    }

    /// `latest` of a verified release document -> the version line / `DK-OK-1`.
    fn note_latest(&self, doc: &Value) {
        let latest = doc["latest"].as_str().and_then(clean_latest);
        self.view.send_if_modified(|v| {
            let changed = v.latest != latest;
            v.latest = latest;
            changed
        });
    }

    /// Re-read the signed release manifest only to refresh `latest` (hourly while running: "yangi versiya bor").
    pub async fn refresh_latest(&self) {
        let (distro, _) = self.distro();
        if let Ok(doc) = self
            .api
            .version(ob_platform_linux::arch(), &self.cfg.channel, &distro)
            .await
        {
            if docs::accept_release(
                &doc,
                &self.cfg.release_ring(),
                self.now(),
                "linux",
                ob_platform_linux::arch(),
            )
            .is_ok()
            {
                self.note_latest(&doc);
            }
        }
    }

    /// P-13: give the root policy helper the verified signed config (it re-verifies; we only deliver it).
    fn publish_policy(&self, canon: &str) {
        let h = ob_core::crypto::sha256_hex(canon.as_bytes());
        {
            let mut g = self.policy_sent.lock().unwrap();
            if *g == h {
                return;
            }
            *g = h;
        }
        if crate::policy::publish(canon, ob_platform_linux::paths::unsafe_free_uid()) {
            log::info!("policy: signed config handed to the helper");
        }
    }

    fn settings(&self) -> Option<Value> {
        self.settings.lock().ok().and_then(|g| g.clone())
    }

    fn now(&self) -> u64 {
        self.api.now_ms()
    }

    fn held_base(&self) -> Base {
        self.base.lock().unwrap().clone()
    }

    // -------------------------------------------------------------------------------------------- config

    /// Verify + apply a server config document. Ok(true) = applied, kill switch -> state Disabled.
    fn apply_config(&self, doc: &Value) -> Result<bool, docs::DocError> {
        let st = self.store.load();
        let held = st.config_doc.as_deref().map(|t| (st.config_seq, t));
        let ring = self.ring.lock().map(|g| g.clone()).unwrap_or_default();
        let canon = docs::accept_config(doc, &ring, self.now(), st.device_id.as_deref(), held)?;
        let seq = doc["seq"].as_u64().unwrap_or(0);
        self.config_expires
            .store(doc["expires_at"].as_u64().unwrap_or(0), Ordering::Relaxed);
        // settings.code_signers (TAMPER.md 8) are Windows Authenticode leaf hashes: not applicable on Linux (ignored)
        let settings = doc["settings"].clone();
        if let Ok(mut r) = self.ring.lock() {
            r.absorb_next_keys(&settings);
        }
        if let Ok(mut o) = self.origins.write() {
            *o = settings["local_origins"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
        }
        if let Ok(mut s) = self.settings.lock() {
            *s = Some(settings.clone());
        }
        let _ = self.api.set_base(&self.held_base().url, &self.pins());
        self.publish_policy(&canon);
        self.store.update(|s| {
            s.config_doc = Some(canon);
            s.config_seq = seq;
        });
        if settings["kill_switch"] == true {
            self.set_state(UiState::Disabled);
            return Ok(false);
        }
        if let Some(min) = settings["min_version"].as_str() {
            if ob_core::version::is_outdated(ob_core::APP_VERSION, min) {
                self.set_state(UiState::Outdated);
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// TLS pins of the base in use: bootstrap base = build pins + config `tls_pins` (config can only ADD);
    /// a moved base = exactly the pins its signed `base` block gave.
    fn pins(&self) -> Vec<String> {
        let b = self.held_base();
        if b.url != self.cfg.base_url {
            return b.pins;
        }
        let mut pins = self.cfg.tls_pins.clone();
        if let Some(s) = self.settings() {
            for p in s["tls_pins"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
            {
                if !pins.iter().any(|x| x == p) {
                    pins.push(p.to_string());
                }
            }
        }
        pins
    }

    /// PROTOCOL.md 2.4 / E-BASE-1..4 on the verified config held now (`settings.base`). A switch happens only after the new
    /// base answered `time` + `version` with its own pins; it takes effect on the next connection.
    async fn apply_base(&self) {
        let Some(s) = self.settings() else { return };
        let seq = self.store.load().config_seq;
        if self.fallback_seq.lock().unwrap().is_some_and(|f| seq <= f) {
            return;
        }
        let held = self.held_base();
        let (prod, http) = (self.cfg.prod, self.cfg.http_allowed());
        let d = base::decide(&held, true, s.get("base"), self.now(), prod, http, |_| true);
        let t = match d {
            Decision::Ignore(r) => {
                log::warn!("config base ignored: {r}");
                return;
            }
            Decision::Keep(_) => return,
            Decision::UpdatePins(t) => t,
            Decision::Switch(t) => {
                if !self.probe_base(&t).await {
                    log::info!("new base did not answer: staying");
                    return;
                }
                t
            }
        };
        if t == held {
            return;
        }
        log::info!(
            "base -> {}",
            ob_core::config::host_of(&t.url).unwrap_or("?")
        );
        *self.base.lock().unwrap() = t.clone();
        let _ = self.api.set_base(&t.url, &self.pins());
        self.view
            .send_modify(|v| v.update_url = Some(update_page(&t.url)));
        let boot = t.url == self.cfg.base_url;
        self.store.update(|s| {
            s.base_url = (!boot).then(|| t.url.clone());
            s.base_pins = if boot { vec![] } else { t.pins.clone() };
        });
        self.failures.store(0, Ordering::Relaxed);
        self.end_session();
    }

    async fn probe_base(&self, t: &Base) -> bool {
        let Ok(api) = ServerApi::new(&self.cfg.with_base(t), ob_platform_linux::arch()) else {
            return false;
        };
        let (distro, _) = self.distro();
        api.sync_time().await.is_ok()
            && api
                .version(ob_platform_linux::arch(), &self.cfg.channel, &distro)
                .await
                .is_ok()
    }

    /// One more transport failure on the current base. PROTOCOL 2.4 band 6: 2 in a row -> the NEXT base of the ring
    /// [bootstrap, alt_bases.., last config-moved base] (after the last one: the bootstrap again), so one unreachable address
    /// never leaves the app offline for good. Returns true when the base changed (the caller starts over at once).
    fn note_failure(&self) -> bool {
        let n = self.failures.fetch_add(1, Ordering::Relaxed) + 1;
        if n < base::ROTATE_AFTER {
            return false;
        }
        self.failures.store(0, Ordering::Relaxed);
        let held = self.held_base();
        let st = self.store.load();
        let mut ring = self.cfg.ring();
        if let Some(l) = st.last_good_url.as_ref() {
            if !ring.iter().any(|b| &b.url == l) {
                ring.push(Base {
                    url: l.clone(),
                    pins: st.last_good_pins.clone(),
                });
            }
        }
        let urls: Vec<String> = ring.iter().map(|b| b.url.clone()).collect();
        let moved_away = !urls.contains(&held.url);
        let mut last = st.last_good_url.clone();
        let Some(next) = base::ring_step(&urls, &mut last, &held.url) else {
            return false;
        };
        let Some(t) = ring.into_iter().find(|b| b.url == next) else {
            return false;
        };
        log::warn!(
            "base unreachable {} times: next base of the ring -> {}",
            base::ROTATE_AFTER,
            ob_core::config::host_of(&t.url).unwrap_or("?")
        );
        *self.base.lock().unwrap() = t.clone();
        let _ = self.api.set_base(&t.url, &self.pins());
        self.view
            .send_modify(|v| v.update_url = Some(update_page(&t.url)));
        let boot = t.url == self.cfg.base_url;
        self.store.update(|s| {
            s.base_url = (!boot).then(|| t.url.clone());
            s.base_pins = if boot { vec![] } else { t.pins.clone() };
            if moved_away {
                // the config-moved base stays in the ring (remembered), the config seq lock keeps the config from
                // pulling the app straight back to it
                s.last_good_url = Some(held.url.clone());
                s.last_good_pins = held.pins.clone();
            }
        });
        if moved_away {
            *self.fallback_seq.lock().unwrap() = Some(self.store.load().config_seq);
        }
        true
    }

    // -------------------------------------------------------------------------------------------- version policy

    /// os-release ID mapped to the panel distro rows (ubuntu/debian/kali/rhel) exactly as the server maps it
    /// (`RegistrationService::linuxId`): a known ID as is, else the FIRST known word of ID_LIKE (Mint/Pop/Zorin -> ubuntu,
    /// Rocky/Alma/CentOS -> rhel); Fedora and anything else unrecognised -> "" (the distro query parameter is then omitted
    /// and the server's `*` row applies). The version is the allowlist version (Ubuntu derivatives: the Ubuntu base).
    fn distro(&self) -> (String, String) {
        let fs = Fs::default();
        let (id, _, _) = inventory::os_release(&fs);
        (
            map_distro(&id, &inventory::os_id_like(&fs)),
            inventory::os_allowlist_version(&fs),
        )
    }

    /// Signed release manifest (release key family). Outdated when below min_version or listed in blocked_versions.
    /// No version rule is hard-coded: everything comes from the server document.
    async fn check_version(&self) -> Result<bool, String> {
        let (distro, _) = self.distro();
        let doc = self
            .api
            .version(ob_platform_linux::arch(), &self.cfg.channel, &distro)
            .await
            .map_err(|e| code_of(&e))?;
        docs::accept_release(
            &doc,
            &self.cfg.release_ring(),
            self.now(),
            "linux",
            ob_platform_linux::arch(),
        )
        .map_err(|e| format!("release_doc:{e}"))?;
        self.note_latest(&doc);
        let min = docs::release_min_version(&doc).map_err(|e| format!("release_doc:{e}"))?;
        let blocked = doc["blocked_versions"]
            .as_array()
            .is_some_and(|a| a.iter().any(|v| v.as_str() == Some(ob_core::APP_VERSION)));
        let outdated = ob_core::version::is_outdated(ob_core::APP_VERSION, min) || blocked;
        if outdated {
            self.set_error(Some(
                if blocked {
                    "app_version_blocked"
                } else {
                    "app_outdated"
                }
                .into(),
            ));
            self.set_state(UiState::Outdated);
        }
        Ok(outdated)
    }

    // -------------------------------------------------------------------------------------------- inventory

    fn build_inventory(&self) -> ob_core::Result<(Value, inv::Fingerprint)> {
        let facts = self.tpm.facts().ok();
        let sections =
            Sections::from_settings(self.settings().as_ref().and_then(|s| s.get("inventory")));
        let raw = inventory::collect(
            &Fs::default(),
            inventory::tpm_section(facts.as_ref(), self.tpm.status().is_present()),
            &sections,
            self.now(),
        );
        let wire = inv::to_wire(&raw)?;
        let fp = inv::fingerprint(&wire)?;
        Ok((wire, fp))
    }

    async fn send_inventory(&self) -> Result<(), String> {
        self.probe.refresh(); // TAMPER.md 2: bin_sha256 recomputed on the inventory interval
        let (wire, fp) = self.build_inventory().map_err(|e| code_of(&e))?;
        let seq = self.store.update(|s| s.inventory_seq += 1).inventory_seq;
        let r = self
            .api
            .inventory(seq, wire, fp.to_wire())
            .await
            .map_err(|e| code_of(&e))?;
        self.store.update(|s| {
            s.last_components = fp.components.clone();
            s.last_fp_all = Some(fp.fp_all.clone());
        });
        *self.fp_all.lock().unwrap() = fp.fp_all;
        if r["status"] == "quarantined" {
            self.set_state(UiState::Quarantined);
        }
        Ok(())
    }

    /// A server-requested inventory report (W1): the channel is alive, so a failure never touches the online state; the report
    /// is repeated after 2 s, 10 s and 30 s. Only answers that change the device itself (revoked, outdated, unknown ...) act:
    /// the session is ended and the reconnect hears the server's authoritative answer.
    async fn send_inventory_background(&self) {
        let mut shut = self.shutdown.subscribe();
        for wait in [2u64, 10, 30, 0] {
            if *shut.borrow() {
                return;
            }
            match self.send_inventory().await {
                Ok(()) => {
                    self.bad_sig.store(0, Ordering::Relaxed);
                    return;
                }
                Err(c) => {
                    log::warn!("inventory (background): {c}");
                    if self.background_inventory_error(&c) || wait == 0 {
                        return;
                    }
                }
            }
            tokio::select! {
                _ = shut.changed() => return,
                _ = tokio::time::sleep(Duration::from_secs(wait)) => {}
            }
        }
    }

    /// true = the code is final for this report (the session is ended).
    fn background_inventory_error(&self, code: &str) -> bool {
        match code {
            "device_revoked"
            | "device_blocked"
            | "device_quarantined"
            | "app_outdated"
            | "app_version_blocked"
            | "proto_unsupported"
            | "desktop_disabled" => {
                self.end_session();
                true
            }
            "device_unknown" => {
                self.store.update(|s| s.device_id = None);
                self.end_session();
                true
            }
            // W12: one bad signature does not delete the registration (every new one eats the TPM quota): three in a row do
            "bad_signature" => {
                if self.bad_sig.fetch_add(1, Ordering::Relaxed) + 1 >= 3 {
                    self.bad_sig.store(0, Ordering::Relaxed);
                    self.store.update(|s| s.device_id = None);
                    self.end_session();
                    return true;
                }
                false
            }
            _ => false,
        }
    }

    /// W8: online, the signed config is asked for again [`CONFIG_REFRESH_AHEAD_MS`] before it expires (the server pushes only on a
    /// new seq), and an announced new base is tried on the timer. The state is untouched when it fails: the next check retries.
    async fn refresh_loop(self: Arc<Self>) {
        let mut shut = self.shutdown.subscribe();
        loop {
            tokio::select! {
                _ = shut.changed() => return,
                _ = tokio::time::sleep(CONFIG_REFRESH_CHECK) => {}
            }
            if self.view.borrow().state != UiState::Online {
                continue;
            }
            if config_refresh_due(
                self.config_expires.load(Ordering::Relaxed),
                self.now(),
                CONFIG_REFRESH_AHEAD_MS,
            ) {
                match self.api.config().await {
                    Ok(doc) => match self.apply_config(&doc) {
                        Ok(true) => log::info!("config refreshed before it expired"),
                        Ok(false) => self.end_session(), // kill switch / minimum version: same as a pushed config
                        Err(e) => log::warn!("config refresh rejected: {e}"),
                    },
                    Err(e) => log::warn!("config refresh: {}", code_of(&e)),
                }
            }
            self.apply_base().await;
        }
    }

    // -------------------------------------------------------------------------------------------- registration

    async fn register(&self) -> Result<(), RegFail> {
        self.set_state(UiState::Registering);
        let tpm = self.tpm.clone();
        let blocking = |f: Box<dyn FnOnce() -> ob_core::Result<Value> + Send>| async move {
            tokio::task::spawn_blocking(f)
                .await
                .map_err(|e| RegFail::local(&e.to_string()))?
                .map_err(|e| RegFail::from(&e))
        };
        let fail = |e: Error| RegFail::from(&e);
        let bad = || RegFail::local("bad_response");
        let st = self.store.load();
        if st.device_id.is_some() {
            // re-registration = key rotation (CRYPTO.md 10): new AK + DSK, same EK -> same device_id
            let _ = tpm.reset_keys();
        }
        let (wire, fp) = self.build_inventory().map_err(fail)?;
        let t2 = tpm.clone();
        let att = blocking(Box::new(move || {
            let ek = t2.ek()?;
            let ak = t2.ak()?;
            let f = t2.facts()?;
            Ok(json!({
                "ek_pub": crypto::b64(&ek.public_area), "ek_certs": ek.cert_chain.iter().map(|c| crypto::b64(c)).collect::<Vec<_>>(),
                "ek_cert_source": if ek.cert_chain.is_empty() { "none" } else { "nv" }, "ak_pub": crypto::b64(&ak.public_area),
                "tpm_info": {"manufacturer": f.manufacturer, "vendor_string": if f.vendor_string.is_empty() { Value::Null } else { json!(f.vendor_string) }, "fw_version": f.firmware, "spec_revision": f.revision},
            }))
        }))
        .await?;
        // consent is given on the site (PROTOCOL.md 2.5, mode `site`): register/begin carries no consent object
        let begin = json!({
            "proto": 1, "install_id": st.install_id,
            "app": proto::app_info(ob_core::APP_VERSION, ob_platform_linux::arch(), None, Some(&self.cfg.channel)),
            "attestation": {"kind": "tpm2", "tpm2": att}, "inventory": wire, "fp": fp.to_wire(),
        });
        let b = self.api.register_begin(begin).await.map_err(fail)?;
        let rs = b["reg_session"].as_str().unwrap_or_default().to_string();
        let nonce = b["nonce"].as_str().unwrap_or_default().to_string();
        let blob = crypto::b64d(b["credential_blob"].as_str().unwrap_or("")).map_err(|_| bad())?;
        let secret_enc =
            crypto::b64d(b["encrypted_secret"].as_str().unwrap_or("")).map_err(|_| bad())?;
        let pcrs: Vec<u8> = b["pcrs"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_u64())
                    .map(|x| x as u8)
                    .collect()
            })
            .unwrap_or_else(|| (0..8).collect());
        let inv_digest = inv::wire_digest(&wire).map_err(fail)?;
        // W4 / review H2 (1.0.11): the TCG measured-boot log goes with EVERY registration; the server replays it into the
        // PCRs of the quote below. None readable / over the limits = the field is omitted (the server's policy decides).
        let tcg_log = tokio::task::spawn_blocking(ob_platform_linux::tcglog::read)
            .await
            .ok()
            .flatten()
            .and_then(|raw| match ob_core::tcglog::wire_block(&raw) {
                Ok(b) => Some(b),
                Err(why) => {
                    log::warn!("tcg_log not sent: {why}");
                    None
                }
            });
        let (t3, rs2, n2) = (tpm.clone(), rs.clone(), nonce.clone());
        let finish = blocking(Box::new(move || {
            let secret = t3.activate_credential(ob_core::tpms::un_tpm2b(&blob)?, ob_core::tpms::un_tpm2b(&secret_enc)?)?;
            let ak = t3.ak()?;
            let dsk = t3.dsk()?;
            let (ca, cs) = t3.certify_dsk(&proto::certify_extra(&rs2, &n2)?)?;
            let q = t3.quote(&proto::reg_extra(&rs2, &n2, &inv_digest, &dsk.name, &ak.name)?, &pcrs)?;
            Ok(json!({
                "reg_session": rs2, "secret": crypto::b64(&secret),
                "dsk": {"pub": crypto::b64(&dsk.public_area), "certify": {"attest": crypto::b64(&ca), "sig": crypto::b64(&cs)}},
                "quote": {"attest": crypto::b64(&q.attest), "sig": crypto::b64(&q.sig), "pcr_values": q.pcr_values.iter().map(hex::encode).collect::<Vec<_>>()},
            }))
        }))
        .await?;
        let mut finish = finish;
        if let Some(b) = tcg_log {
            finish["tcg_log"] = b;
        }
        let f = self.api.register_finish(finish).await.map_err(fail)?;
        let device_id = f["device_id"]
            .as_str()
            .filter(|d| ob_core::regno::device_id_valid(d))
            .ok_or_else(bad)?
            .to_string();
        let reg_number = f["reg_number"]
            .as_str()
            .filter(|r| ob_core::regno::reg_number_valid(r))
            .ok_or_else(bad)?
            .to_string();
        self.store.update(|s| {
            s.reg_not_before = 0;
            s.device_id = Some(device_id.clone());
            s.reg_number = Some(reg_number.clone());
            s.rejected = None;
            s.last_components = fp.components.clone();
            s.last_fp_all = Some(fp.fp_all.clone());
        });
        *self.fp_all.lock().unwrap() = fp.fp_all.clone();
        self.view.send_modify(|v| {
            v.reg_number = Some(reg_number.clone());
            v.hold_until = 0;
        });
        self.api
            .set_identity(Some(device_id), Some(Arc::new(DskSigner::new(tpm))));
        if let Err(e) = self.apply_config(&f["config"]) {
            log::warn!("config in finish_response rejected: {e}");
        }
        if f["status"] == "quarantined" {
            self.set_state(UiState::Quarantined);
        }
        log::info!(
            "registered ({}), reg number {reg_number}",
            if f["created"] == true {
                "new"
            } else {
                "existing"
            }
        );
        Ok(())
    }

    // -------------------------------------------------------------------------------------------- site link / voting

    /// LOCAL-PORT.md 5: sign the server's one-time challenge with the DSK, only while registered and online. No window.
    async fn link(&self, challenge: &str) -> Result<LinkResult, ()> {
        let Some(device_id) = self.store.load().device_id else {
            return Err(());
        };
        if self.view.borrow().state != UiState::Online {
            return Err(());
        }
        let ts = self.now();
        let doc = proto::link_doc(&device_id, challenge, ts);
        let tpm = self.tpm.clone();
        let sig = tokio::task::spawn_blocking(move || -> ob_core::Result<Vec<u8>> {
            let msg = ob_core::cj::message(proto::L_LINK, &doc)?;
            DskSigner::new(tpm).sign_rs256(&msg)
        })
        .await
        .map_err(|_| ())?
        .map_err(|e| log::warn!("link signature: {e}"))?;
        log::info!("site link challenge signed");
        Ok(LinkResult {
            device_id,
            ts,
            sig: crypto::b64(&sig),
        })
    }

    /// A verified vote offer (PROTOCOL.md 2.6): the person already pressed vote on the site; the app signs the intent + AK
    /// quote with the TPM and sends it straight to the server. No window, no question.
    async fn handle_offer(self: Arc<Self>, offer: Value) {
        let device_id = self.store.load().device_id.unwrap_or_default();
        let ring = self.ring.lock().map(|g| g.clone()).unwrap_or_default();
        if let Err(e) = docs::accept_offer(&offer, &ring, self.now(), &device_id) {
            log::warn!("vote offer rejected: {e}");
            return;
        }
        self.offer_busy.store(true, Ordering::Relaxed);
        let fp_all = self.fp_all.lock().unwrap().clone();
        let tamper = self.probe.report();
        let plain = |e: Error| (code_of(&e), None::<Value>);
        let result: Result<Value, (String, Option<Value>)> = async {
            let doc = proto::intent_doc(&offer, self.now(), true, &fp_all, ob_core::APP_VERSION, Some(&tamper)).map_err(plain)?;
            let extra = proto::vote_extra(&doc).map_err(plain)?;
            let tpm = self.tpm.clone();
            let d2 = doc.clone();
            let (intent, q) = tokio::task::spawn_blocking(move || -> ob_core::Result<(Value, ob_platform_linux::TpmQuote)> {
                let signer = DskSigner::new(tpm.clone());
                let msg = ob_core::cj::message(proto::L_VOTE, &d2)?;
                let mut i = d2.clone();
                i["sig"] = json!(crypto::b64(&signer.sign_rs256(&msg)?));
                Ok((i, tpm.quote(&extra, &[0, 1, 2, 3, 4, 5, 6, 7])?))
            })
            .await
            .map_err(|e| (e.to_string(), None))?
            .map_err(plain)?;
            let body = json!({"intent": intent, "quote": {"attest": crypto::b64(&q.attest), "sig": crypto::b64(&q.sig), "pcr_values": q.pcr_values.iter().map(hex::encode).collect::<Vec<_>>()}});
            let url = offer["intent_url"].as_str().unwrap_or("");
            let offer_id = offer["offer_id"].as_str().unwrap_or_default();
            let expires = offer["expires_at"].as_u64().unwrap_or(0);
            let cancelled = || self.cancelled_offer.lock().unwrap().as_deref() == Some(offer_id);
            if cancelled() {
                log::info!("intent: offer cancelled");
                return Err(("offer_cancelled".to_string(), None));
            }
            let mut r = self.api.intent(url, body.clone()).await;
            // W6: a network failure / 5xx -> the SAME body is sent again twice while the offer is valid (a repeat is safe: the
            // server answers it with the earlier result)
            for attempt in 0.. {
                let retryable = matches!(&r, Err(e) if intent_retryable(e));
                let Some(ms) =
                    intent_retry_delay(retryable, attempt, self.now(), expires, cancelled())
                else {
                    break;
                };
                tokio::time::sleep(Duration::from_millis(ms)).await;
                r = self.api.intent(url, body.clone()).await;
            }
            r.map_err(|e| (code_of(&e), details_of(&e)))
        }
        .await;
        self.offer_busy.store(false, Ordering::Relaxed);
        match result {
            Ok(r) => log::info!(
                "vote intent sent: status={} next={}",
                r["status"],
                r["next"]
            ),
            Err((c, details)) => {
                log::warn!("vote intent failed: {c}");
                if c != "offer_cancelled" {
                    self.set_error(Some(c.clone()));
                }
                if errors::action(&c) == "show_tamper" {
                    let vb = details
                        .as_ref()
                        .and_then(vote_block_of)
                        .unwrap_or(VoteBlockView {
                            signals: vec![],
                            until: 0,
                        });
                    self.view.send_modify(|v| v.vote_block = Some(vb));
                }
                if c == "offer_mismatch" {
                    let _ = self.send_inventory().await; // inventory stale -> resend, the site asks for a new offer
                }
            }
        }
    }

    // -------------------------------------------------------------------------------------------- obvote://link

    /// An `obvote://link` URL from the OS (LOCAL-PORT 8.3). Untrusted: parsed strictly, then only claimed with the server
    /// over WSS (signed), never answered to the browser, no window. Ignored unless the signed config enables it.
    pub fn url(self: &Arc<Self>, url: &str) {
        if self.settings().is_none_or(|s| s["link_url_scheme"] != true) {
            log::info!("obvote url ignored: link_url_scheme off");
            return;
        }
        match ob_core::local::url::parse(url, &self.held_base().url) {
            Ok((l, c)) => {
                *self.claim_pending.lock().unwrap() = Some((l, c, Instant::now())); // only the latest is kept
                let me = self.clone();
                tokio::spawn(async move { me.try_claim().await });
            }
            Err(why) => log::info!("obvote url ignored: {why}"),
        }
    }

    /// Send the pending claim when online, one at a time (ack or 10 s), at most one per 3 s, within the link TTL.
    fn try_claim(
        self: Arc<Self>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
        Box::pin(self.try_claim_inner())
    }

    async fn try_claim_inner(self: Arc<Self>) {
        const TTL: Duration = Duration::from_secs(60);
        const SPACING: Duration = Duration::from_secs(3);
        if self.view.borrow().state != UiState::Online {
            return; // on_ready tries again
        }
        let Some(tx) = self.outbox.lock().unwrap().clone() else {
            return;
        };
        if self
            .claim_in_flight
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|(_, t)| t.elapsed() < Duration::from_secs(10))
        {
            return; // the ack (or its timeout) tries again
        }
        if let Some(t) = *self.claim_last.lock().unwrap() {
            if t.elapsed() < SPACING {
                let me = self.clone();
                let wait = SPACING - t.elapsed();
                tokio::spawn(async move {
                    tokio::time::sleep(wait).await;
                    me.try_claim().await;
                });
                return;
            }
        }
        let Some((link_id, challenge, at)) = self.claim_pending.lock().unwrap().take() else {
            return;
        };
        if at.elapsed() > TTL {
            return;
        }
        let Some(reg) = self.store.load().reg_number else {
            return;
        };
        let doc = proto::link_claim_doc(&link_id, &challenge, &reg, self.now());
        let tpm = self.tpm.clone();
        let d2 = doc.clone();
        let sig = tokio::task::spawn_blocking(move || -> ob_core::Result<Vec<u8>> {
            DskSigner::new(tpm).sign_rs256(&ob_core::cj::message(proto::L_LINK_CLAIM, &d2)?)
        })
        .await;
        let Ok(Ok(sig)) = sig else {
            log::warn!("link_claim: signature failed");
            return;
        };
        let mut frame = doc;
        frame["t"] = json!("link_claim");
        frame["sig"] = json!(crypto::b64(&sig));
        *self.claim_last.lock().unwrap() = Some(Instant::now());
        *self.claim_in_flight.lock().unwrap() = Some((link_id.clone(), Instant::now()));
        if tx.send(frame).await.is_err() {
            self.claim_in_flight.lock().unwrap().take();
            return;
        }
        log::info!("link_claim sent");
        let me = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(10)).await;
            let timed_out = {
                let mut g = me.claim_in_flight.lock().unwrap();
                if g.as_ref().is_some_and(|(l, _)| *l == link_id) {
                    g.take();
                    true
                } else {
                    false
                }
            };
            if timed_out {
                me.try_claim().await;
            }
        });
    }

    // -------------------------------------------------------------------------------------------- supervisor

    /// The whole lifecycle; returns when shut down.
    pub async fn run(self: Arc<Self>) {
        let mut shut = self.shutdown.subscribe();
        tokio::spawn(self.clone().refresh_loop());
        loop {
            if *shut.borrow() {
                return;
            }
            let wait = self.clone().cycle().await;
            tokio::select! {
                _ = shut.changed() => return,
                _ = self.recheck.notified() => {},
                _ = tokio::time::sleep(wait) => {},
            }
        }
    }

    /// One pass; returns how long to wait before the next pass.
    async fn cycle(self: Arc<Self>) -> Duration {
        // TPM first: without it nothing is stored or sent at all
        match self.tpm.status() {
            TpmStatus::Present => {}
            TpmStatus::Absent => {
                self.set_state(UiState::NoTpm);
                return Duration::from_secs(300);
            }
            TpmStatus::NoAccess => {
                self.set_state(UiState::TpmNoAccess);
                return Duration::from_secs(60);
            }
            TpmStatus::Error(e) => {
                self.set_error(Some(e));
                self.set_state(UiState::TpmError);
                return Duration::from_secs(300);
            }
        }
        let st = self.store.load();
        if self.store.tampered() {
            // the spec has no `local_state_tampered` signal / event upload yet: noted in the in-memory ring only; the state
            // re-syncs from the server by itself (re-registration: same EK -> same device_id)
            log::warn!("local_state_tampered: local state discarded");
        }
        if let Err(why) = self.cfg.ready() {
            self.set_error(Some(why.into()));
            self.set_state(UiState::Unconfigured);
            return Duration::from_secs(3600);
        }
        if let Some(r) = st.revoked.clone() {
            self.set_error(Some(r));
            self.set_state(UiState::Revoked);
            return Duration::from_secs(3600);
        }
        if let Some(r) = st.rejected.clone() {
            self.set_error(Some(r));
            self.set_state(UiState::Rejected);
            return Duration::from_secs(3600);
        }
        if self.proto_refused.load(Ordering::Relaxed) {
            return self.outdated_by_protocol();
        }
        self.view
            .send_modify(|v| v.reg_number = st.reg_number.clone());
        if let Err(e) = self.api.sync_time().await {
            let moved = is_transport(&e) && self.note_failure();
            self.set_error(Some(code_of(&e)));
            self.set_state(UiState::Offline);
            // a new base of the ring: try it at once (the wait starts over)
            return Duration::from_secs(if moved { 1 } else { 30 });
        }
        self.failures.store(0, Ordering::Relaxed);
        match self.check_version().await {
            Ok(true) => return Duration::from_secs(1800),
            Ok(false) => {}
            Err(c) if c == "proto_unsupported" => {
                self.proto_refused.store(true, Ordering::Relaxed);
                return self.outdated_by_protocol();
            }
            Err(c) => {
                // no verified release manifest: strictest = no voting until it can be checked
                self.set_error(Some(c));
                self.set_state(UiState::Offline);
                return Duration::from_secs(60);
            }
        }
        if st.device_id.is_none() {
            // P-17: the server counts EVERY register/begin|finish attempt (per computer / day, per address / hour, failed ones
            // too). After a 4xx refusal the next attempt is >= 5 minutes away; the wait survives a restart and "Qayta ulash".
            let now = wall_ms();
            if st.reg_not_before > now {
                self.view.send_modify(|v| v.hold_until = st.reg_not_before);
                self.set_state(UiState::Unregistered);
                return Duration::from_millis(
                    (st.reg_not_before - now).min(ob_core::backoff::REGISTRATION_PAUSED_MAX_MS),
                );
            }
            if let Err(f) = self.register().await {
                log::warn!("registration failed: {}", f.code);
                self.set_error(Some(f.code.clone()));
                // band 6 (S9): a register/begin|finish that reached no backend counts toward the ring like sync_time
                if f.transport && self.note_failure() {
                    self.set_state(UiState::Unregistered);
                    return Duration::from_secs(1);
                }
                if errors::is_permanent_refusal(&f.code) {
                    let c = f.code.clone();
                    self.store.update(|s| s.rejected = Some(c));
                    self.set_state(UiState::Rejected);
                    return Duration::from_secs(3600);
                }
                self.set_state(UiState::Unregistered);
                let base = self.reg_backoff.lock().unwrap().next_random(None);
                let mut wait = registration_wait(
                    base,
                    f.status,
                    &f.code,
                    f.retry_after_ms,
                    self.cfg.registration_refusal_min_ms(),
                );
                let refused = ob_core::backoff::is_refusal(f.status);
                if refused {
                    // 0..20% on top: computers that were refused together do not come back together (Windows 1.0.16)
                    wait = jitter_random(wait);
                }
                if refused || f.code == "registration_paused" {
                    let until = wall_ms() + wait.as_millis() as u64;
                    self.store.update(|s| s.reg_not_before = until);
                    // the tray names the time of the next attempt (a pause has its own text)
                    self.view.send_modify(|v| v.hold_until = until);
                }
                log::info!("next registration attempt in {} s", wait.as_secs());
                return wait;
            }
            self.reg_backoff.lock().unwrap().reset();
        } else {
            self.api.set_identity(
                st.device_id.clone(),
                Some(Arc::new(DskSigner::new(self.tpm.clone()))),
            );
            *self.fp_all.lock().unwrap() = st.last_fp_all.clone().unwrap_or_default();
        }
        // a fresh signed config (strictest defaults until one is verified)
        match self.api.config().await {
            Ok(doc) => {
                if let Err(e) = self.apply_config(&doc) {
                    log::warn!("config rejected: {e}");
                }
            }
            Err(e) => {
                let c = code_of(&e);
                // band 6 (S9): the signed config request reaching no backend counts toward the ring like sync_time
                if is_transport(&e) && self.note_failure() {
                    self.set_error(Some(c));
                    self.set_state(UiState::Offline);
                    return Duration::from_secs(1);
                }
                if errors::action(&c) == "reregister" {
                    self.store.update(|s| s.device_id = None);
                    return Duration::from_secs(1);
                }
                if c == "proto_unsupported" {
                    self.proto_refused.store(true, Ordering::Relaxed);
                    return self.outdated_by_protocol();
                }
                self.set_error(Some(c));
            }
        }
        if self.settings().is_none() {
            self.set_state(UiState::Offline);
            return Duration::from_secs(60);
        }
        self.apply_base().await;
        if matches!(
            self.view.borrow().state,
            UiState::Disabled | UiState::Outdated
        ) {
            return Duration::from_secs(300);
        }
        if let Err(c) = self.send_inventory().await {
            log::warn!("inventory: {c}");
        }
        self.clone().channel_loop().await
    }

    /// The loopback channel on a RANDOM port, started once a verified config lists site origins (and does not switch it
    /// off with `local_enabled: false`). Its port goes into the signed WS hello.
    async fn local_port(self: &Arc<Self>) -> Option<u16> {
        let has_origins = self.origins.read().map(|o| !o.is_empty()).unwrap_or(false);
        let enabled = self.settings().is_some_and(|s| s["local_enabled"] != false);
        let mut g = self.local.lock().await;
        if !(has_origins && enabled) {
            *g = None;
            return None;
        }
        if g.is_none() {
            // P-01: only a real browser may talk to the port (/proc lookup); LAN / dev builds may switch it off in the config
            let callers: Arc<dyn CallerCheck> = if self.cfg.caller_check_enforced() {
                Arc::new(ob_platform_linux::callers::ProcCallers::new())
            } else {
                log::warn!("local caller check is OFF (dev build config)");
                Arc::new(AllowAll)
            };
            match ob_core::local::server::start(
                Arc::new(Local(self.clone())),
                self.origins.clone(),
                callers,
            )
            .await
            {
                Ok(s) => *g = Some(s),
                Err(e) => log::warn!("local channel: {e}"),
            }
        }
        g.as_ref().map(|s| s.port)
    }

    async fn channel_loop(self: Arc<Self>) -> Duration {
        let mut backoff = Backoff::new(
            self.cfg.backoff_base_ms,
            self.cfg.backoff_cap_ms.min(60_000),
        );
        loop {
            if *self.shutdown.borrow() {
                return Duration::from_secs(0);
            }
            self.set_state(UiState::Connecting);
            let st = self.store.load();
            let Some(device_id) = st.device_id.clone() else {
                return Duration::from_secs(1);
            };
            let port = self.local_port().await;
            let (stop_tx, stop_rx) = watch::channel(false);
            *self.conn_stop.lock().unwrap() = Some(stop_tx);
            let api = self.api.clone();
            let api2 = self.api.clone();
            let end = ws::run(
                &self.cfg.with_base(&self.held_base()),
                &self.pins(),
                ob_platform_linux::arch(),
                &device_id,
                proto::app_info(
                    ob_core::APP_VERSION,
                    ob_platform_linux::arch(),
                    None,
                    Some(&self.cfg.channel),
                ),
                st.config_seq,
                port,
                Arc::new(DskSigner::new(self.tpm.clone())),
                Arc::new(Handler(self.clone())),
                Arc::new(move || api.now_ms()),
                Arc::new(move |server, t0, t1| {
                    api2.set_offset_ms(proto::clock_offset(server as i64, t0 as i64, t1 as i64))
                }),
                stop_rx,
            )
            .await;
            *self.conn_stop.lock().unwrap() = None;
            log::info!("channel ended: {end:?}");
            // the cause (ws_dns, ws_unavailable, ws_proxy_auth, ...) is what the tray's DK code shows while reconnecting
            match &end {
                End::Lost(m) if is_code_token(m) => self.set_error(Some(m.clone())),
                End::Closed { reason, .. } if is_code_token(reason) => {
                    self.set_error(Some(reason.clone()))
                }
                End::Refused { code, .. } if is_code_token(code) => {
                    self.set_error(Some(code.clone()))
                }
                End::Unavailable { .. } => self.set_error(Some("ws_unavailable".into())),
                _ => {}
            }
            match ws::after(&end) {
                After::Stop("shutdown") => {
                    if *self.shutdown.borrow() {
                        return Duration::from_secs(0);
                    }
                    // "Qayta ulash" or a base switch: run the whole check again right away
                    self.set_state(UiState::Connecting);
                    return Duration::from_millis(100);
                }
                After::Stop(what) => {
                    let s = match what {
                        "revoked" => UiState::Revoked,
                        "quarantined" => UiState::Quarantined,
                        _ => UiState::Disabled,
                    };
                    if s == UiState::Revoked {
                        self.store
                            .update(|x| x.revoked = Some("device_revoked".into()));
                    }
                    self.set_state(s);
                    return Duration::from_secs(300);
                }
                After::Update => {
                    let refused = matches!(&end, End::UpdateRequired(c) if c == "proto_unsupported")
                        || matches!(&end, End::Closed { reason, .. } if reason == "proto_unsupported");
                    if refused {
                        self.proto_refused.store(true, Ordering::Relaxed);
                        return self.outdated_by_protocol();
                    }
                    // 1.0.10 (d): `update_required` is only a hint to look at the signed release manifest. When that manifest
                    // says this version is fine (min_version <= ours and not blocked) the app is NOT outdated: connect again.
                    if let Ok(false) = self.check_version().await {
                        self.set_error(None);
                        self.set_state(UiState::Connecting);
                        return Duration::from_secs(15);
                    }
                    self.set_state(UiState::Outdated);
                    return Duration::from_secs(600);
                }
                After::Reregister => {
                    self.store.update(|s| s.device_id = None);
                    return Duration::from_secs(1);
                }
                After::Wait(ms) => {
                    self.set_state(UiState::Offline);
                    // a server wait is limited to one hour and spread by 0..20%
                    let d = Duration::from_millis(ms.min(RETRY_AFTER_CAP_MS));
                    if self.nap(jitter_random(d)).await {
                        backoff.reset();
                    }
                }
                After::Backoff(retry_after_ms) => {
                    // the server answered the upgrade with a 4xx: not a network failure (no base fallback count)
                    self.set_state(UiState::Offline);
                    let d = jitter_random(backoff.next_random(Some(retry_after_ms)));
                    if self.nap(d).await {
                        backoff.reset();
                    }
                    continue;
                }
                After::Reconnect => {
                    self.set_state(UiState::Offline);
                    let transport = match &end {
                        End::Lost(_) => true,
                        End::Unavailable {
                            status,
                            retry_after_ms,
                        } => base::transport_failure(*status, retry_after_ms.div_ceil(1000)),
                        _ => false,
                    };
                    if transport && self.note_failure() {
                        return Duration::from_secs(1); // next base of the ring: start over on it
                    }
                    if let End::Closed { code: 4401, .. } = end {
                        let _ = self.api.sync_time().await;
                    }
                    let d = backoff.next_random(None);
                    if self.nap(d).await {
                        backoff.reset();
                    }
                    continue;
                }
            }
            backoff.reset();
        }
    }

    /// Waits `d` between connection attempts; "Qayta ulash" (true) or a shutdown ends the wait at once, so even a one-hour
    /// server `Retry-After` never leaves the app deaf to the person or to a stop request.
    async fn nap(&self, d: Duration) -> bool {
        let mut shut = self.shutdown.subscribe();
        tokio::select! {
            _ = shut.changed() => false,
            _ = self.recheck.notified() => true,
            _ = tokio::time::sleep(d) => false,
        }
    }

    /// O-6 terminal state: OUTDATED with the server code, and no further attempt by itself (the supervisor waits for
    /// "Qayta ulash" (recheck) or shutdown; a new version restarts the process).
    fn outdated_by_protocol(&self) -> Duration {
        self.set_error(Some("proto_unsupported".into()));
        self.set_state(UiState::Outdated);
        Duration::from_secs(PROTO_REFUSED_WAIT_S)
    }

    // -------------------------------------------------------------------------------------------- control commands

    pub async fn command(self: &Arc<Self>, cmd: Cmd) -> Reply {
        match cmd {
            Cmd::Status => Reply {
                ok: true,
                code: None,
                view: serde_json::to_value(&*self.view.borrow()).ok(),
            },
            Cmd::Url { url } => {
                self.url(&url);
                Reply::ok()
            }
            Cmd::Reconnect => {
                self.reconnect();
                Reply::ok()
            }
            Cmd::Lang { code } => {
                if self.set_lang(&code) {
                    Reply::ok()
                } else {
                    Reply::err("bad_lang")
                }
            }
            Cmd::UpdateCheck | Cmd::UpdateApply => {
                if !self.cfg.update.enabled {
                    return Reply::err("update_off");
                }
                let apply = cmd == Cmd::UpdateApply;
                let me = self.clone();
                tokio::spawn(async move { me.update_cycle(true, apply).await });
                Reply::ok()
            }
            Cmd::Quit => {
                self.stop();
                Reply::ok()
            }
        }
    }
}

struct Handler(Arc<App>);

#[async_trait::async_trait]
impl ws::Handler for Handler {
    async fn on_ready(&self, _r: &Ready) {
        self.0.failures.store(0, Ordering::Relaxed);
        self.0.set_state(UiState::Online);
        self.0.set_error(None);
        tokio::spawn(self.0.clone().try_claim());
    }
    async fn on_offer(&self, offer: &Value) {
        tokio::spawn(self.0.clone().handle_offer(offer.clone()));
    }
    async fn on_offer_cancel(&self, offer_id: &str, _reason: &str) {
        *self.0.cancelled_offer.lock().unwrap() = Some(offer_id.to_string());
    }
    async fn on_config(&self, config: &Value) -> Option<String> {
        match self.0.apply_config(config) {
            Ok(true) => {
                let me = self.0.clone();
                tokio::spawn(async move { me.apply_base().await });
                None
            }
            Ok(false) => Some("config".into()),
            Err(e) => {
                log::warn!("pushed config rejected: {e}");
                None
            }
        }
    }
    async fn on_revoke(&self, revoke: &Value, conn_n: &str) -> Option<String> {
        let dev = self.0.store.load().device_id.unwrap_or_default();
        let ring = self.0.ring.lock().map(|g| g.clone()).unwrap_or_default();
        match docs::accept_revoke(revoke, &ring, self.0.now(), &dev, conn_n) {
            Ok(reason) => Some(reason),
            Err(e) => {
                log::warn!("revoke document rejected: {e}");
                None
            }
        }
    }
    async fn on_inventory_request(&self, _reason: &str) {
        let me = self.0.clone();
        tokio::spawn(async move {
            me.send_inventory_background().await;
        });
    }
    fn hb_state(&self) -> (String, String) {
        let state = if self.0.offer_busy.load(Ordering::Relaxed) {
            "offer_shown"
        } else {
            "idle"
        };
        (state.into(), self.0.fp_all.lock().unwrap().clone())
    }
    fn sign_every(&self) -> u64 {
        self.0
            .settings()
            .and_then(|s| s["hb_sign_every"].as_u64())
            .unwrap_or(1)
            .max(1)
    }
    fn hb_tamper(&self) -> Option<Value> {
        Some(self.0.probe.report())
    }
    async fn on_vote_block(&self, vote_block: Option<&Value>) {
        // hb_ack is authoritative: absent = not blocked (any more)
        let vb = vote_block.and_then(vote_block_of);
        self.0.view.send_modify(|v| v.vote_block = vb);
    }
    fn set_outbox(&self, tx: Option<mpsc::Sender<Value>>) {
        *self.0.outbox.lock().unwrap() = tx;
    }
    async fn on_link_claim_ack(&self, ack: &Value) {
        let id = ack["link_id"].as_str().unwrap_or_default();
        let mine = {
            let mut g = self.0.claim_in_flight.lock().unwrap();
            let m = g.as_ref().is_some_and(|(l, _)| l == id);
            if m {
                g.take();
            }
            m
        };
        if !mine {
            return;
        }
        if ack["result"] == "linked" {
            log::info!("link_claim: linked");
            self.0.set_error(None);
        } else {
            let code = ack["code"]
                .as_str()
                .filter(|c| {
                    c.len() <= 41
                        && c.bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                })
                .unwrap_or("link_failed");
            log::info!("link_claim: failed {code}");
            self.0.set_error(Some(code.to_string()));
        }
        tokio::spawn(self.0.clone().try_claim());
    }
}

/// The loopback channel backend: signs the site link challenge, nothing else.
pub struct Local(pub Arc<App>);

#[async_trait::async_trait]
impl LocalBackend for Local {
    async fn link(&self, challenge: &str) -> Result<LinkResult, ()> {
        self.0.link(challenge).await
    }
    async fn status(&self) -> ob_core::local::StatusInfo {
        let v = self.0.view.borrow();
        ob_core::local::StatusInfo {
            state: v.state.code(),
            dk: v.dk(),
            version: v.version.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Windows 1.0.16 W8: the signed config is asked for again 3 hours before it expires.
    #[test]
    fn config_is_refreshed_three_hours_ahead() {
        let h = 3_600_000u64;
        assert!(
            !config_refresh_due(0, 10, CONFIG_REFRESH_AHEAD_MS),
            "no config held"
        );
        assert!(!config_refresh_due(
            100 * h,
            90 * h,
            CONFIG_REFRESH_AHEAD_MS
        ));
        assert!(config_refresh_due(
            100 * h,
            97 * h + 1,
            CONFIG_REFRESH_AHEAD_MS
        ));
        assert!(
            config_refresh_due(100 * h, 120 * h, CONFIG_REFRESH_AHEAD_MS),
            "already expired"
        );
    }

    /// Windows W6: only a network failure / 5xx repeats the vote intent.
    #[test]
    fn intent_is_repeated_only_after_network_or_5xx() {
        let srv = |status| Error::Server {
            status,
            code: "x".into(),
            message: String::new(),
            retry_after_ms: None,
            details: None,
        };
        assert!(intent_retryable(&Error::Net("timeout".into())));
        assert!(intent_retryable(&srv(502)));
        assert!(intent_retryable(&srv(500)));
        assert!(!intent_retryable(&srv(409)));
        assert!(!intent_retryable(&srv(429)));
        assert!(!intent_retryable(&Error::Protocol("x".into())));
    }

    fn client_rules() -> Value {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../spec-vectors/test-vectors/client-rules.json");
        serde_json::from_str(&std::fs::read_to_string(&p).expect("spec vector V27")).unwrap()
    }

    /// V27 (`client-rules.json`): the config refresh and intent resend rules of this app, read from the spec vector.
    #[test]
    fn v27_config_refresh_and_intent_retry_vectors() {
        let v = client_rules();
        let c = &v["constants"];
        assert_eq!(c["config_refresh_ahead_ms"], CONFIG_REFRESH_AHEAD_MS);
        assert_eq!(
            c["config_refresh_check_ms"],
            CONFIG_REFRESH_CHECK.as_millis() as u64
        );
        assert_eq!(c["intent_retry_delays_ms"], json!(INTENT_RETRY_DELAYS_MS));
        let cases = v["config_refresh"].as_array().unwrap();
        assert!(!cases.is_empty());
        for x in cases {
            let (now, exp) = (
                x["now"].as_u64().unwrap(),
                x["expires_at"].as_u64().unwrap(),
            );
            assert_eq!(
                config_refresh_due(exp, now, CONFIG_REFRESH_AHEAD_MS),
                x["refresh"].as_bool().unwrap(),
                "{x}"
            );
        }
        let srv = |status| Error::Server {
            status,
            code: "x".into(),
            message: String::new(),
            retry_after_ms: None,
            details: None,
        };
        let cases = v["intent_retry"].as_array().unwrap();
        assert!(!cases.is_empty());
        for x in cases {
            let i = &x["input"];
            let status = i["status"].as_u64().unwrap() as u16;
            let e = if status == 0 {
                Error::Net("timeout".into())
            } else {
                srv(status)
            };
            let got = intent_retry_delay(
                intent_retryable(&e),
                i["retries_done"].as_u64().unwrap() as usize,
                i["now"].as_u64().unwrap(),
                i["offer_expires"].as_u64().unwrap(),
                i["cancelled"].as_bool().unwrap(),
            );
            let want = x["expect"]["retry"]
                .as_bool()
                .unwrap()
                .then(|| x["expect"]["delay_ms"].as_u64().unwrap());
            assert_eq!(got, want, "{}", x["name"]);
        }
    }

    /// S9 (2026-12-04): a REST error counts toward the base ring when no backend answered; `Retry-After` (header or
    /// body `error.retry_after`, both end up in `retry_after_ms`) on a 502/504 means "later" = not counted.
    #[test]
    fn rest_transport_failure_s9() {
        let srv = |status, retry_after_ms| Error::Server {
            status,
            code: format!("http_{status}"),
            message: String::new(),
            retry_after_ms,
            details: None,
        };
        assert!(is_transport(&Error::Net("refused".into())));
        assert!(is_transport(&srv(502, None)));
        assert!(is_transport(&srv(504, None)));
        assert!(is_transport(&srv(502, Some(0))));
        assert!(!is_transport(&srv(502, Some(30_000))));
        assert!(!is_transport(&srv(504, Some(5_000))));
        assert!(!is_transport(&srv(503, None)));
        assert!(!is_transport(&srv(500, None)));
        assert!(is_transport(&srv(520, Some(30_000))));
        assert!(!is_transport(&Error::Protocol("x".into())));
        let f = RegFail::from(&srv(502, None));
        assert!(f.transport && f.status == Some(502));
        assert!(!RegFail::from(&srv(502, Some(1_000))).transport);
        assert!(!RegFail::local("bad_response").transport);
    }
}

/// The distro rows the server's policies know (`RegistrationService::distro`).
const KNOWN_DISTROS: [&str; 4] = ["ubuntu", "debian", "kali", "rhel"];

/// Panel distro row for an os-release `ID` / `ID_LIKE`, the server's rule (`RegistrationService::linuxId`, PROTOCOL 4.3):
/// `ID` (`kali-rolling` = `kali`) when known, else the first known word of `ID_LIKE`; "" when none. 1.0.11 (M1): no own
/// guesses any more (1.0.9 sent `debian` for Mint and `rhel` for Fedora; the server said `ubuntu` / nothing).
pub(crate) fn map_distro(id: &str, id_like: &str) -> String {
    let id = id.trim().to_ascii_lowercase();
    let id = if id == "kali-rolling" {
        "kali".into()
    } else {
        id
    };
    if KNOWN_DISTROS.contains(&id.as_str()) {
        return id;
    }
    id_like
        .split_whitespace()
        .map(str::to_ascii_lowercase)
        .find(|w| KNOWN_DISTROS.contains(&w.as_str()))
        .unwrap_or_default()
}

#[cfg(test)]
mod distro_map_tests {
    use super::map_distro;
    #[test]
    fn maps() {
        assert_eq!(map_distro("ubuntu", "debian"), "ubuntu");
        assert_eq!(map_distro("kali", "debian"), "kali");
        assert_eq!(map_distro("kali-rolling", "debian"), "kali");
        // Ubuntu derivatives: the first known ID_LIKE word, as the server maps them
        assert_eq!(map_distro("linuxmint", "ubuntu debian"), "ubuntu");
        assert_eq!(map_distro("pop", "ubuntu debian"), "ubuntu");
        assert_eq!(map_distro("zorin", "ubuntu debian"), "ubuntu");
        assert_eq!(map_distro("astra", "debian"), "debian");
        // Fedora is not RHEL (review M1, 1.0.11; no allowlist row): nothing; Oracle Linux says ID_LIKE=fedora: nothing too
        assert_eq!(map_distro("fedora", ""), "");
        assert_eq!(map_distro("ol", "fedora"), "");
        assert_eq!(map_distro("rocky", "rhel centos fedora"), "rhel");
        assert_eq!(map_distro("almalinux", "rhel centos fedora"), "rhel");
        assert_eq!(map_distro("centos", "rhel fedora"), "rhel");
        assert_eq!(map_distro("opensuse", "suse"), "");
        assert_eq!(map_distro("", ""), "");
    }
}
