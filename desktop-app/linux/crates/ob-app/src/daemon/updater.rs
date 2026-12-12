//! Automatic update, USER side (1.0.10; PROTOCOL 4.5, CRYPTO-v2 12). The flow of the Windows app, Linux ending:
//! `update/check` (DSK signed) -> KRL -> decision (manifest chain, rollout, downgrade) -> one-time `update/file/{token}` ->
//! SHA-256 + size -> package OpenPGP signature + signer pins -> decision again -> drop box -> the root helper
//! (`update_helper.rs`) re-verifies and runs `dpkg -i` / `rpm -U` -> the package scripts restart the app -> the new process
//! tells the server (`update/report`). Nothing is installed while a vote offer is open. Every failure is a short code in
//! the tray menu (`E-UP-*` of the spec, `upd_*` of this app); the old version stays.
use super::*;
use crate::store::UpdMark;
use crate::update_helper as helper;
use crate::view::UpdView;
use ob_core::update::{check_krl, decide, package_signer, safe_file_name, UpdateInput};
use std::sync::atomic::AtomicBool as Flag;

/// First automatic check after start (the person is not waiting for it) and the interval after that.
const FIRST_CHECK: Duration = Duration::from_secs(90);
const CHECK_EVERY: Duration = Duration::from_secs(6 * 3600);
/// After a failed install the same version is not tried again for 24 hours.
const FAILED_SKIP_MS: u64 = 24 * 3_600_000;
const HELPER_WAIT: Duration = Duration::from_secs(900);

static BUSY: Flag = Flag::new(false);

struct BusyGuard;
impl Drop for BusyGuard {
    fn drop(&mut self) {
        BUSY.store(false, Ordering::SeqCst);
    }
}

fn download_path_ok(u: &str) -> bool {
    u.strip_prefix("/api/desktop/v1/update/file/")
        .is_some_and(|t| {
            t.len() == 32
                && t.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        })
}

impl App {
    fn set_update(&self, phase: &'static str, version: Option<&str>, code: Option<&str>) {
        let u = UpdView {
            phase,
            version: version.map(String::from),
            code: code.map(String::from),
        };
        self.view.send_if_modified(|v| {
            if v.update == u {
                false
            } else {
                v.update = u;
                true
            }
        });
    }

    /// Background loop: first check 90 s after start, then every 6 hours, installing what the server offers (rollout %,
    /// force and the panel decide who is offered what). Only while the app is online (an update needs the device signature).
    pub async fn update_loop(self: Arc<Self>) {
        if !self.cfg.update.enabled {
            return;
        }
        let mut shut = self.shutdown.subscribe();
        let mut wait = FIRST_CHECK;
        loop {
            tokio::select! {
                _ = shut.changed() => return,
                _ = tokio::time::sleep(wait) => {}
            }
            let state = self.view.borrow().state;
            wait = if matches!(state, UiState::Online | UiState::Outdated) {
                self.update_cycle(false, true).await;
                CHECK_EVERY
            } else {
                Duration::from_secs(60)
            };
        }
    }

    /// One pass. `manual` = a person asked (errors are shown; "current" is shown); `apply` = install what is on offer.
    pub async fn update_cycle(self: &Arc<Self>, manual: bool, apply: bool) {
        if !self.cfg.update.enabled {
            if manual {
                self.set_update("failed", None, Some("upd_off"));
            }
            return;
        }
        if BUSY.swap(true, Ordering::SeqCst) {
            return;
        }
        let _guard = BusyGuard;
        let st = self.store.load();
        let Some(dev) = st.device_id.clone() else {
            if manual {
                self.set_update("failed", None, Some("upd_unregistered"));
            }
            return;
        };
        self.report_pending(&dev).await;
        if self.offer_busy.load(Ordering::Relaxed) {
            if manual {
                self.set_update("failed", None, Some("upd_vote_busy"));
            }
            return;
        }
        self.set_update("checking", None, None);
        match self.update_flow(&dev, apply).await {
            Ok(()) => {}
            Err(code) => {
                log::info!("update: {code}");
                if manual || apply {
                    self.set_update("failed", None, Some(&code));
                } else {
                    // a failed background pass shows nothing the person can act on, except a rejected package
                    let quiet = matches!(code.as_str(), "upd_net" | "upd_unavailable");
                    self.set_update(
                        if quiet { "" } else { "failed" },
                        None,
                        (!quiet).then_some(code.as_str()),
                    );
                }
            }
        }
    }

    fn mark(&self, version: &str, id: &str) -> UpdMark {
        UpdMark {
            version: version.into(),
            id: id.into(),
            at: wall_ms(),
        }
    }

    async fn update_flow(self: &Arc<Self>, dev: &str, apply: bool) -> Result<(), String> {
        let (arch, channel) = (ob_platform_linux::arch(), self.cfg.channel.clone());
        let (distro, _) = self.distro();
        let mut body = json!({"platform": "linux", "arch": arch, "channel": channel, "current_version": ob_core::APP_VERSION});
        if !distro.is_empty() {
            body["distro"] = json!(distro);
        }
        let d = match self.api.update_check(body).await {
            Ok(d) => d,
            Err(Error::Server { code, status, .. })
                if code == "update_unavailable" || status == 404 =>
            {
                self.set_update(if apply { "current" } else { "" }, None, None);
                return Ok(());
            }
            Err(e) => {
                return Err(if matches!(e, Error::Net(_)) {
                    "upd_net".into()
                } else {
                    code_of(&e)
                })
            }
        };
        self.refresh_krl().await;
        let st = self.store.load();
        let (manifest, rollout) = (&d["manifest"], &d["rollout"]);
        let roots = self.cfg.update.root_keys();
        let channel_keys = self.cfg.update.key_channel();
        let version = manifest["version"].as_str().unwrap_or("").to_string();
        let mut input = UpdateInput {
            now_ms: self.now() as i64,
            platform: "linux",
            arch,
            device_id: dev,
            installed: ob_core::APP_VERSION,
            manifest,
            rollout,
            rel_kcert: d.get("rel_kc"),
            rollout_kcert: d.get("upd_kc"),
            channel: channel_keys,
            roots: &roots,
            revoked: &st.krl_revoked,
            file: None,
            os_sig_valid: false,
            os_signer: None,
            build_pins: &self.cfg.update.signers,
        };
        let (action, code) = decide(&input);
        match (action, code) {
            ("wait", c) => {
                self.set_update("wait", Some(&version), c);
                return Ok(());
            }
            ("reject", Some(c)) => {
                self.report(dev, &version, "rejected", Some(c)).await;
                return Err(c.into());
            }
            ("download", _) => {}
            _ => return Err("upd_decision".into()),
        }
        if let Some(f) = &st.upd_failed {
            if f.version == version && wall_ms().saturating_sub(f.at) < FAILED_SKIP_MS {
                self.set_update("failed", Some(&version), Some("upd_recently_failed"));
                return Ok(());
            }
        }
        if !apply {
            self.set_update("available", Some(&version), None);
            return Ok(());
        }
        let file = manifest["file"].as_str();
        let url = d["download"]["url"].as_str().unwrap_or("");
        if !safe_file_name(file, &[".deb", ".rpm"]) || !download_path_ok(url) {
            self.report(dev, &version, "rejected", Some("bad_download"))
                .await;
            return Err("upd_download".into());
        }
        let size = manifest["size"].as_u64().unwrap_or(0);
        if size == 0 || size > helper::MAX_PKG {
            self.report(dev, &version, "rejected", Some("E-UP-2")).await;
            return Err("E-UP-2".into());
        }
        // ---- download (one-time URL, DSK signed, only the base URL in use)
        self.set_update("downloading", Some(&version), None);
        let dir = self.state_dir.join("update");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).map_err(|_| "upd_write".to_string())?;
        let _ = std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700));
        let path = dir.join(file.unwrap_or("pkg"));
        let (sha, got) = match self
            .api
            .download_file(url.to_string(), path.clone(), size)
            .await
        {
            Ok(x) => x,
            Err(e) => {
                let _ = std::fs::remove_dir_all(&dir);
                if matches!(&e, Error::Protocol(p) if p == "too_large") {
                    self.report(dev, &version, "rejected", Some("E-UP-2")).await;
                    return Err("E-UP-2".into());
                }
                return Err(if matches!(e, Error::Net(_)) {
                    "upd_net".into()
                } else {
                    code_of(&e)
                });
            }
        };
        // ---- OS signature (the package's own OpenPGP signature) and the second decision
        let bytes = std::fs::read(&path).map_err(|_| "upd_write".to_string())?;
        let signer = package_signer(&bytes, &self.cfg.update.keys());
        input.file = Some((&sha, got));
        input.os_sig_valid = signer.is_ok();
        input.os_signer = signer.as_deref().ok();
        let (action, code) = decide(&input);
        if action != "install" {
            let _ = std::fs::remove_dir_all(&dir);
            let c = code.unwrap_or("E-UP-1");
            self.report(dev, &version, "rejected", Some(c)).await;
            return Err(c.into());
        }
        // ---- hand over to the root helper; the verified result comes back through its status file
        self.set_update("installing", Some(&version), None);
        let id = hex::encode(ob_core::crypto::random::<16>());
        let (Some(rel_kc), true) = (d.get("rel_kc"), true) else {
            return Err("upd_decision".into());
        };
        self.store
            .update(|s| s.upd_pending = Some(self.mark(&version, &id)));
        // the held, verified KRL goes along: the root helper keeps the newest one it verified (review M2)
        let krl: Option<Value> = self
            .store
            .load()
            .krl_doc
            .and_then(|t| serde_json::from_str(&t).ok());
        if let Err(c) = helper::drop_job(
            std::path::Path::new(helper::DROP_DIR),
            &id,
            &path,
            manifest,
            rel_kc,
            krl.as_ref(),
        ) {
            self.store.update(|s| s.upd_pending = None);
            let _ = std::fs::remove_dir_all(&dir);
            return Err(c.into());
        }
        let _ = std::fs::remove_dir_all(&dir);
        let t0 = Instant::now();
        while t0.elapsed() < HELPER_WAIT {
            tokio::time::sleep(Duration::from_secs(2)).await;
            match helper::read_status(&id) {
                Some((r, _)) if r == "ok" => {
                    // the package scripts restart this app (or the stale check does); the new process reports `installed`
                    // the package scripts restart this app (or the stale check does); until then the menu says so
                    log::info!("update: {version} installed, waiting for the restart");
                    self.set_update("wait", Some(&version), Some("restart"));
                    return Ok(());
                }
                Some((r, c)) if r == "rejected" || r == "failed" => {
                    let code = if c.is_empty() {
                        "upd_install".to_string()
                    } else {
                        c
                    };
                    self.store.update(|s| {
                        s.upd_pending = None;
                        s.upd_failed = Some(self.mark(&version, &id));
                    });
                    self.report(
                        dev,
                        &version,
                        if r == "rejected" {
                            "rejected"
                        } else {
                            "failed"
                        },
                        Some(&code),
                    )
                    .await;
                    return Err(code);
                }
                _ => {} // none yet / "installing"
            }
        }
        // the helper never answered (not installed / path unit off): the pending mark stays; nothing was installed
        self.store.update(|s| {
            s.upd_pending = None;
            s.upd_failed = Some(self.mark(&version, &id));
        });
        self.report(dev, &version, "failed", Some("upd_helper"))
            .await;
        Err("upd_helper".into())
    }

    /// Outcome of an install the PREVIOUS process handed over: this (new) version >= the pending one = installed.
    async fn report_pending(&self, dev: &str) {
        let Some(p) = self.store.load().upd_pending else {
            return;
        };
        let ok =
            ob_core::version::cmp(ob_core::APP_VERSION, &p.version) != Ok(std::cmp::Ordering::Less);
        let (result, code) = if ok {
            ("installed", None)
        } else {
            let c = helper::read_status(&p.id)
                .map(|(_, c)| c)
                .filter(|c| !c.is_empty())
                .unwrap_or_else(|| "upd_rollback".into());
            ("failed", Some(c))
        };
        if self.report(dev, &p.version, result, code.as_deref()).await {
            self.store.update(|s| {
                s.upd_pending = None;
                s.upd_failed = if ok { None } else { Some(p.clone()) };
            });
        }
    }

    /// `update/report`; true when the server took it (or refused it for good: a 4xx).
    async fn report(&self, _dev: &str, version: &str, result: &str, code: Option<&str>) -> bool {
        let v = if ob_core::version::parse(version).is_some() {
            version
        } else {
            "0.0.0"
        };
        let mut b = json!({"version": v, "result": result});
        if let Some(c) = code {
            b["code"] = json!(c.chars().take(40).collect::<String>());
        }
        match self.api.update_report(b).await {
            Ok(_) => true,
            Err(Error::Server { status, .. }) => status < 500,
            Err(_) => false,
        }
    }

    /// KRL (CRYPTO-v2 3.3): ROOT-signed, `seq` never goes down; nothing or an invalid one = the held list stays (a server
    /// without a KRL answers 404 `update_unavailable`: an error here, so the held list stays too). The verified document is
    /// kept as well (1.0.11): every update job carries it to the root helper, which keeps its own highest-seq copy.
    async fn refresh_krl(&self) {
        let Ok(k) = self.api.krl().await else {
            return;
        };
        let st = self.store.load();
        let held = st.krl_seq;
        if check_krl(
            &k,
            self.cfg.update.key_channel(),
            &self.cfg.update.root_keys(),
            held,
        ) != "ok"
        {
            return;
        }
        let seq = k["seq"].as_i64().unwrap_or(held);
        if seq == held && st.krl_doc.is_some() {
            return;
        }
        let rev: Vec<String> = k["revoked"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(String::from)
                    .take(256)
                    .collect()
            })
            .unwrap_or_default();
        let doc = ob_core::cj::canon(&k).ok();
        self.store.update(|s| {
            s.krl_seq = seq;
            s.krl_revoked = rev;
            s.krl_doc = doc;
        });
    }
}
