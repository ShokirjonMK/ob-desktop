//! `ob-companion`: Open Budget desktop companion for Linux.
//!
//! ```text
//! ob-companion [run]            start the app for this session (tray icon, presence); a second start does nothing
//! ob-companion status [--json]  state of the running app
//! ob-companion --url [URL]      obvote:// handler (.desktop %u): starts the app if needed, hands the URL over; prints nothing
//! ob-companion lang <uz|oz|ru|en|kp>  tray language of this user (saved)
//! ob-companion policy-sync [--remove]  (root, package scripts / systemd) browser policy files, see `policy.rs`
//! ob-companion tcg-log-sync     (root, ob-companion-tcglog.service at boot) copy the TPM boot log for the app (1.0.11)
//! ob-companion diag [--json]    (developer builds with feature `debug-log` only) TPM / inventory / config self-check
//! ob-companion reset [--unregister]  forget this user's state and TPM key blobs (optionally tell the server first)
//! ob-companion --version | --help
//! ```
mod ctl;
mod daemon;
mod errors;
mod i18n;
mod lock;
mod policy;
mod prefs;
// build.rs runs the release guard; the module is compiled into the binary only for its unit tests
#[cfg(test)]
mod prodguard;
mod reason;
mod store;
mod strings;
mod tray;
mod update_helper;
mod uptext;
mod view;

use i18n::{Lang, APP_NAME};

/// Production build = HTTPS + pins only; the `lan` feature builds the LAN / dev package that may use an `http://` base.
const PROD: bool = cfg!(not(feature = "lan"));
use ob_core::config::Config;
use ob_platform_linux::paths::Paths;

/// Audit L1: the bootstrap (server address, TLS pins, Ed25519 server + release keys, channel) is part of the BINARY, not of
/// the editable `/etc/ob-companion/config.json`. The production build embeds `packaging/config.json`, the LAN / dev build
/// `packaging/config-lan.json`.
#[cfg(not(feature = "lan"))]
pub(crate) const BUILTIN_CONFIG: &str = include_str!("../../../packaging/config.json");
#[cfg(feature = "lan")]
pub(crate) const BUILTIN_CONFIG: &str = include_str!("../../../packaging/config-lan.json");
use std::process::ExitCode;
use std::sync::Arc;

static HARDEN: std::sync::OnceLock<ob_platform_linux::harden::Report> = std::sync::OnceLock::new();

/// In-memory ring buffer of redacted log lines (no file in release builds).
mod events {
    use std::collections::VecDeque;
    use std::sync::Mutex;
    const MAX: usize = 256;
    static RING: Mutex<VecDeque<String>> = Mutex::new(VecDeque::new());

    pub fn push(line: String) {
        let mut g = RING.lock().unwrap_or_else(|e| e.into_inner());
        if g.len() == MAX {
            g.pop_front();
        }
        g.push_back(line);
    }

    /// Kept for a signed event upload once the spec defines one; never written to disk.
    #[allow(dead_code)]
    pub fn drain() -> Vec<String> {
        RING.lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
            .collect()
    }
}

/// Logging (owner requirement: nobody may read the app's logs).
/// Release: NO log file and nothing on stderr; lines (redacted) go to an in-memory ring buffer only ([`events`]), which is
/// never written anywhere (the spec has no event upload endpoint yet). With the cargo feature
/// `debug-log` (developer builds only, never packaged) lines are also written to stderr and a 0600 file.
struct Logger {
    #[cfg(feature = "debug-log")]
    file: Option<std::sync::Mutex<std::fs::File>>,
}

impl log::Log for Logger {
    fn enabled(&self, m: &log::Metadata) -> bool {
        m.level() <= log::Level::Info
    }
    fn log(&self, r: &log::Record) {
        if !self.enabled(r.metadata()) || !r.target().starts_with("ob_") {
            return;
        }
        let line = ob_core::redact::redact(&format!(
            "{} {} {}",
            ob_core::replay::now_ms(),
            r.level(),
            r.args()
        ));
        #[cfg(feature = "debug-log")]
        {
            eprintln!("{line}");
            if let Some(f) = &self.file {
                if let Ok(mut f) = f.lock() {
                    use std::io::Write;
                    let _ = writeln!(f, "{line}");
                }
            }
        }
        events::push(line);
    }
    fn flush(&self) {}
}

fn init_log(paths: &Paths) {
    // a log file left by an older (pre-release) build is removed
    let _ = std::fs::remove_file(paths.state_dir.join("companion.log"));
    #[cfg(feature = "debug-log")]
    let logger = {
        use std::os::unix::fs::OpenOptionsExt;
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(paths.state_dir.join("companion-debug.log"))
            .ok()
            .map(std::sync::Mutex::new);
        Logger { file }
    };
    #[cfg(not(feature = "debug-log"))]
    let logger = {
        let _ = paths;
        Logger {}
    };
    let _ = log::set_boxed_logger(Box::new(logger));
    log::set_max_level(log::LevelFilter::Info);
}

fn load_config(paths: &Paths) -> Config {
    match Config::load_layered(&paths.config_file, BUILTIN_CONFIG, PROD) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("config: {e} (using strict built-in defaults: not configured)");
            Config::default()
        }
    }
}

/// The person's tray choice (saved) > config `lang` > the locale.
fn lang(cfg: &Config, paths: &Paths) -> Lang {
    prefs::load_lang(&paths.state_dir)
        .unwrap_or_else(|| Lang::detect(cfg.lang.as_deref(), |k| std::env::var(k).ok()))
}

fn usage() -> ExitCode {
    println!(
        "ob-companion {}\nusage: ob-companion [run|status [--json]|lang <uz|oz|ru|en|kp>|reset [--unregister]|--version]",
        ob_core::APP_VERSION
    );
    ExitCode::SUCCESS
}

/// Audit L2: does this command line need the TPM (and so the setgid `tss` group)? Everything else drops the group at start.
fn needs_tpm(args: &[String]) -> bool {
    match args.first().map(String::as_str).unwrap_or("run") {
        "run" | "--autostart" => true,
        #[cfg(feature = "debug-log")]
        "diag" => true,
        "reset" => args.iter().any(|a| a == "--unregister"),
        _ => false,
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if !needs_tpm(&args) {
        let _ = ob_platform_linux::harden::drop_tss_group();
    }
    // TAMPER.md 3 (TAVSIYA): no core dumps, no ptrace attach by other same-user processes. Our own /proc/self reads keep
    // working (same thread group); the uid helper reads /proc/self/status because /proc/self becomes root-owned.
    // umask 077, not dumpable, core limit 0, no_new_privs, seccomp (ptrace / process_vm_readv / writev -> EPERM); before
    // any thread exists so the filter covers all threads.
    // (the update installer is exempt: its children are dpkg / rpm and their maintainer scripts, which must keep the normal
    // umask and be free to use setuid helpers; it trusts nothing it reads and runs no network code)
    if args.first().map(String::as_str) != Some("update-apply") {
        let _ = HARDEN.set(ob_platform_linux::harden::apply());
    }
    // tpm2-tss writes its own warnings to stderr (journal / session log): silenced in release builds
    #[cfg(not(feature = "debug-log"))]
    std::env::set_var("TSS2_LOG", "all+NONE");
    let paths = Paths::from_env();
    let cmd = args.first().map(String::as_str).unwrap_or("run");
    match cmd {
        "--version" | "-V" => {
            println!("ob-companion {}", ob_core::APP_VERSION);
            ExitCode::SUCCESS
        }
        "--help" | "-h" | "help" => usage(),
        // root helper (ob-companion-update.service): re-verifies and installs a package the user app dropped (1.0.10)
        "update-apply" => update_helper::run(&args[1..], &paths.config_file, PROD, BUILTIN_CONFIG),
        // `update-verify FILE`: which pinned key signed this package (support / packaging check; changes nothing)
        "update-verify" => update_helper::verify_cli(&args[1..], &load_config(&paths)),
        // `update check` | `update apply`: the tray buttons as commands (the running app does the work)
        "update" => {
            let apply = match args.get(1).map(String::as_str) {
                Some("check") => false,
                Some("apply") => true,
                _ => {
                    println!("usage: ob-companion update <check|apply>");
                    return ExitCode::from(2);
                }
            };
            let c = if apply {
                ctl::Cmd::UpdateApply
            } else {
                ctl::Cmd::UpdateCheck
            };
            match ctl::send(&paths.ctl_socket(), &c) {
                Ok(r) if r.ok => {
                    println!("started");
                    ExitCode::SUCCESS
                }
                Ok(r) => {
                    println!("{}", r.code.unwrap_or_else(|| "refused".into()));
                    ExitCode::from(1)
                }
                Err(_) => {
                    println!("not running");
                    ExitCode::from(3)
                }
            }
        }
        // root helper (package scripts, ob-companion-policy.service): browser policy files; never fails an install
        "policy-sync" => policy::run(&args[1..], &paths.config_file, PROD, BUILTIN_CONFIG),
        // root helper (ob-companion-tcglog.service at boot, package scripts): the TPM measured-boot log, readable for the app
        // (register/finish.tcg_log, 1.0.11). Never fails the unit / an install.
        "tcg-log-sync" => {
            if ob_platform_linux::paths::unsafe_free_uid() != 0 {
                eprintln!("tcg-log: must run as root");
            } else {
                match ob_platform_linux::tcglog::sync() {
                    Ok(n) => println!("tcg-log: {n} bytes copied"),
                    Err(why) => println!("tcg-log: no copy ({why})"),
                }
            }
            ExitCode::SUCCESS
        }
        "lang" => match args.get(1).and_then(|c| Lang::from_code(c)) {
            Some(l) => {
                let _ = std::fs::create_dir_all(&paths.state_dir);
                let _ = prefs::save_lang(&paths.state_dir, l);
                // a running instance switches at once
                let _ = ctl::send(
                    &paths.ctl_socket(),
                    &ctl::Cmd::Lang {
                        code: l.code().into(),
                    },
                );
                println!("{}", l.code());
                ExitCode::SUCCESS
            }
            None => {
                println!("usage: ob-companion lang <uz|oz|ru|en|kp>");
                ExitCode::from(2)
            }
        },
        "run" | "--autostart" => run(paths),
        "--url" => {
            // ensure the instance runs (systemd user unit, else a detached start), then hand the URL over
            let url = args.get(1).cloned().filter(|u| !u.is_empty());
            if ctl::send(&paths.ctl_socket(), &ctl::Cmd::Status).is_err() {
                let started = ob_platform_linux::harden::without_tss(
                    &mut std::process::Command::new("systemctl"),
                )
                .args(["--user", "start", "ob-companion.service"])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .is_ok_and(|s| s.success());
                if !started {
                    if let Ok(exe) = std::env::current_exe() {
                        let _ = std::process::Command::new(exe)
                            .arg("run")
                            .stdin(std::process::Stdio::null())
                            .stdout(std::process::Stdio::null())
                            .stderr(std::process::Stdio::null())
                            .spawn();
                    }
                }
            }
            if let Some(url) = url {
                let c = ctl::Cmd::Url { url };
                for _ in 0..50 {
                    if ctl::send(&paths.ctl_socket(), &c).is_ok() {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(200));
                }
            }
            ExitCode::SUCCESS
        }
        "status" => match ctl::send(&paths.ctl_socket(), &ctl::Cmd::Status) {
            Ok(r) => {
                let v = r.view.unwrap_or_default();
                if args.iter().any(|a| a == "--json") {
                    println!("{v}");
                } else {
                    println!(
                        "{} | state={} | dk={} | version={} | latest={} | reg={} | error={} | hold_s={}",
                        APP_NAME,
                        v["state"].as_str().unwrap_or("?"),
                        v["dk"].as_str().unwrap_or("-"),
                        v["version"].as_str().unwrap_or("-"),
                        v["latest"].as_str().unwrap_or("-"),
                        v["reg_number"].as_str().unwrap_or("-"),
                        v["last_error"].as_str().unwrap_or("-"),
                        v["hold_s"].as_u64().unwrap_or(0)
                    );
                }
                ExitCode::SUCCESS
            }
            Err(_) => {
                println!("not running");
                ExitCode::from(3)
            }
        },
        #[cfg(feature = "debug-log")]
        "diag" => diag(&paths, args.iter().any(|a| a == "--json")),
        "reset" => {
            if args.iter().any(|a| a == "--unregister") {
                let _ = ctl::send(&paths.ctl_socket(), &ctl::Cmd::Quit);
                unregister(&paths);
            }
            let _ = ctl::send(&paths.ctl_socket(), &ctl::Cmd::Quit);
            let _ = std::fs::remove_dir_all(&paths.state_dir);
            println!("local state removed: {}", paths.state_dir.display());
            ExitCode::SUCCESS
        }
        _ => usage(),
    }
}

fn unregister(paths: &Paths) {
    let cfg = load_config(paths);
    let tpm0 = ob_platform_linux::open_tpm(&paths.state_dir);
    let st = store::StoreFile::open_tpm(&paths.state_dir, tpm0.as_ref()).load();
    drop(tpm0);
    let (Some(dev), Ok(api)) = (
        st.device_id,
        ob_core::net::http::ServerApi::new(&cfg, ob_platform_linux::arch()),
    ) else {
        return;
    };
    let tpm = ob_platform_linux::open_tpm(&paths.state_dir);
    api.set_identity(
        Some(dev),
        Some(Arc::new(ob_platform_linux::DskSigner::new(tpm))),
    );
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build();
    if let Ok(rt) = rt {
        match rt.block_on(api.revoke("uninstall")) {
            Ok(_) => println!("server: computer removed from all accounts"),
            Err(e) => println!("server: {e}"),
        }
    }
}

/// Developer self-check (feature `debug-log` only: release builds have no diagnostics command).
#[cfg(feature = "debug-log")]
fn diag(paths: &Paths, json: bool) -> ExitCode {
    let cfg = load_config(paths);
    let l = lang(&cfg, paths);
    let tpm = ob_platform_linux::open_tpm(&std::env::temp_dir().join(format!(
        "ob-diag-{}",
        ob_platform_linux::paths::unsafe_free_uid()
    )));
    let status = tpm.status();
    let facts = tpm.facts().ok();
    let ek = tpm.ek().ok();
    let raw = ob_platform_linux::inventory::collect(
        &ob_platform_linux::fs::Fs::default(),
        ob_platform_linux::inventory::tpm_section(facts.as_ref(), status.is_present()),
        &ob_platform_linux::inventory::Sections::all(),
        ob_core::replay::now_ms(),
    );
    let wire = ob_core::inv::to_wire(&raw);
    let fp = wire
        .as_ref()
        .ok()
        .and_then(|w| ob_core::inv::fingerprint(w).ok());
    // the same report every hb / vote intent carries (TAMPER.md 2); settings.code_signers is Windows-only, ignored here
    let tamper = ob_platform_linux::tamper::Probe::default().report();
    let out = serde_json::json!({
        "version": ob_core::APP_VERSION,
        "tamper": tamper,
        "dumpable": ob_platform_linux::tamper::dumpable(),
        "harden": HARDEN.get(),
        "tpm": {"status": status.label(), "manufacturer": facts.as_ref().map(|f| f.manufacturer.clone()), "kind": facts.as_ref().map(|f| f.kind.clone()), "fw": facts.as_ref().map(|f| f.firmware.clone()),
                "ek_cert_in_nv": ek.as_ref().map(|e| !e.cert_chain.is_empty()), "ek_source": ek.as_ref().map(|e| e.source),
                "ek_hash8": ek.as_ref().map(|e| ob_core::crypto::sha256_hex(&e.spki)[..8].to_string())},
        "config": {"ready": cfg.ready().err().unwrap_or("ok"), "server": ob_core::config::host_of(&cfg.base_url)},
        "inventory": {"ok": wire.is_ok(), "fp_all8": fp.as_ref().map(|f| f.fp_all[..8].to_string()), "virt": wire.as_ref().ok().map(|w| w["virt"].clone()), "platform": wire.as_ref().ok().map(|w| w["platform"].clone())},
    });
    if json {
        println!("{out}");
    } else {
        println!("ob-companion {}", ob_core::APP_VERSION);
        match status {
            ob_platform_linux::TpmStatus::Absent => {
                println!("{}", reason::code_text(l, reason::TPM_MISSING))
            }
            ob_platform_linux::TpmStatus::NoAccess => {
                println!("{}", reason::code_text(l, reason::TPM_TIMEOUT))
            }
            ob_platform_linux::TpmStatus::Error(ref e) => {
                println!("{} ({e})", reason::code_text(l, reason::TPM_TIMEOUT))
            }
            ob_platform_linux::TpmStatus::Present => println!("TPM 2.0: ok ({:?})", out["tpm"]),
        }
        println!("config: {}", out["config"]);
        println!("inventory: {}", out["inventory"]);
        println!("tamper: {}", out["tamper"]);
    }
    ExitCode::SUCCESS
}

/// `xdg-mime default uz.openbudget.Companion.desktop x-scheme-handler/obvote` for this user (per-user setting; the package
/// installs the .desktop with `MimeType=x-scheme-handler/obvote;`). Best effort, silent.
fn register_url_handler() {
    use std::process::{Command, Stdio};
    const DESKTOP: &str = "uz.openbudget.Companion.desktop";
    let q = ob_platform_linux::harden::without_tss(&mut Command::new("xdg-mime"))
        .args(["query", "default", "x-scheme-handler/obvote"])
        .stderr(Stdio::null())
        .output();
    match q {
        Ok(o) if String::from_utf8_lossy(&o.stdout).trim() == DESKTOP => {}
        Ok(_) => {
            let _ = ob_platform_linux::harden::without_tss(&mut Command::new("xdg-mime"))
                .args(["default", DESKTOP, "x-scheme-handler/obvote"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        Err(_) => {} // no xdg-utils: the desktop database still lists the handler
    }
}

fn run(paths: Paths) -> ExitCode {
    if paths.ensure().is_err() {
        eprintln!(
            "cannot create {} / {}",
            paths.state_dir.display(),
            paths.runtime_dir.display()
        );
        return ExitCode::from(1);
    }
    let _lock = match lock::acquire(&paths.lock_file()) {
        Ok(l) => l,
        Err(lock::LockError::Busy) => return ExitCode::SUCCESS, // already running in this session
        Err(lock::LockError::Io(e)) => {
            eprintln!("lock: {e}");
            return ExitCode::from(1);
        }
    };
    init_log(&paths);
    register_url_handler();
    let cfg = load_config(&paths);
    let l = lang(&cfg, &paths);
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("runtime: {e}");
            return ExitCode::from(1);
        }
    };
    let stale = rt.block_on(async move {
        let tpm = ob_platform_linux::open_tpm(&paths.state_dir);
        log::info!(
            "ob-companion {} starting, tpm={}",
            ob_core::APP_VERSION,
            ob_platform_linux::Tpm::status(tpm.as_ref()).label()
        );
        let app = match daemon::App::new(cfg, &paths.state_dir, l, tpm) {
            Ok(a) => a,
            Err(e) => {
                eprintln!("{e}");
                return false;
            }
        };
        // control socket
        match ctl::bind(&paths.ctl_socket()) {
            Ok(l) => {
                let a = app.clone();
                let h: ctl::Handler = Arc::new(move |c| {
                    let a = a.clone();
                    Box::pin(async move { a.command(c).await })
                });
                tokio::spawn(ctl::serve(l, h));
            }
            Err(e) => log::warn!("control socket: {e}"),
        }
        // tray (StatusNotifierItem): the only UI
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<ctl::Cmd>();
        if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some()
            || std::env::var_os("XDG_RUNTIME_DIR").is_some()
        {
            use ksni::TrayMethods;
            let tray = tray::Tray {
                view: app.view.borrow().clone(),
                tx,
            };
            match tray.spawn().await {
                Ok(handle) => {
                    let mut vrx = app.view.subscribe();
                    tokio::spawn(async move {
                        while vrx.changed().await.is_ok() {
                            let v = vrx.borrow().clone();
                            handle.update(move |t| t.view = v).await;
                        }
                    });
                }
                Err(e) => log::info!("tray not available: {e}"),
            }
        }
        tokio::spawn(app.clone().update_loop());
        let a2 = app.clone();
        tokio::spawn(async move {
            while let Some(c) = rx.recv().await {
                let a = a2.clone();
                tokio::spawn(async move {
                    let _ = a.command(c).await;
                });
            }
        });
        let a3 = app.clone();
        tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                a3.stop();
            }
        });
        #[cfg(unix)]
        {
            let a4 = app.clone();
            tokio::spawn(async move {
                if let Ok(mut s) =
                    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                {
                    s.recv().await;
                    a4.stop();
                }
            });
        }
        // "yangi versiya bor": the signed manifest's `latest`, refreshed hourly (the start-up check does the first one)
        let a5 = app.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
                a5.refresh_latest().await;
            }
        });
        // P-14: after a package upgrade the old process must not live on with old code (no new menu, old bugs)
        let a6 = app.clone();
        let start_ino = exe_ino();
        tokio::spawn(async move {
            let every = std::time::Duration::from_secs(stale_check_secs());
            loop {
                tokio::time::sleep(every).await;
                if stale_now(start_ino) {
                    log::info!("installed binary replaced: exiting so the new version starts");
                    a6.stale.store(true, std::sync::atomic::Ordering::Relaxed);
                    a6.stop();
                    return;
                }
            }
        });
        app.clone().run().await;
        let _ = std::fs::remove_file(paths.ctl_socket());
        log::info!("stopped");
        app.stale.load(std::sync::atomic::Ordering::Relaxed)
    });
    // exit status 1 = "restart me": the user unit has Restart=on-failure (a deliberate quit stays quit)
    if stale {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

fn exe_ino() -> u64 {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/proc/self/exe")
        .map(|m| m.ino())
        .unwrap_or(0)
}

/// 5 minutes; LAN / dev builds may shorten it (E2E).
fn stale_check_secs() -> u64 {
    if cfg!(feature = "lan") {
        if let Some(s) = std::env::var("OB_STALE_CHECK_S")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
        {
            return s.clamp(1, 3600);
        }
    }
    300
}

fn stale_now(start_ino: u64) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(link) = std::fs::read_link("/proc/self/exe") else {
        return false;
    };
    let link = link.to_string_lossy().to_string();
    let path = link.strip_suffix(" (deleted)").unwrap_or(&link);
    daemon::is_stale(
        &link,
        start_ino,
        std::fs::metadata(path).ok().map(|m| m.ino()),
    )
}

#[cfg(test)]
mod tests {
    use super::needs_tpm;
    fn a(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    /// Audit L2: only the app itself (and `reset --unregister`) keeps the setgid tss group.
    #[test]
    fn only_tpm_commands_keep_the_tss_group() {
        for c in [
            &[][..],
            &["run"],
            &["--autostart"],
            &["reset", "--unregister"],
        ] {
            assert!(needs_tpm(&a(c)), "{c:?}");
        }
        for c in [
            &["status"][..],
            &["status", "--json"],
            &["--version"],
            &["-V"],
            &["--help"],
            &["help"],
            &["lang", "uz"],
            &["--url", "obvote://x"],
            &["policy-sync"],
            &["policy-sync", "--remove"],
            &["update-apply"],
            &["update-verify", "x.deb"],
            &["update", "check"],
            &["reset"],
            &["bogus"],
        ] {
            assert!(!needs_tpm(&a(c)), "{c:?}");
        }
    }
}
