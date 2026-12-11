//! P-13 browser policy: "the citizen sees no window" (owner decision 2026-11-30). The site reaches the app's loopback port
//! without Chrome's "access other apps and services on this device" prompt, and `obvote://` opens without "Open xdg-open?",
//! through the browsers' corporate policy (Chrome / Chromium / Edge / Brave read JSON files from a root-owned `managed` directory):
//!
//! * `LoopbackNetworkAllowedForUrls` (Chrome/Edge 146+), `LocalNetworkAccessAllowedForUrls` (142+): the site origins
//! * `AutoLaunchProtocolsFromOrigins`: `[{"allowed_origins": [...], "protocol": "obvote"}]`
//!
//! the SAME three keys and values as Windows `BrowserPolicy.cs`. The origins are exactly the app's own origin allowlist: the
//! bootstrap `base_url` origin of `/etc/ob-companion/config.json` plus `local_origins` of the server's SIGNED config; no other
//! site is ever added. Only `^https?://[a-z0-9.-]{1,253}(:port)?$` origins, at most 20 (https only in a production build).
//!
//! Files are root-owned, so the user process cannot write them. A small root helper (this binary, `ob-companion policy-sync`,
//! started by `ob-companion-policy.service` / `.path` and by the package scripts) does it, and it does NOT trust the user: the
//! user app only drops its signed config document into `/run/ob-companion/config-in/` (sticky, 1733); the helper re-verifies the
//! Ed25519 signature with the keys of the root-owned config, so the user can add no origin the server did not sign (replaying an
//! older signed config is possible and harmless: it names only origins the server once approved).
//!
//! Our file is always named `ob-companion.json` (other owners' files are never touched, the Linux form of Windows' "foreign
//! entries are kept"); removal on uninstall deletes only that file. Firefox is out of scope (its `policies.json` is one shared
//! file and a safe key for local-network permission is unverified); Flatpak/Snap browsers read other roots (README).
use ob_core::config::Config;
use serde_json::Value;
use std::path::{Path, PathBuf};

pub const POLICY_FILE: &str = "ob-companion.json";
pub const DROP_DIR: &str = "/run/ob-companion/config-in";
pub const MAX_ORIGINS: usize = 20;
const MAX_DROP_BYTES: u64 = 128 * 1024;

/// One browser family: it counts as installed when any `marker` exists; the policy goes to `dir`.
pub struct Target {
    pub name: &'static str,
    pub markers: &'static [&'static str],
    pub dir: &'static str,
}

pub const TARGETS: &[Target] = &[
    Target {
        name: "chrome",
        markers: &[
            "/opt/google/chrome",
            "/opt/google/chrome-beta",
            "/opt/google/chrome-unstable",
        ],
        dir: "/etc/opt/chrome/policies/managed",
    },
    Target {
        name: "edge",
        markers: &[
            "/opt/microsoft/msedge",
            "/opt/microsoft/msedge-beta",
            "/opt/microsoft/msedge-dev",
        ],
        dir: "/etc/opt/edge/policies/managed",
    },
    // Debian / Fedora layout
    Target {
        name: "chromium",
        markers: &[
            "/usr/lib/chromium",
            "/usr/lib64/chromium",
            "/usr/bin/chromium",
            "/etc/chromium",
        ],
        dir: "/etc/chromium/policies/managed",
    },
    // Ubuntu's deb
    Target {
        name: "chromium-browser",
        markers: &[
            "/usr/lib/chromium-browser",
            "/usr/lib64/chromium-browser",
            "/usr/bin/chromium-browser",
            "/etc/chromium-browser",
        ],
        dir: "/etc/chromium-browser/policies/managed",
    },
    Target {
        name: "brave",
        markers: &[
            "/opt/brave.com/brave",
            "/usr/lib/brave-browser",
            "/etc/brave",
        ],
        dir: "/etc/brave/policies/managed",
    },
];

/// Windows `BrowserPolicy.Clean`: only well-formed origins pass; no duplicates; at most 20.
pub fn clean_origins(origins: impl IntoIterator<Item = String>, allow_http: bool) -> Vec<String> {
    let ok = |o: &str| {
        let rest = match o.strip_prefix("https://") {
            Some(r) => r,
            None if allow_http => match o.strip_prefix("http://") {
                Some(r) => r,
                None => return false,
            },
            None => return false,
        };
        let (host, port) = match rest.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (rest, None),
        };
        !host.is_empty()
            && host.len() <= 253
            && o.len() <= 270
            && host
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
            && port.is_none_or(|p| {
                !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit())
            })
    };
    let mut out: Vec<String> = vec![];
    for o in origins {
        if ok(&o) && !out.contains(&o) {
            out.push(o);
        }
        if out.len() == MAX_ORIGINS {
            break;
        }
    }
    out
}

/// `scheme://host[:port]` of a base URL (the bootstrap origin).
pub fn origin_of(base_url: &str) -> Option<String> {
    let (scheme, rest) = base_url.split_once("://")?;
    let auth = rest.split(['/', '?', '#']).next()?;
    (!auth.contains('@')).then(|| format!("{scheme}://{}", auth.to_ascii_lowercase()))
}

/// The policy file content (stable key order: easy to diff, same keys and values as Windows).
pub fn policy_json(origins: &[String]) -> String {
    let list = serde_json::to_string(origins).unwrap_or_else(|_| "[]".into());
    format!(
        "{{\n  \"LoopbackNetworkAllowedForUrls\": {list},\n  \"LocalNetworkAccessAllowedForUrls\": {list},\n  \"AutoLaunchProtocolsFromOrigins\": [{{\"allowed_origins\": {list}, \"protocol\": \"obvote\"}}]\n}}\n"
    )
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub written: Vec<String>,
    pub removed: Vec<String>,
}

fn rooted(root: &Path, abs: &str) -> PathBuf {
    root.join(abs.trim_start_matches('/'))
}

fn write_atomic(path: &Path, content: &str) -> std::io::Result<bool> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    if std::fs::read_to_string(path).is_ok_and(|c| c == content) {
        return Ok(false);
    }
    let dir = path
        .parent()
        .ok_or_else(|| std::io::Error::other("no dir"))?;
    std::fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(".{POLICY_FILE}.tmp"));
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(&tmp)?;
    f.write_all(content.as_bytes())?;
    f.sync_all()?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644))?;
    std::fs::rename(&tmp, path)?;
    Ok(true)
}

/// Write the policy for every installed browser family; drop our file where the browser is gone. `origins` empty = remove all.
pub fn sync(root: &Path, origins: &[String]) -> Report {
    let mut r = Report::default();
    let json = policy_json(origins);
    for t in TARGETS {
        let file = rooted(root, t.dir).join(POLICY_FILE);
        let installed = t.markers.iter().any(|m| rooted(root, m).exists());
        if !origins.is_empty() && installed {
            match write_atomic(&file, &json) {
                Ok(true) => r.written.push(file.display().to_string()),
                Ok(false) => {}
                Err(e) => eprintln!("policy: {} ({}): {}", t.name, file.display(), e.kind()),
            }
        } else if file.exists() && std::fs::remove_file(&file).is_ok() {
            r.removed.push(file.display().to_string());
        }
    }
    r
}

/// Remove every file of ours (uninstall): the policy files and the drop directory contents.
pub fn remove_all(root: &Path) -> Report {
    let mut r = sync(root, &[]);
    let drop = rooted(root, DROP_DIR);
    if let Ok(rd) = std::fs::read_dir(&drop) {
        for e in rd.flatten() {
            if std::fs::remove_file(e.path()).is_ok() {
                r.removed.push(e.path().display().to_string());
            }
        }
    }
    r
}

/// Root-owned memory of the newest config the helper accepted per scope (`/var/lib/ob-companion/policy-held.json`,
/// `{scope: canonical config text}`): an older signed config a user replays later is refused (V28 rules: lower seq or an
/// equal seq with an older `issued_at` = stale, same seq with other settings = conflict).
pub const HELD_FILE: &str = "/var/lib/ob-companion/policy-held.json";

fn load_held(path: Option<&Path>) -> std::collections::BTreeMap<String, String> {
    path.and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

fn save_held(path: &Path, held: &std::collections::BTreeMap<String, String>) {
    use std::os::unix::fs::PermissionsExt;
    let Ok(text) = serde_json::to_string(held) else {
        return;
    };
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    let tmp = path.with_extension("tmp");
    let ok = std::fs::write(&tmp, text).is_ok()
        && std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600)).is_ok()
        && std::fs::rename(&tmp, path).is_ok();
    if !ok {
        let _ = std::fs::remove_file(&tmp);
    }
}

/// `local_origins` of the signed config documents users dropped in `dir`, re-verified HERE with the config's server keys.
/// Replay protection (audit L4): per scope only the NEWEST accepted document counts (highest seq, then `issued_at`), and a
/// document older than the one accepted before (`held_path`, root-owned) is refused.
pub fn origins_from_drop(
    dir: &Path,
    cfg: &Config,
    now_ms: u64,
    held_path: Option<&Path>,
) -> Vec<String> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let ring = cfg.server_ring();
    let mut held = load_held(held_path);
    // (scope, seq, issued_at, canon, origins)
    let mut accepted: Vec<(String, u64, u64, String, Vec<String>)> = vec![];
    let Ok(rd) = std::fs::read_dir(dir) else {
        return vec![];
    };
    for e in rd.flatten().take(64) {
        let name = e.file_name().to_string_lossy().to_string();
        let ours = name
            .strip_prefix("config-")
            .and_then(|r| r.strip_suffix(".json"))
            .is_some_and(|n| {
                !n.is_empty() && n.len() <= 10 && n.bytes().all(|b| b.is_ascii_digit())
            });
        if !ours {
            continue;
        }
        let Ok(m) = std::fs::symlink_metadata(e.path()) else {
            continue;
        };
        if !m.is_file() || m.len() > MAX_DROP_BYTES {
            continue; // symlinks, FIFOs, directories, oversize: ignored
        }
        // O_NOFOLLOW | O_NONBLOCK: a file swapped for a symlink / FIFO after the check cannot redirect or block the helper
        let Ok(f) = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(e.path())
        else {
            continue;
        };
        let mut text = String::new();
        if f.take(MAX_DROP_BYTES).read_to_string(&mut text).is_err() {
            continue;
        }
        let Ok(doc) = ob_core::cj::parse_strict(&text) else {
            continue;
        };
        let scope = doc["scope"].as_str().unwrap_or("").to_string();
        let device = scope.strip_prefix("device:");
        let held_for = held.get(&scope).and_then(|t| {
            serde_json::from_str::<Value>(t)
                .ok()
                .and_then(|h| h["seq"].as_u64())
                .map(|q| (q, t.clone()))
        });
        let Ok(canon) = ob_core::docs::accept_config(
            &doc,
            &ring,
            now_ms,
            device,
            held_for.as_ref().map(|(q, t)| (*q, t.as_str())),
        ) else {
            continue;
        };
        let origins: Vec<String> = doc["settings"]["local_origins"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        accepted.push((
            scope,
            doc["seq"].as_u64().unwrap_or(0),
            doc["issued_at"].as_u64().unwrap_or(0),
            canon,
            origins,
        ));
    }
    // newest first; only the first document of each scope counts
    accepted.sort_by_key(|a| std::cmp::Reverse((a.1, a.2)));
    let mut seen: Vec<String> = vec![];
    let mut out = vec![];
    let mut changed = false;
    for (scope, _, _, canon, origins) in accepted {
        if seen.contains(&scope) {
            continue;
        }
        seen.push(scope.clone());
        out.extend(origins);
        if held.get(&scope) != Some(&canon) {
            held.insert(scope, canon);
            changed = true;
        }
    }
    if let (true, Some(p)) = (changed, held_path) {
        save_held(p, &held);
    }
    clean_origins(out, cfg.http_allowed())
}

/// All origins the policy should name: the bootstrap origin first, then verified `local_origins`.
pub fn wanted_origins(root: &Path, cfg: &Config, now_ms: u64) -> Vec<String> {
    if cfg.is_placeholder() {
        return vec![];
    }
    let mut v: Vec<String> = origin_of(&cfg.base_url).into_iter().collect();
    v.extend(origins_from_drop(
        &rooted(root, DROP_DIR),
        cfg,
        now_ms,
        Some(&rooted(root, HELD_FILE)),
    ));
    clean_origins(v, cfg.http_allowed())
}

/// `ob-companion policy-sync [--remove] [--root DIR]`. Exit 0 always for package scripts (they must never fail an install).
pub fn run(
    args: &[String],
    config_path: &Path,
    prod: bool,
    builtin: &str,
) -> std::process::ExitCode {
    let root = args
        .iter()
        .position(|a| a == "--root")
        .and_then(|i| args.get(i + 1))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/"));
    if args.iter().any(|a| a == "--remove") {
        let r = remove_all(&root);
        println!("policy: removed {} file(s)", r.removed.len());
        return std::process::ExitCode::SUCCESS;
    }
    let cfg_file = if root == Path::new("/") {
        config_path.to_path_buf()
    } else {
        rooted(&root, "/etc/ob-companion/config.json")
    };
    let cfg = match Config::load_layered(&cfg_file, builtin, prod) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("policy: config: {e}");
            return std::process::ExitCode::SUCCESS;
        }
    };
    let now = ob_core::replay::now_ms();
    let origins = wanted_origins(&root, &cfg, now);
    let r = sync(&root, &origins);
    println!(
        "policy: {} origin(s), {} file(s) written, {} removed",
        origins.len(),
        r.written.len(),
        r.removed.len()
    );
    std::process::ExitCode::SUCCESS
}

/// User side: hand the verified signed config text to the root helper (best effort; no helper installed = nothing happens).
pub fn publish(canon: &str, uid: u32) -> bool {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let dir = Path::new(DROP_DIR);
    if !dir.is_dir() || canon.len() as u64 > MAX_DROP_BYTES {
        return false;
    }
    let tmp = dir.join(format!(".config-{uid}.tmp"));
    let dst = dir.join(format!("config-{uid}.json"));
    let _ = std::fs::remove_file(&tmp);
    let w = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(&tmp)
        .and_then(|mut f| f.write_all(canon.as_bytes()).and_then(|_| f.sync_all()))
        .and_then(|_| std::fs::rename(&tmp, &dst));
    if w.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    w.is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ob_core::crypto::b64;
    use serde_json::{json, Value};

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ob-policy-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn origins_are_cleaned_like_windows() {
        let c = |v: &[&str], http| clean_origins(v.iter().map(|s| s.to_string()), http);
        assert_eq!(
            c(
                &[
                    "https://openbudget.uz",
                    "https://openbudget.uz",
                    "https://www.openbudget.uz:8443"
                ],
                false
            ),
            ["https://openbudget.uz", "https://www.openbudget.uz:8443"]
        );
        for bad in [
            "http://openbudget.uz",
            "https://",
            "https://Evil.UZ",
            "https://a.uz/x",
            "https://a.uz?x",
            "https://a b.uz",
            "https://a.uz:",
            "https://a.uz:123456",
            "https://u@a.uz",
            "ftp://a.uz",
            "javascript:alert(1)",
            "https://a.uz\",\"https://evil.example",
            "",
        ] {
            assert!(c(&[bad], false).is_empty(), "{bad}");
        }
        assert_eq!(
            c(&["http://172.28.83.82:8090"], true),
            ["http://172.28.83.82:8090"],
            "LAN build only"
        );
        let many: Vec<String> = (0..30).map(|i| format!("https://s{i}.uz")).collect();
        assert_eq!(clean_origins(many, false).len(), 20, "at most 20");
        assert_eq!(
            origin_of("https://GW.openbudget.uz/api").as_deref(),
            Some("https://gw.openbudget.uz")
        );
        assert_eq!(origin_of("https://u:p@h/"), None);
    }

    #[test]
    fn json_has_the_three_windows_keys() {
        let o = vec![
            "https://openbudget.uz".to_string(),
            "https://www.openbudget.uz".to_string(),
        ];
        let v: Value = serde_json::from_str(&policy_json(&o)).unwrap();
        assert_eq!(v["LoopbackNetworkAllowedForUrls"], json!(o));
        assert_eq!(v["LocalNetworkAccessAllowedForUrls"], json!(o));
        assert_eq!(
            v["AutoLaunchProtocolsFromOrigins"],
            json!([{"allowed_origins": o, "protocol": "obvote"}])
        );
        assert_eq!(v.as_object().unwrap().len(), 3);
    }

    #[test]
    fn files_are_written_updated_and_removed_in_a_tmp_root() {
        let root = tmp("files");
        for m in [
            "/opt/google/chrome",
            "/usr/lib/chromium",
            "/opt/microsoft/msedge",
        ] {
            std::fs::create_dir_all(rooted(&root, m)).unwrap();
        }
        // a corporate file of another owner in the same directory stays untouched
        let foreign = rooted(&root, "/etc/opt/chrome/policies/managed/corp.json");
        std::fs::create_dir_all(foreign.parent().unwrap()).unwrap();
        std::fs::write(&foreign, "{\"HomepageLocation\":\"https://corp\"}").unwrap();

        let o = vec!["https://openbudget.uz".to_string()];
        let r = sync(&root, &o);
        assert_eq!(r.written.len(), 3, "chrome, edge, chromium: {r:?}");
        let chrome = rooted(&root, "/etc/opt/chrome/policies/managed/ob-companion.json");
        let edge = rooted(&root, "/etc/opt/edge/policies/managed/ob-companion.json");
        let chromium = rooted(&root, "/etc/chromium/policies/managed/ob-companion.json");
        for f in [&chrome, &edge, &chromium] {
            let v: Value = serde_json::from_str(&std::fs::read_to_string(f).unwrap()).unwrap();
            assert_eq!(v["LoopbackNetworkAllowedForUrls"], json!(o));
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(f).unwrap().permissions().mode() & 0o777,
                0o644
            );
        }
        assert!(
            !rooted(&root, "/etc/brave/policies/managed/ob-companion.json").exists(),
            "Brave not installed"
        );
        assert!(!rooted(
            &root,
            "/etc/chromium-browser/policies/managed/ob-companion.json"
        )
        .exists());
        // unchanged content: no rewrite
        assert!(sync(&root, &o).written.is_empty());
        // new origin: rewritten
        let o2 = vec![
            "https://openbudget.uz".to_string(),
            "https://www.openbudget.uz".to_string(),
        ];
        assert_eq!(sync(&root, &o2).written.len(), 3);
        // uninstall: ours removed, the corporate file stays
        let r = remove_all(&root);
        assert_eq!(r.removed.len(), 3);
        assert!(!chrome.exists() && !edge.exists() && !chromium.exists());
        assert!(foreign.exists(), "foreign policy files are never touched");
        // a browser that was uninstalled: our file goes away on the next sync
        sync(&root, &o);
        std::fs::remove_dir_all(rooted(&root, "/opt/microsoft/msedge")).unwrap();
        let r = sync(&root, &o);
        assert_eq!(r.removed.len(), 1);
        let _ = std::fs::remove_dir_all(root);
    }

    /// A signed config (server key from the root-owned config) names the origins; a forged / unsigned drop file adds none.
    #[test]
    fn only_signed_origins_from_the_drop_dir_count() {
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let root = tmp("drop");
        let kp = Ed25519KeyPair::from_seed_unchecked(&[7u8; 32]).unwrap();
        let cfg: Config = serde_json::from_value(json!({
            "base_url": "https://gw.openbudget.uz",
            "server_keys": [{"kid": "dk-srv-t", "public_raw": b64(kp.public_key().as_ref())}],
            "release_keys": [], "tls_pins": []
        }))
        .unwrap();
        let now = 1_800_000_000_000u64;
        let mut doc = json!({"typ": "dk-config-1", "kid": "dk-srv-t", "seq": 5, "scope": "global", "expires_at": now + 60_000,
            "issued_at": now - 1000, "settings": {"local_origins": ["https://openbudget.uz", "https://evil.example\",\"x", "http://insecure.uz"]}});
        let msg = ob_core::cj::message(ob_core::docs::L_CONFIG, &doc).unwrap();
        doc["sig"] = json!(b64(kp.sign(&msg).as_ref()));
        let drop = rooted(&root, DROP_DIR);
        std::fs::create_dir_all(&drop).unwrap();
        std::fs::write(
            drop.join("config-1000.json"),
            ob_core::cj::canon(&doc).unwrap(),
        )
        .unwrap();
        // forged: another origin, same signature
        let mut forged = doc.clone();
        forged["settings"]["local_origins"] = json!(["https://attacker.uz"]);
        std::fs::write(
            drop.join("config-1001.json"),
            ob_core::cj::canon(&forged).unwrap(),
        )
        .unwrap();
        // unsigned, garbage, symlink, wrong name
        let mut unsigned = doc.clone();
        unsigned.as_object_mut().unwrap().remove("sig");
        std::fs::write(
            drop.join("config-1002.json"),
            ob_core::cj::canon(&unsigned).unwrap(),
        )
        .unwrap();
        std::fs::write(drop.join("config-1003.json"), "not json").unwrap();
        std::os::unix::fs::symlink(drop.join("config-1000.json"), drop.join("config-1004.json"))
            .unwrap();
        std::fs::write(drop.join("evil.json"), ob_core::cj::canon(&forged).unwrap()).unwrap();

        let got = origins_from_drop(&drop, &cfg, now, None);
        assert_eq!(
            got,
            ["https://openbudget.uz"],
            "only the signed, well-formed https origin"
        );
        let want = wanted_origins(&root, &cfg, now);
        assert_eq!(
            want,
            ["https://gw.openbudget.uz", "https://openbudget.uz"],
            "bootstrap origin + signed local_origins"
        );
        // expired config: ignored, only the bootstrap origin remains
        assert_eq!(
            wanted_origins(&root, &cfg, now + 120_000),
            ["https://gw.openbudget.uz"]
        );
        // placeholder config (not configured): no policy at all
        let mut ph = cfg.clone();
        ph.base_url = "https://gw.example.invalid".into();
        assert!(wanted_origins(&root, &ph, now).is_empty());
        let _ = std::fs::remove_dir_all(root);
    }

    /// Audit L4: an older (still unexpired) signed config replayed by a user is refused; only the newest per scope counts.
    #[test]
    fn replayed_older_signed_config_is_refused() {
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let root = tmp("replay");
        let kp = Ed25519KeyPair::from_seed_unchecked(&[9u8; 32]).unwrap();
        let cfg: Config = serde_json::from_value(json!({
            "base_url": "https://gw.openbudget.uz",
            "server_keys": [{"kid": "dk-srv-t", "public_raw": b64(kp.public_key().as_ref())}],
            "release_keys": [], "tls_pins": []
        }))
        .unwrap();
        let now = 1_800_000_000_000u64;
        let sign = |seq: u64, issued: u64, origin: &str| -> String {
            let mut doc = json!({"typ": "dk-config-1", "kid": "dk-srv-t", "seq": seq, "scope": "global",
                "expires_at": now + 600_000, "issued_at": issued, "settings": {"local_origins": [origin]}});
            let msg = ob_core::cj::message(ob_core::docs::L_CONFIG, &doc).unwrap();
            doc["sig"] = json!(b64(kp.sign(&msg).as_ref()));
            ob_core::cj::canon(&doc).unwrap()
        };
        let drop = rooted(&root, DROP_DIR);
        std::fs::create_dir_all(&drop).unwrap();
        let held = rooted(&root, HELD_FILE);
        let old = sign(4, now - 5000, "https://old.uz");
        let new = sign(5, now - 1000, "https://new.uz");
        // both dropped at once: only the newest one's origins count
        std::fs::write(drop.join("config-1000.json"), &old).unwrap();
        std::fs::write(drop.join("config-1001.json"), &new).unwrap();
        assert_eq!(
            origins_from_drop(&drop, &cfg, now, Some(&held)),
            ["https://new.uz"]
        );
        // the newest is gone, the old one is replayed later: refused (held = seq 5)
        std::fs::remove_file(drop.join("config-1001.json")).unwrap();
        assert!(origins_from_drop(&drop, &cfg, now + 10, Some(&held)).is_empty());
        // equal seq, same settings, newer issued_at (server re-sign): accepted
        let resign = sign(5, now - 500, "https://new.uz");
        std::fs::write(drop.join("config-1001.json"), &resign).unwrap();
        assert_eq!(
            origins_from_drop(&drop, &cfg, now + 20, Some(&held)),
            ["https://new.uz"]
        );
        // equal seq, other settings: conflict, refused
        let other = sign(5, now + 100, "https://other.uz");
        std::fs::write(drop.join("config-1001.json"), &other).unwrap();
        std::fs::remove_file(drop.join("config-1000.json")).unwrap();
        assert!(origins_from_drop(&drop, &cfg, now + 30, Some(&held)).is_empty());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn run_cli_in_a_root() {
        let root = tmp("cli");
        std::fs::create_dir_all(rooted(&root, "/etc/ob-companion")).unwrap();
        std::fs::create_dir_all(rooted(&root, "/opt/google/chrome")).unwrap();
        std::fs::write(
            rooted(&root, "/etc/ob-companion/config.json"),
            r#"{"base_url":"https://gw.openbudget.uz","server_keys":[],"release_keys":[],"tls_pins":[]}"#,
        )
        .unwrap();
        let args = vec!["--root".to_string(), root.display().to_string()];
        let builtin = r#"{"base_url":"https://gw.openbudget.uz","server_keys":[],"release_keys":[],"tls_pins":[]}"#;
        let _ = run(
            &args,
            Path::new("/etc/ob-companion/config.json"),
            true,
            builtin,
        );
        let f = rooted(&root, "/etc/opt/chrome/policies/managed/ob-companion.json");
        let v: Value = serde_json::from_str(&std::fs::read_to_string(&f).unwrap()).unwrap();
        assert_eq!(
            v["LoopbackNetworkAllowedForUrls"],
            json!(["https://gw.openbudget.uz"])
        );
        let _ = run(
            &[
                "--remove".into(),
                "--root".into(),
                root.display().to_string(),
            ],
            Path::new("/x"),
            true,
            "{}",
        );
        assert!(!f.exists());
        let _ = std::fs::remove_dir_all(root);
    }
}
