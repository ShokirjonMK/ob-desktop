//! Automatic update, ROOT side (1.0.10): `ob-companion update-apply`, started by `ob-companion-update.service` when
//! `ob-companion-update.path` sees the drop box `/run/ob-companion/update-in` change.
//!
//! The helper does NOT trust the user. The user app drops `<id>.pkg` (the package) and `<id>.json` (`{id, manifest, rel_kc,
//! krl?}`) there (sticky 1733, like the browser-policy drop box). The helper re-does every check that does not need the
//! server's per-device answer, with the keys COMPILED INTO THIS BINARY (the previous version is the trust anchor):
//!
//! 1. the manifest chain `ROOT -> kcert(rel) -> dk-release-2` (offline `rel` key, CRYPTO-v2 12.1), its window, platform, arch
//!    and channel (`E-UP-1`); a `rel` key on the KRL is refused (`E-UP-1`, 1.0.11 review M2: see below);
//! 2. version > the installed one (`E-UP-5`; `allow_downgrade` is refused: dpkg / rpm would need force flags);
//! 3. SHA-256 and size of the package bytes, taken from memory and written to a root-only file afterwards (`E-UP-2`);
//! 4. the package's OpenPGP signature (deb `_gpgobv` member, rpm `RSAHEADER`) by a key in the build AND in the manifest
//!    `signers[]` (`E-UP-3` / `E-UP-4`);
//! 5. (1.0.11, review L1 / M3) the package's own name and version: the name of THIS build's package (`ob-companion`, the LAN
//!    build `ob-companion-lan`) and the manifest's version (`upd_pkg_mismatch`); its dependencies are already installed
//!    (deb: `Depends` / `Pre-Depends` against the dpkg database, rpm: `rpm -U --test`), else `upd_deps` and nothing is run;
//! 6. a package manager that matches the package (`dpkg -i` for a deb, `rpm -U` for an rpm), run with a clean environment.
//!
//! KRL (1.0.11, review M2): the user app adds the newest ROOT-signed KRL it verified (`krl`). The helper verifies it again
//! (ROOT signature, channel, `seq` not below the held one) and keeps the highest-`seq` one in the root-only
//! `/var/lib/ob-companion/krl.json`; the held list survives a job without a KRL (dropping the field cannot unrevoke a key).
//!
//! Drop box (1.0.11, review M2): only `<id>.json`, `<id>.pkg` and `.<id>.tmp` (id = 32 hex) regular files are allowed, anything
//! else is removed at once (the helper only unlinks names inside the root-owned directory; nothing is followed). Per user
//! (file owner) the newest complete job is kept, older ones and stale parts go; per user and in total the bytes are capped.
//! The job of a user with an ACTIVE LOCAL graphical session goes first (logind's session files), then the oldest.
//!
//! The result (`ok` / `failed` / `rejected` + a short code) goes to `/run/ob-companion/update-status/<id>.json` (per job,
//! 1.0.11) and to the 1.0.10 file `/run/ob-companion/update-status.json` (world readable: no secrets); the user app reads it
//! and tells the server (`update/report`).
use ob_core::config::Config;
use ob_core::update::{check_doc, check_krl, package_kind, package_signer, safe_file_name};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

pub const DROP_DIR: &str = "/run/ob-companion/update-in";
/// 1.0.10 status file (one for all jobs); 1.0.11 still writes it (an older app waiting on it, diagnostics)
pub const STATUS_FILE: &str = "/run/ob-companion/update-status.json";
/// 1.0.11: one status file per job (`<id>.json`), so the jobs of two users never overwrite each other's result
pub const STATUS_DIR: &str = "/run/ob-companion/update-status";
pub const WORK_DIR: &str = "/var/lib/ob-companion/update";
/// the highest-seq ROOT-signed KRL the helper ever verified (root-only, 0600)
pub const KRL_FILE: &str = "/var/lib/ob-companion/krl.json";
/// A package above this size is refused before anything is read (the manifest `size` must fit too).
pub const MAX_PKG: u64 = 96 * 1024 * 1024;
const MAX_META: u64 = 256 * 1024;
const INSTALL_TIMEOUT: Duration = Duration::from_secs(600);
/// one user's files in the drop box: one job (package + meta + its temporary file)
const UID_MAX_BYTES: u64 = MAX_PKG + 2 * MAX_META;
/// all users together
const TOTAL_MAX_BYTES: u64 = 3 * UID_MAX_BYTES;
const MAX_ENTRIES: usize = 64;
/// a package / temporary file without its meta older than this is an abandoned upload
const STALE_PART_S: i64 = 600;
/// per-job status files kept (newest), and for at most this long
const STATUS_KEEP: usize = 64;
const STATUS_TTL_S: u64 = 86_400;

/// The package name of THIS build (review L1): the LAN / dev package is a different package (`Conflicts` / `Replaces`).
pub const PKG_NAME: &str = if cfg!(feature = "lan") {
    "ob-companion-lan"
} else {
    "ob-companion"
};

// ------------------------------------------------------------------------------------------------ user side

/// Hand a verified package to the root helper. `id` = 32 hex chars; `krl` = the held, verified KRL document (if any).
/// Returns the code of the failure.
pub fn drop_job(
    drop_dir: &Path,
    id: &str,
    pkg: &Path,
    manifest: &Value,
    rel_kc: &Value,
    krl: Option<&Value>,
) -> Result<(), &'static str> {
    if !drop_dir.is_dir() {
        return Err("upd_helper");
    }
    let pkg_dst = drop_dir.join(format!("{id}.pkg"));
    let mut src = std::fs::File::open(pkg).map_err(|_| "upd_drop")?;
    let mut dst = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(&pkg_dst)
        .map_err(|_| "upd_drop")?;
    std::io::copy(&mut src, &mut dst).map_err(|_| {
        let _ = std::fs::remove_file(&pkg_dst);
        "upd_drop"
    })?;
    dst.sync_all().map_err(|_| "upd_drop")?;
    // the meta file last, atomically: the helper only looks at `*.json`
    let mut meta = json!({"id": id, "manifest": manifest, "rel_kc": rel_kc});
    if let Some(k) = krl {
        meta["krl"] = k.clone();
    }
    let meta = meta.to_string();
    let tmp = drop_dir.join(format!(".{id}.tmp"));
    let fin = drop_dir.join(format!("{id}.json"));
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(&tmp)
        .and_then(|mut f| f.write_all(meta.as_bytes()).and_then(|_| f.sync_all()))
        .and_then(|_| std::fs::rename(&tmp, &fin))
        .map_err(|_| {
            let _ = std::fs::remove_file(&tmp);
            let _ = std::fs::remove_file(&pkg_dst);
            "upd_drop"
        })
}

fn status_of(path: &Path, id: &str) -> Option<(String, String)> {
    let t = std::fs::read_to_string(path).ok()?;
    let v: Value = serde_json::from_str(&t).ok()?;
    (v["id"].as_str() == Some(id)).then(|| {
        (
            v["result"].as_str().unwrap_or("").to_string(),
            v["code"].as_str().unwrap_or("").chars().take(40).collect(),
        )
    })
}

/// The helper's result for `id`: `(result, code)`; the per-job file first, then the 1.0.10 single file (a 1.0.10 helper
/// installed the version that runs now).
pub fn read_status(id: &str) -> Option<(String, String)> {
    read_status_at(Path::new(STATUS_DIR), Path::new(STATUS_FILE), id)
}

pub fn read_status_at(dir: &Path, legacy: &Path, id: &str) -> Option<(String, String)> {
    if !valid_id(id) {
        return None;
    }
    status_of(&dir.join(format!("{id}.json")), id).or_else(|| status_of(legacy, id))
}

fn valid_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

// ------------------------------------------------------------------------------------------------ root side

/// Where the helper works (tests use a temporary root).
pub struct Places {
    pub drop: PathBuf,
    pub work: PathBuf,
    pub status: PathBuf,
    pub status_dir: PathBuf,
    pub krl: PathBuf,
}

fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let tmp = path.with_file_name(format!(".{name}.tmp"));
    let _ = std::fs::remove_file(&tmp);
    let w = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(mode)
        .open(&tmp)
        .and_then(|mut f| {
            f.write_all(bytes)?;
            f.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(mode))?;
            f.sync_all()
        })
        .and_then(|_| std::fs::rename(&tmp, path));
    if w.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    w.is_ok()
}

fn write_status(pl: &Places, id: &str, version: &str, result: &str, code: &str) {
    let doc = json!({"id": id, "version": version, "result": result, "code": code, "at": ob_core::replay::now_ms()})
        .to_string();
    write_atomic(&pl.status, doc.as_bytes(), 0o644);
    if std::fs::symlink_metadata(&pl.status_dir).is_err() {
        let _ = std::fs::DirBuilder::new()
            .mode(0o755)
            .create(&pl.status_dir);
    }
    if std::fs::symlink_metadata(&pl.status_dir).is_ok_and(|m| m.is_dir()) {
        write_atomic(
            &pl.status_dir.join(format!("{id}.json")),
            doc.as_bytes(),
            0o644,
        );
    }
}

/// Old per-job status files go (older than a day, or beyond the newest [`STATUS_KEEP`]).
fn prune_status(dir: &Path) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let now = std::time::SystemTime::now();
    let mut files: Vec<(std::time::SystemTime, PathBuf)> = rd
        .filter_map(Result::ok)
        .filter_map(|e| {
            let m = e.metadata().ok()?;
            Some((m.modified().ok()?, e.path()))
        })
        .collect();
    files.sort_by_key(|f| std::cmp::Reverse(f.0));
    for (i, (t, p)) in files.iter().enumerate() {
        let old = now
            .duration_since(*t)
            .is_ok_and(|d| d.as_secs() > STATUS_TTL_S);
        if i >= STATUS_KEEP || old {
            let _ = std::fs::remove_file(p);
        }
    }
}

// ---- KRL held by root

/// The KRL to use: the held one (if it still verifies) or the offered one when it verifies and its `seq` is HIGHER. Returns
/// `(krl, offered_was_taken)`. An offered list that does not verify or is older is ignored (the held one stays).
pub fn krl_merge(
    held: Option<&Value>,
    offered: Option<&Value>,
    cfg: &Config,
) -> (Option<Value>, bool) {
    let (ch, roots) = (cfg.update.key_channel(), cfg.update.root_keys());
    let held = held.filter(|k| check_krl(k, ch, &roots, 0) == "ok");
    let held_seq = held.and_then(|k| k["seq"].as_i64());
    let newer = offered.filter(|k| {
        check_krl(k, ch, &roots, held_seq.unwrap_or(0)) == "ok"
            && k["seq"]
                .as_i64()
                .is_some_and(|s| held_seq.is_none_or(|h| s > h))
    });
    match newer {
        Some(k) => (Some(k.clone()), true),
        None => (held.cloned(), false),
    }
}

/// The revoked key ids of a (verified) KRL.
pub fn krl_revoked(krl: Option<&Value>) -> Vec<String> {
    krl.and_then(|k| k["revoked"].as_array())
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .take(1024)
                .collect()
        })
        .unwrap_or_default()
}

/// Everything the helper knows about a job before it installs: the verified package kind + file name.
pub struct Verified {
    pub kind: &'static str,
    pub file: String,
    pub version: String,
}

/// The pure part of the helper (unit tests drive it): see the module doc, steps 1-4. `revoked` = the held KRL's key ids.
pub fn verify_job(
    meta: &Value,
    pkg: &[u8],
    cfg: &Config,
    now_ms: i64,
    installed: &str,
    arch: &str,
    revoked: &[String],
) -> Result<Verified, &'static str> {
    let (m, kc) = (&meta["manifest"], &meta["rel_kc"]);
    let roots = cfg.update.root_keys();
    let channel = cfg.update.key_channel();
    if check_doc(
        m,
        "release",
        Some(kc),
        channel,
        &roots,
        now_ms,
        &["rel"],
        revoked,
    ) != "ok"
    {
        return Err("E-UP-1");
    }
    let file = m["file"].as_str();
    let ok_doc = m["typ"] == "dk-release-2"
        && m["platform"] == "linux"
        && m["arch"] == arch
        && m["channel"] == cfg.channel.as_str()
        && m["nb"].as_i64().is_some_and(|nb| now_ms >= nb)
        && m["na"].as_i64().is_some_and(|na| now_ms <= na)
        && safe_file_name(file, &[".deb", ".rpm"]);
    if !ok_doc {
        return Err("E-UP-1");
    }
    let version = m["version"].as_str().unwrap_or("");
    match ob_core::version::cmp(version, installed) {
        Ok(std::cmp::Ordering::Greater) => {}
        Ok(_) => return Err("E-UP-5"),
        Err(_) => return Err("E-UP-1"),
    }
    if m["allow_downgrade"] == true {
        return Err("E-UP-5");
    }
    let sha = ob_core::crypto::sha256_hex(pkg);
    if m["sha256"].as_str() != Some(sha.as_str()) || m["size"].as_u64() != Some(pkg.len() as u64) {
        return Err("E-UP-2");
    }
    let signer = package_signer(pkg, &cfg.update.keys()).map_err(|_| "E-UP-3")?;
    let in_manifest = m["signers"]
        .as_array()
        .is_some_and(|a| a.iter().any(|s| s.as_str() == Some(signer.as_str())));
    if !in_manifest || !cfg.update.signers.contains(&signer) {
        return Err("E-UP-4");
    }
    let kind = package_kind(pkg).ok_or("E-UP-3")?;
    // the file name's extension must say the same as the bytes
    if !file.is_some_and(|f| f.ends_with(&format!(".{kind}"))) {
        return Err("E-UP-1");
    }
    Ok(Verified {
        kind,
        file: file.unwrap_or("").to_string(),
        version: version.to_string(),
    })
}

// ---- drop box housekeeping (review M2)

/// One directory entry of the drop box, as `lstat` sees it (nothing is followed).
#[derive(Debug, Clone)]
pub struct Entry {
    pub name: String,
    pub uid: u32,
    pub size: u64,
    /// seconds
    pub mtime: i64,
    pub regular: bool,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Plan {
    /// names to unlink
    pub remove: Vec<String>,
    /// the one job to process now
    pub job: Option<String>,
    /// other complete jobs still waiting (a later run takes them)
    pub waiting: usize,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Part {
    Meta,
    Pkg,
    Tmp,
}

fn part_of(name: &str) -> Option<(&str, Part)> {
    let (id, part) = if let Some(i) = name.strip_suffix(".json") {
        (i, Part::Meta)
    } else if let Some(i) = name.strip_suffix(".pkg") {
        (i, Part::Pkg)
    } else {
        (name.strip_prefix('.')?.strip_suffix(".tmp")?, Part::Tmp)
    };
    valid_id(id).then_some((id, part))
}

/// What to delete and which job to take (pure: unit tests drive it). `preferred` = uids with an active local graphical
/// session, best first; `now` in seconds.
pub fn plan(entries: &[Entry], preferred: &[u32], now: i64) -> Plan {
    let mut out = Plan::default();
    let mut ids: BTreeMap<&str, Vec<(Part, &Entry)>> = BTreeMap::new();
    for e in entries {
        let max = |p: Part| if p == Part::Pkg { MAX_PKG } else { MAX_META };
        match part_of(&e.name) {
            Some((id, p)) if e.regular && e.size <= max(p) => {
                ids.entry(id).or_default().push((p, e))
            }
            _ => out.remove.push(e.name.clone()),
        }
    }
    struct Job<'a> {
        id: &'a str,
        uid: u32,
        mtime: i64,
        bytes: u64,
        names: Vec<String>,
    }
    let mut jobs: Vec<Job> = vec![];
    // in-progress parts per uid: (mtime, bytes, name)
    let mut parts: HashMap<u32, Vec<(i64, u64, String)>> = HashMap::new();
    for (id, ps) in &ids {
        let meta = ps.iter().find(|(p, _)| *p == Part::Meta).map(|x| x.1);
        let names: Vec<String> = ps.iter().map(|(_, e)| e.name.clone()).collect();
        match meta {
            // a complete job: every part must belong to the meta's owner (nobody can plant a package for another user)
            Some(m) if ps.iter().all(|(_, e)| e.uid == m.uid) => jobs.push(Job {
                id,
                uid: m.uid,
                mtime: m.mtime,
                bytes: ps.iter().map(|(_, e)| e.size).sum(),
                names,
            }),
            Some(_) => out.remove.extend(names),
            None => {
                for (_, e) in ps {
                    if now - e.mtime > STALE_PART_S {
                        out.remove.push(e.name.clone());
                    } else {
                        parts
                            .entry(e.uid)
                            .or_default()
                            .push((e.mtime, e.size, e.name.clone()));
                    }
                }
            }
        }
    }
    // per user: the newest complete job only
    jobs.sort_by(|a, b| b.mtime.cmp(&a.mtime).then(b.id.cmp(a.id)));
    let mut kept: Vec<Job> = vec![];
    for j in jobs {
        if kept.iter().any(|k| k.uid == j.uid) {
            out.remove.extend(j.names);
        } else {
            kept.push(j);
        }
    }
    // per user: the job plus the newest in-progress parts within the byte cap
    let mut used: HashMap<u32, u64> = kept.iter().map(|j| (j.uid, j.bytes)).collect();
    let mut uids: Vec<u32> = parts.keys().copied().collect();
    uids.sort_unstable();
    let mut live_parts: Vec<(u32, i64, u64, String)> = vec![];
    for uid in uids {
        let mut ps = parts.remove(&uid).unwrap_or_default();
        ps.sort_by_key(|p| std::cmp::Reverse(p.0));
        for (mt, sz, name) in ps {
            let u = used.entry(uid).or_insert(0);
            if *u + sz > UID_MAX_BYTES {
                out.remove.push(name);
            } else {
                *u += sz;
                live_parts.push((uid, mt, sz, name));
            }
        }
    }
    // in total: users without an active session give way first, then the oldest
    let rank = |uid: u32| {
        preferred
            .iter()
            .position(|p| *p == uid)
            .unwrap_or(usize::MAX)
    };
    let mut order: Vec<(usize, i64, u32)> = used
        .keys()
        .map(|uid| {
            let newest = kept
                .iter()
                .filter(|j| j.uid == *uid)
                .map(|j| j.mtime)
                .chain(live_parts.iter().filter(|p| p.0 == *uid).map(|p| p.1))
                .max()
                .unwrap_or(0);
            (rank(*uid), -newest, *uid)
        })
        .collect();
    order.sort_unstable();
    let (mut total, mut count) = (0u64, 0usize);
    let mut dropped: Vec<u32> = vec![];
    for (_, _, uid) in &order {
        let n = kept
            .iter()
            .filter(|j| j.uid == *uid)
            .map(|j| j.names.len())
            .sum::<usize>()
            + live_parts.iter().filter(|p| p.0 == *uid).count();
        let b = used.get(uid).copied().unwrap_or(0);
        if total + b > TOTAL_MAX_BYTES || count + n > MAX_ENTRIES {
            dropped.push(*uid);
        } else {
            total += b;
            count += n;
        }
    }
    for uid in &dropped {
        for j in kept.iter().filter(|j| j.uid == *uid) {
            out.remove.extend(j.names.iter().cloned());
        }
        for p in live_parts.iter().filter(|p| p.0 == *uid) {
            out.remove.push(p.3.clone());
        }
    }
    kept.retain(|j| !dropped.contains(&j.uid));
    // the job: an active local session's user first, then the oldest
    kept.sort_by(|a, b| {
        rank(a.uid)
            .cmp(&rank(b.uid))
            .then(a.mtime.cmp(&b.mtime))
            .then(a.id.cmp(b.id))
    });
    out.job = kept.first().map(|j| j.id.to_string());
    out.waiting = kept.len().saturating_sub(1);
    out.remove.sort();
    out.remove.dedup();
    out
}

/// uids of active, local, graphical sessions (logind's `/run/systemd/sessions/*`); seat sessions first.
pub fn active_session_uids(sessions_dir: &Path) -> Vec<u32> {
    let mut found: Vec<(bool, u32)> = vec![];
    let Ok(rd) = std::fs::read_dir(sessions_dir) else {
        return vec![];
    };
    for e in rd.filter_map(Result::ok) {
        if e.file_name().to_string_lossy().contains('.') {
            continue; // `<id>.ref` and friends
        }
        let Some(t) = read_limited(&e.path(), 64 * 1024) else {
            continue;
        };
        let kv: HashMap<&str, &str> = std::str::from_utf8(&t)
            .unwrap_or("")
            .lines()
            .filter_map(|l| l.split_once('='))
            .collect();
        let graphical = matches!(kv.get("TYPE").copied(), Some("x11" | "wayland" | "mir"));
        let active =
            kv.get("ACTIVE").copied() == Some("1") || kv.get("STATE").copied() == Some("active");
        let remote = kv.get("REMOTE").copied() == Some("1");
        if let (true, true, false, Some(uid)) = (
            graphical,
            active,
            remote,
            kv.get("UID").and_then(|u| u.parse::<u32>().ok()),
        ) {
            found.push((!kv.contains_key("SEAT"), uid));
        }
    }
    found.sort_unstable();
    let mut out: Vec<u32> = vec![];
    for (_, u) in found {
        if !out.contains(&u) {
            out.push(u);
        }
    }
    out
}

fn scan(dir: &Path) -> Vec<Entry> {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return vec![];
    };
    rd.filter_map(Result::ok)
        .take(4096)
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            // lstat: a symlink is an entry of its own (removed), never followed
            let m = std::fs::symlink_metadata(e.path()).ok()?;
            Some(Entry {
                name,
                uid: m.uid(),
                size: m.len(),
                mtime: m.mtime(),
                regular: m.file_type().is_file(),
            })
        })
        .collect()
}

// ---- package identity and dependencies (review L1 / M3)

fn have(bin: &str) -> Option<PathBuf> {
    ["/usr/bin", "/usr/sbin", "/bin", "/sbin"]
        .iter()
        .map(|d| Path::new(d).join(bin))
        .find(|p| p.is_file())
}

fn clean(cmd: &mut Command) -> &mut Command {
    cmd.env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .env("DEBIAN_FRONTEND", "noninteractive")
        .stdin(Stdio::null())
}

/// Output of a short query (dpkg-deb, dpkg-query, rpm -q); None when it failed.
fn query(bin: &Path, args: &[&std::ffi::OsStr]) -> Option<String> {
    let out = clean(&mut Command::new(bin))
        .args(args)
        .stderr(Stdio::null())
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// RFC 822 style control fields (continuation lines joined with a space).
pub fn parse_control(text: &str) -> HashMap<String, String> {
    let mut out: HashMap<String, String> = HashMap::new();
    let mut last: Option<String> = None;
    for line in text.lines() {
        if line.starts_with([' ', '\t']) {
            if let Some(v) = last.as_ref().and_then(|k| out.get_mut(k)) {
                v.push(' ');
                v.push_str(line.trim());
            }
        } else if let Some((k, v)) = line.split_once(':') {
            let k = k.trim().to_string();
            out.insert(k.clone(), v.trim().to_string());
            last = Some(k);
        }
    }
    out
}

/// The upstream part of a Debian version (`[epoch:]upstream[-revision]`).
pub fn deb_upstream(v: &str) -> &str {
    let v = v.split_once(':').map_or(v, |x| x.1);
    v.rsplit_once('-').map_or(v, |x| x.0)
}

fn verrevcmp(a: &[u8], b: &[u8]) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    fn order(c: Option<&u8>) -> i32 {
        match c {
            None => 0,
            Some(c) if c.is_ascii_digit() => 0,
            Some(c) if c.is_ascii_alphabetic() => *c as i32,
            Some(b'~') => -1,
            Some(c) => *c as i32 + 256,
        }
    }
    let (mut i, mut j) = (0usize, 0usize);
    while i < a.len() || j < b.len() {
        while (i < a.len() && !a[i].is_ascii_digit()) || (j < b.len() && !b[j].is_ascii_digit()) {
            let (ac, bc) = (order(a.get(i)), order(b.get(j)));
            if ac != bc {
                return ac.cmp(&bc);
            }
            i += 1;
            j += 1;
        }
        while a.get(i) == Some(&b'0') {
            i += 1;
        }
        while b.get(j) == Some(&b'0') {
            j += 1;
        }
        let mut first = Ordering::Equal;
        while i < a.len() && a[i].is_ascii_digit() && j < b.len() && b[j].is_ascii_digit() {
            if first == Ordering::Equal {
                first = a[i].cmp(&b[j]);
            }
            i += 1;
            j += 1;
        }
        if i < a.len() && a[i].is_ascii_digit() {
            return Ordering::Greater;
        }
        if j < b.len() && b[j].is_ascii_digit() {
            return Ordering::Less;
        }
        if first != Ordering::Equal {
            return first;
        }
    }
    Ordering::Equal
}

/// dpkg's version order (`dpkg --compare-versions`).
pub fn deb_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    fn split(v: &str) -> (u64, &str, &str) {
        let (epoch, rest) = match v.split_once(':') {
            Some((e, r)) => (e.parse().unwrap_or(0), r),
            None => (0, v),
        };
        match rest.rsplit_once('-') {
            Some((u, r)) => (epoch, u, r),
            None => (epoch, rest, ""),
        }
    }
    let (ea, ua, ra) = split(a.trim());
    let (eb, ub, rb) = split(b.trim());
    ea.cmp(&eb)
        .then_with(|| verrevcmp(ua.as_bytes(), ub.as_bytes()))
        .then_with(|| verrevcmp(ra.as_bytes(), rb.as_bytes()))
}

/// Installed packages (`dpkg-query -W -f '${Package}\t${db:Status-Abbrev}\t${Version}\t${Provides}\n'`): real packages with
/// their versions, virtual ones with the versions they are provided at (None = unversioned provide).
#[derive(Default, Debug)]
pub struct Installed {
    real: HashMap<String, Vec<String>>,
    virt: HashMap<String, Vec<Option<String>>>,
}

pub fn parse_installed(text: &str) -> Installed {
    let mut out = Installed::default();
    for line in text.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        if f.len() < 3 || f[1].as_bytes().get(1) != Some(&b'i') {
            continue; // only installed (configured) packages satisfy a dependency
        }
        let name = f[0].split(':').next().unwrap_or("").to_string();
        out.real.entry(name).or_default().push(f[2].to_string());
        for p in f.get(3).copied().unwrap_or("").split(',') {
            let (pn, rel) = parse_atom(p);
            if pn.is_empty() {
                continue;
            }
            let v = rel.and_then(|(op, v)| (op == "=").then(|| v.to_string()));
            out.virt.entry(pn.to_string()).or_default().push(v);
        }
    }
    out
}

/// `name[:arch] [(op version)] [[arch list]] [<profiles>]` -> (name, relation)
fn parse_atom(s: &str) -> (&str, Option<(&str, &str)>) {
    let s = s.split(['[', '<']).next().unwrap_or("").trim();
    let (name, rel) = match s.split_once('(') {
        Some((n, r)) => (n.trim(), Some(r.trim_end_matches(')').trim())),
        None => (s, None),
    };
    let name = name.split(':').next().unwrap_or("").trim();
    let rel = rel.and_then(|r| {
        let op_len = r.find(|c: char| !"<>=".contains(c)).unwrap_or(r.len());
        let (op, v) = r.split_at(op_len);
        let op = match op {
            "<" => "<=",
            ">" => ">=",
            o => o,
        };
        (!op.is_empty()).then_some((op, v.trim()))
    });
    (name, rel)
}

fn rel_ok(have: &str, op: &str, want: &str) -> bool {
    use std::cmp::Ordering::*;
    let c = deb_cmp(have, want);
    match op {
        "<<" => c == Less,
        "<=" => c != Greater,
        "=" => c == Equal,
        ">=" => c != Less,
        ">>" => c == Greater,
        _ => false,
    }
}

/// The clauses of a `Depends` / `Pre-Depends` value that nothing installed satisfies.
pub fn unmet_deps(field: &str, inst: &Installed) -> Vec<String> {
    field
        .split(',')
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .filter(|clause| {
            !clause.split('|').any(|alt| {
                let (name, rel) = parse_atom(alt);
                let real = inst.real.get(name).is_some_and(|vs| {
                    vs.iter()
                        .any(|v| rel.is_none_or(|(op, want)| rel_ok(v, op, want)))
                });
                let virt = inst.virt.get(name).is_some_and(|vs| {
                    vs.iter().any(|v| match (rel, v) {
                        (None, _) => true,
                        (Some((op, want)), Some(v)) => rel_ok(v, op, want),
                        (Some(_), None) => false,
                    })
                });
                real || virt
            })
        })
        .map(String::from)
        .collect()
}

/// Name and (upstream) version of the package must be this build's package at the manifest's version.
pub fn check_identity(name: &str, upstream: &str, want_version: &str) -> Result<(), &'static str> {
    if name.trim() != PKG_NAME || upstream.trim() != want_version {
        return Err("upd_pkg_mismatch");
    }
    Ok(())
}

/// Steps 5 of the module doc, on the root-only copy: `Err((result, code))`.
fn precheck(kind: &str, path: &Path, version: &str) -> Result<(), (&'static str, String)> {
    let os = |s: &str| std::ffi::OsString::from(s);
    match kind {
        "deb" => {
            let dpkg_deb = have("dpkg-deb").ok_or(("failed", "upd_no_dpkg".to_string()))?;
            let ctl = query(&dpkg_deb, &[&os("-f"), path.as_os_str()])
                .ok_or(("rejected", "upd_pkg_read".to_string()))?;
            let f = parse_control(&ctl);
            let get = |k: &str| f.get(k).map(String::as_str).unwrap_or("");
            check_identity(get("Package"), deb_upstream(get("Version")), version)
                .map_err(|c| ("rejected", c.to_string()))?;
            let dq = have("dpkg-query").ok_or(("failed", "upd_no_dpkg".to_string()))?;
            let inst = query(
                &dq,
                &[
                    &os("-W"),
                    &os("-f=${Package}\t${db:Status-Abbrev}\t${Version}\t${Provides}\n"),
                ],
            )
            .ok_or(("failed", "upd_deps".to_string()))?;
            let inst = parse_installed(&inst);
            let mut unmet = unmet_deps(get("Pre-Depends"), &inst);
            unmet.extend(unmet_deps(get("Depends"), &inst));
            if !unmet.is_empty() {
                println!("update: unmet dependencies: {}", unmet.join(", "));
                return Err(("failed", "upd_deps".into()));
            }
            Ok(())
        }
        "rpm" => {
            let rpm = have("rpm").ok_or(("failed", "upd_no_rpm".to_string()))?;
            let q = query(
                &rpm,
                &[
                    &os("-qp"),
                    &os("--nosignature"),
                    &os("--queryformat"),
                    &os("%{NAME}\t%{VERSION}\n"),
                    path.as_os_str(),
                ],
            )
            .ok_or(("rejected", "upd_pkg_read".to_string()))?;
            let (n, v) = q.trim().split_once('\t').unwrap_or(("", ""));
            check_identity(n, v, version).map_err(|c| ("rejected", c.to_string()))?;
            let ok = clean(&mut Command::new(&rpm))
                .args([os("-U"), os("--test"), os("--quiet")])
                .arg(path)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success());
            if !ok {
                return Err(("failed", "upd_deps".into()));
            }
            Ok(())
        }
        _ => Err(("rejected", "upd_kind".into())),
    }
}

/// Run the package manager; `Err(code)`. Clean environment, no stdin, output discarded (it may be long and is not ours).
fn install(kind: &str, path: &Path) -> Result<(), String> {
    let mut cmd;
    match kind {
        "deb" => {
            let dpkg = have("dpkg").ok_or("upd_no_dpkg")?;
            cmd = Command::new(dpkg);
            cmd.args(["-i", "--force-confold"]).arg(path);
        }
        "rpm" => {
            let rpm = have("rpm").ok_or("upd_no_rpm")?;
            cmd = Command::new(rpm);
            cmd.args(["-U", "--quiet"]).arg(path);
        }
        _ => return Err("upd_kind".into()),
    }
    clean(&mut cmd).stdout(Stdio::null()).stderr(Stdio::null());
    let mut child = cmd.spawn().map_err(|_| "upd_spawn".to_string())?;
    let t0 = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(s)) if s.success() => return Ok(()),
            Ok(Some(s)) => {
                // dpkg: 1 = dependency / script failure; the lock is held by apt: "upd_busy"
                return Err(if s.code() == Some(2) && kind == "deb" {
                    "upd_busy".into()
                } else {
                    format!("upd_pm_{}", s.code().unwrap_or(-1))
                });
            }
            Ok(None) if t0.elapsed() > INSTALL_TIMEOUT => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("upd_timeout".into());
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(500)),
            Err(_) => return Err("upd_wait".into()),
        }
    }
}

fn read_limited(path: &Path, max: u64) -> Option<Vec<u8>> {
    // symlink_metadata: a link is never followed; O_NOFOLLOW on the open closes the race
    let md = std::fs::symlink_metadata(path).ok()?;
    if !md.is_file() || md.len() > max {
        return None;
    }
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let md = f.metadata().ok()?;
    if !md.is_file() || md.len() > max {
        return None;
    }
    let mut v = Vec::with_capacity(md.len() as usize);
    Read::take(&mut f, max + 1).read_to_end(&mut v).ok()?;
    (v.len() as u64 <= max).then_some(v)
}

fn ensure_root_dir(dir: &Path) {
    let _ = std::fs::create_dir_all(dir);
    let _ = std::fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(0o700));
}

/// One job (`<id>.json` + `<id>.pkg`). Always removes both files; writes the status. `install_it` = false in unit tests
/// (everything up to the package manager).
fn process(pl: &Places, id: &str, cfg: &Config, now: i64, install_it: bool) {
    let (meta_p, pkg_p) = (
        pl.drop.join(format!("{id}.json")),
        pl.drop.join(format!("{id}.pkg")),
    );
    let meta =
        read_limited(&meta_p, MAX_META).and_then(|b| serde_json::from_slice::<Value>(&b).ok());
    let pkg = read_limited(&pkg_p, MAX_PKG);
    let _ = std::fs::remove_file(&meta_p);
    let _ = std::fs::remove_file(&pkg_p);
    let _ = std::fs::remove_file(pl.drop.join(format!(".{id}.tmp")));
    let (Some(meta), Some(pkg)) = (meta, pkg) else {
        write_status(pl, id, "", "failed", "upd_job");
        return;
    };
    let version = meta["manifest"]["version"]
        .as_str()
        .unwrap_or("")
        .to_string();
    if meta["id"].as_str() != Some(id) {
        write_status(pl, id, &version, "failed", "upd_job");
        return;
    }
    // KRL: the held one, or the job's when it verifies and is newer (then it is kept for good)
    let held =
        read_limited(&pl.krl, MAX_META).and_then(|b| serde_json::from_slice::<Value>(&b).ok());
    let (krl, newer) = krl_merge(held.as_ref(), meta.get("krl"), cfg);
    if let (true, Some(k)) = (newer, krl.as_ref()) {
        if let Some(parent) = pl.krl.parent() {
            ensure_root_dir(parent);
        }
        if !write_atomic(&pl.krl, k.to_string().as_bytes(), 0o600) {
            eprintln!("update: KRL not saved");
        }
    }
    let revoked = krl_revoked(krl.as_ref());
    let arch = ob_platform_linux::arch();
    let v = match verify_job(&meta, &pkg, cfg, now, ob_core::APP_VERSION, arch, &revoked) {
        Ok(v) => v,
        Err(code) => {
            write_status(pl, id, &version, "rejected", code);
            return;
        }
    };
    // the VERIFIED bytes go to a root-only file (nothing the user can swap between the check and the install)
    ensure_root_dir(&pl.work);
    let dst = pl.work.join(&v.file);
    let _ = std::fs::remove_file(&dst);
    let w = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&dst)
        .and_then(|mut f| f.write_all(&pkg).and_then(|_| f.sync_all()));
    if w.is_err() {
        write_status(pl, id, &v.version, "failed", "upd_write");
        return;
    }
    if !install_it {
        let _ = std::fs::remove_file(&dst);
        write_status(pl, id, &v.version, "verified", "");
        return;
    }
    // name / version of the package itself and its dependencies, before anything is changed on the machine
    if let Err((result, code)) = precheck(v.kind, &dst, &v.version) {
        let _ = std::fs::remove_file(&dst);
        write_status(pl, id, &v.version, result, &code);
        return;
    }
    // "installing" first: the package scripts restart the user's app while dpkg / rpm is still running
    write_status(pl, id, &v.version, "installing", "");
    let res = install(v.kind, &dst);
    let _ = std::fs::remove_file(&dst);
    match res {
        Ok(()) => write_status(pl, id, &v.version, "ok", ""),
        Err(c) => write_status(pl, id, &v.version, "failed", &c),
    }
}

/// Housekeeping + at most one job (pure filesystem work under `pl`; `preferred` = active session uids; `now_ms` = the
/// clock the documents are checked against).
fn run_once(
    pl: &Places,
    cfg: &Config,
    preferred: &[u32],
    now_ms: i64,
    install_it: bool,
) -> Option<String> {
    let wall = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let p = plan(&scan(&pl.drop), preferred, wall);
    for n in &p.remove {
        // only names directly inside the root-owned drop box; unlink never follows a link
        let path = pl.drop.join(n);
        if std::fs::remove_file(&path).is_err() {
            let _ = std::fs::remove_dir(&path);
        }
    }
    if !p.remove.is_empty() {
        println!("update: {} stray file(s) removed", p.remove.len());
    }
    let job = p.job?;
    process(pl, &job, cfg, now_ms, install_it);
    println!("update: job {job} done ({} waiting)", p.waiting);
    prune_status(&pl.status_dir);
    Some(job)
}

/// `ob-companion update-apply [--root DIR]` (root). Exit status is always success: a failed update never fails the unit.
pub fn run(args: &[String], config_path: &Path, prod: bool, builtin: &str) -> ExitCode {
    let root = args
        .iter()
        .position(|a| a == "--root")
        .and_then(|i| args.get(i + 1))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/"));
    let rooted = |p: &str| {
        if root == Path::new("/") {
            PathBuf::from(p)
        } else {
            root.join(p.trim_start_matches('/'))
        }
    };
    let cfg_file = if root == Path::new("/") {
        config_path.to_path_buf()
    } else {
        rooted("/etc/ob-companion/config.json")
    };
    let Ok(cfg) = Config::load_layered(&cfg_file, builtin, prod) else {
        eprintln!("update: config invalid");
        return ExitCode::SUCCESS;
    };
    if !cfg.update.enabled {
        println!("update: off in this build");
        return ExitCode::SUCCESS;
    }
    // root only (the drop box content is untrusted, the work dir and the package manager are root's)
    if root == Path::new("/") && ob_platform_linux::paths::unsafe_free_uid() != 0 {
        eprintln!("update: must run as root");
        return ExitCode::SUCCESS;
    }
    let pl = Places {
        drop: rooted(DROP_DIR),
        work: rooted(WORK_DIR),
        status: rooted(STATUS_FILE),
        status_dir: rooted(STATUS_DIR),
        krl: rooted(KRL_FILE),
    };
    // one install per run (the package scripts restart this unit's binary); a later run takes the next job
    let preferred = active_session_uids(&rooted("/run/systemd/sessions"));
    let now = ob_core::replay::now_ms() as i64;
    run_once(&pl, &cfg, &preferred, now, true);
    ExitCode::SUCCESS
}

/// `ob-companion update-verify FILE`: prints `signer=<fingerprint> pinned=yes|no` (exit 0) or `unsigned=<reason>` (exit 1).
pub fn verify_cli(args: &[String], cfg: &Config) -> ExitCode {
    let Some(path) = args.first() else {
        println!("usage: ob-companion update-verify FILE");
        return ExitCode::from(2);
    };
    let Some(bytes) = read_limited(Path::new(path), MAX_PKG) else {
        println!("unsigned=unreadable");
        return ExitCode::from(1);
    };
    match package_signer(&bytes, &cfg.update.keys()) {
        Ok(fp) => {
            let pinned = cfg.update.signers.contains(&fp);
            println!("signer={fp} pinned={}", if pinned { "yes" } else { "no" });
            ExitCode::SUCCESS
        }
        Err(why) => {
            println!("unsigned={why}");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ob_core::crypto::{b64, sha256, sha256_hex, SoftRsa};
    use ring::signature::{Ed25519KeyPair, KeyPair};

    const NOW: i64 = 1_796_169_600_000;

    fn ed(name: &str) -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(&sha256(format!("ob-dk-v2-test|{name}").as_bytes()))
            .unwrap()
    }
    fn msign(label: &str, k: &Ed25519KeyPair, mut doc: Value) -> Value {
        let m = ob_core::cj::message(&format!("MKdev/ob-desktop/v2/{label}"), &doc).unwrap();
        doc["sig"] = json!(b64(k.sign(&m).as_ref()));
        doc
    }
    fn mpi(v: &[u8]) -> Vec<u8> {
        let v: Vec<u8> = v.iter().copied().skip_while(|b| *b == 0).collect();
        let bits = (v.len() - 1) * 8 + (8 - v[0].leading_zeros() as usize);
        let mut o = (bits as u16).to_be_bytes().to_vec();
        o.extend(v);
        o
    }
    fn packet(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut p = vec![0xc0 | tag, 255];
        p.extend((body.len() as u32).to_be_bytes());
        p.extend_from_slice(body);
        p
    }
    struct Env {
        cfg: Config,
        rsa: SoftRsa,
        fpr: String,
    }
    fn env() -> Env {
        let keys: Value = serde_json::from_str(
            &std::fs::read_to_string(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../spec-vectors/test-vectors/keys.json"
            ))
            .unwrap(),
        )
        .unwrap();
        let rsa = SoftRsa::from_jwk(&keys["dsk"]["private_jwk_TEST_ONLY"]).unwrap();
        let mut body = vec![4u8, 0x5f, 0, 0, 0, 1];
        body.extend(mpi(&rsa.modulus()));
        body.extend(mpi(&[1, 0, 1]));
        let pubkey = packet(6, &body);
        let fpr = ob_core::update::PgpKey::parse(&pubkey).unwrap().fingerprint;
        let root = b64(ed("MKdev-root-2026").public_key().as_ref());
        let cfg = Config::from_json(
            &json!({"base_url": "http://127.0.0.1:9", "allow_http": true,
                "update": {"enabled": true, "roots": [{"kid": "MKdev-root-2026", "pub": root}], "signers": [fpr], "pgp_keys": [b64(&pubkey)]}})
            .to_string(),
            false,
        )
        .unwrap();
        Env { cfg, rsa, fpr }
    }
    fn deb(e: &Env, version: &str, signer: &str) -> (Vec<u8>, Value) {
        let parts: [(&str, &[u8]); 3] = [
            ("debian-binary", b"2.0\n"),
            ("control.tar.xz", b"ctl-ctl"),
            ("data.tar.xz", b"data-data!"),
        ];
        let signed: Vec<u8> = parts.iter().flat_map(|p| p.1.to_vec()).collect();
        let mut sp = vec![22u8, 33, 4];
        sp.extend(hex::decode(&e.fpr).unwrap());
        let mut hashed = vec![4u8, 0, 1, 8];
        hashed.extend((sp.len() as u16).to_be_bytes());
        hashed.extend(&sp);
        let mut msg = signed;
        msg.extend(&hashed);
        msg.extend([4, 0xff]);
        msg.extend((hashed.len() as u32).to_be_bytes());
        let mut sbody = hashed;
        sbody.extend([0, 0, 0, 0]);
        sbody.extend(mpi(&e.rsa.sign(&msg).unwrap()));
        let sig = packet(2, &sbody);
        let mut o = b"!<arch>\n".to_vec();
        for (n, b) in parts.iter().chain([("_gpgobv", &sig[..])].iter()) {
            o.extend(
                format!(
                    "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
                    n,
                    0,
                    0,
                    0,
                    "100644",
                    b.len()
                )
                .bytes(),
            );
            o.extend(*b);
            if b.len() % 2 == 1 {
                o.push(b'\n');
            }
        }
        let (root, rel) = (ed("MKdev-root-2026"), ed("MKdev-rel-2026"));
        let day = 86_400_000i64;
        let kc = msign(
            "kcert",
            &root,
            json!({"typ": "dk-kcert-2", "kid": "MKdev-rel-2026", "role": "rel", "alg": "ed25519", "pub": b64(rel.public_key().as_ref()), "env": "dev", "nb": NOW - day, "na": NOW + 100 * day, "iss": "MKdev-root-2026", "seq": 1}),
        );
        let kch = sha256_hex(ob_core::cj::canon(&kc).unwrap().as_bytes());
        let manifest = msign(
            "release",
            &rel,
            json!({"typ": "dk-release-2", "kid": "MKdev-rel-2026", "kch": kch, "seq": 1, "platform": "linux", "arch": ob_platform_linux::arch(), "channel": "stable",
                "distro": "*", "version": version, "min_version": "1.0.0", "file": "ob-companion_x-demo.deb", "sha256": sha256_hex(&o), "size": o.len(),
                "signers": [signer], "nb": NOW - day, "na": NOW + 50 * day, "allow_downgrade": false}),
        );
        (
            o,
            json!({"id": "0".repeat(32), "manifest": manifest, "rel_kc": kc}),
        )
    }

    #[test]
    fn helper_verifies_everything_itself() {
        let e = env();
        let (pkg, meta) = deb(&e, "9.9.9", &e.fpr);
        let v = verify_job(
            &meta,
            &pkg,
            &e.cfg,
            NOW,
            "1.0.10",
            ob_platform_linux::arch(),
            &[],
        )
        .unwrap();
        assert_eq!((v.kind, v.version.as_str()), ("deb", "9.9.9"));
        let go = |m: &Value, p: &[u8], inst: &str, at: i64| {
            verify_job(m, p, &e.cfg, at, inst, ob_platform_linux::arch(), &[])
        };
        // version must be newer
        assert_eq!(go(&meta, &pkg, "9.9.9", NOW).err(), Some("E-UP-5"));
        assert_eq!(go(&meta, &pkg, "10.0.0", NOW).err(), Some("E-UP-5"));
        // manifest window
        assert_eq!(
            go(&meta, &pkg, "1.0.10", NOW + 60 * 86_400_000).err(),
            Some("E-UP-1")
        );
        // package bytes changed: SHA-256 / size
        let mut bad = pkg.clone();
        let n = bad.len();
        bad[n - 400] ^= 1;
        assert_eq!(go(&meta, &bad, "1.0.10", NOW).err(), Some("E-UP-2"));
        // a forged manifest (version changed, signature kept)
        let mut forged = meta.clone();
        forged["manifest"]["version"] = json!("9.9.8");
        assert_eq!(go(&forged, &pkg, "1.0.10", NOW).err(), Some("E-UP-1"));
        // a rel certificate that is not signed by the pinned ROOT
        let mut kc = meta.clone();
        kc["rel_kc"]["nb"] = json!(1);
        assert_eq!(go(&kc, &pkg, "1.0.10", NOW).err(), Some("E-UP-1"));
        // no manifest at all
        assert_eq!(go(&json!({}), &pkg, "1.0.10", NOW).err(), Some("E-UP-1"));
        // the signer is valid and pinned but the manifest does not name it
        let (pkg2, meta2) = deb(&e, "9.9.9", &"1".repeat(40));
        assert_eq!(go(&meta2, &pkg2, "1.0.10", NOW).err(), Some("E-UP-4"));
        // an unsigned package
        let unsigned = {
            let (p, _) = deb(&e, "9.9.9", &e.fpr);
            let cut = p.windows(7).position(|w| w == b"_gpgobv").unwrap();
            let mut p = p[..cut].to_vec();
            p.truncate(cut);
            p
        };
        let mut m3 = meta.clone();
        m3["manifest"]["sha256"] = json!(sha256_hex(&unsigned));
        m3["manifest"]["size"] = json!(unsigned.len());
        // (the manifest is no longer correctly signed: E-UP-1 comes first, which is also a refusal)
        assert!(go(&m3, &unsigned, "1.0.10", NOW).is_err());
        // downgrade flag refused
        let mut dg = meta.clone();
        dg["manifest"]["allow_downgrade"] = json!(true);
        assert!(go(&dg, &pkg, "1.0.10", NOW).is_err());
        // 1.0.11 (review M2): the rel key on the held KRL -> refused like any broken chain
        let rev = vec!["MKdev-rel-2026".to_string()];
        let r = verify_job(
            &meta,
            &pkg,
            &e.cfg,
            NOW,
            "1.0.10",
            ob_platform_linux::arch(),
            &rev,
        );
        assert_eq!(r.err(), Some("E-UP-1"));
        let other = vec!["MKdev-rel-2025".to_string()];
        let r = verify_job(
            &meta,
            &pkg,
            &e.cfg,
            NOW,
            "1.0.10",
            ob_platform_linux::arch(),
            &other,
        );
        assert!(r.is_ok());
    }

    fn places(d: &Path) -> Places {
        Places {
            drop: d.join("in"),
            work: d.join("work"),
            status: d.join("status.json"),
            status_dir: d.join("status"),
            krl: d.join("var/krl.json"),
        }
    }

    #[test]
    fn drop_box_roundtrip_and_status() {
        let d = std::env::temp_dir().join(format!("ob-upd-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let pkg = d.join("p.deb");
        std::fs::write(&pkg, b"bytes").unwrap();
        let pl = places(&d);
        std::fs::create_dir_all(&pl.drop).unwrap();
        let id = "a".repeat(32);
        drop_job(
            &pl.drop,
            &id,
            &pkg,
            &json!({"v": 1}),
            &json!({"k": 1}),
            Some(&json!({"typ": "dk-krl-2"})),
        )
        .unwrap();
        assert!(
            pl.drop.join(format!("{id}.pkg")).is_file()
                && pl.drop.join(format!("{id}.json")).is_file()
        );
        let meta: Value =
            serde_json::from_slice(&std::fs::read(pl.drop.join(format!("{id}.json"))).unwrap())
                .unwrap();
        assert_eq!(
            meta["krl"]["typ"], "dk-krl-2",
            "the held KRL travels with the job"
        );
        assert_eq!(
            drop_job(&d.join("missing"), &id, &pkg, &json!({}), &json!({}), None),
            Err("upd_helper")
        );
        write_status(&pl, &id, "1.0.11", "failed", "upd_pm_1");
        let got = Some(("failed".to_string(), "upd_pm_1".to_string()));
        assert_eq!(read_status_at(&pl.status_dir, &pl.status, &id), got);
        // per job: a second job's status does not hide the first one's
        let id2 = "b".repeat(32);
        write_status(&pl, &id2, "1.0.11", "ok", "");
        assert_eq!(read_status_at(&pl.status_dir, &pl.status, &id), got);
        assert_eq!(
            read_status_at(&pl.status_dir, &pl.status, &id2),
            Some(("ok".into(), "".into()))
        );
        // a 1.0.10 helper wrote only the single file: still read
        std::fs::remove_dir_all(&pl.status_dir).unwrap();
        assert_eq!(
            read_status_at(&pl.status_dir, &pl.status, &id2),
            Some(("ok".into(), "".into()))
        );
        assert_eq!(read_status_at(&pl.status_dir, &pl.status, &id), None);
        assert_eq!(read_status_at(&pl.status_dir, &pl.status, "../x"), None);
        let _ = std::fs::remove_dir_all(&d);
    }

    fn ent(name: &str, uid: u32, size: u64, mtime: i64) -> Entry {
        Entry {
            name: name.into(),
            uid,
            size,
            mtime,
            regular: true,
        }
    }

    #[test]
    fn drop_box_plan() {
        let (a, b, c) = ("a".repeat(32), "b".repeat(32), "c".repeat(32));
        let now = 10_000;
        // junk names, non-regular entries and oversize parts go at once
        let mut link = ent(&format!("{a}.json"), 1000, 10, now);
        link.regular = false;
        let p = plan(
            &[
                ent("x.json", 1000, 1, now),
                ent(&format!("{}.json", "A".repeat(32)), 1000, 1, now),
                link,
                ent(&format!("{b}.pkg"), 1000, MAX_PKG + 1, now),
                ent(&format!("{c}.json"), 1000, MAX_META + 1, now),
            ],
            &[],
            now,
        );
        assert_eq!(p.job, None);
        assert_eq!(p.remove.len(), 5);
        // a complete job; parts of a job in progress stay, abandoned ones go
        let p = plan(
            &[
                ent(&format!("{a}.json"), 1000, 100, now - 5),
                ent(&format!("{a}.pkg"), 1000, 1000, now - 6),
                ent(&format!("{b}.pkg"), 1000, 1000, now - 30),
                ent(&format!(".{c}.tmp"), 1000, 10, now - 3600),
            ],
            &[],
            now,
        );
        assert_eq!(p.job.as_deref(), Some(a.as_str()));
        assert_eq!(p.remove, vec![format!(".{c}.tmp")]);
        // a package planted under another user's meta: the whole job goes
        let p = plan(
            &[
                ent(&format!("{a}.json"), 1000, 100, now),
                ent(&format!("{a}.pkg"), 1001, 1000, now),
            ],
            &[],
            now,
        );
        assert_eq!((p.job, p.remove.len()), (None, 2));
        // per user only the newest job; across users the oldest first ...
        let jobs = [
            ent(&format!("{a}.json"), 1000, 100, now - 50),
            ent(&format!("{a}.pkg"), 1000, 1000, now - 50),
            ent(&format!("{b}.json"), 1000, 100, now - 10),
            ent(&format!("{b}.pkg"), 1000, 1000, now - 10),
            ent(&format!("{c}.json"), 2000, 100, now - 20),
            ent(&format!("{c}.pkg"), 2000, 1000, now - 20),
        ];
        let p = plan(&jobs, &[], now);
        assert_eq!(p.remove, vec![format!("{a}.json"), format!("{a}.pkg")]);
        assert_eq!((p.job.as_deref(), p.waiting), (Some(c.as_str()), 1));
        // ... unless a user has the active local session
        let p = plan(&jobs, &[1000], now);
        assert_eq!(p.job.as_deref(), Some(b.as_str()));
        // byte caps: per user (a second big upload next to a complete job) and in total (users without a session give way)
        let p = plan(
            &[
                ent(&format!("{a}.json"), 1000, 100, now - 50),
                ent(&format!("{a}.pkg"), 1000, MAX_PKG, now - 50),
                ent(&format!("{b}.pkg"), 1000, MAX_PKG, now - 1),
            ],
            &[],
            now,
        );
        assert_eq!(
            (p.job.as_deref(), p.remove.clone()),
            (Some(a.as_str()), vec![format!("{b}.pkg")])
        );
        let mut many = vec![];
        for (i, uid) in (0..5u32).map(|i| (i, 3000 + i)) {
            let id = format!("{:032x}", i + 1);
            many.push(ent(&format!("{id}.json"), uid, 100, now - 100 + i as i64));
            many.push(ent(
                &format!("{id}.pkg"),
                uid,
                MAX_PKG,
                now - 100 + i as i64,
            ));
        }
        let p = plan(&many, &[3000], now);
        let total: u64 = many
            .iter()
            .filter(|e| !p.remove.contains(&e.name))
            .map(|e| e.size)
            .sum();
        assert!(total <= TOTAL_MAX_BYTES, "{total}");
        assert_eq!(p.remove.len(), 4, "two users' jobs dropped");
        assert!(
            !p.remove.contains(&format!("{:032x}.json", 1)),
            "the session user's job stays"
        );
        assert_eq!(p.job, Some(format!("{:032x}", 1)));
    }

    #[test]
    fn active_sessions_first() {
        let d = std::env::temp_dir().join(format!("ob-upd-sess-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(
            d.join("2"),
            "UID=1000\nACTIVE=1\nTYPE=wayland\nREMOTE=0\nSEAT=seat0\n",
        )
        .unwrap();
        std::fs::write(d.join("3"), "UID=1001\nACTIVE=1\nTYPE=x11\nREMOTE=1\n").unwrap();
        std::fs::write(d.join("4"), "UID=1002\nACTIVE=0\nSTATE=online\nTYPE=x11\n").unwrap();
        std::fs::write(d.join("5"), "UID=1003\nACTIVE=1\nTYPE=tty\n").unwrap();
        std::fs::write(d.join("6"), "UID=1004\nACTIVE=1\nTYPE=x11\n").unwrap();
        std::fs::write(d.join("2.ref"), "UID=9\nACTIVE=1\nTYPE=x11\n").unwrap();
        assert_eq!(active_session_uids(&d), vec![1000, 1004]);
        assert!(active_session_uids(&d.join("none")).is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    fn krl(seq: i64, revoked: &[&str]) -> Value {
        msign(
            "krl",
            &ed("MKdev-root-2026"),
            json!({"typ": "dk-krl-2", "iss": "MKdev-root-2026", "seq": seq, "iat": NOW, "revoked": revoked}),
        )
    }

    #[test]
    fn krl_is_held_by_root() {
        let e = env();
        let (k1, k2) = (krl(1, &[]), krl(2, &["MKdev-rel-2026"]));
        assert_eq!(krl_merge(None, Some(&k1), &e.cfg), (Some(k1.clone()), true));
        assert_eq!(
            krl_merge(Some(&k1), Some(&k2), &e.cfg),
            (Some(k2.clone()), true)
        );
        // older / equal / unsigned / absent: the held one stays
        assert_eq!(
            krl_merge(Some(&k2), Some(&k1), &e.cfg),
            (Some(k2.clone()), false)
        );
        assert_eq!(
            krl_merge(Some(&k2), Some(&k2), &e.cfg),
            (Some(k2.clone()), false)
        );
        let mut forged = k2.clone();
        forged["seq"] = json!(9);
        forged["revoked"] = json!([]);
        assert_eq!(
            krl_merge(Some(&k2), Some(&forged), &e.cfg),
            (Some(k2.clone()), false)
        );
        assert_eq!(krl_merge(None, Some(&forged), &e.cfg), (None, false));
        assert_eq!(
            krl_merge(Some(&k2), None, &e.cfg),
            (Some(k2.clone()), false)
        );
        assert_eq!(krl_revoked(Some(&k2)), vec!["MKdev-rel-2026".to_string()]);
        // whole job path (up to the package manager): the KRL in a job is kept and applies to later jobs without one
        let d = std::env::temp_dir().join(format!("ob-upd-krl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let pl = places(&d);
        std::fs::create_dir_all(&pl.drop).unwrap();
        let (pkg, meta) = deb(&e, "9.9.9", &e.fpr);
        let pkg_p = d.join("p.deb");
        std::fs::write(&pkg_p, &pkg).unwrap();
        let job = |n: u8, krl: Option<&Value>| {
            let id = format!("{:032x}", n);
            drop_job(
                &pl.drop,
                &id,
                &pkg_p,
                &meta["manifest"],
                &meta["rel_kc"],
                krl,
            )
            .unwrap();
            assert_eq!(run_once(&pl, &e.cfg, &[], NOW, false), Some(id.clone()));
            read_status_at(&pl.status_dir, &pl.status, &id).unwrap()
        };
        assert_eq!(job(1, Some(&k1)), ("verified".into(), "".into()));
        assert!(pl.krl.is_file(), "a verified KRL is kept");
        assert_eq!(std::fs::metadata(&pl.krl).unwrap().mode() & 0o777, 0o600);
        let refused = ("rejected".to_string(), "E-UP-1".to_string());
        assert_eq!(job(2, Some(&k2)), refused, "the rel key is revoked");
        let held: Value = serde_json::from_slice(&std::fs::read(&pl.krl).unwrap()).unwrap();
        assert_eq!(held["seq"], 2);
        // a job with the older list (or none) cannot take the revocation back
        assert_eq!(job(3, Some(&k1)), refused);
        assert_eq!(job(4, None), refused);
        let held: Value = serde_json::from_slice(&std::fs::read(&pl.krl).unwrap()).unwrap();
        assert_eq!(held["seq"], 2);
        assert!(
            std::fs::read_dir(&pl.drop).unwrap().next().is_none(),
            "drop box emptied"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn debian_versions_and_dependencies() {
        use std::cmp::Ordering::*;
        for (a, b, want) in [
            ("1.0.11", "1.0.10", Greater),
            ("1.0.11-1", "1.0.11", Greater),
            ("1:0.1", "9.9", Greater),
            ("1.0~rc1", "1.0", Less),
            ("1.0", "1.0+b1", Less),
            ("2.31-13+deb11u5", "2.31", Greater),
            ("3.0.2-0", "3.0.2-0t64", Less),
            ("1.01", "1.1", Equal),
            ("1.0a", "1.0", Greater),
        ] {
            assert_eq!(deb_cmp(a, b), want, "{a} vs {b}");
            assert_eq!(deb_cmp(b, a), want.reverse(), "{b} vs {a}");
        }
        assert_eq!(deb_upstream("1:1.0.11-1"), "1.0.11");
        assert_eq!(deb_upstream("1.0.11"), "1.0.11");
        let ctl = parse_control("Package: ob-companion\nVersion: 1.0.11-1\nDepends: libc6 (>= 2.31),\n libtss2-mu0 | libtss2-mu-4.0.1-0t64\nDescription: x\n more\n");
        assert_eq!(
            ctl["Depends"],
            "libc6 (>= 2.31), libtss2-mu0 | libtss2-mu-4.0.1-0t64"
        );
        let inst = parse_installed(
            "libc6\tii \t2.31-13+deb11u5\t\nlibtss2-mu-4.0.1-0t64\tii \t4.0.1-7\t\nold\trc \t1.0\t\nmawk\tii \t1.3.4\tawk\nfoo\tii \t2\tbar (= 1.5)\n",
        );
        assert!(unmet_deps(&ctl["Depends"], &inst).is_empty());
        assert_eq!(
            unmet_deps("libc6 (>= 2.34)", &inst),
            vec!["libc6 (>= 2.34)"]
        );
        assert_eq!(
            unmet_deps("old", &inst),
            vec!["old"],
            "removed, config files only"
        );
        assert!(unmet_deps("awk, libc6:any (<< 3), bar (>= 1.2) [amd64]", &inst).is_empty());
        assert_eq!(
            unmet_deps("awk (>= 1)", &inst),
            vec!["awk (>= 1)"],
            "unversioned provide"
        );
        assert_eq!(unmet_deps("missing | also-missing", &inst).len(), 1);
        assert!(unmet_deps("", &inst).is_empty());
        // this build's package name and the manifest's version
        assert_eq!(check_identity(PKG_NAME, "1.0.11", "1.0.11"), Ok(()));
        assert_eq!(
            check_identity("ob-e2e-update", "1.0.11", "1.0.11"),
            Err("upd_pkg_mismatch")
        );
        assert_eq!(
            check_identity(PKG_NAME, "1.0.12", "1.0.11"),
            Err("upd_pkg_mismatch")
        );
        let other = if PKG_NAME == "ob-companion" {
            "ob-companion-lan"
        } else {
            "ob-companion"
        };
        assert_eq!(
            check_identity(other, "1.0.11", "1.0.11"),
            Err("upd_pkg_mismatch")
        );
    }
}
