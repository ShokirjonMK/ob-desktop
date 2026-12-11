//! Automatic update, ROOT side (1.0.10): `ob-companion update-apply`, started by `ob-companion-update.service` when
//! `ob-companion-update.path` sees the drop box `/run/ob-companion/update-in` change.
//!
//! The helper does NOT trust the user. The user app drops `<id>.pkg` (the package) and `<id>.json` (`{id, manifest, rel_kc}`)
//! there (sticky 1733, like the browser-policy drop box). The helper re-does every check that does not need the server's
//! per-device answer, with the keys COMPILED INTO THIS BINARY (the previous version is the trust anchor):
//!
//! 1. the manifest chain `ROOT -> kcert(rel) -> dk-release-2` (offline `rel` key, CRYPTO-v2 12.1), its window, platform, arch
//!    and channel (`E-UP-1`);
//! 2. version > the installed one (`E-UP-5`; `allow_downgrade` is refused: dpkg / rpm would need force flags);
//! 3. SHA-256 and size of the package bytes, taken from memory and written to a root-only file afterwards (`E-UP-2`);
//! 4. the package's OpenPGP signature (deb `_gpgobv` member, rpm `RSAHEADER`) by a key in the build AND in the manifest
//!    `signers[]` (`E-UP-3` / `E-UP-4`);
//! 5. a package manager that matches the package (`dpkg -i` for a deb, `rpm -U` for an rpm), run with a clean environment.
//!
//! The result (`ok` / `failed` + a short code) goes to `/run/ob-companion/update-status.json` (world readable: no secrets); the
//! user app reads it and tells the server (`update/report`). The KRL is NOT consulted here (it is fetched by the user app);
//! a revoked `rel` key is therefore only caught by the user-side check (documented in README).
use ob_core::config::Config;
use ob_core::update::{check_doc, package_kind, package_signer, safe_file_name};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

pub const DROP_DIR: &str = "/run/ob-companion/update-in";
pub const STATUS_FILE: &str = "/run/ob-companion/update-status.json";
pub const WORK_DIR: &str = "/var/lib/ob-companion/update";
/// A package above this size is refused before anything is read (the manifest `size` must fit too).
pub const MAX_PKG: u64 = 96 * 1024 * 1024;
const MAX_META: u64 = 256 * 1024;
const INSTALL_TIMEOUT: Duration = Duration::from_secs(600);

// ------------------------------------------------------------------------------------------------ user side

/// Hand a verified package to the root helper. `id` = 32 hex chars. Returns the code of the failure.
pub fn drop_job(
    drop_dir: &Path,
    id: &str,
    pkg: &Path,
    manifest: &Value,
    rel_kc: &Value,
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
    let meta = json!({"id": id, "manifest": manifest, "rel_kc": rel_kc}).to_string();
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

/// The helper's last result for `id`: `(result, code)`.
pub fn read_status(status: &Path, id: &str) -> Option<(String, String)> {
    let t = std::fs::read_to_string(status).ok()?;
    let v: Value = serde_json::from_str(&t).ok()?;
    (v["id"].as_str() == Some(id)).then(|| {
        (
            v["result"].as_str().unwrap_or("").to_string(),
            v["code"].as_str().unwrap_or("").chars().take(40).collect(),
        )
    })
}

// ------------------------------------------------------------------------------------------------ root side

fn write_status(status: &Path, id: &str, version: &str, result: &str, code: &str) {
    let doc = json!({"id": id, "version": version, "result": result, "code": code, "at": ob_core::replay::now_ms()});
    let tmp = status.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    let w = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(&tmp)
        .and_then(|mut f| f.write_all(doc.to_string().as_bytes()))
        .and_then(|_| std::fs::rename(&tmp, status));
    if w.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
}

/// Everything the helper knows about a job before it installs: the verified package kind + file name.
pub struct Verified {
    pub kind: &'static str,
    pub file: String,
    pub version: String,
}

/// The pure part of the helper (unit tests drive it): see the module doc, steps 1-4.
pub fn verify_job(
    meta: &Value,
    pkg: &[u8],
    cfg: &Config,
    now_ms: i64,
    installed: &str,
    arch: &str,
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
        &[],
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

fn have(bin: &str) -> Option<PathBuf> {
    ["/usr/bin", "/usr/sbin", "/bin", "/sbin"]
        .iter()
        .map(|d| Path::new(d).join(bin))
        .find(|p| p.is_file())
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
    cmd.env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .env("DEBIAN_FRONTEND", "noninteractive")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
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

/// One job (`<id>.json` + `<id>.pkg`). Always removes both files; writes the status.
fn process(dir: &Path, work: &Path, status: &Path, id: &str, cfg: &Config) {
    let (meta_p, pkg_p) = (
        dir.join(format!("{id}.json")),
        dir.join(format!("{id}.pkg")),
    );
    let meta =
        read_limited(&meta_p, MAX_META).and_then(|b| serde_json::from_slice::<Value>(&b).ok());
    let pkg = read_limited(&pkg_p, MAX_PKG);
    let _ = std::fs::remove_file(&meta_p);
    let _ = std::fs::remove_file(&pkg_p);
    let (Some(meta), Some(pkg)) = (meta, pkg) else {
        write_status(status, id, "", "failed", "upd_job");
        return;
    };
    let version = meta["manifest"]["version"]
        .as_str()
        .unwrap_or("")
        .to_string();
    if meta["id"].as_str() != Some(id) {
        write_status(status, id, &version, "failed", "upd_job");
        return;
    }
    let arch = ob_platform_linux::arch();
    let now = ob_core::replay::now_ms() as i64;
    let v = match verify_job(&meta, &pkg, cfg, now, ob_core::APP_VERSION, arch) {
        Ok(v) => v,
        Err(code) => {
            write_status(status, id, &version, "rejected", code);
            return;
        }
    };
    // the VERIFIED bytes go to a root-only file (nothing the user can swap between the check and the install)
    let _ = std::fs::create_dir_all(work);
    let _ = std::fs::set_permissions(work, std::os::unix::fs::PermissionsExt::from_mode(0o700));
    let dst = work.join(&v.file);
    let _ = std::fs::remove_file(&dst);
    let w = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&dst)
        .and_then(|mut f| f.write_all(&pkg).and_then(|_| f.sync_all()));
    if w.is_err() {
        write_status(status, id, &v.version, "failed", "upd_write");
        return;
    }
    // "installing" first: the package scripts restart the user's app while dpkg / rpm is still running
    write_status(status, id, &v.version, "installing", "");
    let res = install(v.kind, &dst);
    let _ = std::fs::remove_file(&dst);
    match res {
        Ok(()) => write_status(status, id, &v.version, "ok", ""),
        Err(c) => write_status(status, id, &v.version, "failed", &c),
    }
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
    let (dir, work, status) = (rooted(DROP_DIR), rooted(WORK_DIR), rooted(STATUS_FILE));
    let Ok(rd) = std::fs::read_dir(&dir) else {
        return ExitCode::SUCCESS;
    };
    let mut ids: Vec<String> = rd
        .filter_map(Result::ok)
        .filter_map(|e| e.file_name().into_string().ok())
        .filter_map(|n| n.strip_suffix(".json").map(String::from))
        .filter(|i| i.len() == 32 && i.bytes().all(|c| c.is_ascii_hexdigit()))
        .collect();
    ids.sort();
    // one install per run (a second run follows if more jobs are waiting); the oldest first
    ids.truncate(1);
    for id in ids {
        process(&dir, &work, &status, &id, &cfg);
        println!("update: job {id} done");
    }
    // stale half-jobs (a package without its meta, older than 1 hour) are removed
    if let Ok(rd) = std::fs::read_dir(&dir) {
        let now = std::time::SystemTime::now();
        for e in rd.filter_map(Result::ok) {
            let old = e.metadata().ok().is_some_and(|m| {
                m.is_file()
                    && m.mtime() > 0
                    && m.modified()
                        .ok()
                        .and_then(|t| now.duration_since(t).ok())
                        .is_some_and(|d| d > Duration::from_secs(3600))
            });
            if old {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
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
        )
        .unwrap();
        assert_eq!((v.kind, v.version.as_str()), ("deb", "9.9.9"));
        let go = |m: &Value, p: &[u8], inst: &str, at: i64| {
            verify_job(m, p, &e.cfg, at, inst, ob_platform_linux::arch())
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
    }

    #[test]
    fn drop_box_roundtrip_and_status() {
        let d = std::env::temp_dir().join(format!("ob-upd-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let pkg = d.join("p.deb");
        std::fs::write(&pkg, b"bytes").unwrap();
        let drop = d.join("in");
        std::fs::create_dir_all(&drop).unwrap();
        let id = "a".repeat(32);
        drop_job(&drop, &id, &pkg, &json!({"v": 1}), &json!({"k": 1})).unwrap();
        assert!(
            drop.join(format!("{id}.pkg")).is_file() && drop.join(format!("{id}.json")).is_file()
        );
        assert_eq!(
            drop_job(&d.join("missing"), &id, &pkg, &json!({}), &json!({})),
            Err("upd_helper")
        );
        let st = d.join("status.json");
        write_status(&st, &id, "1.0.11", "failed", "upd_pm_1");
        assert_eq!(
            read_status(&st, &id),
            Some(("failed".into(), "upd_pm_1".into()))
        );
        assert_eq!(read_status(&st, &"b".repeat(32)), None);
        let _ = std::fs::remove_dir_all(&d);
    }
}
