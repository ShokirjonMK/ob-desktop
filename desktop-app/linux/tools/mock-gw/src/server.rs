//! DEV/TEST ONLY mock server: REST `/api/desktop/v1/*` + WebSocket gateway, implementing the SERVER side of protocol v1
//! strictly enough to exercise the real app end to end (attestation checks, signed requests, heartbeat chain, vote intent),
//! plus `/mock/*` control endpoints for test scripts. Plain HTTP on loopback only.
use crate::{check_ek_cert, make_credential};
use futures_util::{SinkExt, StreamExt};
use ob_core::crypto::{b64, b64d, ct_eq, rs256_verify, sha256, sha256_hex};
use ob_core::tpms::{name, verify_certify, verify_quote, TpmtRsa, RULE_AK};
use ob_core::{cj, inv, proto, regno};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;

pub const SRV_KID: &str = "dk-srv-test-1";
pub const REL_KID: &str = "dk-rel-test-1";
pub const PCRS: [u8; 8] = [0, 1, 2, 3, 4, 5, 6, 7];

pub fn label32(l: &str) -> [u8; 32] {
    sha256(l.as_bytes())
}

pub struct Opts {
    pub trusted_cas: Vec<Vec<u8>>,
    pub manufacturers: Vec<String>,
    pub allow_vm: bool,
    pub hb_s: u64,
    pub min_version: String,
    pub blocked_versions: Vec<String>,
    /// TAMPER.md 5 (test policy): these signals = block_vote (hb_ack.vote_block + 403 tamper_blocked on intent)
    pub block_on: Vec<String>,
    /// P-17 test: the first N `register/begin` calls are refused with 409 `quote_replay` (the server counts every attempt)
    pub reg_refuse: u32,
    /// `latest` of the release document ("" = the min_version), for the tray's version line
    pub latest: String,
    /// start with the WebSocket upgrade failing with this status (0 = works)
    pub ws_down: u16,
    /// 1.0.10 automatic update: offer this package through `update/check` (None = `update_unavailable`)
    pub update: Option<UpdateOpts>,
}

/// What `update/check` offers (`--update-file FILE --update-version X.Y.Z --update-signer FPR ...`).
#[derive(Clone, Default)]
pub struct UpdateOpts {
    pub file: std::path::PathBuf,
    pub version: String,
    /// manifest `signers[]` (GPG fingerprints, 40 hex)
    pub signers: Vec<String>,
    /// rollout `halted`
    pub halted: bool,
    /// the manifest names another SHA-256 than the file has (E-UP-2 test)
    pub bad_sha: bool,
}

struct Session {
    ek_tpmt: Vec<u8>,
    ak_tpmt: Vec<u8>,
    secret: [u8; 32],
    nonce: String,
    wire: Value,
}

struct Device {
    device_id: String,
    reg_number: String,
    dsk_tpmt: Vec<u8>,
    ak_tpmt: Vec<u8>,
    /// WS hello.local_port (LOCAL-PORT.md 2): handed to the (simulated) site session only
    local_port: Option<u16>,
    tx: Option<mpsc::UnboundedSender<String>>,
    conn_n: String,
    fp_all: String,
    /// last `hb.tamper` (None = never sent: report_missing)
    tamper: Option<Value>,
}

#[derive(Default)]
struct St {
    sessions: HashMap<String, Session>,
    devices: HashMap<String, Device>,
    offers: HashMap<String, Value>,
    /// url_scheme links (PROTOCOL 4.4): link_id -> (challenge, status)
    links: HashMap<String, (String, String)>,
    nonces: std::collections::HashSet<String>,
    events: Vec<Value>,
    cfg_seq: u64,
    cfg_cache: Option<(u64, Value)>,
    /// one-time update download tokens: token -> device id
    upd_tokens: HashMap<String, String>,
}

pub struct Mock {
    opts: Opts,
    st: Mutex<St>,
    srv: ring::signature::Ed25519KeyPair,
    rel: ring::signature::Ed25519KeyPair,
    k_device: [u8; 32],
    reg_attempts: std::sync::atomic::AtomicU32,
    /// P-19 test: when non-zero, the WebSocket upgrade is answered with this status (502 = the server is restarting)
    ws_down: std::sync::atomic::AtomicU16,
}

fn now() -> u64 {
    ob_core::replay::now_ms()
}

impl Mock {
    pub fn new(opts: Opts) -> Arc<Mock> {
        let srv = ring::signature::Ed25519KeyPair::from_seed_unchecked(&label32(
            "ob-dk-test-key|server-config-ed25519|1",
        ))
        .expect("seed");
        let rel = ring::signature::Ed25519KeyPair::from_seed_unchecked(&label32(
            "ob-dk-test-key|release-ed25519|1",
        ))
        .expect("seed");
        let wd = opts.ws_down;
        Arc::new(Mock {
            opts,
            st: Mutex::new(St {
                cfg_seq: 1,
                ..Default::default()
            }),
            srv,
            rel,
            k_device: label32("ob-dk-test-key|k_device|1"),
            reg_attempts: std::sync::atomic::AtomicU32::new(0),
            ws_down: std::sync::atomic::AtomicU16::new(wd),
        })
    }

    pub fn public_keys(&self) -> (String, String) {
        use ring::signature::KeyPair;
        (
            b64(self.srv.public_key().as_ref()),
            b64(self.rel.public_key().as_ref()),
        )
    }

    fn event(&self, kind: &str, detail: Value) {
        let mut st = self.st.lock().unwrap();
        st.events
            .push(json!({"at": now(), "kind": kind, "detail": detail}));
    }

    fn sign_srv(&self, label: &str, mut doc: Value) -> Value {
        let m = cj::message(label, &doc).unwrap();
        doc["sig"] = json!(b64(self.srv.sign(&m).as_ref()));
        doc
    }

    fn config_doc(&self) -> Value {
        let seq = self.st.lock().unwrap().cfg_seq;
        if let Some((s, d)) = self.st.lock().unwrap().cfg_cache.clone() {
            if s == seq {
                return d; // same seq = byte-identical document (spec: equal seq accepted only with identical bytes)
            }
        }
        let d = self.config_doc_new(seq);
        self.st.lock().unwrap().cfg_cache = Some((seq, d.clone()));
        d
    }

    fn config_doc_new(&self, seq: u64) -> Value {
        self.sign_srv(
            "ob.dk.config.v1",
            json!({"typ": "dk-config-1", "kid": SRV_KID, "seq": seq, "issued_at": now(), "expires_at": now() + 86_400_000, "scope": "global",
                "settings": {"heartbeat_s": self.opts.hb_s, "presence_ttl_s": self.opts.hb_s * 3, "offline_grace_s": 0, "clock_skew_s": 30, "min_version": self.opts.min_version,
                    "kill_switch": false, "link_url_scheme": true, "local_origins": ["https://openbudget.uz", "https://www.openbudget.uz"],
                    "tls_pins": [format!("sha256/{}", b64(&label32("pin|current"))), format!("sha256/{}", b64(&label32("pin|backup")))],
                    "inventory": {"gpu": true, "ram": true, "network": true, "lan": true, "displays": true, "peripherals": true, "ids": true}, "vote_offer_ttl_s": 120}}),
        )
    }

    /// Signals of a report that the test policy blocks (TAMPER.md 5, simplified: client flags, `injected_module` for any
    /// module, `report_missing` for no report).
    fn blocked_signals(&self, report: Option<&Value>) -> Vec<String> {
        let mut sig: Vec<String> = match report {
            None => vec!["report_missing".into()],
            Some(t) => {
                let mut v: Vec<String> = t["flags"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect();
                if t.get("mods").is_some() {
                    v.push("injected_module".into());
                }
                v
            }
        };
        sig.retain(|s| self.opts.block_on.contains(s));
        sig.sort();
        sig.dedup();
        sig
    }

    fn release_doc(&self, arch: &str) -> Value {
        let mut d = json!({"typ": "dk-release-1", "kid": REL_KID, "seq": 1, "platform": "linux", "arch": arch, "channel": "stable", "latest": if self.opts.latest.is_empty() { &self.opts.min_version } else { &self.opts.latest }, "min_version": self.opts.min_version,
            "force": false, "url": "https://download.example.invalid/ob-companion.deb", "sha256": "0".repeat(64), "size": 1, "published_at": now(), "expires_at": now() + 86_400_000});
        if !self.opts.blocked_versions.is_empty() {
            // signed extension (owner requirement: panel-managed blocked versions; spec PROTOCOL version section pending)
            d["blocked_versions"] = json!(self.opts.blocked_versions);
            d["force"] = json!(true);
        }
        let m = cj::message("ob.dk.release.v1", &d).unwrap();
        d["sig"] = json!(b64(self.rel.sign(&m).as_ref()));
        d
    }

    /// Ed25519 key of the v2 test hierarchy (`SHA-256("ob-dk-v2-test|" + name)` seed, spec gen_vectors_v2.mjs).
    fn v2_key(name: &str) -> ring::signature::Ed25519KeyPair {
        ring::signature::Ed25519KeyPair::from_seed_unchecked(&label32(&format!(
            "ob-dk-v2-test|{name}"
        )))
        .expect("seed")
    }

    fn v2_sign(label: &str, key: &ring::signature::Ed25519KeyPair, mut doc: Value) -> Value {
        let m = cj::message(&format!("MKdev/ob-desktop/v2/{label}"), &doc).unwrap();
        doc["sig"] = json!(b64(key.sign(&m).as_ref()));
        doc
    }

    /// `POST update/check`: `{manifest, rollout, rel_kc, upd_kc, download}` (CRYPTO-v2 12.2) or 404 `update_unavailable`.
    fn update_check(&self, dev: &str, body: &[u8]) -> Result<(u16, Value), (u16, &'static str)> {
        use ring::signature::KeyPair;
        let Some(u) = &self.opts.update else {
            return Err((404, "update_unavailable"));
        };
        let req = cj::parse_strict(std::str::from_utf8(body).unwrap_or(""))
            .map_err(|_| (422u16, "bad_canonical"))?;
        self.event("update_check", req.clone());
        let cur = req["current_version"].as_str().unwrap_or("0.0.0");
        if ob_core::version::cmp(&u.version, cur) != Ok(std::cmp::Ordering::Greater) {
            return Err((404, "update_unavailable"));
        }
        let bytes = std::fs::read(&u.file).map_err(|_| (404u16, "update_unavailable"))?;
        let (root, rel, upd) = (
            Self::v2_key("MKdev-root-2026"),
            Self::v2_key("MKdev-rel-2026"),
            Self::v2_key("MKdev-upd-20261201"),
        );
        let day = 86_400_000u64;
        let kcert = |kid: &str, role: &str, k: &ring::signature::Ed25519KeyPair, life: u64| {
            Self::v2_sign(
                "kcert",
                &root,
                json!({"typ": "dk-kcert-2", "kid": kid, "role": role, "alg": "ed25519", "pub": b64(k.public_key().as_ref()), "env": "dev", "nb": now() - day, "na": now() - day + life, "iss": "MKdev-root-2026", "seq": 1}),
            )
        };
        let (rel_kc, upd_kc) = (
            kcert("MKdev-rel-2026", "rel", &rel, 300 * day),
            kcert("MKdev-upd-20261201", "upd", &upd, 20 * day),
        );
        let kch = |kc: &Value| sha256_hex(cj::canon(kc).unwrap().as_bytes());
        let fname = u
            .file
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("pkg.deb")
            .to_string();
        let sha = if u.bad_sha {
            "0".repeat(64)
        } else {
            sha256_hex(&bytes)
        };
        let manifest = Self::v2_sign(
            "release",
            &rel,
            json!({"typ": "dk-release-2", "kid": "MKdev-rel-2026", "kch": kch(&rel_kc), "seq": 1, "platform": "linux",
            "arch": req["arch"], "channel": "stable", "distro": "*", "version": u.version, "min_version": "1.0.0", "file": fname, "sha256": sha, "size": bytes.len(),
            "signers": u.signers, "nb": now() - day, "na": now() + 100 * day, "allow_downgrade": false}),
        );
        let rollout = Self::v2_sign(
            "rollout",
            &upd,
            json!({"typ": "dk-rollout-2", "kid": "MKdev-upd-20261201", "kch": kch(&upd_kc), "version": u.version, "force": false,
            "percent": 100, "halted": u.halted, "device_id": dev, "iat": now() - 60_000, "exp": now() + 3_600_000}),
        );
        let token = b64(&ob_core::crypto::random::<24>());
        self.st
            .lock()
            .unwrap()
            .upd_tokens
            .insert(token.clone(), dev.to_string());
        Ok((
            200,
            json!({"manifest": manifest, "rollout": rollout, "rel_kc": rel_kc, "upd_kc": upd_kc,
            "download": {"url": format!("/api/desktop/v1/update/file/{token}"), "expires_in": 300}}),
        ))
    }

    /// `GET update/file/{token}`: the package bytes; the token is one-time and bound to the device.
    pub fn update_file(
        &self,
        path: &str,
        h: &HashMap<String, String>,
    ) -> Result<Vec<u8>, (u16, &'static str)> {
        let dev = self.verify_req("GET", path, h, &[])?;
        let token = path.rsplit('/').next().unwrap_or("");
        let owner = self.st.lock().unwrap().upd_tokens.remove(token);
        if owner.as_deref() != Some(dev.as_str()) {
            self.event("update_file_refused", json!(token));
            return Err((410, "update_token_gone"));
        }
        let u = self
            .opts
            .update
            .as_ref()
            .ok_or((404u16, "update_unavailable"))?;
        self.event("update_file", json!({"device": dev}));
        std::fs::read(&u.file).map_err(|_| (404, "update_unavailable"))
    }

    /// Verify an X-DK-* signed request; returns the device id.
    fn verify_req(
        &self,
        method: &str,
        path: &str,
        h: &HashMap<String, String>,
        body: &[u8],
    ) -> Result<String, (u16, &'static str)> {
        let dev = h.get("x-dk-device").ok_or((401, "device_unknown"))?.clone();
        let ts: u64 = h
            .get("x-dk-ts")
            .and_then(|v| v.parse().ok())
            .ok_or((400, "bad_request"))?;
        let n = h.get("x-dk-nonce").ok_or((400, "bad_request"))?.clone();
        let sig = b64d(h.get("x-dk-sig").ok_or((400, "bad_request"))?)
            .map_err(|_| (401, "bad_signature"))?;
        if ts.abs_diff(now()) > 30_000 {
            return Err((401, "clock_skew"));
        }
        let mut st = self.st.lock().unwrap();
        let d = st.devices.get(&dev).ok_or((401, "device_unknown"))?;
        let k = TpmtRsa::parse(&d.dsk_tpmt).map_err(|_| (401, "bad_signature"))?;
        let m = cj::message(
            proto::L_REQ,
            &proto::req_doc(&dev, method, path, ts, &n, body),
        )
        .map_err(|_| (422, "bad_canonical"))?;
        rs256_verify(&k.n, k.exponent, &m, &sig).map_err(|_| (401, "bad_signature"))?;
        if !st.nonces.insert(n) {
            return Err((401, "nonce_replayed"));
        }
        Ok(dev)
    }

    fn register_begin(&self, b: &Value) -> Result<(u16, Value), (u16, &'static str)> {
        let n = self
            .reg_attempts
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if n < self.opts.reg_refuse {
            return Err((409, "quote_replay"));
        }
        if b["proto"] != 1 {
            return Err((400, "proto_unsupported"));
        }
        if b["attestation"]["kind"] != "tpm2" {
            return Err((403, "attestation_kind_unsupported"));
        }
        let a = &b["attestation"]["tpm2"];
        let ek = b64d(a["ek_pub"].as_str().unwrap_or("")).map_err(|_| (403, "ek_invalid"))?;
        let ak = b64d(a["ak_pub"].as_str().unwrap_or("")).map_err(|_| (422, "ak_invalid"))?;
        if !TpmtRsa::parse(&ek)
            .map(|t| t.is_ek_template())
            .unwrap_or(false)
        {
            return Err((403, "ek_invalid"));
        }
        if !TpmtRsa::parse(&ak)
            .map(|t| t.check(RULE_AK))
            .unwrap_or(false)
        {
            return Err((422, "ak_invalid"));
        }
        let certs: Vec<Vec<u8>> = a["ek_certs"]
            .as_array()
            .map(|x| {
                x.iter()
                    .filter_map(|c| c.as_str().and_then(|s| b64d(s).ok()))
                    .collect()
            })
            .unwrap_or_default();
        let mfr = a["tpm_info"]["manufacturer"].as_str().unwrap_or("");
        if let Err(c) = check_ek_cert(
            &ek,
            &certs,
            &self.opts.trusted_cas,
            mfr,
            &self.opts.manufacturers,
        ) {
            self.event("ek_check_failed", json!({"code": c, "mfr": mfr, "certs": certs.len(), "trusted_cas": self.opts.trusted_cas.len()}));
            return Err((403, c));
        }
        let wire = b["inventory"].clone();
        let virt = &wire["virt"];
        if !self.opts.allow_vm
            && (virt["hypervisor_bit"] == true
                || virt["vm_vendor_class"] == "vm"
                || virt["wsl"] == true)
        {
            return Err((403, "vm_detected"));
        }
        let fp = inv::fingerprint(&wire).map_err(|_| (422, "inventory_invalid"))?;
        if inv::find_forbidden(&wire).is_some() {
            return Err((422, "inventory_invalid"));
        }
        if b["fp"]["all"].as_str() != Some(fp.fp_all.as_str()) {
            return Err((422, "inventory_fp_mismatch"));
        }
        let secret = ob_core::crypto::random::<32>();
        let cred = make_credential(
            &ek,
            &name(&ak),
            &secret,
            &ob_core::crypto::random::<32>(),
            &ob_core::crypto::random::<32>(),
        )
        .map_err(|_| (500, "internal_error"))?;
        let reg_session = b64(&ob_core::crypto::random::<16>());
        let nonce = b64(&ob_core::crypto::random::<32>());
        self.st.lock().unwrap().sessions.insert(
            reg_session.clone(),
            Session {
                ek_tpmt: ek,
                ak_tpmt: ak,
                secret,
                nonce: nonce.clone(),
                wire,
            },
        );
        Ok((
            200,
            json!({"reg_session": reg_session, "nonce": nonce, "expires_in": 120, "credential_blob": b64(&cred.credential_blob), "encrypted_secret": b64(&cred.encrypted_secret), "pcrs": PCRS, "server_time": now()}),
        ))
    }

    fn register_finish(&self, b: &Value) -> Result<(u16, Value), (u16, &'static str)> {
        let rs = b["reg_session"].as_str().unwrap_or("");
        let s = self
            .st
            .lock()
            .unwrap()
            .sessions
            .remove(rs)
            .ok_or((410, "reg_session_gone"))?;
        let secret =
            b64d(b["secret"].as_str().unwrap_or("")).map_err(|_| (403, "credential_mismatch"))?;
        if !ct_eq(&secret, &s.secret) {
            return Err((403, "credential_mismatch"));
        }
        let dsk = b64d(b["dsk"]["pub"].as_str().unwrap_or("")).map_err(|_| (422, "dsk_invalid"))?;
        let c = &b["dsk"]["certify"];
        let cert_extra = proto::certify_extra(rs, &s.nonce).unwrap();
        let r = verify_certify(
            &b64d(c["attest"].as_str().unwrap_or("")).unwrap_or_default(),
            &b64d(c["sig"].as_str().unwrap_or("")).unwrap_or_default(),
            &s.ak_tpmt,
            &cert_extra,
            &dsk,
        );
        if r != "ok" {
            self.event("certify_failed", json!(r));
            return Err((422, "dsk_invalid"));
        }
        let q = &b["quote"];
        let pcr_vals: Vec<(u8, Vec<u8>)> = q["pcr_values"]
            .as_array()
            .map(|a| {
                a.iter()
                    .zip(PCRS)
                    .map(|(v, i)| (i, hex::decode(v.as_str().unwrap_or("")).unwrap_or_default()))
                    .collect()
            })
            .unwrap_or_default();
        let extra = proto::reg_extra(
            rs,
            &s.nonce,
            &inv::wire_digest(&s.wire).unwrap(),
            &name(&dsk),
            &name(&s.ak_tpmt),
        )
        .unwrap();
        let r = verify_quote(
            &b64d(q["attest"].as_str().unwrap_or("")).unwrap_or_default(),
            &b64d(q["sig"].as_str().unwrap_or("")).unwrap_or_default(),
            &s.ak_tpmt,
            &extra,
            &pcr_vals,
            &PCRS,
        );
        if r != "ok" {
            self.event("quote_failed", json!(r));
            return Err((403, "quote_invalid"));
        }
        // W4 (1.0.11): the TCG log replayed into the VERIFIED quote; the verdict is recorded (the E2E reads it), not enforced
        let quoted: Vec<Vec<u8>> = pcr_vals.iter().map(|(_, v)| v.clone()).collect();
        let verdict = crate::tcg_judge(b.get("tcg_log"), &PCRS, &quoted);
        self.event(
            "tcg_log",
            json!({"status": verdict, "size": b["tcg_log"]["size"]}),
        );
        let ek_hash = sha256_hex(&TpmtRsa::parse(&s.ek_tpmt).unwrap().spki());
        let device_id = regno::device_id_of(&self.k_device, &ek_hash);
        let reg_number = regno::reg_number(&self.k_device, &device_id);
        let fp_all = inv::fingerprint(&s.wire)
            .map(|f| f.fp_all)
            .unwrap_or_default();
        let created = {
            let mut st = self.st.lock().unwrap();
            let created = !st.devices.contains_key(&device_id);
            st.devices.insert(
                device_id.clone(),
                Device {
                    device_id: device_id.clone(),
                    reg_number: reg_number.clone(),
                    dsk_tpmt: dsk,
                    ak_tpmt: s.ak_tpmt.clone(),
                    local_port: None,
                    tx: None,
                    conn_n: String::new(),
                    fp_all,
                    tamper: None,
                },
            );
            created
        };
        self.event(
            "registered",
            json!({"device_id": device_id, "created": created}),
        );
        Ok((
            if created { 201 } else { 200 },
            json!({"device_id": device_id, "reg_number": reg_number, "trust_level": "desktop_attested", "status": "active", "created": created, "drift": {"hard": [], "soft": [], "signal": []}, "config": self.config_doc(), "server_time": now()}),
        ))
    }

    async fn http(
        self: &Arc<Self>,
        method: &str,
        path: &str,
        h: &HashMap<String, String>,
        body: &[u8],
    ) -> (u16, Value) {
        let parsed = || {
            cj::parse_strict(std::str::from_utf8(body).unwrap_or(""))
                .map_err(|_| (422u16, "bad_canonical"))
        };
        let route = path.split('?').next().unwrap_or("");
        // 1.0.8: the corporate proxy / WAF in front of demo.openbudget.uz answers 405 to a body without a Content-Type
        // (and to form-urlencoded binary). Every body-carrying API route must say application/json (or octet-stream).
        if matches!(method, "POST" | "PUT" | "PATCH") && route.starts_with("/api/") {
            let ct = h
                .get("content-type")
                .map(|v| v.to_ascii_lowercase())
                .unwrap_or_default();
            let mime = ct.split(';').next().unwrap_or("").trim();
            if mime != "application/json" && mime != "application/octet-stream" {
                self.event("waf_405", json!({"path": route, "content_type": ct}));
                return (
                    405,
                    json!({"error": {"code": "method_not_allowed", "message": "waf: content-type"}}),
                );
            }
            self.event("body_ct", json!({"path": route, "content_type": ct}));
        }
        let r: Result<(u16, Value), (u16, &'static str)> = match (method, route) {
            ("GET", "/api/desktop/v1/time") => Ok((200, json!({"server_time": now()}))),
            ("GET", "/api/desktop/v1/version") => {
                let arch = path.split("arch=").nth(1).and_then(|x| x.split('&').next()).unwrap_or("x64");
                self.event("version_check", json!(path));
                Ok((200, self.release_doc(arch)))
            }
            ("POST", "/api/desktop/v1/update/check") => self.verify_req(method, path, h, body).and_then(|dev| self.update_check(&dev, body)),
            ("POST", "/api/desktop/v1/update/report") => self.verify_req(method, path, h, body).and_then(|_| {
                let b = parsed()?;
                self.event("update_report", b);
                Ok((200, json!({"ok": true})))
            }),
            ("POST", "/api/desktop/v1/register/begin") => parsed().and_then(|b| self.register_begin(&b)),
            ("POST", "/api/desktop/v1/register/finish") => parsed().and_then(|b| self.register_finish(&b)),
            ("GET", "/api/desktop/v1/config") => self.verify_req(method, path, h, body).map(|_| (200, self.config_doc())),
            ("POST", "/api/desktop/v1/inventory") => self.verify_req(method, path, h, body).and_then(|dev| {
                let b = parsed()?;
                let fp = inv::fingerprint(&b["inventory"]).map_err(|_| (422, "inventory_invalid"))?;
                if b["fp"]["all"].as_str() != Some(fp.fp_all.as_str()) {
                    return Err((422, "inventory_fp_mismatch"));
                }
                if let Some(d) = self.st.lock().unwrap().devices.get_mut(&dev) {
                    d.fp_all = fp.fp_all.clone();
                }
                self.event("inventory", json!({"device_id": dev, "seq": b["seq"]}));
                Ok((200, json!({"status": "active", "drift": {"hard": [], "soft": [], "signal": []}})))
            }),
            ("POST", p) if p.starts_with("/api/desktop/v1/vote/intent/") => self.verify_req(method, path, h, body).and_then(|dev| {
                let b = parsed()?;
                let intent = &b["intent"];
                let offer = self.st.lock().unwrap().offers.remove(p).ok_or((410, "offer_gone"))?;
                for k in ["offer_id", "device_id", "initiative_id", "season_id", "n"] {
                    if intent[k] != offer[k] {
                        return Err((403, "offer_mismatch"));
                    }
                }
                let d = self.st.lock().unwrap().devices.get(&dev).map(|d| (d.dsk_tpmt.clone(), d.ak_tpmt.clone(), d.tx.is_some(), d.fp_all.clone())).ok_or((401, "device_unknown"))?;
                if !d.2 {
                    return Err((403, "device_offline"));
                }
                let k = TpmtRsa::parse(&d.0).unwrap();
                let wo = cj::without_sig(intent);
                let m = cj::message(proto::L_VOTE, &wo).map_err(|_| (422, "bad_canonical"))?;
                rs256_verify(&k.n, k.exponent, &m, &b64d(intent["sig"].as_str().unwrap_or("")).unwrap_or_default()).map_err(|_| (401, "bad_signature"))?;
                let q = &b["quote"];
                let pv: Vec<(u8, Vec<u8>)> = q["pcr_values"].as_array().map(|a| a.iter().zip(PCRS).map(|(v, i)| (i, hex::decode(v.as_str().unwrap_or("")).unwrap_or_default())).collect()).unwrap_or_default();
                let r = verify_quote(&b64d(q["attest"].as_str().unwrap_or("")).unwrap_or_default(), &b64d(q["sig"].as_str().unwrap_or("")).unwrap_or_default(), &d.1, &proto::vote_extra(&wo).unwrap(), &pv, &PCRS);
                if r != "ok" {
                    return Err((403, "quote_invalid"));
                }
                if intent["fp_all"].as_str() != Some(d.3.as_str()) {
                    return Err((403, "offer_mismatch"));
                }
                // TAMPER.md 2 / 5 (step 6a): shape, then the test policy
                let tamper = intent.get("tamper");
                if let Some(t) = tamper {
                    if let Err(why) = ob_core::tamper::validate(t) {
                        self.event("tamper_invalid", json!({"where": "intent", "why": why}));
                        return Err((422, "bad_schema"));
                    }
                }
                let approve = intent["approve"] == true;
                let blocked = self.blocked_signals(tamper);
                if !blocked.is_empty() {
                    let until = now() + 3_600_000;
                    self.event("error", json!({"path": "/api/desktop/v1/vote/intent", "code": "tamper_blocked", "signals": blocked}));
                    self.event("intent_refused", json!({"device_id": dev, "tamper": tamper}));
                    return Ok((403, json!({"error": {"code": "tamper_blocked", "message": "tamper_blocked", "details": {"signals": blocked, "until": until}}})));
                }
                self.event("intent", json!({"device_id": dev, "approve": approve, "offer_id": intent["offer_id"], "tamper": tamper}));
                // PROTOCOL.md 2.6: accepted intent -> straight to the site's 180 s confirm path (no phone, no code)
                Ok((200, if approve { json!({"status": "accepted", "next": "site_confirm", "expires_in": 180}) } else { json!({"status": "declined", "next": "none"}) }))
            }),
            ("POST", "/api/desktop/v1/revoke") => self.verify_req(method, path, h, body).map(|dev| {
                self.event("app_revoke", json!(dev));
                (200, json!({"unpaired": 1}))
            }),
            // ---------------- test control
            // the SITE side of LOCAL-PORT.md 6 (site/link/begin -> local port -> site/link/finish), simulated by the mock
            ("POST", "/mock/link") => {
                let origin = path.split("origin=").nth(1).map(|o| o.split('&').next().unwrap_or("").replace("%3A", ":").replace("%2F", "/")).unwrap_or_else(|| "https://openbudget.uz".into());
                self.site_link(&origin).await
            }
            // site/link/begin {prefer: url_scheme} of PROTOCOL 4.4, simulated: a one-time link and its obvote:// URL
            ("POST", "/mock/link-url") => {
                let (l, c) = (b64(&ob_core::crypto::random::<16>()), b64(&ob_core::crypto::random::<32>()));
                self.st.lock().unwrap().links.insert(l.clone(), (c.clone(), "pending".into()));
                let base = format!("http://{}", h.get("host").cloned().unwrap_or_default());
                let url = format!("obvote://link?l={l}&c={c}&b={}", ob_core::local::url::base_tag(&base));
                Ok((200, json!({"mode": "url_scheme", "link_id": l, "challenge": c, "url": url, "expires_in": 60})))
            }
            ("POST", "/mock/offer") => self.push_offer().map(|o| (200, o)),
            ("POST", "/mock/revoke") => self.push_revoke().map(|o| (200, o)),
            // 1.0.10 (d): the server's `update_required` frame (the policy row says `min_version`); the app re-reads the signed manifest
            ("POST", "/mock/update-required") => self.online().ok_or((403, "device_offline")).map(|(_, tx, _)| {
                let _ = tx.send(json!({"t": "update_required", "min_version": self.opts.min_version}).to_string());
                (200, json!({"sent": true}))
            }),
            ("POST", "/mock/ws-down") => {
                let st = path.split("status=").nth(1).and_then(|x| x.split('&').next()).and_then(|x| x.parse().ok()).unwrap_or(502u16);
                self.ws_down.store(st, std::sync::atomic::Ordering::Relaxed);
                Ok((200, json!({"ws_down": st})))
            }
            ("POST", "/mock/ws-up") => {
                self.ws_down.store(0, std::sync::atomic::Ordering::Relaxed);
                Ok((200, json!({"ws_down": 0})))
            }
            ("GET", "/mock/state") => {
                let st = self.st.lock().unwrap();
                let devs: Vec<Value> = st.devices.values().map(|d| json!({"device_id": d.device_id, "reg_number": d.reg_number, "local_port": d.local_port, "online": d.tx.is_some(), "tamper": d.tamper})).collect();
                Ok((200, json!({"devices": devs, "events": st.events})))
            }
            _ => Err((404, "bad_request")),
        };
        match r {
            Ok(x) => x,
            Err((code, err)) => {
                self.event("error", json!({"path": route, "code": err}));
                (code, json!({"error": {"code": err, "message": err}}))
            }
        }
    }

    /// Simulated site: one-time challenge, the app's port from its signed hello, `hello` + `link` over ws://127.0.0.1:<port>
    /// with the given Origin, then the server check of `link_result` (RS256 with the registered DSK, same device, fresh ts).
    async fn site_link(&self, origin: &str) -> Result<(u16, Value), (u16, &'static str)> {
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        let (dev, port, dsk) = {
            let st = self.st.lock().unwrap();
            st.devices
                .values()
                .find(|d| d.tx.is_some())
                .map(|d| (d.device_id.clone(), d.local_port, d.dsk_tpmt.clone()))
                .ok_or((409, "not_linked"))?
        };
        let port = port.ok_or((409, "not_linked"))?;
        let ch = b64(&ob_core::crypto::random::<32>());
        let mut req = format!("ws://127.0.0.1:{port}/ob-local/v1")
            .into_client_request()
            .map_err(|_| (500, "internal_error"))?;
        req.headers_mut()
            .insert("Origin", origin.parse().map_err(|_| (400, "bad_request"))?);
        req.headers_mut()
            .insert("Sec-WebSocket-Protocol", "ob-local.v1".parse().unwrap());
        let tcp = TcpStream::connect(("127.0.0.1", port))
            .await
            .map_err(|_| (409, "not_linked"))?;
        let (mut ws, _) = match tokio_tungstenite::client_async(req, tcp).await {
            Ok(x) => x,
            Err(e) => {
                self.event(
                    "link_refused",
                    json!({"origin": origin, "why": e.to_string()}),
                );
                return Ok((200, json!({"linked": false, "why": "handshake_refused"})));
            }
        };
        let mut reply = Value::Null;
        for m in [
            json!({"t": "hello", "proto": 1}),
            json!({"t": "link", "challenge": ch}),
        ] {
            let _ = ws.send(Message::text(m.to_string())).await;
            reply = match tokio::time::timeout(std::time::Duration::from_secs(10), ws.next()).await
            {
                Ok(Some(Ok(Message::Text(t)))) => {
                    serde_json::from_str(t.as_str()).unwrap_or(Value::Null)
                }
                _ => Value::Null,
            };
        }
        let _ = ws.close(None).await;
        if reply["t"] != "link_result" {
            self.event("link_failed", json!({"reply": reply}));
            return Ok((200, json!({"linked": false, "why": reply["code"]})));
        }
        let k = TpmtRsa::parse(&dsk).unwrap();
        let ts = reply["ts"].as_u64().unwrap_or(0);
        let m = cj::message(proto::L_LINK, &proto::link_doc(&dev, &ch, ts)).unwrap();
        let ok = reply["device_id"] == dev.as_str()
            && now().abs_diff(ts) < 60_000
            && rs256_verify(
                &k.n,
                k.exponent,
                &m,
                &b64d(reply["sig"].as_str().unwrap_or("")).unwrap_or_default(),
            )
            .is_ok();
        self.event(
            "site_link",
            json!({"device_id": dev, "port": port, "verified": ok}),
        );
        Ok((200, json!({"linked": ok, "device_id": dev})))
    }

    fn online(&self) -> Option<(String, mpsc::UnboundedSender<String>, String)> {
        self.st.lock().unwrap().devices.values().find_map(|d| {
            d.tx.clone()
                .map(|t| (d.device_id.clone(), t, d.conn_n.clone()))
        })
    }

    fn push_offer(&self) -> Result<Value, (u16, &'static str)> {
        let (dev, tx, _) = self.online().ok_or((403, "device_offline"))?;
        let token = b64(&ob_core::crypto::random::<24>());
        let url = format!("/api/desktop/v1/vote/intent/{token}");
        let o = self.sign_srv(
            "ob.dk.offer.v1",
            json!({"typ": "dk-vote-offer-1", "kid": SRV_KID, "offer_id": b64(&ob_core::crypto::random::<16>()), "device_id": dev, "initiative_id": "0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b",
                "season_id": "0192f0e1-d2c3-7b4a-9f8e-7d6c5b4a3f2e", "title": "Mahalla bolalar maydonchasini ta'mirlash", "intent_url": url, "n": b64(&ob_core::crypto::random::<32>()), "issued_at": now(), "expires_at": now() + 120_000}),
        );
        self.st.lock().unwrap().offers.insert(url, o.clone());
        let _ = tx.send(json!({"t": "vote_offer", "offer": o}).to_string());
        self.event("offer_sent", json!(o["offer_id"]));
        Ok(o)
    }

    fn push_revoke(&self) -> Result<Value, (u16, &'static str)> {
        let (dev, tx, n) = self.online().ok_or((403, "device_offline"))?;
        let r = self.sign_srv("ob.dk.revoke.v1", json!({"typ": "dk-revoke-1", "kid": SRV_KID, "device_id": dev, "reason": "staff_revoked", "issued_at": now(), "n": n}));
        let _ = tx.send(json!({"t": "revoke", "revoke": r}).to_string());
        Ok(r)
    }

    async fn ws(self: &Arc<Self>, stream: TcpStream) {
        use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
        #[allow(clippy::result_large_err)]
        let cb = |req: &Request, mut resp: Response| -> Result<Response, ErrorResponse> {
            let ok = req
                .headers()
                .get("Sec-WebSocket-Protocol")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.split(',').any(|p| p.trim() == "ob-dk.v1"));
            if ok {
                resp.headers_mut()
                    .insert("Sec-WebSocket-Protocol", "ob-dk.v1".parse().unwrap());
            }
            Ok(resp)
        };
        let Ok(mut ws) = tokio_tungstenite::accept_hdr_async(stream, cb).await else {
            return;
        };
        let n = b64(&ob_core::crypto::random::<32>());
        let _ = ws
            .send(Message::text(
                json!({"t": "challenge", "proto": 1, "n": n, "server_time": now()}).to_string(),
            ))
            .await;
        let hello = match tokio::time::timeout(std::time::Duration::from_secs(10), ws.next()).await
        {
            Ok(Some(Ok(Message::Text(t)))) => cj::parse_strict(t.as_str()).unwrap_or(Value::Null),
            _ => return,
        };
        let dev = hello["device_id"].as_str().unwrap_or("").to_string();
        let dsk = self
            .st
            .lock()
            .unwrap()
            .devices
            .get(&dev)
            .map(|d| d.dsk_tpmt.clone());
        let Some(dsk) = dsk else {
            let _ = ws
                .close(Some(tokio_tungstenite::tungstenite::protocol::CloseFrame {
                    code: 4404.into(),
                    reason: "device_unknown".into(),
                }))
                .await;
            return;
        };
        let k = TpmtRsa::parse(&dsk).unwrap();
        let sigok = hello["n"] == n.as_str()
            && cj::message(proto::L_HELLO, &cj::without_sig(&hello))
                .ok()
                .is_some_and(|m| {
                    rs256_verify(
                        &k.n,
                        k.exponent,
                        &m,
                        &b64d(hello["sig"].as_str().unwrap_or("")).unwrap_or_default(),
                    )
                    .is_ok()
                });
        if !sigok {
            self.event("hello_rejected", json!(dev));
            let _ = ws
                .close(Some(tokio_tungstenite::tungstenite::protocol::CloseFrame {
                    code: 4401.into(),
                    reason: "bad_signature".into(),
                }))
                .await;
            return;
        }
        let (tx, mut rx) = mpsc::unbounded_channel::<String>();
        let local_port = hello["local_port"]
            .as_u64()
            .filter(|p| (1024..=65535).contains(p))
            .map(|p| p as u16);
        {
            let mut st = self.st.lock().unwrap();
            let d = st.devices.get_mut(&dev).unwrap();
            d.tx = Some(tx);
            d.conn_n = n.clone();
            d.local_port = local_port;
        }
        self.event(
            "ws_ready",
            json!({"device_id": dev, "local_port": local_port}),
        );
        let mut n_next = b64(&ob_core::crypto::random::<32>());
        let _ = ws.send(Message::text(json!({"t": "ready", "conn_id": b64(&ob_core::crypto::random::<16>()), "hb_s": self.opts.hb_s, "presence_ttl_s": self.opts.hb_s * 3, "n_next": n_next, "server_time": now(), "status": "active"}).to_string())).await;
        let mut seq = 0u64;
        loop {
            tokio::select! {
                out = rx.recv() => match out { Some(m) => { if ws.send(Message::text(m)).await.is_err() { break; } } None => break },
                m = tokio::time::timeout(std::time::Duration::from_secs(self.opts.hb_s * 3), ws.next()) => {
                    let f = match m { Ok(Some(Ok(Message::Text(t)))) => cj::parse_strict(t.as_str()).unwrap_or(Value::Null), _ => break };
                    if f["t"] == "link_claim" {
                        // PROTOCOL 4.4 step 5 (test subset): link pending + challenge, reg of this connection, DSK signature
                        let lid = f["link_id"].as_str().unwrap_or("").to_string();
                        let doc = proto::link_claim_doc(&lid, f["challenge"].as_str().unwrap_or(""), f["reg"].as_str().unwrap_or(""), f["ts"].as_u64().unwrap_or(0));
                        let sig_ok = cj::message(proto::L_LINK_CLAIM, &doc).ok().is_some_and(|m| rs256_verify(&k.n, k.exponent, &m, &b64d(f["sig"].as_str().unwrap_or("")).unwrap_or_default()).is_ok());
                        let (code, reason) = {
                            let mut st = self.st.lock().unwrap();
                            let reg = st.devices.get(&dev).map(|d| d.reg_number.clone()).unwrap_or_default();
                            match st.links.get_mut(&lid) {
                                None => (Some("link_gone"), Some("unknown")),
                                Some((_, status)) if status != "pending" => (Some("link_gone"), Some("used")),
                                Some((ch, status)) => {
                                    let r = if f["challenge"] != ch.as_str() { (Some("link_gone"), Some("challenge_mismatch")) }
                                        else if f["reg"] != reg.as_str() { (Some("bad_signature"), Some("reg_mismatch")) }
                                        else if now().abs_diff(f["ts"].as_u64().unwrap_or(0)) > 30_000 { (Some("clock_skew"), None) }
                                        else if !sig_ok { (Some("bad_signature"), None) }
                                        else { (None, None) };
                                    *status = if r.0.is_none() { "linked".into() } else { "failed".into() };
                                    r
                                }
                            }
                        };
                        let mut ack = json!({"t": "link_claim_ack", "link_id": lid, "result": if code.is_none() { "linked" } else { "failed" }});
                        if let Some(c) = code { ack["code"] = json!(c); }
                        if let Some(r) = reason { ack["reason"] = json!(r); }
                        self.event("link_claim", json!({"device_id": dev, "link_id": lid, "result": ack["result"], "code": code, "reason": reason}));
                        if ws.send(Message::text(ack.to_string())).await.is_err() { break; }
                        continue;
                    }
                    if f["t"] == "hb" {
                        let ok_sig = cj::message(proto::L_HB, &cj::without_sig(&f)).ok().is_some_and(|m| rs256_verify(&k.n, k.exponent, &m, &b64d(f["sig"].as_str().unwrap_or("")).unwrap_or_default()).is_ok());
                        if f["n"] != n_next.as_str() || f["seq"].as_u64() != Some(seq + 1) || !ok_sig {
                            self.event("hb_rejected", json!({"device_id": dev, "seq": f["seq"]}));
                            let _ = ws.close(Some(tokio_tungstenite::tungstenite::protocol::CloseFrame { code: 4401.into(), reason: "nonce_unknown".into() })).await;
                            break;
                        }
                        // TAMPER.md 2: tamper inside the signed hb; bad shape / order = bad_schema (close 4400)
                        let tamper = f.get("tamper").cloned();
                        if let Some(t) = &tamper {
                            if let Err(why) = ob_core::tamper::validate(t) {
                                self.event("tamper_invalid", json!({"where": "hb", "why": why}));
                                let _ = ws.close(Some(tokio_tungstenite::tungstenite::protocol::CloseFrame { code: 4400.into(), reason: "bad_schema".into() })).await;
                                break;
                            }
                        }
                        let changed = {
                            let mut st = self.st.lock().unwrap();
                            let d = st.devices.get_mut(&dev).unwrap();
                            let ch = seq == 0 || d.tamper != tamper;
                            d.tamper = tamper.clone();
                            ch
                        };
                        if changed {
                            // logged only when the set changes (TAMPER.md 5)
                            self.event(if tamper.is_some() { "hb_tamper" } else { "report_missing" }, json!({"device_id": dev, "tamper": tamper}));
                        }
                        seq += 1;
                        n_next = b64(&ob_core::crypto::random::<32>());
                        let mut ack = json!({"t": "hb_ack", "seq": seq, "n_next": n_next, "server_time": now()});
                        let blocked = self.blocked_signals(tamper.as_ref());
                        if !blocked.is_empty() {
                            ack["vote_block"] = json!({"signals": blocked, "until": now() + 3_600_000});
                        }
                        if ws.send(Message::text(ack.to_string())).await.is_err() { break; }
                        if seq == 1 { self.event("hb_chain_ok", json!(dev)); }
                    }
                }
            }
        }
        if let Some(d) = self.st.lock().unwrap().devices.get_mut(&dev) {
            d.tx = None;
        }
        self.event("ws_closed", json!(dev));
    }
}

async fn read_request(
    s: &mut TcpStream,
) -> Option<(String, String, HashMap<String, String>, Vec<u8>, bool)> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let head_end = loop {
        let mut peek = vec![0u8; 16384];
        let n = s.peek(&mut peek).await.ok()?;
        if n == 0 {
            return None;
        }
        if let Some(p) = peek[..n].windows(4).position(|w| w == b"\r\n\r\n") {
            break p + 4;
        }
        if n == peek.len() {
            return None;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    };
    let mut peek = vec![0u8; head_end];
    s.peek(&mut peek).await.ok()?;
    let text = String::from_utf8_lossy(&peek).to_string();
    let mut lines = text.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let (method, path) = (first.next()?.to_string(), first.next()?.to_string());
    let mut h = HashMap::new();
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            h.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let is_ws = h
        .get("upgrade")
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    if is_ws {
        return Some((method, path, h, vec![], true));
    }
    let mut head = vec![0u8; head_end];
    s.read_exact(&mut head).await.ok()?;
    let len: usize = h
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
        .min(512 * 1024);
    while buf.len() < len {
        let n = s.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    Some((method, path, h, buf, false))
}

pub async fn serve(mock: Arc<Mock>, addr: &str) -> std::io::Result<()> {
    let l = TcpListener::bind(addr).await?;
    eprintln!("ob-mock-gw listening on {addr}");
    loop {
        let (mut s, _) = l.accept().await?;
        let m = mock.clone();
        tokio::spawn(async move {
            let Some((method, path, h, body, ws)) = read_request(&mut s).await else {
                return;
            };
            if ws && path == "/api/desktop/v1/ws" {
                let down = m.ws_down.load(std::sync::atomic::Ordering::Relaxed);
                if down != 0 {
                    // the upgrade fails with an HTTP status (a proxy / the gateway while the backend restarts)
                    m.event("ws_refused", json!({"status": down}));
                    // a 4xx carries the code ONLY in `X-DK-Error` (empty body) and the wait in `Retry-After` (Windows 1.0.16)
                    let extra = if (400..500).contains(&down) {
                        "X-DK-Error: rate_limited\r\nRetry-After: 6\r\n"
                    } else {
                        ""
                    };
                    let r = format!(
                        "HTTP/1.1 {down} X\r\n{extra}Content-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = s.write_all(r.as_bytes()).await;
                    let _ = s.shutdown().await;
                    return;
                }
                m.ws(s).await;
                return;
            }
            if method == "GET" && path.starts_with("/api/desktop/v1/update/file/") {
                let r = match m.update_file(&path, &h) {
                    Ok(bytes) => {
                        let head = format!("HTTP/1.1 200 X\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nX-DK-Server-Time: {}\r\nConnection: close\r\n\r\n", bytes.len(), now());
                        let _ = s.write_all(head.as_bytes()).await;
                        let _ = s.write_all(&bytes).await;
                        let _ = s.shutdown().await;
                        return;
                    }
                    Err((code, err)) => (code, json!({"error": {"code": err, "message": err}})),
                };
                let body = r.1.to_string();
                let resp = format!("HTTP/1.1 {} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nX-DK-Server-Time: {}\r\nConnection: close\r\n\r\n{body}", r.0, body.len(), now());
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.shutdown().await;
                return;
            }
            let (code, v) = m.http(&method, &path, &h, &body).await;
            let payload = if code < 300 { json!({"data": v}) } else { v };
            let body = cj::canon(&payload).unwrap_or_else(|_| payload.to_string());
            let resp = format!("HTTP/1.1 {code} X\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nX-DK-Server-Time: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{body}", body.len(), now());
            let _ = s.write_all(resp.as_bytes()).await;
            let _ = s.shutdown().await;
        });
    }
}
