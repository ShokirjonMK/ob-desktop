//! Inventory `dk-inv-1`: raw -> wire (INV_SPEC), component projections, fingerprint and drift classification
//! (spec INVENTORY.md 4-7; executable reference `spec/tools/gen_vectors.mjs`, vectors `fingerprint.json`, `drift.json`).
//!
//! The RAW inventory holds serials/MACs/UUIDs in clear and therefore has no `Serialize`/`Display`: it only ever leaves the
//! process through [`to_wire`], where every H-class field becomes `<name>_h` = client hash (or null).
use crate::cj;
use crate::crypto::sha256_hex;
use crate::norm::{field_hash, n_disp, n_text};
use crate::{Error, Result};
use serde_json::{json, Map, Value};

#[derive(Clone, Copy)]
enum Spec {
    T,
    E,
    B,
    I,
    X,
    S,
    LI,
    H(&'static str, &'static str),
    Obj(&'static [(&'static str, Spec)]),
    List(&'static [(&'static str, Spec)]),
}
use Spec::*;

const PLATFORM: &[(&str, Spec)] = &[
    ("os", E),
    ("os_name", T),
    ("os_version", T),
    ("os_build", T),
    ("arch", E),
    ("kernel", T),
    ("distro_id", T),
    ("distro_version", T),
    ("distro_id_like", T),
];
const TPM: &[(&str, Spec)] = &[
    ("present", B),
    ("spec", T),
    ("manufacturer", T),
    ("vendor_string", T),
    ("fw_version", T),
    ("kind", E),
];
const FIRMWARE: &[(&str, Spec)] = &[
    ("vendor", T),
    ("version", T),
    ("date", T),
    ("uefi", B),
    ("secure_boot", B),
    ("smbios_uuid", H("uuid", "firmware.smbios_uuid")),
];
const SYSTEM: &[(&str, Spec)] = &[
    ("manufacturer", T),
    ("product", T),
    ("family", T),
    ("serial", H("serial", "system.serial")),
    ("chassis", E),
];
const BOARD: &[(&str, Spec)] = &[
    ("vendor", T),
    ("product", T),
    ("version", T),
    ("serial", H("serial", "board.serial")),
];
const CPU: &[(&str, Spec)] = &[
    ("vendor", T),
    ("model", T),
    ("family", I),
    ("model_id", I),
    ("stepping", I),
    ("cores", I),
    ("threads", I),
    ("id", H("serial", "cpu.id")),
];
const GPU: &[(&str, Spec)] = &[
    ("vendor_id", X),
    ("device_id", X),
    ("subsys_id", X),
    ("name", T),
    ("vram_mb", I),
    ("serial", H("serial", "gpu.serial")),
];
const RAM_MOD: &[(&str, Spec)] = &[
    ("slot", T),
    ("manufacturer", T),
    ("part", T),
    ("size_mb", I),
    ("speed_mts", I),
    ("serial", H("serial", "ram.modules.serial")),
];
const RAM: &[(&str, Spec)] = &[("total_mb", I), ("modules", List(RAM_MOD))];
const STORAGE: &[(&str, Spec)] = &[
    ("system", B),
    ("type", E),
    ("bus", T),
    ("model", T),
    ("size_gb", I),
    ("serial", H("serial", "storage.serial")),
    ("wwn", H("serial", "storage.wwn")),
];
const ADAPTER: &[(&str, Spec)] = &[
    ("kind", E),
    ("virtual", B),
    ("up", B),
    ("mac", H("mac", "network.adapters.mac")),
    ("perm_mac", H("mac", "network.adapters.perm_mac")),
];
const LAN: &[(&str, Spec)] = &[("ip", S), ("prefix", I)];
const NETWORK: &[(&str, Spec)] = &[("adapters", List(ADAPTER)), ("lan", List(LAN))];
const DISPLAY: &[(&str, Spec)] = &[
    ("manufacturer", T),
    ("product_code", T),
    ("size_cm", LI),
    ("resolution", S),
    ("internal", B),
    ("serial", H("serial", "displays.serial")),
];
const PERIPHERAL: &[(&str, Spec)] = &[
    ("bus", E),
    ("class", X),
    ("vid", X),
    ("pid", X),
    ("serial", H("serial", "peripherals.serial")),
];
const VIRT: &[(&str, Spec)] = &[
    ("hypervisor_bit", B),
    ("hypervisor_vendor", T),
    ("vm_vendor_class", E),
    ("container", B),
    ("wsl", B),
    ("remote_session", B),
    ("emulation", E),
];
const IDS: &[(&str, Spec)] = &[
    ("machine_guid", H("uuid", "ids.machine_guid")),
    ("machine_id", H("hexid", "ids.machine_id")),
];
const SECTIONS: &[(&str, Spec)] = &[
    ("platform", Obj(PLATFORM)),
    ("tpm", Obj(TPM)),
    ("firmware", Obj(FIRMWARE)),
    ("system", Obj(SYSTEM)),
    ("board", Obj(BOARD)),
    ("cpu", List(CPU)),
    ("gpu", List(GPU)),
    ("ram", Obj(RAM)),
    ("storage", List(STORAGE)),
    ("network", Obj(NETWORK)),
    ("displays", List(DISPLAY)),
    ("peripherals", List(PERIPHERAL)),
    ("virt", Obj(VIRT)),
    ("ids", Obj(IDS)),
];

/// Max canonical size of a wire inventory.
pub const MAX_WIRE_BYTES: usize = 64 * 1024;

/// Raw inventory (clear serials). Deliberately not serialisable, Debug is redacted.
pub struct RawInventory(pub Value);

impl std::fmt::Debug for RawInventory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RawInventory(<redacted>)")
    }
}

fn as_text(v: &Value) -> Option<String> {
    match v {
        Value::Null => None,
        Value::String(s) => Some(s.clone()),
        other => Some(other.to_string()),
    }
}

fn wire_value(spec: Spec, v: &Value) -> Result<Value> {
    Ok(match spec {
        H(typ, path) => match field_hash(path, typ, as_text(v).as_deref()) {
            Some(h) => Value::String(h),
            None => Value::Null,
        },
        T => match as_text(v) {
            Some(s) if n_text(&s).is_some() => Value::String(n_disp(&s)),
            _ => Value::Null,
        },
        X => match as_text(v) {
            Some(s) => Value::String(s.to_lowercase()),
            None => Value::Null,
        },
        Obj(fields) => wire_obj(fields, v)?,
        List(fields) => Value::Array(
            v.as_array()
                .ok_or_else(|| Error::Protocol("inventory: list expected".into()))?
                .iter()
                .map(|x| wire_obj(fields, x))
                .collect::<Result<_>>()?,
        ),
        E | B | I | S | LI => v.clone(),
    })
}

fn wire_obj(fields: &[(&str, Spec)], raw: &Value) -> Result<Value> {
    let m = raw
        .as_object()
        .ok_or_else(|| Error::Protocol("inventory: object expected".into()))?;
    let mut out = Map::new();
    for (k, spec) in fields {
        if let Some(v) = m.get(*k) {
            let key = if matches!(spec, H(..)) {
                format!("{k}_h")
            } else {
                (*k).to_string()
            };
            out.insert(key, wire_value(*spec, v)?);
        }
    }
    if let Some(unknown) = m.keys().find(|k| !fields.iter().any(|(f, _)| f == k)) {
        return Err(Error::Protocol(format!(
            "unknown inventory field {unknown}"
        )));
    }
    Ok(Value::Object(out))
}

/// raw -> wire (`dk-inv-1`). Unknown fields are an error (allowlist).
pub fn to_wire(raw: &RawInventory) -> Result<Value> {
    let r = raw
        .0
        .as_object()
        .ok_or_else(|| Error::Protocol("inventory: object expected".into()))?;
    let mut w = Map::new();
    w.insert("schema".into(), json!("dk-inv-1"));
    w.insert(
        "collected_at".into(),
        r.get("collected_at").cloned().unwrap_or(Value::Null),
    );
    for (sec, spec) in SECTIONS {
        if let Some(v) = r.get(*sec) {
            w.insert((*sec).to_string(), wire_value(*spec, v)?);
        }
    }
    if let Some(unknown) = r
        .keys()
        .find(|k| *k != "collected_at" && !SECTIONS.iter().any(|(s, _)| s == k))
    {
        return Err(Error::Protocol(format!(
            "unknown inventory section {unknown}"
        )));
    }
    let w = Value::Object(w);
    let c = cj::canon(&w)?;
    if c.len() > MAX_WIRE_BYTES {
        return Err(Error::Protocol("inventory too large".into()));
    }
    Ok(w)
}

/// `hex(SHA-256(OB-CJ1(wire)))` (the `inv` member of the registration binding document).
pub fn wire_digest(wire: &Value) -> Result<String> {
    Ok(sha256_hex(cj::canon(wire)?.as_bytes()))
}

// ------------------------------------------------------------------------------------------------ fingerprint

pub const COMPONENT_NAMES: [&str; 22] = [
    "bios",
    "board",
    "cpu",
    "disk",
    "gpu",
    "lan",
    "machine_id",
    "manufacturer",
    "model",
    "net",
    "os",
    "os_build",
    "ram",
    "remote",
    "screen",
    "secure_boot",
    "serial",
    "sysdisk",
    "tpm_fw",
    "tpm_mfr",
    "usb",
    "virt",
];
pub const DEFAULT_HARD: [&str; 8] = [
    "board",
    "cpu",
    "manufacturer",
    "model",
    "os",
    "serial",
    "sysdisk",
    "tpm_mfr",
];
pub const DEFAULT_SOFT: [&str; 9] = [
    "bios", "disk", "gpu", "net", "os_build", "ram", "screen", "tpm_fw", "usb",
];

fn nn(v: Option<&Value>) -> Value {
    v.cloned().unwrap_or(Value::Null)
}
fn tx(v: Option<&Value>) -> Value {
    match v.and_then(as_text) {
        Some(s) => n_text(&s).map(Value::String).unwrap_or(Value::Null),
        None => Value::Null,
    }
}
fn sc(a: Vec<Value>) -> Value {
    if a.iter().all(Value::is_null) {
        Value::Null
    } else {
        Value::Array(a)
    }
}
fn sortc(mut list: Vec<Value>) -> Result<Value> {
    let mut keyed: Vec<(String, Value)> = list
        .drain(..)
        .map(|x| cj::canon(&x).map(|c| (c, x)))
        .collect::<std::result::Result<_, _>>()?;
    keyed.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(Value::Array(keyed.into_iter().map(|(_, v)| v).collect()))
}

/// `/24` (IPv4) or `/64` (IPv6) prefix text exactly as the reference does; None for malformed input.
pub fn lan_prefix(ip: &str) -> Option<String> {
    let parts: Vec<&str> = ip.split('.').collect();
    if parts.len() == 4
        && parts
            .iter()
            .all(|p| (1..=3).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit()))
    {
        let n: Vec<u32> = parts.iter().map(|p| p.parse().unwrap_or(0)).collect();
        return Some(format!("{}.{}.{}.0/24", n[0], n[1], n[2]));
    }
    if ip.is_empty()
        || !ip.bytes().all(|b| b.is_ascii_hexdigit() || b == b':')
        || ip.matches("::").count() > 1
    {
        return None;
    }
    let groups: Vec<String> = if let Some((l, r)) = ip.split_once("::") {
        let lv: Vec<&str> = if l.is_empty() {
            vec![]
        } else {
            l.split(':').collect()
        };
        let rv: Vec<&str> = if r.is_empty() {
            vec![]
        } else {
            r.split(':').collect()
        };
        if lv.len() + rv.len() > 8 {
            return None;
        }
        let mut g: Vec<String> = lv.iter().map(|s| s.to_string()).collect();
        g.extend(std::iter::repeat_n(
            "0".to_string(),
            8 - lv.len() - rv.len(),
        ));
        g.extend(rv.iter().map(|s| s.to_string()));
        g
    } else {
        ip.split(':').map(String::from).collect()
    };
    if groups.len() != 8 || groups.iter().any(|g| g.is_empty() || g.len() > 4) {
        return None;
    }
    let first: Vec<String> = groups[..4]
        .iter()
        .map(|g| format!("{:x}", u32::from_str_radix(g, 16).unwrap_or(0)))
        .collect();
    Some(format!("{}::/64", first.join(":")))
}

fn obj<'a>(w: &'a Value, k: &str) -> Option<&'a Map<String, Value>> {
    w.get(k).and_then(Value::as_object)
}
fn arr<'a>(w: &'a Value, k: &str) -> Option<&'a Vec<Value>> {
    w.get(k).and_then(Value::as_array)
}

/// Component projection (INVENTORY.md 5.2). Null = component absent.
pub fn projection(w: &Value, name: &str) -> Result<Value> {
    let o = |sec: &str, k: &str| obj(w, sec).and_then(|m| m.get(k));
    Ok(match name {
        "manufacturer" => obj(w, "system")
            .map(|_| sc(vec![tx(o("system", "manufacturer"))]))
            .unwrap_or(Value::Null),
        "model" => obj(w, "system")
            .map(|_| sc(vec![tx(o("system", "product"))]))
            .unwrap_or(Value::Null),
        "board" => obj(w, "board")
            .map(|_| {
                sc(vec![
                    tx(o("board", "vendor")),
                    tx(o("board", "product")),
                    nn(o("board", "serial_h")),
                ])
            })
            .unwrap_or(Value::Null),
        "serial" => sc(vec![
            nn(o("firmware", "smbios_uuid_h")),
            nn(o("system", "serial_h")),
        ]),
        "cpu" => match arr(w, "cpu") {
            Some(a) => sortc(
                a.iter()
                    .map(|c| {
                        json!([
                            tx(c.get("vendor")),
                            tx(c.get("model")),
                            nn(c.get("family")),
                            nn(c.get("model_id")),
                            nn(c.get("stepping")),
                            nn(c.get("cores")),
                            nn(c.get("threads")),
                            nn(c.get("id_h"))
                        ])
                    })
                    .collect(),
            )?,
            None => Value::Null,
        },
        "os" => obj(w, "platform")
            .map(|_| sc(vec![nn(o("platform", "os")), nn(o("platform", "arch"))]))
            .unwrap_or(Value::Null),
        "tpm_mfr" => obj(w, "tpm")
            .map(|_| sc(vec![tx(o("tpm", "manufacturer")), nn(o("tpm", "kind"))]))
            .unwrap_or(Value::Null),
        "sysdisk" => match arr(w, "storage") {
            Some(a) => {
                let s: Vec<&Value> = a
                    .iter()
                    .filter(|x| x.get("system") == Some(&Value::Bool(true)))
                    .collect();
                if s.len() == 1 {
                    json!([
                        tx(s[0].get("model")),
                        nn(s[0].get("serial_h")),
                        nn(s[0].get("type"))
                    ])
                } else {
                    Value::Null
                }
            }
            None => Value::Null,
        },
        "ram" => match obj(w, "ram") {
            Some(r) => {
                let mods = match r.get("modules").and_then(Value::as_array) {
                    Some(m) => sortc(
                        m.iter()
                            .map(|x| {
                                json!([
                                    tx(x.get("slot")),
                                    tx(x.get("manufacturer")),
                                    tx(x.get("part")),
                                    nn(x.get("size_mb")),
                                    nn(x.get("serial_h"))
                                ])
                            })
                            .collect(),
                    )?,
                    None => Value::Null,
                };
                json!([nn(r.get("total_mb")), mods])
            }
            None => Value::Null,
        },
        "gpu" => match arr(w, "gpu") {
            Some(a) => sortc(
                a.iter()
                    .map(|g| {
                        json!([
                            nn(g.get("vendor_id")),
                            nn(g.get("device_id")),
                            nn(g.get("subsys_id")),
                            nn(g.get("serial_h"))
                        ])
                    })
                    .collect(),
            )?,
            None => Value::Null,
        },
        "disk" => match arr(w, "storage") {
            Some(a) => sortc(
                a.iter()
                    .filter(|x| {
                        x.get("system") != Some(&Value::Bool(true))
                            && x.get("type") != Some(&json!("usb"))
                    })
                    .map(|d| {
                        json!([
                            tx(d.get("model")),
                            nn(d.get("serial_h")),
                            nn(d.get("type")),
                            nn(d.get("size_gb"))
                        ])
                    })
                    .collect(),
            )?,
            None => Value::Null,
        },
        "screen" => match arr(w, "displays") {
            Some(a) => sortc(
                a.iter()
                    .map(|d| {
                        json!([
                            tx(d.get("manufacturer")),
                            tx(d.get("product_code")),
                            nn(d.get("serial_h")),
                            nn(d.get("internal"))
                        ])
                    })
                    .collect(),
            )?,
            None => Value::Null,
        },
        "usb" => match arr(w, "peripherals") {
            Some(a) => sortc(
                a.iter()
                    .map(|p| {
                        json!([
                            nn(p.get("bus")),
                            nn(p.get("vid")),
                            nn(p.get("pid")),
                            nn(p.get("serial_h"))
                        ])
                    })
                    .collect(),
            )?,
            None => Value::Null,
        },
        "net" => match obj(w, "network")
            .and_then(|n| n.get("adapters"))
            .and_then(Value::as_array)
        {
            Some(a) => sortc(
                a.iter()
                    .filter(|x| x.get("virtual") != Some(&Value::Bool(true)))
                    .map(|x| {
                        let perm = nn(x.get("perm_mac_h"));
                        json!([
                            nn(x.get("kind")),
                            if perm.is_null() {
                                nn(x.get("mac_h"))
                            } else {
                                perm
                            }
                        ])
                    })
                    .collect(),
            )?,
            None => Value::Null,
        },
        "bios" => obj(w, "firmware")
            .map(|_| {
                sc(vec![
                    tx(o("firmware", "vendor")),
                    tx(o("firmware", "version")),
                    tx(o("firmware", "date")),
                ])
            })
            .unwrap_or(Value::Null),
        "os_build" => obj(w, "platform")
            .map(|_| {
                sc(vec![
                    tx(o("platform", "os_version")),
                    tx(o("platform", "os_build")),
                ])
            })
            .unwrap_or(Value::Null),
        "tpm_fw" => obj(w, "tpm")
            .map(|_| sc(vec![tx(o("tpm", "fw_version"))]))
            .unwrap_or(Value::Null),
        "lan" => match obj(w, "network")
            .and_then(|n| n.get("lan"))
            .and_then(Value::as_array)
        {
            Some(a) => sortc(
                a.iter()
                    .map(|l| {
                        json!([lan_prefix(
                            &as_text(l.get("ip").unwrap_or(&Value::Null))
                                .unwrap_or_else(|| "null".into())
                        )])
                    })
                    .collect(),
            )?,
            None => Value::Null,
        },
        "virt" => obj(w, "virt")
            .map(|_| {
                sc(vec![
                    nn(o("virt", "hypervisor_bit")),
                    tx(o("virt", "hypervisor_vendor")),
                    nn(o("virt", "vm_vendor_class")),
                    nn(o("virt", "container")),
                    nn(o("virt", "wsl")),
                    nn(o("virt", "emulation")),
                ])
            })
            .unwrap_or(Value::Null),
        "remote" => obj(w, "virt")
            .map(|_| sc(vec![nn(o("virt", "remote_session"))]))
            .unwrap_or(Value::Null),
        "machine_id" => obj(w, "ids")
            .map(|_| {
                sc(vec![
                    nn(o("ids", "machine_guid_h")),
                    nn(o("ids", "machine_id_h")),
                ])
            })
            .unwrap_or(Value::Null),
        "secure_boot" => obj(w, "firmware")
            .map(|_| {
                sc(vec![
                    nn(o("firmware", "uefi")),
                    nn(o("firmware", "secure_boot")),
                ])
            })
            .unwrap_or(Value::Null),
        _ => return Err(Error::Protocol(format!("unknown component {name}"))),
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fingerprint {
    /// name -> digest (None = component absent)
    pub components: Vec<(String, Option<String>)>,
    pub fp_all: String,
    pub fp_hard: String,
}

fn agg(tag: &str, names: &[&str], comps: &[(String, Option<String>)]) -> Result<String> {
    let mut ns: Vec<&str> = names.to_vec();
    ns.sort_unstable();
    let v: Vec<Value> = ns
        .iter()
        .map(|n| {
            json!([
                n,
                comps
                    .iter()
                    .find(|(k, _)| k == n)
                    .and_then(|(_, d)| d.clone())
            ])
        })
        .collect();
    Ok(sha256_hex(&cj::message(
        "ob.dk.fp.v1",
        &json!({"c": tag, "v": v}),
    )?))
}

pub fn fingerprint(wire: &Value) -> Result<Fingerprint> {
    let mut components = Vec::with_capacity(COMPONENT_NAMES.len());
    for n in COMPONENT_NAMES {
        let p = projection(wire, n)?;
        let d = if p.is_null() {
            None
        } else {
            Some(sha256_hex(&cj::message(
                "ob.dk.fp.v1",
                &json!({"c": n, "v": p}),
            )?))
        };
        components.push((n.to_string(), d));
    }
    let fp_all = agg("_all", &COMPONENT_NAMES, &components)?;
    let fp_hard = agg("_hard", &DEFAULT_HARD, &components)?;
    Ok(Fingerprint {
        components,
        fp_all,
        fp_hard,
    })
}

impl Fingerprint {
    /// The `fp` member of register/begin and inventory reports: `{"v":1,"components":{...},"all":...}`.
    pub fn to_wire(&self) -> Value {
        let mut c = Map::new();
        for (k, v) in &self.components {
            c.insert(
                k.clone(),
                v.clone().map(Value::String).unwrap_or(Value::Null),
            );
        }
        json!({"v": 1, "components": c, "all": self.fp_all})
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DriftPolicy {
    pub hard: Option<Vec<String>>,
    pub soft: Option<Vec<String>>,
    /// "hard" (default) | "soft"
    pub hard_missing: Option<String>,
    /// "quarantine" (default) | "flag"
    pub hard_action: Option<String>,
    pub soft_burst: Option<i64>,
    pub prior_soft_24h: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Drift {
    pub hard: Vec<String>,
    pub soft: Vec<String>,
    pub signal: Vec<String>,
    pub verdict: String,
    pub reason: Option<String>,
}

/// Drift classification of component digests (INVENTORY.md 7). The server decides; the client uses it for its own log/UI.
pub fn classify_drift(
    old: &[(String, Option<String>)],
    new: &[(String, Option<String>)],
    p: &DriftPolicy,
) -> Drift {
    let hard: Vec<String> = p
        .hard
        .clone()
        .unwrap_or_else(|| DEFAULT_HARD.iter().map(|s| s.to_string()).collect());
    let soft: Vec<String> = p
        .soft
        .clone()
        .unwrap_or_else(|| DEFAULT_SOFT.iter().map(|s| s.to_string()).collect());
    let mut names: Vec<&String> = old.iter().chain(new.iter()).map(|(k, _)| k).collect();
    names.sort();
    names.dedup();
    let get = |l: &[(String, Option<String>)], n: &str| {
        l.iter().find(|(k, _)| k == n).and_then(|(_, v)| v.clone())
    };
    let mut r = Drift {
        hard: vec![],
        soft: vec![],
        signal: vec![],
        verdict: "none".into(),
        reason: None,
    };
    for n in names {
        let (o, w) = (get(old, n), get(new, n));
        if o == w {
            continue;
        }
        if hard.contains(n) {
            match (&o, &w) {
                (Some(_), Some(_)) => r.hard.push(n.clone()),
                (Some(_), None) => {
                    if p.hard_missing.as_deref() == Some("soft") {
                        r.soft.push(n.clone())
                    } else {
                        r.hard.push(n.clone())
                    }
                }
                _ => r.soft.push(n.clone()),
            }
        } else if soft.contains(n) {
            r.soft.push(n.clone());
        } else {
            r.signal.push(n.clone());
        }
    }
    if !r.hard.is_empty() {
        r.verdict = if p.hard_action.as_deref().unwrap_or("quarantine") == "quarantine" {
            "quarantine".into()
        } else {
            "flag".into()
        };
        r.reason = Some("hard_drift".into());
    } else if !r.soft.is_empty() {
        let burst = p.soft_burst.unwrap_or(3);
        if burst > 0 && p.prior_soft_24h.unwrap_or(0) + r.soft.len() as i64 > burst {
            r.verdict = "quarantine".into();
            r.reason = Some("soft_burst".into());
        } else {
            r.verdict = "flag".into();
            r.reason = Some("soft_drift".into());
        }
    } else if !r.signal.is_empty() {
        r.verdict = "note".into();
        r.reason = Some("signal".into());
    }
    r
}

/// Fields that must never appear anywhere in an inventory (class X).
pub const FORBIDDEN_KEYS: &[&str] = &[
    "hostname",
    "computer_name",
    "username",
    "user",
    "path",
    "ssid",
    "software",
    "history",
    "gateway",
    "dns",
];

pub fn find_forbidden(v: &Value) -> Option<String> {
    match v {
        Value::Object(m) => m.iter().find_map(|(k, x)| {
            if FORBIDDEN_KEYS.contains(&k.as_str()) {
                Some(k.clone())
            } else {
                find_forbidden(x)
            }
        }),
        Value::Array(a) => a.iter().find_map(find_forbidden),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lan_prefixes() {
        assert_eq!(
            lan_prefix("192.168.001.23").as_deref(),
            Some("192.168.1.0/24")
        );
        assert_eq!(
            lan_prefix("fd12:3456:789a:1:a1b2:c3d4:e5f6:1").as_deref(),
            Some("fd12:3456:789a:1::/64")
        );
        assert_eq!(lan_prefix("fe80::1").as_deref(), Some("fe80:0:0:0::/64"));
        assert_eq!(lan_prefix("1::2::3"), None);
        assert_eq!(lan_prefix("x.y"), None);
    }

    #[test]
    fn unknown_fields_refused_and_raw_never_leaks() {
        let raw = RawInventory(
            json!({"collected_at": 1795651200000i64, "platform": {"os": "linux", "arch": "x64", "os_version": "24.04"}, "system": {"serial": "PF2ABCDE"}}),
        );
        let w = to_wire(&raw).unwrap();
        let t = w.to_string();
        assert!(!t.contains("PF2ABCDE") && t.contains("serial_h"));
        assert!(format!("{raw:?}").contains("redacted"));
        let bad = RawInventory(json!({"collected_at": 1, "system": {"hostname": "x"}}));
        assert!(to_wire(&bad).is_err());
    }
}
