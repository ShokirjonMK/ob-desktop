//! Read-only hardware/OS inventory for Linux as the RAW form of `dk-inv-1` (spec INVENTORY.md 3, INV_SPEC of
//! `spec/tools/gen_vectors.mjs`); `ob_core::inv::to_wire` turns it into the wire form (serials -> `*_h` hashes).
//!
//! Sources (world-readable unless noted): `/sys/class/dmi/id/*`, `/proc/cpuinfo` + CPUID, `/proc/meminfo`, `/sys/block/*` +
//! the udev database `/run/udev/data/b<maj>:<min>` (disk serial/WWN without root), `/sys/class/drm` (GPU, EDID),
//! `/sys/class/net` + getifaddrs, `/sys/bus/usb/devices`, `/etc/os-release`, `/etc/machine-id`, efivars SecureBoot.
//!
//! Root-only (0400): `product_uuid`, `product_serial`, `board_serial`, SMBIOS type 17 (RAM modules). Identity never depends on
//! them (TPM EK is the identity). They are read directly when the process can; otherwise the fields are absent (null).
//! Optional helper: the package's root oneshot `ob-companion dmi-snapshot` writes `/var/lib/ob-companion/dmi.json` with
//! HASHES ONLY; they are used solely for the local drift view, never sent (the wire hash must be computed from the raw value).
use crate::fs::{kv_lines, meaningful, Fs};
use ob_core::inv::RawInventory;
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;
use std::net::IpAddr;

pub const DMI_SNAPSHOT: &str = "var/lib/ob-companion/dmi.json";
const DMI: &str = "sys/class/dmi/id";
const SECURE_BOOT_VAR: &str =
    "sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c";

fn opt(v: Option<String>) -> Value {
    v.map(Value::String).unwrap_or(Value::Null)
}

/// SMBIOS chassis type (DMI `chassis_type`) -> desktop | laptop | tablet | server | other | unknown
pub fn chassis_class(code: &str) -> &'static str {
    match code.trim().parse::<u8>() {
        Ok(3 | 4 | 5 | 6 | 7 | 13 | 15 | 16 | 24 | 35) => "desktop",
        Ok(8 | 9 | 10 | 14 | 31 | 32) => "laptop",
        Ok(11 | 30) => "tablet",
        Ok(17 | 23 | 28 | 29) => "server",
        Ok(_) => "other",
        Err(_) => "unknown",
    }
}

fn os_release_kv(fs: &Fs) -> Vec<(String, String)> {
    fs.read("etc/os-release")
        .or_else(|| fs.read("usr/lib/os-release"))
        .map(|t| kv_lines(&t))
        .unwrap_or_default()
}

fn kv_get(kv: &[(String, String)], k: &str) -> String {
    kv.iter()
        .find(|(a, _)| a == k)
        .map(|(_, v)| v.clone())
        .unwrap_or_default()
}

/// os-release values (ID, VERSION_ID, PRETTY_NAME) + kernel.
pub fn os_release(fs: &Fs) -> (String, String, String) {
    let kv = os_release_kv(fs);
    (
        kv_get(&kv, "ID"),
        kv_get(&kv, "VERSION_ID"),
        kv_get(&kv, "PRETTY_NAME"),
    )
}

/// Max length of `platform.distro_id_like` (whole words only; the schema `text` limit is 256).
pub const ID_LIKE_MAX: usize = 128;

/// os-release `ID_LIKE` for `platform.distro_id_like` (INVENTORY.md 3, PROTOCOL 4.3): lowercased, space separated as
/// sent (e.g. Rocky / Alma `rhel centos fedora`), whitespace runs collapsed, non-printable characters dropped, cut at a
/// word boundary to [`ID_LIKE_MAX`]. Empty when absent; the server maps an unknown `ID` through it.
pub fn parse_id_like(raw: &str) -> String {
    let mut out = String::new();
    for w in raw.split_whitespace() {
        let w: String = w
            .chars()
            .filter(|c| !c.is_control())
            .flat_map(char::to_lowercase)
            .collect();
        if w.is_empty() {
            continue;
        }
        let add = w.chars().count() + usize::from(!out.is_empty());
        if out.chars().count() + add > ID_LIKE_MAX {
            break;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(&w);
    }
    out
}

/// `ID_LIKE` of this system ([`parse_id_like`]).
pub fn os_id_like(fs: &Fs) -> String {
    parse_id_like(&kv_get(&os_release_kv(fs), "ID_LIKE"))
}

/// Ubuntu release codename -> version (os-release `UBUNTU_CODENAME` of the derivatives). Only released versions: an unknown
/// codename leaves the derivative's own `VERSION_ID` (the server then refuses it: fail-closed).
pub fn ubuntu_codename_version(codename: &str) -> Option<&'static str> {
    Some(match codename.trim().to_ascii_lowercase().as_str() {
        "focal" => "20.04",
        "jammy" => "22.04",
        "kinetic" => "22.10",
        "lunar" => "23.04",
        "mantic" => "23.10",
        "noble" => "24.04",
        "oracular" => "24.10",
        "plucky" => "25.04",
        "questing" => "25.10",
        "resolute" => "26.04",
        _ => return None,
    })
}

/// 1.0.11 (M1): the version the server's OS allowlist (`desktop.os.allowed`, `<distro>:<VERSION_ID prefix>`) is matched with.
/// An Ubuntu DERIVATIVE (`ID` is not `ubuntu`, `ID_LIKE` names `ubuntu`: Linux Mint, Pop!_OS, Zorin, elementary, KDE neon)
/// carries its own `VERSION_ID` (Mint 22.1, Zorin 17) while the server maps it to the `ubuntu` row through `ID_LIKE`: the
/// Ubuntu BASE version is reported instead (`UBUNTU_VERSION_ID`, else `UBUNTU_CODENAME` mapped). Everything else (Ubuntu,
/// Debian, Kali, RHEL and its rebuilds, Fedora) reports `VERSION_ID` unchanged. `os_version` always keeps `VERSION_ID`.
pub fn allowlist_version(kv: &[(String, String)]) -> String {
    let ver = kv_get(kv, "VERSION_ID");
    let id = kv_get(kv, "ID").to_ascii_lowercase();
    let like = parse_id_like(&kv_get(kv, "ID_LIKE"));
    if id == "ubuntu" || !like.split(' ').any(|w| w == "ubuntu") {
        return ver;
    }
    let base = kv_get(kv, "UBUNTU_VERSION_ID");
    let base_ok = |v: &str| {
        let (a, b) = v.split_once('.').unwrap_or(("", ""));
        a.len() == 2 && b.len() == 2 && (a.bytes().chain(b.bytes())).all(|c| c.is_ascii_digit())
    };
    if base_ok(&base) {
        return base;
    }
    ubuntu_codename_version(&kv_get(kv, "UBUNTU_CODENAME"))
        .map(String::from)
        .unwrap_or(ver)
}

/// [`allowlist_version`] of this system.
pub fn os_allowlist_version(fs: &Fs) -> String {
    allowlist_version(&os_release_kv(fs))
}

pub fn platform(fs: &Fs) -> Value {
    let (id, ver, pretty) = os_release(fs);
    let like = os_id_like(fs);
    let base_ver = os_allowlist_version(fs);
    let kernel = fs.read("proc/sys/kernel/osrelease");
    json!({
        "os": "linux", "arch": crate::arch(), "os_name": if pretty.is_empty() { Value::Null } else { json!(pretty) },
        "os_version": if ver.is_empty() { Value::Null } else { json!(ver) }, "os_build": opt(kernel.clone()), "kernel": opt(kernel),
        "distro_id": if id.is_empty() { Value::Null } else { json!(id) }, "distro_version": if base_ver.is_empty() { Value::Null } else { json!(base_ver) },
        "distro_id_like": if like.is_empty() { Value::Null } else { json!(like) },
    })
}

/// `Some(true/false)` from the SecureBoot EFI variable (4 attribute bytes + 1 value byte); `None` on BIOS/unknown.
pub fn secure_boot(fs: &Fs) -> Option<bool> {
    fs.read_bytes(SECURE_BOOT_VAR, 16)?.get(4).map(|v| *v == 1)
}

fn dmi(fs: &Fs, f: &str) -> Option<String> {
    fs.read(&format!("{DMI}/{f}"))
}

/// SMBIOS type 17 (memory device) from `/sys/firmware/dmi/entries/17-*/raw` (root only). Raw form.
pub fn smbios_ram(fs: &Fs) -> Vec<Value> {
    fs.list("sys/firmware/dmi/entries")
        .into_iter()
        .filter(|e| e.starts_with("17-"))
        .filter_map(|e| fs.read_bytes(&format!("sys/firmware/dmi/entries/{e}/raw"), 4096))
        .filter_map(|r| parse_type17(&r))
        .collect()
}

/// Parse one SMBIOS type 17 structure (formatted area + strings). Empty slots (size 0) -> None.
pub fn parse_type17(raw: &[u8]) -> Option<Value> {
    if raw.len() < 0x1b || raw[0] != 17 {
        return None;
    }
    let len = raw[1] as usize;
    if raw.len() < len {
        return None;
    }
    let strings: Vec<String> = raw[len..]
        .split(|b| *b == 0)
        .take_while(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).to_string())
        .collect();
    let s = |idx: usize| -> Value {
        match raw.get(idx).copied() {
            Some(i) if i > 0 => opt(strings.get(i as usize - 1).cloned()),
            _ => Value::Null,
        }
    };
    let size_raw = u16::from_le_bytes([raw[0x0c], raw[0x0d]]);
    if size_raw == 0 || size_raw == 0xffff {
        return None;
    }
    let size_mb = if size_raw == 0x7fff && len >= 0x20 {
        u32::from_le_bytes([raw[0x1c], raw[0x1d], raw[0x1e], raw[0x1f]]) as u64
    } else if size_raw & 0x8000 != 0 {
        ((size_raw & 0x7fff) as u64) / 1024
    } else {
        size_raw as u64
    };
    let speed = if len > 0x16 {
        u16::from_le_bytes([raw[0x15], raw[0x16]]) as u64
    } else {
        0
    };
    Some(
        json!({"slot": s(0x10), "manufacturer": s(0x17), "part": s(0x1a), "size_mb": size_mb, "speed_mts": if speed == 0 { Value::Null } else { json!(speed) }, "serial": s(0x18)}),
    )
}

// ------------------------------------------------------------------------------------------------ CPU / RAM

pub fn cpu(fs: &Fs, cpuid: Option<&crate::cpuid::CpuidInfo>) -> Value {
    let info = fs.read("proc/cpuinfo").unwrap_or_default();
    let (mut vendor, mut model, mut fam, mut mdl, mut step) = (None, None, None, None, None);
    let mut threads = 0u64;
    let mut cores: BTreeSet<(String, String)> = BTreeSet::new();
    let (mut phys, mut core) = (String::new(), String::new());
    for l in info.lines() {
        let Some((k, v)) = l.split_once(':') else {
            if !phys.is_empty() || !core.is_empty() {
                cores.insert((std::mem::take(&mut phys), std::mem::take(&mut core)));
            }
            continue;
        };
        let (k, v) = (k.trim(), v.trim().to_string());
        match k {
            "processor" => threads += 1,
            "vendor_id" | "CPU implementer" if vendor.is_none() => vendor = Some(v),
            "model name" | "Processor" | "cpu model" if model.is_none() => model = Some(v),
            "cpu family" if fam.is_none() => fam = v.parse::<u64>().ok(),
            "model" if mdl.is_none() => mdl = v.parse::<u64>().ok(),
            "stepping" if step.is_none() => step = v.parse::<u64>().ok(),
            "physical id" => phys = v,
            "core id" => core = v,
            _ => {}
        }
    }
    if !phys.is_empty() || !core.is_empty() {
        cores.insert((phys, core));
    }
    if let Some(c) = cpuid.filter(|c| c.signature != 0) {
        fam = Some(c.family as u64);
        mdl = Some(c.model as u64);
        step = Some(c.stepping as u64);
        if !c.vendor.is_empty() {
            vendor = Some(c.vendor.clone());
        }
    }
    // Modern x86 has no per-chip serial readable from user space: `id` is null on Linux (the vector ubuntu case does the same).
    json!([{
        "vendor": opt(vendor), "model": opt(model.or_else(|| Some("unknown".into()))), "family": fam, "model_id": mdl, "stepping": step,
        "cores": if cores.is_empty() { Value::Null } else { json!(cores.len()) }, "threads": if threads == 0 { Value::Null } else { json!(threads) }, "id": Value::Null,
    }])
}

pub fn mem_total_mb(fs: &Fs) -> u64 {
    fs.read("proc/meminfo")
        .and_then(|t| {
            t.lines()
                .find(|l| l.starts_with("MemTotal:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|kb| kb.parse::<u64>().ok())
        })
        .map(|kb| kb / 1024)
        .unwrap_or(0)
}

// ------------------------------------------------------------------------------------------------ storage

fn udev_props(fs: &Fs, majmin: &str) -> Vec<(String, String)> {
    fs.read(&format!("run/udev/data/b{majmin}"))
        .map(|t| {
            t.lines()
                .filter_map(|l| l.strip_prefix("E:"))
                .filter_map(|kv| {
                    kv.split_once('=')
                        .map(|(k, v)| (k.to_string(), v.to_string()))
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Whole-disk name behind a block device name (partition -> disk, dm/LVM/LUKS -> first slave's disk).
pub fn disk_of(fs: &Fs, name: &str, depth: u8) -> Option<String> {
    if depth > 8 {
        return None;
    }
    if name.starts_with("dm-") || name.starts_with("md") {
        return fs
            .list(&format!("sys/class/block/{name}/slaves"))
            .first()
            .and_then(|s| disk_of(fs, s, depth + 1));
    }
    if fs.exists(&format!("sys/class/block/{name}/partition")) {
        let t = fs.link_target(&format!("sys/class/block/{name}"))?;
        return Some(
            std::path::Path::new(&t)
                .parent()?
                .file_name()?
                .to_string_lossy()
                .into_owned(),
        );
    }
    Some(name.to_string())
}

/// The disk that holds `/` (mountinfo maj:min, or the source device for btrfs/anonymous devices).
pub fn system_disk(fs: &Fs) -> Option<String> {
    let mi = fs.read("proc/self/mountinfo")?;
    for l in mi.lines() {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.get(4) != Some(&"/") {
            continue;
        }
        let majmin = f.get(2)?;
        if let Some(t) = fs.link_target(&format!("sys/dev/block/{majmin}")) {
            if let Some(n) = std::path::Path::new(&t).file_name() {
                return disk_of(fs, &n.to_string_lossy(), 0);
            }
        }
        let pos = f.iter().position(|x| *x == "-")?;
        let dev = f.get(pos + 2)?.strip_prefix("/dev/")?;
        let dev = dev
            .strip_prefix("mapper/")
            .map(|m| {
                fs.list("sys/class/block")
                    .into_iter()
                    .find(|b| {
                        fs.read(&format!("sys/class/block/{b}/dm/name")).as_deref() == Some(m)
                    })
                    .unwrap_or_default()
            })
            .unwrap_or_else(|| dev.to_string());
        if dev.is_empty() {
            return None;
        }
        return disk_of(fs, &dev, 0);
    }
    None
}

pub fn storage(fs: &Fs) -> Vec<Value> {
    let sys = system_disk(fs);
    let mut out: Vec<(bool, Value)> = Vec::new();
    for name in fs.list("sys/block") {
        if ["loop", "ram", "zram", "dm-", "md", "sr", "fd", "nbd"]
            .iter()
            .any(|p| name.starts_with(p))
        {
            continue;
        }
        let base = format!("sys/block/{name}");
        let sectors: u64 = fs
            .read(&format!("{base}/size"))
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        if sectors == 0 {
            continue;
        }
        let props = udev_props(fs, &fs.read(&format!("{base}/dev")).unwrap_or_default());
        let prop = |k: &str| {
            props
                .iter()
                .find(|(a, _)| a == k)
                .map(|(_, v)| v.clone())
                .and_then(|v| meaningful(&v))
        };
        let target = fs.link_target(&base).unwrap_or_default();
        let is_nvme = name.starts_with("nvme");
        let model = fs
            .read_meaningful(&format!("{base}/device/model"))
            .or_else(|| prop("ID_MODEL").map(|m| m.replace('_', " ")));
        let serial = if is_nvme {
            fs.read(&format!("{base}/device/serial"))
        } else {
            None
        }
        .or_else(|| prop("ID_SERIAL_SHORT"))
        .or_else(|| fs.read(&format!("{base}/device/serial")));
        let wwn = prop("ID_WWN")
            .or_else(|| fs.read(&format!("{base}/device/wwid")))
            .or_else(|| fs.read(&format!("{base}/wwid")));
        let rota = fs.read(&format!("{base}/queue/rotational")).as_deref() == Some("1");
        let lmodel = model.clone().unwrap_or_default().to_ascii_lowercase();
        let virt = name.starts_with("vd")
            || name.starts_with("xvd")
            || ["qemu", "vbox", "virtual", "vmware"]
                .iter()
                .any(|v| lmodel.contains(v));
        let (kind, bus) = if virt {
            (
                "virtual",
                if name.starts_with("vd") {
                    "virtio"
                } else {
                    "scsi"
                },
            )
        } else if target.contains("/usb") {
            ("usb", "usb")
        } else if is_nvme {
            ("nvme", "nvme")
        } else if name.starts_with("mmcblk") {
            ("ssd", "mmc")
        } else if rota {
            ("hdd", "sata")
        } else {
            ("ssd", "sata")
        };
        let system = sys.as_deref() == Some(name.as_str());
        out.push((system, json!({"system": system, "type": kind, "bus": bus, "model": opt(model), "size_gb": sectors * 512 / 1_073_741_824, "serial": opt(serial), "wwn": opt(wwn)})));
    }
    out.sort_by_key(|(s, _)| !*s);
    out.into_iter().map(|(_, v)| v).collect()
}

// ------------------------------------------------------------------------------------------------ GPU / displays

fn is_card(name: &str) -> bool {
    name.strip_prefix("card")
        .is_some_and(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_digit()))
}

fn hex4(fs: &Fs, p: &str) -> Option<String> {
    fs.read(p)
        .map(|v| v.trim_start_matches("0x").to_ascii_lowercase())
        .filter(|v| v.len() == 4)
}

pub fn gpus(fs: &Fs) -> Vec<Value> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for c in fs.list("sys/class/drm").into_iter().filter(|c| is_card(c)) {
        let d = format!("sys/class/drm/{c}/device");
        if !seen.insert(fs.link_name(&d).unwrap_or_else(|| c.clone())) {
            continue;
        }
        let (Some(v), Some(dev)) = (
            hex4(fs, &format!("{d}/vendor")),
            hex4(fs, &format!("{d}/device")),
        ) else {
            continue;
        };
        let subsys = match (
            hex4(fs, &format!("{d}/subsystem_device")),
            hex4(fs, &format!("{d}/subsystem_vendor")),
        ) {
            (Some(sd), Some(sv)) => json!(format!("{sd}{sv}")),
            _ => Value::Null,
        };
        let vram = fs
            .read(&format!("{d}/mem_info_vram_total"))
            .and_then(|v| v.parse::<u64>().ok())
            .map(|b| json!(b / (1024 * 1024)))
            .unwrap_or(Value::Null);
        out.push(json!({"vendor_id": v, "device_id": dev, "subsys_id": subsys, "name": opt(fs.link_name(&format!("{d}/driver"))), "vram_mb": vram, "serial": Value::Null}));
    }
    out
}

pub fn displays(fs: &Fs) -> Vec<Value> {
    let mut out = Vec::new();
    for c in fs.list("sys/class/drm") {
        if !c.starts_with("card")
            || is_card(&c)
            || fs.read(&format!("sys/class/drm/{c}/status")).as_deref() == Some("disconnected")
        {
            continue;
        }
        let Some(b) = fs.read_bytes(&format!("sys/class/drm/{c}/edid"), 4096) else {
            continue;
        };
        if let Some(e) = crate::edid::parse(&b) {
            let conn = c.split_once('-').map(|x| x.1).unwrap_or("");
            let internal =
                conn.starts_with("eDP") || conn.starts_with("LVDS") || conn.starts_with("DSI");
            out.push(json!({
                "manufacturer": e.mfr, "product_code": e.product.to_ascii_uppercase(), "size_cm": e.size_cm.map(|s| json!(s)).unwrap_or(Value::Null),
                "resolution": if e.res.is_empty() { Value::Null } else { json!(e.res) }, "internal": internal, "serial": opt(e.serial),
            }));
        }
    }
    out
}

// ------------------------------------------------------------------------------------------------ network / USB

pub fn adapters(fs: &Fs) -> Vec<Value> {
    let mut out = Vec::new();
    for n in fs.list("sys/class/net") {
        if n == "lo" {
            continue;
        }
        let b = format!("sys/class/net/{n}");
        let physical = fs.exists(&format!("{b}/device"));
        let kind = if fs.exists(&format!("{b}/wireless")) || fs.exists(&format!("{b}/phy80211")) {
            "wifi"
        } else if [
            "tun",
            "tap",
            "wg",
            "ppp",
            "tailscale",
            "zt",
            "nordlynx",
            "proton",
        ]
        .iter()
        .any(|p| n.starts_with(p))
        {
            "vpn"
        } else if n.starts_with("bnep") {
            "bluetooth"
        } else if n.starts_with("wwan") || n.starts_with("wwp") {
            "cellular"
        } else if physical {
            "ethernet"
        } else {
            "virtual"
        };
        let mac = fs.read(&format!("{b}/address"));
        let permanent =
            fs.read(&format!("{b}/addr_assign_type")).as_deref() == Some("0") && physical;
        out.push(json!({
            "kind": kind, "virtual": !physical, "up": fs.read(&format!("{b}/operstate")).map(|s| s == "up"),
            "mac": opt(mac.clone()), "perm_mac": if permanent { opt(mac) } else { Value::Null },
        }));
    }
    out
}

/// Internal addresses only (schema inventory.json `lan`): 10/8, 172.16/12, 192.168/16, 100.64/10, 169.254/16, fc00::/7, fe80::/10.
pub fn is_internal_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            o[0] == 10
                || (o[0] == 172 && (16..=31).contains(&o[1]))
                || (o[0] == 192 && o[1] == 168)
                || (o[0] == 100 && (64..=127).contains(&o[1]))
                || (o[0] == 169 && o[1] == 254)
        }
        IpAddr::V6(v) => {
            let s = v.segments();
            (s[0] & 0xfe00) == 0xfc00 || (s[0] & 0xffc0) == 0xfe80
        }
    }
}

pub fn lan() -> Vec<Value> {
    crate::ifaddrs::list()
        .into_iter()
        .filter(|a| is_internal_ip(&a.ip))
        .take(16)
        .map(|a| json!({"ip": a.ip.to_string(), "prefix": a.prefix}))
        .collect()
}

pub fn usb(fs: &Fs) -> Vec<Value> {
    let all = fs.list("sys/bus/usb/devices");
    let mut out = Vec::new();
    for d in &all {
        if d.contains(':') || d.starts_with("usb") {
            continue;
        }
        let b = format!("sys/bus/usb/devices/{d}");
        let (Some(vid), Some(pid)) = (
            hex4(fs, &format!("{b}/idVendor")),
            hex4(fs, &format!("{b}/idProduct")),
        ) else {
            continue;
        };
        let mut class = fs
            .read(&format!("{b}/bDeviceClass"))
            .unwrap_or_default()
            .to_ascii_lowercase();
        if class == "09" {
            continue; // hubs
        }
        if class == "00" || class == "ef" {
            if let Some(i) = all.iter().find(|x| x.starts_with(&format!("{d}:"))) {
                class = fs
                    .read(&format!("sys/bus/usb/devices/{i}/bInterfaceClass"))
                    .unwrap_or(class)
                    .to_ascii_lowercase();
            }
        }
        out.push(json!({"bus": "usb", "class": if class.len() == 2 { json!(class) } else { Value::Null }, "vid": vid, "pid": pid, "serial": opt(fs.read(&format!("{b}/serial")))}));
    }
    out
}

/// SSH / XRDP / remote X display => remote session signal.
pub fn remote_session_from_env(get: impl Fn(&str) -> Option<String>) -> bool {
    if get("SSH_CONNECTION").is_some()
        || get("SSH_CLIENT").is_some()
        || get("XRDP_SESSION").is_some()
    {
        return true;
    }
    matches!(get("DISPLAY"), Some(d) if !d.starts_with(':') && !d.is_empty() && !d.starts_with("unix:"))
}

// ------------------------------------------------------------------------------------------------ all together

/// Optional sections the signed config turned on (`settings.inventory`); unlisted = not collected (strictest).
#[derive(Debug, Clone, Default)]
pub struct Sections {
    pub gpu: bool,
    pub ram: bool,
    pub network: bool,
    pub lan: bool,
    pub displays: bool,
    pub peripherals: bool,
    pub ids: bool,
}

impl Sections {
    pub fn all() -> Sections {
        Sections {
            gpu: true,
            ram: true,
            network: true,
            lan: true,
            displays: true,
            peripherals: true,
            ids: true,
        }
    }
    pub fn from_settings(inv: Option<&Value>) -> Sections {
        let g = |k: &str| {
            inv.and_then(|v| v.get(k))
                .and_then(Value::as_bool)
                .unwrap_or(false)
        };
        Sections {
            gpu: g("gpu"),
            ram: g("ram"),
            network: g("network"),
            lan: g("lan"),
            displays: g("displays"),
            peripherals: g("peripherals"),
            ids: g("ids"),
        }
    }
}

/// TPM section from what the TPM said.
pub fn tpm_section(facts: Option<&crate::TpmFacts>, present: bool) -> Value {
    match facts {
        Some(f) => {
            json!({"present": present, "spec": f.spec, "manufacturer": f.manufacturer, "vendor_string": if f.vendor_string.is_empty() { Value::Null } else { json!(f.vendor_string) }, "fw_version": f.firmware, "kind": f.kind})
        }
        None => json!({"present": present, "kind": "unknown"}),
    }
}

/// Collect the raw inventory (TPM section supplied by the caller). Raw serials stay inside the returned value.
pub fn collect(fs: &Fs, tpm: Value, sections: &Sections, collected_at: u64) -> RawInventory {
    collect_with(
        fs,
        crate::cpuid::read(),
        tpm,
        sections,
        collected_at,
        remote_session_from_env(|k| std::env::var(k).ok())
            || crate::tamper::Probe::new(fs.clone()).remote_by_system(),
    )
}

pub fn collect_with(
    fs: &Fs,
    cpuid: Option<crate::cpuid::CpuidInfo>,
    tpm: Value,
    sections: &Sections,
    collected_at: u64,
    remote: bool,
) -> RawInventory {
    let mut r = Map::new();
    r.insert("collected_at".into(), json!(collected_at));
    r.insert("platform".into(), platform(fs));
    r.insert("tpm".into(), tpm);
    r.insert(
        "firmware".into(),
        json!({"vendor": opt(dmi(fs, "bios_vendor")), "version": opt(dmi(fs, "bios_version")), "date": opt(dmi(fs, "bios_date")), "uefi": fs.exists("sys/firmware/efi"), "secure_boot": secure_boot(fs), "smbios_uuid": opt(dmi(fs, "product_uuid"))}),
    );
    r.insert(
        "system".into(),
        json!({"manufacturer": opt(dmi(fs, "sys_vendor")), "product": opt(dmi(fs, "product_name")), "family": opt(dmi(fs, "product_family")), "serial": opt(dmi(fs, "product_serial")), "chassis": dmi(fs, "chassis_type").map(|c| chassis_class(&c)).unwrap_or("unknown")}),
    );
    r.insert("board".into(), json!({"vendor": opt(dmi(fs, "board_vendor")), "product": opt(dmi(fs, "board_name")), "version": opt(dmi(fs, "board_version")), "serial": opt(dmi(fs, "board_serial"))}));
    r.insert("cpu".into(), cpu(fs, cpuid.as_ref()));
    let st = storage(fs);
    r.insert(
        "storage".into(),
        if st.is_empty() {
            json!([{"system": true, "type": "unknown"}])
        } else {
            Value::Array(st)
        },
    );
    if sections.gpu {
        r.insert("gpu".into(), Value::Array(gpus(fs)));
    }
    if sections.ram {
        let mods = smbios_ram(fs);
        let mut ram = json!({"total_mb": mem_total_mb(fs).max(256)});
        if !mods.is_empty() {
            ram["modules"] = Value::Array(mods);
        }
        r.insert("ram".into(), ram);
    }
    if sections.network || sections.lan {
        let mut n = Map::new();
        if sections.network {
            n.insert("adapters".into(), Value::Array(adapters(fs)));
        }
        if sections.lan {
            n.insert("lan".into(), Value::Array(lan()));
        }
        r.insert("network".into(), Value::Object(n));
    }
    if sections.displays {
        r.insert("displays".into(), Value::Array(displays(fs)));
    }
    if sections.peripherals {
        r.insert("peripherals".into(), Value::Array(usb(fs)));
    }
    let v = crate::virt::detect(
        fs,
        cpuid
            .as_ref()
            .map(|c| (c.hypervisor_bit, c.hypervisor_vendor.clone())),
    );
    r.insert(
        "virt".into(),
        json!({"hypervisor_bit": v.hypervisor_bit, "hypervisor_vendor": cpuid.as_ref().and_then(|c| c.hypervisor_vendor.clone()), "vm_vendor_class": v.vendor_class, "container": v.is_container(), "wsl": v.vm == "wsl", "remote_session": remote, "emulation": "none"}),
    );
    if sections.ids {
        r.insert(
            "ids".into(),
            json!({"machine_guid": Value::Null, "machine_id": opt(fs.read("etc/machine-id"))}),
        );
    }
    RawInventory(Value::Object(r))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::testutil::Tree;
    use ob_core::inv::{find_forbidden, fingerprint, to_wire};

    fn laptop() -> Tree {
        let t = Tree::new("inv");
        t.file("etc/os-release", "NAME=\"Ubuntu\"\nID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"24.04\"\nPRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\n")
            .file("proc/sys/kernel/osrelease", "6.8.0-45-generic\n")
            .file("sys/class/dmi/id/bios_vendor", "LENOVO\n")
            .file("sys/class/dmi/id/bios_version", "N3AET75W (1.40 )\n")
            .file("sys/class/dmi/id/board_vendor", "LENOVO\n")
            .file("sys/class/dmi/id/board_name", "21CBCTO1WW\n")
            .file("sys/class/dmi/id/chassis_type", "10\n")
            .file("sys/class/dmi/id/sys_vendor", "LENOVO\n")
            .file("sys/class/dmi/id/product_name", "21CBCTO1WW\n")
            .file("sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c", [6u8, 0, 0, 0, 1])
            .file("proc/cpuinfo", "processor\t: 0\nvendor_id\t: GenuineIntel\ncpu family\t: 6\nmodel\t\t: 154\nmodel name\t: 12th Gen Intel(R) Core(TM) i7-1260P\nstepping\t: 3\nphysical id\t: 0\ncore id\t\t: 0\n\nprocessor\t: 1\nphysical id\t: 0\ncore id\t\t: 0\n\nprocessor\t: 2\nphysical id\t: 0\ncore id\t\t: 4\n\n")
            .file("proc/meminfo", "MemTotal:       32542188 kB\n")
            .file("etc/machine-id", "0123456789abcdef0123456789abcdef\n")
            .file("sys/block/nvme0n1/size", "2000409264\n")
            .file("sys/block/nvme0n1/dev", "259:0\n")
            .file("sys/block/nvme0n1/device/model", "Samsung SSD 980 PRO 1TB\n")
            .file("sys/block/nvme0n1/device/serial", "S5GXNX0T123456A\n")
            .file("sys/block/nvme0n1/queue/rotational", "0\n")
            .file("sys/block/sda/size", "3907029168\n")
            .file("sys/block/sda/dev", "8:0\n")
            .file("sys/block/sda/device/model", "ST2000DM008-2FR1\n")
            .file("sys/block/sda/queue/rotational", "1\n")
            .file("run/udev/data/b8:0", "S:disk/by-id/ata-ST2000\nE:ID_SERIAL_SHORT=ZFL1ABCD\nE:ID_WWN=0x5000c500abcdef01\n")
            .file("sys/block/loop0/size", "100\n")
            .file("sys/devices/pci0000:00/0000:02:00.0/nvme/nvme0/nvme0n1/nvme0n1p3/partition", "3\n")
            .link("sys/class/block/nvme0n1p3", "../../devices/pci0000:00/0000:02:00.0/nvme/nvme0/nvme0n1/nvme0n1p3")
            .file("sys/devices/virtual/block/dm-0/slaves/nvme0n1p3", "")
            .file("sys/devices/virtual/block/dm-0/dm/name", "vgubuntu-root\n")
            .link("sys/class/block/dm-0", "../../devices/virtual/block/dm-0")
            .link("sys/dev/block/253:0", "../../devices/virtual/block/dm-0")
            .file("proc/self/mountinfo", "29 1 253:0 / / rw,relatime shared:1 - ext4 /dev/mapper/vgubuntu-root rw\n")
            .file("sys/class/drm/card0/device/vendor", "0x8086\n")
            .file("sys/class/drm/card0/device/device", "0x46a6\n")
            .file("sys/class/drm/card0/device/subsystem_vendor", "0x17aa\n")
            .file("sys/class/drm/card0/device/subsystem_device", "0x22e6\n")
            .link("sys/class/drm/card0/device/driver", "../../../bus/pci/drivers/i915")
            .file("sys/class/drm/card0-eDP-1/status", "connected\n")
            .file("sys/class/drm/card0-eDP-1/edid", crate::edid::sample())
            .file("sys/class/drm/card0-HDMI-A-1/status", "disconnected\n")
            .file("sys/class/net/lo/address", "00:00:00:00:00:00\n")
            .file("sys/class/net/wlp0s20f3/address", "aa:bb:cc:dd:ee:ff\n")
            .file("sys/class/net/wlp0s20f3/addr_assign_type", "0\n")
            .file("sys/class/net/wlp0s20f3/operstate", "up\n")
            .file("sys/class/net/wlp0s20f3/wireless/x", "")
            .file("sys/class/net/wlp0s20f3/device/x", "")
            .file("sys/class/net/docker0/address", "02:42:11:22:33:44\n")
            .file("sys/class/net/docker0/addr_assign_type", "3\n")
            .file("sys/class/net/wg0/operstate", "unknown\n")
            .file("sys/bus/usb/devices/usb1/idVendor", "1d6b\n")
            .file("sys/bus/usb/devices/1-1/idVendor", "05e3\n")
            .file("sys/bus/usb/devices/1-1/idProduct", "0610\n")
            .file("sys/bus/usb/devices/1-1/bDeviceClass", "09\n")
            .file("sys/bus/usb/devices/1-2/idVendor", "046D\n")
            .file("sys/bus/usb/devices/1-2/idProduct", "C52B\n")
            .file("sys/bus/usb/devices/1-2/bDeviceClass", "00\n")
            .file("sys/bus/usb/devices/1-2:1.0/bInterfaceClass", "03\n")
            .file("sys/bus/usb/devices/1-3/idVendor", "0781\n")
            .file("sys/bus/usb/devices/1-3/idProduct", "5581\n")
            .file("sys/bus/usb/devices/1-3/bDeviceClass", "00\n")
            .file("sys/bus/usb/devices/1-3/serial", "4C530001234567\n")
            .file("sys/bus/usb/devices/1-3:1.0/bInterfaceClass", "08\n");
        t
    }

    fn bare() -> crate::cpuid::CpuidInfo {
        crate::cpuid::CpuidInfo {
            vendor: "GenuineIntel".into(),
            family: 6,
            model: 154,
            stepping: 3,
            signature: 0x906a3,
            ..Default::default()
        }
    }

    #[test]
    fn full_laptop_fixture_to_wire() {
        let t = laptop();
        let tpm = json!({"present": true, "spec": "2.0", "manufacturer": "NTC", "vendor_string": "NPCT75x", "fw_version": "7.2", "kind": "discrete"});
        let raw = collect_with(
            &t.fs(),
            Some(bare()),
            tpm,
            &Sections::all(),
            1_795_651_200_000,
            false,
        );
        let r = &raw.0;
        assert_eq!(r["platform"]["distro_id"], "ubuntu");
        assert_eq!(r["platform"]["os_version"], "24.04");
        assert_eq!(r["firmware"]["secure_boot"], true);
        assert_eq!(r["system"]["chassis"], "laptop");
        assert!(
            r["system"]["serial"].is_null(),
            "root-only serial is not readable in the fixture"
        );
        assert_eq!(r["cpu"][0]["threads"], 3);
        assert_eq!(r["cpu"][0]["cores"], 2);
        assert_eq!(r["cpu"][0]["model_id"], 154);
        assert_eq!(r["ram"]["total_mb"], 31779);
        assert!(
            r["ram"].get("modules").is_none(),
            "no root: no modules key (INVENTORY.md 3)"
        );
        let st = r["storage"].as_array().unwrap();
        assert_eq!(st.len(), 2);
        assert!(
            st[0]["system"].as_bool().unwrap() && st[0]["type"] == "nvme",
            "LUKS/LVM root resolves to the NVMe disk"
        );
        assert_eq!(st[1]["type"], "hdd");
        assert_eq!(
            st[1]["serial"], "ZFL1ABCD",
            "SATA serial from the udev db without root"
        );
        assert_eq!(r["gpu"][0]["subsys_id"], "22e617aa");
        assert_eq!(r["displays"][0]["internal"], true);
        let kinds: Vec<&str> = r["network"]["adapters"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a["kind"].as_str().unwrap())
            .collect();
        assert_eq!(kinds, vec!["virtual", "vpn", "wifi"]);
        let usb: Vec<&str> = r["peripherals"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["class"].as_str().unwrap())
            .collect();
        assert_eq!(usb, vec!["03", "08"]);
        assert_eq!(r["virt"]["vm_vendor_class"], "oem");
        let wire = to_wire(&raw).expect("collected raw must pass the INV_SPEC allowlist");
        assert_eq!(r["platform"]["distro_id_like"], "debian");
        assert_eq!(wire["platform"]["distro_id_like"], "debian");
        let j = wire.to_string();
        for leak in [
            "S5GXNX0T123456A",
            "ZFL1ABCD",
            "aa:bb:cc",
            "0123456789abcdef0123456789abcdef",
            "4C530001234567",
            "ABC123",
        ] {
            assert!(!j.contains(leak), "{leak} leaked");
        }
        assert!(find_forbidden(&wire).is_none());
        let fp = fingerprint(&wire).unwrap();
        assert_eq!(fp.components.len(), 22);
    }

    #[test]
    fn strictest_default_collects_only_required_sections() {
        let t = laptop();
        let raw = collect_with(
            &t.fs(),
            Some(bare()),
            json!({"present": true, "kind": "discrete"}),
            &Sections::default(),
            1,
            false,
        );
        for k in ["gpu", "ram", "network", "displays", "peripherals", "ids"] {
            assert!(
                raw.0.get(k).is_none(),
                "{k} must not be collected unless the panel turns it on"
            );
        }
        to_wire(&raw).unwrap();
    }

    #[test]
    fn type17_parsing() {
        let mut raw = vec![0u8; 0x28];
        raw[0] = 17;
        raw[1] = 0x28;
        raw[0x0c..0x0e].copy_from_slice(&16384u16.to_le_bytes());
        raw[0x10] = 1;
        raw[0x15..0x17].copy_from_slice(&4800u16.to_le_bytes());
        raw[0x17] = 2;
        raw[0x18] = 3;
        raw[0x1a] = 4;
        for s in ["DIMM A", "Samsung", "12345678", "M425R2GA3BB0-CQKOD"] {
            raw.extend_from_slice(s.as_bytes());
            raw.push(0);
        }
        raw.push(0);
        let m = parse_type17(&raw).unwrap();
        assert_eq!(m["slot"], "DIMM A");
        assert_eq!(m["size_mb"], 16384);
        assert_eq!(m["speed_mts"], 4800);
        assert_eq!(m["part"], "M425R2GA3BB0-CQKOD");
        raw[0x0c] = 0;
        raw[0x0d] = 0;
        assert!(parse_type17(&raw).is_none());
    }

    #[test]
    fn internal_ips_and_remote() {
        for (ip, want) in [
            ("10.1.2.3", true),
            ("100.64.0.1", true),
            ("172.32.0.1", false),
            ("1.1.1.1", false),
            ("fd00::1", true),
            ("2001:db8::1", false),
        ] {
            assert_eq!(is_internal_ip(&ip.parse().unwrap()), want, "{ip}");
        }
        assert!(remote_session_from_env(
            |k| (k == "SSH_CONNECTION").then(|| "x".into())
        ));
        assert!(!remote_session_from_env(
            |k| (k == "DISPLAY").then(|| ":0".into())
        ));
    }

    #[test]
    fn empty_root_still_valid_wire() {
        let t = Tree::new("inv-empty");
        let raw = collect_with(
            &t.fs(),
            None,
            json!({"present": false, "kind": "unknown"}),
            &Sections::all(),
            1,
            false,
        );
        assert!(raw.0["platform"]["distro_id_like"].is_null());
        to_wire(&raw).unwrap();
        let vm = crate::cpuid::CpuidInfo {
            hypervisor_bit: true,
            hypervisor_vendor: Some("KVMKVMKVM".into()),
            ..Default::default()
        };
        assert_eq!(
            collect_with(
                &t.fs(),
                Some(vm),
                json!({"present": false, "kind": "unknown"}),
                &Sections::default(),
                1,
                false
            )
            .0["virt"]["vm_vendor_class"],
            "vm"
        );
    }

    #[test]
    fn id_like_parsing() {
        assert_eq!(parse_id_like("rhel centos fedora"), "rhel centos fedora");
        assert_eq!(
            parse_id_like("  RHEL\tCentOS   Fedora "),
            "rhel centos fedora"
        );
        assert_eq!(parse_id_like(""), "");
        assert_eq!(parse_id_like("   "), "");
        assert_eq!(parse_id_like("deb\u{7}ian"), "debian");
        let long = "abcdefghij ".repeat(40);
        let got = parse_id_like(&long);
        assert!(got.len() <= ID_LIKE_MAX && got.len() > ID_LIKE_MAX - 11);
        assert!(
            got.split(' ').all(|w| w == "abcdefghij"),
            "cut at a word boundary"
        );
        assert_eq!(
            parse_id_like(&"x".repeat(500)),
            "",
            "one over-long word is dropped, not cut"
        );
        // Rocky 9 / Alma 9 os-release, quoted value (kv_lines strips the quotes); /usr/lib fallback
        for id in ["rocky", "almalinux"] {
            let t = Tree::new(&format!("osrel-{id}"));
            t.file(
                "usr/lib/os-release",
                format!(
                    "NAME=\"X\"\nID=\"{id}\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.4\"\n"
                ),
            );
            assert_eq!(os_id_like(&t.fs()), "rhel centos fedora");
            assert_eq!(os_release(&t.fs()).0, id);
            let p = platform(&t.fs());
            assert_eq!(p["distro_id_like"], "rhel centos fedora");
            assert_eq!(p["distro_id"], id);
        }
        let t = Tree::new("osrel-none");
        t.file("etc/os-release", "ID=debian\nVERSION_ID=\"12\"\n");
        assert_eq!(os_id_like(&t.fs()), "");
        assert!(platform(&t.fs())["distro_id_like"].is_null());
    }

    /// The server's `RegistrationService::osRuleMatches` for Linux (read-only copy for the test): id = `distro_id` when it is the
    /// rule's name, else the first word of `distro_id_like` that is; version = `distro_version` equal or a `<ver>.` prefix.
    fn server_rule_matches(rule: &str, p: &Value) -> bool {
        let (name, ver) = rule.split_once(':').unwrap_or((rule, ""));
        let mut id = p["distro_id"].as_str().unwrap_or("").to_ascii_lowercase();
        if id == "kali-rolling" {
            id = "kali".into();
        }
        if id != name {
            let like = p["distro_id_like"].as_str().unwrap_or("");
            id = if like.split_whitespace().any(|w| w == name) {
                name.to_string()
            } else {
                String::new()
            };
        }
        let v = p["distro_version"]
            .as_str()
            .unwrap_or("")
            .to_ascii_lowercase();
        !id.is_empty()
            && ((name == "kali" && ver == "rolling")
                || v == ver
                || v.starts_with(&format!("{ver}.")))
    }

    /// 1.0.11 (M1): Ubuntu derivatives report the Ubuntu base version; Fedora is NOT reported as RHEL.
    #[test]
    fn os_allowlist_mapping() {
        // the server's standard desktop.os.allowed (PANEL-SETTINGS 2; owner 2026-12-11)
        let allow = [
            "ubuntu:22.04",
            "ubuntu:24.04",
            "ubuntu:26.04",
            "debian:12",
            "kali:rolling",
            "rhel:9",
        ];
        let cases: [(&str, &str, &str, Option<&str>); 13] = [
            // name, os-release, expected distro_version, allowlist row that must match (None = refused)
            ("ubuntu", "ID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"24.04\"\nUBUNTU_CODENAME=noble\n", "24.04", Some("ubuntu:24.04")),
            ("ubuntu26", "ID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"26.04\"\nUBUNTU_CODENAME=resolute\n", "26.04", Some("ubuntu:26.04")),
            ("mint", "NAME=\"Linux Mint\"\nID=linuxmint\nID_LIKE=\"ubuntu debian\"\nVERSION_ID=\"22.1\"\nVERSION_CODENAME=xia\nUBUNTU_CODENAME=noble\n", "24.04", Some("ubuntu:24.04")),
            ("mint21", "ID=linuxmint\nID_LIKE=\"ubuntu debian\"\nVERSION_ID=\"21.3\"\nUBUNTU_CODENAME=jammy\n", "22.04", Some("ubuntu:22.04")),
            ("pop", "ID=pop\nID_LIKE=\"ubuntu debian\"\nVERSION_ID=\"22.04\"\nUBUNTU_CODENAME=jammy\n", "22.04", Some("ubuntu:22.04")),
            ("zorin", "ID=zorin\nID_LIKE=\"ubuntu debian\"\nVERSION_ID=\"17\"\nUBUNTU_CODENAME=jammy\n", "22.04", Some("ubuntu:22.04")),
            ("elementary", "ID=elementary\nID_LIKE=ubuntu\nVERSION_ID=7.1\nUBUNTU_CODENAME=jammy\n", "22.04", Some("ubuntu:22.04")),
            ("explicit", "ID=foo\nID_LIKE=ubuntu\nVERSION_ID=3\nUBUNTU_VERSION_ID=\"24.04\"\nUBUNTU_CODENAME=jammy\n", "24.04", Some("ubuntu:24.04")),
            // unknown codename: the derivative's own version stays (refused: fail-closed)
            ("unknown", "ID=foo\nID_LIKE=\"ubuntu debian\"\nVERSION_ID=\"5\"\nUBUNTU_CODENAME=zesty2\n", "5", None),
            ("debian", "ID=debian\nVERSION_ID=\"12\"\n", "12", Some("debian:12")),
            ("kali", "ID=kali\nID_LIKE=debian\nVERSION_ID=\"2026.4\"\n", "2026.4", Some("kali:rolling")),
            ("rocky", "ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.4\"\n", "9.4", Some("rhel:9")),
            // Fedora is not RHEL: its own id and version, no allowlist row (the panel may add `fedora:41`)
            ("fedora", "NAME=\"Fedora Linux\"\nID=fedora\nVERSION_ID=41\n", "41", None),
        ];
        for (name, osr, want_ver, row) in cases {
            let t = Tree::new(&format!("osallow-{name}"));
            t.file("etc/os-release", osr);
            let p = platform(&t.fs());
            assert_eq!(p["distro_version"], want_ver, "{name}");
            let matched: Vec<&str> = allow
                .iter()
                .copied()
                .filter(|r| server_rule_matches(r, &p))
                .collect();
            assert_eq!(matched, row.into_iter().collect::<Vec<_>>(), "{name}");
        }
        // os_version keeps the derivative's own VERSION_ID (display); only distro_version is the base
        let t = Tree::new("osallow-mint-os");
        t.file(
            "etc/os-release",
            "ID=linuxmint\nID_LIKE=\"ubuntu debian\"\nVERSION_ID=\"22.1\"\nUBUNTU_CODENAME=noble\n",
        );
        let p = platform(&t.fs());
        assert_eq!(
            (p["os_version"].as_str(), p["distro_id"].as_str()),
            (Some("22.1"), Some("linuxmint"))
        );
        assert_eq!(ubuntu_codename_version("Noble"), Some("24.04"));
        assert_eq!(ubuntu_codename_version(""), None);
    }
}
