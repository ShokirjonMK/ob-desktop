//! Field normalisers and the client-side field hash (spec INVENTORY.md 4, vectors `normalization.json`).
//! `H(path, type, raw) = hex(SHA-256("ob-dk-h1|" + path + "|" + N_type(raw)))`, or null when the normaliser rejects the value.

pub const INVALID: &[&str] = &[
    "0",
    "N/A",
    "NA",
    "NONE",
    "NULL",
    "NIL",
    "UNKNOWN",
    "INVALID",
    "EMPTY",
    "DEFAULT",
    "DEFAULT STRING",
    "NOT APPLICABLE",
    "NOT AVAILABLE",
    "NOT SPECIFIED",
    "NOT SETTABLE",
    "NOT DEFINED",
    "UNDEFINED",
    "TBD",
    "TO BE FILLED",
    "TO BE FILLED BY O.E.M.",
    "TO BE FILLED BY OEM",
    "FILL BY OEM",
    "OEM",
    "O.E.M.",
    "OEM DEFAULT",
    "SYSTEM SERIAL NUMBER",
    "SYSTEM PRODUCT NAME",
    "SYSTEM MANUFACTURER",
    "SYSTEM VERSION",
    "SYSTEM NAME",
    "BASE BOARD SERIAL NUMBER",
    "BASEBOARD SERIAL NUMBER",
    "BASE BOARD PRODUCT NAME",
    "BASE BOARD MANUFACTURER",
    "CHASSIS SERIAL NUMBER",
    "CHASSIS MANUFACTURE",
    "CHASSIS MANUFACTURER",
    "SERIAL",
    "SERIAL NUMBER",
    "SERIALNUMBER",
    "SN",
    "S/N",
    "ASSET TAG",
    "NO ASSET TAG",
    "ASSET-1234567890",
    "PLEASE CHANGE ME",
    "CHANGE ME",
    "ALL SERIES",
    "TYPE1PRODUCTCONFIGID",
    "0123456789",
    "123456789",
    "1234567890",
    "12345678",
    "1234567",
    "ABCDEFGHIJ",
    "XXXXXXXXXXXX",
    "INTEL CORPORATION SERIAL NUMBER",
];

pub const BOGUS_UUIDS: &[&str] = &[
    "03000200-0400-0500-0006-000700080009",
    "00020003-0004-0005-0006-000700080009",
    "12345678-1234-5678-90AB-CDDEEFAABBCC",
];

fn is_space_class(c: char) -> bool {
    let u = c as u32;
    matches!(u, 0x0000..=0x0020 | 0x007f..=0x00a0 | 0x1680 | 0x2000..=0x200a | 0x2028 | 0x2029 | 0x202f | 0x205f | 0x3000 | 0xfeff)
}

/// Display normalisation: every space-class run becomes one U+0020, leading/trailing spaces removed.
pub fn n_disp(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut pending = false;
    for ch in raw.chars() {
        if is_space_class(ch) {
            pending = true;
            continue;
        }
        if pending && !out.is_empty() {
            out.push(' ');
        }
        pending = false;
        out.push(ch);
    }
    out
}

/// n_disp + ASCII upper case; known placeholder values -> None.
pub fn n_text(raw: &str) -> Option<String> {
    let d = n_disp(raw);
    if d.is_empty() {
        return None;
    }
    let u = d.to_ascii_uppercase();
    if INVALID.contains(&u.as_str()) {
        None
    } else {
        Some(u)
    }
}

pub fn n_serial(raw: &str) -> Option<String> {
    let u = n_text(raw)?;
    let core: Vec<char> = u
        .chars()
        .filter(|c| !matches!(c, ' ' | '-' | '.' | '_' | ':' | '/'))
        .collect();
    if core.len() < 3 || core.iter().all(|c| *c == core[0]) {
        return None;
    }
    Some(u)
}

pub fn n_uuid(raw: &str) -> Option<String> {
    let u = n_text(raw)?;
    let s = u.strip_prefix('{').unwrap_or(&u);
    let s = s.strip_suffix('}').unwrap_or(s);
    let h: String = s.chars().filter(|c| *c != '-').collect();
    if h.len() != 32
        || !h
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
        || h.bytes().all(|b| b == b'0')
        || h.bytes().all(|b| b == b'F')
    {
        return None;
    }
    let f = format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    );
    if BOGUS_UUIDS.contains(&f.as_str()) {
        None
    } else {
        Some(f)
    }
}

pub fn n_mac(raw: &str) -> Option<String> {
    let u = n_text(raw)?;
    let h: String = u
        .chars()
        .filter(|c| !matches!(c, '-' | ':' | '.' | ' '))
        .collect();
    if h.len() != 12
        || !h
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
        || h.bytes().all(|b| b == b'0')
        || h.bytes().all(|b| b == b'F')
    {
        return None;
    }
    Some(h)
}

pub fn n_hexid(raw: &str) -> Option<String> {
    let u = n_text(raw)?;
    if u.len() == 32
        && u.bytes()
            .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
        && !u.bytes().all(|b| b == b'0')
    {
        Some(u)
    } else {
        None
    }
}

/// `type` = serial | uuid | mac | hexid
pub fn normalize(typ: &str, raw: &str) -> Option<String> {
    match typ {
        "serial" => n_serial(raw),
        "uuid" => n_uuid(raw),
        "mac" => n_mac(raw),
        "hexid" => n_hexid(raw),
        _ => None,
    }
}

pub fn field_hash(path: &str, typ: &str, raw: Option<&str>) -> Option<String> {
    let n = normalize(typ, raw?)?;
    Some(crate::crypto::sha256_hex(
        format!("ob-dk-h1|{path}|{n}").as_bytes(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_and_text() {
        assert_eq!(n_disp("  Dell   Inc.  "), "Dell Inc.");
        assert_eq!(n_disp("A\u{0}B\u{a0}\u{a0}C"), "A B C");
        assert_eq!(n_text("To be filled by O.E.M."), None);
        assert_eq!(
            n_text("ÄÖü lower").as_deref(),
            Some("ÄÖü LOWER"),
            "only ASCII is upper-cased"
        );
        assert_eq!(n_serial("..--.."), None);
        assert_eq!(n_serial("AB"), None);
        assert_eq!(n_mac("f4:26:79:12:34:56").as_deref(), Some("F42679123456"));
        assert_eq!(
            n_uuid("{4c4c4544-0042-3510-8053-b4c04f4e3132}").as_deref(),
            Some("4C4C4544-0042-3510-8053-B4C04F4E3132")
        );
    }
}
