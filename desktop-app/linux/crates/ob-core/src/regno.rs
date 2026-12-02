//! `device_id` / `reg_number` (CRYPTO.md section 7). The app can only CHECK a reg number (format + check symbol);
//! computing one needs the server's K_device (the functions taking `k_device` exist for the mock server and the vectors).
use crate::crypto::hmac_sha256;

pub const B32: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

fn sym_of(c: u8) -> Option<usize> {
    B32.iter().position(|x| *x == c)
}

fn check_char(sym: &[usize]) -> u8 {
    B32[sym
        .iter()
        .enumerate()
        .map(|(i, v)| v * (i + 1))
        .sum::<usize>()
        % 32]
}

/// `OB-XXXX-XXXX-C` with a valid check symbol.
pub fn reg_number_valid(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 14 || &b[..3] != b"OB-" || b[7] != b'-' || b[12] != b'-' {
        return false;
    }
    let body: Vec<u8> = b[3..7].iter().chain(&b[8..12]).copied().collect();
    let Some(sym) = body
        .iter()
        .map(|c| sym_of(*c))
        .collect::<Option<Vec<usize>>>()
    else {
        return false;
    };
    sym_of(b[13]).is_some() && check_char(&sym) == b[13]
}

/// `device_id = hex(HMAC(K_device, "reg1|desktop|" + ek_hash))[0:32]` (server side).
pub fn device_id_of(k_device: &[u8], ek_hash: &str) -> String {
    hex::encode(hmac_sha256(
        k_device,
        format!("reg1|desktop|{ek_hash}").as_bytes(),
    ))[..32]
        .to_string()
}

/// `DeviceRegistry::regNumberOf` (server side).
pub fn reg_number(k_device: &[u8], device_id: &str) -> String {
    let h = hmac_sha256(k_device, format!("regno|{device_id}").as_bytes());
    let n = u64::from_be_bytes([0, 0, 0, h[0], h[1], h[2], h[3], h[4]]);
    let sym: Vec<usize> = (0..8)
        .rev()
        .map(|i| ((n >> (5 * i)) & 31) as usize)
        .collect();
    let body: String = sym.iter().map(|v| B32[*v] as char).collect();
    format!(
        "OB-{}-{}-{}",
        &body[..4],
        &body[4..],
        check_char(&sym) as char
    )
}

/// `device_id`: 32 lower-case hex.
pub fn device_id_valid(s: &str) -> bool {
    s.len() == 32
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
