//! Log redaction: whatever ends up in the log file must not contain secrets. Applied to every log line.
//! Masks (1) hex runs of 32+ chars (device ids, hashes, keys), (2) long base64/base64url runs (blobs, signatures),
//! (3) 6-digit pairing codes after `code`, (4) `Authorization`-like and `sig`/`secret` values.

fn is_hex(b: u8) -> bool {
    b.is_ascii_hexdigit()
}
fn is_b64(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'-' || b == b'_' || b == b'='
}

pub fn redact(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    while i < bytes.len() {
        // find the run of base64-ish characters starting at i
        if is_b64(bytes[i]) {
            let mut j = i;
            while j < bytes.len() && is_b64(bytes[j]) {
                j += 1;
            }
            let run = &line[i..j];
            if run.len() >= 32 && run.bytes().all(is_hex) {
                out.push_str(&run[..6]);
                out.push_str("...[hex]");
            } else if run.len() >= 40 {
                out.push_str(&run[..4]);
                out.push_str("...[blob]");
            } else {
                out.push_str(run);
            }
            i = j;
        } else {
            // copy one char (UTF-8 safe)
            let ch = line[i..].chars().next().unwrap_or(' ');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    mask_keyed(&out)
}

/// `code=123456`, `"code":"123456"`, `sig=...`, `secret=...`, `token=...` -> value replaced by `***`.
fn mask_keyed(s: &str) -> String {
    let keys = ["code", "sig", "secret", "token", "authorization", "nonce"];
    let lower = s.to_lowercase();
    let mut out = s.to_string();
    for k in keys {
        let mut from = 0;
        while let Some(pos) = lower[from..].find(k) {
            let at = from + pos + k.len();
            from = at;
            // skip separators: ", :, =, space
            let rest = &out[at.min(out.len())..];
            let skip = rest
                .bytes()
                .take_while(|b| matches!(b, b'"' | b':' | b'=' | b' '))
                .count();
            if skip == 0 || at + skip >= out.len() {
                continue;
            }
            let vstart = at + skip;
            let vlen = out[vstart..]
                .bytes()
                .take_while(|b| !matches!(b, b'"' | b',' | b' ' | b'}' | b'&' | b'\n'))
                .count();
            if vlen == 0 || out[vstart..vstart + vlen].contains("***") {
                continue;
            }
            // keep a trailing "..." marker out of it: replace the whole value
            out.replace_range(vstart..vstart + vlen, "***");
            return mask_keyed(&out);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_device_id_and_hash() {
        let r = redact("device 9701a61c8ff0ad9ec9a621320505b799 registered");
        assert!(!r.contains("9701a61c8ff0ad9ec9a621320505b799"));
        assert!(r.contains("registered"));
        let h = "ab".repeat(32);
        assert!(!redact(&format!("hash={h}")).contains(&h));
    }

    #[test]
    fn masks_pair_code_and_sig() {
        let r = redact(r#"pair {"code":"483920","x":1}"#);
        assert!(!r.contains("483920"), "{r}");
        let r = redact("sig=AAAA code=123456 end");
        assert!(!r.contains("123456") && !r.contains("AAAA"), "{r}");
    }

    #[test]
    fn masks_long_blobs_keeps_short_words() {
        let blob = "QUJD".repeat(20);
        assert!(!redact(&format!("body {blob}")).contains(&blob));
        assert_eq!(redact("hello world 1.2.3"), "hello world 1.2.3");
    }

    #[test]
    fn utf8_safe() {
        assert_eq!(redact("Ovoz berasizmi? ✓"), "Ovoz berasizmi? ✓");
    }
}
