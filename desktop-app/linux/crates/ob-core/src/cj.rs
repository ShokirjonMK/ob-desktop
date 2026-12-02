//! OB-CJ1 canonical JSON (spec CRYPTO.md section 2) and the domain-separated message M(label, doc).
//!
//! * [`parse_strict`]: JSON text -> value, keeping number token form (floats / -0 / out-of-range rejected), duplicate keys rejected.
//! * [`canon`]: value -> canonical text, validating keys, strings, empty objects and depth on the way.
//! * [`message`]: `UTF8(label) || 0x00 || UTF8(canon(doc))`.
//!
//! Error codes are exactly the spec's (`float`, `neg_zero`, `int_range`, `dup_key`, `bad_key`, `empty_object`, `bad_char`,
//! `bad_unicode`, `too_deep`, `syntax`).
use serde_json::{Map, Number, Value};

pub const MAX_SAFE: i64 = 9_007_199_254_740_991;
pub const MAX_DEPTH: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CjError {
    Float,
    NegZero,
    IntRange,
    DupKey,
    BadKey,
    EmptyObject,
    BadChar,
    BadUnicode,
    TooDeep,
    Syntax,
}

impl CjError {
    pub fn code(&self) -> &'static str {
        match self {
            CjError::Float => "float",
            CjError::NegZero => "neg_zero",
            CjError::IntRange => "int_range",
            CjError::DupKey => "dup_key",
            CjError::BadKey => "bad_key",
            CjError::EmptyObject => "empty_object",
            CjError::BadChar => "bad_char",
            CjError::BadUnicode => "bad_unicode",
            CjError::TooDeep => "too_deep",
            CjError::Syntax => "syntax",
        }
    }
}

impl std::fmt::Display for CjError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}

impl From<CjError> for crate::Error {
    fn from(e: CjError) -> Self {
        crate::Error::Protocol(format!("canonical: {}", e.code()))
    }
}

/// `^[a-z][a-z0-9_]{0,63}$`
pub fn key_ok(k: &str) -> bool {
    let b = k.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

/// Rust strings are valid Unicode by construction (lone surrogates are caught in the parser); only the forbidden characters remain.
fn check_string(s: &str) -> Result<(), CjError> {
    for c in s.chars() {
        let u = c as u32;
        if u < 0x20 || u == 0x7f || u == 0x2028 || u == 0x2029 {
            return Err(CjError::BadChar);
        }
    }
    Ok(())
}

fn write_str(s: &str, out: &mut String) -> Result<(), CjError> {
    check_string(s)?;
    out.push('"');
    for c in s.chars() {
        if c == '"' || c == '\\' {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    Ok(())
}

fn write(v: &Value, depth: usize, out: &mut String) -> Result<(), CjError> {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                if !(-MAX_SAFE..=MAX_SAFE).contains(&i) {
                    return Err(CjError::IntRange);
                }
                out.push_str(&i.to_string());
            } else if n.as_u64().is_some() {
                return Err(CjError::IntRange);
            } else {
                return Err(CjError::Float);
            }
        }
        Value::String(s) => write_str(s, out)?,
        Value::Array(a) => {
            if depth > MAX_DEPTH {
                return Err(CjError::TooDeep);
            }
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write(x, depth + 1, out)?;
            }
            out.push(']');
        }
        Value::Object(m) => {
            if depth > MAX_DEPTH {
                return Err(CjError::TooDeep);
            }
            if m.is_empty() {
                return Err(CjError::EmptyObject);
            }
            let mut keys: Vec<&String> = m.keys().collect();
            if let Some(bad) = keys.iter().find(|k| !key_ok(k)) {
                let _ = bad;
                return Err(CjError::BadKey);
            }
            keys.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push('"');
                out.push_str(k);
                out.push_str("\":");
                write(&m[*k], depth + 1, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// Canonical text of `v` (validates the whole profile).
pub fn canon(v: &Value) -> Result<String, CjError> {
    let mut out = String::with_capacity(256);
    write(v, 1, &mut out)?;
    Ok(out)
}

/// `M(label, doc) = UTF8(label) || 0x00 || UTF8(OB-CJ1(doc))`
pub fn message(label: &str, doc: &Value) -> Result<Vec<u8>, CjError> {
    let c = canon(doc)?;
    let mut m = Vec::with_capacity(label.len() + 1 + c.len());
    m.extend_from_slice(label.as_bytes());
    m.push(0);
    m.extend_from_slice(c.as_bytes());
    Ok(m)
}

/// A copy of an object without its `sig` member (what every signature covers).
pub fn without_sig(v: &Value) -> Value {
    match v {
        Value::Object(m) => {
            let mut c = m.clone();
            c.remove("sig");
            Value::Object(c)
        }
        other => other.clone(),
    }
}

// ------------------------------------------------------------------------------------------------ strict parser

struct P<'a> {
    s: &'a [u8],
    i: usize,
}

impl<'a> P<'a> {
    fn ws(&mut self) {
        while self.i < self.s.len() && matches!(self.s[self.i], b' ' | b'\t' | b'\n' | b'\r') {
            self.i += 1;
        }
    }
    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }
    fn starts(&self, lit: &[u8]) -> bool {
        self.s[self.i..].starts_with(lit)
    }

    fn hex4(&mut self) -> Result<u16, CjError> {
        let h = self.s.get(self.i..self.i + 4).ok_or(CjError::Syntax)?;
        let t = std::str::from_utf8(h).map_err(|_| CjError::Syntax)?;
        if !t.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(CjError::Syntax);
        }
        self.i += 4;
        u16::from_str_radix(t, 16).map_err(|_| CjError::Syntax)
    }

    fn string(&mut self) -> Result<String, CjError> {
        self.i += 1; // opening quote
        let mut out = String::new();
        // UTF-16 code units from \u escapes are collected and decoded so that \ud83d\ude00 becomes one character;
        // a lone surrogate (escaped) is bad_unicode, like the spec's checkString.
        let mut pending: Vec<u16> = Vec::new();
        let flush = |pending: &mut Vec<u16>, out: &mut String| -> Result<(), CjError> {
            if pending.is_empty() {
                return Ok(());
            }
            for r in char::decode_utf16(pending.drain(..)) {
                out.push(r.map_err(|_| CjError::BadUnicode)?);
            }
            Ok(())
        };
        loop {
            let c = *self.s.get(self.i).ok_or(CjError::Syntax)?;
            if c == b'"' {
                self.i += 1;
                flush(&mut pending, &mut out)?;
                return Ok(out);
            }
            if c == b'\\' {
                let e = *self.s.get(self.i + 1).ok_or(CjError::Syntax)?;
                self.i += 2;
                if e == b'u' {
                    let u = self.hex4()?;
                    pending.push(u);
                    continue;
                }
                flush(&mut pending, &mut out)?;
                out.push(match e {
                    b'"' => '"',
                    b'\\' => '\\',
                    b'/' => '/',
                    b'b' => '\u{8}',
                    b'f' => '\u{c}',
                    b'n' => '\n',
                    b'r' => '\r',
                    b't' => '\t',
                    _ => return Err(CjError::Syntax),
                });
                continue;
            }
            flush(&mut pending, &mut out)?;
            if c < 0x20 {
                return Err(CjError::Syntax);
            }
            // copy one UTF-8 character (input is &str, so boundaries are valid)
            let len = match c {
                0x00..=0x7f => 1,
                0xc0..=0xdf => 2,
                0xe0..=0xef => 3,
                _ => 4,
            };
            let chunk = self.s.get(self.i..self.i + len).ok_or(CjError::Syntax)?;
            out.push_str(std::str::from_utf8(chunk).map_err(|_| CjError::BadUnicode)?);
            self.i += len;
        }
    }

    fn number(&mut self) -> Result<Value, CjError> {
        let start = self.i;
        if self.peek() == Some(b'-') {
            self.i += 1;
        }
        match self.peek() {
            Some(b'0') => self.i += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.i += 1;
                }
            }
            _ => return Err(CjError::Syntax),
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            self.i += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(CjError::Syntax);
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.i += 1;
            }
            is_float = true;
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.i += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.i += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(CjError::Syntax);
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.i += 1;
            }
            is_float = true;
        }
        if is_float {
            return Err(CjError::Float);
        }
        let tok = std::str::from_utf8(&self.s[start..self.i]).map_err(|_| CjError::Syntax)?;
        if tok == "-0" {
            return Err(CjError::NegZero);
        }
        let n: i128 = tok.parse().map_err(|_| CjError::IntRange)?;
        if n > MAX_SAFE as i128 || n < -(MAX_SAFE as i128) {
            return Err(CjError::IntRange);
        }
        Ok(Value::Number(Number::from(n as i64)))
    }

    fn value(&mut self, depth: usize) -> Result<Value, CjError> {
        if depth > 64 {
            return Err(CjError::TooDeep); // parser recursion guard; the profile limit (16) is checked by canon
        }
        self.ws();
        match self.peek() {
            Some(b'{') => {
                self.i += 1;
                let mut m = Map::new();
                self.ws();
                if self.peek() == Some(b'}') {
                    self.i += 1;
                    return Ok(Value::Object(m));
                }
                loop {
                    self.ws();
                    if self.peek() != Some(b'"') {
                        return Err(CjError::Syntax);
                    }
                    let k = self.string()?;
                    if m.contains_key(&k) {
                        return Err(CjError::DupKey);
                    }
                    self.ws();
                    if self.peek() != Some(b':') {
                        return Err(CjError::Syntax);
                    }
                    self.i += 1;
                    let v = self.value(depth + 1)?;
                    m.insert(k, v);
                    self.ws();
                    match self.peek() {
                        Some(b',') => self.i += 1,
                        Some(b'}') => {
                            self.i += 1;
                            return Ok(Value::Object(m));
                        }
                        _ => return Err(CjError::Syntax),
                    }
                }
            }
            Some(b'[') => {
                self.i += 1;
                let mut a = Vec::new();
                self.ws();
                if self.peek() == Some(b']') {
                    self.i += 1;
                    return Ok(Value::Array(a));
                }
                loop {
                    a.push(self.value(depth + 1)?);
                    self.ws();
                    match self.peek() {
                        Some(b',') => self.i += 1,
                        Some(b']') => {
                            self.i += 1;
                            return Ok(Value::Array(a));
                        }
                        _ => return Err(CjError::Syntax),
                    }
                }
            }
            Some(b'"') => Ok(Value::String(self.string()?)),
            Some(b't') if self.starts(b"true") => {
                self.i += 4;
                Ok(Value::Bool(true))
            }
            Some(b'f') if self.starts(b"false") => {
                self.i += 5;
                Ok(Value::Bool(false))
            }
            Some(b'n') if self.starts(b"null") => {
                self.i += 4;
                Ok(Value::Null)
            }
            Some(b'-' | b'0'..=b'9') => self.number(),
            _ => Err(CjError::Syntax),
        }
    }
}

/// Strict JSON text parser (number token form kept, duplicate keys refused).
pub fn parse_strict(text: &str) -> Result<Value, CjError> {
    let mut p = P {
        s: text.as_bytes(),
        i: 0,
    };
    let v = p.value(1)?;
    p.ws();
    if p.i != p.s.len() {
        return Err(CjError::Syntax);
    }
    Ok(v)
}

/// parse_strict + canon (what a verifier does with an incoming signed document).
pub fn parse_and_canon(text: &str) -> Result<(Value, String), CjError> {
    let v = parse_strict(text)?;
    let c = canon(&v)?;
    Ok((v, c))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn basics() {
        assert_eq!(
            canon(&json!({"b":1,"a":{"z":[1,2,{"y":null,"x":true}],"c":"é/"}})).unwrap(),
            r#"{"a":{"c":"é/","z":[1,2,{"x":true,"y":null}]},"b":1}"#
        );
        assert_eq!(canon(&json!({"a": 1.5})), Err(CjError::Float));
        assert_eq!(canon(&json!({"a": {}})), Err(CjError::EmptyObject));
        assert_eq!(canon(&json!({"A": 1})), Err(CjError::BadKey));
        assert_eq!(canon(&json!({"a": u64::MAX})), Err(CjError::IntRange));
        assert_eq!(
            message("l", &json!({"a":1})).unwrap(),
            b"l\0{\"a\":1}".to_vec()
        );
        assert_eq!(without_sig(&json!({"a":1,"sig":"x"})), json!({"a":1}));
    }

    #[test]
    fn parser_edge_cases() {
        assert_eq!(parse_strict("{\"a\":1,\"a\":2}"), Err(CjError::DupKey));
        assert_eq!(
            parse_strict("{\"a\":\"\\ud800\"}"),
            Err(CjError::BadUnicode)
        );
        assert_eq!(
            parse_strict("{\"a\":\"\\ud83d\\ude00\"}").unwrap(),
            json!({"a":"\u{1F600}"})
        );
        assert_eq!(parse_strict("[1,]"), Err(CjError::Syntax));
        assert_eq!(parse_strict("01"), Err(CjError::Syntax));
        assert_eq!(
            parse_strict("\"a\nb\""),
            Err(CjError::Syntax),
            "raw control char inside a string"
        );
        assert_eq!(parse_strict("-9007199254740992"), Err(CjError::IntRange));
    }
}
