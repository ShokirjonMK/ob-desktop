//! Strict semantic version compare (`MAJOR.MINOR.PATCH`, no leading zeros, each part <= 5 digits), spec misc.json.
use std::cmp::Ordering;

pub fn parse(v: &str) -> Option<[u32; 3]> {
    let mut out = [0u32; 3];
    let mut it = v.split('.');
    for slot in out.iter_mut() {
        let p = it.next()?;
        if p.is_empty()
            || p.len() > 5
            || !p.bytes().all(|b| b.is_ascii_digit())
            || (p.len() > 1 && p.starts_with('0'))
        {
            return None;
        }
        *slot = p.parse().ok()?;
    }
    if it.next().is_some() {
        return None;
    }
    Some(out)
}

/// `Err(BadVersion)` = bad_version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BadVersion;

pub fn cmp(a: &str, b: &str) -> Result<Ordering, BadVersion> {
    Ok(parse(a)
        .ok_or(BadVersion)?
        .cmp(&parse(b).ok_or(BadVersion)?))
}

/// true when `current` < `min`. An unparseable `current` counts as outdated (fail closed); an unparseable `min` is ignored.
pub fn is_outdated(current: &str, min: &str) -> bool {
    match (parse(current), parse(min)) {
        (Some(c), Some(m)) => c < m,
        (None, Some(_)) => true,
        _ => false,
    }
}
