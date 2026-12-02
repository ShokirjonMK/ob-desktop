//! Nonce replay cache and timestamp window. Time is always passed in (ms since epoch) so tests are deterministic.
use crate::{Error, Result};
use std::collections::HashMap;

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// |now - ts| must be within `skew_ms`.
pub fn check_time(ts_ms: u64, now_ms: u64, skew_ms: u64) -> Result<()> {
    let d = ts_ms.abs_diff(now_ms);
    if d > skew_ms {
        Err(Error::Clock)
    } else {
        Ok(())
    }
}

/// A nonce is 16..=128 chars of `[A-Za-z0-9._-]`.
pub fn nonce_valid(n: &str) -> bool {
    (16..=128).contains(&n.len())
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

/// Bounded cache of seen nonces; entries expire after `ttl_ms`.
#[derive(Debug)]
pub struct NonceCache {
    ttl_ms: u64,
    max: usize,
    seen: HashMap<String, u64>,
}

impl NonceCache {
    pub fn new(ttl_ms: u64, max: usize) -> Self {
        NonceCache {
            ttl_ms,
            max,
            seen: HashMap::new(),
        }
    }

    /// Err(Replay) if the nonce was seen inside the TTL; otherwise records it.
    pub fn check_and_insert(&mut self, nonce: &str, now_ms: u64) -> Result<()> {
        if !nonce_valid(nonce) {
            return Err(Error::Protocol("bad nonce".into()));
        }
        self.seen
            .retain(|_, t| now_ms.saturating_sub(*t) <= self.ttl_ms);
        if self.seen.contains_key(nonce) {
            return Err(Error::Replay);
        }
        if self.seen.len() >= self.max {
            // under attack: drop the oldest entry rather than grow without bound
            if let Some(oldest) = self
                .seen
                .iter()
                .min_by_key(|(_, t)| **t)
                .map(|(k, _)| k.clone())
            {
                self.seen.remove(&oldest);
            }
        }
        self.seen.insert(nonce.to_string(), now_ms);
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.seen.len()
    }

    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
}

/// Sliding-window rate limiter: at most `limit` events per `window_ms`.
#[derive(Debug)]
pub struct RateLimiter {
    limit: usize,
    window_ms: u64,
    events: std::collections::VecDeque<u64>,
}

impl RateLimiter {
    pub fn new(limit: usize, window_ms: u64) -> Self {
        RateLimiter {
            limit,
            window_ms,
            events: Default::default(),
        }
    }

    /// true = allowed (and counted)
    pub fn allow(&mut self, now_ms: u64) -> bool {
        while let Some(&t) = self.events.front() {
            if now_ms.saturating_sub(t) > self.window_ms {
                self.events.pop_front();
            } else {
                break;
            }
        }
        if self.events.len() >= self.limit {
            return false;
        }
        self.events.push_back(now_ms);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_window() {
        assert!(check_time(1_000_000, 1_030_000, 60_000).is_ok());
        assert!(check_time(1_000_000, 1_070_000, 60_000).is_err());
        assert!(check_time(1_070_000, 1_000_000, 60_000).is_err());
    }

    #[test]
    fn replay_detected_then_expires() {
        let mut c = NonceCache::new(10_000, 100);
        assert!(c.check_and_insert("aaaaaaaaaaaaaaaa", 0).is_ok());
        assert!(matches!(
            c.check_and_insert("aaaaaaaaaaaaaaaa", 5_000),
            Err(Error::Replay)
        ));
        assert!(
            c.check_and_insert("aaaaaaaaaaaaaaaa", 20_000).is_ok(),
            "expired entry may be reused"
        );
    }

    #[test]
    fn bad_nonce_rejected() {
        let mut c = NonceCache::new(1000, 10);
        assert!(c.check_and_insert("short", 0).is_err());
        assert!(c.check_and_insert("has space in it nonce", 0).is_err());
    }

    #[test]
    fn cache_is_bounded() {
        let mut c = NonceCache::new(1_000_000, 3);
        for i in 0..10u64 {
            c.check_and_insert(&format!("nonce-number-{i:04}"), i)
                .unwrap();
        }
        assert_eq!(c.len(), 3);
    }

    #[test]
    fn rate_limiter() {
        let mut r = RateLimiter::new(3, 1000);
        assert!(r.allow(0) && r.allow(1) && r.allow(2));
        assert!(!r.allow(3));
        assert!(r.allow(1500));
    }
}
