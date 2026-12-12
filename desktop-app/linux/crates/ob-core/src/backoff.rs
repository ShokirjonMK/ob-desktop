//! Reconnect backoff: exponential growth with FULL jitter (avoids the reconnect storm of 01 section 1.5) and `retry_after` support.
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct Backoff {
    base_ms: u64,
    cap_ms: u64,
    min_ms: u64,
    attempt: u32,
}

impl Backoff {
    pub fn new(base_ms: u64, cap_ms: u64) -> Self {
        Backoff {
            base_ms: base_ms.max(1),
            cap_ms: cap_ms.max(base_ms.max(1)),
            min_ms: 250,
            attempt: 0,
        }
    }

    pub fn attempt(&self) -> u32 {
        self.attempt
    }

    pub fn reset(&mut self) {
        self.attempt = 0;
    }

    /// Upper bound of the next window: `min(cap, base * 2^attempt)`.
    pub fn ceiling_ms(&self) -> u64 {
        let shift = self.attempt.min(30);
        self.base_ms.saturating_mul(1u64 << shift).min(self.cap_ms)
    }

    /// Next delay. `unit` is a uniform random number in [0,1) (injected for tests); `retry_after_ms` from the server is a lower bound.
    pub fn next_delay(&mut self, unit: f64, retry_after_ms: Option<u64>) -> Duration {
        let ceiling = self.ceiling_ms();
        let unit = if unit.is_finite() {
            unit.clamp(0.0, 0.999_999)
        } else {
            0.5
        };
        let jittered = ((ceiling as f64) * unit) as u64;
        let d = retry_after_floor(jittered.max(self.min_ms), retry_after_ms);
        self.attempt = self.attempt.saturating_add(1);
        Duration::from_millis(d)
    }

    /// `next_delay` with the system RNG.
    pub fn next_random(&mut self, retry_after_ms: Option<u64>) -> Duration {
        let r = crate::crypto::random::<4>();
        let u = u32::from_be_bytes(r) as f64 / (u32::MAX as f64 + 1.0);
        self.next_delay(u, retry_after_ms)
    }
}

/// Registration refused by the server with a 4xx (e.g. `quote_replay`, daily / hourly limit): the next attempt waits at least
/// this long (Windows 1.0.15 `RegistrationRefusalMinMs`). The server counts EVERY `register/begin|finish` attempt, failed ones
/// too (per computer / day and per address / hour): four attempts in 22 seconds once used up a computer's whole day.
pub const REGISTRATION_REFUSAL_MIN_MS: u64 = 5 * 60_000;
/// `registration_paused` (503 + Retry-After): the panel stopped new registrations; wait 15 minutes .. 6 hours (Windows).
pub const REGISTRATION_PAUSED_MIN_MS: u64 = 15 * 60_000;
pub const REGISTRATION_PAUSED_MAX_MS: u64 = 6 * 3_600_000;
/// A server `Retry-After` never stretches an ordinary retry beyond one hour.
pub const RETRY_AFTER_CAP_MS: u64 = 3_600_000;

/// A server `Retry-After` is a lower bound of a retry wait, clamped to [`RETRY_AFTER_CAP_MS`] (V27 `retry_after_wait`).
pub fn retry_after_floor(wait_ms: u64, retry_after_ms: Option<u64>) -> u64 {
    match retry_after_ms {
        Some(ra) => wait_ms.max(ra.min(RETRY_AFTER_CAP_MS)),
        None => wait_ms,
    }
}

/// A registration failure that is a server REFUSAL (4xx): the wait gets the 5-minute floor + jitter and is shown / kept as
/// a hold (V27 `registration_wait.expect.hold`).
pub fn is_refusal(status: Option<u16>) -> bool {
    matches!(status, Some(400..=499))
}

/// Adds 0..20% on top of a wait (`unit` in [0,1), injected for tests) so that many computers do not retry at the same instant
/// (Windows 1.0.16 `Jitter`). V27: `floor(u * 0.2 * ms)` milliseconds are added, never subtracted. A zero wait stays zero.
pub fn jitter(d: Duration, unit: f64) -> Duration {
    let unit = if unit.is_finite() {
        unit.clamp(0.0, 0.999_999)
    } else {
        0.0
    };
    let ms = d.as_millis().min(u64::MAX as u128) as u64;
    d + Duration::from_millis((unit * 0.2 * ms as f64).floor() as u64)
}

/// [`jitter`] with the system RNG.
pub fn jitter_random(d: Duration) -> Duration {
    let r = crate::crypto::random::<4>();
    jitter(d, u32::from_be_bytes(r) as f64 / (u32::MAX as f64 + 1.0))
}

/// How long to wait before the next registration attempt after a failure. `base` = the ordinary backoff delay; `status` = HTTP
/// status of a server refusal (None for transport errors); `refusal_min_ms` = [`REGISTRATION_REFUSAL_MIN_MS`] (test builds shrink it).
pub fn registration_wait(
    base: Duration,
    status: Option<u16>,
    code: &str,
    retry_after_ms: Option<u64>,
    refusal_min_ms: u64,
) -> Duration {
    let ra = retry_after_ms.unwrap_or(0);
    if code == "registration_paused" {
        return Duration::from_millis(
            ra.clamp(REGISTRATION_PAUSED_MIN_MS, REGISTRATION_PAUSED_MAX_MS),
        );
    }
    let mut d = base.max(Duration::from_millis(ra.min(RETRY_AFTER_CAP_MS)));
    if is_refusal(status) {
        d = d.max(Duration::from_millis(refusal_min_ms));
    }
    d
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ceiling_doubles_then_caps() {
        let mut b = Backoff::new(1000, 8000);
        let mut c = vec![];
        for _ in 0..6 {
            c.push(b.ceiling_ms());
            b.next_delay(0.5, None);
        }
        assert_eq!(c, vec![1000, 2000, 4000, 8000, 8000, 8000]);
    }

    #[test]
    fn full_jitter_stays_within_window() {
        let mut b = Backoff::new(1000, 60_000);
        for _ in 0..5 {
            b.next_delay(0.9, None);
        }
        let ceiling = b.ceiling_ms();
        for u in [0.0, 0.1, 0.5, 0.999] {
            let mut x = b.clone();
            let d = x.next_delay(u, None).as_millis() as u64;
            assert!(d >= 250 && d <= ceiling, "{d} not in [250,{ceiling}]");
        }
    }

    #[test]
    fn jitter_actually_spreads() {
        let ds: std::collections::BTreeSet<u64> = (0..20)
            .map(|i| {
                let mut b = Backoff::new(1000, 60_000);
                for _ in 0..4 {
                    b.next_delay(0.5, None);
                }
                b.next_delay(i as f64 / 20.0, None).as_millis() as u64
            })
            .collect();
        assert!(ds.len() >= 15, "delays should be spread, got {}", ds.len());
    }

    #[test]
    fn retry_after_is_a_floor() {
        let mut b = Backoff::new(1000, 60_000);
        assert_eq!(b.next_delay(0.0, Some(30_000)).as_millis(), 30_000);
    }

    #[test]
    fn retry_after_is_capped_at_one_hour() {
        let mut b = Backoff::new(1000, 60_000);
        assert_eq!(
            b.next_delay(0.0, Some(9_999_999_999)).as_millis() as u64,
            RETRY_AFTER_CAP_MS
        );
    }

    #[test]
    fn jitter_adds_zero_to_twenty_percent() {
        let d = Duration::from_secs(100);
        assert_eq!(jitter(d, 0.0), d);
        assert_eq!(jitter(d, 0.5), Duration::from_secs(110));
        assert!(jitter(d, 0.999_999_9) < Duration::from_secs(120));
        assert_eq!(jitter(d, f64::NAN), d);
        assert_eq!(jitter(Duration::ZERO, 0.9), Duration::ZERO);
        for _ in 0..50 {
            let j = jitter_random(d);
            assert!(j >= d && j < Duration::from_secs(120), "{j:?}");
        }
    }

    #[test]
    fn reset_and_garbage_input() {
        let mut b = Backoff::new(1000, 60_000);
        b.next_delay(f64::NAN, None);
        b.next_delay(-5.0, None);
        assert_eq!(b.attempt(), 2);
        b.reset();
        assert_eq!(b.ceiling_ms(), 1000);
    }

    #[test]
    fn registration_refusal_floor() {
        let base = Duration::from_secs(2);
        let min = REGISTRATION_REFUSAL_MIN_MS;
        // 4xx (quote_replay 409, limits 429/403): never sooner than 5 minutes
        for st in [400u16, 403, 409, 429, 499] {
            let d = registration_wait(base, Some(st), "quote_replay", None, min);
            assert!(d >= Duration::from_secs(300), "{st}: {d:?}");
        }
        // 5xx / transport: the ordinary backoff
        assert_eq!(
            registration_wait(base, Some(502), "http_502", None, min),
            base
        );
        assert_eq!(registration_wait(base, None, "offline", None, min), base);
        // Retry-After is a lower bound but never stretches beyond one hour
        assert_eq!(
            registration_wait(base, Some(503), "internal_error", Some(90_000), min),
            Duration::from_secs(90)
        );
        assert_eq!(
            registration_wait(base, Some(503), "internal_error", Some(9_999_999_999), min),
            Duration::from_millis(RETRY_AFTER_CAP_MS)
        );
        assert_eq!(
            registration_wait(base, Some(429), "rate_limited", Some(9_999_999_999), min),
            Duration::from_millis(RETRY_AFTER_CAP_MS)
        );
        // registration_paused: 15 min .. 6 h
        assert_eq!(
            registration_wait(base, Some(503), "registration_paused", None, min),
            Duration::from_secs(15 * 60)
        );
        assert_eq!(
            registration_wait(base, Some(503), "registration_paused", Some(3_600_000), min),
            Duration::from_secs(3600)
        );
        assert_eq!(
            registration_wait(base, Some(503), "registration_paused", Some(u64::MAX), min),
            Duration::from_millis(REGISTRATION_PAUSED_MAX_MS)
        );
        // test builds may shrink the floor
        assert_eq!(
            registration_wait(base, Some(409), "quote_replay", None, 3_000),
            Duration::from_secs(3)
        );
    }
}
