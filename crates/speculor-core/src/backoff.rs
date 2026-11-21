//! Exponential backoff with bounded jitter for network retries.
//!
//! Ported from the legacy `network::calculate_backoff`. The nominal delay
//! doubles on every attempt up to `max`; jitter then scales it into
//! `[75%, 100%]` of nominal, so a fleet of agents retrying after the same
//! outage spreads out while the delay never exceeds `max`. (The legacy version
//! jittered up to 125%, past the configured ceiling.)

use std::time::Duration;

const NANOS_PER_SEC: u128 = 1_000_000_000;

/// Retry delay schedule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Backoff {
    base: Duration,
    max: Duration,
}

impl Backoff {
    /// Creates a schedule starting at `base` and capped at `max`.
    /// A `base` larger than `max` is clamped to `max`.
    pub fn new(base: Duration, max: Duration) -> Self {
        Self {
            base: base.min(max),
            max,
        }
    }

    /// Deterministic delay for `attempt` (0-based): `min(base * 2^attempt, max)`.
    pub fn nominal(&self, attempt: u32) -> Duration {
        let factor = 1u128.checked_shl(attempt).unwrap_or(u128::MAX);
        let nanos = self
            .base
            .as_nanos()
            .saturating_mul(factor)
            .min(self.max.as_nanos());
        duration_from_nanos(nanos)
    }

    /// Jittered delay for `attempt`, uniformly drawn from
    /// `[0.75 * nominal, nominal]`.
    pub fn delay(&self, attempt: u32) -> Duration {
        let nominal = self.nominal(attempt).as_nanos();
        let offset = fastrand::u128(0..=nominal / 4);
        duration_from_nanos(nominal - offset)
    }
}

fn duration_from_nanos(nanos: u128) -> Duration {
    let secs = u64::try_from(nanos / NANOS_PER_SEC).unwrap_or(u64::MAX);
    // The remainder is always < 1e9, so it fits in u32.
    let subsec = (nanos % NANOS_PER_SEC) as u32;
    Duration::new(secs, subsec)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEC: Duration = Duration::from_secs(1);

    #[test]
    fn nominal_doubles_until_the_cap() {
        let b = Backoff::new(SEC, Duration::from_secs(300));
        let observed: Vec<u64> = (0..10).map(|a| b.nominal(a).as_secs()).collect();
        assert_eq!(observed, [1, 2, 4, 8, 16, 32, 64, 128, 256, 300]);
    }

    #[test]
    fn huge_attempts_saturate_at_the_cap() {
        let b = Backoff::new(SEC, Duration::from_secs(300));
        for attempt in [63, 64, 127, 128, u32::MAX] {
            assert_eq!(
                b.nominal(attempt),
                Duration::from_secs(300),
                "attempt {attempt}"
            );
            assert!(b.delay(attempt) <= Duration::from_secs(300));
        }
    }

    #[test]
    fn delay_stays_within_75_to_100_percent_of_nominal() {
        let b = Backoff::new(Duration::from_millis(250), Duration::from_secs(60));
        for attempt in 0..12 {
            let nominal = b.nominal(attempt);
            for _ in 0..50 {
                let d = b.delay(attempt);
                assert!(d <= nominal, "attempt {attempt}: {d:?} > {nominal:?}");
                assert!(
                    d >= nominal * 3 / 4,
                    "attempt {attempt}: {d:?} < 75% of {nominal:?}"
                );
            }
        }
    }

    #[test]
    fn jitter_actually_varies() {
        let b = Backoff::new(SEC, Duration::from_secs(300));
        let samples: std::collections::HashSet<Duration> = (0..200).map(|_| b.delay(5)).collect();
        assert!(samples.len() > 1, "jitter produced a single value");
    }

    #[test]
    fn zero_base_means_no_delay() {
        let b = Backoff::new(Duration::ZERO, Duration::from_secs(300));
        assert_eq!(b.nominal(10), Duration::ZERO);
        assert_eq!(b.delay(10), Duration::ZERO);
    }

    #[test]
    fn base_above_max_is_clamped() {
        let b = Backoff::new(Duration::from_secs(10), Duration::from_secs(3));
        assert_eq!(b.nominal(0), Duration::from_secs(3));
    }
}
