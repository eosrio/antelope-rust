//! Injectable millisecond clock for `[ha_mesh]` lease, heartbeat and election timing.
//!
//! Every lease deadline, heartbeat cadence, election timeout and FSI/threshold waiter deadline
//! inside one `[ha_mesh]` service is computed from a single [`HaClock`], and the
//! [`super::HaSigningGate`] checks its lease against the same clock. Production always uses
//! [`MonotonicClock`]; no configuration key can select anything else.
//!
//! [`ManualClock`] is a test-only clock (public but `#[doc(hidden)]`, because integration tests
//! compile the library without `cfg(test)`). Time only moves when a test advances it, so lease
//! expiry and election timeouts become deterministic under arbitrary CPU contention.
//!
//! Chain-time math (block slots, head age) and the transport handshake skew check keep using
//! the wall clock; only lease-local intervals use this clock. The wall-clock bound on cosigned
//! and replicated vote timestamps (PRR-068) reads a separate [`HaClock`] that returns Unix epoch
//! milliseconds: [`SystemWallClock`] in production, a `ManualClock` in tests.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

/// Source of the millisecond timestamps used for `[ha_mesh]` lease and election timing.
///
/// Values are only compared with other values from the same clock (intervals and deadlines),
/// never with wall-clock time from another host.
pub trait HaClock: Send + Sync + std::fmt::Debug + 'static {
    /// Current time in milliseconds on this clock.
    fn now_ms(&self) -> u64;
}

/// Process-wide monotonic clock anchored once at the wall-clock time of first use.
///
/// Readings start near Unix epoch milliseconds (so status output and the opaque heartbeat
/// `sent_at_ms` echo keep their familiar magnitude) but advance with [`Instant`], so a wall-clock
/// step (NTP correction, operator `date` change) can neither extend nor cut short a signing lease.
#[derive(Debug, Clone, Copy, Default)]
pub struct MonotonicClock;

fn monotonic_anchor() -> &'static (Instant, u64) {
    static ANCHOR: OnceLock<(Instant, u64)> = OnceLock::new();
    ANCHOR.get_or_init(|| (Instant::now(), super::current_unix_ms_u64()))
}

impl HaClock for MonotonicClock {
    fn now_ms(&self) -> u64 {
        let (base, wall_at_base) = monotonic_anchor();
        let elapsed = u64::try_from(base.elapsed().as_millis()).unwrap_or(u64::MAX);
        wall_at_base.saturating_add(elapsed)
    }
}

/// Wall clock returning the current Unix epoch milliseconds (`SystemTime`).
///
/// Used only to bound vote timestamps against real chain time (PRR-068), never for lease
/// timing: it can step when the host clock is corrected.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemWallClock;

impl HaClock for SystemWallClock {
    fn now_ms(&self) -> u64 {
        super::current_unix_ms_u64()
    }
}

/// Manually driven clock for deterministic tests. Time never advances on its own.
///
/// Not reachable from configuration; production code paths always construct [`MonotonicClock`].
#[doc(hidden)]
#[derive(Debug, Clone)]
pub struct ManualClock(Arc<AtomicU64>);

impl ManualClock {
    /// Creates a manual clock frozen at `start_ms`.
    #[must_use]
    pub fn new(start_ms: u64) -> Self {
        Self(Arc::new(AtomicU64::new(start_ms)))
    }

    /// Sets the absolute time. Callers are responsible for never moving it backwards.
    pub fn set(&self, now_ms: u64) {
        self.0.store(now_ms, Ordering::Release);
    }

    /// Advances the clock by `delta_ms` and returns the new time.
    pub fn advance(&self, delta_ms: u64) -> u64 {
        self.0
            .fetch_add(delta_ms, Ordering::AcqRel)
            .saturating_add(delta_ms)
    }

    /// Current time of this clock.
    #[must_use]
    pub fn now(&self) -> u64 {
        self.0.load(Ordering::Acquire)
    }
}

impl HaClock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.now()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn monotonic_clock_never_goes_backwards_and_starts_near_unix_time() {
        let clock = MonotonicClock;
        let a = clock.now_ms();
        let b = clock.now_ms();
        assert!(b >= a);
        // Anchored to the wall clock on first use: within a day of the current Unix time.
        let wall = super::super::current_unix_ms_u64();
        assert!(a.abs_diff(wall) < 86_400_000);
    }

    #[test]
    fn manual_clock_only_moves_when_driven() {
        let clock = ManualClock::new(1_000);
        let shared = clock.clone();
        std::thread::sleep(std::time::Duration::from_millis(5));
        assert_eq!(clock.now_ms(), 1_000);
        assert_eq!(shared.advance(250), 1_250);
        assert_eq!(clock.now_ms(), 1_250);
        clock.set(2_000);
        assert_eq!(shared.now(), 2_000);
    }
}
