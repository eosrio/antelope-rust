//! Subjective transaction time limits and read-only transaction settings (PRR-012).
//!
//! Mirrors Spring `producer_plugin` option handling:
//!
//! - `max-transaction-time` (milliseconds, `i32`): a negative value means unlimited. It bounds
//!   speculative signed transactions and is re-applied by `update_runtime_options`
//!   (`producer_plugin.cpp:1440, 1757-1758`).
//! - `read-only-threads`: defaults to `3` on a non-producer node that serves the chain API and to
//!   `0` otherwise; a non-zero value is rejected on a producer (`producer_plugin.cpp:1490-1506`).
//!   The read and write window options are only read when threads are enabled, the read window
//!   must exceed 10 ms, and the read-only max transaction time is computed once at startup as
//!   `min(max-transaction-time or unlimited, read_window - 10 ms)` (`producer_plugin.cpp:1507-1541`).
//!
//! This node executes read-only transactions serially on the chain writer: `read_only_threads > 0`
//! enables `/v1/chain/send_read_only_transaction`, it does not start a thread pool.

use antelope_chain::SavannaChainController;
use antelope_state::FinalizedBackend;

/// Default `max_transaction_time` in milliseconds.
///
/// Spring defaults to `block_interval_ms - 1` (499 ms). This node keeps 30 ms until subjective
/// billing exists, because failed speculative transactions are not billed.
pub const DEFAULT_MAX_TRANSACTION_TIME_MS: i32 = 30;

/// Spring `_ro_default_threads_nonproducer`: read-only threads on a non-producer API node.
pub const DEFAULT_READ_ONLY_THREADS_NONPRODUCER: u32 = 3;

/// Spring `_ro_max_threads_allowed`.
pub const MAX_READ_ONLY_THREADS: u32 = 128;

/// Spring default `read-only-write-window-time-us`.
pub const DEFAULT_READ_ONLY_WRITE_WINDOW_TIME_US: u32 = 200_000;

/// Spring default `read-only-read-window-time-us`.
pub const DEFAULT_READ_ONLY_READ_WINDOW_TIME_US: u32 = 60_000;

/// Spring `_ro_read_window_minimum_time_us`: the read window must be strictly greater, and the
/// read-only max transaction time leaves this much room inside the window.
pub const READ_ONLY_READ_WINDOW_MINIMUM_TIME_US: u32 = 10_000;

/// Spring message for `send_read_only_transaction` when read-only execution is disabled
/// (`chain_plugin.cpp:2614-2615`).
pub const READ_ONLY_DISABLED_MESSAGE: &str =
    "read-only transactions execution not enabled on API node. Set read-only-threads > 0";

/// Validates a configured `max_transaction_time` (milliseconds).
///
/// Negative values mean unlimited (Spring). `0` is rejected: it would fail every speculative
/// transaction.
pub fn validate_max_transaction_time_ms(ms: i32) -> Result<(), String> {
    if ms == 0 {
        return Err(
            "max_transaction_time must not be 0 (use a positive value in milliseconds, or a negative value for unlimited)"
                .to_owned(),
        );
    }
    Ok(())
}

/// Converts `max_transaction_time` (milliseconds; negative = unlimited) into the core limit in
/// microseconds. Unlimited maps to `u64::MAX`; core still clamps it by the objective CPU cap, the
/// account CPU limit plus leeway, and the validation deadline.
#[must_use]
pub fn max_transaction_time_us(ms: i32) -> u64 {
    if ms < 0 {
        u64::MAX
    } else {
        u64::from(ms.unsigned_abs()).saturating_mul(1_000)
    }
}

/// Read-only transaction options as configured (`[http]` keys and CLI flags).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadOnlyTrxOptions {
    /// Explicit `read_only_threads`. `None` resolves with Spring's default rule.
    pub threads: Option<u32>,
    /// `read_only_write_window_time_us`.
    pub write_window_time_us: u32,
    /// `read_only_read_window_time_us`.
    pub read_window_time_us: u32,
}

impl Default for ReadOnlyTrxOptions {
    fn default() -> Self {
        Self {
            threads: None,
            write_window_time_us: DEFAULT_READ_ONLY_WRITE_WINDOW_TIME_US,
            read_window_time_us: DEFAULT_READ_ONLY_READ_WINDOW_TIME_US,
        }
    }
}

impl ReadOnlyTrxOptions {
    /// Resolves the effective read-only settings with Spring's rules.
    ///
    /// `chain_api_enabled` is true when the HTTP chain API is served (Spring: `chain_api_plugin`
    /// loaded); `is_producer` is true when producer names are configured.
    pub fn resolve(
        &self,
        chain_api_enabled: bool,
        is_producer: bool,
    ) -> Result<ResolvedReadOnlyTrx, String> {
        let threads = match self.threads {
            Some(n) => n,
            None if chain_api_enabled && !is_producer => DEFAULT_READ_ONLY_THREADS_NONPRODUCER,
            None => 0,
        };
        if threads > 0 && is_producer {
            return Err("read-only-threads not allowed on producer node".to_owned());
        }
        if threads > 0 {
            if threads > MAX_READ_ONLY_THREADS {
                return Err(format!(
                    "read-only-threads ({threads}) greater than the number of threads allowed ({MAX_READ_ONLY_THREADS})"
                ));
            }
            if self.read_window_time_us <= READ_ONLY_READ_WINDOW_MINIMUM_TIME_US {
                return Err(format!(
                    "read-only-read-window-time-us ({}) must be at least greater than {READ_ONLY_READ_WINDOW_MINIMUM_TIME_US} us",
                    self.read_window_time_us
                ));
            }
        }
        Ok(ResolvedReadOnlyTrx {
            threads,
            write_window_time_us: self.write_window_time_us,
            read_window_time_us: self.read_window_time_us,
        })
    }
}

/// Effective read-only transaction settings after [`ReadOnlyTrxOptions::resolve`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedReadOnlyTrx {
    /// Effective `read_only_threads` (`0` = `send_read_only_transaction` disabled).
    pub threads: u32,
    /// `read_only_write_window_time_us`.
    pub write_window_time_us: u32,
    /// `read_only_read_window_time_us`.
    pub read_window_time_us: u32,
}

impl ResolvedReadOnlyTrx {
    /// Returns `true` when `/v1/chain/send_read_only_transaction` executes transactions.
    #[must_use]
    pub const fn enabled(&self) -> bool {
        self.threads > 0
    }

    /// Spring `_ro_max_trx_time_us`: `min(max_transaction_time or unlimited, read_window - 10 ms)`.
    /// `None` when read-only execution is disabled.
    #[must_use]
    pub fn max_transaction_time_us(&self, max_transaction_time_ms: i32) -> Option<u64> {
        if !self.enabled() {
            return None;
        }
        let window_cap = u64::from(
            self.read_window_time_us
                .saturating_sub(READ_ONLY_READ_WINDOW_MINIMUM_TIME_US),
        );
        Some(max_transaction_time_us(max_transaction_time_ms).min(window_cap))
    }
}

/// Setter surface for the controller's subjective transaction limits (mocked in tests).
pub trait TrxTimeLimits {
    /// Sets the speculative signed transaction limit in microseconds.
    fn set_max_trx_us(&mut self, us: u64);
    /// Sets the read-only transaction limit in microseconds.
    fn set_ro_max_trx_us(&mut self, us: u64);
}

impl<B: FinalizedBackend> TrxTimeLimits for SavannaChainController<B> {
    fn set_max_trx_us(&mut self, us: u64) {
        self.set_max_transaction_time_us(us);
    }

    fn set_ro_max_trx_us(&mut self, us: u64) {
        self.set_read_only_max_transaction_time_us(us);
    }
}

impl TrxTimeLimits for antelope_chain::SpeculativeTrxPolicy {
    fn set_max_trx_us(&mut self, us: u64) {
        self.set_max_transaction_time_us(us);
    }

    fn set_ro_max_trx_us(&mut self, us: u64) {
        self.set_read_only_max_transaction_time_us(us);
    }
}

/// Applies the startup limits: the speculative limit from `max_transaction_time_ms` and, when
/// read-only execution is enabled, the read-only limit computed once (Spring parity).
pub fn apply_startup_trx_time_limits(
    limits: &mut dyn TrxTimeLimits,
    max_transaction_time_ms: i32,
    read_only: &ResolvedReadOnlyTrx,
) {
    limits.set_max_trx_us(max_transaction_time_us(max_transaction_time_ms));
    if let Some(ro_us) = read_only.max_transaction_time_us(max_transaction_time_ms) {
        limits.set_ro_max_trx_us(ro_us);
    }
}

/// Re-applies only the speculative limit after `update_runtime_options` changed
/// `max_transaction_time` (Spring `update_runtime_options` leaves the read-only limit fixed).
pub fn apply_updated_max_transaction_time(
    limits: &mut dyn TrxTimeLimits,
    max_transaction_time_ms: i32,
) {
    limits.set_max_trx_us(max_transaction_time_us(max_transaction_time_ms));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct RecordingLimits {
        calls: Vec<(&'static str, u64)>,
    }

    impl TrxTimeLimits for RecordingLimits {
        fn set_max_trx_us(&mut self, us: u64) {
            self.calls.push(("max", us));
        }

        fn set_ro_max_trx_us(&mut self, us: u64) {
            self.calls.push(("ro", us));
        }
    }

    fn api_node() -> ResolvedReadOnlyTrx {
        ReadOnlyTrxOptions::default()
            .resolve(true, false)
            .expect("api node resolves")
    }

    #[test]
    fn startup_applies_max_and_spring_read_only_formula() {
        let mut limits = RecordingLimits::default();
        apply_startup_trx_time_limits(&mut limits, DEFAULT_MAX_TRANSACTION_TIME_MS, &api_node());
        assert_eq!(limits.calls, vec![("max", 30_000), ("ro", 30_000)]);

        // A larger max is capped by the read window minus 10 ms for read-only transactions.
        let mut limits = RecordingLimits::default();
        apply_startup_trx_time_limits(&mut limits, 100, &api_node());
        assert_eq!(limits.calls, vec![("max", 100_000), ("ro", 50_000)]);

        // Unlimited max: speculative unlimited, read-only bounded by the window.
        let mut limits = RecordingLimits::default();
        apply_startup_trx_time_limits(&mut limits, -1, &api_node());
        assert_eq!(limits.calls, vec![("max", u64::MAX), ("ro", 50_000)]);
    }

    #[test]
    fn startup_skips_read_only_limit_when_disabled() {
        let disabled = ReadOnlyTrxOptions::default()
            .resolve(false, false)
            .expect("no api resolves");
        assert!(!disabled.enabled());
        let mut limits = RecordingLimits::default();
        apply_startup_trx_time_limits(&mut limits, 30, &disabled);
        assert_eq!(limits.calls, vec![("max", 30_000)]);
    }

    #[test]
    fn runtime_update_reapplies_only_the_speculative_limit() {
        let mut limits = RecordingLimits::default();
        apply_updated_max_transaction_time(&mut limits, 100);
        apply_updated_max_transaction_time(&mut limits, -1);
        assert_eq!(limits.calls, vec![("max", 100_000), ("max", u64::MAX)]);
    }

    #[test]
    fn read_only_threads_resolution_follows_spring() {
        let opts = ReadOnlyTrxOptions::default();
        assert_eq!(opts.resolve(true, false).unwrap().threads, 3);
        assert_eq!(opts.resolve(true, true).unwrap().threads, 0);
        assert_eq!(opts.resolve(false, false).unwrap().threads, 0);

        let explicit = ReadOnlyTrxOptions {
            threads: Some(2),
            ..ReadOnlyTrxOptions::default()
        };
        assert_eq!(explicit.resolve(false, false).unwrap().threads, 2);
        let err = explicit.resolve(true, true).unwrap_err();
        assert!(err.contains("not allowed on producer node"), "{err}");

        let zero_on_producer = ReadOnlyTrxOptions {
            threads: Some(0),
            ..ReadOnlyTrxOptions::default()
        };
        assert_eq!(zero_on_producer.resolve(true, true).unwrap().threads, 0);

        let too_many = ReadOnlyTrxOptions {
            threads: Some(MAX_READ_ONLY_THREADS + 1),
            ..ReadOnlyTrxOptions::default()
        };
        assert!(too_many.resolve(true, false).is_err());

        let tiny_window = ReadOnlyTrxOptions {
            read_window_time_us: READ_ONLY_READ_WINDOW_MINIMUM_TIME_US,
            ..ReadOnlyTrxOptions::default()
        };
        assert!(tiny_window.resolve(true, false).is_err());
        // Window options are only validated when read-only execution is enabled.
        assert_eq!(tiny_window.resolve(true, true).unwrap().threads, 0);
    }

    #[test]
    fn max_transaction_time_validation_and_conversion() {
        assert!(validate_max_transaction_time_ms(0).is_err());
        assert!(validate_max_transaction_time_ms(-1).is_ok());
        assert!(validate_max_transaction_time_ms(30).is_ok());
        assert_eq!(max_transaction_time_us(30), 30_000);
        assert_eq!(max_transaction_time_us(-5), u64::MAX);
        assert_eq!(max_transaction_time_us(i32::MAX), 2_147_483_647_000);
    }
}
