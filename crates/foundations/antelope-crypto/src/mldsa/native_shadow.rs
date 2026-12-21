//! Bounded off-thread Stage 1 shadow verification comparing `antelope-mldsa-native`
//! against the deciding `ml-dsa 0.1.2` verifier.
//!
//! Invariants and hot-path cost:
//! - Zero `unsafe` code (`antelope-crypto` keeps `unsafe_code = "deny"`).
//! - On the deciding thread, enqueueing performs a non-blocking `try_send` onto a bounded
//!   `sync_channel(64)` with silent drop on backpressure. Before `try_send`, it copies `pk`,
//!   `sig`, `msg`, and `ctx` into heap buffers (up to ~72 KiB at the 64 KiB WASM host message
//!   limit) and, if not already initialized at startup, spawns the background worker thread once.
//!   It never blocks on C verification and can never alter the deciding `ml-dsa 0.1.2` result.
//! - On any disagreement, the worker increments the disagreement counter, captures up to the
//!   first 8 disagreeing inputs in memory (truncating captured message bytes at 64 KiB), and
//!   emits a rate-limited `tracing::error!` carrying ONLY
//!   `SHA-256(level || pk || msg || ctx || sig)` (never raw key/message/context/signature bytes).

use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(any(test, not(target_arch = "wasm32")))]
use sha2::{Digest, Sha256};

use super::{
    MLDSA44_PUBLIC_KEY_LEN, MLDSA44_SIGNATURE_LEN, MLDSA65_PUBLIC_KEY_LEN, MLDSA65_SIGNATURE_LEN,
    MLDSA87_PUBLIC_KEY_LEN, MLDSA87_SIGNATURE_LEN, MlDsaShadowDisagreementSample,
};

static SHADOW_CHECKED: AtomicU64 = AtomicU64::new(0);
static SHADOW_DISAGREEMENTS: AtomicU64 = AtomicU64::new(0);
static SHADOW_DROPPED: AtomicU64 = AtomicU64::new(0);

#[must_use]
pub(super) fn checked_count() -> u64 {
    SHADOW_CHECKED.load(Ordering::Relaxed)
}

#[must_use]
pub(super) fn disagreement_count() -> u64 {
    SHADOW_DISAGREEMENTS.load(Ordering::Relaxed)
}

#[must_use]
pub(super) fn dropped_count() -> u64 {
    SHADOW_DROPPED.load(Ordering::Relaxed)
}

#[cfg(not(target_arch = "wasm32"))]
mod worker {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::sync::mpsc::{self, SyncSender, TrySendError};
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};

    pub(super) const SHADOW_QUEUE_CAPACITY: usize = 64;
    const SHADOW_WORKER_STACK_BYTES: usize = 2 * 1024 * 1024;
    pub(super) const LOG_BURST_LIMIT: u64 = 5;
    pub(super) const LOG_MIN_INTERVAL: Duration = Duration::from_secs(10);
    pub(super) const MAX_CAPTURED_DISAGREEMENTS: usize = 8;
    pub(super) const MAX_CAPTURED_MSG_BYTES: usize = 65_536;

    static IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);
    static DISPATCHER: OnceLock<Option<SyncSender<ShadowMsg>>> = OnceLock::new();
    static DISAGREEMENT_SAMPLES: Mutex<Vec<MlDsaShadowDisagreementSample>> = Mutex::new(Vec::new());

    enum ShadowPayload {
        MlDsa44 {
            pk: Box<[u8; MLDSA44_PUBLIC_KEY_LEN]>,
            sig: Box<[u8; MLDSA44_SIGNATURE_LEN]>,
        },
        MlDsa65 {
            pk: Box<[u8; MLDSA65_PUBLIC_KEY_LEN]>,
            sig: Box<[u8; MLDSA65_SIGNATURE_LEN]>,
        },
        MlDsa87 {
            pk: Box<[u8; MLDSA87_PUBLIC_KEY_LEN]>,
            sig: Box<[u8; MLDSA87_SIGNATURE_LEN]>,
        },
    }

    struct ShadowJob {
        payload: ShadowPayload,
        msg: Vec<u8>,
        ctx: Vec<u8>,
        expected: bool,
    }

    enum ShadowMsg {
        Verify(ShadowJob),
        Fence(mpsc::SyncSender<()>),
        #[cfg(any(test, feature = "test-hooks"))]
        Pause {
            entered: mpsc::SyncSender<()>,
            release: mpsc::Receiver<()>,
        },
    }

    pub(super) struct LogRateLimiter {
        emitted: u64,
        suppressed: u64,
        last_log: Option<Instant>,
    }

    impl LogRateLimiter {
        pub(super) const fn new() -> Self {
            Self {
                emitted: 0,
                suppressed: 0,
                last_log: None,
            }
        }

        pub(super) fn should_log(&mut self, now: Instant) -> Option<u64> {
            let allow = if self.emitted < LOG_BURST_LIMIT {
                true
            } else {
                self.last_log
                    .is_none_or(|prev| now.saturating_duration_since(prev) >= LOG_MIN_INTERVAL)
            };
            if allow {
                let suppressed = self.suppressed;
                self.suppressed = 0;
                self.emitted = self.emitted.saturating_add(1);
                self.last_log = Some(now);
                Some(suppressed)
            } else {
                self.suppressed = self.suppressed.saturating_add(1);
                None
            }
        }
    }

    fn dispatcher() -> Option<&'static SyncSender<ShadowMsg>> {
        if !antelope_mldsa_native::is_supported() {
            return None;
        }
        DISPATCHER
            .get_or_init(|| {
                let (tx, rx) = mpsc::sync_channel::<ShadowMsg>(SHADOW_QUEUE_CAPACITY);
                let spawned = std::thread::Builder::new()
                    .name("antelope-mldsa-shadow".to_owned())
                    .stack_size(SHADOW_WORKER_STACK_BYTES)
                    .spawn(move || worker_loop(rx));
                match spawned {
                    Ok(_handle) => Some(tx),
                    Err(err) => {
                        tracing::warn!(
                            target: "crypto",
                            error = %err,
                            "failed to spawn native-mldsa shadow worker thread; shadow checks disabled"
                        );
                        None
                    }
                }
            })
            .as_ref()
    }

    #[must_use]
    pub(in crate::mldsa) fn worker_active() -> bool {
        dispatcher().is_some()
    }

    fn record_disagreement_sample(
        level: u8,
        pk: &[u8],
        sig: &[u8],
        job: &ShadowJob,
        native_result: bool,
        input_sha256: String,
    ) {
        let mut guard = DISAGREEMENT_SAMPLES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.len() >= MAX_CAPTURED_DISAGREEMENTS {
            return;
        }
        let msg_truncated = job.msg.len() > MAX_CAPTURED_MSG_BYTES;
        let captured_len = job.msg.len().min(MAX_CAPTURED_MSG_BYTES);
        guard.push(MlDsaShadowDisagreementSample {
            level,
            pk: pk.to_vec(),
            msg: job.msg[..captured_len].to_vec(),
            msg_truncated,
            ctx: job.ctx.clone(),
            sig: sig.to_vec(),
            rust_result: job.expected,
            native_result,
            input_sha256,
        });
    }

    #[must_use]
    pub(in crate::mldsa) fn disagreement_samples() -> Vec<MlDsaShadowDisagreementSample> {
        DISAGREEMENT_SAMPLES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    #[cfg(any(test, feature = "test-hooks"))]
    pub(in crate::mldsa) fn test_clear_samples() {
        DISAGREEMENT_SAMPLES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }

    fn worker_loop(rx: mpsc::Receiver<ShadowMsg>) {
        let mut limiter = LogRateLimiter::new();
        while let Ok(item) = rx.recv() {
            match item {
                ShadowMsg::Verify(job) => {
                    IN_FLIGHT.fetch_sub(1, Ordering::Relaxed);
                    let (level, pk_slice, sig_slice, actual): (u8, &[u8], &[u8], bool) =
                        match &job.payload {
                            ShadowPayload::MlDsa44 { pk, sig } => (
                                44,
                                pk.as_slice(),
                                sig.as_slice(),
                                antelope_mldsa_native::verify_44(pk, &job.msg, &job.ctx, sig),
                            ),
                            ShadowPayload::MlDsa65 { pk, sig } => (
                                65,
                                pk.as_slice(),
                                sig.as_slice(),
                                antelope_mldsa_native::verify_65(pk, &job.msg, &job.ctx, sig),
                            ),
                            ShadowPayload::MlDsa87 { pk, sig } => (
                                87,
                                pk.as_slice(),
                                sig.as_slice(),
                                antelope_mldsa_native::verify_87(pk, &job.msg, &job.ctx, sig),
                            ),
                        };
                    SHADOW_CHECKED.fetch_add(1, Ordering::Relaxed);
                    if actual != job.expected {
                        let total = SHADOW_DISAGREEMENTS.fetch_add(1, Ordering::Relaxed) + 1;
                        let digest_hex =
                            disagreement_digest_hex(level, pk_slice, &job.msg, &job.ctx, sig_slice);
                        record_disagreement_sample(
                            level,
                            pk_slice,
                            sig_slice,
                            &job,
                            actual,
                            digest_hex.clone(),
                        );
                        if let Some(suppressed) = limiter.should_log(Instant::now()) {
                            tracing::error!(
                                target: "crypto",
                                level,
                                decider = "ml-dsa 0.1.2",
                                decider_result = job.expected,
                                native_result = actual,
                                input_sha256 = %digest_hex,
                                total_disagreements = total,
                                suppressed_logs = suppressed,
                                "ML-DSA shadow verification disagreement detected"
                            );
                        }
                    }
                }
                ShadowMsg::Fence(ack) => {
                    let _ = ack.send(());
                }
                #[cfg(any(test, feature = "test-hooks"))]
                ShadowMsg::Pause { entered, release } => {
                    let _ = entered.send(());
                    let _ = release.recv();
                }
            }
        }
    }

    fn try_enqueue(
        build_payload: impl FnOnce() -> ShadowPayload,
        msg: &[u8],
        ctx: &[u8],
        expected: bool,
    ) {
        let Some(tx) = dispatcher() else {
            return;
        };
        // Fast non-blocking backpressure check before allocating buffers.
        if IN_FLIGHT.load(Ordering::Relaxed) >= SHADOW_QUEUE_CAPACITY {
            SHADOW_DROPPED.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let job = ShadowJob {
            payload: build_payload(),
            msg: msg.to_vec(),
            ctx: ctx.to_vec(),
            expected,
        };
        IN_FLIGHT.fetch_add(1, Ordering::Relaxed);
        if let Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) =
            tx.try_send(ShadowMsg::Verify(job))
        {
            IN_FLIGHT.fetch_sub(1, Ordering::Relaxed);
            SHADOW_DROPPED.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(in crate::mldsa) fn enqueue_44(
        pk: &[u8; MLDSA44_PUBLIC_KEY_LEN],
        msg: &[u8],
        ctx: &[u8],
        sig: &[u8; MLDSA44_SIGNATURE_LEN],
        expected: bool,
    ) {
        try_enqueue(
            || ShadowPayload::MlDsa44 {
                pk: Box::new(*pk),
                sig: Box::new(*sig),
            },
            msg,
            ctx,
            expected,
        );
    }

    pub(in crate::mldsa) fn enqueue_65(
        pk: &[u8; MLDSA65_PUBLIC_KEY_LEN],
        msg: &[u8],
        ctx: &[u8],
        sig: &[u8; MLDSA65_SIGNATURE_LEN],
        expected: bool,
    ) {
        try_enqueue(
            || ShadowPayload::MlDsa65 {
                pk: Box::new(*pk),
                sig: Box::new(*sig),
            },
            msg,
            ctx,
            expected,
        );
    }

    pub(in crate::mldsa) fn enqueue_87(
        pk: &[u8; MLDSA87_PUBLIC_KEY_LEN],
        msg: &[u8],
        ctx: &[u8],
        sig: &[u8; MLDSA87_SIGNATURE_LEN],
        expected: bool,
    ) {
        try_enqueue(
            || ShadowPayload::MlDsa87 {
                pk: Box::new(*pk),
                sig: Box::new(*sig),
            },
            msg,
            ctx,
            expected,
        );
    }

    pub(in crate::mldsa) fn flush() {
        let Some(tx) = dispatcher() else {
            return;
        };
        let (ack_tx, ack_rx) = mpsc::sync_channel(0);
        if tx.send(ShadowMsg::Fence(ack_tx)).is_ok() {
            let _ = ack_rx.recv();
        }
    }

    /// Guard that keeps the Stage 1 shadow worker thread paused until dropped (tests only).
    #[cfg(any(test, feature = "test-hooks"))]
    pub struct MlDsaShadowPauseGuard {
        _release_tx: Option<mpsc::SyncSender<()>>,
    }

    #[cfg(any(test, feature = "test-hooks"))]
    pub(in crate::mldsa) fn test_pause_worker() -> MlDsaShadowPauseGuard {
        let Some(tx) = dispatcher() else {
            return MlDsaShadowPauseGuard { _release_tx: None };
        };
        let (entered_tx, entered_rx) = mpsc::sync_channel(0);
        let (release_tx, release_rx) = mpsc::sync_channel(0);
        if tx
            .send(ShadowMsg::Pause {
                entered: entered_tx,
                release: release_rx,
            })
            .is_ok()
        {
            let _ = entered_rx.recv();
        }
        MlDsaShadowPauseGuard {
            _release_tx: Some(release_tx),
        }
    }
}

#[cfg(target_arch = "wasm32")]
mod worker {
    use super::*;

    #[must_use]
    pub(in crate::mldsa) fn worker_active() -> bool {
        false
    }

    #[must_use]
    pub(in crate::mldsa) fn disagreement_samples() -> Vec<MlDsaShadowDisagreementSample> {
        Vec::new()
    }

    #[cfg(any(test, feature = "test-hooks"))]
    pub(in crate::mldsa) fn test_clear_samples() {}

    pub(in crate::mldsa) fn enqueue_44(
        _pk: &[u8; MLDSA44_PUBLIC_KEY_LEN],
        _msg: &[u8],
        _ctx: &[u8],
        _sig: &[u8; MLDSA44_SIGNATURE_LEN],
        _expected: bool,
    ) {
    }

    pub(in crate::mldsa) fn enqueue_65(
        _pk: &[u8; MLDSA65_PUBLIC_KEY_LEN],
        _msg: &[u8],
        _ctx: &[u8],
        _sig: &[u8; MLDSA65_SIGNATURE_LEN],
        _expected: bool,
    ) {
    }

    pub(in crate::mldsa) fn enqueue_87(
        _pk: &[u8; MLDSA87_PUBLIC_KEY_LEN],
        _msg: &[u8],
        _ctx: &[u8],
        _sig: &[u8; MLDSA87_SIGNATURE_LEN],
        _expected: bool,
    ) {
    }

    pub(in crate::mldsa) fn flush() {}

    #[cfg(any(test, feature = "test-hooks"))]
    pub struct MlDsaShadowPauseGuard;

    #[cfg(any(test, feature = "test-hooks"))]
    pub(in crate::mldsa) fn test_pause_worker() -> MlDsaShadowPauseGuard {
        MlDsaShadowPauseGuard
    }
}

/// Computes `SHA-256(level || pk || msg || ctx || sig)` as lowercase hex (zero raw bytes logged).
#[cfg(any(test, not(target_arch = "wasm32")))]
#[must_use]
pub(super) fn disagreement_digest_hex(
    level: u8,
    pk: &[u8],
    msg: &[u8],
    ctx: &[u8],
    sig: &[u8],
) -> String {
    let mut hasher = Sha256::new();
    hasher.update([level]);
    hasher.update(pk);
    hasher.update(msg);
    hasher.update(ctx);
    hasher.update(sig);
    hex::encode(hasher.finalize())
}

#[cfg(any(test, feature = "test-hooks"))]
pub use worker::MlDsaShadowPauseGuard;
pub(super) use worker::{
    disagreement_samples, enqueue_44, enqueue_65, enqueue_87, flush, worker_active,
};
#[cfg(any(test, feature = "test-hooks"))]
pub(super) use worker::{test_clear_samples, test_pause_worker};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disagreement_digest_commits_to_level_pk_msg_ctx_sig() {
        let a = disagreement_digest_hex(44, b"pk", b"msg", b"ctx", b"sig");
        let b = disagreement_digest_hex(65, b"pk", b"msg", b"ctx", b"sig");
        let c = disagreement_digest_hex(44, b"pk", b"msg2", b"ctx", b"sig");
        assert_eq!(a.len(), 64);
        assert_ne!(a, b);
        assert_ne!(a, c);
        assert_eq!(SHADOW_DROPPED.load(Ordering::Relaxed), 0);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn log_rate_limiter_enforces_burst_and_min_interval_suppression() {
        use std::time::{Duration, Instant};

        let mut limiter = worker::LogRateLimiter::new();
        let t0 = Instant::now();

        // First LOG_BURST_LIMIT (5) logs emit immediately with 0 suppressed.
        for _ in 0..worker::LOG_BURST_LIMIT {
            assert_eq!(limiter.should_log(t0), Some(0));
        }

        // Subsequent logs inside LOG_MIN_INTERVAL are suppressed.
        assert_eq!(limiter.should_log(t0 + Duration::from_secs(1)), None);
        assert_eq!(limiter.should_log(t0 + Duration::from_secs(5)), None);
        assert_eq!(limiter.should_log(t0 + Duration::from_secs(9)), None);

        // Once LOG_MIN_INTERVAL elapses, next log emits and reports the exact suppressed count.
        assert_eq!(limiter.should_log(t0 + worker::LOG_MIN_INTERVAL), Some(3));

        // Immediately after emitting, logs are rate-limited again until another interval passes.
        assert_eq!(
            limiter.should_log(t0 + worker::LOG_MIN_INTERVAL + Duration::from_secs(1)),
            None
        );
        assert_eq!(
            limiter.should_log(t0 + worker::LOG_MIN_INTERVAL * 2),
            Some(1)
        );
    }
}
