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
//!   first 8 disagreeing inputs in memory (truncating captured message bytes at 64 KiB) and
//!   optionally persists them to a configured JSONL file (owner-only `0600` on Unix, refusing
//!   symlinks, capped at `2 MiB` total), and emits a rate-limited `tracing::error!` carrying
//!   ONLY `SHA-256(level || pk || msg || ctx || sig)` (never raw key/message/context/signature
//!   bytes).

use std::path::PathBuf;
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
static SHADOW_DISCONNECTED: AtomicU64 = AtomicU64::new(0);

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

#[must_use]
pub(super) fn disconnected_count() -> u64 {
    SHADOW_DISCONNECTED.load(Ordering::Relaxed)
}

#[cfg(not(target_arch = "wasm32"))]
mod worker {
    use super::*;
    use std::fs::OpenOptions;
    use std::io::{ErrorKind, Write};
    use std::sync::atomic::{AtomicBool, AtomicUsize};
    use std::sync::mpsc::{self, SyncSender, TrySendError};
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};

    pub(super) const SHADOW_QUEUE_CAPACITY: usize = 64;
    const SHADOW_WORKER_STACK_BYTES: usize = 2 * 1024 * 1024;
    pub(super) const LOG_BURST_LIMIT: u64 = 5;
    pub(super) const LOG_MIN_INTERVAL: Duration = Duration::from_secs(10);
    pub(super) const MAX_CAPTURED_DISAGREEMENTS: usize = 8;
    pub(super) const MAX_CAPTURED_MSG_BYTES: usize = 65_536;
    pub(super) const MAX_DISAGREEMENT_FILE_BYTES: u64 = 2 * 1024 * 1024;

    struct DispatcherHandle {
        tx: SyncSender<ShadowMsg>,
        handle: std::thread::JoinHandle<()>,
    }

    static IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);
    static WORKER_ALIVE: AtomicBool = AtomicBool::new(false);
    static TMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);
    static DISPATCHER: OnceLock<Option<DispatcherHandle>> = OnceLock::new();
    static DISAGREEMENT_STORE: Mutex<DisagreementCaptureStore> =
        Mutex::new(DisagreementCaptureStore::new());

    pub(super) struct WorkerAliveGuard<'a> {
        flag: &'a AtomicBool,
    }

    impl<'a> WorkerAliveGuard<'a> {
        pub(super) fn enter(flag: &'a AtomicBool) -> Self {
            flag.store(true, Ordering::Release);
            Self { flag }
        }
    }

    impl Drop for WorkerAliveGuard<'_> {
        fn drop(&mut self) {
            self.flag.store(false, Ordering::Release);
        }
    }

    pub(super) struct DisagreementCaptureStore {
        samples: Vec<MlDsaShadowDisagreementSample>,
        file_path: Option<PathBuf>,
        persisted_count: usize,
        persist_disabled: bool,
        logged_first_write: bool,
    }

    impl DisagreementCaptureStore {
        pub(super) const fn new() -> Self {
            Self {
                samples: Vec::new(),
                file_path: None,
                persisted_count: 0,
                persist_disabled: false,
                logged_first_write: false,
            }
        }

        pub(super) fn set_file_path(&mut self, path: PathBuf) {
            if self.file_path.as_ref() != Some(&path) {
                self.file_path = Some(path);
                self.persisted_count = 0;
                self.persist_disabled = false;
                self.logged_first_write = false;
            }
        }

        pub(super) fn push(&mut self, sample: MlDsaShadowDisagreementSample) {
            if self.samples.len() < MAX_CAPTURED_DISAGREEMENTS {
                self.samples.push(sample);
            }
        }

        pub(super) fn snapshot(&self) -> Vec<MlDsaShadowDisagreementSample> {
            self.samples.clone()
        }

        #[cfg(any(test, feature = "test-hooks"))]
        pub(super) fn clear_samples(&mut self) {
            self.samples.clear();
            self.persisted_count = 0;
        }

        /// Collects any unpersisted samples and the configured file path without performing I/O.
        /// Returns `None` when persistence is disabled, no file is configured, or no new samples
        /// exist (so zero-disagreement runs never touch or create a file on disk).
        pub(super) fn take_pending_for_disk(
            &self,
        ) -> Option<(PathBuf, usize, Vec<MlDsaShadowDisagreementSample>)> {
            if self.persist_disabled {
                return None;
            }
            let path = self.file_path.as_ref()?;
            if self.persisted_count >= self.samples.len() {
                return None;
            }
            Some((
                path.clone(),
                self.samples.len(),
                self.samples[self.persisted_count..].to_vec(),
            ))
        }

        /// Records that `new_count` samples have been persisted to `expected_path`.
        /// Returns `true` strictly once per configured path on the first successful write so the
        /// caller can emit a one-time operator-visible path log.
        pub(super) fn mark_persisted(&mut self, expected_path: &PathBuf, new_count: usize) -> bool {
            if self.file_path.as_ref() == Some(expected_path) {
                self.persisted_count = self.persisted_count.max(new_count.min(self.samples.len()));
                if !self.logged_first_write {
                    self.logged_first_write = true;
                    return true;
                }
            }
            false
        }

        pub(super) fn disable_persistence(&mut self, expected_path: &PathBuf) {
            if self.file_path.as_ref() == Some(expected_path) {
                self.persist_disabled = true;
            }
        }

        #[cfg(test)]
        pub(super) fn is_persist_disabled(&self) -> bool {
            self.persist_disabled
        }

        #[cfg(test)]
        pub(super) fn has_logged_first_write(&self) -> bool {
            self.logged_first_write
        }
    }

    #[derive(serde::Serialize)]
    struct DiskDisagreementRecord<'a> {
        level: u8,
        pk_hex: String,
        msg_hex: String,
        msg_truncated: bool,
        ctx_hex: String,
        sig_hex: String,
        rust_result: bool,
        native_result: bool,
        input_sha256: &'a str,
    }

    fn open_new_owner_only(path: &std::path::Path) -> std::io::Result<std::fs::File> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        opts.open(path)
    }

    fn latch_persist_disabled(store: &Mutex<DisagreementCaptureStore>, path: &PathBuf) {
        let mut guard = store
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.disable_persistence(path);
    }

    pub(super) fn flush_store_to_disk(store: &Mutex<DisagreementCaptureStore>) -> bool {
        let Some((path, target_count, pending)) = ({
            let guard = store
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.take_pending_for_disk()
        }) else {
            return false;
        };

        // Refuse to follow an existing symlink or overwrite a non-regular file.
        let existing_bytes = match std::fs::symlink_metadata(&path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    tracing::warn!(
                        target: "crypto",
                        "refusing to write native-mldsa disagreement capture to symlink or non-regular file; disabling disk capture for this run"
                    );
                    latch_persist_disabled(store, &path);
                    return false;
                }
                if meta.len() >= MAX_DISAGREEMENT_FILE_BYTES {
                    tracing::warn!(
                        target: "crypto",
                        max_bytes = MAX_DISAGREEMENT_FILE_BYTES,
                        "native-mldsa disagreement capture file reached hard byte cap; disabling disk capture for this run"
                    );
                    latch_persist_disabled(store, &path);
                    return false;
                }
                match std::fs::read(&path) {
                    Ok(bytes) => bytes,
                    Err(err) => {
                        tracing::warn!(
                            target: "crypto",
                            error = %err,
                            "failed to read existing native-mldsa disagreement capture file; disabling disk capture for this run"
                        );
                        latch_persist_disabled(store, &path);
                        return false;
                    }
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => Vec::new(),
            Err(err) => {
                tracing::warn!(
                    target: "crypto",
                    error = %err,
                    "failed to stat native-mldsa disagreement capture file; disabling disk capture for this run"
                );
                latch_persist_disabled(store, &path);
                return false;
            }
        };

        let mut buf = existing_bytes;
        let max_bytes = MAX_DISAGREEMENT_FILE_BYTES as usize;
        let needs_leading_nl = !buf.is_empty() && !buf.ends_with(b"\n");
        let mut appended = 0usize;
        let mut hit_cap_or_err = false;
        for sample in &pending {
            let rec = DiskDisagreementRecord {
                level: sample.level,
                pk_hex: hex::encode(&sample.pk),
                msg_hex: hex::encode(&sample.msg),
                msg_truncated: sample.msg_truncated,
                ctx_hex: hex::encode(&sample.ctx),
                sig_hex: hex::encode(&sample.sig),
                rust_result: sample.rust_result,
                native_result: sample.native_result,
                input_sha256: &sample.input_sha256,
            };
            match serde_json::to_string(&rec) {
                Ok(line) => {
                    let sep = usize::from(appended == 0 && needs_leading_nl);
                    let needed = sep.saturating_add(line.len()).saturating_add(1);
                    if buf.len().saturating_add(needed) > max_bytes {
                        tracing::warn!(
                            target: "crypto",
                            max_bytes = MAX_DISAGREEMENT_FILE_BYTES,
                            "native-mldsa disagreement capture hit hard 2 MiB size cap; disabling further disk capture for this run"
                        );
                        hit_cap_or_err = true;
                        break;
                    }
                    if sep == 1 {
                        buf.push(b'\n');
                    }
                    buf.extend_from_slice(line.as_bytes());
                    buf.push(b'\n');
                    appended += 1;
                }
                Err(err) => {
                    tracing::warn!(
                        target: "crypto",
                        error = %err,
                        "failed to serialize native-mldsa disagreement sample; disabling disk capture for this run"
                    );
                    hit_cap_or_err = true;
                    break;
                }
            }
        }

        if appended == 0 {
            if hit_cap_or_err {
                latch_persist_disabled(store, &path);
            }
            return false;
        }

        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."));
        if let Err(err) = std::fs::create_dir_all(parent) {
            tracing::warn!(
                target: "crypto",
                error = %err,
                "failed to create parent directory for native-mldsa disagreement capture file; disabling disk capture for this run"
            );
            latch_persist_disabled(store, &path);
            return false;
        }

        // Write into a unique `create_new` owner-only (0600 on Unix) sibling file, then atomically
        // rename onto `path` (which never follows a symlink at `path`).
        let pid = std::process::id();
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("mldsa_shadow_disagreements.jsonl");
        let mut tmp_file_and_path = None;
        for _ in 0..8 {
            let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
            let candidate = parent.join(format!(".{file_name}.{pid}.{seq}.tmp"));
            match open_new_owner_only(&candidate) {
                Ok(file) => {
                    tmp_file_and_path = Some((file, candidate));
                    break;
                }
                Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
                Err(err) => {
                    tracing::warn!(
                        target: "crypto",
                        error = %err,
                        "failed to create temporary native-mldsa disagreement capture file; disabling disk capture for this run"
                    );
                    latch_persist_disabled(store, &path);
                    return false;
                }
            }
        }
        let Some((mut tmp_file, tmp_path)) = tmp_file_and_path else {
            tracing::warn!(
                target: "crypto",
                "failed to allocate unique temporary filename for native-mldsa disagreement capture; disabling disk capture for this run"
            );
            latch_persist_disabled(store, &path);
            return false;
        };

        if let Err(err) = tmp_file.write_all(&buf).and_then(|()| tmp_file.flush()) {
            let _ = std::fs::remove_file(&tmp_path);
            tracing::warn!(
                target: "crypto",
                error = %err,
                "failed to write native-mldsa disagreement capture temporary file; disabling disk capture for this run"
            );
            latch_persist_disabled(store, &path);
            return false;
        }
        drop(tmp_file);

        // Re-check symlink immediately prior to rename so we refuse even a concurrent symlink swap.
        if let Ok(meta) = std::fs::symlink_metadata(&path)
            && (meta.file_type().is_symlink() || !meta.file_type().is_file())
        {
            let _ = std::fs::remove_file(&tmp_path);
            tracing::warn!(
                target: "crypto",
                "refusing to rename native-mldsa disagreement capture over symlink or non-regular file; disabling disk capture for this run"
            );
            latch_persist_disabled(store, &path);
            return false;
        }

        if let Err(err) = std::fs::rename(&tmp_path, &path) {
            let _ = std::fs::remove_file(&tmp_path);
            tracing::warn!(
                target: "crypto",
                error = %err,
                "failed to persist native-mldsa disagreement capture file; disabling disk capture for this run"
            );
            latch_persist_disabled(store, &path);
            return false;
        }

        let should_log_first_write = {
            let mut guard = store
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let persisted = target_count - pending.len() + appended;
            let first_write = guard.mark_persisted(&path, persisted);
            if hit_cap_or_err {
                guard.disable_persistence(&path);
            }
            first_write
        };

        if should_log_first_write {
            let resolved_path = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
            tracing::warn!(
                target: "crypto",
                capture_path = %resolved_path.display(),
                "persisted native-mldsa shadow disagreement reproducer samples to {}",
                resolved_path.display()
            );
        }
        should_log_first_write
    }

    pub(super) enum ShadowPayload {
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

    pub(super) struct ShadowJob {
        payload: ShadowPayload,
        msg: Vec<u8>,
        ctx: Vec<u8>,
        expected: bool,
    }

    pub(super) enum ShadowMsg {
        Verify(ShadowJob),
        Fence(mpsc::SyncSender<()>),
        #[cfg(any(test, feature = "test-hooks"))]
        Pause {
            entered: mpsc::SyncSender<()>,
            release: mpsc::Receiver<()>,
        },
        #[cfg(any(test, feature = "test-hooks"))]
        StopForTest,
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

    fn dispatcher() -> Option<&'static DispatcherHandle> {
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
                    Ok(handle) => {
                        WORKER_ALIVE.store(true, Ordering::Release);
                        Some(DispatcherHandle { tx, handle })
                    }
                    Err(err) => {
                        WORKER_ALIVE.store(false, Ordering::Release);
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
        dispatcher()
            .is_some_and(|d| !d.handle.is_finished() && WORKER_ALIVE.load(Ordering::Acquire))
    }

    pub(in crate::mldsa) fn set_disagreement_file(path: PathBuf) {
        let mut guard = DISAGREEMENT_STORE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.set_file_path(path);
    }

    pub(in crate::mldsa) fn flush_disagreements_to_disk() {
        let _ = flush_store_to_disk(&DISAGREEMENT_STORE);
    }

    fn record_disagreement_sample(
        level: u8,
        pk: &[u8],
        sig: &[u8],
        job: &ShadowJob,
        native_result: bool,
        input_sha256: String,
    ) {
        let msg_truncated = job.msg.len() > MAX_CAPTURED_MSG_BYTES;
        let captured_len = job.msg.len().min(MAX_CAPTURED_MSG_BYTES);
        let sample = MlDsaShadowDisagreementSample {
            level,
            pk: pk.to_vec(),
            msg: job.msg[..captured_len].to_vec(),
            msg_truncated,
            ctx: job.ctx.clone(),
            sig: sig.to_vec(),
            rust_result: job.expected,
            native_result,
            input_sha256,
        };
        {
            let mut guard = DISAGREEMENT_STORE
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.push(sample);
        }
        let _ = flush_store_to_disk(&DISAGREEMENT_STORE);
    }

    #[must_use]
    pub(in crate::mldsa) fn disagreement_samples() -> Vec<MlDsaShadowDisagreementSample> {
        DISAGREEMENT_STORE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .snapshot()
    }

    #[cfg(any(test, feature = "test-hooks"))]
    pub(in crate::mldsa) fn test_clear_samples() {
        DISAGREEMENT_STORE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear_samples();
    }

    fn worker_loop(rx: mpsc::Receiver<ShadowMsg>) {
        let _alive = WorkerAliveGuard::enter(&WORKER_ALIVE);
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
                                decider = crate::mldsa::ACTIVE_MLDSA_DECIDER,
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
                #[cfg(any(test, feature = "test-hooks"))]
                ShadowMsg::StopForTest => {
                    break;
                }
            }
        }
    }

    pub(super) struct EnqueueCounters<'a> {
        pub(super) in_flight: &'a AtomicUsize,
        pub(super) worker_alive: &'a AtomicBool,
        pub(super) dropped: &'a AtomicU64,
        pub(super) disconnected: &'a AtomicU64,
    }

    pub(super) fn try_enqueue_on(
        tx: &SyncSender<ShadowMsg>,
        counters: &EnqueueCounters<'_>,
        build_payload: impl FnOnce() -> ShadowPayload,
        msg: &[u8],
        ctx: &[u8],
        expected: bool,
    ) {
        if !counters.worker_alive.load(Ordering::Acquire) {
            counters.disconnected.fetch_add(1, Ordering::Relaxed);
            return;
        }
        // Fast non-blocking backpressure check before allocating buffers.
        if counters.in_flight.load(Ordering::Relaxed) >= SHADOW_QUEUE_CAPACITY {
            counters.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let job = ShadowJob {
            payload: build_payload(),
            msg: msg.to_vec(),
            ctx: ctx.to_vec(),
            expected,
        };
        counters.in_flight.fetch_add(1, Ordering::Relaxed);
        match tx.try_send(ShadowMsg::Verify(job)) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => {
                counters.in_flight.fetch_sub(1, Ordering::Relaxed);
                counters.dropped.fetch_add(1, Ordering::Relaxed);
            }
            Err(TrySendError::Disconnected(_)) => {
                counters.worker_alive.store(false, Ordering::Release);
                counters.in_flight.fetch_sub(1, Ordering::Relaxed);
                counters.disconnected.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    fn try_enqueue(
        build_payload: impl FnOnce() -> ShadowPayload,
        msg: &[u8],
        ctx: &[u8],
        expected: bool,
    ) {
        let Some(d) = dispatcher() else {
            return;
        };
        if d.handle.is_finished() {
            WORKER_ALIVE.store(false, Ordering::Release);
        }
        let counters = EnqueueCounters {
            in_flight: &IN_FLIGHT,
            worker_alive: &WORKER_ALIVE,
            dropped: &SHADOW_DROPPED,
            disconnected: &SHADOW_DISCONNECTED,
        };
        try_enqueue_on(&d.tx, &counters, build_payload, msg, ctx, expected);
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
        let Some(d) = dispatcher() else {
            return;
        };
        if d.handle.is_finished() || !WORKER_ALIVE.load(Ordering::Acquire) {
            WORKER_ALIVE.store(false, Ordering::Release);
            return;
        }
        let (ack_tx, ack_rx) = mpsc::sync_channel(0);
        if d.tx.send(ShadowMsg::Fence(ack_tx)).is_ok() {
            let _ = ack_rx.recv();
        } else {
            WORKER_ALIVE.store(false, Ordering::Release);
        }
    }

    /// Guard that keeps the Stage 1 shadow worker thread paused until dropped (tests only).
    #[cfg(any(test, feature = "test-hooks"))]
    pub struct MlDsaShadowPauseGuard {
        _release_tx: Option<mpsc::SyncSender<()>>,
    }

    #[cfg(any(test, feature = "test-hooks"))]
    pub(in crate::mldsa) fn test_pause_worker() -> MlDsaShadowPauseGuard {
        let Some(d) = dispatcher() else {
            return MlDsaShadowPauseGuard { _release_tx: None };
        };
        let (entered_tx, entered_rx) = mpsc::sync_channel(0);
        let (release_tx, release_rx) = mpsc::sync_channel(0);
        if d.tx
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

    #[cfg(any(test, feature = "test-hooks"))]
    pub(in crate::mldsa) fn test_stop_worker() {
        let Some(d) = dispatcher() else {
            return;
        };
        let _ = d.tx.send(ShadowMsg::StopForTest);
        let deadline = Instant::now() + Duration::from_secs(2);
        while !d.handle.is_finished() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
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

    pub(in crate::mldsa) fn set_disagreement_file(_path: PathBuf) {}

    pub(in crate::mldsa) fn flush_disagreements_to_disk() {}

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

    #[cfg(any(test, feature = "test-hooks"))]
    pub(in crate::mldsa) fn test_stop_worker() {}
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
    disagreement_samples, enqueue_44, enqueue_65, enqueue_87, flush, flush_disagreements_to_disk,
    set_disagreement_file, worker_active,
};
#[cfg(any(test, feature = "test-hooks"))]
pub(super) use worker::{test_clear_samples, test_pause_worker, test_stop_worker};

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
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn log_rate_limiter_enforces_burst_and_min_interval_suppression() {
        use std::time::{Duration, Instant};

        let mut limiter = worker::LogRateLimiter::new();
        let t0 = Instant::now();

        for _ in 0..worker::LOG_BURST_LIMIT {
            assert_eq!(limiter.should_log(t0), Some(0));
        }

        assert_eq!(limiter.should_log(t0 + Duration::from_secs(1)), None);
        assert_eq!(limiter.should_log(t0 + Duration::from_secs(5)), None);
        assert_eq!(limiter.should_log(t0 + Duration::from_secs(9)), None);
        assert_eq!(limiter.should_log(t0 + worker::LOG_MIN_INTERVAL), Some(3));
        assert_eq!(
            limiter.should_log(t0 + worker::LOG_MIN_INTERVAL + Duration::from_secs(1)),
            None
        );
        assert_eq!(
            limiter.should_log(t0 + worker::LOG_MIN_INTERVAL * 2),
            Some(1)
        );
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn dead_worker_marks_inactive_increments_disconnected_without_panicking() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize};
        use std::sync::mpsc;

        // 1. Worker thread panic unconditionally clears worker_alive via Drop guard and finishes handle.
        let alive = Arc::new(AtomicBool::new(false));
        let alive_worker = Arc::clone(&alive);
        let (entered_tx, entered_rx) = mpsc::sync_channel::<()>(0);
        let (tx, rx) = mpsc::sync_channel::<worker::ShadowMsg>(worker::SHADOW_QUEUE_CAPACITY);
        let handle = std::thread::spawn(move || {
            let _guard = worker::WorkerAliveGuard::enter(&alive_worker);
            let _ = entered_tx.send(());
            drop(rx);
            panic!("simulated shadow worker panic");
        });
        entered_rx.recv().expect("worker entered");
        let join_res = handle.join();
        assert!(join_res.is_err(), "simulated worker must panic");
        assert!(
            !alive.load(Ordering::Acquire),
            "WorkerAliveGuard Drop must clear worker_alive on worker panic"
        );

        // 2. Disconnected channel clears worker_alive if transiently true, increments `disconnected`
        //    (NOT `dropped`), leaves in_flight at 0, and never panics.
        let transient_alive = AtomicBool::new(true);
        let in_flight = AtomicUsize::new(0);
        let dropped = AtomicU64::new(0);
        let disconnected = AtomicU64::new(0);
        let counters = worker::EnqueueCounters {
            in_flight: &in_flight,
            worker_alive: &transient_alive,
            dropped: &dropped,
            disconnected: &disconnected,
        };
        worker::try_enqueue_on(
            &tx,
            &counters,
            || worker::ShadowPayload::MlDsa87 {
                pk: Box::new([0u8; MLDSA87_PUBLIC_KEY_LEN]),
                sig: Box::new([0u8; MLDSA87_SIGNATURE_LEN]),
            },
            b"msg",
            b"ctx",
            false,
        );
        assert!(
            !transient_alive.load(Ordering::Acquire),
            "Disconnected send must mark worker inactive"
        );
        assert_eq!(in_flight.load(Ordering::Relaxed), 0);
        assert_eq!(dropped.load(Ordering::Relaxed), 0);
        assert_eq!(disconnected.load(Ordering::Relaxed), 1);

        // 3. Subsequent enqueues short-circuit while inactive without allocating or panicking.
        let mut built = false;
        worker::try_enqueue_on(
            &tx,
            &counters,
            || {
                built = true;
                worker::ShadowPayload::MlDsa87 {
                    pk: Box::new([0u8; MLDSA87_PUBLIC_KEY_LEN]),
                    sig: Box::new([0u8; MLDSA87_SIGNATURE_LEN]),
                }
            },
            b"msg2",
            b"ctx",
            false,
        );
        assert!(
            !built,
            "inactive worker must count disconnected before allocating buffers"
        );
        assert_eq!(dropped.load(Ordering::Relaxed), 0);
        assert_eq!(disconnected.load(Ordering::Relaxed), 2);

        // 4. Deciding pure-Rust verifier remains completely unaffected.
        let sk = crate::mldsa::MlDsaSecretKey::generate_from_seed(&[0x99u8; 32]);
        let pk = sk.public_key();
        let sig = sk.sign_with_context(b"dead-worker-decider", b"").unwrap();
        assert!(
            crate::mldsa::mldsa_verify_with_context(&pk, b"dead-worker-decider", b"", &sig)
                .unwrap()
        );
    }

    #[cfg(not(target_arch = "wasm32"))]
    static DISK_CAPTURE_TRACE_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn disagreement_disk_capture_writes_capped_jsonl_owner_only_and_enforces_size_cap() {
        use std::sync::Mutex;

        let _trace_guard = DISK_CAPTURE_TRACE_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let dir = tempfile::tempdir().expect("create tempdir");
        let path = dir.path().join("mldsa_shadow_disagreements.jsonl");
        let store = Mutex::new(worker::DisagreementCaptureStore::new());
        store.lock().unwrap().set_file_path(path.clone());

        // Zero disagreements -> flush must NOT create the file.
        worker::flush_store_to_disk(&store);
        assert!(
            !path.exists(),
            "capture file must not be created when disagreements == 0"
        );

        // Push 10 disagreements (including one truncated >64 KiB message); cap is 8.
        for i in 0u8..10 {
            let msg_len = if i == 1 {
                worker::MAX_CAPTURED_MSG_BYTES + 1024
            } else {
                4
            };
            let full_msg = vec![i; msg_len];
            let msg_truncated = full_msg.len() > worker::MAX_CAPTURED_MSG_BYTES;
            let captured_msg =
                full_msg[..full_msg.len().min(worker::MAX_CAPTURED_MSG_BYTES)].to_vec();
            let digest = disagreement_digest_hex(87, &[1, 2], &full_msg, b"ctx", &[3, 4]);
            store.lock().unwrap().push(MlDsaShadowDisagreementSample {
                level: 87,
                pk: vec![1, 2],
                msg: captured_msg,
                msg_truncated,
                ctx: b"ctx".to_vec(),
                sig: vec![3, 4],
                rust_result: true,
                native_result: false,
                input_sha256: digest,
            });
            worker::flush_store_to_disk(&store);
        }

        // Second flush must be idempotent (no duplicate lines).
        worker::flush_store_to_disk(&store);

        assert!(
            path.exists(),
            "capture file must be created on disagreement"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::symlink_metadata(&path)
                .expect("stat capture file")
                .permissions()
                .mode();
            assert_eq!(
                mode & 0o777,
                0o600,
                "capture file must be owner-only (0600)"
            );
        }

        let contents = std::fs::read_to_string(&path).expect("read capture file");
        let lines: Vec<&str> = contents.lines().collect();
        assert_eq!(
            lines.len(),
            worker::MAX_CAPTURED_DISAGREEMENTS,
            "JSONL capture file must be strictly capped at 8 samples"
        );

        let rec0: serde_json::Value = serde_json::from_str(lines[0]).expect("valid json line 0");
        assert_eq!(rec0["level"], 87);
        assert_eq!(rec0["pk_hex"], "0102");
        assert_eq!(rec0["sig_hex"], "0304");
        assert_eq!(rec0["msg_truncated"], false);
        assert_eq!(rec0["rust_result"], true);
        assert_eq!(rec0["native_result"], false);

        let rec1: serde_json::Value = serde_json::from_str(lines[1]).expect("valid json line 1");
        assert_eq!(rec1["msg_truncated"], true);
        assert_eq!(
            rec1["msg_hex"].as_str().unwrap().len(),
            worker::MAX_CAPTURED_MSG_BYTES * 2
        );

        // Hard 2 MiB byte cap: pre-filling file to 2 MiB refuses further writes.
        let capped_path = dir.path().join("capped.jsonl");
        std::fs::write(
            &capped_path,
            vec![b'x'; worker::MAX_DISAGREEMENT_FILE_BYTES as usize],
        )
        .expect("seed 2 MiB file");
        let capped_store = Mutex::new(worker::DisagreementCaptureStore::new());
        {
            let mut g = capped_store.lock().unwrap();
            g.set_file_path(capped_path.clone());
            g.push(MlDsaShadowDisagreementSample {
                level: 87,
                pk: vec![1],
                msg: vec![2],
                msg_truncated: false,
                ctx: Vec::new(),
                sig: vec![3],
                rust_result: true,
                native_result: false,
                input_sha256: "00".repeat(32),
            });
        }
        worker::flush_store_to_disk(&capped_store);
        assert_eq!(
            std::fs::metadata(&capped_path).unwrap().len(),
            worker::MAX_DISAGREEMENT_FILE_BYTES
        );
        assert!(
            capped_store.lock().unwrap().is_persist_disabled(),
            "hitting the 2 MiB file cap must latch persist_disabled so later flushes do not retry"
        );
        // Even if the file is removed externally, the latch prevents retrying writes for that path.
        std::fs::remove_file(&capped_path).expect("remove capped file");
        worker::flush_store_to_disk(&capped_store);
        assert!(
            !capped_path.exists(),
            "latched persist_disabled must stop subsequent retries"
        );

        // Symlink refusal on Unix: never follow or replace an existing symlink, and latch disabled.
        #[cfg(unix)]
        {
            let target_path = dir.path().join("symlink_target.jsonl");
            let link_path = dir.path().join("symlink_capture.jsonl");
            std::os::unix::fs::symlink(&target_path, &link_path).expect("create symlink");
            let link_store = Mutex::new(worker::DisagreementCaptureStore::new());
            {
                let mut g = link_store.lock().unwrap();
                g.set_file_path(link_path.clone());
                g.push(MlDsaShadowDisagreementSample {
                    level: 87,
                    pk: vec![1],
                    msg: vec![2],
                    msg_truncated: false,
                    ctx: Vec::new(),
                    sig: vec![3],
                    rust_result: true,
                    native_result: false,
                    input_sha256: "11".repeat(32),
                });
            }
            worker::flush_store_to_disk(&link_store);
            assert!(
                !target_path.exists(),
                "disagreement capture must never write through a symlink"
            );
            assert!(
                std::fs::symlink_metadata(&link_path)
                    .unwrap()
                    .file_type()
                    .is_symlink(),
                "existing symlink must be left untouched"
            );
            assert!(
                link_store.lock().unwrap().is_persist_disabled(),
                "symlink refusal must latch persist_disabled to stop repeated retries"
            );
            std::fs::remove_file(&link_path).expect("remove symlink");
            worker::flush_store_to_disk(&link_store);
            assert!(
                !link_path.exists(),
                "latched persist_disabled must stop retries after symlink refusal"
            );
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn disagreement_capture_logs_resolved_path_once_after_first_successful_write() {
        use std::sync::{Arc, Mutex};

        #[derive(Default)]
        struct CapturedEvents {
            first_write_paths: Vec<String>,
        }

        struct FirstWriteFieldVisitor {
            capture_path: Option<String>,
        }

        impl tracing::field::Visit for FirstWriteFieldVisitor {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                if field.name() == "capture_path" {
                    self.capture_path = Some(format!("{value:?}"));
                }
            }

            fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
                if field.name() == "capture_path" {
                    self.capture_path = Some(value.to_owned());
                }
            }
        }

        struct CaptureSubscriber {
            events: Arc<Mutex<CapturedEvents>>,
        }

        impl tracing::Subscriber for CaptureSubscriber {
            fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
                metadata.target() == "crypto"
            }

            fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
                tracing::span::Id::from_u64(1)
            }

            fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

            fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {
            }

            fn event(&self, event: &tracing::Event<'_>) {
                if *event.metadata().level() == tracing::Level::WARN {
                    let mut visitor = FirstWriteFieldVisitor { capture_path: None };
                    event.record(&mut visitor);
                    if let Some(path) = visitor.capture_path {
                        self.events.lock().unwrap().first_write_paths.push(path);
                    }
                }
            }

            fn enter(&self, _span: &tracing::span::Id) {}
            fn exit(&self, _span: &tracing::span::Id) {}
        }

        let sample = |tag: u8| MlDsaShadowDisagreementSample {
            level: 87,
            pk: vec![tag, 2],
            msg: vec![tag, 3, 4],
            msg_truncated: false,
            ctx: b"ctx".to_vec(),
            sig: vec![tag, 5],
            rust_result: true,
            native_result: false,
            input_sha256: format!("{tag:02x}").repeat(32),
        };

        let _trace_guard = DISK_CAPTURE_TRACE_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let events = Arc::new(Mutex::new(CapturedEvents::default()));
        let subscriber = CaptureSubscriber {
            events: Arc::clone(&events),
        };

        tracing::subscriber::with_default(subscriber, || {
            tracing::callsite::rebuild_interest_cache();
            let dir = tempfile::tempdir().expect("create tempdir");
            let path1 = dir.path().join("capture_one.jsonl");
            let store = Mutex::new(worker::DisagreementCaptureStore::new());
            store.lock().unwrap().set_file_path(path1.clone());

            // 1. Zero disagreements -> no write, no first-write log.
            assert!(!worker::flush_store_to_disk(&store));
            assert!(!store.lock().unwrap().has_logged_first_write());
            assert!(events.lock().unwrap().first_write_paths.is_empty());

            // 2. First successful write -> flips `logged_first_write` and emits ONE warn log
            //    carrying the canonicalized capture file path.
            store.lock().unwrap().push(sample(1));
            assert!(worker::flush_store_to_disk(&store));
            assert!(store.lock().unwrap().has_logged_first_write());
            let expected_path1 = std::fs::canonicalize(&path1)
                .unwrap_or_else(|_| path1.clone())
                .display()
                .to_string();
            {
                let captured = events.lock().unwrap();
                assert_eq!(
                    captured.first_write_paths.len(),
                    1,
                    "first successful write must emit exactly one path log"
                );
                assert_eq!(captured.first_write_paths[0], expected_path1);
            }

            // 3. Subsequent successful writes to the same path must NOT emit the path log again.
            store.lock().unwrap().push(sample(2));
            assert!(!worker::flush_store_to_disk(&store));
            store.lock().unwrap().push(sample(3));
            assert!(!worker::flush_store_to_disk(&store));
            assert!(store.lock().unwrap().has_logged_first_write());
            assert_eq!(
                events.lock().unwrap().first_write_paths.len(),
                1,
                "subsequent writes to the same path must not repeat the first-write path log"
            );

            // 4. Configuring a new path resets `logged_first_write`, and writing to an unwriteable
            //    non-regular target (directory) must NOT flip `logged_first_write` or log a path.
            let dir_target = dir.path().join("not_a_file_dir");
            std::fs::create_dir(&dir_target).expect("create dir target");
            store.lock().unwrap().set_file_path(dir_target);
            assert!(
                !store.lock().unwrap().has_logged_first_write(),
                "set_file_path with a new path must reset logged_first_write"
            );
            assert!(!worker::flush_store_to_disk(&store));
            assert!(
                !store.lock().unwrap().has_logged_first_write(),
                "refused write to a directory must not flip logged_first_write"
            );
            assert!(store.lock().unwrap().is_persist_disabled());
            assert_eq!(
                events.lock().unwrap().first_write_paths.len(),
                1,
                "refused write must not emit a first-write path log"
            );

            // 5. Refused write at the 2 MiB hard cap also leaves `logged_first_write == false`.
            let capped_path = dir.path().join("already_capped.jsonl");
            std::fs::write(
                &capped_path,
                vec![b'x'; worker::MAX_DISAGREEMENT_FILE_BYTES as usize],
            )
            .expect("seed capped file");
            store.lock().unwrap().set_file_path(capped_path);
            assert!(!worker::flush_store_to_disk(&store));
            assert!(
                !store.lock().unwrap().has_logged_first_write(),
                "write refused at 2 MiB cap must not flip logged_first_write"
            );
            assert_eq!(events.lock().unwrap().first_write_paths.len(), 1);

            // 6. Configuring a fresh valid path logs once on its first successful write.
            let path2 = dir.path().join("capture_two.jsonl");
            store.lock().unwrap().set_file_path(path2.clone());
            assert!(worker::flush_store_to_disk(&store));
            assert!(store.lock().unwrap().has_logged_first_write());
            let expected_path2 = std::fs::canonicalize(&path2)
                .unwrap_or_else(|_| path2.clone())
                .display()
                .to_string();
            let captured = events.lock().unwrap();
            assert_eq!(captured.first_write_paths.len(), 2);
            assert_eq!(captured.first_write_paths[1], expected_path2);
        });
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn disagreement_append_inserts_newline_separator_and_accounts_for_cap() {
        use std::sync::Mutex;

        let _trace_guard = DISK_CAPTURE_TRACE_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let dir = tempfile::tempdir().expect("create tempdir");
        let make_sample = |tag: u8| MlDsaShadowDisagreementSample {
            level: 87,
            pk: vec![tag, 0xaa],
            msg: vec![tag, 0xbb],
            msg_truncated: false,
            ctx: b"ctx".to_vec(),
            sig: vec![tag, 0xcc],
            rust_result: true,
            native_result: false,
            input_sha256: format!("{tag:02x}").repeat(32),
        };

        // (a) Existing valid JSONL file WITHOUT trailing `\n`: appending must insert a `\n`
        //     separator before the first new record, keep both lines independently valid JSON,
        //     preserve trailing `\n`, and avoid inserting extra blank lines on subsequent records.
        let path_no_nl = dir.path().join("existing_no_trailing_nl.jsonl");
        let prior_line = r#"{"level":87,"pk_hex":"01","msg_hex":"02","msg_truncated":false,"ctx_hex":"","sig_hex":"03","rust_result":true,"native_result":false,"input_sha256":"00"}"#;
        std::fs::write(&path_no_nl, prior_line.as_bytes()).expect("seed file without trailing nl");

        let store = Mutex::new(worker::DisagreementCaptureStore::new());
        {
            let mut g = store.lock().unwrap();
            g.set_file_path(path_no_nl.clone());
            g.push(make_sample(1));
            g.push(make_sample(2));
        }
        assert!(worker::flush_store_to_disk(&store));

        let contents = std::fs::read_to_string(&path_no_nl).expect("read appended file");
        assert!(
            contents.ends_with('\n'),
            "appended JSONL capture must end with a trailing newline"
        );
        let lines: Vec<&str> = contents.lines().collect();
        assert_eq!(
            lines.len(),
            3,
            "expected 1 existing + 2 appended lines with no blank separator lines"
        );
        let v0: serde_json::Value = serde_json::from_str(lines[0]).expect("line 0 valid JSON");
        let v1: serde_json::Value = serde_json::from_str(lines[1]).expect("line 1 valid JSON");
        let v2: serde_json::Value = serde_json::from_str(lines[2]).expect("line 2 valid JSON");
        assert_eq!(v0["pk_hex"], "01");
        assert_eq!(v1["pk_hex"], "01aa");
        assert_eq!(v2["pk_hex"], "02aa");

        // Measure the exact serialized length (including trailing `\n`) of `make_sample(9)`.
        let probe_path = dir.path().join("probe.jsonl");
        let probe_store = Mutex::new(worker::DisagreementCaptureStore::new());
        {
            let mut g = probe_store.lock().unwrap();
            g.set_file_path(probe_path.clone());
            g.push(make_sample(9));
        }
        assert!(worker::flush_store_to_disk(&probe_store));
        let record_line_len = std::fs::read(&probe_path).expect("read probe").len();
        let max_bytes = worker::MAX_DISAGREEMENT_FILE_BYTES as usize;

        // (b) Exact 2 MiB boundary where `existing.len() + record_line.len() == max_bytes`
        //     without a trailing `\n`: the 1-byte separator pushes it 1 byte over `max_bytes`,
        //     so persistence must cap cleanly (`appended == 0`) and leave the existing file
        //     byte-for-byte untouched with zero stray `\n`.
        let boundary_over_path = dir.path().join("boundary_over.jsonl");
        let existing_over = vec![b'a'; max_bytes - record_line_len];
        assert!(!existing_over.ends_with(b"\n"));
        std::fs::write(&boundary_over_path, &existing_over).expect("seed over-cap file");

        let over_store = Mutex::new(worker::DisagreementCaptureStore::new());
        {
            let mut g = over_store.lock().unwrap();
            g.set_file_path(boundary_over_path.clone());
            g.push(make_sample(9));
        }
        assert!(
            !worker::flush_store_to_disk(&over_store),
            "exceeding cap by the 1-byte newline separator must not report a successful write"
        );
        assert!(over_store.lock().unwrap().is_persist_disabled());
        assert!(!over_store.lock().unwrap().has_logged_first_write());
        assert_eq!(
            std::fs::read(&boundary_over_path).expect("read boundary_over"),
            existing_over,
            "existing file must remain untouched with zero stray newline when capped"
        );

        // (c) Exact 2 MiB boundary where `existing.len() + 1 + record_line.len() == max_bytes`
        //     without a trailing `\n`: fits exactly, inserts the 1-byte separator, and reaches
        //     `max_bytes` cleanly.
        let boundary_fit_path = dir.path().join("boundary_fit.jsonl");
        let prefix = r#"{"pad":""#;
        let suffix = r#""}"#;
        let target_existing_len = max_bytes - record_line_len - 1;
        let pad_len = target_existing_len - prefix.len() - suffix.len();
        let mut existing_fit = Vec::with_capacity(target_existing_len);
        existing_fit.extend_from_slice(prefix.as_bytes());
        existing_fit.resize(prefix.len() + pad_len, b'z');
        existing_fit.extend_from_slice(suffix.as_bytes());
        assert_eq!(existing_fit.len(), target_existing_len);
        assert!(!existing_fit.ends_with(b"\n"));
        std::fs::write(&boundary_fit_path, &existing_fit).expect("seed exact-fit file");

        let fit_store = Mutex::new(worker::DisagreementCaptureStore::new());
        {
            let mut g = fit_store.lock().unwrap();
            g.set_file_path(boundary_fit_path.clone());
            g.push(make_sample(9));
        }
        assert!(worker::flush_store_to_disk(&fit_store));
        let fit_bytes = std::fs::read(&boundary_fit_path).expect("read boundary_fit");
        assert_eq!(fit_bytes.len(), max_bytes);
        assert!(fit_bytes.ends_with(b"\n"));
        let fit_text = std::str::from_utf8(&fit_bytes).expect("utf8");
        let fit_lines: Vec<&str> = fit_text.lines().collect();
        assert_eq!(fit_lines.len(), 2);
        let _: serde_json::Value = serde_json::from_str(fit_lines[0]).expect("fit line 0 JSON");
        let fit_v1: serde_json::Value =
            serde_json::from_str(fit_lines[1]).expect("fit line 1 JSON");
        assert_eq!(fit_v1["pk_hex"], "09aa");
    }
}
