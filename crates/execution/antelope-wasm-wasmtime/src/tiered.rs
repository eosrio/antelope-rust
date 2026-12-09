//! Non-blocking Winch -> out-of-process Cranelift background hot-contract tiering.
//!
//! Architecture & DoS guarantees:
//! - Cold contracts prepare immediately on Winch (~1–3 ms linear-time compile) so consensus
//!   execution NEVER stalls behind Cranelift optimization.
//! - A single dedicated background worker thread drains a bounded `sync_channel` (capacity 8)
//!   and invokes the isolated `antelope-cranelift-compiler` child process with hard
//!   `compile_timeout_ms` enforcement.
//! - If the compile queue is full, new background compile requests are dropped immediately
//!   (`TrySendError::Full`) so adversarial contract-deploy floods cannot accumulate memory or
//!   pile up background CPU work.
//! - Promotion writes once into an `Arc<OnceLock<PromotionOutcome>>` shared across all clones
//!   of a [`WasmtimePreparedModule`](crate::WasmtimePreparedModule); hot-path `execute()` reads
//!   the slot via a single lock-free `OnceLock::get()` with zero `unsafe` code.
//! - Dropping the last [`WasmtimeEngine`](crate::WasmtimeEngine) signals cancellation, closes
//!   the queue, kills/reaps any in-flight child compiler process, and joins the worker thread.

use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::{self, JoinHandle};

use antelope_wasm_engine::{Checksum256, EngineError};
use antelope_wasm_frontend::InternalExportNames;
use wasmtime::Engine;

use crate::config_builder::SharedCompilerSettings;
use crate::host_bridge::PreparedDataSegment;
use crate::oop_compiler::{OopCraneliftCache, compile_out_of_process_cancellable};
use crate::{CompiledBackend, EnginePoolRegistry, PooledInstance, build_compiled_backend};

/// Bounded capacity of the background OOP Cranelift compilation queue.
///
/// Keeping the queue strictly bounded (8 pending jobs + 1 in-flight on the single worker
/// thread) ensures adversarial contract-deploy bursts cannot exhaust memory or starve
/// consensus CPU.
pub(crate) const TIERED_COMPILE_QUEUE_CAPACITY: usize = 8;

/// Cumulative telemetry counters for [`WasmtimeTier::Tiered`](crate::WasmtimeTier::Tiered)
/// background out-of-process Cranelift promotion.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct TieredCompileStats {
    /// Cold modules successfully enqueued for background OOP Cranelift compilation.
    pub queued: u64,
    /// Queued modules that finished verified OOP Cranelift compilation and promoted from Winch.
    pub promoted: u64,
    /// Modules that fell back permanently to Winch (compile timeout, missing/failed compiler
    /// worker, artifact verification failure, or full compile queue).
    pub fallbacks: u64,
    /// `prepare()` calls satisfied immediately from a verified in-memory or on-disk `.aclr`
    /// Cranelift artifact without enqueueing or spawning the compiler worker.
    pub cache_hits: u64,
}

#[derive(Default)]
struct TieredStatsAtomic {
    queued: AtomicU64,
    promoted: AtomicU64,
    fallbacks: AtomicU64,
    cache_hits: AtomicU64,
}

impl TieredStatsAtomic {
    fn record_queued(&self) {
        self.queued.fetch_add(1, Ordering::Release);
    }

    fn record_promoted(&self) {
        self.promoted.fetch_add(1, Ordering::Release);
    }

    fn record_fallback(&self) {
        self.fallbacks.fetch_add(1, Ordering::Release);
    }

    fn record_cache_hit(&self) {
        self.cache_hits.fetch_add(1, Ordering::Release);
    }

    fn snapshot(&self) -> TieredCompileStats {
        TieredCompileStats {
            queued: self.queued.load(Ordering::Acquire),
            promoted: self.promoted.load(Ordering::Acquire),
            fallbacks: self.fallbacks.load(Ordering::Acquire),
            cache_hits: self.cache_hits.load(Ordering::Acquire),
        }
    }
}

/// Write-once terminal state of a background OOP Cranelift promotion attempt.
pub(crate) enum PromotionOutcome {
    /// Background OOP Cranelift compilation and verification succeeded; subsequent `execute()`
    /// calls transparently run on this Cranelift backend and its dedicated `Store` pool.
    Promoted(Box<CompiledBackend>),
    /// Background OOP Cranelift compilation failed, timed out, or was skipped; module remains
    /// permanently on Winch with zero execution stall or error.
    Failed(Arc<str>),
}

/// Bounded work item processed by [`TieredCompilerWorker`].
pub(crate) struct TieredCompileJob {
    pub settings: SharedCompilerSettings,
    pub expected_config_fingerprint: [u8; 32],
    pub code_hash: Checksum256,
    pub wasm_bytes: Vec<u8>,
    pub compile_timeout_ms: u64,
    pub compiler_bin: Option<PathBuf>,
    pub cache_dir: Option<PathBuf>,
    pub internal_exports: Arc<InternalExportNames>,
    pub initial_data: Arc<Vec<PreparedDataSegment>>,
    pub promotion_slot: Arc<OnceLock<PromotionOutcome>>,
    pub winch_pool: Arc<Mutex<Vec<PooledInstance>>>,
}

/// Single-threaded bounded background worker driving out-of-process Cranelift promotions for
/// a logical [`WasmtimeEngine`](crate::WasmtimeEngine) in [`WasmtimeTier::Tiered`](crate::WasmtimeTier::Tiered) mode.
pub(crate) struct TieredCompilerWorker {
    sender: Mutex<Option<SyncSender<TieredCompileJob>>>,
    enqueue_sync: Arc<Mutex<()>>,
    stats: Arc<TieredStatsAtomic>,
    shutdown: Arc<AtomicBool>,
    handle: Mutex<Option<JoinHandle<()>>>,
}

impl fmt::Debug for TieredCompilerWorker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TieredCompilerWorker")
            .field("stats", &self.stats.snapshot())
            .field("shutdown", &self.shutdown.load(Ordering::Acquire))
            .finish()
    }
}

impl TieredCompilerWorker {
    /// Spawns a single dedicated background worker thread backed by a bounded `sync_channel`
    /// of capacity [`TIERED_COMPILE_QUEUE_CAPACITY`].
    pub(crate) fn new(
        cranelift_engine: Engine,
        cranelift_pool_registry: Arc<EnginePoolRegistry>,
        oop_cache: Arc<OopCraneliftCache>,
    ) -> Result<Self, EngineError> {
        let (tx, rx) = mpsc::sync_channel::<TieredCompileJob>(TIERED_COMPILE_QUEUE_CAPACITY);
        let stats = Arc::new(TieredStatsAtomic::default());
        let shutdown = Arc::new(AtomicBool::new(false));
        let enqueue_sync = Arc::new(Mutex::new(()));

        let bg_stats = Arc::clone(&stats);
        let bg_shutdown = Arc::clone(&shutdown);
        let bg_enqueue_sync = Arc::clone(&enqueue_sync);

        let handle = thread::Builder::new()
            .name("antelope-wasmtime-tiered".to_owned())
            .spawn(move || {
                worker_loop(
                    rx,
                    cranelift_engine,
                    cranelift_pool_registry,
                    oop_cache,
                    bg_stats,
                    bg_shutdown,
                    bg_enqueue_sync,
                );
            })
            .map_err(|err| EngineError::InvalidConfig {
                reason: format!("failed to spawn tiered Cranelift background worker thread: {err}"),
            })?;

        Ok(Self {
            sender: Mutex::new(Some(tx)),
            enqueue_sync,
            stats,
            shutdown,
            handle: Mutex::new(Some(handle)),
        })
    }

    /// Attempts a strictly non-blocking enqueue onto the bounded compile channel.
    ///
    /// If the queue is full (or shutting down), the job is dropped immediately, the module's
    /// promotion slot is marked failed so it stays cleanly on Winch, and `fallbacks` increments.
    pub(crate) fn enqueue(&self, job: TieredCompileJob) {
        let send_res = {
            let sender_guard = match self.sender.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            match sender_guard.as_ref() {
                Some(tx) => {
                    let _sync_guard = match self.enqueue_sync.lock() {
                        Ok(g) => g,
                        Err(poisoned) => poisoned.into_inner(),
                    };
                    let res = tx.try_send(job);
                    if res.is_ok() {
                        self.stats.record_queued();
                    }
                    res
                }
                None => Err(TrySendError::Disconnected(job)),
            }
        };

        match send_res {
            Ok(()) => {}
            Err(TrySendError::Full(rejected)) => {
                let _ = rejected
                    .promotion_slot
                    .set(PromotionOutcome::Failed(Arc::from(
                        "tiered Cranelift compile queue full; remaining on Winch",
                    )));
                self.stats.record_fallback();
            }
            Err(TrySendError::Disconnected(rejected)) => {
                let _ = rejected
                    .promotion_slot
                    .set(PromotionOutcome::Failed(Arc::from(
                        "tiered Cranelift worker shutting down; remaining on Winch",
                    )));
                self.stats.record_fallback();
            }
        }
    }

    /// Records an immediate verified in-memory or on-disk `.aclr` cache hit during `prepare()`.
    pub(crate) fn record_cache_hit(&self) {
        self.stats.record_cache_hit();
    }

    /// Records an immediate negative-cache fallback during `prepare()` (PRR-038).
    pub(crate) fn record_fallback(&self) {
        self.stats.record_fallback();
    }

    /// Returns a consistent telemetry snapshot of background tiering activity.
    #[must_use]
    pub(crate) fn stats(&self) -> TieredCompileStats {
        self.stats.snapshot()
    }
}

impl Drop for TieredCompilerWorker {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        if let Ok(mut tx_slot) = self.sender.lock() {
            let _ = tx_slot.take();
        }
        let handle = self.handle.lock().ok().and_then(|mut slot| slot.take());
        if let Some(handle) = handle {
            let _ = handle.join();
        }
    }
}

fn worker_loop(
    rx: Receiver<TieredCompileJob>,
    cranelift_engine: Engine,
    cranelift_pool_registry: Arc<EnginePoolRegistry>,
    oop_cache: Arc<OopCraneliftCache>,
    stats: Arc<TieredStatsAtomic>,
    shutdown: Arc<AtomicBool>,
    enqueue_sync: Arc<Mutex<()>>,
) {
    while let Ok(job) = rx.recv() {
        // Synchronize with producer's `record_queued()` so observers never see a job's
        // `promoted` or `fallbacks` increment before its corresponding `queued` increment.
        drop(enqueue_sync.lock());

        if shutdown.load(Ordering::Acquire) {
            break;
        }

        let compile_res = compile_out_of_process_cancellable(
            &cranelift_engine,
            &oop_cache,
            job.settings,
            job.expected_config_fingerprint,
            job.code_hash,
            &job.wasm_bytes,
            job.compile_timeout_ms,
            job.compiler_bin.as_deref(),
            job.cache_dir.as_deref(),
            Some(&shutdown),
        );

        if shutdown.load(Ordering::Acquire) {
            break;
        }

        match compile_res {
            Ok(cl_module) => match build_compiled_backend(
                &cranelift_engine,
                &cranelift_pool_registry,
                cl_module,
                &job.internal_exports,
                job.initial_data,
            ) {
                Ok(cl_backend) => {
                    if job
                        .promotion_slot
                        .set(PromotionOutcome::Promoted(Box::new(cl_backend)))
                        .is_ok()
                    {
                        // Drain obsolete pooled Winch instances now that Cranelift is live.
                        if let Ok(mut pool) = job.winch_pool.lock() {
                            pool.clear();
                        }
                        stats.record_promoted();
                    }
                }
                Err(err) => {
                    let reason = format!("tiered Cranelift backend construction failed: {err}");
                    let _ = job
                        .promotion_slot
                        .set(PromotionOutcome::Failed(Arc::from(reason)));
                    stats.record_fallback();
                }
            },
            Err(reason) => {
                let _ = job
                    .promotion_slot
                    .set(PromotionOutcome::Failed(Arc::from(reason)));
                stats.record_fallback();
            }
        }
    }
}
