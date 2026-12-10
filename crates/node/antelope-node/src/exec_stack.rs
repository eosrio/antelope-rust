//! OS thread-stack sizing for every thread that executes chain or WASM work (PRR-075).
//!
//! Wasmtime's Winch tier runs contract code directly on the calling OS thread's native stack,
//! and the chain controller's apply path recurses on it too (debug builds have particularly
//! large frames). The platform defaults are far too small for that: the Windows main thread
//! gets about 1 MiB, the Linux main thread usually 8 MiB, and Rust and Tokio threads 2 MiB.
//! Before PRR-075 the chain writer used a fixed 16 MiB, below the 24 MiB Winch needs for a
//! Vaulta-style `max_call_depth = 1024`, and `replay`/`shadow` applied blocks on the
//! `#[tokio::main]` thread.
//!
//! Sizing comes from `antelope-chain` ([`DEFAULT_EXECUTION_THREAD_STACK_BYTES`] and
//! [`required_execution_thread_stack_bytes`]), so the node never depends on the Wasmtime
//! engine crate directly:
//!
//! * Threads created before the chain's `wasm_config` is known (every CLI subcommand, including
//!   its Tokio worker and blocking threads) get [`baseline_execution_thread_stack_bytes`]: at
//!   least 32 MiB and enough for both the Spring defaults (`max_call_depth = 251`) and
//!   `max_call_depth = 1024`.
//! * The chain writer is sized from the `wasm_config` active in the state it opens
//!   ([`execution_thread_stack_bytes_for`]), never below that baseline.
//!
//! `max_call_depth` and `max_func_local_bytes` are governance parameters with no upper bound in
//! Spring, so a running thread can end up smaller than a later configuration needs. That stays
//! safe: before entering native code the Wasmtime engine probes the remaining stack and, when it
//! is short, runs the call on the heap-stacked `wasmi` interpreter instead, which is slower but
//! produces the same result. The writer watches for that case with [`ExecutionStackMonitor`]
//! and logs a warning; restarting the node re-sizes the writer from the new active
//! configuration. CLI commands log the same warning after loading their snapshot.
//!
//! The stack is reserved address space; pages are only committed as they are touched, so the
//! large reservation does not cost resident memory.

use std::cell::Cell;
use std::thread::JoinHandle;

pub use antelope_chain::{
    DEFAULT_EXECUTION_THREAD_STACK_BYTES, MAX_NATIVE_WASM_STACK_BYTES,
    current_thread_stack_remaining_bytes, required_execution_thread_stack_bytes,
};
use antelope_state::{ChainState, FinalizedBackend};
use antelope_wasm_frontend::WasmConfig;
use anyhow::{Context, Result};

const MIB: usize = 1024 * 1024;

/// `max_call_depth` of Vaulta-style chains (Spring's default is 251). Baseline execution threads
/// always cover it, so such chains run contracts natively without a configuration step.
pub const VAULTA_MAX_CALL_DEPTH: u32 = 1_024;

/// Upper bound (256 MiB) on any execution thread stack. Governance can set `max_call_depth`
/// arbitrarily high, and the unclamped Winch requirement grows with it (about 21 GiB at one
/// million frames), which would make the OS refuse to create the writer thread and stop the
/// node from starting. Core refuses native execution above its own native WASM stack cap
/// ([`MAX_NATIVE_WASM_STACK_BYTES`] plus host headroom) anyway, so a larger reservation buys
/// nothing.
pub const MAX_EXECUTION_THREAD_STACK_BYTES: usize = 256 * MIB;
const _: () = assert!(DEFAULT_EXECUTION_THREAD_STACK_BYTES <= MAX_EXECUTION_THREAD_STACK_BYTES);
// The clamp must leave room for the largest native WASM stack core accepts plus the host and
// apply-path frames around it, or a valid configuration could be forced onto the interpreter.
const _: () =
    assert!(MAX_NATIVE_WASM_STACK_BYTES.saturating_mul(2) <= MAX_EXECUTION_THREAD_STACK_BYTES);

thread_local! {
    /// OS stack size this thread was created with, when it was created as an execution thread.
    static EXECUTION_STACK_BYTES: Cell<Option<usize>> = const { Cell::new(None) };
}

const fn round_up_to_mib(bytes: usize) -> usize {
    bytes.div_ceil(MIB).saturating_mul(MIB)
}

/// OS stack an execution thread needs for `wasm_cfg`: the native Winch requirement
/// ([`required_execution_thread_stack_bytes`]) rounded up to whole MiB, never below
/// [`DEFAULT_EXECUTION_THREAD_STACK_BYTES`] and never above
/// [`MAX_EXECUTION_THREAD_STACK_BYTES`].
#[must_use]
pub fn execution_thread_stack_bytes(wasm_cfg: &WasmConfig) -> usize {
    round_up_to_mib(required_execution_thread_stack_bytes(wasm_cfg)).clamp(
        DEFAULT_EXECUTION_THREAD_STACK_BYTES,
        MAX_EXECUTION_THREAD_STACK_BYTES,
    )
}

/// Stack for execution threads created before the chain's `wasm_config` is known: enough for
/// the Spring defaults and for `max_call_depth = 1024` ([`VAULTA_MAX_CALL_DEPTH`]), and at least
/// [`DEFAULT_EXECUTION_THREAD_STACK_BYTES`].
#[must_use]
pub fn baseline_execution_thread_stack_bytes() -> usize {
    let vaulta = WasmConfig {
        max_call_depth: VAULTA_MAX_CALL_DEPTH,
        ..WasmConfig::SPRING_DEFAULT
    };
    execution_thread_stack_bytes(&WasmConfig::SPRING_DEFAULT)
        .max(execution_thread_stack_bytes(&vaulta))
}

/// Stack for an execution thread that will run under `active` (the chain's current
/// `wasm_config`, `None` when not known yet): the larger of its requirement and
/// [`baseline_execution_thread_stack_bytes`].
#[must_use]
pub fn execution_thread_stack_bytes_for(active: Option<&WasmConfig>) -> usize {
    let baseline = baseline_execution_thread_stack_bytes();
    active.map_or(baseline, |cfg| {
        execution_thread_stack_bytes(cfg).max(baseline)
    })
}

/// Reads the `wasm_config` stored in `state`'s `global_property_object` (`None` when the state
/// holds no chain yet, for example before a snapshot is loaded).
pub fn active_wasm_config<B: FinalizedBackend>(
    state: &ChainState<B>,
) -> Result<Option<WasmConfig>> {
    let gp = state
        .get_global_property()
        .context("failed reading global_property_object for the active wasm_config")?;
    Ok(gp.map(|g| antelope_chain::state_wasm_config_to_frontend(&g.wasm_configuration)))
}

/// OS stack the calling thread was created with when it is an execution thread (spawned by
/// [`spawn_execution_thread`] or a worker of [`execution_runtime`]); `None` for any other
/// thread.
#[must_use]
pub fn current_execution_stack_bytes() -> Option<usize> {
    EXECUTION_STACK_BYTES.with(Cell::get)
}

fn mark_current_thread_execution_stack(stack_bytes: usize) {
    EXECUTION_STACK_BYTES.with(|cell| cell.set(Some(stack_bytes)));
}

/// Explains why the calling thread cannot run `wasm_cfg` natively: its stack is below the
/// native Winch requirement, or it is not an execution thread and its remaining stack cannot be
/// shown to be enough. `None` when it can.
#[must_use]
pub fn current_thread_stack_shortfall(wasm_cfg: &WasmConfig) -> Option<String> {
    let required = required_execution_thread_stack_bytes(wasm_cfg);
    match current_execution_stack_bytes() {
        Some(stack) if stack >= required => None,
        Some(stack) => Some(format!(
            "this thread's {stack} B stack is below the {required} B native WASM execution needs \
             for wasm_config (max_call_depth={}, max_func_local_bytes={}); contracts will run on \
             the slower wasmi interpreter fallback",
            wasm_cfg.max_call_depth, wasm_cfg.max_func_local_bytes,
        )),
        // Not an execution thread: measure what is actually left on it where the platform can.
        None => match current_thread_stack_remaining_bytes() {
            Some(remaining) if remaining >= required => None,
            Some(remaining) => Some(format!(
                "blocks are applied on a thread not created by exec_stack with only about \
                 {remaining} B of stack left, below the {required} B native WASM execution needs \
                 for wasm_config (max_call_depth={}, max_func_local_bytes={}); contracts will run \
                 on the slower wasmi interpreter fallback. Run it on \
                 exec_stack::spawn_execution_thread",
                wasm_cfg.max_call_depth, wasm_cfg.max_func_local_bytes,
            )),
            None => Some(format!(
                "blocks are applied on a thread not created by exec_stack, so its stack may be \
                 below the {required} B native WASM execution needs for wasm_config \
                 (max_call_depth={}, max_func_local_bytes={}); run it on \
                 exec_stack::spawn_execution_thread",
                wasm_cfg.max_call_depth, wasm_cfg.max_func_local_bytes,
            )),
        },
    }
}

/// Logs a warning when the calling thread cannot run `wasm_cfg` natively. For library entry
/// points (`replay::run_replay`, `shadow::run_shadow`) that apply blocks on the caller's thread:
/// the `antelope-node` binary always calls them on an execution thread.
pub fn warn_if_current_thread_stack_short(context: &str, wasm_cfg: &WasmConfig) {
    if let Some(shortfall) = current_thread_stack_shortfall(wasm_cfg) {
        tracing::warn!("{context}: {shortfall}");
    }
}

/// Spawns a named OS thread with `stack_bytes` of stack for chain and WASM execution.
pub fn spawn_execution_thread<F, T>(
    name: &str,
    stack_bytes: usize,
    body: F,
) -> Result<JoinHandle<T>>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    std::thread::Builder::new()
        .name(name.to_owned())
        .stack_size(stack_bytes)
        .spawn(move || {
            mark_current_thread_execution_stack(stack_bytes);
            body()
        })
        .with_context(|| format!("failed spawning {name} OS thread with a {stack_bytes} B stack"))
}

/// Builds the multi-threaded Tokio runtime used by the `antelope-node` binary. Worker and
/// blocking-pool threads get `stack_bytes` of stack, because CLI commands such as `replay` and
/// `shadow` apply blocks from async tasks.
pub fn execution_runtime(stack_bytes: usize) -> Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(stack_bytes)
        .on_thread_start(move || mark_current_thread_execution_stack(stack_bytes))
        .build()
        .context("failed building the Tokio runtime")
}

/// Runs `body` to completion on a dedicated execution thread named `name` with `stack_bytes` of
/// stack and returns its result. A panic in `body` is re-raised on the calling thread, so it
/// still ends the process with a failure status instead of being swallowed.
pub fn run_on_execution_thread<F, T>(name: &str, stack_bytes: usize, body: F) -> Result<T>
where
    F: FnOnce() -> Result<T> + Send + 'static,
    T: Send + 'static,
{
    let handle = spawn_execution_thread(name, stack_bytes, body)?;
    match handle.join() {
        Ok(result) => result,
        Err(payload) => std::panic::resume_unwind(payload),
    }
}

/// Tracks whether a long-lived execution thread still fits the chain's active `wasm_config`.
///
/// Governance can raise `max_call_depth`/`max_func_local_bytes` past what the thread was sized
/// for. The engine then keeps running contracts on the `wasmi` fallback (same results, slower);
/// [`ExecutionStackMonitor::observe`] reports that once per new requirement so the operator can
/// restart the node, which re-sizes the thread from the new configuration.
#[derive(Debug, Clone)]
pub struct ExecutionStackMonitor {
    thread: &'static str,
    stack_bytes: Option<usize>,
    reported_required: Option<usize>,
}

impl ExecutionStackMonitor {
    /// Monitor for a thread created with `stack_bytes` of stack (`None` when unknown).
    #[must_use]
    pub const fn new(thread: &'static str, stack_bytes: Option<usize>) -> Self {
        Self {
            thread,
            stack_bytes,
            reported_required: None,
        }
    }

    /// Monitor for the calling thread ([`current_execution_stack_bytes`]).
    #[must_use]
    pub fn for_current_thread(thread: &'static str) -> Self {
        Self::new(thread, current_execution_stack_bytes())
    }

    /// Stack size of the monitored thread, when known.
    #[must_use]
    pub const fn stack_bytes(&self) -> Option<usize> {
        self.stack_bytes
    }

    /// Checks `wasm_cfg` against the thread's stack. Returns a warning the first time a given
    /// requirement exceeds it, and `None` when it fits or was already reported. A requirement
    /// that fits again re-arms the report.
    pub fn observe(&mut self, wasm_cfg: &WasmConfig) -> Option<String> {
        let stack = self.stack_bytes?;
        let required = required_execution_thread_stack_bytes(wasm_cfg);
        if required <= stack {
            self.reported_required = None;
            return None;
        }
        if self.reported_required == Some(required) {
            return None;
        }
        self.reported_required = Some(required);
        Some(format!(
            "{}: active wasm_config (max_call_depth={}, max_func_local_bytes={}) needs a {required} B \
             stack for native WASM execution but this thread has {stack} B; contracts now run on \
             the slower wasmi interpreter fallback. Restart the node to size the thread for the \
             new configuration",
            self.thread, wasm_cfg.max_call_depth, wasm_cfg.max_func_local_bytes,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::bail;

    fn wasm_cfg_with_call_depth(max_call_depth: u32) -> WasmConfig {
        WasmConfig {
            max_call_depth,
            ..WasmConfig::SPRING_DEFAULT
        }
    }

    #[test]
    fn prr075_execution_stack_covers_spring_default_and_call_depth_1024() {
        // The former writer stack was a fixed 16 MiB: below the 1,024-deep requirement.
        let former_writer_stack = 16 * MIB;
        let vaulta = wasm_cfg_with_call_depth(VAULTA_MAX_CALL_DEPTH);
        assert!(required_execution_thread_stack_bytes(&vaulta) > former_writer_stack);

        let baseline = baseline_execution_thread_stack_bytes();
        for cfg in [WasmConfig::SPRING_DEFAULT, vaulta] {
            let required = required_execution_thread_stack_bytes(&cfg);
            for size in [
                execution_thread_stack_bytes(&cfg),
                execution_thread_stack_bytes_for(Some(&cfg)),
                execution_thread_stack_bytes_for(None),
                baseline,
            ] {
                assert!(size >= 32 * MIB, "{size} for {cfg:?}");
                assert!(size >= DEFAULT_EXECUTION_THREAD_STACK_BYTES, "{size}");
                assert!(size >= required, "{size} < {required} for {cfg:?}");
                assert_eq!(size % MIB, 0, "{size} is not whole MiB");
            }
        }
        assert_eq!(baseline, 32 * MIB);
    }

    #[test]
    fn prr075_writer_stack_follows_a_governance_raised_wasm_config() {
        // Far beyond the 32 MiB default: the writer must be sized from the active config.
        let deep = wasm_cfg_with_call_depth(8_192);
        let required = required_execution_thread_stack_bytes(&deep);
        assert!(required > DEFAULT_EXECUTION_THREAD_STACK_BYTES);
        let size = execution_thread_stack_bytes_for(Some(&deep));
        assert!(size >= required, "{size} < {required}");
        assert_eq!(size, round_up_to_mib(required));
        // A smaller active config never shrinks the thread below the baseline.
        assert_eq!(
            execution_thread_stack_bytes_for(Some(&wasm_cfg_with_call_depth(64))),
            baseline_execution_thread_stack_bytes()
        );
    }

    #[test]
    fn prr075_absurd_governance_wasm_config_is_clamped_to_a_spawnable_stack() {
        // An unclamped requirement for these depths is many GiB; the OS would refuse the thread
        // and the node could not start.
        for depth in [1_000_000, u32::MAX] {
            let cfg = wasm_cfg_with_call_depth(depth);
            assert!(required_execution_thread_stack_bytes(&cfg) > MAX_EXECUTION_THREAD_STACK_BYTES);
            assert_eq!(
                execution_thread_stack_bytes_for(Some(&cfg)),
                MAX_EXECUTION_THREAD_STACK_BYTES
            );
        }
    }

    #[test]
    fn prr075_active_wasm_config_is_read_from_state() {
        use antelope_state::types::GlobalPropertyRow;
        use antelope_state::{MemBackend, ReversibleLimits};
        use std::sync::Arc;

        let mut state =
            ChainState::with_backend(Arc::new(MemBackend::new()), ReversibleLimits::default());
        assert_eq!(active_wasm_config(&state).expect("read"), None);
        let mut gp = GlobalPropertyRow::default();
        gp.wasm_configuration.max_call_depth = 4_096;
        gp.wasm_configuration.max_func_local_bytes = 8_192;
        state.put_global_property(&gp).expect("write");
        let active = active_wasm_config(&state).expect("read").expect("present");
        assert_eq!(active.max_call_depth, 4_096);
        assert!(
            execution_thread_stack_bytes_for(Some(&active))
                >= required_execution_thread_stack_bytes(&active)
        );
    }

    #[test]
    fn prr075_execution_threads_and_runtime_workers_are_marked_with_their_stack() {
        assert_eq!(current_execution_stack_bytes(), None);
        let size = baseline_execution_thread_stack_bytes();
        let marked = run_on_execution_thread("prr075-exec", size, || {
            Ok((
                current_execution_stack_bytes(),
                current_thread_stack_remaining_bytes(),
            ))
        })
        .expect("execution thread");
        assert_eq!(marked.0, Some(size));
        if let Some(remaining) = marked.1 {
            assert!(remaining > size - MIB, "only {remaining} B remaining");
        }

        let runtime = execution_runtime(size).expect("runtime");
        let worker = runtime
            .block_on(runtime.spawn(async {
                (
                    current_execution_stack_bytes(),
                    current_thread_stack_remaining_bytes(),
                )
            }))
            .expect("worker task");
        let blocking = runtime
            .block_on(runtime.spawn_blocking(|| {
                (
                    current_execution_stack_bytes(),
                    current_thread_stack_remaining_bytes(),
                )
            }))
            .expect("blocking task");
        for (marked, remaining) in [worker, blocking] {
            assert_eq!(marked, Some(size));
            if let Some(remaining) = remaining {
                assert!(
                    remaining > size - MIB,
                    "runtime thread has only {remaining} B"
                );
            }
        }
    }

    #[test]
    fn prr075_shortfall_reports_unsized_and_undersized_threads() {
        let vaulta = wasm_cfg_with_call_depth(VAULTA_MAX_CALL_DEPTH);
        // A thread not created by exec_stack (the old `#[tokio::main]` replay path).
        let plain = std::thread::spawn(move || current_thread_stack_shortfall(&vaulta))
            .join()
            .expect("join");
        assert!(
            plain
                .expect("unsized thread")
                .contains("spawn_execution_thread")
        );

        let small = run_on_execution_thread("prr075-small", 16 * MIB, move || {
            Ok(current_thread_stack_shortfall(&vaulta))
        })
        .expect("thread");
        assert!(small.expect("16 MiB is short").contains("wasmi"));

        let ok = run_on_execution_thread(
            "prr075-ok",
            baseline_execution_thread_stack_bytes(),
            move || Ok(current_thread_stack_shortfall(&vaulta)),
        )
        .expect("thread");
        assert_eq!(ok, None);

        // A plain thread with plenty of stack is judged by what is actually left on it.
        let big_plain = std::thread::Builder::new()
            .stack_size(baseline_execution_thread_stack_bytes() + 8 * MIB)
            .spawn(move || current_thread_stack_shortfall(&vaulta))
            .expect("spawn")
            .join()
            .expect("join");
        if current_thread_stack_remaining_bytes().is_some() {
            assert_eq!(big_plain, None);
        } else {
            assert!(
                big_plain
                    .expect("unprobed thread")
                    .contains("spawn_execution_thread")
            );
        }
    }

    #[test]
    fn prr075_monitor_reports_each_new_requirement_once() {
        let mut monitor = ExecutionStackMonitor::new("antelope-chain-writer", Some(32 * MIB));
        assert_eq!(monitor.observe(&WasmConfig::SPRING_DEFAULT), None);
        assert_eq!(monitor.observe(&wasm_cfg_with_call_depth(1_024)), None);

        let raised = wasm_cfg_with_call_depth(4_096);
        let warning = monitor
            .observe(&raised)
            .expect("raised config must be reported");
        assert!(warning.contains("antelope-chain-writer"), "{warning}");
        assert!(warning.contains("max_call_depth=4096"), "{warning}");
        assert!(warning.contains("Restart"), "{warning}");
        assert_eq!(monitor.observe(&raised), None, "reported once");

        let raised_more = wasm_cfg_with_call_depth(8_192);
        assert!(monitor.observe(&raised_more).is_some());
        assert_eq!(monitor.observe(&WasmConfig::SPRING_DEFAULT), None);
        assert!(
            monitor.observe(&raised).is_some(),
            "re-armed after it fit again"
        );

        let mut unknown = ExecutionStackMonitor::new("t", None);
        assert_eq!(unknown.observe(&raised), None);
    }

    #[test]
    fn prr075_run_on_execution_thread_propagates_errors_and_panics() {
        let size = baseline_execution_thread_stack_bytes();
        let err = run_on_execution_thread::<_, ()>("prr075-err", size, || bail!("boom"))
            .expect_err("error propagates");
        assert_eq!(err.to_string(), "boom");

        let panicked = std::panic::catch_unwind(|| {
            run_on_execution_thread::<_, ()>("prr075-panic", size, || panic!("writer exploded"))
        })
        .expect_err("panic must not be swallowed");
        let msg = panicked
            .downcast_ref::<&str>()
            .map(|s| (*s).to_owned())
            .or_else(|| panicked.downcast_ref::<String>().cloned())
            .unwrap_or_default();
        assert_eq!(msg, "writer exploded");
    }

    /// Hand-assembled contract whose `apply` calls `rec(depth)`, a function that recurses down
    /// to zero with a 1,000 x i64 (8,000 B) local frame, close to `max_func_local_bytes`.
    fn deep_recursion_contract(depth: i32) -> Vec<u8> {
        fn uleb(mut v: u32, out: &mut Vec<u8>) {
            loop {
                let byte = (v & 0x7f) as u8;
                v >>= 7;
                if v == 0 {
                    out.push(byte);
                    return;
                }
                out.push(byte | 0x80);
            }
        }
        fn sleb(mut v: i32, out: &mut Vec<u8>) {
            loop {
                let byte = (v & 0x7f) as u8;
                v >>= 7;
                let done = (v == 0 && byte & 0x40 == 0) || (v == -1 && byte & 0x40 != 0);
                out.push(if done { byte } else { byte | 0x80 });
                if done {
                    return;
                }
            }
        }
        fn section(id: u8, body: &[u8], out: &mut Vec<u8>) {
            out.push(id);
            uleb(u32::try_from(body.len()).unwrap(), out);
            out.extend_from_slice(body);
        }
        const I32: u8 = 0x7f;
        const I64: u8 = 0x7e;

        let mut module = b"\0asm\x01\0\0\0".to_vec();
        // Types: 0 = apply(i64, i64, i64), 1 = rec(i32).
        section(
            1,
            &[2, 0x60, 3, I64, I64, I64, 0, 0x60, 1, I32, 0],
            &mut module,
        );
        section(3, &[2, 0, 1], &mut module);
        section(7, &[1, 5, b'a', b'p', b'p', b'l', b'y', 0, 0], &mut module);

        let mut apply = vec![0]; // no locals
        apply.push(0x41); // i32.const depth
        sleb(depth, &mut apply);
        apply.extend_from_slice(&[0x10, 1, 0x0b]); // call rec; end

        let mut rec = vec![1]; // one local group
        uleb(1_000, &mut rec);
        rec.push(I64);
        rec.extend_from_slice(&[
            0x20, 0, // local.get 0
            0x41, 0,    // i32.const 0
            0x4a, // i32.gt_s
            0x04, 0x40, // if
            0x20, 0, // local.get 0
            0x41, 1,    // i32.const 1
            0x6b, // i32.sub
            0x10, 1,    // call rec
            0x0b, // end if
            0x0b, // end
        ]);

        let mut code = vec![2];
        for body in [&apply, &rec] {
            uleb(u32::try_from(body.len()).unwrap(), &mut code);
            code.extend_from_slice(body);
        }
        section(10, &code, &mut module);
        module
    }

    fn run_deep_recursion_on_current_thread(
        cfg: WasmConfig,
        depth: i32,
    ) -> (antelope_wasm_engine::ExecutionOutcome, u64) {
        use antelope_host::{HostRuntime, InMemoryHostBackend};
        use std::str::FromStr;

        use antelope_primitives::{Checksum256, Name};
        use antelope_wasm_engine::{ApplyInvocation, WasmEngine};
        use antelope_wasm_frontend::{
            FEAT_ALL, SoftFloatPlacement, ValidationMode, WasmFrontend,
            whitelisted_intrinsics_for_mask,
        };
        use antelope_wasm_wasmtime::WasmtimeEngine;

        let wasm = deep_recursion_contract(depth);
        let whitelist = whitelisted_intrinsics_for_mask(FEAT_ALL);
        let rewritten = WasmFrontend::new(SoftFloatPlacement::InModulePureWasm)
            .validate_and_rewrite(
                Checksum256::ZERO,
                &wasm,
                ValidationMode::Setcode,
                &cfg,
                &whitelist,
            )
            .expect("validate and rewrite");
        let engine = WasmtimeEngine::winch(&cfg).expect("winch engine");
        let module = engine.prepare(&rewritten).expect("prepare");
        let receiver = Name::from_str("deepcall").expect("valid name");
        let invocation = ApplyInvocation {
            receiver,
            code: receiver,
            action: receiver,
            max_pages: cfg.max_pages,
            max_call_depth: cfg.max_call_depth,
            deadline_us: 30_000_000,
        };
        let mut host = HostRuntime::new(InMemoryHostBackend::new(receiver));
        let outcome = engine
            .execute(&module, &invocation, &mut host)
            .expect("execute");
        (outcome, engine.stack_fallback_count())
    }

    #[test]
    fn prr075_deep_recursion_runs_natively_on_execution_thread() {
        use antelope_wasm_engine::{ExecutionOutcome, TrapKind};

        let cfg = wasm_cfg_with_call_depth(VAULTA_MAX_CALL_DEPTH);
        // `apply` is frame 1 and `rec(n)` adds n + 1 frames: 1,000 -> 1,002 frames (completes),
        // 1,023 -> 1,025 frames (one past the limit, deterministic trap).
        let (near_limit, past_limit) = run_on_execution_thread(
            "prr075-deep-wasm",
            execution_thread_stack_bytes_for(Some(&cfg)),
            move || {
                Ok((
                    run_deep_recursion_on_current_thread(cfg, 1_000),
                    run_deep_recursion_on_current_thread(cfg, 1_023),
                ))
            },
        )
        .expect("execution thread");
        assert_eq!(near_limit, (ExecutionOutcome::Completed, 0));
        assert_eq!(
            past_limit,
            (
                ExecutionOutcome::Trapped(TrapKind::CallDepthExceeded { limit: 1_024 }),
                0
            )
        );

        // An undersized thread (e.g. Rust/Tokio's default 2 MiB stack) cannot run this 22 MiB
        // Winch config natively: the engine routes the call to the interpreter fallback (same
        // result, slower). Use `2 * MIB` rather than `16 * MIB` because Linux glibc `nptl`
        // recycles exited stacks up to `4x` the requested size (`16 MiB` reuses the exited
        // `32 MiB` stack above, whereas `4 * 2 MiB = 8 MiB` stays strictly below `22.5 MiB`).
        if current_thread_stack_remaining_bytes().is_some() {
            let (outcome, fallbacks) = std::thread::Builder::new()
                .stack_size(2 * MIB)
                .spawn(move || run_deep_recursion_on_current_thread(cfg, 1_000))
                .expect("spawn")
                .join()
                .expect("join");
            assert_eq!(outcome, ExecutionOutcome::Completed);
            assert_eq!(
                fallbacks, 1,
                "2 MiB thread must not run 1,024-deep Winch natively"
            );
        }
    }
}
