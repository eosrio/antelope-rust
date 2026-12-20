//! Lockstep multi-engine verification (`LockstepEngine` and generic `LockstepPair`).
//!
//! Runs a primary engine (e.g. `WasmiEngine`) live against the caller's [`HostContext`]
//! while recording every `env.*` host call (symbol, arguments, linear-memory SHA-256 + length
//! prior to the host call, exact byte-range diffs written by the host, return value, and
//! exit code). Secondary engine(s) (`WasmtimeEngine(Winch)`, and optionally
//! `WasmtimeEngine(Cranelift)`) then execute against a deterministic [`ReplayHostProxy`]
//! without mutating the underlying chain state a second time.
//!
//! Performance note: pure register-input `compiler-rt` builtins (`__udivti3`, `__multi3`,
//! `__addtf3`, `__eqtf2`, etc. — which real production contracts such as `cloakzoracle::push`
//! invoke `190,000+` times in a single action) never read arbitrary linear memory; they either
//! return in registers or write a single 16-byte result to `args[0]`. Recording them with a
//! zero-allocation fast path (`O(1)` 16-byte diff + exact symbol/args/length verification) while
//! retaining full linear-memory SHA-256 verification on every non-builtin `env.*` call avoids
//! multi-gigabyte lockstep instrumentation overhead without relaxing consensus checking.
//!
//! Any discrepancy in host call sequence, symbol, arguments, linear memory contents written
//! by contract code, exit code, or terminal [`ExecutionOutcome`] fails immediately with
//! [`EngineError::LockstepDivergence`].

use std::borrow::Cow;
use std::cell::Cell;

use antelope_wasm_engine::{
    ApplyInvocation, Checksum256, EngineError, EngineKind, ExecutionOutcome, HostContext,
    HostFunctionRegistry, MemoryShrinkStrategy, Name, PreparedModule, TrapKind,
    UNKNOWN_INTRINSIC_ID, WasmEngine,
};
use antelope_wasm_frontend::{ProfileId, RewrittenModule, WasmConfig};
use antelope_wasm_wasmi::{WasmiEngine, WasmiEngineConfig, WasmiPreparedModule};
use sha2::{Digest, Sha256};

use crate::{WasmtimeEngine, WasmtimeEngineConfig, WasmtimePreparedModule};

thread_local! {
    /// Non-zero while executing inside [`LockstepEngine`], [`LockstepPair`], or
    /// [`verify_lockstep_pair`]. Forces pure memory builtins (`memcpy`/`memmove`/`memset`/`memcmp`)
    /// through `HostContext` so lockstep trace recording and replay verify every call 1-for-1.
    static LOCKSTEP_ACTIVE_DEPTH: Cell<u32> = const { Cell::new(0) };
}

/// Returns `true` when the current thread is inside lockstep recording or replay.
#[inline]
pub(crate) fn in_lockstep() -> bool {
    LOCKSTEP_ACTIVE_DEPTH.with(|d| d.get() != 0)
}

struct LockstepScopeGuard;

impl LockstepScopeGuard {
    #[inline]
    fn enter() -> Self {
        LOCKSTEP_ACTIVE_DEPTH.with(|d| d.set(d.get().saturating_add(1)));
        Self
    }
}

impl Drop for LockstepScopeGuard {
    #[inline]
    fn drop(&mut self) {
        LOCKSTEP_ACTIVE_DEPTH.with(|d| d.set(d.get().saturating_sub(1)));
    }
}

/// Stable engine identifier for [`LockstepEngine`].
pub const LOCKSTEP_ENGINE_ID: &str = "lockstep-wasmi-wasmtime";

/// Extra deadline multiplier granted to secondary lockstep replay when the primary engine already
/// completed deterministically (did not trap `DeadlineExceeded`).
///
/// Primary has already bounded deterministic work; giving secondary replay wall-clock headroom
/// avoids spurious [`EngineError::LockstepSecondaryTimeout`] under host jitter while still
/// bounding secondary execution against secondary-only infinite-loop bugs.
const SECONDARY_REPLAY_DEADLINE_MULTIPLIER: u64 = 4;

const INLINE_ARGS_CAP: usize = 6;

#[derive(Clone, Debug)]
enum RecordedArgs {
    Inline {
        buf: [u64; INLINE_ARGS_CAP],
        len: u8,
    },
    Heap(Vec<u64>),
}

impl RecordedArgs {
    #[inline]
    fn from_slice(args: &[u64]) -> Self {
        if args.len() <= INLINE_ARGS_CAP {
            let mut buf = [0u64; INLINE_ARGS_CAP];
            buf[..args.len()].copy_from_slice(args);
            Self::Inline {
                buf,
                len: args.len() as u8,
            }
        } else {
            Self::Heap(args.to_vec())
        }
    }

    #[inline]
    fn as_slice(&self) -> &[u64] {
        match self {
            Self::Inline { buf, len } => &buf[..usize::from(*len)],
            Self::Heap(v) => v.as_slice(),
        }
    }
}

#[derive(Clone, Debug)]
struct MemWriteChunk {
    offset: usize,
    bytes: Vec<u8>,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum BuiltinMemoryProfile {
    /// Register-only input; writes 16 bytes at `args[0] as u32` on `Ok`, never reads memory.
    OutPtr16(&'static str),
    /// Register-only input & output; never reads or writes linear memory.
    RegisterOnly(&'static str),
}

/// Classifies pure register-input `compiler-rt` 128-bit integer and `f128` host builtins
/// (`antelope-host/src/builtins.rs:95-309`) that never read arbitrary linear memory.
#[inline]
fn classify_compiler_rt_builtin(symbol: &str) -> Option<BuiltinMemoryProfile> {
    if !symbol.starts_with("__") {
        return None;
    }
    match symbol {
        // 9 integer 128-bit builtins writing 16 bytes to `args[0]`
        "__ashlti3" => Some(BuiltinMemoryProfile::OutPtr16("__ashlti3")),
        "__lshlti3" => Some(BuiltinMemoryProfile::OutPtr16("__lshlti3")),
        "__ashrti3" => Some(BuiltinMemoryProfile::OutPtr16("__ashrti3")),
        "__lshrti3" => Some(BuiltinMemoryProfile::OutPtr16("__lshrti3")),
        "__divti3" => Some(BuiltinMemoryProfile::OutPtr16("__divti3")),
        "__udivti3" => Some(BuiltinMemoryProfile::OutPtr16("__udivti3")),
        "__multi3" => Some(BuiltinMemoryProfile::OutPtr16("__multi3")),
        "__modti3" => Some(BuiltinMemoryProfile::OutPtr16("__modti3")),
        "__umodti3" => Some(BuiltinMemoryProfile::OutPtr16("__umodti3")),
        // 17 f128/i128 builtins writing 16 bytes to `args[0]`
        "__addtf3" => Some(BuiltinMemoryProfile::OutPtr16("__addtf3")),
        "__subtf3" => Some(BuiltinMemoryProfile::OutPtr16("__subtf3")),
        "__multf3" => Some(BuiltinMemoryProfile::OutPtr16("__multf3")),
        "__divtf3" => Some(BuiltinMemoryProfile::OutPtr16("__divtf3")),
        "__negtf2" => Some(BuiltinMemoryProfile::OutPtr16("__negtf2")),
        "__extendsftf2" => Some(BuiltinMemoryProfile::OutPtr16("__extendsftf2")),
        "__extenddftf2" => Some(BuiltinMemoryProfile::OutPtr16("__extenddftf2")),
        "__fixtfti" => Some(BuiltinMemoryProfile::OutPtr16("__fixtfti")),
        "__fixunstfti" => Some(BuiltinMemoryProfile::OutPtr16("__fixunstfti")),
        "__fixsfti" => Some(BuiltinMemoryProfile::OutPtr16("__fixsfti")),
        "__fixdfti" => Some(BuiltinMemoryProfile::OutPtr16("__fixdfti")),
        "__fixunssfti" => Some(BuiltinMemoryProfile::OutPtr16("__fixunssfti")),
        "__fixunsdfti" => Some(BuiltinMemoryProfile::OutPtr16("__fixunsdfti")),
        "__floatsitf" => Some(BuiltinMemoryProfile::OutPtr16("__floatsitf")),
        "__floatditf" => Some(BuiltinMemoryProfile::OutPtr16("__floatditf")),
        "__floatunsitf" => Some(BuiltinMemoryProfile::OutPtr16("__floatunsitf")),
        "__floatunditf" => Some(BuiltinMemoryProfile::OutPtr16("__floatunditf")),
        // 17 pure register-in / register-out builtins (0 memory reads, 0 memory writes)
        "__trunctfdf2" => Some(BuiltinMemoryProfile::RegisterOnly("__trunctfdf2")),
        "__trunctfsf2" => Some(BuiltinMemoryProfile::RegisterOnly("__trunctfsf2")),
        "__fixtfsi" => Some(BuiltinMemoryProfile::RegisterOnly("__fixtfsi")),
        "__fixtfdi" => Some(BuiltinMemoryProfile::RegisterOnly("__fixtfdi")),
        "__fixunstfsi" => Some(BuiltinMemoryProfile::RegisterOnly("__fixunstfsi")),
        "__fixunstfdi" => Some(BuiltinMemoryProfile::RegisterOnly("__fixunstfdi")),
        "__floatsidf" => Some(BuiltinMemoryProfile::RegisterOnly("__floatsidf")),
        "__floattidf" => Some(BuiltinMemoryProfile::RegisterOnly("__floattidf")),
        "__floatuntidf" => Some(BuiltinMemoryProfile::RegisterOnly("__floatuntidf")),
        "__cmptf2" => Some(BuiltinMemoryProfile::RegisterOnly("__cmptf2")),
        "__eqtf2" => Some(BuiltinMemoryProfile::RegisterOnly("__eqtf2")),
        "__netf2" => Some(BuiltinMemoryProfile::RegisterOnly("__netf2")),
        "__getf2" => Some(BuiltinMemoryProfile::RegisterOnly("__getf2")),
        "__gttf2" => Some(BuiltinMemoryProfile::RegisterOnly("__gttf2")),
        "__letf2" => Some(BuiltinMemoryProfile::RegisterOnly("__letf2")),
        "__lttf2" => Some(BuiltinMemoryProfile::RegisterOnly("__lttf2")),
        "__unordtf2" => Some(BuiltinMemoryProfile::RegisterOnly("__unordtf2")),
        _ => None,
    }
}

#[derive(Clone, Debug)]
enum RecordedMemoryState {
    Absent,
    FullHash {
        pre_len: usize,
        pre_sha256: [u8; 32],
        host_writes: Vec<MemWriteChunk>,
    },
    OutPtr16 {
        pre_len: usize,
        write: Option<(usize, [u8; 16])>,
    },
    RegisterOnly {
        pre_len: usize,
    },
}

#[derive(Clone, Debug)]
struct RecordedHostCall {
    host_fn_id: u16,
    symbol: Cow<'static, str>,
    args: RecordedArgs,
    mem_state: RecordedMemoryState,
    result: Result<Option<u64>, TrapKind>,
    exit_code_after: Option<i32>,
}

fn compute_mem_diff(before: &[u8], after: &[u8]) -> Vec<MemWriteChunk> {
    if before == after {
        return Vec::new();
    }
    let len = before.len().min(after.len());
    let mut chunks = Vec::new();
    let mut i = 0;
    while i < len {
        if before[i] != after[i] {
            let start = i;
            i += 1;
            while i < len && before[i] != after[i] {
                i += 1;
            }
            chunks.push(MemWriteChunk {
                offset: start,
                bytes: after[start..i].to_vec(),
            });
        } else {
            i += 1;
        }
    }
    chunks
}

struct RecordingHostProxy<'a> {
    inner: &'a mut dyn HostContext,
    receiver: Name,
    calls: Vec<RecordedHostCall>,
    pre_buf: Vec<u8>,
    initial_deadline_trap: Option<TrapKind>,
}

impl<'a> RecordingHostProxy<'a> {
    fn new(inner: &'a mut dyn HostContext) -> Self {
        let receiver = inner.receiver();
        Self {
            inner,
            receiver,
            calls: Vec::new(),
            pre_buf: Vec::new(),
            initial_deadline_trap: None,
        }
    }
}

impl HostContext for RecordingHostProxy<'_> {
    fn receiver(&self) -> Name {
        self.receiver
    }

    fn host_registry(&self) -> Option<&HostFunctionRegistry> {
        self.inner.host_registry()
    }

    fn check_deadline(&self) -> Result<(), TrapKind> {
        self.inner.check_deadline()
    }

    fn pause_billing_for(&mut self, duration: std::time::Duration) -> Option<u64> {
        self.inner.pause_billing_for(duration)
    }

    fn call_host(
        &mut self,
        symbol: &str,
        args: &[u64],
        linear_memory: &mut [u8],
    ) -> Result<Option<u64>, TrapKind> {
        self.call_host_id(UNKNOWN_INTRINSIC_ID, symbol, args, Some(linear_memory))
    }

    fn call_host_with_memory(
        &mut self,
        symbol: &str,
        args: &[u64],
        linear_memory: Option<&mut [u8]>,
    ) -> Result<Option<u64>, TrapKind> {
        self.call_host_id(UNKNOWN_INTRINSIC_ID, symbol, args, linear_memory)
    }

    fn call_host_id(
        &mut self,
        intrinsic_id: u16,
        symbol: &str,
        args: &[u64],
        mut linear_memory: Option<&mut [u8]>,
    ) -> Result<Option<u64>, TrapKind> {
        // Fast O(1), zero-allocation recording path for pure register-input `compiler-rt`
        // 128-bit integer and `f128` builtins (avoids multi-GB SHA-256 + memory copies when
        // contracts like `cloakzoracle::push` invoke `__udivti3` >190,000 times per action).
        if let Some(profile) = classify_compiler_rt_builtin(symbol) {
            let result =
                self.inner
                    .call_host_id(intrinsic_id, symbol, args, linear_memory.as_deref_mut());
            let exit_code_after = self.inner.exit_code();

            let (static_sym, mem_state) = match (profile, linear_memory.as_deref()) {
                (BuiltinMemoryProfile::OutPtr16(s), Some(mem)) => {
                    let write = if result.is_ok()
                        && let Some(&raw_ptr) = args.first()
                    {
                        let off = raw_ptr as u32 as usize;
                        off.checked_add(16).and_then(|end| {
                            mem.get(off..end)
                                .and_then(|slice| <[u8; 16]>::try_from(slice).ok())
                                .map(|bytes| (off, bytes))
                        })
                    } else {
                        None
                    };
                    (
                        s,
                        RecordedMemoryState::OutPtr16 {
                            pre_len: mem.len(),
                            write,
                        },
                    )
                }
                (BuiltinMemoryProfile::OutPtr16(s), None) => (s, RecordedMemoryState::Absent),
                (BuiltinMemoryProfile::RegisterOnly(s), Some(mem)) => {
                    (s, RecordedMemoryState::RegisterOnly { pre_len: mem.len() })
                }
                (BuiltinMemoryProfile::RegisterOnly(s), None) => (s, RecordedMemoryState::Absent),
            };

            self.calls.push(RecordedHostCall {
                host_fn_id: intrinsic_id,
                symbol: Cow::Borrowed(static_sym),
                args: RecordedArgs::from_slice(args),
                mem_state,
                result: result.clone(),
                exit_code_after,
            });
            return result;
        }

        // Full cryptographic linear-memory verification path for all other `env.*` calls,
        // reusing a single scratch buffer to avoid per-call linear-memory heap allocations.
        let pre_meta = if let Some(ref mem) = linear_memory {
            let hash: [u8; 32] = Sha256::digest(mem).into();
            self.pre_buf.clear();
            self.pre_buf.extend_from_slice(mem);
            Some((mem.len(), hash))
        } else {
            None
        };

        let result =
            self.inner
                .call_host_id(intrinsic_id, symbol, args, linear_memory.as_deref_mut());
        let exit_code_after = self.inner.exit_code();

        let mem_state = match (pre_meta, linear_memory.as_deref()) {
            (Some((pre_len, pre_sha256)), Some(after)) => RecordedMemoryState::FullHash {
                pre_len,
                pre_sha256,
                host_writes: compute_mem_diff(&self.pre_buf, after),
            },
            _ => RecordedMemoryState::Absent,
        };

        self.calls.push(RecordedHostCall {
            host_fn_id: intrinsic_id,
            symbol: Cow::Owned(symbol.to_owned()),
            args: RecordedArgs::from_slice(args),
            mem_state,
            result: result.clone(),
            exit_code_after,
        });

        result
    }

    fn exit_code(&self) -> Option<i32> {
        self.inner.exit_code()
    }
}

struct ReplayHostProxy<'a> {
    receiver: Name,
    host_registry: Option<&'a HostFunctionRegistry>,
    calls: &'a [RecordedHostCall],
    cursor: usize,
    exit_code: Option<i32>,
    initial_deadline_trap: Option<TrapKind>,
    stop_secondary_after_recorded_calls: bool,
    stopped_at_prefix_end: bool,
    first_divergence: Option<String>,
}

impl<'a> ReplayHostProxy<'a> {
    fn new(
        receiver: Name,
        host_registry: Option<&'a HostFunctionRegistry>,
        calls: &'a [RecordedHostCall],
        initial_deadline_trap: Option<TrapKind>,
        stop_secondary_after_recorded_calls: bool,
    ) -> Self {
        Self {
            receiver,
            host_registry,
            calls,
            cursor: 0,
            exit_code: None,
            initial_deadline_trap,
            stop_secondary_after_recorded_calls,
            stopped_at_prefix_end: false,
            first_divergence: None,
        }
    }

    fn fail_divergence(&mut self, msg: String) -> Result<Option<u64>, TrapKind> {
        if self.first_divergence.is_none() {
            self.first_divergence = Some(msg.clone());
        }
        Err(TrapKind::Other { detail: msg })
    }
}

impl HostContext for ReplayHostProxy<'_> {
    fn receiver(&self) -> Name {
        self.receiver
    }

    fn host_registry(&self) -> Option<&HostFunctionRegistry> {
        self.host_registry
    }

    fn check_deadline(&self) -> Result<(), TrapKind> {
        match &self.initial_deadline_trap {
            Some(trap) => Err(trap.clone()),
            None => Ok(()),
        }
    }

    fn call_host(
        &mut self,
        symbol: &str,
        args: &[u64],
        linear_memory: &mut [u8],
    ) -> Result<Option<u64>, TrapKind> {
        self.call_host_id(UNKNOWN_INTRINSIC_ID, symbol, args, Some(linear_memory))
    }

    fn call_host_with_memory(
        &mut self,
        symbol: &str,
        args: &[u64],
        linear_memory: Option<&mut [u8]>,
    ) -> Result<Option<u64>, TrapKind> {
        self.call_host_id(UNKNOWN_INTRINSIC_ID, symbol, args, linear_memory)
    }

    fn call_host_id(
        &mut self,
        intrinsic_id: u16,
        symbol: &str,
        args: &[u64],
        linear_memory: Option<&mut [u8]>,
    ) -> Result<Option<u64>, TrapKind> {
        let idx = self.cursor;
        let Some(expected) = self.calls.get(idx) else {
            if self.stop_secondary_after_recorded_calls {
                self.stopped_at_prefix_end = true;
                return Err(TrapKind::DeadlineExceeded);
            }
            return self.fail_divergence(format!(
                "extra host call #{idx} `{symbol}`({args:?}); primary made only {} host call(s)",
                self.calls.len()
            ));
        };
        self.cursor += 1;

        if expected.host_fn_id != intrinsic_id {
            return self.fail_divergence(format!(
                "host call #{idx} (`{symbol}`) numeric host_fn_id mismatch: primary={}, secondary={intrinsic_id}",
                expected.host_fn_id
            ));
        }

        if expected.symbol.as_ref() != symbol {
            return self.fail_divergence(format!(
                "host call #{idx} symbol mismatch: primary=`{}`, secondary=`{symbol}`",
                expected.symbol
            ));
        }

        if expected.args.as_slice() != args {
            return self.fail_divergence(format!(
                "host call #{idx} (`{symbol}`) args mismatch: primary={:?}, secondary={args:?}",
                expected.args.as_slice()
            ));
        }

        match (&expected.mem_state, linear_memory) {
            (RecordedMemoryState::Absent, None) => {}
            (
                RecordedMemoryState::FullHash {
                    pre_len,
                    pre_sha256,
                    host_writes,
                },
                Some(mem),
            ) => {
                if mem.len() != *pre_len {
                    return self.fail_divergence(format!(
                        "host call #{idx} (`{symbol}`) linear memory length mismatch: primary={pre_len}, secondary={}",
                        mem.len()
                    ));
                }
                let actual_hash: [u8; 32] = Sha256::digest(&*mem).into();
                if actual_hash != *pre_sha256 {
                    return self.fail_divergence(format!(
                        "host call #{idx} (`{symbol}`) pre-call linear memory SHA-256 mismatch: primary={}, secondary={}",
                        hex::encode(pre_sha256),
                        hex::encode(actual_hash)
                    ));
                }
                for chunk in host_writes {
                    let end = chunk.offset.saturating_add(chunk.bytes.len());
                    if end > mem.len() {
                        return self.fail_divergence(format!(
                            "host call #{idx} (`{symbol}`) replay write [{}, {end}) exceeds memory len {}",
                            chunk.offset,
                            mem.len()
                        ));
                    }
                    mem[chunk.offset..end].copy_from_slice(&chunk.bytes);
                }
            }
            (RecordedMemoryState::OutPtr16 { pre_len, write }, Some(mem)) => {
                if mem.len() != *pre_len {
                    return self.fail_divergence(format!(
                        "host call #{idx} (`{symbol}`) linear memory length mismatch: primary={pre_len}, secondary={}",
                        mem.len()
                    ));
                }
                if let Some((off, bytes)) = write {
                    let end = off.saturating_add(16);
                    if end > mem.len() {
                        return self.fail_divergence(format!(
                            "host call #{idx} (`{symbol}`) replay 16B write [{off}, {end}) exceeds memory len {}",
                            mem.len()
                        ));
                    }
                    mem[*off..end].copy_from_slice(bytes);
                }
            }
            (RecordedMemoryState::RegisterOnly { pre_len }, Some(mem)) => {
                if mem.len() != *pre_len {
                    return self.fail_divergence(format!(
                        "host call #{idx} (`{symbol}`) linear memory length mismatch: primary={pre_len}, secondary={}",
                        mem.len()
                    ));
                }
            }
            (primary_state, secondary_mem) => {
                let primary_has_mem = !matches!(primary_state, RecordedMemoryState::Absent);
                return self.fail_divergence(format!(
                    "host call #{idx} (`{symbol}`) memory presence mismatch: primary={primary_has_mem}, secondary={}",
                    secondary_mem.is_some()
                ));
            }
        }

        self.exit_code = expected.exit_code_after;
        expected.result.clone()
    }

    fn exit_code(&self) -> Option<i32> {
        self.exit_code
    }
}

#[allow(clippy::too_many_arguments)]
fn replay_and_verify<S: WasmEngine>(
    primary_id: &str,
    primary_outcome: &ExecutionOutcome,
    receiver: Name,
    host_registry: Option<&HostFunctionRegistry>,
    recorded_calls: &[RecordedHostCall],
    initial_deadline_trap: Option<TrapKind>,
    secondary: &S,
    secondary_mod: &S::Module,
    invocation: &ApplyInvocation,
) -> Result<(), EngineError> {
    let _lockstep_guard = LockstepScopeGuard::enter();
    let primary_timed_out = matches!(
        primary_outcome,
        ExecutionOutcome::Trapped(TrapKind::DeadlineExceeded)
    );
    let primary_timed_out_before_entry =
        matches!(initial_deadline_trap, Some(TrapKind::DeadlineExceeded));
    let primary_timed_out_in_host_call = recorded_calls
        .last()
        .is_some_and(|call| matches!(call.result, Err(TrapKind::DeadlineExceeded)));
    let proxy_injected_deadline = primary_timed_out_before_entry || primary_timed_out_in_host_call;
    let stop_secondary_after_recorded_calls = primary_timed_out && !proxy_injected_deadline;

    // When primary finished deterministically, grant secondary replay extra wall-clock headroom
    // so ordinary jitter near the CPU budget does not trigger false timeouts. When primary timed
    // out, keep the caller's deadline as-is so pure-WASM loops do not wait longer on replay.
    let secondary_invocation = if primary_timed_out {
        *invocation
    } else {
        ApplyInvocation {
            deadline_us: invocation
                .deadline_us
                .saturating_mul(SECONDARY_REPLAY_DEADLINE_MULTIPLIER),
            ..*invocation
        }
    };

    let mut replay = ReplayHostProxy::new(
        receiver,
        host_registry,
        recorded_calls,
        initial_deadline_trap,
        stop_secondary_after_recorded_calls,
    );
    let secondary_outcome = secondary.execute(secondary_mod, &secondary_invocation, &mut replay)?;

    // A divergence inside the shared host-call prefix is always a real engine divergence,
    // regardless of whether either engine subsequently hit a wall-clock deadline.
    if let Some(detail) = replay.first_divergence {
        return Err(EngineError::LockstepDivergence {
            primary: primary_id.to_owned(),
            secondary: secondary.engine_id().to_owned(),
            detail,
        });
    }

    if primary_timed_out {
        if matches!(
            secondary_outcome,
            ExecutionOutcome::Trapped(TrapKind::DeadlineExceeded)
        ) {
            return Ok(());
        }
        if replay.cursor < recorded_calls.len() {
            return Err(EngineError::LockstepDivergence {
                primary: primary_id.to_owned(),
                secondary: secondary.engine_id().to_owned(),
                detail: format!(
                    "secondary terminated deterministically before matching primary host call prefix: primary made {} call(s) before DeadlineExceeded, secondary made {} call(s) (secondary_outcome={secondary_outcome:?})",
                    recorded_calls.len(),
                    replay.cursor
                ),
            });
        }
        if proxy_injected_deadline || replay.stopped_at_prefix_end {
            return Err(EngineError::LockstepDivergence {
                primary: primary_id.to_owned(),
                secondary: secondary.engine_id().to_owned(),
                detail: format!(
                    "secondary ignored host-injected DeadlineExceeded trap: primary={primary_outcome:?}, secondary={secondary_outcome:?}"
                ),
            });
        }
        // Primary timed out inside WASM after all `recorded_calls.len()` host calls succeeded,
        // while the faster secondary finished that remaining WASM work (`Completed`, `Exited`,
        // or a WASM trap) without making another host call. The entire shared prefix matched and
        // nothing beyond it can be compared.
        return Ok(());
    }

    if matches!(
        secondary_outcome,
        ExecutionOutcome::Trapped(TrapKind::DeadlineExceeded)
    ) && !proxy_injected_deadline
    {
        return Err(EngineError::LockstepSecondaryTimeout {
            primary: primary_id.to_owned(),
            secondary: secondary.engine_id().to_owned(),
            detail: format!(
                "secondary hit deadline after matching {}/{} recorded host call(s) (primary_outcome={primary_outcome:?}, secondary_deadline_us={})",
                replay.cursor,
                recorded_calls.len(),
                secondary_invocation.deadline_us,
            ),
            primary_outcome: primary_outcome.clone(),
        });
    }

    if replay.cursor != recorded_calls.len() {
        return Err(EngineError::LockstepDivergence {
            primary: primary_id.to_owned(),
            secondary: secondary.engine_id().to_owned(),
            detail: format!(
                "host call count mismatch: primary made {} call(s), secondary made {} call(s) (primary_outcome={primary_outcome:?}, secondary_outcome={secondary_outcome:?})",
                recorded_calls.len(),
                replay.cursor
            ),
        });
    }

    if &secondary_outcome != primary_outcome {
        return Err(EngineError::LockstepDivergence {
            primary: primary_id.to_owned(),
            secondary: secondary.engine_id().to_owned(),
            detail: format!(
                "execution outcome mismatch: primary={primary_outcome:?}, secondary={secondary_outcome:?}"
            ),
        });
    }

    Ok(())
}

/// Runs `primary` live against `host` while recording the complete host-call & memory trace,
/// then replays `secondary` against that recorded trace and asserts bit-exact agreement on
/// host calls, arguments, pre-call linear memory SHA-256, and terminal [`ExecutionOutcome`].
pub fn verify_lockstep_pair<P: WasmEngine, S: WasmEngine>(
    primary: &P,
    primary_mod: &P::Module,
    secondary: &S,
    secondary_mod: &S::Module,
    invocation: &ApplyInvocation,
    host: &mut dyn HostContext,
) -> Result<ExecutionOutcome, EngineError> {
    let _lockstep_guard = LockstepScopeGuard::enter();
    let initial_deadline_trap = host.check_deadline().err();
    let receiver = host.receiver();
    let mut recorder = RecordingHostProxy::new(host);
    recorder.initial_deadline_trap = initial_deadline_trap.clone();

    let primary_outcome = primary.execute(primary_mod, invocation, &mut recorder)?;
    let recorded_calls = recorder.calls;
    let host_registry = host.host_registry();

    replay_and_verify(
        primary.engine_id(),
        &primary_outcome,
        receiver,
        host_registry,
        &recorded_calls,
        initial_deadline_trap,
        secondary,
        secondary_mod,
        invocation,
    )?;

    Ok(primary_outcome)
}

/// Prepared module handle held by [`LockstepPair`].
#[derive(Clone, Debug)]
pub struct LockstepPairPreparedModule<PM, SM> {
    primary: PM,
    secondary: SM,
}

impl<PM, SM> LockstepPairPreparedModule<PM, SM> {
    /// Returns the primary engine's prepared module.
    #[must_use]
    pub const fn primary(&self) -> &PM {
        &self.primary
    }

    /// Returns the secondary engine's prepared module.
    #[must_use]
    pub const fn secondary(&self) -> &SM {
        &self.secondary
    }
}

impl<PM: PreparedModule, SM: PreparedModule> PreparedModule for LockstepPairPreparedModule<PM, SM> {
    fn code_hash(&self) -> Checksum256 {
        self.primary.code_hash()
    }

    fn profile_id(&self) -> ProfileId {
        self.primary.profile_id()
    }

    fn engine_id(&self) -> &'static str {
        LOCKSTEP_ENGINE_ID
    }

    fn may_shrink_memory(&self) -> bool {
        self.primary.may_shrink_memory() || self.secondary.may_shrink_memory()
    }
}

/// Generic lockstep [`WasmEngine`] pairing any two [`WasmEngine`] implementations.
///
/// Useful both for production verification and for adversarial divergence-detection tests
/// pairing a real engine against a mock divergent engine.
#[derive(Clone, Debug)]
pub struct LockstepPair<P: WasmEngine, S: WasmEngine> {
    primary: P,
    secondary: S,
}

impl<P: WasmEngine, S: WasmEngine> LockstepPair<P, S> {
    /// Constructs a new [`LockstepPair`] with `primary` driving real host mutations and
    /// `secondary` replaying the recorded host trace for bit-exact equivalence verification.
    #[must_use]
    pub fn new(primary: P, secondary: S) -> Self {
        Self { primary, secondary }
    }

    /// Returns a reference to the primary engine.
    #[must_use]
    pub const fn primary(&self) -> &P {
        &self.primary
    }

    /// Returns a reference to the secondary engine.
    #[must_use]
    pub const fn secondary(&self) -> &S {
        &self.secondary
    }
}

impl<P: WasmEngine, S: WasmEngine> WasmEngine for LockstepPair<P, S> {
    type Module = LockstepPairPreparedModule<P::Module, S::Module>;

    fn engine_id(&self) -> &'static str {
        LOCKSTEP_ENGINE_ID
    }

    fn kind(&self) -> EngineKind {
        self.secondary.kind()
    }

    fn memory_shrink_strategy(&self) -> MemoryShrinkStrategy {
        self.secondary.memory_shrink_strategy()
    }

    fn prepare(&self, module: &RewrittenModule) -> Result<Self::Module, EngineError> {
        let primary = self.primary.prepare(module)?;
        let secondary = self.secondary.prepare(module)?;
        Ok(LockstepPairPreparedModule { primary, secondary })
    }

    fn execute(
        &self,
        module: &Self::Module,
        invocation: &ApplyInvocation,
        host: &mut dyn HostContext,
    ) -> Result<ExecutionOutcome, EngineError> {
        verify_lockstep_pair(
            &self.primary,
            &module.primary,
            &self.secondary,
            &module.secondary,
            invocation,
            host,
        )
    }
}

/// Prepared module handle held by [`LockstepEngine`].
#[derive(Clone, Debug)]
pub struct LockstepPreparedModule {
    wasmi: WasmiPreparedModule,
    winch: WasmtimePreparedModule,
    cranelift: Option<WasmtimePreparedModule>,
}

impl LockstepPreparedModule {
    /// Returns the prepared `wasmi` interpreter module.
    #[must_use]
    pub const fn wasmi(&self) -> &WasmiPreparedModule {
        &self.wasmi
    }

    /// Returns the prepared Wasmtime Winch baseline module.
    #[must_use]
    pub const fn winch(&self) -> &WasmtimePreparedModule {
        &self.winch
    }

    /// Returns the prepared out-of-process Cranelift module, if triple-lockstep is enabled.
    #[must_use]
    pub const fn cranelift(&self) -> Option<&WasmtimePreparedModule> {
        self.cranelift.as_ref()
    }
}

impl PreparedModule for LockstepPreparedModule {
    fn code_hash(&self) -> Checksum256 {
        self.wasmi.code_hash()
    }

    fn profile_id(&self) -> ProfileId {
        self.wasmi.profile_id()
    }

    fn engine_id(&self) -> &'static str {
        LOCKSTEP_ENGINE_ID
    }

    fn may_shrink_memory(&self) -> bool {
        self.wasmi.may_shrink_memory() || self.winch.may_shrink_memory()
    }
}

/// Lockstep differential execution engine running `WasmiEngine` alongside
/// `WasmtimeEngine(Winch)` (and optionally `WasmtimeEngine(Cranelift)`) on every invocation.
///
/// Any divergence in host call trace, arguments, pre-call linear memory bytes, exit code,
/// or trap kind returns [`EngineError::LockstepDivergence`].
#[derive(Clone, Debug)]
pub struct LockstepEngine {
    wasmi: WasmiEngine,
    winch: WasmtimeEngine,
    cranelift: Option<WasmtimeEngine>,
}

impl LockstepEngine {
    /// Creates a standard dual-tier lockstep engine (`WasmiEngine` + `WasmtimeEngine(Winch)`)
    /// sized dynamically for `wasm_cfg`.
    pub fn new_wasmi_winch(wasm_cfg: &WasmConfig) -> Result<Self, EngineError> {
        let wasmi_cfg = WasmiEngineConfig {
            max_stack_frames: wasm_cfg
                .max_call_depth
                .saturating_add(WasmiEngineConfig::SOFTFLOAT_FRAME_HEADROOM),
            ..WasmiEngineConfig::default()
        };
        let wasmi = WasmiEngine::new(wasmi_cfg, wasm_cfg)?;
        let winch = WasmtimeEngine::new(WasmtimeEngineConfig::winch_for(wasm_cfg), wasm_cfg)?;
        Ok(Self {
            wasmi,
            winch,
            cranelift: None,
        })
    }

    /// Creates a dual-tier lockstep engine from caller-configured `wasmi` and `wasmtime` engines.
    #[must_use]
    pub fn new(wasmi: WasmiEngine, wasmtime: WasmtimeEngine) -> Self {
        Self {
            wasmi,
            winch: wasmtime,
            cranelift: None,
        }
    }

    /// Creates a triple-tier lockstep engine verifying `wasmi == Winch == OOP Cranelift`
    /// on every invocation against a single live host execution.
    #[must_use]
    pub fn with_cranelift(
        wasmi: WasmiEngine,
        winch: WasmtimeEngine,
        cranelift: WasmtimeEngine,
    ) -> Self {
        Self {
            wasmi,
            winch,
            cranelift: Some(cranelift),
        }
    }

    /// Returns a reference to the `wasmi` reference interpreter.
    #[must_use]
    pub const fn wasmi(&self) -> &WasmiEngine {
        &self.wasmi
    }

    /// Returns a reference to the Wasmtime Winch baseline engine.
    #[must_use]
    pub const fn winch(&self) -> &WasmtimeEngine {
        &self.winch
    }

    /// Returns a reference to the optional OOP Cranelift engine.
    #[must_use]
    pub const fn cranelift(&self) -> Option<&WasmtimeEngine> {
        self.cranelift.as_ref()
    }

    /// Executes `primary_mod` on `wasmi` and `secondary_mod` on `winch`, returning
    /// [`EngineError::LockstepDivergence`] on any observable discrepancy.
    pub fn compare_executions(
        &self,
        primary_mod: &WasmiPreparedModule,
        secondary_mod: &WasmtimePreparedModule,
        invocation: &ApplyInvocation,
        host: &mut dyn HostContext,
    ) -> Result<ExecutionOutcome, EngineError> {
        verify_lockstep_pair(
            &self.wasmi,
            primary_mod,
            &self.winch,
            secondary_mod,
            invocation,
            host,
        )
    }
}

impl WasmEngine for LockstepEngine {
    type Module = LockstepPreparedModule;

    fn engine_id(&self) -> &'static str {
        LOCKSTEP_ENGINE_ID
    }

    fn kind(&self) -> EngineKind {
        EngineKind::BaselineCompiler
    }

    fn memory_shrink_strategy(&self) -> MemoryShrinkStrategy {
        self.winch.memory_shrink_strategy()
    }

    fn prepare(&self, module: &RewrittenModule) -> Result<Self::Module, EngineError> {
        let wasmi = self.wasmi.prepare(module)?;
        let winch = self.winch.prepare(module)?;
        let cranelift = match &self.cranelift {
            Some(c) => Some(c.prepare(module)?),
            None => None,
        };
        Ok(LockstepPreparedModule {
            wasmi,
            winch,
            cranelift,
        })
    }

    fn execute(
        &self,
        module: &Self::Module,
        invocation: &ApplyInvocation,
        host: &mut dyn HostContext,
    ) -> Result<ExecutionOutcome, EngineError> {
        let _lockstep_guard = LockstepScopeGuard::enter();
        let initial_deadline_trap = host.check_deadline().err();
        let receiver = host.receiver();
        let mut recorder = RecordingHostProxy::new(host);
        recorder.initial_deadline_trap = initial_deadline_trap.clone();

        let primary_outcome = self
            .wasmi
            .execute(&module.wasmi, invocation, &mut recorder)?;
        let recorded_calls = recorder.calls;
        let host_registry = host.host_registry();

        let mut secondary_timeout: Option<EngineError> = None;

        match replay_and_verify(
            self.wasmi.engine_id(),
            &primary_outcome,
            receiver,
            host_registry,
            &recorded_calls,
            initial_deadline_trap.clone(),
            &self.winch,
            &module.winch,
            invocation,
        ) {
            Ok(()) => {}
            Err(err @ EngineError::LockstepSecondaryTimeout { .. }) => {
                secondary_timeout = Some(err);
            }
            Err(err) => return Err(err),
        }

        if let (Some(cl_engine), Some(cl_mod)) = (&self.cranelift, &module.cranelift) {
            match replay_and_verify(
                self.wasmi.engine_id(),
                &primary_outcome,
                receiver,
                host_registry,
                &recorded_calls,
                initial_deadline_trap,
                cl_engine,
                cl_mod,
                invocation,
            ) {
                Ok(()) => {}
                Err(err @ EngineError::LockstepSecondaryTimeout { .. }) => {
                    if secondary_timeout.is_none() {
                        secondary_timeout = Some(err);
                    }
                }
                Err(err) => return Err(err),
            }
        }

        if let Some(err) = secondary_timeout {
            return Err(err);
        }

        Ok(primary_outcome)
    }
}
