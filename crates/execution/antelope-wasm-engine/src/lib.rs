//! Engine-agnostic frozen traits and runtime types for Antelope WebAssembly execution.
//!
//! Concrete execution tiers (`antelope-wasm-wasmi`, `antelope-wasm-wasmtime`, or
//! future backends) implement [`WasmEngine`] and [`PreparedModule`] against the
//! rewritten, float-free modules emitted by `antelope-wasm-frontend`.

pub mod intrinsics;

pub use antelope_primitives::{Checksum256, Name};
use antelope_wasm_frontend::{ProfileId, RewrittenModule};
pub use intrinsics::{
    ALL_BUILTIN_EXTENSION_IDS, ALL_INTRINSIC_IDS, BUILTIN_EXTENSION_ID_COUNT,
    BUILTIN_HOST_FUNCTION_COUNT, BuiltinExtensionId, HostActivation, HostActivationPolicy,
    HostFunctionEntry, HostFunctionId, HostFunctionOwnership, HostFunctionRegistry,
    HostRegistryError, INTRINSIC_ID_COUNT, IntrinsicId, ModuleHostFunctionSpec,
    SPRING_INTRINSIC_ID_COUNT, UNKNOWN_INTRINSIC_ID, lookup_builtin_host_function_id,
    lookup_intrinsic_id,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Execution tier classification of a [`WasmEngine`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum EngineKind {
    /// Reference interpreter (correctness tier / safe mode / fallback).
    Interpreter,
    /// Single-pass baseline compiler (default production execution tier).
    BaselineCompiler,
    /// Out-of-process background optimizing compiler (best-effort acceleration tier).
    OptimizingCompiler,
}

/// Strategy used by an engine to handle Antelope's signed-negative `memory.grow`
/// linear memory shrinking rule (`unittests/wasm_tests.cpp:2250`).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum MemoryShrinkStrategy {
    /// Enforce Antelope's signed-negative `memory.grow` shrinking semantics directly inside
    /// compiled tiers (`Winch` / `Cranelift` / `Tiered`) via clean-room bytecode rewriting
    /// (`mem_bytes_global` logical bounds checks + `eosio_injection._eosio_memory_grow` zero-fill),
    /// with zero `unsafe` code and zero `mprotect` syscalls.
    SoftwareBoundsGuard,
    /// Supply a custom linear memory implementation to the compiled engine that
    /// removes read/write page protections (`mprotect`) on shrunk pages and zeros
    /// them upon subsequent re-growth.
    CustomMprotectMemory,
    /// Route contracts containing `memory.grow` (or attempting a negative grow)
    /// to the reference interpreter tier.
    InterpreterFallback,
}

/// Consensus-relevant WebAssembly execution traps mapped uniformly across all engines.
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum TrapKind {
    /// Executed an `unreachable` instruction.
    Unreachable,
    /// Exceeded dynamic `wasm_config.max_call_depth` (WASM frames + `env.*` host calls).
    CallDepthExceeded { limit: u32 },
    /// Exceeded wall-clock transaction execution deadline (epoch or fuel-slice timeout).
    DeadlineExceeded,
    /// Out-of-bounds linear memory access or host-pointer validation violation.
    MemoryOutOfBounds { offset: u64, len: u64 },
    /// Load or store targeting a linear memory page previously released via negative `memory.grow`.
    ShrunkPageAccess { page: u32 },
    /// Internal engine signal emitted when a module compiled with native hardware guard pages
    /// (zero per-load/store software bounds checks) attempts a positive-length signed-negative
    /// `memory.grow(delta < 0)` shrink, instructing the caller to roll back the action savepoint
    /// and re-execute via full software bounds checking.
    NegativeMemoryGrowFallback,
    /// Integer division or remainder by zero.
    IntegerDivisionByZero,
    /// Signed integer division overflow (`MIN / -1`).
    IntegerOverflow,
    /// Float-to-integer truncation overflow or NaN input.
    InvalidFloatToIntConversion,
    /// Indirect call (`call_indirect`) signature mismatch.
    IndirectCallTypeMismatch,
    /// Indirect call targeting an uninitialized or out-of-bounds table slot.
    UndefinedTableElement,
    /// Host function aborted execution (`eosio_assert`, `abort`, invalid precondition, etc.).
    HostAbort { message: String },
    /// Any other engine trap normalized for diagnostic logging.
    Other { detail: String },
}

/// Terminal outcome of invoking a contract's `apply(receiver, code, action)` entry point.
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum ExecutionOutcome {
    /// Normal return from `apply`.
    Completed,
    /// Early successful termination via `env.eosio_exit(code)`.
    Exited { code: i32 },
    /// Deterministic or deadline-driven trap during contract execution.
    Trapped(TrapKind),
}

/// Per-action dynamic execution parameters supplied to [`WasmEngine::execute`].
///
/// `max_pages` and `max_call_depth` are read from live chain state on every `apply()`
/// and must never be cached inside compiled artifacts.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub struct ApplyInvocation {
    /// Contract account currently executing (`receiver`).
    pub receiver: Name,
    /// Account that owns the dispatched action (`code`).
    pub code: Name,
    /// Action name (`action`).
    pub action: Name,
    /// Active consensus `wasm_config.max_pages` limit for this `apply()`.
    pub max_pages: u32,
    /// Active consensus `wasm_config.max_call_depth` limit for this `apply()`.
    pub max_call_depth: u32,
    /// Wall-clock transaction execution budget in microseconds.
    pub deadline_us: u64,
}

/// Errors returned by engine preparation or runtime infrastructure (distinct from
/// deterministic contract [`TrapKind`] outcomes).
#[derive(Debug, Clone, Eq, PartialEq, Error)]
pub enum EngineError {
    /// Engine configuration violated a required safety or consensus invariant.
    #[error("invalid engine configuration: {reason}")]
    InvalidConfig { reason: String },
    /// Engine failed to compile or prepare a rewritten module.
    #[error("module preparation failed: {reason}")]
    CompilationFailed { reason: String },
    /// The module was not prepared before the limit given to
    /// [`WasmEngine::prepare_until`]. Nothing is wrong with the module, and a later call
    /// may succeed.
    #[error("module preparation did not finish before the caller's limit")]
    PrepareLimitExceeded,
    /// The engine could not start preparing the module for a caller with a limit, see
    /// [`WasmEngine::prepare_until`]: the work it would have to wait for is not running and
    /// cannot be started now. Nothing is wrong with the module, and a later call may
    /// succeed.
    #[error("module preparation could not be started: the engine's compiler is busy")]
    PrepareBusy,
    /// Engine could not allocate runtime resources or instance state.
    #[error("module instantiation failed: {reason}")]
    InstantiationFailed { reason: String },
    /// Engine backend is a Phase 0 scaffold whose execution hook is not yet wired.
    #[error("engine `{engine}` execution is not yet implemented in this Phase 0 scaffold")]
    NotYetImplemented { engine: &'static str },
    /// Lockstep multi-engine verification detected a consensus-relevant divergence.
    #[error("lockstep divergence between `{primary}` and `{secondary}`: {detail}")]
    LockstepDivergence {
        /// Identifier of the primary reference engine.
        primary: String,
        /// Identifier of the secondary engine under verification.
        secondary: String,
        /// Exact description of the mismatched outcome, host call, arguments, or memory state.
        detail: String,
    },
    /// Lockstep verification could not complete because the secondary engine hit its wall-clock
    /// deadline while replaying a primary execution that finished deterministically without any
    /// divergence on the verified host-call prefix.
    ///
    /// Unlike [`Self::LockstepDivergence`], this is not proof of a semantic disagreement between
    /// engines: wall-clock time is non-consensus. Block validation should accept
    /// `primary_outcome` unverified (with a warning and counter), while speculative admission and
    /// block production should treat it as a transient refusal rather than a permanent failure.
    #[error("lockstep secondary engine `{secondary}` timed out verifying `{primary}`: {detail}")]
    LockstepSecondaryTimeout {
        /// Identifier of the primary reference engine.
        primary: String,
        /// Identifier of the secondary engine that hit its deadline during replay.
        secondary: String,
        /// Diagnostic description of replay progress when the secondary timed out.
        detail: String,
        /// Deterministic outcome produced by the primary engine before secondary replay timed out.
        primary_outcome: ExecutionOutcome,
    },
}

/// Host callback bridge invoked by an executing [`WasmEngine`].
pub trait HostContext {
    /// Returns the account currently receiving the action.
    fn receiver(&self) -> Name;

    /// Returns the active [`HostFunctionRegistry`] governing numeric host-function IDs
    /// for this host context, or `None` for minimal synthetic test doubles that dispatch
    /// purely by symbol name.
    fn host_registry(&self) -> Option<&HostFunctionRegistry>;

    /// Checks whether the transaction wall-clock deadline has been exceeded.
    fn check_deadline(&self) -> Result<(), TrapKind>;

    /// Dispatches a contract call to an `env.*` host intrinsic.
    ///
    /// Note: per Antelope consensus (Q7), invoking an `env.*` host function counts
    /// as one frame against `max_call_depth`.
    fn call_host(
        &mut self,
        symbol: &str,
        args: &[u64],
        linear_memory: &mut [u8],
    ) -> Result<Option<u64>, TrapKind>;

    /// Dispatches a contract call to an `env.*` host intrinsic while preserving whether
    /// the WASM module declared a linear memory section (`None` = no memory section at all,
    /// where even `(0, 0)` traps in `eos-vm`; `Some(&mut [])` = 0-page declared memory).
    fn call_host_with_memory(
        &mut self,
        symbol: &str,
        args: &[u64],
        linear_memory: Option<&mut [u8]>,
    ) -> Result<Option<u64>, TrapKind> {
        match linear_memory {
            Some(mem) => self.call_host(symbol, args, mem),
            None => self.call_host(symbol, args, &mut []),
        }
    }

    /// Dispatches a link-time-resolved `env.*` host intrinsic by compact numeric ID
    /// ([`IntrinsicId::as_u16`]), avoiding per-call symbol hashing and `&str` matching.
    ///
    /// Pass [`UNKNOWN_INTRINSIC_ID`] (`u16::MAX`) when `symbol` is not in the known
    /// intrinsic table; implementations fall back to `symbol` for error reporting or
    /// dynamic resolution.
    #[inline]
    fn call_host_id(
        &mut self,
        _intrinsic_id: u16,
        symbol: &str,
        args: &[u64],
        linear_memory: Option<&mut [u8]>,
    ) -> Result<Option<u64>, TrapKind> {
        self.call_host_with_memory(symbol, args, linear_memory)
    }

    /// Returns `Some(code)` if the contract terminated cleanly via `env.eosio_exit(code)`.
    fn exit_code(&self) -> Option<i32> {
        None
    }

    /// Pauses the enclosing transaction's billing timer and extends its execution deadline by
    /// `duration` (for example, when an engine lazily compiles a fallback runtime during
    /// [`WasmEngine::execute`]).
    ///
    /// Implementations that track a transaction deadline return `Some(remaining_deadline_us)`
    /// with the updated remaining engine deadline in microseconds so the engine can refresh
    /// [`ApplyInvocation::deadline_us`] before continuing execution. The default no-op returns
    /// `None`.
    fn pause_billing_for(&mut self, _duration: std::time::Duration) -> Option<u64> {
        None
    }
}

/// Engine-prepared (parsed or compiled) contract module ready for repeated execution.
pub trait PreparedModule: Send + Sync {
    /// SHA-256 digest of the original contract WASM bytecode.
    fn code_hash(&self) -> Checksum256;

    /// Execution profile under which this module was prepared.
    fn profile_id(&self) -> ProfileId;

    /// Stable engine identifier used to partition on-disk AOT code caches.
    fn engine_id(&self) -> &'static str;

    /// Whether this module may invoke signed-negative `memory.grow`.
    fn may_shrink_memory(&self) -> bool;
}

/// Frozen engine-agnostic WebAssembly runtime interface.
pub trait WasmEngine: Send + Sync {
    /// Prepared/compiled module representation owned by this engine.
    type Module: PreparedModule;

    /// Stable engine name and version identifier (included in AOT cache keys).
    fn engine_id(&self) -> &'static str;

    /// Execution tier classification of this engine.
    fn kind(&self) -> EngineKind;

    /// Strategy this engine uses for Antelope's negative `memory.grow` shrinking semantics.
    fn memory_shrink_strategy(&self) -> MemoryShrinkStrategy;

    /// Compiles or prepares an already-validated and rewritten module.
    fn prepare(&self, module: &RewrittenModule) -> Result<Self::Module, EngineError>;

    /// [`Self::prepare`] for a caller that cannot wait past `wait_until`.
    ///
    /// An engine that compiles on the calling thread cannot be interrupted and ignores the
    /// limit, which is the default. An engine that waits for a compile running elsewhere
    /// stops waiting at the limit and returns [`EngineError::PrepareLimitExceeded`]; the
    /// compile goes on and a later call picks up its result. Such an engine starts no
    /// compile for a caller whose limit has already passed, and returns
    /// [`EngineError::PrepareBusy`] without waiting when it cannot start one. The module an
    /// engine returns must not depend on the limit, only whether it returns one.
    fn prepare_until(
        &self,
        module: &RewrittenModule,
        wait_until: Option<std::time::Instant>,
    ) -> Result<Self::Module, EngineError> {
        let _ = wait_until;
        self.prepare(module)
    }

    /// Executes `apply(receiver, code, action)` against `host` using dynamic limits
    /// supplied in `invocation`.
    fn execute(
        &self,
        module: &Self::Module,
        invocation: &ApplyInvocation,
        host: &mut dyn HostContext,
    ) -> Result<ExecutionOutcome, EngineError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trap_kind_and_outcome_roundtrip_json() {
        let outcomes = [
            ExecutionOutcome::Completed,
            ExecutionOutcome::Exited { code: 0 },
            ExecutionOutcome::Trapped(TrapKind::CallDepthExceeded { limit: 251 }),
            ExecutionOutcome::Trapped(TrapKind::DeadlineExceeded),
            ExecutionOutcome::Trapped(TrapKind::MemoryOutOfBounds {
                offset: 65_536,
                len: 1,
            }),
            ExecutionOutcome::Trapped(TrapKind::ShrunkPageAccess { page: 2 }),
        ];

        for outcome in outcomes {
            assert_eq!(outcome.clone(), outcome);
        }
    }

    #[test]
    fn memory_shrink_strategies_are_distinct() {
        assert_ne!(
            MemoryShrinkStrategy::CustomMprotectMemory,
            MemoryShrinkStrategy::InterpreterFallback
        );
    }

    #[test]
    fn host_context_call_host_id_default_delegates_with_memory_option() {
        struct DummyHost {
            last_symbol: String,
            last_had_memory: bool,
        }

        impl HostContext for DummyHost {
            fn receiver(&self) -> Name {
                Name::EMPTY
            }

            fn host_registry(&self) -> Option<&HostFunctionRegistry> {
                None
            }

            fn check_deadline(&self) -> Result<(), TrapKind> {
                Ok(())
            }

            fn call_host(
                &mut self,
                symbol: &str,
                _args: &[u64],
                _linear_memory: &mut [u8],
            ) -> Result<Option<u64>, TrapKind> {
                self.last_symbol = symbol.to_owned();
                Ok(Some(7))
            }

            fn call_host_with_memory(
                &mut self,
                symbol: &str,
                args: &[u64],
                linear_memory: Option<&mut [u8]>,
            ) -> Result<Option<u64>, TrapKind> {
                self.last_had_memory = linear_memory.is_some();
                match linear_memory {
                    Some(mem) => self.call_host(symbol, args, mem),
                    None => self.call_host(symbol, args, &mut []),
                }
            }
        }

        let mut host = DummyHost {
            last_symbol: String::new(),
            last_had_memory: false,
        };
        let mut mem = [0u8; 16];
        let res = host
            .call_host_id(
                IntrinsicId::DbGetI64.as_u16(),
                "db_get_i64",
                &[],
                Some(&mut mem),
            )
            .unwrap();
        assert_eq!(res, Some(7));
        assert_eq!(host.last_symbol, "db_get_i64");
        assert!(host.last_had_memory);

        let res_none = host
            .call_host_id(UNKNOWN_INTRINSIC_ID, "custom_fn", &[], None)
            .unwrap();
        assert_eq!(res_none, Some(7));
        assert_eq!(host.last_symbol, "custom_fn");
        assert!(!host.last_had_memory);
    }
}
