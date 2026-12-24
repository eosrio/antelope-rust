//! Concrete [`HostRuntime`] dispatching contract `env.*` host intrinsics against
//! any [`HostBackend`] with verbatim Spring (`e6a99f68b`) guard-page pointer validation,
//! precondition enforcement, and explicit [`HostError::UnimplementedIntrinsic`] reporting.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use antelope_primitives::{Checksum256, FcDecode, FcReader, Name, Transaction};
use antelope_softfloat::{F32Bits, F64Bits, F128Bits, f128_to_f64};
use antelope_wasm_engine::{HostContext, TrapKind};

use crate::backend::{
    DISABLE_DEFERRED_TRXS_STAGE_1_DIGEST, DbSecondaryKey, DbSecondaryKind, HostBackend, HostError,
};
use crate::builtins::{
    check_no_aliasing, dispatch_ed25519_verify, dispatch_p256_verify,
    dispatch_schnorr_bip340_verify, try_dispatch_compiler_builtin_id, try_dispatch_crypto_id,
};
use crate::memory::{GuardPageSemantics, LinearMemoryView};
use crate::registry::{
    ActivationGate, BuiltinExtensionId, FLAG_CF_ALLOWED, FLAG_CF_ONLY, FLAG_PRIVILEGED,
    HostActivation, HostFunctionId, HostFunctionOwnership, HostFunctionRegistry, HostRegistryError,
    INTRINSIC_FLAGS, INTRINSIC_ID_COUNT, IntrinsicId, ModuleHostFunctionSpec, UNKNOWN_INTRINSIC_ID,
    lookup_builtin_host_function_id,
};

/// Maximum message length extracted by `eosio_assert` / `eosio_assert_message` (`cf_system.cpp:5`).
const MAX_ASSERT_MESSAGE: usize = 1024;

/// Execution context passed to profile-module custom host functions registered in a
/// [`HostDispatchTable`].
pub struct CustomHostCallContext<'a> {
    /// Contract account currently executing (`receiver`).
    pub receiver: Name,
    /// Raw WebAssembly arguments passed by the contract (zero-extended `i32`/`f32`, raw `i64`/`f64`).
    pub args: &'a [u64],
    /// Mutable contract linear memory slice (`&mut []` if no linear memory is declared).
    pub mem: &'a mut [u8],
    /// Guard-page view of linear memory for [`GuardPageSemantics`] span validation.
    pub view: LinearMemoryView,
    /// `true` when executing inside a context-free action.
    pub is_context_free: bool,
    /// `true` when executing inside a read-only transaction.
    pub is_read_only: bool,
    /// `true` when `receiver` is a privileged account.
    pub is_privileged_receiver: bool,
    deadline_check: &'a (dyn Fn() -> Result<(), HostError> + 'a),
}

impl CustomHostCallContext<'_> {
    /// Checks the active transaction wall-clock deadline so profile-module host functions
    /// performing caller-supplied loops can checkpoint cleanly.
    #[inline]
    pub fn check_deadline(&self) -> Result<(), HostError> {
        (self.deadline_check)()
    }
}

/// Type-erased deterministic handler for a profile-module `env.*` host function.
pub type CustomHostHandler =
    Arc<dyn Fn(&mut CustomHostCallContext<'_>) -> Result<Option<u64>, HostError> + Send + Sync>;

struct CustomHostSlot {
    name: Box<str>,
    activation: HostActivation,
    flags: u8,
    handler: CustomHostHandler,
}

enum DispatchSlot {
    BuiltinExtension(BuiltinExtensionId),
    Custom(CustomHostSlot),
}

/// Immutable, thread-safe numeric-ID dispatch table binding a validated
/// [`HostFunctionRegistry`] to O(1) slots for all non-core host functions (`id >= 200`).
///
/// Core intrinsics (`0..200`) are always owned by [`HostRuntime::dispatch_id`] and cannot
/// be overridden or shadowed.
pub struct HostDispatchTable {
    registry: Arc<HostFunctionRegistry>,
    slots: Box<[DispatchSlot]>,
}

impl fmt::Debug for HostDispatchTable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostDispatchTable")
            .field("entry_count", &self.registry.len())
            .field("fingerprint", &self.registry.fingerprint())
            .finish()
    }
}

impl HostDispatchTable {
    /// Returns a shared reference to the validated [`HostFunctionRegistry`].
    #[inline]
    pub fn registry(&self) -> &HostFunctionRegistry {
        &self.registry
    }

    /// Returns a cloned `Arc` handle to the validated [`HostFunctionRegistry`].
    #[inline]
    pub fn registry_arc(&self) -> Arc<HostFunctionRegistry> {
        Arc::clone(&self.registry)
    }

    /// Returns the deterministic SHA-256 fingerprint of this dispatch table's registry.
    #[inline]
    pub fn fingerprint(&self) -> Checksum256 {
        self.registry.fingerprint()
    }

    /// Looks up the numeric [`HostFunctionId`] for an `"env"` import name in this table.
    #[inline]
    pub fn lookup_id(&self, name: &str) -> Option<HostFunctionId> {
        self.registry.lookup_id(name)
    }
}

/// Fail-closed builder for constructing a [`HostDispatchTable`] with profile-module host
/// functions alongside the immutable core and built-in extension tables.
#[derive(Default)]
pub struct HostDispatchTableBuilder {
    specs: Vec<ModuleHostFunctionSpec>,
    handlers: Vec<(String, CustomHostHandler)>,
}

impl HostDispatchTableBuilder {
    /// Creates an empty [`HostDispatchTableBuilder`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a profile-module host function specification and its handler.
    pub fn register<F>(mut self, spec: ModuleHostFunctionSpec, handler: F) -> Self
    where
        F: Fn(&mut CustomHostCallContext<'_>) -> Result<Option<u64>, HostError>
            + Send
            + Sync
            + 'static,
    {
        let name = spec.name.clone();
        self.specs.push(spec);
        self.handlers.push((name, Arc::new(handler)));
        self
    }

    /// Validates all specifications against core ownership rules, assigns deterministic
    /// sorted numeric IDs (`200..N`), computes the SHA-256 registry fingerprint, and builds
    /// the O(1) numeric-ID dispatch table.
    pub fn build(self) -> Result<HostDispatchTable, HostRegistryError> {
        let registry = Arc::new(HostFunctionRegistry::with_module_functions(&self.specs)?);
        let mut handler_map: BTreeMap<String, CustomHostHandler> =
            self.handlers.into_iter().collect();

        let non_core = &registry.entries()[INTRINSIC_ID_COUNT..];
        let mut slots = Vec::with_capacity(non_core.len());
        for entry in non_core {
            match entry.ownership {
                HostFunctionOwnership::BuiltinExtension => {
                    assert!(
                        entry.context_free_allowed
                            && !entry.context_free_only
                            && !entry.privileged_only,
                        "built-in extension `{}` must be context_free_allowed && !context_free_only && !privileged_only",
                        entry.name
                    );
                    let ext_id = entry
                        .builtin_extension
                        .expect("built-in extension entry carries BuiltinExtensionId");
                    slots.push(DispatchSlot::BuiltinExtension(ext_id));
                }
                HostFunctionOwnership::ProfileModule => {
                    let handler = handler_map
                        .remove(&entry.name)
                        .expect("validated module host function has a registered handler");
                    let mut flags = 0u8;
                    if entry.context_free_allowed {
                        flags |= FLAG_CF_ALLOWED;
                    }
                    if entry.context_free_only {
                        flags |= FLAG_CF_ONLY;
                    }
                    if entry.privileged_only {
                        flags |= FLAG_PRIVILEGED;
                    }
                    slots.push(DispatchSlot::Custom(CustomHostSlot {
                        name: entry.name.clone().into_boxed_str(),
                        activation: entry.activation,
                        flags,
                        handler,
                    }));
                }
                HostFunctionOwnership::Core => {
                    unreachable!("core entries occupy 0..INTRINSIC_ID_COUNT");
                }
            }
        }

        Ok(HostDispatchTable {
            registry,
            slots: slots.into_boxed_slice(),
        })
    }
}

/// Production `env.*` host dispatcher implementing [`HostContext`] over any [`HostBackend`].
pub struct HostRuntime<B: HostBackend> {
    backend: B,
    exit_code: Option<i32>,
    modern_crypto_v1_override: Option<bool>,
    dispatch_table: Option<Arc<HostDispatchTable>>,
    /// Cheap calls made so far, see [`CHEAP_CALLS_PER_DEADLINE_CHECK`].
    cheap_calls: u8,
}

/// Cheap calls share one deadline check: contracts make them by the hundred, and the engine
/// already interrupts the contract's own code at the deadline.
const CHEAP_CALLS_PER_DEADLINE_CHECK: u8 = 16;

/// Table reads, action data, time, assertions and authorization checks.
///
/// Listed by name on purpose: a call that writes state or notifies an account does more work and
/// checks the deadline every time, and so does any host function added later.
#[inline(always)]
const fn is_cheap_call(id: IntrinsicId) -> bool {
    use IntrinsicId as I;
    matches!(
        id,
        I::DbGetI64
            | I::DbNextI64
            | I::DbPreviousI64
            | I::DbFindI64
            | I::DbLowerboundI64
            | I::DbUpperboundI64
            | I::DbEndI64
            | I::DbIdx64FindPrimary
            | I::DbIdx64FindSecondary
            | I::DbIdx64Lowerbound
            | I::DbIdx64Upperbound
            | I::DbIdx64End
            | I::DbIdx64Next
            | I::DbIdx64Previous
            | I::DbIdx128FindPrimary
            | I::DbIdx128FindSecondary
            | I::DbIdx128Lowerbound
            | I::DbIdx128Upperbound
            | I::DbIdx128End
            | I::DbIdx128Next
            | I::DbIdx128Previous
            | I::DbIdx256FindPrimary
            | I::DbIdx256FindSecondary
            | I::DbIdx256Lowerbound
            | I::DbIdx256Upperbound
            | I::DbIdx256End
            | I::DbIdx256Next
            | I::DbIdx256Previous
            | I::DbIdxDoubleFindPrimary
            | I::DbIdxDoubleFindSecondary
            | I::DbIdxDoubleLowerbound
            | I::DbIdxDoubleUpperbound
            | I::DbIdxDoubleEnd
            | I::DbIdxDoubleNext
            | I::DbIdxDoublePrevious
            | I::DbIdxLongDoubleFindPrimary
            | I::DbIdxLongDoubleFindSecondary
            | I::DbIdxLongDoubleLowerbound
            | I::DbIdxLongDoubleUpperbound
            | I::DbIdxLongDoubleEnd
            | I::DbIdxLongDoubleNext
            | I::DbIdxLongDoublePrevious
            | I::ReadActionData
            | I::ActionDataSize
            | I::CurrentReceiver
            | I::CurrentTime
            | I::PublicationTime
            | I::EosioAssert
            | I::EosioAssertMessage
            | I::EosioAssertCode
            | I::RequireAuth
            | I::RequireAuth2
            | I::HasAuth
            | I::IsAccount
    )
}

impl<B: HostBackend> HostRuntime<B> {
    /// Wraps `backend` in a fresh [`HostRuntime`] for one `apply()` invocation using the
    /// built-in [`HostFunctionRegistry::builtin`] table (zero heap allocation).
    pub const fn new(backend: B) -> Self {
        Self {
            backend,
            exit_code: None,
            modern_crypto_v1_override: None,
            dispatch_table: None,
            cheap_calls: 0,
        }
    }

    /// Attaches a custom [`HostDispatchTable`] (e.g., for a non-Spring profile such as
    /// `test_v0`) for numeric-ID dispatch of profile-module host functions.
    pub fn with_dispatch_table(mut self, table: Arc<HostDispatchTable>) -> Self {
        self.dispatch_table = Some(table);
        self
    }

    /// Installs or replaces the custom [`HostDispatchTable`] on this runtime instance.
    pub fn set_dispatch_table(&mut self, table: Option<Arc<HostDispatchTable>>) {
        self.dispatch_table = table;
    }

    /// Returns the active [`HostFunctionRegistry`] governing numeric IDs for this runtime.
    #[inline]
    pub fn host_registry(&self) -> &HostFunctionRegistry {
        match &self.dispatch_table {
            Some(tbl) => tbl.registry(),
            None => HostFunctionRegistry::builtin(),
        }
    }

    /// Explicitly enables or disables [`crate::ActivationGate::ModernCryptoV1`]
    /// (`ed25519_verify`, `schnorr_bip340_verify`, `p256_verify`) for this runtime instance.
    pub const fn with_modern_crypto_v1(mut self, enabled: bool) -> Self {
        self.modern_crypto_v1_override = Some(enabled);
        self
    }

    /// Updates the [`crate::ActivationGate::ModernCryptoV1`] activation override on this runtime.
    pub fn set_modern_crypto_v1(&mut self, enabled: bool) {
        self.modern_crypto_v1_override = Some(enabled);
    }

    /// Returns `true` iff [`crate::ActivationGate::ModernCryptoV1`] is active for this runtime.
    #[inline]
    pub fn is_modern_crypto_v1_active(&self) -> bool {
        self.modern_crypto_v1_override
            .unwrap_or_else(|| self.backend.is_modern_crypto_v1_active())
    }

    /// Returns a shared reference to the underlying [`HostBackend`].
    pub const fn backend(&self) -> &B {
        &self.backend
    }

    /// Returns a mutable reference to the underlying [`HostBackend`].
    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    /// Consumes the runtime and returns the underlying [`HostBackend`].
    pub fn into_backend(self) -> B {
        self.backend
    }

    /// Dispatches a single `env.*` host call by symbol name, resolving through the unified
    /// registry in O(1) and dispatching by numeric ID.
    #[inline]
    pub fn dispatch(
        &mut self,
        symbol: &str,
        args: &[u64],
        linear_memory: Option<&mut [u8]>,
    ) -> Result<Option<u64>, HostError> {
        let host_id = match &self.dispatch_table {
            None => lookup_builtin_host_function_id(symbol),
            Some(tbl) => tbl.lookup_id(symbol),
        };
        match host_id {
            Some(id) => self.dispatch_host_id(id.as_u16(), symbol, args, linear_memory),
            None => unknown_intrinsic_err(symbol),
        }
    }

    /// Dispatches any link-time-resolved `env.*` host call by its unified numeric registry ID
    /// (`0..200` core intrinsics, `200..N` built-in extensions and profile-module host
    /// functions) with zero per-call string lookup.
    #[inline]
    pub fn dispatch_host_id(
        &mut self,
        host_id: u16,
        fallback_symbol: &str,
        args: &[u64],
        linear_memory: Option<&mut [u8]>,
    ) -> Result<Option<u64>, HostError> {
        if let Some(core_id) = IntrinsicId::from_u16(host_id) {
            return self.dispatch_id(core_id, args, linear_memory);
        }
        if self.dispatch_table.is_none() {
            if let Some(ext_id) = BuiltinExtensionId::from_builtin_host_id(host_id) {
                return self.dispatch_builtin_extension(ext_id, args, linear_memory);
            }
            return unknown_intrinsic_err(fallback_symbol);
        }
        self.dispatch_table_non_core_id(host_id, fallback_symbol, args, linear_memory)
    }

    #[inline(never)]
    fn dispatch_table_non_core_id(
        &mut self,
        host_id: u16,
        fallback_symbol: &str,
        args: &[u64],
        linear_memory: Option<&mut [u8]>,
    ) -> Result<Option<u64>, HostError> {
        let Some(tbl) = self.dispatch_table.as_ref() else {
            return unknown_intrinsic_err(fallback_symbol);
        };
        let slot_idx = (host_id as usize).wrapping_sub(INTRINSIC_ID_COUNT);
        let Some(slot) = tbl.slots.get(slot_idx) else {
            return unknown_intrinsic_err(fallback_symbol);
        };
        match slot {
            DispatchSlot::BuiltinExtension(ext_id) => {
                let ext_id = *ext_id;
                self.dispatch_builtin_extension(ext_id, args, linear_memory)
            }
            DispatchSlot::Custom(_) => {
                // Clone the `Arc<HostDispatchTable>` handle briefly so `self.backend` can
                // be borrowed without aliasing `self.dispatch_table`.
                let tbl_arc = Arc::clone(tbl);
                let DispatchSlot::Custom(custom) = &tbl_arc.slots[slot_idx] else {
                    unreachable!();
                };
                self.dispatch_custom_slot(custom, args, linear_memory)
            }
        }
    }

    #[inline(never)]
    fn dispatch_custom_slot(
        &mut self,
        slot: &CustomHostSlot,
        args: &[u64],
        linear_memory: Option<&mut [u8]>,
    ) -> Result<Option<u64>, HostError> {
        // Precondition 1: check wall-clock transaction deadline.
        self.backend
            .check_deadline()
            .map_err(|_| HostError::DeadlineExceeded)?;

        // Precondition 2: enforce protocol-feature activation gate (registered != callable).
        if let HostActivation::ProtocolFeature(digest) = slot.activation
            && !self.backend.is_feature_activated(&digest)
        {
            return Err(HostError::ProtocolFeatureInactive {
                digest,
                name: slot.name.to_string(),
            });
        }

        // Precondition 3: context-free and privileged checks.
        if self.backend.is_context_free() && (slot.flags & FLAG_CF_ALLOWED) == 0 {
            return Err(HostError::ContextFreeViolation {
                name: Cow::Owned(slot.name.to_string()),
            });
        }
        if (slot.flags & FLAG_CF_ONLY) != 0 && !self.backend.is_context_free() {
            return Err(HostError::ContextFreeViolation {
                name: Cow::Owned(slot.name.to_string()),
            });
        }
        if (slot.flags & FLAG_PRIVILEGED) != 0 && !self.backend.is_privileged_receiver() {
            return Err(HostError::PrivilegedRequired {
                receiver: self.backend.receiver(),
                name: Cow::Owned(slot.name.to_string()),
            });
        }

        let mut empty = [];
        let (view, mem): (LinearMemoryView, &mut [u8]) = match linear_memory {
            Some(slice) => (
                LinearMemoryView::with_bytes(u32::try_from(slice.len()).unwrap_or(u32::MAX)),
                slice,
            ),
            None => (LinearMemoryView::no_memory(), &mut empty),
        };

        let receiver = self.backend.receiver();
        let is_context_free = self.backend.is_context_free();
        let is_read_only = self.backend.is_read_only();
        let is_privileged_receiver = self.backend.is_privileged_receiver();
        let deadline_check = || {
            self.backend
                .check_deadline()
                .map_err(|_| HostError::DeadlineExceeded)
        };
        let mut ctx = CustomHostCallContext {
            receiver,
            args,
            mem,
            view,
            is_context_free,
            is_read_only,
            is_privileged_receiver,
            deadline_check: &deadline_check,
        };
        (slot.handler)(&mut ctx)
    }

    #[inline(never)]
    fn dispatch_builtin_extension(
        &mut self,
        ext_id: BuiltinExtensionId,
        args: &[u64],
        linear_memory: Option<&mut [u8]>,
    ) -> Result<Option<u64>, HostError> {
        // Precondition 1: check wall-clock transaction deadline.
        self.backend
            .check_deadline()
            .map_err(|_| HostError::DeadlineExceeded)?;

        let mut empty = [];
        let (view, mem): (LinearMemoryView, &mut [u8]) = match linear_memory {
            Some(slice) => (
                LinearMemoryView::with_bytes(u32::try_from(slice.len()).unwrap_or(u32::MAX)),
                slice,
            ),
            None => (LinearMemoryView::no_memory(), &mut empty),
        };

        // Precondition 2 + direct numeric-ID dispatch (zero per-call string lookup).
        match ext_id {
            BuiltinExtensionId::Ed25519Verify => {
                let active = self
                    .modern_crypto_v1_override
                    .unwrap_or_else(|| self.backend.is_ed25519_verify_active());
                if !active {
                    return Err(HostError::FeatureGateInactive {
                        gate: ActivationGate::ModernCryptoV1,
                        name: ext_id.name(),
                    });
                }
                dispatch_ed25519_verify(args, mem, view, &self.backend)
            }
            BuiltinExtensionId::SchnorrBip340Verify => {
                if !self.is_modern_crypto_v1_active() {
                    return Err(HostError::FeatureGateInactive {
                        gate: ActivationGate::ModernCryptoV1,
                        name: ext_id.name(),
                    });
                }
                dispatch_schnorr_bip340_verify(args, mem, view, &self.backend)
            }
            BuiltinExtensionId::P256Verify => {
                let active = self
                    .modern_crypto_v1_override
                    .unwrap_or_else(|| self.backend.is_p256_verify_active());
                if !active {
                    return Err(HostError::FeatureGateInactive {
                        gate: ActivationGate::ModernCryptoV1,
                        name: ext_id.name(),
                    });
                }
                dispatch_p256_verify(args, mem, view, &self.backend)
            }
            BuiltinExtensionId::VerifyRsaSha256Sig => {
                if !self.backend.is_rsa_sha256_verify_active() {
                    return Err(HostError::FeatureGateInactive {
                        gate: ActivationGate::RsaSha256Verify,
                        name: ext_id.name(),
                    });
                }
                crate::rsa_sha256::dispatch(args, mem, view, &mut self.backend).map(Some)
            }
            BuiltinExtensionId::Bip340Verify
            | BuiltinExtensionId::Ed25519PointAdd
            | BuiltinExtensionId::Ed25519ScalarMultBase
            | BuiltinExtensionId::Ed25519VerifyBatch
            | BuiltinExtensionId::Ed25519WeightedSum
            | BuiltinExtensionId::Secp256k1PointAdd
            | BuiltinExtensionId::Secp256k1WeightedSum => {
                if !self.backend.is_modern_crypto_v2_active(ext_id.name()) {
                    return Err(HostError::FeatureGateInactive {
                        gate: ActivationGate::ModernCryptoV2,
                        name: ext_id.name(),
                    });
                }
                crate::modern_crypto_v2::dispatch_id(ext_id, args, mem, view, &|| {
                    self.backend
                        .check_deadline()
                        .map_err(|_| HostError::DeadlineExceeded)
                })
                .map(Some)
            }
        }
    }

    /// Dispatches a single link-time-resolved `env.*` host call by compact [`IntrinsicId`],
    /// skipping symbol hashing and `&str` matching via a dense jump table.
    #[inline]
    pub fn dispatch_id(
        &mut self,
        id: IntrinsicId,
        args: &[u64],
        linear_memory: Option<&mut [u8]>,
    ) -> Result<Option<u64>, HostError> {
        // Precondition 1: check wall-clock transaction deadline
        let check_deadline = if is_cheap_call(id) {
            let due = self
                .cheap_calls
                .is_multiple_of(CHEAP_CALLS_PER_DEADLINE_CHECK);
            self.cheap_calls = self.cheap_calls.wrapping_add(1);
            due
        } else {
            true
        };
        if check_deadline {
            self.backend
                .check_deadline()
                .map_err(|_| HostError::DeadlineExceeded)?;
        }

        let flags = INTRINSIC_FLAGS[id.as_usize()];

        // Precondition 2: context-free action restrictions
        if self.backend.is_context_free() && (flags & FLAG_CF_ALLOWED) == 0 {
            return Err(HostError::ContextFreeViolation {
                name: Cow::Borrowed(id.name()),
            });
        }
        if (flags & FLAG_CF_ONLY) != 0 && !self.backend.is_context_free() {
            return Err(HostError::ContextFreeViolation {
                name: Cow::Borrowed(id.name()),
            });
        }

        // Precondition 3: privileged account restriction (`privileged_check`)
        if (flags & FLAG_PRIVILEGED) != 0 && !self.backend.is_privileged_receiver() {
            return Err(HostError::PrivilegedRequired {
                receiver: self.backend.receiver(),
                name: Cow::Borrowed(id.name()),
            });
        }

        let mut empty = [];
        let (view, mem): (LinearMemoryView, &mut [u8]) = match linear_memory {
            Some(slice) => (
                LinearMemoryView::with_bytes(u32::try_from(slice.len()).unwrap_or(u32::MAX)),
                slice,
            ),
            None => (LinearMemoryView::no_memory(), &mut empty),
        };

        match id {
            // =================================================================
            // 1. Hot Database Primary i64 API (10/10 — `database.cpp:8-37`)
            // =================================================================
            IntrinsicId::DbStoreI64 => {
                if self.backend.is_read_only() {
                    return Err(HostError::ReadOnlyViolation { op: "db_store_i64" });
                }
                let scope = Name::from_raw(args[0]);
                let table = Name::from_raw(args[1]);
                let payer = Name::from_raw(args[2]);
                let key_id = args[3];
                let buf_r =
                    GuardPageSemantics::validate_span(view, args[4] as u32, args[5] as u32, 1)?;
                if payer == Name::EMPTY {
                    return Err(err_db_empty_payer());
                }
                let itr = self
                    .backend
                    .db_store_i64(scope, table, payer, key_id, &mem[buf_r])?;
                Ok(Some(u64::from(itr as u32)))
            }
            IntrinsicId::DbUpdateI64 => {
                if self.backend.is_read_only() {
                    return Err(HostError::ReadOnlyViolation {
                        op: "db_update_i64",
                    });
                }
                let itr = args[0] as i32;
                let payer = Name::from_raw(args[1]);
                let buf_r =
                    GuardPageSemantics::validate_span(view, args[2] as u32, args[3] as u32, 1)?;
                self.backend.db_update_i64(itr, payer, &mem[buf_r])?;
                Ok(None)
            }
            IntrinsicId::DbRemoveI64 => {
                if self.backend.is_read_only() {
                    return Err(HostError::ReadOnlyViolation {
                        op: "db_remove_i64",
                    });
                }
                self.backend.db_remove_i64(args[0] as i32)?;
                Ok(None)
            }
            IntrinsicId::DbGetI64 => {
                let itr = args[0] as i32;
                let buf_r =
                    GuardPageSemantics::validate_span(view, args[1] as u32, args[2] as u32, 1)?;
                let n = self.backend.db_get_i64_into(itr, &mut mem[buf_r])?;
                Ok(Some(u64::from(n as u32)))
            }
            IntrinsicId::DbNextI64 => {
                let itr = args[0] as i32;
                let pk_r = GuardPageSemantics::validate_legacy_ptr(view, args[1] as u32, 8)?;
                let (next_itr, pk) = self.backend.db_next_i64(itr)?;
                if let Some(primary) = pk {
                    mem[pk_r].copy_from_slice(&primary.to_le_bytes());
                }
                Ok(Some(u64::from(next_itr as u32)))
            }
            IntrinsicId::DbPreviousI64 => {
                let itr = args[0] as i32;
                let pk_r = GuardPageSemantics::validate_legacy_ptr(view, args[1] as u32, 8)?;
                let (prev_itr, pk) = self.backend.db_previous_i64(itr)?;
                if let Some(primary) = pk {
                    mem[pk_r].copy_from_slice(&primary.to_le_bytes());
                }
                Ok(Some(u64::from(prev_itr as u32)))
            }
            IntrinsicId::DbFindI64 => {
                let itr = self.backend.db_find_i64(
                    Name::from_raw(args[0]),
                    Name::from_raw(args[1]),
                    Name::from_raw(args[2]),
                    args[3],
                )?;
                Ok(Some(u64::from(itr as u32)))
            }
            IntrinsicId::DbLowerboundI64 => {
                let itr = self.backend.db_lowerbound_i64(
                    Name::from_raw(args[0]),
                    Name::from_raw(args[1]),
                    Name::from_raw(args[2]),
                    args[3],
                )?;
                Ok(Some(u64::from(itr as u32)))
            }
            IntrinsicId::DbUpperboundI64 => {
                let itr = self.backend.db_upperbound_i64(
                    Name::from_raw(args[0]),
                    Name::from_raw(args[1]),
                    Name::from_raw(args[2]),
                    args[3],
                )?;
                Ok(Some(u64::from(itr as u32)))
            }
            IntrinsicId::DbEndI64 => {
                let itr = self.backend.db_end_i64(
                    Name::from_raw(args[0]),
                    Name::from_raw(args[1]),
                    Name::from_raw(args[2]),
                )?;
                Ok(Some(u64::from(itr as u32)))
            }

            // =================================================================
            // 2. Database Secondary Indexes (50/50 — `database.cpp:42-263`)
            // =================================================================
            IntrinsicId::DbIdx64Store
            | IntrinsicId::DbIdx64Remove
            | IntrinsicId::DbIdx64Update
            | IntrinsicId::DbIdx64FindPrimary
            | IntrinsicId::DbIdx64FindSecondary
            | IntrinsicId::DbIdx64Lowerbound
            | IntrinsicId::DbIdx64Upperbound
            | IntrinsicId::DbIdx64End
            | IntrinsicId::DbIdx64Next
            | IntrinsicId::DbIdx64Previous
            | IntrinsicId::DbIdx128Store
            | IntrinsicId::DbIdx128Remove
            | IntrinsicId::DbIdx128Update
            | IntrinsicId::DbIdx128FindPrimary
            | IntrinsicId::DbIdx128FindSecondary
            | IntrinsicId::DbIdx128Lowerbound
            | IntrinsicId::DbIdx128Upperbound
            | IntrinsicId::DbIdx128End
            | IntrinsicId::DbIdx128Next
            | IntrinsicId::DbIdx128Previous
            | IntrinsicId::DbIdx256Store
            | IntrinsicId::DbIdx256Remove
            | IntrinsicId::DbIdx256Update
            | IntrinsicId::DbIdx256FindPrimary
            | IntrinsicId::DbIdx256FindSecondary
            | IntrinsicId::DbIdx256Lowerbound
            | IntrinsicId::DbIdx256Upperbound
            | IntrinsicId::DbIdx256End
            | IntrinsicId::DbIdx256Next
            | IntrinsicId::DbIdx256Previous
            | IntrinsicId::DbIdxDoubleStore
            | IntrinsicId::DbIdxDoubleRemove
            | IntrinsicId::DbIdxDoubleUpdate
            | IntrinsicId::DbIdxDoubleFindPrimary
            | IntrinsicId::DbIdxDoubleFindSecondary
            | IntrinsicId::DbIdxDoubleLowerbound
            | IntrinsicId::DbIdxDoubleUpperbound
            | IntrinsicId::DbIdxDoubleEnd
            | IntrinsicId::DbIdxDoubleNext
            | IntrinsicId::DbIdxDoublePrevious
            | IntrinsicId::DbIdxLongDoubleStore
            | IntrinsicId::DbIdxLongDoubleRemove
            | IntrinsicId::DbIdxLongDoubleUpdate
            | IntrinsicId::DbIdxLongDoubleFindPrimary
            | IntrinsicId::DbIdxLongDoubleFindSecondary
            | IntrinsicId::DbIdxLongDoubleLowerbound
            | IntrinsicId::DbIdxLongDoubleUpperbound
            | IntrinsicId::DbIdxLongDoubleEnd
            | IntrinsicId::DbIdxLongDoubleNext
            | IntrinsicId::DbIdxLongDoublePrevious => {
                let (kind, op) = decode_secondary_db(id);
                self.dispatch_secondary_db(kind, op, args, mem, view)
            }

            // =================================================================
            // 3. Hot Action / Context / System API
            // =================================================================
            IntrinsicId::ReadActionData => {
                let dst_r =
                    GuardPageSemantics::validate_span(view, args[0] as u32, args[1] as u32, 1)?;
                let data = self.backend.action_data();
                let copy_size = dst_r.len().min(data.len());
                if copy_size == 0 {
                    return Ok(Some(u64::from(data.len() as u32)));
                }
                mem[dst_r.start..dst_r.start + copy_size].copy_from_slice(&data[..copy_size]);
                Ok(Some(u64::from(copy_size as u32)))
            }
            IntrinsicId::ActionDataSize => {
                Ok(Some(u64::from(self.backend.action_data().len() as u32)))
            }
            IntrinsicId::CurrentReceiver => Ok(Some(self.backend.receiver().as_u64())),
            IntrinsicId::SetActionReturnValue => {
                let src_r =
                    GuardPageSemantics::validate_span(view, args[0] as u32, args[1] as u32, 1)?;
                self.backend.set_action_return_value(&mem[src_r])?;
                Ok(None)
            }
            IntrinsicId::CurrentTime => Ok(Some(self.backend.current_time_us())),
            IntrinsicId::PublicationTime => Ok(Some(self.backend.publication_time_us())),
            IntrinsicId::GetBlockNum => Ok(Some(u64::from(self.backend.block_num()))),
            IntrinsicId::GetSender => Ok(Some(self.backend.sender().as_u64())),
            IntrinsicId::IsFeatureActivated => {
                let dig_r = GuardPageSemantics::validate_legacy_ptr(view, args[0] as u32, 32)?;
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&mem[dig_r]);
                Ok(Some(u64::from(
                    self.backend.is_feature_activated(&Checksum256(arr)),
                )))
            }

            // =================================================================
            // 4. Hot Authorization API
            // =================================================================
            IntrinsicId::RequireAuth => {
                self.backend.require_auth(Name::from_raw(args[0]))?;
                Ok(None)
            }
            IntrinsicId::RequireAuth2 => {
                self.backend
                    .require_auth2(Name::from_raw(args[0]), Name::from_raw(args[1]))?;
                Ok(None)
            }
            IntrinsicId::HasAuth => Ok(Some(u64::from(
                self.backend.has_auth(Name::from_raw(args[0])),
            ))),
            IntrinsicId::RequireRecipient => {
                self.backend.require_recipient(Name::from_raw(args[0]))?;
                Ok(None)
            }
            IntrinsicId::IsAccount => Ok(Some(u64::from(
                self.backend.is_account(Name::from_raw(args[0])),
            ))),

            // =================================================================
            // 5. Hot Inline Action API
            // =================================================================
            IntrinsicId::SendInline => {
                let act_r =
                    GuardPageSemantics::validate_span(view, args[0] as u32, args[1] as u32, 1)?;
                self.backend.send_inline(&mem[act_r])?;
                Ok(None)
            }
            IntrinsicId::SendContextFreeInline => {
                let act_r =
                    GuardPageSemantics::validate_span(view, args[0] as u32, args[1] as u32, 1)?;
                self.backend.send_context_free_inline(&mem[act_r])?;
                Ok(None)
            }

            // =================================================================
            // 6. Hot Context-Free System API (`cf_system.cpp`)
            // =================================================================
            IntrinsicId::Abort => Err(HostError::AbortCalled),
            IntrinsicId::EosioAssert => {
                let cond = (args[0] as u32) != 0;
                // Argument marshaling validates the C-string BEFORE checking `cond` (`common.hpp:106`).
                let cstr = GuardPageSemantics::validate_cstr(
                    mem,
                    view.has_memory_section,
                    args[1] as u32,
                )?;
                if !cond {
                    return err_assertion_failed(cstr);
                }
                Ok(None)
            }
            IntrinsicId::EosioAssertMessage => {
                let cond = (args[0] as u32) != 0;
                let msg_r =
                    GuardPageSemantics::validate_span(view, args[1] as u32, args[2] as u32, 1)?;
                if !cond {
                    return err_assertion_failed(&mem[msg_r]);
                }
                Ok(None)
            }
            IntrinsicId::EosioAssertCode => {
                let cond = (args[0] as u32) != 0;
                if !cond {
                    return Err(HostError::AssertionCode { code: args[1] });
                }
                Ok(None)
            }
            IntrinsicId::EosioExit => {
                let code = args[0] as i32;
                self.exit_code = Some(code);
                err_eosio_exit(code)
            }

            // =================================================================
            // 7. Hot Memory API (4/4 — `memory.cpp` + `common.hpp`)
            // =================================================================
            IntrinsicId::Memcpy => {
                let dst = args[0] as u32;
                let src = args[1] as u32;
                let len = args[2] as u32;
                let (dst_r, src_r) = GuardPageSemantics::validate_memcpy(view, dst, src, len)?;
                if !src_r.is_empty() {
                    mem.copy_within(src_r, dst_r.start);
                }
                Ok(Some(u64::from(dst)))
            }
            IntrinsicId::Memmove => {
                let dst = args[0] as u32;
                let src = args[1] as u32;
                let len = args[2] as u32;
                let (dst_r, src_r) = GuardPageSemantics::validate_memmove(view, dst, src, len)?;
                if !src_r.is_empty() {
                    mem.copy_within(src_r, dst_r.start);
                }
                Ok(Some(u64::from(dst)))
            }
            IntrinsicId::Memcmp => {
                let lhs = args[0] as u32;
                let rhs = args[1] as u32;
                let len = args[2] as u32;
                let (lhs_r, rhs_r) = GuardPageSemantics::validate_memcmp(view, lhs, rhs, len)?;
                let cmp: i32 = match mem[lhs_r].cmp(&mem[rhs_r]) {
                    core::cmp::Ordering::Less => -1,
                    core::cmp::Ordering::Equal => 0,
                    core::cmp::Ordering::Greater => 1,
                };
                Ok(Some(u64::from(cmp as u32)))
            }
            IntrinsicId::Memset => {
                let dst = args[0] as u32;
                let val = args[1] as u8;
                let len = args[2] as u32;
                let dst_r = GuardPageSemantics::validate_memset(view, dst, len)?;
                mem[dst_r].fill(val);
                Ok(Some(u64::from(dst)))
            }

            // =================================================================
            // 8. Compiler Builtins (43/43 — outlined to keep hot dispatch compact)
            // =================================================================
            IntrinsicId::Ashrti3
            | IntrinsicId::Lshlti3
            | IntrinsicId::Lshrti3
            | IntrinsicId::Ashlti3
            | IntrinsicId::Divti3
            | IntrinsicId::Udivti3
            | IntrinsicId::Modti3
            | IntrinsicId::Umodti3
            | IntrinsicId::Multi3
            | IntrinsicId::Addtf3
            | IntrinsicId::Subtf3
            | IntrinsicId::Multf3
            | IntrinsicId::Divtf3
            | IntrinsicId::Eqtf2
            | IntrinsicId::Netf2
            | IntrinsicId::Getf2
            | IntrinsicId::Gttf2
            | IntrinsicId::Lttf2
            | IntrinsicId::Letf2
            | IntrinsicId::Cmptf2
            | IntrinsicId::Unordtf2
            | IntrinsicId::Negtf2
            | IntrinsicId::Floatsitf
            | IntrinsicId::Floatunsitf
            | IntrinsicId::Floatditf
            | IntrinsicId::Floatunditf
            | IntrinsicId::Floattidf
            | IntrinsicId::Floatuntidf
            | IntrinsicId::Floatsidf
            | IntrinsicId::Extendsftf2
            | IntrinsicId::Extenddftf2
            | IntrinsicId::Fixtfti
            | IntrinsicId::Fixtfdi
            | IntrinsicId::Fixtfsi
            | IntrinsicId::Fixunstfti
            | IntrinsicId::Fixunstfdi
            | IntrinsicId::Fixunstfsi
            | IntrinsicId::Fixsfti
            | IntrinsicId::Fixdfti
            | IntrinsicId::Fixunssfti
            | IntrinsicId::Fixunsdfti
            | IntrinsicId::Trunctfdf2
            | IntrinsicId::Trunctfsf2 => try_dispatch_compiler_builtin_id(id, args, mem, view)?
                .ok_or_else(|| HostError::UnimplementedIntrinsic { name: id.name() }),

            // =================================================================
            // 9. Crypto, CryptoPrimitives, BLS12-381 & PQ (29/29 — outlined)
            // =================================================================
            IntrinsicId::AssertRecoverKey
            | IntrinsicId::RecoverKey
            | IntrinsicId::AssertSha256
            | IntrinsicId::AssertSha1
            | IntrinsicId::AssertSha512
            | IntrinsicId::AssertRipemd160
            | IntrinsicId::Sha1
            | IntrinsicId::Sha256
            | IntrinsicId::Sha512
            | IntrinsicId::Ripemd160
            | IntrinsicId::AltBn128Add
            | IntrinsicId::AltBn128Mul
            | IntrinsicId::AltBn128Pair
            | IntrinsicId::ModExp
            | IntrinsicId::Blake2F
            | IntrinsicId::Sha3
            | IntrinsicId::K1Recover
            | IntrinsicId::BlsG1Add
            | IntrinsicId::BlsG2Add
            | IntrinsicId::BlsG1WeightedSum
            | IntrinsicId::BlsG2WeightedSum
            | IntrinsicId::BlsPairing
            | IntrinsicId::BlsG1Map
            | IntrinsicId::BlsG2Map
            | IntrinsicId::BlsFpMod
            | IntrinsicId::BlsFpMul
            | IntrinsicId::BlsFpExp
            | IntrinsicId::MldsaVerify
            | IntrinsicId::LmsVerify
            | IntrinsicId::FndsaVerify => {
                try_dispatch_crypto_id(id, args, mem, view, &self.backend)?
                    .ok_or_else(|| HostError::UnimplementedIntrinsic { name: id.name() })
            }

            // =================================================================
            // 10. Console API (11/11 — outlined)
            // =================================================================
            IntrinsicId::Prints
            | IntrinsicId::PrintsL
            | IntrinsicId::Printi
            | IntrinsicId::Printui
            | IntrinsicId::Printi128
            | IntrinsicId::Printui128
            | IntrinsicId::Printsf
            | IntrinsicId::Printdf
            | IntrinsicId::Printqf
            | IntrinsicId::Printn
            | IntrinsicId::Printhex => self.dispatch_console_id(id, args, mem, view),

            // =================================================================
            // 11. Privileged, Producer, Permission, Deferred & CF-Tx (31/31 — outlined)
            // =================================================================
            IntrinsicId::IsFeatureActive
            | IntrinsicId::ActivateFeature
            | IntrinsicId::GetResourceLimits
            | IntrinsicId::SetResourceLimits
            | IntrinsicId::SetProposedProducers
            | IntrinsicId::GetBlockchainParametersPacked
            | IntrinsicId::SetBlockchainParametersPacked
            | IntrinsicId::IsPrivileged
            | IntrinsicId::SetPrivileged
            | IntrinsicId::GetActiveProducers
            | IntrinsicId::CheckTransactionAuthorization
            | IntrinsicId::CheckPermissionAuthorization
            | IntrinsicId::GetPermissionLastUsed
            | IntrinsicId::GetAccountCreationTime
            | IntrinsicId::ReadTransaction
            | IntrinsicId::TransactionSize
            | IntrinsicId::Expiration
            | IntrinsicId::TaposBlockPrefix
            | IntrinsicId::TaposBlockNum
            | IntrinsicId::GetAction
            | IntrinsicId::SendDeferred
            | IntrinsicId::CancelDeferred
            | IntrinsicId::GetContextFreeData
            | IntrinsicId::PreactivateFeature
            | IntrinsicId::SetProposedProducersEx
            | IntrinsicId::SetWasmParametersPacked
            | IntrinsicId::GetWasmParametersPacked
            | IntrinsicId::GetParametersPacked
            | IntrinsicId::SetParametersPacked
            | IntrinsicId::GetCodeHash
            | IntrinsicId::SetFinalizers => self.dispatch_cold_id(id, args, mem, view),
        }
    }

    #[inline(never)]
    fn dispatch_console_id(
        &mut self,
        id: IntrinsicId,
        args: &[u64],
        mem: &mut [u8],
        view: LinearMemoryView,
    ) -> Result<Option<u64>, HostError> {
        dispatch_console_id_impl(id, args, mem, view, &mut self.backend)
    }

    #[inline(never)]
    fn dispatch_cold_id(
        &mut self,
        id: IntrinsicId,
        args: &[u64],
        mem: &mut [u8],
        view: LinearMemoryView,
    ) -> Result<Option<u64>, HostError> {
        match id {
            IntrinsicId::GetCodeHash => {
                let account = Name::from_raw(args[0]);
                let _requested_ver = args[1] as u32;
                let out_r =
                    GuardPageSemantics::validate_span(view, args[2] as u32, args[3] as u32, 1)?;
                let info = self.backend.get_code_hash(account)?;
                // Exact fc::raw layout for struct_version = 0:
                // VarUint32(0) [1B] | code_sequence [8B LE] | code_hash [32B] | vm_type [1B] | vm_version [1B]
                let mut packed = [0u8; 43];
                packed[0] = 0;
                packed[1..9].copy_from_slice(&info.code_sequence.to_le_bytes());
                packed[9..41].copy_from_slice(&info.code_hash.0);
                packed[41] = info.vm_type;
                packed[42] = info.vm_version;
                if packed.len() <= out_r.len() {
                    mem[out_r.start..out_r.start + packed.len()].copy_from_slice(&packed);
                }
                Ok(Some(u64::from(packed.len() as u32)))
            }
            IntrinsicId::CheckTransactionAuthorization => {
                let trx_r =
                    GuardPageSemantics::validate_span(view, args[0] as u32, args[1] as u32, 1)?;
                let pub_r =
                    GuardPageSemantics::validate_span(view, args[2] as u32, args[3] as u32, 1)?;
                let perm_r =
                    GuardPageSemantics::validate_span(view, args[4] as u32, args[5] as u32, 1)?;
                let ok = self.backend.check_transaction_authorization(
                    &mem[trx_r],
                    &mem[pub_r],
                    &mem[perm_r],
                )?;
                Ok(Some(u64::from(ok)))
            }
            IntrinsicId::CheckPermissionAuthorization => {
                let account = Name::from_raw(args[0]);
                let perm = Name::from_raw(args[1]);
                let pub_r =
                    GuardPageSemantics::validate_span(view, args[2] as u32, args[3] as u32, 1)?;
                let perm_r =
                    GuardPageSemantics::validate_span(view, args[4] as u32, args[5] as u32, 1)?;
                let delay_us = args[6];
                if delay_us > i64::MAX as u64 {
                    return Err(HostError::Execution {
                        reason: "provided delay is too large".to_owned(),
                    });
                }
                let ok = self.backend.check_permission_authorization(
                    account,
                    perm,
                    &mem[pub_r],
                    &mem[perm_r],
                    delay_us,
                )?;
                Ok(Some(u64::from(ok)))
            }
            IntrinsicId::GetPermissionLastUsed => {
                let ts = self
                    .backend
                    .get_permission_last_used(Name::from_raw(args[0]), Name::from_raw(args[1]))?;
                Ok(Some(ts as u64))
            }
            IntrinsicId::GetAccountCreationTime => {
                let ts = self
                    .backend
                    .get_account_creation_time(Name::from_raw(args[0]))?;
                Ok(Some(ts as u64))
            }
            IntrinsicId::SendDeferred => {
                // Spring transaction.cpp:26-30 & apply_context.cpp:419-423:
                // 1) Validate legacy_ptr<uint128_t> sender_id & legacy_span<const char> data.
                // 2) Unpack Transaction via fc::raw BEFORE checking DISABLE_DEFERRED_TRXS_STAGE_1.
                // 3) If DISABLE_DEFERRED_TRXS_STAGE_1 is active, return cleanly as a no-op
                //    (even inside a read-only transaction, matching Spring exact order).
                let sid_r = GuardPageSemantics::validate_legacy_ptr(view, args[0] as u32, 16)?;
                let payer = Name::from_raw(args[1]);
                let data_r =
                    GuardPageSemantics::validate_span(view, args[2] as u32, args[3] as u32, 1)?;
                let replace_existing = (args[4] as u32) != 0;
                let sender_id = u128::from_le_bytes(mem[sid_r].try_into().expect("16 bytes"));
                validate_packed_transaction(&mem[data_r.clone()])?;
                if self
                    .backend
                    .is_feature_activated(&DISABLE_DEFERRED_TRXS_STAGE_1_DIGEST)
                {
                    return Ok(None);
                }
                if self.backend.is_read_only() {
                    return Err(HostError::ReadOnlyViolation {
                        op: "send_deferred",
                    });
                }
                self.backend
                    .send_deferred(sender_id, payer, &mem[data_r], replace_existing)?;
                Ok(None)
            }
            IntrinsicId::CancelDeferred => {
                // Spring transaction.cpp:32-34 & apply_context.cpp:625-629:
                // Validate legacy_ptr<uint128_t>, return 0 (false) as no-op when
                // DISABLE_DEFERRED_TRXS_STAGE_1 is activated.
                let sid_r = GuardPageSemantics::validate_legacy_ptr(view, args[0] as u32, 16)?;
                let sender_id = u128::from_le_bytes(mem[sid_r].try_into().expect("16 bytes"));
                if self
                    .backend
                    .is_feature_activated(&DISABLE_DEFERRED_TRXS_STAGE_1_DIGEST)
                {
                    return Ok(Some(0));
                }
                if self.backend.is_read_only() {
                    return Err(HostError::ReadOnlyViolation {
                        op: "cancel_deferred",
                    });
                }
                let cancelled = self.backend.cancel_deferred(sender_id)?;
                Ok(Some(u64::from(cancelled)))
            }
            IntrinsicId::ReadTransaction => {
                let dst_r =
                    GuardPageSemantics::validate_span(view, args[0] as u32, args[1] as u32, 1)?;
                let packed = self.backend.packed_transaction_bytes()?;
                if dst_r.is_empty() {
                    return Ok(Some(u64::from(packed.len() as u32)));
                }
                let copy_len = dst_r.len().min(packed.len());
                mem[dst_r.start..dst_r.start + copy_len].copy_from_slice(&packed[..copy_len]);
                Ok(Some(u64::from(copy_len as u32)))
            }
            IntrinsicId::TransactionSize => {
                let packed = self.backend.packed_transaction_bytes()?;
                Ok(Some(u64::from(packed.len() as u32)))
            }
            IntrinsicId::Expiration => {
                Ok(Some(u64::from(self.backend.transaction_expiration_sec()?)))
            }
            IntrinsicId::TaposBlockNum => Ok(Some(u64::from(self.backend.tapos_block_num()?))),
            IntrinsicId::TaposBlockPrefix => {
                Ok(Some(u64::from(self.backend.tapos_block_prefix()?)))
            }
            IntrinsicId::GetAction => {
                let action_type = args[0] as u32;
                let index = args[1] as u32;
                let dst_r =
                    GuardPageSemantics::validate_span(view, args[2] as u32, args[3] as u32, 1)?;
                // Spring `apply_context::get_action` only returns `-1` on out-of-range `index`
                // for valid `action_type` in `{0, 1}`; any other type reaches
                // `EOS_ASSERT(act_ptr, action_not_found_exception, "action is not found")`.
                if action_type > 1 {
                    return Err(HostError::Execution {
                        reason: format!("unknown action type {action_type}"),
                    });
                }
                match self.backend.get_action_bytes(action_type, index)? {
                    None => Ok(Some(u64::from((-1i32) as u32))),
                    Some(packed) => {
                        if packed.len() <= dst_r.len() {
                            mem[dst_r.start..dst_r.start + packed.len()].copy_from_slice(&packed);
                        }
                        Ok(Some(u64::from(packed.len() as u32)))
                    }
                }
            }
            IntrinsicId::GetContextFreeData => {
                let index = args[0] as u32;
                let dst_r =
                    GuardPageSemantics::validate_span(view, args[1] as u32, args[2] as u32, 1)?;
                match self.backend.get_context_free_data(index)? {
                    None => Ok(Some(u64::from((-1i32) as u32))),
                    Some(blob) => {
                        if dst_r.is_empty() {
                            return Ok(Some(u64::from(blob.len() as u32)));
                        }
                        let copy_len = dst_r.len().min(blob.len());
                        mem[dst_r.start..dst_r.start + copy_len].copy_from_slice(&blob[..copy_len]);
                        Ok(Some(u64::from(copy_len as u32)))
                    }
                }
            }
            IntrinsicId::IsFeatureActive => Ok(Some(0)),
            IntrinsicId::ActivateFeature => Err(HostError::Execution {
                reason: "Unsupported Hardfork Detected".to_owned(),
            }),
            IntrinsicId::PreactivateFeature => {
                if self.backend.is_read_only() {
                    return Err(HostError::ReadOnlyViolation {
                        op: "preactivate_feature",
                    });
                }
                let r = GuardPageSemantics::validate_legacy_ptr(view, args[0] as u32, 32)?;
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&mem[r]);
                self.backend.preactivate_feature(&Checksum256(arr))?;
                Ok(None)
            }
            IntrinsicId::IsPrivileged => Ok(Some(u64::from(
                self.backend.is_privileged(Name::from_raw(args[0]))?,
            ))),
            IntrinsicId::SetPrivileged => {
                if self.backend.is_read_only() {
                    return Err(HostError::ReadOnlyViolation {
                        op: "set_privileged",
                    });
                }
                self.backend
                    .set_privileged(Name::from_raw(args[0]), (args[1] as u32) != 0)?;
                Ok(None)
            }
            IntrinsicId::SetResourceLimits => {
                if self.backend.is_read_only() {
                    return Err(HostError::ReadOnlyViolation {
                        op: "set_resource_limits",
                    });
                }
                let ram = args[1] as i64;
                let net = args[2] as i64;
                let cpu = args[3] as i64;
                if ram < -1 || net < -1 || cpu < -1 {
                    return Err(HostError::Execution {
                        reason: "invalid value for resource limit expected [-1, INT64_MAX]"
                            .to_owned(),
                    });
                }
                self.backend
                    .set_resource_limits(Name::from_raw(args[0]), ram, net, cpu)?;
                Ok(None)
            }
            IntrinsicId::GetResourceLimits => {
                let ram_r = GuardPageSemantics::validate_legacy_ptr(view, args[1] as u32, 8)?;
                let net_r = GuardPageSemantics::validate_legacy_ptr(view, args[2] as u32, 8)?;
                let cpu_r = GuardPageSemantics::validate_legacy_ptr(view, args[3] as u32, 8)?;
                let (ram, net, cpu) = self.backend.get_resource_limits(Name::from_raw(args[0]))?;
                let ram_bytes = ram.to_le_bytes();
                let net_bytes = net.to_le_bytes();
                let cpu_bytes = cpu.to_le_bytes();
                // Spring `privileged.cpp:get_resource_limits` assigns `ram`, `net`, `cpu` in
                // order, then explicitly destroys misaligned `legacy_ptr<int64_t>` proxies in
                // `ram`, `net`, `cpu` order.
                write_legacy_outputs(
                    mem,
                    [
                        LegacyOutput {
                            range: ram_r,
                            align: 8,
                            bytes: &ram_bytes,
                        },
                        LegacyOutput {
                            range: net_r,
                            align: 8,
                            bytes: &net_bytes,
                        },
                        LegacyOutput {
                            range: cpu_r,
                            align: 8,
                            bytes: &cpu_bytes,
                        },
                    ],
                    [0, 1, 2],
                    [0, 1, 2],
                );
                Ok(None)
            }
            IntrinsicId::GetActiveProducers => {
                let ptr = args[0] as u32;
                let len = args[1] as u32;
                // Spring `producer.cpp`: `get_active_producers(legacy_span<account_name> producers)`
                // validates `len` elements of `sizeof(account_name) == 8` bytes (`ptr + len * 8`,
                // including `len <= u32::MAX / 8` overflow check), then copies
                // `min(producers.size(), s)` bytes (historical Spring quirk).
                let validated_r = GuardPageSemantics::validate_span(view, ptr, len, 8)?;
                let prods = self.backend.get_active_producers()?;
                let total_bytes = prods.len() * 8;
                let byte_cap = len as usize;
                if byte_cap == 0 {
                    return Ok(Some(u64::from(total_bytes as u32)));
                }
                let copy_len = byte_cap.min(total_bytes);
                let dst = &mut mem[validated_r.start..validated_r.start + copy_len];
                let mut written = 0usize;
                for p in prods {
                    let rem = copy_len - written;
                    if rem == 0 {
                        break;
                    }
                    let bytes = p.as_u64().to_le_bytes();
                    let n = rem.min(8);
                    dst[written..written + n].copy_from_slice(&bytes[..n]);
                    written += n;
                }
                Ok(Some(u64::from(copy_len as u32)))
            }
            IntrinsicId::SetProposedProducers => {
                if self.backend.is_read_only() {
                    return Err(HostError::ReadOnlyViolation {
                        op: "set_proposed_producers",
                    });
                }
                let r = GuardPageSemantics::validate_span(view, args[0] as u32, args[1] as u32, 1)?;
                let ver = self.backend.set_proposed_producers(&mem[r])?;
                Ok(Some(ver as u64))
            }
            IntrinsicId::SetProposedProducersEx => {
                if self.backend.is_read_only() {
                    return Err(HostError::ReadOnlyViolation {
                        op: "set_proposed_producers_ex",
                    });
                }
                let fmt = args[0];
                let r = GuardPageSemantics::validate_span(view, args[1] as u32, args[2] as u32, 1)?;
                let ver = self.backend.set_proposed_producers_ex(fmt, &mem[r])?;
                Ok(Some(ver as u64))
            }
            IntrinsicId::SetFinalizers => {
                if self.backend.is_read_only() {
                    return Err(HostError::ReadOnlyViolation {
                        op: "set_finalizers",
                    });
                }
                let fmt = args[0];
                let r = GuardPageSemantics::validate_span(view, args[1] as u32, args[2] as u32, 1)?;
                self.backend.set_finalizers(fmt, &mem[r])?;
                Ok(None)
            }
            IntrinsicId::GetBlockchainParametersPacked => {
                let dst_r =
                    GuardPageSemantics::validate_span(view, args[0] as u32, args[1] as u32, 1)?;
                let packed = self.backend.get_blockchain_parameters_packed()?;
                if dst_r.is_empty() {
                    return Ok(Some(u64::from(packed.len() as u32)));
                }
                if packed.len() <= dst_r.len() {
                    mem[dst_r.start..dst_r.start + packed.len()].copy_from_slice(&packed);
                    return Ok(Some(u64::from(packed.len() as u32)));
                }
                Ok(Some(0))
            }
            IntrinsicId::SetBlockchainParametersPacked => {
                if self.backend.is_read_only() {
                    return Err(HostError::ReadOnlyViolation {
                        op: "set_blockchain_parameters_packed",
                    });
                }
                let r = GuardPageSemantics::validate_span(view, args[0] as u32, args[1] as u32, 1)?;
                self.backend.set_blockchain_parameters_packed(&mem[r])?;
                Ok(None)
            }
            IntrinsicId::GetParametersPacked => {
                // Spring privileged.cpp:237-255 (BLOCKCHAIN_PARAMETERS)
                let ids_r =
                    GuardPageSemantics::validate_span(view, args[0] as u32, args[1] as u32, 1)?;
                let out_r =
                    GuardPageSemantics::validate_span(view, args[2] as u32, args[3] as u32, 1)?;
                check_no_aliasing(&[&ids_r, &out_r])?;
                let packed = self.backend.get_parameters_packed(&mem[ids_r])?;
                if out_r.is_empty() {
                    return Ok(Some(u64::from(packed.len() as u32)));
                }
                if packed.len() > out_r.len() {
                    return Err(HostError::Execution {
                        reason: format!(
                            "get_parameters_packed: buffer size is smaller than {}",
                            packed.len()
                        ),
                    });
                }
                mem[out_r.start..out_r.start + packed.len()].copy_from_slice(&packed);
                Ok(Some(u64::from(packed.len() as u32)))
            }
            IntrinsicId::SetParametersPacked => {
                // Spring privileged.cpp:257-271 (BLOCKCHAIN_PARAMETERS)
                if self.backend.is_read_only() {
                    return Err(HostError::ReadOnlyViolation {
                        op: "set_parameters_packed",
                    });
                }
                let r = GuardPageSemantics::validate_span(view, args[0] as u32, args[1] as u32, 1)?;
                self.backend.set_parameters_packed(&mem[r])?;
                Ok(None)
            }
            IntrinsicId::GetWasmParametersPacked => {
                let dst_r =
                    GuardPageSemantics::validate_span(view, args[0] as u32, args[1] as u32, 1)?;
                let max_ver = args[2] as u32;
                let packed = self.backend.get_wasm_parameters_packed(max_ver)?;
                if !dst_r.is_empty() && packed.len() <= dst_r.len() {
                    mem[dst_r.start..dst_r.start + packed.len()].copy_from_slice(&packed);
                }
                Ok(Some(u64::from(packed.len() as u32)))
            }
            IntrinsicId::SetWasmParametersPacked => {
                if self.backend.is_read_only() {
                    return Err(HostError::ReadOnlyViolation {
                        op: "set_wasm_parameters_packed",
                    });
                }
                let r = GuardPageSemantics::validate_span(view, args[0] as u32, args[1] as u32, 1)?;
                self.backend.set_wasm_parameters_packed(&mem[r])?;
                Ok(None)
            }
            _ => Err(HostError::UnimplementedIntrinsic { name: id.name() }),
        }
    }

    #[inline]
    fn dispatch_secondary_db(
        &mut self,
        kind: DbSecondaryKind,
        op: SecondaryDbOp,
        args: &[u64],
        mem: &mut [u8],
        view: LinearMemoryView,
    ) -> Result<Option<u64>, HostError> {
        let is_span256 = kind == DbSecondaryKind::Idx256;

        match op {
            SecondaryDbOp::Store => {
                if self.backend.is_read_only() {
                    return Err(HostError::ReadOnlyViolation { op: "db_idx_store" });
                }
                let scope = Name::from_raw(args[0]);
                let table = Name::from_raw(args[1]);
                let payer = Name::from_raw(args[2]);
                let id = args[3];
                let key = if is_span256 {
                    read_idx256_span(mem, view, args[4] as u32, args[5] as u32)?
                } else {
                    read_sec_ptr(kind, mem, view, args[4] as u32)?
                };
                check_sec_not_nan(key)?;
                if payer == Name::EMPTY {
                    return Err(err_db_empty_payer());
                }
                let itr = self.backend.db_sec_store(scope, table, payer, id, key)?;
                Ok(Some(u64::from(itr as u32)))
            }
            SecondaryDbOp::Update => {
                if self.backend.is_read_only() {
                    return Err(HostError::ReadOnlyViolation {
                        op: "db_idx_update",
                    });
                }
                let itr = args[0] as i32;
                let payer = Name::from_raw(args[1]);
                let key = if is_span256 {
                    read_idx256_span(mem, view, args[2] as u32, args[3] as u32)?
                } else {
                    read_sec_ptr(kind, mem, view, args[2] as u32)?
                };
                check_sec_not_nan(key)?;
                self.backend.db_sec_update(kind, itr, payer, key)?;
                Ok(None)
            }
            SecondaryDbOp::Remove => {
                if self.backend.is_read_only() {
                    return Err(HostError::ReadOnlyViolation {
                        op: "db_idx_remove",
                    });
                }
                self.backend.db_sec_remove(kind, args[0] as i32)?;
                Ok(None)
            }
            SecondaryDbOp::FindSecondary => {
                let code = Name::from_raw(args[0]);
                let scope = Name::from_raw(args[1]);
                let table = Name::from_raw(args[2]);
                let (key, pk_ptr) = if is_span256 {
                    (
                        read_idx256_span(mem, view, args[3] as u32, args[4] as u32)?,
                        args[5] as u32,
                    )
                } else {
                    (
                        read_sec_ptr(kind, mem, view, args[3] as u32)?,
                        args[4] as u32,
                    )
                };
                let pk_r = GuardPageSemantics::validate_legacy_ptr(view, pk_ptr, 8)?;
                check_sec_not_nan(key)?;
                let (itr, primary) = self
                    .backend
                    .db_sec_find_secondary(code, scope, table, key)?;
                if let Some(pk) = primary {
                    mem[pk_r].copy_from_slice(&pk.to_le_bytes());
                }
                Ok(Some(u64::from(itr as u32)))
            }
            SecondaryDbOp::FindPrimary => {
                let code = Name::from_raw(args[0]);
                let scope = Name::from_raw(args[1]);
                let table = Name::from_raw(args[2]);
                let (sec_r, primary) = if is_span256 {
                    (
                        validate_idx256_span(view, args[3] as u32, args[4] as u32)?,
                        args[5],
                    )
                } else {
                    (validate_sec_ptr(kind, view, args[3] as u32)?, args[4])
                };
                let (itr, found_sec) = self
                    .backend
                    .db_sec_find_primary(kind, code, scope, table, primary)?;
                if let Some(sk) = found_sec {
                    write_sec_bytes(&mut mem[sec_r], sk);
                }
                Ok(Some(u64::from(itr as u32)))
            }
            SecondaryDbOp::Lowerbound | SecondaryDbOp::Upperbound => {
                let code = Name::from_raw(args[0]);
                let scope = Name::from_raw(args[1]);
                let table = Name::from_raw(args[2]);
                let (sec_r, key, pk_ptr) = if is_span256 {
                    let r = validate_idx256_span(view, args[3] as u32, args[4] as u32)?;
                    let k = decode_sec_bytes(kind, &mem[r.clone()]);
                    (r, k, args[5] as u32)
                } else {
                    let r = validate_sec_ptr(kind, view, args[3] as u32)?;
                    let k = decode_sec_bytes(kind, &mem[r.clone()]);
                    (r, k, args[4] as u32)
                };
                let pk_r = GuardPageSemantics::validate_legacy_ptr(view, pk_ptr, 8)?;
                check_sec_not_nan(key)?;
                let (itr, found) = if op == SecondaryDbOp::Lowerbound {
                    self.backend.db_sec_lowerbound(code, scope, table, key)?
                } else {
                    self.backend.db_sec_upperbound(code, scope, table, key)?
                };
                if let Some((pk, found_sec)) = found {
                    let pk_bytes = pk.to_le_bytes();
                    let mut sec_buf = [0u8; 32];
                    let sec_len = sec_byte_len(kind) as usize;
                    write_sec_bytes(&mut sec_buf[..sec_len], found_sec);
                    // Spring `apply_context.hpp:lowerbound_secondary` / `upperbound_secondary`
                    // writes `primary` first, then `secondary` (aligned body order `[1, 0]`).
                    // Spring `database.cpp` then explicitly destroys misaligned proxies in
                    // `secondary` then `primary` order (misaligned writeback order `[0, 1]`).
                    write_legacy_outputs(
                        mem,
                        [
                            LegacyOutput {
                                range: sec_r,
                                align: sec_align(kind),
                                bytes: &sec_buf[..sec_len],
                            },
                            LegacyOutput {
                                range: pk_r,
                                align: 8,
                                bytes: &pk_bytes,
                            },
                        ],
                        [1, 0],
                        [0, 1],
                    );
                }
                Ok(Some(u64::from(itr as u32)))
            }
            SecondaryDbOp::End => {
                let itr = self.backend.db_sec_end(
                    kind,
                    Name::from_raw(args[0]),
                    Name::from_raw(args[1]),
                    Name::from_raw(args[2]),
                )?;
                Ok(Some(u64::from(itr as u32)))
            }
            SecondaryDbOp::Next => {
                let itr = args[0] as i32;
                let pk_r = GuardPageSemantics::validate_legacy_ptr(view, args[1] as u32, 8)?;
                let (next_itr, pk) = self.backend.db_sec_next(kind, itr)?;
                if let Some(primary) = pk {
                    mem[pk_r].copy_from_slice(&primary.to_le_bytes());
                }
                Ok(Some(u64::from(next_itr as u32)))
            }
            SecondaryDbOp::Previous => {
                let itr = args[0] as i32;
                let pk_r = GuardPageSemantics::validate_legacy_ptr(view, args[1] as u32, 8)?;
                let (prev_itr, pk) = self.backend.db_sec_previous(kind, itr)?;
                if let Some(primary) = pk {
                    mem[pk_r].copy_from_slice(&primary.to_le_bytes());
                }
                Ok(Some(u64::from(prev_itr as u32)))
            }
        }
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum SecondaryDbOp {
    Store,
    Remove,
    Update,
    FindPrimary,
    FindSecondary,
    Lowerbound,
    Upperbound,
    End,
    Next,
    Previous,
}

#[inline(always)]
const fn decode_secondary_db(id: IntrinsicId) -> (DbSecondaryKind, SecondaryDbOp) {
    match id {
        IntrinsicId::DbIdx64Store => (DbSecondaryKind::Idx64, SecondaryDbOp::Store),
        IntrinsicId::DbIdx64Remove => (DbSecondaryKind::Idx64, SecondaryDbOp::Remove),
        IntrinsicId::DbIdx64Update => (DbSecondaryKind::Idx64, SecondaryDbOp::Update),
        IntrinsicId::DbIdx64FindPrimary => (DbSecondaryKind::Idx64, SecondaryDbOp::FindPrimary),
        IntrinsicId::DbIdx64FindSecondary => (DbSecondaryKind::Idx64, SecondaryDbOp::FindSecondary),
        IntrinsicId::DbIdx64Lowerbound => (DbSecondaryKind::Idx64, SecondaryDbOp::Lowerbound),
        IntrinsicId::DbIdx64Upperbound => (DbSecondaryKind::Idx64, SecondaryDbOp::Upperbound),
        IntrinsicId::DbIdx64End => (DbSecondaryKind::Idx64, SecondaryDbOp::End),
        IntrinsicId::DbIdx64Next => (DbSecondaryKind::Idx64, SecondaryDbOp::Next),
        IntrinsicId::DbIdx64Previous => (DbSecondaryKind::Idx64, SecondaryDbOp::Previous),
        IntrinsicId::DbIdx128Store => (DbSecondaryKind::Idx128, SecondaryDbOp::Store),
        IntrinsicId::DbIdx128Remove => (DbSecondaryKind::Idx128, SecondaryDbOp::Remove),
        IntrinsicId::DbIdx128Update => (DbSecondaryKind::Idx128, SecondaryDbOp::Update),
        IntrinsicId::DbIdx128FindPrimary => (DbSecondaryKind::Idx128, SecondaryDbOp::FindPrimary),
        IntrinsicId::DbIdx128FindSecondary => {
            (DbSecondaryKind::Idx128, SecondaryDbOp::FindSecondary)
        }
        IntrinsicId::DbIdx128Lowerbound => (DbSecondaryKind::Idx128, SecondaryDbOp::Lowerbound),
        IntrinsicId::DbIdx128Upperbound => (DbSecondaryKind::Idx128, SecondaryDbOp::Upperbound),
        IntrinsicId::DbIdx128End => (DbSecondaryKind::Idx128, SecondaryDbOp::End),
        IntrinsicId::DbIdx128Next => (DbSecondaryKind::Idx128, SecondaryDbOp::Next),
        IntrinsicId::DbIdx128Previous => (DbSecondaryKind::Idx128, SecondaryDbOp::Previous),
        IntrinsicId::DbIdx256Store => (DbSecondaryKind::Idx256, SecondaryDbOp::Store),
        IntrinsicId::DbIdx256Remove => (DbSecondaryKind::Idx256, SecondaryDbOp::Remove),
        IntrinsicId::DbIdx256Update => (DbSecondaryKind::Idx256, SecondaryDbOp::Update),
        IntrinsicId::DbIdx256FindPrimary => (DbSecondaryKind::Idx256, SecondaryDbOp::FindPrimary),
        IntrinsicId::DbIdx256FindSecondary => {
            (DbSecondaryKind::Idx256, SecondaryDbOp::FindSecondary)
        }
        IntrinsicId::DbIdx256Lowerbound => (DbSecondaryKind::Idx256, SecondaryDbOp::Lowerbound),
        IntrinsicId::DbIdx256Upperbound => (DbSecondaryKind::Idx256, SecondaryDbOp::Upperbound),
        IntrinsicId::DbIdx256End => (DbSecondaryKind::Idx256, SecondaryDbOp::End),
        IntrinsicId::DbIdx256Next => (DbSecondaryKind::Idx256, SecondaryDbOp::Next),
        IntrinsicId::DbIdx256Previous => (DbSecondaryKind::Idx256, SecondaryDbOp::Previous),
        IntrinsicId::DbIdxDoubleStore => (DbSecondaryKind::IdxDouble, SecondaryDbOp::Store),
        IntrinsicId::DbIdxDoubleRemove => (DbSecondaryKind::IdxDouble, SecondaryDbOp::Remove),
        IntrinsicId::DbIdxDoubleUpdate => (DbSecondaryKind::IdxDouble, SecondaryDbOp::Update),
        IntrinsicId::DbIdxDoubleFindPrimary => {
            (DbSecondaryKind::IdxDouble, SecondaryDbOp::FindPrimary)
        }
        IntrinsicId::DbIdxDoubleFindSecondary => {
            (DbSecondaryKind::IdxDouble, SecondaryDbOp::FindSecondary)
        }
        IntrinsicId::DbIdxDoubleLowerbound => {
            (DbSecondaryKind::IdxDouble, SecondaryDbOp::Lowerbound)
        }
        IntrinsicId::DbIdxDoubleUpperbound => {
            (DbSecondaryKind::IdxDouble, SecondaryDbOp::Upperbound)
        }
        IntrinsicId::DbIdxDoubleEnd => (DbSecondaryKind::IdxDouble, SecondaryDbOp::End),
        IntrinsicId::DbIdxDoubleNext => (DbSecondaryKind::IdxDouble, SecondaryDbOp::Next),
        IntrinsicId::DbIdxDoublePrevious => (DbSecondaryKind::IdxDouble, SecondaryDbOp::Previous),
        IntrinsicId::DbIdxLongDoubleStore => (DbSecondaryKind::IdxLongDouble, SecondaryDbOp::Store),
        IntrinsicId::DbIdxLongDoubleRemove => {
            (DbSecondaryKind::IdxLongDouble, SecondaryDbOp::Remove)
        }
        IntrinsicId::DbIdxLongDoubleUpdate => {
            (DbSecondaryKind::IdxLongDouble, SecondaryDbOp::Update)
        }
        IntrinsicId::DbIdxLongDoubleFindPrimary => {
            (DbSecondaryKind::IdxLongDouble, SecondaryDbOp::FindPrimary)
        }
        IntrinsicId::DbIdxLongDoubleFindSecondary => {
            (DbSecondaryKind::IdxLongDouble, SecondaryDbOp::FindSecondary)
        }
        IntrinsicId::DbIdxLongDoubleLowerbound => {
            (DbSecondaryKind::IdxLongDouble, SecondaryDbOp::Lowerbound)
        }
        IntrinsicId::DbIdxLongDoubleUpperbound => {
            (DbSecondaryKind::IdxLongDouble, SecondaryDbOp::Upperbound)
        }
        IntrinsicId::DbIdxLongDoubleEnd => (DbSecondaryKind::IdxLongDouble, SecondaryDbOp::End),
        IntrinsicId::DbIdxLongDoubleNext => (DbSecondaryKind::IdxLongDouble, SecondaryDbOp::Next),
        IntrinsicId::DbIdxLongDoublePrevious => {
            (DbSecondaryKind::IdxLongDouble, SecondaryDbOp::Previous)
        }
        _ => unreachable!(),
    }
}

impl<B: HostBackend> HostContext for HostRuntime<B> {
    #[inline]
    fn receiver(&self) -> Name {
        self.backend.receiver()
    }

    #[inline]
    fn host_registry(&self) -> Option<&HostFunctionRegistry> {
        Some(HostRuntime::host_registry(self))
    }

    #[inline]
    fn check_deadline(&self) -> Result<(), TrapKind> {
        self.backend.check_deadline()
    }

    #[inline]
    fn pause_billing_for(&mut self, duration: std::time::Duration) -> Option<u64> {
        self.backend.pause_billing_for(duration)
    }

    #[inline]
    fn call_host(
        &mut self,
        symbol: &str,
        args: &[u64],
        linear_memory: &mut [u8],
    ) -> Result<Option<u64>, TrapKind> {
        self.dispatch(symbol, args, Some(linear_memory))
            .map_err(TrapKind::from)
    }

    #[inline]
    fn call_host_with_memory(
        &mut self,
        symbol: &str,
        args: &[u64],
        linear_memory: Option<&mut [u8]>,
    ) -> Result<Option<u64>, TrapKind> {
        self.dispatch(symbol, args, linear_memory)
            .map_err(TrapKind::from)
    }

    #[inline]
    fn call_host_id(
        &mut self,
        intrinsic_id: u16,
        symbol: &str,
        args: &[u64],
        linear_memory: Option<&mut [u8]>,
    ) -> Result<Option<u64>, TrapKind> {
        if intrinsic_id != UNKNOWN_INTRINSIC_ID {
            return self
                .dispatch_host_id(intrinsic_id, symbol, args, linear_memory)
                .map_err(TrapKind::from);
        }
        self.dispatch(symbol, args, linear_memory)
            .map_err(TrapKind::from)
    }

    #[inline]
    fn exit_code(&self) -> Option<i32> {
        self.exit_code
    }
}

/// Typed output descriptor modeling Spring `eos-vm` `legacy_ptr<T>` / `legacy_span<T>`
/// (`argument_proxy<T*, alignof(T)>` / `argument_proxy<span<T>, alignof(T)>`) direct-write
/// vs misaligned temporary copyback semantics.
struct LegacyOutput<'a> {
    range: core::ops::Range<usize>,
    align: usize,
    bytes: &'a [u8],
}

/// Writes multiple `legacy_ptr<T>` / `legacy_span<T>` outputs into linear memory matching
/// Spring `eos-vm` proxy semantics byte-for-byte when output buffers overlap:
/// 1. Every aligned output (`range.start % align == 0`) writes directly to `mem` in `body_order`.
/// 2. Every misaligned output (`range.start % align != 0`) wrote to a stack temporary during
///    the callee body and copies back into `mem` on proxy destruction in `writeback_order`.
#[inline]
fn write_legacy_outputs<const N: usize>(
    mem: &mut [u8],
    outputs: [LegacyOutput<'_>; N],
    body_order: [usize; N],
    writeback_order: [usize; N],
) {
    for idx in body_order {
        let out = &outputs[idx];
        if out.range.start.is_multiple_of(out.align) {
            mem[out.range.clone()].copy_from_slice(out.bytes);
        }
    }
    for idx in writeback_order {
        let out = &outputs[idx];
        if !out.range.start.is_multiple_of(out.align) {
            mem[out.range.clone()].copy_from_slice(out.bytes);
        }
    }
}

#[inline(always)]
const fn sec_byte_len(kind: DbSecondaryKind) -> u32 {
    match kind {
        DbSecondaryKind::Idx64 | DbSecondaryKind::IdxDouble => 8,
        DbSecondaryKind::Idx128 | DbSecondaryKind::IdxLongDouble => 16,
        DbSecondaryKind::Idx256 => 32,
    }
}

/// Exact Spring `alignof(T)` for secondary-key `legacy_ptr<T>` / `legacy_span<T>` proxies:
/// - `uint64_t` / `double`: `8`
/// - `float128_t` (`struct { uint64_t v[2]; }` in Berkeley SoftFloat): `8`
/// - `uint128_t` (`unsigned __int128`, including `legacy_span<uint128_t>` for `idx256`): `16`
#[inline(always)]
const fn sec_align(kind: DbSecondaryKind) -> usize {
    match kind {
        DbSecondaryKind::Idx64 | DbSecondaryKind::IdxDouble | DbSecondaryKind::IdxLongDouble => 8,
        DbSecondaryKind::Idx128 | DbSecondaryKind::Idx256 => 16,
    }
}

#[inline]
fn validate_sec_ptr(
    kind: DbSecondaryKind,
    view: LinearMemoryView,
    ptr: u32,
) -> Result<core::ops::Range<usize>, HostError> {
    Ok(GuardPageSemantics::validate_legacy_ptr(
        view,
        ptr,
        sec_byte_len(kind),
    )?)
}

#[inline]
fn validate_idx256_span(
    view: LinearMemoryView,
    ptr: u32,
    data_len: u32,
) -> Result<core::ops::Range<usize>, HostError> {
    // Spring database.cpp:123-128: `legacy_span<uint128_t>` validated first, then assert `size == 2`.
    let range = GuardPageSemantics::validate_span(view, ptr, data_len, 16)?;
    if data_len != 2 {
        return Err(err_db_idx256_len(data_len));
    }
    Ok(range)
}

#[inline]
fn decode_sec_bytes(kind: DbSecondaryKind, bytes: &[u8]) -> DbSecondaryKey {
    match kind {
        DbSecondaryKind::Idx64 => {
            DbSecondaryKey::Idx64(u64::from_le_bytes(bytes[0..8].try_into().expect("8 bytes")))
        }
        DbSecondaryKind::Idx128 => DbSecondaryKey::Idx128(u128::from_le_bytes(
            bytes[0..16].try_into().expect("16 bytes"),
        )),
        DbSecondaryKind::Idx256 => DbSecondaryKey::Idx256([
            u128::from_le_bytes(bytes[0..16].try_into().expect("16 bytes")),
            u128::from_le_bytes(bytes[16..32].try_into().expect("16 bytes")),
        ]),
        DbSecondaryKind::IdxDouble => {
            DbSecondaryKey::IdxDouble(u64::from_le_bytes(bytes[0..8].try_into().expect("8 bytes")))
        }
        DbSecondaryKind::IdxLongDouble => DbSecondaryKey::IdxLongDouble([
            u64::from_le_bytes(bytes[0..8].try_into().expect("8 bytes")),
            u64::from_le_bytes(bytes[8..16].try_into().expect("8 bytes")),
        ]),
    }
}

#[inline]
fn write_sec_bytes(dst: &mut [u8], key: DbSecondaryKey) {
    match key {
        DbSecondaryKey::Idx64(v) => dst[0..8].copy_from_slice(&v.to_le_bytes()),
        DbSecondaryKey::Idx128(v) => dst[0..16].copy_from_slice(&v.to_le_bytes()),
        DbSecondaryKey::Idx256([lo, hi]) => {
            dst[0..16].copy_from_slice(&lo.to_le_bytes());
            dst[16..32].copy_from_slice(&hi.to_le_bytes());
        }
        DbSecondaryKey::IdxDouble(bits) => dst[0..8].copy_from_slice(&bits.to_le_bytes()),
        DbSecondaryKey::IdxLongDouble([lo, hi]) => {
            dst[0..8].copy_from_slice(&lo.to_le_bytes());
            dst[8..16].copy_from_slice(&hi.to_le_bytes());
        }
    }
}

#[inline]
fn read_sec_ptr(
    kind: DbSecondaryKind,
    mem: &[u8],
    view: LinearMemoryView,
    ptr: u32,
) -> Result<DbSecondaryKey, HostError> {
    let r = validate_sec_ptr(kind, view, ptr)?;
    Ok(decode_sec_bytes(kind, &mem[r]))
}

#[inline]
fn read_idx256_span(
    mem: &[u8],
    view: LinearMemoryView,
    ptr: u32,
    data_len: u32,
) -> Result<DbSecondaryKey, HostError> {
    let r = validate_idx256_span(view, ptr, data_len)?;
    Ok(decode_sec_bytes(DbSecondaryKind::Idx256, &mem[r]))
}

#[inline(always)]
fn check_sec_not_nan(key: DbSecondaryKey) -> Result<(), HostError> {
    if key.is_nan() {
        return Err(err_db_nan_key());
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn unknown_intrinsic_err(symbol: &str) -> Result<Option<u64>, HostError> {
    Err(HostError::UnknownIntrinsic {
        symbol: symbol.to_owned(),
    })
}

#[cold]
#[inline(never)]
fn err_db_empty_payer() -> HostError {
    HostError::Database {
        reason: "must specify a valid account to pay for new record".to_owned(),
    }
}

#[cold]
#[inline(never)]
fn err_db_idx256_len(data_len: u32) -> HostError {
    HostError::Database {
        reason: format!(
            "invalid size of secondary key array for idx256: given {data_len} expected 2"
        ),
    }
}

#[cold]
#[inline(never)]
fn err_db_nan_key() -> HostError {
    HostError::Database {
        reason: "NaN is not permitted as a floating-point secondary index key".to_owned(),
    }
}

#[cold]
#[inline(never)]
fn err_assertion_failed(raw: &[u8]) -> Result<Option<u64>, HostError> {
    let truncated = &raw[..raw.len().min(MAX_ASSERT_MESSAGE)];
    Err(HostError::AssertionFailed {
        message: String::from_utf8_lossy(truncated).into_owned(),
    })
}

#[cold]
#[inline(never)]
fn err_eosio_exit(code: i32) -> Result<Option<u64>, HostError> {
    Err(HostError::Execution {
        reason: format!("eosio_exit({code})"),
    })
}

#[inline(never)]
fn validate_packed_transaction(bytes: &[u8]) -> Result<(), HostError> {
    let mut reader = FcReader::new(bytes);
    let _trx = Transaction::fc_decode(&mut reader).map_err(|e| HostError::Execution {
        reason: format!("send_deferred failed to unpack transaction: {e}"),
    })?;
    Ok(())
}

trait ConsoleHostHooks {
    fn contracts_console(&self) -> bool;
    fn console_append(&mut self, text: &str);
}

impl<B: HostBackend> ConsoleHostHooks for B {
    fn contracts_console(&self) -> bool {
        HostBackend::contracts_console(self)
    }

    fn console_append(&mut self, text: &str) {
        HostBackend::console_append(self, text);
    }
}

#[inline(never)]
fn dispatch_console_id_impl(
    id: IntrinsicId,
    args: &[u64],
    mem: &[u8],
    view: LinearMemoryView,
    hooks: &mut dyn ConsoleHostHooks,
) -> Result<Option<u64>, HostError> {
    match id {
        IntrinsicId::Prints => {
            let cstr =
                GuardPageSemantics::validate_cstr(mem, view.has_memory_section, args[0] as u32)?;
            if hooks.contracts_console() {
                let s = String::from_utf8_lossy(cstr);
                hooks.console_append(&s);
            }
            Ok(None)
        }
        IntrinsicId::PrintsL => {
            let r = GuardPageSemantics::validate_span(view, args[0] as u32, args[1] as u32, 1)?;
            if hooks.contracts_console() {
                let s = String::from_utf8_lossy(&mem[r]);
                hooks.console_append(&s);
            }
            Ok(None)
        }
        IntrinsicId::Printi => {
            if hooks.contracts_console() {
                hooks.console_append(&(args[0] as i64).to_string());
            }
            Ok(None)
        }
        IntrinsicId::Printui => {
            if hooks.contracts_console() {
                hooks.console_append(&args[0].to_string());
            }
            Ok(None)
        }
        IntrinsicId::Printi128 => {
            let r = GuardPageSemantics::validate_legacy_ptr(view, args[0] as u32, 16)?;
            if hooks.contracts_console() {
                let v = i128::from_le_bytes(mem[r].try_into().expect("16 bytes"));
                hooks.console_append(&v.to_string());
            }
            Ok(None)
        }
        IntrinsicId::Printui128 => {
            let r = GuardPageSemantics::validate_legacy_ptr(view, args[0] as u32, 16)?;
            if hooks.contracts_console() {
                let v = u128::from_le_bytes(mem[r].try_into().expect("16 bytes"));
                hooks.console_append(&v.to_string());
            }
            Ok(None)
        }
        IntrinsicId::Printsf => {
            if hooks.contracts_console() {
                let v = f32::from_bits(F32Bits(args[0] as u32).0);
                hooks.console_append(&format!("{v:.6e}"));
            }
            Ok(None)
        }
        IntrinsicId::Printdf => {
            if hooks.contracts_console() {
                let v = f64::from_bits(F64Bits(args[0]).0);
                hooks.console_append(&format!("{v:.15e}"));
            }
            Ok(None)
        }
        IntrinsicId::Printqf => {
            let r = GuardPageSemantics::validate_legacy_ptr(view, args[0] as u32, 16)?;
            if hooks.contracts_console() {
                let lo = u64::from_le_bytes(mem[r.start..r.start + 8].try_into().unwrap());
                let hi = u64::from_le_bytes(mem[r.start + 8..r.end].try_into().unwrap());
                let approx = f64::from_bits(f128_to_f64(F128Bits([lo, hi])).0);
                hooks.console_append(&format!("{approx:.15e}"));
            }
            Ok(None)
        }
        IntrinsicId::Printn => {
            if hooks.contracts_console() {
                hooks.console_append(&Name::from_raw(args[0]).to_string());
            }
            Ok(None)
        }
        IntrinsicId::Printhex => {
            let r = GuardPageSemantics::validate_span(view, args[0] as u32, args[1] as u32, 1)?;
            if hooks.contracts_console() {
                hooks.console_append(&hex::encode(&mem[r]));
            }
            Ok(None)
        }
        _ => Err(HostError::UnimplementedIntrinsic { name: id.name() }),
    }
}

#[cfg(test)]
mod tests {
    use core::str::FromStr;

    use antelope_crypto::sign_k1_compact;
    use antelope_primitives::{FcEncode, FcWriter, WireSignature};

    use super::*;
    use crate::backend::InMemoryHostBackend;

    #[test]
    fn cheap_calls_share_a_deadline_check_and_other_calls_do_not() {
        let mut rt = HostRuntime::new(InMemoryHostBackend::new(Name::from_str("alice").unwrap()));
        rt.backend_mut().deadline_exceeded = true;
        // The first call of an action always checks.
        assert_eq!(
            rt.dispatch("current_receiver", &[], None),
            Err(HostError::DeadlineExceeded)
        );
        for _ in 1..CHEAP_CALLS_PER_DEADLINE_CHECK {
            assert!(rt.dispatch("current_receiver", &[], None).is_ok());
        }
        assert_eq!(
            rt.dispatch("current_receiver", &[], None),
            Err(HostError::DeadlineExceeded)
        );
        // The next cheap call would skip the check; everything else still makes it.
        let mut mem = vec![0u8; 256];
        for _ in 0..3 {
            assert_eq!(
                rt.dispatch("sha256", &[0, 8, 64], Some(&mut mem)),
                Err(HostError::DeadlineExceeded)
            );
        }
    }

    #[test]
    fn calls_that_write_or_notify_are_not_cheap() {
        for id in crate::registry::ALL_INTRINSIC_IDS {
            let name = id.name();
            let writes = ["_store", "_update", "_remove"]
                .iter()
                .any(|verb| name.contains(verb));
            if writes || name == "require_recipient" {
                assert!(!is_cheap_call(id), "{name}");
            }
        }
        for id in [
            IntrinsicId::DbFindI64,
            IntrinsicId::DbIdx128Lowerbound,
            IntrinsicId::ReadActionData,
            IntrinsicId::RequireAuth,
        ] {
            assert!(is_cheap_call(id), "{}", id.name());
        }
    }

    #[test]
    fn memory_ops_and_guard_page_edge_cases() {
        let mut rt = HostRuntime::new(InMemoryHostBackend::new(Name::from_str("alice").unwrap()));
        let mut mem = vec![0u8; 65_536];
        mem[10..15].copy_from_slice(b"hello");

        // memcpy non-overlapping succeeds and returns dst
        let ret = rt.dispatch("memcpy", &[20, 10, 5], Some(&mut mem)).unwrap();
        assert_eq!(ret, Some(20));
        assert_eq!(&mem[20..25], b"hello");

        // memcpy overlapping rejects
        let err = rt
            .dispatch("memcpy", &[12, 10, 5], Some(&mut mem))
            .unwrap_err();
        assert!(matches!(err, HostError::Pointer(_)));

        // memmove overlapping succeeds
        rt.dispatch("memmove", &[12, 10, 5], Some(&mut mem))
            .unwrap();
        assert_eq!(&mem[12..17], b"hello");

        // memcmp at end with len=0 succeeds; memcpy/memset at end with len=0 trap!
        assert_eq!(
            rt.dispatch("memcmp", &[65_536, 65_536, 0], Some(&mut mem))
                .unwrap(),
            Some(0)
        );
        assert!(
            rt.dispatch("memcpy", &[65_536, 0, 0], Some(&mut mem))
                .is_err()
        );
        assert!(
            rt.dispatch("memset", &[65_536, 0, 0], Some(&mut mem))
                .is_err()
        );
    }

    #[test]
    fn compiler_builtins_i128_and_f128_match_spring() {
        let mut rt = HostRuntime::new(InMemoryHostBackend::new(Name::from_str("alice").unwrap()));
        let mut mem = vec![0u8; 4096];

        // __divti3(i128::MIN, -1) returns i128::MIN without trapping (compiler_builtins.cpp:49-52)
        let min_u = i128::MIN as u128;
        let neg1_u = (-1i128) as u128;
        rt.dispatch(
            "__divti3",
            &[
                64,
                min_u as u64,
                (min_u >> 64) as u64,
                neg1_u as u64,
                (neg1_u >> 64) as u64,
            ],
            Some(&mut mem),
        )
        .unwrap();
        assert_eq!(
            i128::from_le_bytes(mem[64..80].try_into().unwrap()),
            i128::MIN
        );

        // __modti3(i128::MIN, -1) returns 0
        rt.dispatch(
            "__modti3",
            &[
                64,
                min_u as u64,
                (min_u >> 64) as u64,
                neg1_u as u64,
                (neg1_u >> 64) as u64,
            ],
            Some(&mut mem),
        )
        .unwrap();
        assert_eq!(i128::from_le_bytes(mem[64..80].try_into().unwrap()), 0);

        // __addtf3(1.0, 2.0) == 3.0 -> __fixtfsi == 3
        let one = F128Bits([0, 0x3FFF_0000_0000_0000]);
        let two = F128Bits([0, 0x4000_0000_0000_0000]);
        rt.dispatch(
            "__addtf3",
            &[128, one.lo(), one.hi(), two.lo(), two.hi()],
            Some(&mut mem),
        )
        .unwrap();
        let lo = u64::from_le_bytes(mem[128..136].try_into().unwrap());
        let hi = u64::from_le_bytes(mem[136..144].try_into().unwrap());
        let as_i32 = rt.dispatch("__fixtfsi", &[lo, hi], Some(&mut mem)).unwrap();
        assert_eq!(as_i32, Some(3));
    }

    #[test]
    fn crypto_hashes_and_recover_key_work_end_to_end() {
        let mut rt = HostRuntime::new(InMemoryHostBackend::new(Name::from_str("alice").unwrap()));
        let mut mem = vec![0u8; 4096];
        mem[0..3].copy_from_slice(b"abc");

        // SHA-1("abc") = a9993e364706816aba3e25717850c26c9cd0d89d
        rt.dispatch("sha1", &[0, 3, 64], Some(&mut mem)).unwrap();
        assert_eq!(
            hex::encode(&mem[64..84]),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        rt.dispatch("assert_sha1", &[0, 3, 64], Some(&mut mem))
            .unwrap();

        // SHA-256("abc") = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
        rt.dispatch("sha256", &[0, 3, 128], Some(&mut mem)).unwrap();
        assert_eq!(
            hex::encode(&mem[128..160]),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        rt.dispatch("assert_sha256", &[0, 3, 128], Some(&mut mem))
            .unwrap();

        // RIPEMD-160("abc") = 8eb208f7e05d987a9b044a8e98c6b087f15a0bfc
        rt.dispatch("ripemd160", &[0, 3, 200], Some(&mut mem))
            .unwrap();
        assert_eq!(
            hex::encode(&mem[200..220]),
            "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"
        );
        rt.dispatch("assert_ripemd160", &[0, 3, 200], Some(&mut mem))
            .unwrap();

        // recover_key + assert_recover_key
        let priv_key = [0x11u8; 32];
        let digest = Checksum256(mem[128..160].try_into().unwrap());
        let compact_sig = sign_k1_compact(&priv_key, &digest).unwrap();
        let mut w = FcWriter::new();
        WireSignature::K1(compact_sig).fc_encode(&mut w).unwrap();
        let packed_sig = w.into_bytes();
        mem[300..300 + packed_sig.len()].copy_from_slice(&packed_sig);

        let pub_len = rt
            .dispatch(
                "recover_key",
                &[128, 300, packed_sig.len() as u64, 400, 64],
                Some(&mut mem),
            )
            .unwrap()
            .unwrap();
        assert_eq!(pub_len, 34); // 1-byte K1 tag + 33-byte compressed key
        rt.dispatch(
            "assert_recover_key",
            &[128, 300, packed_sig.len() as u64, 400, pub_len],
            Some(&mut mem),
        )
        .unwrap();
    }

    /// Packs a WebAuthn assertion over `digest` whose client data names `origin`.
    fn packed_webauthn_assertion(digest: &Checksum256, origin: &str, rp_id: &[u8]) -> Vec<u8> {
        let mut auth_data = antelope_crypto::sha256(rp_id).as_bytes().to_vec();
        auth_data.extend_from_slice(&[0x01, 0, 0, 0, 0]);
        let client_json = format!(
            r#"{{"origin":"{origin}","type":"webauthn.get","challenge":"{}"}}"#,
            antelope_crypto::base64url::encode(digest.as_bytes())
        )
        .into_bytes();
        let mut signed = auth_data.clone();
        signed.extend_from_slice(antelope_crypto::sha256(&client_json).as_bytes());
        let compact_signature =
            antelope_crypto::sign_r1_compact(&[0x37; 32], &antelope_crypto::sha256(&signed))
                .unwrap();
        let mut w = FcWriter::new();
        WireSignature::WebAuthn(antelope_primitives::WireWebAuthnSignature {
            compact_signature,
            auth_data,
            client_json,
        })
        .fc_encode(&mut w)
        .unwrap();
        w.into_bytes()
    }

    #[test]
    fn recover_key_packs_a_webauthn_key_without_validating_its_relying_party_id() {
        // Spring's `recover_key` packs the recovered key as it is (crypto.cpp:74-81). The
        // "non empty rpid" rule runs only when a WebAuthn key is unpacked
        // (elliptic_webauthn.hpp:55-63), so recovery returns such a key and
        // `assert_recover_key`, which unpacks the caller's copy, refuses it.
        let alice = Name::from_str("alice").unwrap();
        let digest = Checksum256([0xa7; 32]);
        for origin in ["https://", "https://:8443"] {
            let mut rt = HostRuntime::new(InMemoryHostBackend::new(alice));
            let mut mem = vec![0u8; 4096];
            mem[128..160].copy_from_slice(digest.as_bytes());
            let sig = packed_webauthn_assertion(&digest, origin, b"");
            mem[300..300 + sig.len()].copy_from_slice(&sig);

            // A control with a relying party ID, to learn the signer's point.
            let control =
                packed_webauthn_assertion(&digest, "https://example.invalid", b"example.invalid");
            mem[1300..1300 + control.len()].copy_from_slice(&control);
            let control_len = rt
                .dispatch(
                    "recover_key",
                    &[128, 1300, control.len() as u64, 2300, 64],
                    Some(&mut mem),
                )
                .unwrap()
                .unwrap();
            assert_eq!(control_len, 51);
            assert_eq!(mem[2300], 2);

            mem[1000..1064].fill(0xee);
            let packed_len = rt
                .dispatch(
                    "recover_key",
                    &[128, 300, sig.len() as u64, 1000, 64],
                    Some(&mut mem),
                )
                .unwrap_or_else(|e| panic!("{origin}: {e}"))
                .unwrap();
            // Variant tag, 33-byte point, presence, zero-length relying party ID.
            assert_eq!(packed_len, 36, "{origin}");
            assert_eq!(mem[1000], 2, "{origin}");
            // Both assertions are signed by the same key, so they recover the same point.
            assert_eq!(&mem[1001..1034], &mem[2301..2334], "{origin}");
            assert_eq!(&mem[1034..1036], &[1, 0], "{origin}");
            assert_eq!(&mem[1036..1064], &[0xee; 28], "{origin}");

            // A 33-byte destination receives the prefix and the full size.
            mem[1100..1140].fill(0xee);
            let packed_len = rt
                .dispatch(
                    "recover_key",
                    &[128, 300, sig.len() as u64, 1100, 33],
                    Some(&mut mem),
                )
                .unwrap()
                .unwrap();
            assert_eq!(packed_len, 36, "{origin}");
            let (prefix, rest) = mem[1000..1140].split_at(100);
            assert_eq!(&rest[..33], &prefix[..33], "{origin}");
            assert_eq!(&rest[33..], &[0xee; 7], "{origin}");

            // The same key cannot be handed back: unpacking it fails.
            assert!(
                rt.dispatch(
                    "assert_recover_key",
                    &[128, 300, sig.len() as u64, 1000, 36],
                    Some(&mut mem)
                )
                .is_err(),
                "{origin}"
            );
        }
    }

    #[test]
    fn db_primary_and_secondary_plus_nan_rejection_and_unimplemented_error() {
        let alice = Name::from_str("alice").unwrap();
        let mut rt = HostRuntime::new(InMemoryHostBackend::new(alice));
        let mut mem = vec![0u8; 4096];

        // Nonexistent table returns -1
        let end = rt
            .dispatch(
                "db_end_i64",
                &[alice.as_u64(), alice.as_u64(), 1],
                Some(&mut mem),
            )
            .unwrap()
            .unwrap() as i32;
        assert_eq!(end, -1);

        // Store + get + next + previous
        mem[100..104].copy_from_slice(b"val1");
        let itr = rt
            .dispatch(
                "db_store_i64",
                &[alice.as_u64(), 1, alice.as_u64(), 10, 100, 4],
                Some(&mut mem),
            )
            .unwrap()
            .unwrap() as i32;
        assert_eq!(itr, 0);
        let sz = rt
            .dispatch("db_get_i64", &[itr as u32 as u64, 200, 0], Some(&mut mem))
            .unwrap()
            .unwrap();
        assert_eq!(sz, 4);
        let copied = rt
            .dispatch("db_get_i64", &[itr as u32 as u64, 200, 16], Some(&mut mem))
            .unwrap()
            .unwrap();
        assert_eq!(copied, 4);
        assert_eq!(&mem[200..204], b"val1");

        // db_idx_double_store rejects NaN before hitting backend!
        mem[300..308].copy_from_slice(&0x7FF8_0000_0000_0001u64.to_le_bytes());
        let nan_err = rt
            .dispatch(
                "db_idx_double_store",
                &[alice.as_u64(), 1, alice.as_u64(), 10, 300],
                Some(&mut mem),
            )
            .unwrap_err();
        assert!(matches!(nan_err, HostError::Database { .. }));

        // Unimplemented defaulted backend method still returns UnimplementedIntrinsic (never silently succeeds)
        let unimpl = rt.dispatch("expiration", &[], Some(&mut mem)).unwrap_err();
        assert_eq!(
            unimpl,
            HostError::UnimplementedIntrinsic { name: "expiration" }
        );

        // eosio_exit sets exit_code
        let _ = rt
            .dispatch("eosio_exit", &[42], Some(&mut mem))
            .unwrap_err();
        assert_eq!(rt.exit_code(), Some(42));
    }

    #[test]
    fn deferred_stage1_noop_and_crypto_bls_params_dispatch() {
        let alice = Name::from_str("alice").unwrap();
        let mut backend = InMemoryHostBackend::new(alice);
        backend.privileged_receiver = true;
        let mut rt = HostRuntime::new(backend);
        let mut mem = vec![0u8; 8192];

        // Pack a valid minimal Transaction
        let mut tw = FcWriter::new();
        Transaction::default().fc_encode(&mut tw).unwrap();
        let valid_trx = tw.into_bytes();
        mem[16..32].copy_from_slice(&42u128.to_le_bytes());
        mem[64..64 + valid_trx.len()].copy_from_slice(&valid_trx);

        // Before DISABLE_DEFERRED_TRXS_STAGE_1: send_deferred schedules and cancel_deferred returns 1
        rt.dispatch(
            "send_deferred",
            &[16, alice.as_u64(), 64, valid_trx.len() as u64, 0],
            Some(&mut mem),
        )
        .unwrap();
        assert!(rt.backend().deferred_transactions.contains_key(&42));
        let cancelled = rt
            .dispatch("cancel_deferred", &[16], Some(&mut mem))
            .unwrap();
        assert_eq!(cancelled, Some(1));
        assert!(rt.backend().deferred_transactions.is_empty());

        // Activate DISABLE_DEFERRED_TRXS_STAGE_1: send_deferred becomes exact Spring no-op
        // (even in read_only mode!) and cancel_deferred returns 0 without mutating state.
        rt.backend_mut()
            .activated_features
            .insert(DISABLE_DEFERRED_TRXS_STAGE_1_DIGEST);
        rt.backend_mut().read_only = true;
        rt.dispatch(
            "send_deferred",
            &[16, alice.as_u64(), 64, valid_trx.len() as u64, 0],
            Some(&mut mem),
        )
        .unwrap();
        assert!(rt.backend().deferred_transactions.is_empty());
        assert_eq!(
            rt.dispatch("cancel_deferred", &[16], Some(&mut mem))
                .unwrap(),
            Some(0)
        );
        // Malformed transaction STILL fails unpacking even when stage 1 is active!
        mem[200..202].copy_from_slice(&[0xFF, 0xFF]);
        assert!(
            rt.dispatch(
                "send_deferred",
                &[16, alice.as_u64(), 200, 2, 0],
                Some(&mut mem)
            )
            .is_err()
        );
        rt.backend_mut().read_only = false;

        // sha3: NIST SHA3-256("abc") vs Keccak-256("abc") (keccak == 1 strictly!)
        mem[300..303].copy_from_slice(b"abc");
        rt.dispatch("sha3", &[300, 3, 400, 32, 0], Some(&mut mem))
            .unwrap();
        assert_eq!(
            hex::encode(&mem[400..432]),
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
        );
        rt.dispatch("sha3", &[300, 3, 400, 32, 1], Some(&mut mem))
            .unwrap();
        assert_eq!(
            hex::encode(&mem[400..432]),
            "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
        );
        // keccak == 2 MUST behave as NIST SHA3-256 (Spring: `bool _keccak = keccak == 1`)!
        rt.dispatch("sha3", &[300, 3, 400, 32, 2], Some(&mut mem))
            .unwrap();
        assert_eq!(
            hex::encode(&mem[400..432]),
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
        );
        // Aliasing spans rejected per core_precondition
        assert!(
            rt.dispatch("sha3", &[300, 3, 301, 32, 0], Some(&mut mem))
                .is_err()
        );

        // blake2_f: Spring crypto_primitives_tests.cpp test2 (12 rounds, "abc", final=1)
        let state = hex::decode("48c9bdf267e6096a3ba7ca8485ae67bb2bf894fe72f36e3cf1361d5f3af54fa5d182e6ad7f520e511f6c3e2b8c68059b6bbd41fbabd9831f79217e1319cde05b").unwrap();
        let mut msg = [0u8; 128];
        msg[0..3].copy_from_slice(b"abc");
        let t0 = 3u64.to_le_bytes();
        let t1 = 0u64.to_le_bytes();
        mem[500..564].copy_from_slice(&state);
        mem[600..728].copy_from_slice(&msg);
        mem[800..808].copy_from_slice(&t0);
        mem[816..824].copy_from_slice(&t1);
        let rc = rt
            .dispatch(
                "blake2_f",
                &[12, 500, 64, 600, 128, 800, 8, 816, 8, 1, 900, 64],
                Some(&mut mem),
            )
            .unwrap();
        assert_eq!(rc, Some(0));
        assert_eq!(
            hex::encode(&mem[900..964]),
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
        );

        // mod_exp: 3^(p-1) mod p == 1 (Spring crypto_primitives_tests.cpp test1)
        let base = [3u8];
        let exp = hex::decode("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2e")
            .unwrap();
        let modulus =
            hex::decode("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f")
                .unwrap();
        mem[1000..1001].copy_from_slice(&base);
        mem[1020..1052].copy_from_slice(&exp);
        mem[1100..1132].copy_from_slice(&modulus);
        let rc = rt
            .dispatch(
                "mod_exp",
                &[1000, 1, 1020, 32, 1100, 32, 1200, 32],
                Some(&mut mem),
            )
            .unwrap();
        assert_eq!(rc, Some(0));
        assert_eq!(
            hex::encode(&mem[1200..1232]),
            "0000000000000000000000000000000000000000000000000000000000000001"
        );

        // get_parameters_packed / set_parameters_packed / preactivate_feature
        mem[1300..1304].copy_from_slice(&[1, 2, 3, 4]);
        rt.dispatch("set_parameters_packed", &[1300, 4], Some(&mut mem))
            .unwrap();
        assert_eq!(
            rt.dispatch("get_parameters_packed", &[1310, 0, 1320, 0], Some(&mut mem))
                .unwrap(),
            Some(4)
        );
        assert_eq!(
            rt.dispatch("get_parameters_packed", &[1310, 0, 1320, 4], Some(&mut mem))
                .unwrap(),
            Some(4)
        );
        assert_eq!(&mem[1320..1324], &[1, 2, 3, 4]);
        // Undersized non-zero buffer errors
        assert!(
            rt.dispatch("get_parameters_packed", &[1310, 0, 1320, 3], Some(&mut mem))
                .is_err()
        );

        // preactivate_feature records feature and rejects duplicate
        mem[1400..1432].fill(0xAB);
        rt.dispatch("preactivate_feature", &[1400], Some(&mut mem))
            .unwrap();
        assert_eq!(rt.backend().preactivated_features.len(), 1);
        assert!(
            rt.dispatch("preactivate_feature", &[1400], Some(&mut mem))
                .is_err()
        );
    }

    #[test]
    fn all_197_host_intrinsics_are_wired_with_zero_dispatch_fallbacks() {
        use crate::registry::HOST_INTRINSICS;

        let alice = Name::from_str("alice").unwrap();
        let mut backend = InMemoryHostBackend::new(alice);
        backend.privileged_receiver = true;
        let mut rt = HostRuntime::new(backend);
        let mut mem = vec![0u8; 4096];

        // Distinct non-aliasing offsets for multi-span intrinsics
        let args = [64u64, 0, 128, 0, 192, 0, 256, 0, 320, 0, 384, 0];
        let mut missing_in_dispatch = Vec::new();
        for item in &HOST_INTRINSICS {
            let res = rt.dispatch(item.name, &args, Some(&mut mem));
            // Only defaulted backend methods (auth/trx/secondary-non-idx64) may return
            // UnimplementedIntrinsic — NEVER the 20 newly-wired crypto/BLS/deferred/params ops!
            if let Err(HostError::UnimplementedIntrinsic { name }) = res {
                let expected_backend_default = matches!(
                    name,
                    "check_transaction_authorization"
                        | "check_permission_authorization"
                        | "get_permission_last_used"
                        | "get_account_creation_time"
                        | "read_transaction"
                        | "transaction_size"
                        | "expiration"
                        | "tapos_block_num"
                        | "tapos_block_prefix"
                        | "get_action"
                        | "get_context_free_data"
                        | "set_finalizers"
                ) || name.starts_with("in_memory_sec_");
                if !expected_backend_default {
                    missing_in_dispatch.push(item.name);
                }
            }
        }
        assert!(
            missing_in_dispatch.is_empty(),
            "intrinsics still hitting dispatch fallback: {missing_in_dispatch:?}"
        );
    }

    #[test]
    fn call_host_id_and_dispatch_id_match_string_dispatch_and_fast_paths() {
        use antelope_crypto::sign_r1_compact;
        use antelope_primitives::VarUint32;

        use crate::backend::CodeHashInfo;
        use crate::registry::{ALL_INTRINSIC_IDS, UNKNOWN_INTRINSIC_ID};

        let alice = Name::from_str("alice").unwrap();
        let bob = Name::from_str("bob").unwrap();
        let mut backend = InMemoryHostBackend::new(alice);
        backend.action_data = b"hello-fast-path".to_vec();
        backend.active_producers = vec![alice, bob];
        backend.code_hashes.insert(
            alice,
            CodeHashInfo {
                code_sequence: 42,
                code_hash: Checksum256([0x5Au8; 32]),
                vm_type: 0,
                vm_version: 1,
            },
        );
        let mut rt = HostRuntime::new(backend);
        let mut mem = vec![0u8; 8192];

        // 1. Direct `call_host_id` fast path (read_action_data + action_data_size + current_receiver)
        let sz = rt
            .call_host_id(
                IntrinsicId::ActionDataSize.as_u16(),
                "",
                &[],
                Some(&mut mem),
            )
            .unwrap();
        assert_eq!(sz, Some(15));
        let n = rt
            .call_host_id(
                IntrinsicId::ReadActionData.as_u16(),
                "",
                &[64, 32],
                Some(&mut mem),
            )
            .unwrap();
        assert_eq!(n, Some(15));
        assert_eq!(&mem[64..79], b"hello-fast-path");

        // 2. Sentinel `UNKNOWN_INTRINSIC_ID` falls back to symbol resolution and preserves errors
        let recv = rt
            .call_host_id(
                UNKNOWN_INTRINSIC_ID,
                "current_receiver",
                &[],
                Some(&mut mem),
            )
            .unwrap();
        assert_eq!(recv, Some(alice.as_u64()));
        assert!(
            rt.call_host_id(
                UNKNOWN_INTRINSIC_ID,
                "totally_unknown_fn",
                &[],
                Some(&mut mem)
            )
            .is_err()
        );

        // 3. `None` memory section traps identically via `call_host_id`
        assert!(matches!(
            rt.call_host_id(IntrinsicId::ReadActionData.as_u16(), "", &[0, 0], None),
            Err(TrapKind::MemoryOutOfBounds { offset: 0, len: 0 })
        ));

        // 4. Context-free & privileged preconditions enforced identically via `dispatch_id`
        rt.backend_mut().context_free = true;
        assert!(matches!(
            rt.dispatch_id(IntrinsicId::DbFindI64, &[0, 0, 0, 0], Some(&mut mem)),
            Err(HostError::ContextFreeViolation { ref name }) if name == "db_find_i64"
        ));
        rt.backend_mut().context_free = false;
        assert!(matches!(
            rt.dispatch_id(
                IntrinsicId::SetPrivileged,
                &[alice.as_u64(), 1],
                Some(&mut mem)
            ),
            Err(HostError::PrivilegedRequired { ref name, .. }) if name == "set_privileged"
        ));

        // 5. `get_code_hash` 43-byte stack-encoded payload matches exact `FcWriter` output
        let code_hash_len = rt
            .dispatch_id(
                IntrinsicId::GetCodeHash,
                &[alice.as_u64(), 0, 256, 64],
                Some(&mut mem),
            )
            .unwrap();
        assert_eq!(code_hash_len, Some(43));
        let mut expected_w = FcWriter::new();
        VarUint32(0).fc_encode(&mut expected_w).unwrap();
        42u64.fc_encode(&mut expected_w).unwrap();
        Checksum256([0x5Au8; 32])
            .fc_encode(&mut expected_w)
            .unwrap();
        expected_w.write_u8(0);
        expected_w.write_u8(1);
        assert_eq!(&mem[256..299], expected_w.into_bytes().as_slice());

        // 6. `get_active_producers` direct write handles both full and partial buffers
        let full_len = rt
            .dispatch_id(IntrinsicId::GetActiveProducers, &[512, 16], Some(&mut mem))
            .unwrap();
        assert_eq!(full_len, Some(16));
        assert_eq!(&mem[512..520], &alice.as_u64().to_le_bytes());
        assert_eq!(&mem[520..528], &bob.as_u64().to_le_bytes());
        let partial_len = rt
            .dispatch_id(IntrinsicId::GetActiveProducers, &[600, 11], Some(&mut mem))
            .unwrap();
        assert_eq!(partial_len, Some(11));
        assert_eq!(&mem[600..608], &alice.as_u64().to_le_bytes());
        assert_eq!(&mem[608..611], &bob.as_u64().to_le_bytes()[..3]);

        // 7. Zero-alloc R1 `recover_key` + `assert_recover_key` fast path
        let r1_secret = [0x22u8; 32];
        let digest = Checksum256([0x33u8; 32]);
        let r1_sig = sign_r1_compact(&r1_secret, &digest).unwrap();
        let mut sig_w = FcWriter::new();
        WireSignature::R1(r1_sig).fc_encode(&mut sig_w).unwrap();
        let packed_r1 = sig_w.into_bytes();
        mem[1000..1032].copy_from_slice(&digest.0);
        mem[1100..1100 + packed_r1.len()].copy_from_slice(&packed_r1);
        let pub_len = rt
            .dispatch_id(
                IntrinsicId::RecoverKey,
                &[1000, 1100, packed_r1.len() as u64, 1200, 64],
                Some(&mut mem),
            )
            .unwrap();
        assert_eq!(pub_len, Some(34));
        assert_eq!(mem[1200], 1); // R1 tag
        rt.dispatch_id(
            IntrinsicId::AssertRecoverKey,
            &[1000, 1100, packed_r1.len() as u64, 1200, 34],
            Some(&mut mem),
        )
        .unwrap();
        // Flip 1 byte of expected key -> mismatch error
        mem[1205] ^= 0x01;
        assert!(matches!(
            rt.dispatch_id(
                IntrinsicId::AssertRecoverKey,
                &[1000, 1100, packed_r1.len() as u64, 1200, 34],
                Some(&mut mem),
            ),
            Err(HostError::Crypto { .. })
        ));

        // 8. `sha256` (> 1024B multi-chunk) and `sha3` (multi-block + exact RATE=136 boundary)
        let big_len = 2500usize;
        for (i, b) in mem[2000..2000 + big_len].iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(31).wrapping_add(7);
        }
        rt.dispatch_id(
            IntrinsicId::Sha256,
            &[2000, big_len as u64, 5000],
            Some(&mut mem),
        )
        .unwrap();
        use sha2::{Digest as _, Sha256};
        let expected_sha256: [u8; 32] = Sha256::digest(&mem[2000..2000 + big_len]).into();
        assert_eq!(&mem[5000..5032], &expected_sha256);

        // `sha3` exact 136-byte rate boundary vs reference keccak256
        rt.dispatch_id(IntrinsicId::Sha3, &[2000, 136, 5100, 32, 1], Some(&mut mem))
            .unwrap();
        let expected_keccak = antelope_crypto::keccak256(&mem[2000..2136]);
        assert_eq!(&mem[5100..5132], expected_keccak.as_bytes());

        // `sha3` 135-byte (RATE - 1) padding boundary where 0x01 and 0x80 share last byte
        rt.dispatch_id(IntrinsicId::Sha3, &[2000, 135, 5200, 32, 1], Some(&mut mem))
            .unwrap();
        let expected_keccak_135 = antelope_crypto::keccak256(&mem[2000..2135]);
        assert_eq!(&mem[5200..5232], expected_keccak_135.as_bytes());

        // 9. Every single one of all 199 IntrinsicIds is wired in `dispatch_id`
        rt.backend_mut().privileged_receiver = true;
        let args = [64u64, 0, 128, 0, 192, 0, 256, 0, 320, 0, 384, 0];
        for &id in &ALL_INTRINSIC_IDS {
            let res = rt.dispatch_id(id, &args, Some(&mut mem));
            if let Err(HostError::UnimplementedIntrinsic { name }) = res {
                let expected_backend_default = matches!(
                    name,
                    "check_transaction_authorization"
                        | "check_permission_authorization"
                        | "get_permission_last_used"
                        | "get_account_creation_time"
                        | "read_transaction"
                        | "transaction_size"
                        | "expiration"
                        | "tapos_block_num"
                        | "tapos_block_prefix"
                        | "get_action"
                        | "get_context_free_data"
                        | "set_finalizers"
                ) || name.starts_with("in_memory_sec_");
                assert!(
                    expected_backend_default,
                    "unexpected dispatch fallback for {id:?} ({name})"
                );
            }
        }
    }

    #[test]
    fn modern_crypto_v1_gate_blocks_when_inactive_and_verifies_all_three_when_active() {
        use antelope_crypto::sha256;

        use crate::builtins::MAX_MODERN_CRYPTO_MESSAGE_LEN;
        use crate::registry::{ActivationGate, UNKNOWN_INTRINSIC_ID};

        let alice = Name::from_str("alice").unwrap();
        let mut mem = vec![0u8; 65_536];

        // -----------------------------------------------------------------
        // 1. Default Legacy (0, 0) runtime (ModernCryptoV1 INACTIVE) MUST trap
        //    on all 3 intrinsics via both `dispatch` and `HostContext::call_host_id`.
        // -----------------------------------------------------------------
        let mut legacy_rt = HostRuntime::new(InMemoryHostBackend::new(alice));
        assert!(!legacy_rt.is_modern_crypto_v1_active());
        for name in ["ed25519_verify", "schnorr_bip340_verify", "p256_verify"] {
            let err = legacy_rt
                .dispatch(name, &[0, 0, 0, 0, 0, 0], Some(&mut mem))
                .expect_err("inactive ModernCryptoV1 must reject");
            assert_eq!(
                err,
                HostError::FeatureGateInactive {
                    gate: ActivationGate::ModernCryptoV1,
                    name,
                }
            );
            let trap = legacy_rt
                .call_host_id(
                    UNKNOWN_INTRINSIC_ID,
                    name,
                    &[0, 0, 0, 0, 0, 0],
                    Some(&mut mem),
                )
                .expect_err("HostContext must trap when ModernCryptoV1 is inactive");
            assert!(
                matches!(trap, TrapKind::HostAbort { .. }),
                "expected TrapKind::HostAbort for inactive {name}, got {trap:?}"
            );
        }

        // -----------------------------------------------------------------
        // 2. Modern Profile (0, 1) runtime with ModernCryptoV1 ACTIVE
        // -----------------------------------------------------------------
        let mut backend = InMemoryHostBackend::new(alice);
        backend.modern_crypto_v1_active = true;
        backend.context_free = true; // Verify all 3 are permitted in context-free actions.
        let mut rt = HostRuntime::new(backend);
        assert!(rt.is_modern_crypto_v1_active());

        // 2a. Ed25519 (RFC 8032 Section 7.1 TEST 2: msg = [0x72])
        let ed_pub =
            hex::decode("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
                .unwrap();
        let ed_msg = [0x72u8];
        let ed_sig = hex::decode(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
             085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        )
        .unwrap();
        mem[64..65].copy_from_slice(&ed_msg);
        mem[128..192].copy_from_slice(&ed_sig);
        mem[256..288].copy_from_slice(&ed_pub);

        let rc_fail = u64::from((-1i32) as u32);
        assert_eq!(
            rt.call_host_id(
                UNKNOWN_INTRINSIC_ID,
                "ed25519_verify",
                &[64, 1, 128, 64, 256, 32],
                Some(&mut mem),
            )
            .unwrap(),
            Some(0)
        );
        // Tampered sig -> -1
        mem[130] ^= 0x01;
        assert_eq!(
            rt.dispatch("ed25519_verify", &[64, 1, 128, 64, 256, 32], Some(&mut mem))
                .unwrap(),
            Some(rc_fail)
        );
        mem[130] ^= 0x01;
        // Wrong sig len / wrong pub len -> -1
        assert_eq!(
            rt.dispatch("ed25519_verify", &[64, 1, 128, 63, 256, 32], Some(&mut mem))
                .unwrap(),
            Some(rc_fail)
        );
        assert_eq!(
            rt.dispatch("ed25519_verify", &[64, 1, 128, 64, 256, 31], Some(&mut mem))
                .unwrap(),
            Some(rc_fail)
        );
        // Small-order identity key -> -1
        mem[320..352].fill(0);
        mem[320] = 0x01;
        assert_eq!(
            rt.dispatch("ed25519_verify", &[64, 1, 128, 64, 320, 32], Some(&mut mem))
                .unwrap(),
            Some(rc_fail)
        );
        // Non-empty aliasing spans trap cleanly (`core_precondition`).
        assert!(matches!(
            rt.dispatch(
                "ed25519_verify",
                &[128, 1, 128, 64, 256, 32],
                Some(&mut mem)
            ),
            Err(HostError::Execution { .. })
        ));
        // OOB pointer -> clean TrapKind::MemoryOutOfBounds
        assert!(matches!(
            rt.call_host_id(
                UNKNOWN_INTRINSIC_ID,
                "ed25519_verify",
                &[65_530, 16, 128, 64, 256, 32],
                Some(&mut mem),
            ),
            Err(TrapKind::MemoryOutOfBounds { .. })
        ));
        assert!(matches!(
            rt.call_host_id(
                UNKNOWN_INTRINSIC_ID,
                "ed25519_verify",
                &[64, 1, 128, 64, 256, 32],
                None,
            ),
            Err(TrapKind::MemoryOutOfBounds { .. })
        ));

        // 2b. BIP-340 Schnorr (Official Bitcoin Taproot Vector 1)
        let bip_pub =
            hex::decode("DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659")
                .unwrap();
        let bip_msg =
            hex::decode("243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89")
                .unwrap();
        let bip_sig = hex::decode(
            "6896BD60EEAE296DB48A229FF71DFE071BDE413E6D43F917DC8DCF8C78DE3341\
             8906D11AC976ABCCB20B091292BFF4EA897EFCB639EA871CFA95F6DE339E4B0A",
        )
        .unwrap();
        mem[512..544].copy_from_slice(&bip_msg);
        mem[576..640].copy_from_slice(&bip_sig);
        mem[640..672].copy_from_slice(&bip_pub);

        assert_eq!(
            rt.call_host_id(
                UNKNOWN_INTRINSIC_ID,
                "schnorr_bip340_verify",
                &[512, 32, 576, 64, 640, 32],
                Some(&mut mem),
            )
            .unwrap(),
            Some(1)
        );
        // Wrong message -> 0
        mem[512] ^= 0x01;
        assert_eq!(
            rt.dispatch(
                "schnorr_bip340_verify",
                &[512, 32, 576, 64, 640, 32],
                Some(&mut mem),
            )
            .unwrap(),
            Some(0)
        );
        mem[512] ^= 0x01;
        // Invalid s == n (BIP-340 vector 13) -> 0
        let bip_sig_s_ge_n = hex::decode(
            "6CFF5C3BA86C69EA4B7376F31A9BCB4F74C1976089B2D9963DA2E5543E177769\
             FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141",
        )
        .unwrap();
        mem[704..768].copy_from_slice(&bip_sig_s_ge_n);
        assert_eq!(
            rt.dispatch(
                "schnorr_bip340_verify",
                &[512, 32, 704, 64, 640, 32],
                Some(&mut mem),
            )
            .unwrap(),
            Some(0)
        );
        // Wrong lengths -> 0
        assert_eq!(
            rt.dispatch(
                "schnorr_bip340_verify",
                &[512, 32, 576, 63, 640, 32],
                Some(&mut mem),
            )
            .unwrap(),
            Some(0)
        );
        // OOB pointer -> clean TrapKind::MemoryOutOfBounds
        assert!(matches!(
            rt.call_host_id(
                UNKNOWN_INTRINSIC_ID,
                "schnorr_bip340_verify",
                &[512, 32, 65_500, 64, 640, 32],
                Some(&mut mem),
            ),
            Err(TrapKind::MemoryOutOfBounds { .. })
        ));

        // 2c. NIST P-256 ECDSA (RFC 6979 Appendix A.2.5: 33B compressed & 65B uncompressed, both s; 0 = valid, -1 = invalid)
        let p256_pub_uncomp = hex::decode(
            "04\
             60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6\
             7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299",
        )
        .unwrap();
        let p256_pub_comp =
            hex::decode("0360fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6")
                .unwrap();
        let p256_digest_test = sha256(b"test");
        let p256_sig_low_s = hex::decode(
            "f1abb023518351cd71d881567b1ea663ed3efcf6c5132b354f28d3b0b7d38367\
             019f4113742a2b14bd25926b49c649155f267e60d3814b4c0cc84250e46f0083",
        )
        .unwrap();
        let p256_digest_sample = sha256(b"sample");
        let p256_sig_high_s = hex::decode(
            "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716\
             f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8",
        )
        .unwrap();
        mem[1024..1056].copy_from_slice(p256_digest_test.as_bytes());
        mem[1088..1152].copy_from_slice(&p256_sig_low_s);
        mem[1152..1185].copy_from_slice(&p256_pub_comp);
        mem[1216..1281].copy_from_slice(&p256_pub_uncomp);
        mem[1312..1344].copy_from_slice(p256_digest_sample.as_bytes());
        mem[1344..1408].copy_from_slice(&p256_sig_high_s);

        // 33-byte compressed pubkey -> 0
        assert_eq!(
            rt.call_host_id(
                UNKNOWN_INTRINSIC_ID,
                "p256_verify",
                &[1024, 32, 1088, 64, 1152, 33],
                Some(&mut mem),
            )
            .unwrap(),
            Some(0)
        );
        // 65-byte uncompressed pubkey -> 0
        assert_eq!(
            rt.call_host_id(
                UNKNOWN_INTRINSIC_ID,
                "p256_verify",
                &[1024, 32, 1088, 64, 1216, 65],
                Some(&mut mem),
            )
            .unwrap(),
            Some(0)
        );
        // High-S signature (WebAuthn authenticators do not normalize s) -> 0
        assert_eq!(
            rt.dispatch(
                "p256_verify",
                &[1312, 32, 1344, 64, 1152, 33],
                Some(&mut mem),
            )
            .unwrap(),
            Some(0)
        );
        // Tampered digest -> -1
        mem[1024] ^= 0x01;
        assert_eq!(
            rt.dispatch(
                "p256_verify",
                &[1024, 32, 1088, 64, 1152, 33],
                Some(&mut mem),
            )
            .unwrap(),
            Some(u64::from((-1i32) as u32))
        );
        mem[1024] ^= 0x01;
        // Wrong digest / pub lengths -> -1
        assert_eq!(
            rt.dispatch(
                "p256_verify",
                &[1024, 31, 1088, 64, 1152, 33],
                Some(&mut mem),
            )
            .unwrap(),
            Some(u64::from((-1i32) as u32))
        );
        assert_eq!(
            rt.dispatch(
                "p256_verify",
                &[1024, 32, 1088, 64, 1216, 64],
                Some(&mut mem),
            )
            .unwrap(),
            Some(u64::from((-1i32) as u32))
        );
        // OOB pointer -> clean TrapKind::MemoryOutOfBounds
        assert!(matches!(
            rt.call_host_id(
                UNKNOWN_INTRINSIC_ID,
                "p256_verify",
                &[1024, 32, 1088, 64, 65_520, 33],
                Some(&mut mem),
            ),
            Err(TrapKind::MemoryOutOfBounds { .. })
        ));

        // 3. Oversized message buffer cap (> 64 KiB):
        //    - `ed25519_verify` returns -1 (no trap, matching Spring/alcor-chain).
        //    - `schnorr_bip340_verify` traps cleanly with HostError::Crypto.
        let mut big_mem = vec![0u8; 131_072];
        assert_eq!(
            rt.dispatch(
                "ed25519_verify",
                &[
                    0,
                    (MAX_MODERN_CRYPTO_MESSAGE_LEN + 1) as u64,
                    70_000,
                    64,
                    70_128,
                    32,
                ],
                Some(&mut big_mem),
            )
            .expect("oversized ed25519_verify returns -1"),
            Some(rc_fail)
        );
        assert!(matches!(
            rt.dispatch(
                "schnorr_bip340_verify",
                &[
                    0,
                    (MAX_MODERN_CRYPTO_MESSAGE_LEN + 1) as u64,
                    70_000,
                    64,
                    70_128,
                    32
                ],
                Some(&mut big_mem),
            ),
            Err(HostError::Crypto { .. })
        ));
        // Overlapping spans trap before any length rule, for each of the three functions
        // and for each pair of arguments.
        for name in ["ed25519_verify", "schnorr_bip340_verify", "p256_verify"] {
            for args in [
                [0, (MAX_MODERN_CRYPTO_MESSAGE_LEN + 1) as u64, 0, 64, 0, 32],
                [0, 32, 16, 64, 1000, 32],
                [0, 32, 1000, 64, 1063, 32],
                [1031, 32, 2000, 64, 1000, 32],
            ] {
                assert!(
                    matches!(
                        rt.dispatch(name, &args, Some(&mut big_mem)),
                        Err(HostError::Execution { .. })
                    ),
                    "{name} {args:?}"
                );
            }
            // Adjacent spans and empty spans do not overlap.
            for args in [[0, 32, 32, 64, 96, 32], [0, 0, 0, 64, 64, 32]] {
                assert!(
                    !matches!(
                        rt.dispatch(name, &args, Some(&mut big_mem)),
                        Err(HostError::Execution { .. })
                    ),
                    "{name} {args:?}"
                );
            }
        }

        // 4. Empty-message vectors (RFC 8032 TEST 1 & BIP-340 Vector 15), u32::MAX wraparound
        //    OOB traps, deadline trap, short args slice, and runtime override toggle.
        let ed_empty_pub =
            hex::decode("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
                .unwrap();
        let ed_empty_sig = hex::decode(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        )
        .unwrap();
        mem[2048..2112].copy_from_slice(&ed_empty_sig);
        mem[2112..2144].copy_from_slice(&ed_empty_pub);
        assert_eq!(
            rt.dispatch(
                "ed25519_verify",
                &[0, 0, 2048, 64, 2112, 32],
                Some(&mut mem)
            )
            .unwrap(),
            Some(0)
        );

        let bip_v15_pub =
            hex::decode("778CAA53B4393AC467774D09497A87224BF9FAB6F6E68B23086497324D6FD117")
                .unwrap();
        let bip_v15_sig = hex::decode(
            "71535DB165ECD9FBBC046E5FFAEA61186BB6AD436732FCCC25291A55895464CF\
             6069CE26BF03466228F19A3A62DB8A649F2D560FAC652827D1AF0574E427AB63",
        )
        .unwrap();
        mem[2200..2264].copy_from_slice(&bip_v15_sig);
        mem[2264..2296].copy_from_slice(&bip_v15_pub);
        assert_eq!(
            rt.dispatch(
                "schnorr_bip340_verify",
                &[0, 0, 2200, 64, 2264, 32],
                Some(&mut mem),
            )
            .unwrap(),
            Some(1)
        );

        // u32::MAX wraparound pointers trap cleanly across all 3 intrinsics (zero panics).
        for name in ["ed25519_verify", "schnorr_bip340_verify", "p256_verify"] {
            assert!(matches!(
                rt.call_host_id(
                    UNKNOWN_INTRINSIC_ID,
                    name,
                    &[u64::from(u32::MAX), 1, 128, 64, 256, 32],
                    Some(&mut mem),
                ),
                Err(TrapKind::MemoryOutOfBounds { .. })
            ));
        }

        // Deadline exceeded traps cleanly with TrapKind::DeadlineExceeded.
        rt.backend_mut().deadline_exceeded = true;
        assert!(matches!(
            rt.call_host_id(
                UNKNOWN_INTRINSIC_ID,
                "p256_verify",
                &[1024, 32, 1088, 64, 1152, 33],
                Some(&mut mem),
            ),
            Err(TrapKind::DeadlineExceeded)
        ));
        rt.backend_mut().deadline_exceeded = false;

        // Short args slice never panics; runtime override can force-disable cleanly.
        assert!(matches!(
            rt.dispatch("ed25519_verify", &[0, 1, 2], Some(&mut mem)),
            Err(HostError::Execution { .. })
        ));
        rt.set_modern_crypto_v1(false);
        assert!(!rt.is_modern_crypto_v1_active());
        assert!(matches!(
            rt.dispatch(
                "p256_verify",
                &[1024, 32, 1088, 64, 1152, 33],
                Some(&mut mem)
            ),
            Err(HostError::FeatureGateInactive {
                gate: ActivationGate::ModernCryptoV1,
                name: "p256_verify",
            })
        ));
        // Builder `with_modern_crypto_v1(true)` enables even on a default legacy backend.
        let mut builder_rt =
            HostRuntime::new(InMemoryHostBackend::new(alice)).with_modern_crypto_v1(true);
        assert_eq!(
            builder_rt
                .dispatch(
                    "p256_verify",
                    &[1024, 32, 1088, 64, 1152, 33],
                    Some(&mut mem)
                )
                .unwrap(),
            Some(0)
        );
    }

    /// Minimal wrapper backend overriding `get_action_bytes`, `get_context_free_data`, and
    /// all 5 secondary-index `lowerbound`/`upperbound` queries so PRR-024/025/028 tests exercise
    /// the exact `HostRuntime` dispatch paths without modifying `InMemoryHostBackend`.
    struct PrrTestBackend {
        inner: InMemoryHostBackend,
        cf_actions: Vec<Vec<u8>>,
        actions: Vec<Vec<u8>>,
        cfd: Vec<Vec<u8>>,
        sec_bound_hit: Option<(i32, u64, DbSecondaryKey)>,
    }

    impl PrrTestBackend {
        fn new(receiver: Name) -> Self {
            Self {
                inner: InMemoryHostBackend::new(receiver),
                cf_actions: Vec::new(),
                actions: Vec::new(),
                cfd: Vec::new(),
                sec_bound_hit: None,
            }
        }
    }

    impl HostBackend for PrrTestBackend {
        fn receiver(&self) -> Name {
            self.inner.receiver()
        }
        fn action_data(&self) -> &[u8] {
            self.inner.action_data()
        }
        fn set_action_return_value(&mut self, data: &[u8]) -> Result<(), HostError> {
            self.inner.set_action_return_value(data)
        }
        fn current_time_us(&self) -> u64 {
            self.inner.current_time_us()
        }
        fn publication_time_us(&self) -> u64 {
            self.inner.publication_time_us()
        }
        fn block_num(&self) -> u32 {
            self.inner.block_num()
        }
        fn sender(&self) -> Name {
            self.inner.sender()
        }
        fn is_feature_activated(&self, feature_digest: &Checksum256) -> bool {
            self.inner.is_feature_activated(feature_digest)
        }
        fn get_code_hash(&self, account: Name) -> Result<crate::backend::CodeHashInfo, HostError> {
            self.inner.get_code_hash(account)
        }
        fn is_context_free(&self) -> bool {
            self.inner.is_context_free()
        }
        fn is_privileged_receiver(&self) -> bool {
            self.inner.is_privileged_receiver()
        }
        fn require_auth(&mut self, account: Name) -> Result<(), HostError> {
            self.inner.require_auth(account)
        }
        fn require_auth2(&mut self, account: Name, permission: Name) -> Result<(), HostError> {
            self.inner.require_auth2(account, permission)
        }
        fn has_auth(&self, account: Name) -> bool {
            self.inner.has_auth(account)
        }
        fn require_recipient(&mut self, recipient: Name) -> Result<(), HostError> {
            self.inner.require_recipient(recipient)
        }
        fn is_account(&self, account: Name) -> bool {
            self.inner.is_account(account)
        }
        fn send_inline(&mut self, packed_action: &[u8]) -> Result<(), HostError> {
            self.inner.send_inline(packed_action)
        }
        fn send_context_free_inline(&mut self, packed_action: &[u8]) -> Result<(), HostError> {
            self.inner.send_context_free_inline(packed_action)
        }
        fn get_action_bytes(
            &self,
            action_type: u32,
            index: u32,
        ) -> Result<Option<Vec<u8>>, HostError> {
            let slice = match action_type {
                0 => &self.cf_actions,
                1 => &self.actions,
                _ => return Ok(None),
            };
            Ok(slice.get(index as usize).cloned())
        }
        fn get_context_free_data(&self, index: u32) -> Result<Option<Vec<u8>>, HostError> {
            Ok(self.cfd.get(index as usize).cloned())
        }
        fn get_active_producers(&self) -> Result<Vec<Name>, HostError> {
            self.inner.get_active_producers()
        }
        fn get_resource_limits(&self, account: Name) -> Result<(i64, i64, i64), HostError> {
            self.inner.get_resource_limits(account)
        }
        fn db_store_i64(
            &mut self,
            scope: Name,
            table: Name,
            payer: Name,
            id: u64,
            data: &[u8],
        ) -> Result<i32, HostError> {
            self.inner.db_store_i64(scope, table, payer, id, data)
        }
        fn db_update_i64(
            &mut self,
            iterator: i32,
            payer: Name,
            data: &[u8],
        ) -> Result<(), HostError> {
            self.inner.db_update_i64(iterator, payer, data)
        }
        fn db_remove_i64(&mut self, iterator: i32) -> Result<(), HostError> {
            self.inner.db_remove_i64(iterator)
        }
        fn db_get_i64(&self, iterator: i32) -> Result<Vec<u8>, HostError> {
            self.inner.db_get_i64(iterator)
        }
        fn db_next_i64(&mut self, iterator: i32) -> Result<(i32, Option<u64>), HostError> {
            self.inner.db_next_i64(iterator)
        }
        fn db_previous_i64(&mut self, iterator: i32) -> Result<(i32, Option<u64>), HostError> {
            self.inner.db_previous_i64(iterator)
        }
        fn db_find_i64(
            &mut self,
            code: Name,
            scope: Name,
            table: Name,
            id: u64,
        ) -> Result<i32, HostError> {
            self.inner.db_find_i64(code, scope, table, id)
        }
        fn db_lowerbound_i64(
            &mut self,
            code: Name,
            scope: Name,
            table: Name,
            id: u64,
        ) -> Result<i32, HostError> {
            self.inner.db_lowerbound_i64(code, scope, table, id)
        }
        fn db_upperbound_i64(
            &mut self,
            code: Name,
            scope: Name,
            table: Name,
            id: u64,
        ) -> Result<i32, HostError> {
            self.inner.db_upperbound_i64(code, scope, table, id)
        }
        fn db_end_i64(&mut self, code: Name, scope: Name, table: Name) -> Result<i32, HostError> {
            self.inner.db_end_i64(code, scope, table)
        }
        fn db_sec_store(
            &mut self,
            scope: Name,
            table: Name,
            payer: Name,
            id: u64,
            secondary: DbSecondaryKey,
        ) -> Result<i32, HostError> {
            self.inner.db_sec_store(scope, table, payer, id, secondary)
        }
        fn db_sec_update(
            &mut self,
            kind: DbSecondaryKind,
            iterator: i32,
            payer: Name,
            secondary: DbSecondaryKey,
        ) -> Result<(), HostError> {
            self.inner.db_sec_update(kind, iterator, payer, secondary)
        }
        fn db_sec_remove(&mut self, kind: DbSecondaryKind, iterator: i32) -> Result<(), HostError> {
            self.inner.db_sec_remove(kind, iterator)
        }
        fn db_sec_find_primary(
            &mut self,
            kind: DbSecondaryKind,
            code: Name,
            scope: Name,
            table: Name,
            primary: u64,
        ) -> Result<(i32, Option<DbSecondaryKey>), HostError> {
            self.inner
                .db_sec_find_primary(kind, code, scope, table, primary)
        }
        fn db_sec_find_secondary(
            &mut self,
            code: Name,
            scope: Name,
            table: Name,
            secondary: DbSecondaryKey,
        ) -> Result<(i32, Option<u64>), HostError> {
            self.inner
                .db_sec_find_secondary(code, scope, table, secondary)
        }
        fn db_sec_lowerbound(
            &mut self,
            _code: Name,
            _scope: Name,
            _table: Name,
            _secondary: DbSecondaryKey,
        ) -> Result<(i32, Option<(u64, DbSecondaryKey)>), HostError> {
            Ok(match self.sec_bound_hit {
                Some((itr, pk, sec)) => (itr, Some((pk, sec))),
                None => (-2, None),
            })
        }
        fn db_sec_upperbound(
            &mut self,
            _code: Name,
            _scope: Name,
            _table: Name,
            _secondary: DbSecondaryKey,
        ) -> Result<(i32, Option<(u64, DbSecondaryKey)>), HostError> {
            Ok(match self.sec_bound_hit {
                Some((itr, pk, sec)) => (itr, Some((pk, sec))),
                None => (-2, None),
            })
        }
        fn db_sec_end(
            &mut self,
            kind: DbSecondaryKind,
            code: Name,
            scope: Name,
            table: Name,
        ) -> Result<i32, HostError> {
            self.inner.db_sec_end(kind, code, scope, table)
        }
        fn db_sec_next(
            &mut self,
            kind: DbSecondaryKind,
            iterator: i32,
        ) -> Result<(i32, Option<u64>), HostError> {
            self.inner.db_sec_next(kind, iterator)
        }
        fn db_sec_previous(
            &mut self,
            kind: DbSecondaryKind,
            iterator: i32,
        ) -> Result<(i32, Option<u64>), HostError> {
            self.inner.db_sec_previous(kind, iterator)
        }
    }

    #[test]
    fn prr024_get_context_free_data_traps_in_normal_action_and_succeeds_in_cf_action() {
        let alice = Name::from_str("alice").unwrap();
        let mut backend = PrrTestBackend::new(alice);
        backend.cfd = vec![b"cfd-blob-0".to_vec()];
        let mut mem = vec![0u8; 4096];

        // 1. Normal (non-context-free) action MUST trap with ContextFreeViolation.
        backend.inner.context_free = false;
        let mut rt = HostRuntime::new(backend);
        assert!(matches!(
            rt.dispatch("get_context_free_data", &[0, 64, 32], Some(&mut mem)),
            Err(HostError::ContextFreeViolation { ref name }) if name == "get_context_free_data"
        ));
        assert!(matches!(
            rt.dispatch_id(
                IntrinsicId::GetContextFreeData,
                &[0, 64, 32],
                Some(&mut mem)
            ),
            Err(HostError::ContextFreeViolation { ref name }) if name == "get_context_free_data"
        ));

        // 2. Context-free action succeeds and reads CFD blob (and returns -1 for OOB index).
        rt.backend_mut().inner.context_free = true;
        let n = rt
            .dispatch("get_context_free_data", &[0, 64, 32], Some(&mut mem))
            .unwrap();
        assert_eq!(n, Some(10));
        assert_eq!(&mem[64..74], b"cfd-blob-0");
        assert_eq!(
            rt.dispatch("get_context_free_data", &[1, 64, 32], Some(&mut mem))
                .unwrap(),
            Some(u64::from((-1i32) as u32))
        );
    }

    #[test]
    fn prr025_get_action_traps_on_unknown_type_and_returns_neg1_on_oob_index() {
        let alice = Name::from_str("alice").unwrap();
        let mut backend = PrrTestBackend::new(alice);
        backend.cf_actions = vec![b"cf0".to_vec()];
        backend.actions = vec![b"act0".to_vec()];
        let mut rt = HostRuntime::new(backend);
        let mut mem = vec![0u8; 4096];

        // Valid types 0 and 1 return packed bytes on hit and -1 on OOB index.
        assert_eq!(
            rt.dispatch("get_action", &[0, 0, 64, 32], Some(&mut mem))
                .unwrap(),
            Some(3)
        );
        assert_eq!(&mem[64..67], b"cf0");
        assert_eq!(
            rt.dispatch("get_action", &[0, 1, 64, 32], Some(&mut mem))
                .unwrap(),
            Some(u64::from((-1i32) as u32))
        );
        assert_eq!(
            rt.dispatch("get_action", &[1, 0, 128, 32], Some(&mut mem))
                .unwrap(),
            Some(4)
        );
        assert_eq!(&mem[128..132], b"act0");
        assert_eq!(
            rt.dispatch("get_action", &[1, 9, 128, 32], Some(&mut mem))
                .unwrap(),
            Some(u64::from((-1i32) as u32))
        );

        // Any action_type outside {0, 1} MUST trap (matching Spring action_not_found_exception).
        for bad_type in [2u64, 3, 255, u64::from(u32::MAX)] {
            assert!(
                matches!(
                    rt.dispatch("get_action", &[bad_type, 0, 64, 32], Some(&mut mem)),
                    Err(HostError::Execution { ref reason }) if reason.contains("unknown action type")
                ),
                "expected trap for action_type={bad_type}"
            );
        }

        // Buffer bounds are still validated before action_type (eos-vm marshaling order).
        assert!(matches!(
            rt.dispatch("get_action", &[2, 0, 4090, 32], Some(&mut mem)),
            Err(HostError::Pointer(
                crate::memory::PointerError::OutOfBounds { .. }
            ))
        ));
    }

    #[test]
    fn prr026_get_active_producers_validates_len_times_8_bytes_and_copies_min_len() {
        let alice = Name::from_str("alice").unwrap();
        let mut backend = InMemoryHostBackend::new(alice);
        backend.active_producers = (1..=21u64).map(Name::from_raw).collect();
        let mut rt = HostRuntime::new(backend);
        let mut mem = vec![0u8; 4096];

        // 21 producers = 168 bytes. Buffer at 4096 - 200 has room for 168 bytes, NOT 168*8=1344!
        assert!(matches!(
            rt.dispatch("get_active_producers", &[4096 - 200, 168], Some(&mut mem)),
            Err(HostError::Pointer(
                crate::memory::PointerError::OutOfBounds { .. }
            ))
        ));

        // Length overflow: len > u32::MAX / 8 traps cleanly.
        let overflow_len = u64::from((u32::MAX / 8) + 1);
        assert!(matches!(
            rt.dispatch("get_active_producers", &[0, overflow_len], Some(&mut mem)),
            Err(HostError::Pointer(
                crate::memory::PointerError::LengthOverflow { .. }
            ))
        ));

        // Exact boundary: ptr = 4096 - 1344, len = 168 -> 168 * 8 == 1344 fits!
        // Copies 168 bytes (21 * 8) and returns 168.
        let start = 4096 - 1344;
        assert_eq!(
            rt.dispatch("get_active_producers", &[start as u64, 168], Some(&mut mem))
                .unwrap(),
            Some(168)
        );
        assert_eq!(
            u64::from_le_bytes(mem[start..start + 8].try_into().unwrap()),
            1
        );
        assert_eq!(
            u64::from_le_bytes(mem[start + 160..start + 168].try_into().unwrap()),
            21
        );

        // Partial copy quirk: len = 20 validates 20 * 8 = 160 bytes, copies min(20, 168) = 20 bytes.
        let p_start = 4096 - 160;
        mem[p_start..].fill(0xAA);
        assert_eq!(
            rt.dispatch(
                "get_active_producers",
                &[p_start as u64, 20],
                Some(&mut mem)
            )
            .unwrap(),
            Some(20)
        );
        assert_eq!(
            u64::from_le_bytes(mem[p_start..p_start + 8].try_into().unwrap()),
            1
        );
        assert_eq!(
            u64::from_le_bytes(mem[p_start + 8..p_start + 16].try_into().unwrap()),
            2
        );
        assert_eq!(&mem[p_start + 16..p_start + 20], &3u64.to_le_bytes()[..4]);
        // Byte 20 untouched!
        assert_eq!(mem[p_start + 20], 0xAA);

        // len = 0 at exact end-of-memory guard boundary returns total_bytes (168).
        assert_eq!(
            rt.dispatch("get_active_producers", &[4096, 0], Some(&mut mem))
                .unwrap(),
            Some(168)
        );
    }

    #[test]
    fn prr028_overlapping_misaligned_legacy_ptr_outputs_match_spring_writeback_order() {
        let alice = Name::from_str("alice").unwrap();
        let pk_val: u64 = 0x1122_3344_5566_7788;
        let sec64_val: u64 = 0xAABB_CCDD_EEFF_0011;
        let pk_b = pk_val.to_le_bytes();
        let sec64_b = sec64_val.to_le_bytes();

        // --- 1. db_idx64_lowerbound / upperbound: all 4 aligned/misaligned overlap cases ---
        for intr in ["db_idx64_lowerbound", "db_idx64_upperbound"] {
            let mut backend = PrrTestBackend::new(alice);
            backend.sec_bound_hit = Some((0, pk_val, DbSecondaryKey::Idx64(sec64_val)));
            let mut rt = HostRuntime::new(backend);
            let mut mem = vec![0u8; 8192];

            // Case A (PRR-028 report scenario): sec=0x1000 (aligned), pk=0x1004 (misaligned).
            // Aligned sec writes [0x1000..0x1008], then misaligned pk copies back [0x1004..0x100C].
            // Expected final bytes: sec_lo4 || pk(8).
            mem[0x1000..0x1010].fill(0);
            rt.dispatch(
                intr,
                &[
                    alice.as_u64(),
                    alice.as_u64(),
                    alice.as_u64(),
                    0x1000,
                    0x1004,
                ],
                Some(&mut mem),
            )
            .unwrap();
            assert_eq!(
                &mem[0x1000..0x1004],
                &sec64_b[0..4],
                "{intr} case A sec_lo4"
            );
            assert_eq!(&mem[0x1004..0x100C], &pk_b[0..8], "{intr} case A pk");

            // Case B: pk=0x1000 (aligned), sec=0x1004 (misaligned).
            // Aligned pk writes [0x1000..0x1008], then misaligned sec copies back [0x1004..0x100C].
            // Expected final bytes: pk_lo4 || sec(8).
            mem[0x1000..0x1010].fill(0);
            rt.dispatch(
                intr,
                &[
                    alice.as_u64(),
                    alice.as_u64(),
                    alice.as_u64(),
                    0x1004,
                    0x1000,
                ],
                Some(&mut mem),
            )
            .unwrap();
            assert_eq!(&mem[0x1000..0x1004], &pk_b[0..4], "{intr} case B pk_lo4");
            assert_eq!(&mem[0x1004..0x100C], &sec64_b[0..8], "{intr} case B sec");

            // Case C: both aligned and identical (sec=0x1000, pk=0x1000).
            // Callee writes primary then secondary -> secondary wins.
            mem[0x1000..0x1010].fill(0);
            rt.dispatch(
                intr,
                &[
                    alice.as_u64(),
                    alice.as_u64(),
                    alice.as_u64(),
                    0x1000,
                    0x1000,
                ],
                Some(&mut mem),
            )
            .unwrap();
            assert_eq!(
                &mem[0x1000..0x1008],
                &sec64_b[0..8],
                "{intr} case C both aligned"
            );

            // Case D: both misaligned (sec=0x1001, pk=0x1005).
            // Explicit destruction order in Spring database.cpp: secondary THEN primary -> primary wins!
            mem[0x1000..0x1010].fill(0);
            rt.dispatch(
                intr,
                &[
                    alice.as_u64(),
                    alice.as_u64(),
                    alice.as_u64(),
                    0x1001,
                    0x1005,
                ],
                Some(&mut mem),
            )
            .unwrap();
            assert_eq!(
                &mem[0x1001..0x1005],
                &sec64_b[0..4],
                "{intr} case D sec_lo4"
            );
            assert_eq!(&mem[0x1005..0x100D], &pk_b[0..8], "{intr} case D pk wins");
        }

        // --- 2. idx128 (alignof(uint128_t)==16) vs idx_long_double (alignof(float128_t)==8) ---
        // At ptr = 0x1008: uint128_t is MISALIGNED (0x1008 % 16 != 0), while uint64_t pk=0x1008
        // is ALIGNED (0x1008 % 8 == 0)! So for idx128, sec copies back AFTER pk (sec wins).
        // For idx_long_double, float128_t has alignof==8 (struct { uint64_t v[2]; }), so BOTH
        // 0x1008 (sec) and 0x1008 (pk) are ALIGNED -> callee writes pk then sec -> sec wins;
        // whereas with sec=0x1008 (aligned for float128_t!) and pk=0x100C (misaligned),
        // pk copies back AFTER sec -> pk wins on overlap!
        {
            let sec128_val: u128 = 0x0102_0304_0506_0708_090A_0B0C_0D0E_0F10;
            let sec128_b = sec128_val.to_le_bytes();
            let mut backend = PrrTestBackend::new(alice);
            backend.sec_bound_hit = Some((0, pk_val, DbSecondaryKey::Idx128(sec128_val)));
            let mut rt = HostRuntime::new(backend);
            let mut mem = vec![0u8; 8192];

            // sec=0x1008 (misaligned for u128!), pk=0x100C (misaligned for u64!):
            // Both misaligned -> destruction writes sec then pk -> pk overwrites [0x100C..0x1014]!
            rt.dispatch(
                "db_idx128_lowerbound",
                &[
                    alice.as_u64(),
                    alice.as_u64(),
                    alice.as_u64(),
                    0x1008,
                    0x100C,
                ],
                Some(&mut mem),
            )
            .unwrap();
            assert_eq!(&mem[0x1008..0x100C], &sec128_b[0..4]);
            assert_eq!(&mem[0x100C..0x1014], &pk_b[0..8]);
            assert_eq!(&mem[0x1014..0x1018], &sec128_b[12..16]);

            // sec=0x1008 (misaligned for u128!), pk=0x1010 (aligned for u64!):
            // Aligned pk writes [0x1010..0x1018], then misaligned sec writes [0x1008..0x1018] -> sec wins!
            mem[0x1000..0x1020].fill(0);
            rt.dispatch(
                "db_idx128_lowerbound",
                &[
                    alice.as_u64(),
                    alice.as_u64(),
                    alice.as_u64(),
                    0x1008,
                    0x1010,
                ],
                Some(&mut mem),
            )
            .unwrap();
            assert_eq!(&mem[0x1008..0x1018], &sec128_b[0..16]);
        }
        {
            // idx256 (legacy_span<uint128_t>, align=16): sec=0x1008 (misaligned!), pk=0x1020 (aligned)
            let sec256_val = [
                0x1111_2222_3333_4444_5555_6666_7777_8888u128,
                0x9999_AAAA_BBBB_CCCC_DDDD_EEEE_FFFF_0000u128,
            ];
            let mut sec256_b = [0u8; 32];
            sec256_b[0..16].copy_from_slice(&sec256_val[0].to_le_bytes());
            sec256_b[16..32].copy_from_slice(&sec256_val[1].to_le_bytes());
            let mut backend = PrrTestBackend::new(alice);
            backend.sec_bound_hit = Some((0, pk_val, DbSecondaryKey::Idx256(sec256_val)));
            let mut rt = HostRuntime::new(backend);
            let mut mem = vec![0u8; 8192];

            rt.dispatch(
                "db_idx256_lowerbound",
                &[
                    alice.as_u64(),
                    alice.as_u64(),
                    alice.as_u64(),
                    0x1008,
                    2,
                    0x1020,
                ],
                Some(&mut mem),
            )
            .unwrap();
            assert_eq!(&mem[0x1008..0x1028], &sec256_b);
        }
        {
            // idx_long_double (alignof(float128_t) == 8):
            // sec=0x1008 IS aligned (8-byte), pk=0x1010 IS aligned (8-byte) -> callee writes pk
            // then sec -> sec wins at [0x1010..0x1018].
            // With sec=0x1008 (aligned!) and pk=0x100C (misaligned!), aligned sec writes
            // [0x1008..0x1018], then misaligned pk copies back over [0x100C..0x1014]!
            let ld_val = [0x0102_0304_0506_0708u64, 0x3FFF_0000_0000_0000u64];
            let mut ld_b = [0u8; 16];
            ld_b[0..8].copy_from_slice(&ld_val[0].to_le_bytes());
            ld_b[8..16].copy_from_slice(&ld_val[1].to_le_bytes());
            let mut backend = PrrTestBackend::new(alice);
            backend.sec_bound_hit = Some((0, pk_val, DbSecondaryKey::IdxLongDouble(ld_val)));
            let mut rt = HostRuntime::new(backend);
            let mut mem = vec![0u8; 8192];

            rt.dispatch(
                "db_idx_long_double_upperbound",
                &[
                    alice.as_u64(),
                    alice.as_u64(),
                    alice.as_u64(),
                    0x1008,
                    0x100C,
                ],
                Some(&mut mem),
            )
            .unwrap();
            assert_eq!(&mem[0x1008..0x100C], &ld_b[0..4]);
            assert_eq!(&mem[0x100C..0x1014], &pk_b[0..8]);
            assert_eq!(&mem[0x1014..0x1018], &ld_b[12..16]);
        }

        // --- 3. get_resource_limits: overlapping misaligned/aligned (ram, net, cpu) ---
        {
            let mut backend = PrrTestBackend::new(alice);
            backend.inner.privileged_receiver = true;
            let ram: i64 = 0x1111_2222_3333_4444;
            let net: i64 = 0x5555_6666_7777_8888;
            let cpu: i64 = 0x2222_3333_4444_5555;
            backend.inner.resource_limits.insert(alice, (ram, net, cpu));
            let mut rt = HostRuntime::new(backend);
            let mut mem = vec![0u8; 8192];

            // ram=0x1004 (misaligned), net=0x1008 (aligned), cpu=0x1000 (aligned):
            // Aligned writes net [0x1008..0x1010] and cpu [0x1000..0x1008] run first;
            // misaligned ram copies back LAST over [0x1004..0x100C]!
            rt.dispatch(
                "get_resource_limits",
                &[alice.as_u64(), 0x1004, 0x1008, 0x1000],
                Some(&mut mem),
            )
            .unwrap();
            assert_eq!(&mem[0x1000..0x1004], &cpu.to_le_bytes()[0..4]);
            assert_eq!(&mem[0x1004..0x100C], &ram.to_le_bytes()[0..8]);
            assert_eq!(&mem[0x100C..0x1010], &net.to_le_bytes()[4..8]);

            // All 3 misaligned and overlapping: ram=0x1001, net=0x1005, cpu=0x1009.
            // Destruction order: ram, then net, then cpu!
            mem[0x1000..0x1020].fill(0);
            rt.dispatch(
                "get_resource_limits",
                &[alice.as_u64(), 0x1001, 0x1005, 0x1009],
                Some(&mut mem),
            )
            .unwrap();
            assert_eq!(&mem[0x1001..0x1005], &ram.to_le_bytes()[0..4]);
            assert_eq!(&mem[0x1005..0x1009], &net.to_le_bytes()[0..4]);
            assert_eq!(&mem[0x1009..0x1011], &cpu.to_le_bytes()[0..8]);
        }
    }
}
