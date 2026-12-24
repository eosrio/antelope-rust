//! Isolated, RAII-drop-guarded host context bridge for Wasmtime's `'static` `Store<T>`.
//!
//! # Why this tiny module exists
//! Wasmtime `51.0.0` requires `T: 'static` on `wasmtime::Store<T>` and `wasmtime::Linker<T>`,
//! and holds `&mut Store<T>` exclusively for the entire duration of `TypedFunc::call`.
//! Meanwhile, the frozen `WasmEngine::execute` trait accepts a non-`'static`
//! `&mut dyn HostContext` (e.g. `ApplyHostBackend<'a, B>` borrowing `&'a mut ChainState<B>`)
//! and passes WASM linear memory as a contiguous `&mut [u8]`.
//!
//! # Safety invariants (approved for human architect review under `ARCHITECTURE-RULES.md` §4)
//! 1. `ScopedHostSlot` is **ONLY** populated inside [`with_scoped_host`], which owns `&mut Store`
//!    exclusively on the calling thread and unconditionally clears the slot to `None` inside an
//!    RAII `Drop` guard on EVERY exit path (normal return, Wasmtime trap, or panic unwind).
//! 2. `in_host_call` enforces strict **non-reentrancy** (reset via its own RAII `Drop` guard) so
//!    `&mut dyn HostContext` can never be aliased across nested or reentrant calls.
//! 3. Linear memory is borrowed via Wasmtime's disjoint `Memory::data_and_store_mut(&mut caller)`,
//!    guaranteeing zero aliasing between WASM linear memory and `CachedStoreState` / `HostContext`.
//! 4. Whenever a `Store` is idle or pooled across threads, `ScopedHostSlot::is_empty()` is `true`
//!    (verified at runtime before pooling), making `unsafe impl Send for ScopedHostSlot` sound.

#![allow(unsafe_code)]

use std::ptr::NonNull;

use antelope_wasm_engine::{HostContext, TrapKind};
use wasmtime::Store;

/// RAII-guarded non-`'static` host context slot stored inside `wasmtime::Store<T>`.
///
/// The raw `NonNull` pointer is ONLY non-`None` during the synchronous dynamic extent of
/// [`with_scoped_host`] on the active execution thread.
#[derive(Default)]
pub(crate) struct ScopedHostSlot {
    ptr: Option<NonNull<dyn HostContext + 'static>>,
    in_host_call: bool,
}

// SAFETY: `ScopedHostSlot` can only be non-empty inside `with_scoped_host`, which holds
// `&mut Store<T>` exclusively on the calling thread and unconditionally clears `self.ptr`
// to `None` via `ClearGuard::drop` before returning or unwinding. Consequently, whenever a
// `Store` is moved between threads (e.g., returned to or popped from `instance_pool`),
// `self.ptr` is guaranteed to be `None` (also enforced by runtime check before pooling).
unsafe impl Send for ScopedHostSlot {}

impl ScopedHostSlot {
    /// Returns `true` when no host reference is currently installed (always true outside
    /// `with_scoped_host`).
    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.ptr.is_none() && !self.in_host_call
    }

    /// Returns `true` when a host is installed and no host call is in progress.
    #[inline]
    pub(crate) fn is_callable(&self) -> bool {
        self.ptr.is_some() && !self.in_host_call
    }

    #[inline]
    fn install(&mut self, host: &mut dyn HostContext) {
        assert!(
            self.ptr.is_none() && !self.in_host_call,
            "ScopedHostSlot must be empty before installing a new host context"
        );
        let raw: *mut dyn HostContext = host;
        // SAFETY: We erase only the borrow lifetime `'a` to `'static` while preserving full
        // fat-pointer vtable provenance. `with_scoped_host` guarantees via `ClearGuard::drop`
        // that `self.ptr` is cleared to `None` before `host: &'a mut dyn HostContext` leaves
        // scope (including on panic unwind).
        let erased: *mut (dyn HostContext + 'static) = unsafe { std::mem::transmute(raw) };
        self.ptr = NonNull::new(erased);
    }

    #[inline]
    fn clear(&mut self) {
        self.ptr = None;
        self.in_host_call = false;
    }

    /// Invokes `HostContext::call_host_id` against the currently installed host
    /// while enforcing strict non-reentrancy via an RAII reset guard.
    #[inline]
    pub(crate) fn call_host_id(
        &mut self,
        intrinsic_id: u16,
        symbol: &str,
        args: &[u64],
        linear_memory: Option<&mut [u8]>,
    ) -> Result<Option<u64>, TrapKind> {
        if self.in_host_call {
            return Err(TrapKind::Other {
                detail: format!("reentrant host call `{symbol}` rejected"),
            });
        }
        let Some(mut ptr) = self.ptr else {
            return Err(TrapKind::Other {
                detail: format!("host call `{symbol}` invoked with no active HostContext"),
            });
        };

        struct ReentrancyGuard<'a>(&'a mut bool);
        impl Drop for ReentrancyGuard<'_> {
            fn drop(&mut self) {
                *self.0 = false;
            }
        }

        self.in_host_call = true;
        let _reentrancy_guard = ReentrancyGuard(&mut self.in_host_call);

        // SAFETY:
        // - `ptr` was created from a valid `&'a mut dyn HostContext` inside `with_scoped_host`
        //   on this thread, and `with_scoped_host` cannot return or unwind before this call ends.
        // - `in_host_call` was `false` on entry and is held `true` for this entire call,
        //   guaranteeing unique, unaliased `&mut dyn HostContext` access.
        // - `linear_memory` was borrowed disjointly from `wasmtime::Store` via
        //   `Memory::data_and_store_mut` and never aliases the host object.
        let host: &mut dyn HostContext = unsafe { ptr.as_mut() };
        host.call_host_id(intrinsic_id, symbol, args, linear_memory)
    }

    /// Borrows the currently installed `&dyn HostContext` immutably when active and non-reentrant.
    #[inline]
    pub(crate) fn with_host_ref<R>(&self, f: impl FnOnce(&dyn HostContext) -> R) -> Option<R> {
        if self.in_host_call {
            return None;
        }
        let ptr = self.ptr?;
        // SAFETY: `ptr` is live for the dynamic extent of `with_scoped_host`, and
        // `!self.in_host_call` guarantees no active `&mut dyn HostContext` reference exists.
        let host: &dyn HostContext = unsafe { ptr.as_ref() };
        Some(f(host))
    }

    /// Queries `HostContext::exit_code()` on the currently installed host (if any).
    #[inline]
    pub(crate) fn exit_code(&self) -> Option<i32> {
        self.with_host_ref(|host| host.exit_code()).flatten()
    }

    /// Queries `HostContext::check_deadline()` when a host context is installed and non-reentrant.
    /// Returns `None` if no host is installed or a reentrant call is in progress.
    #[inline]
    pub(crate) fn check_deadline_if_active(&self) -> Option<Result<(), TrapKind>> {
        self.with_host_ref(|host| host.check_deadline())
    }
}

/// Trait implemented by `wasmtime::Store<T>` state structs owning a [`ScopedHostSlot`].
pub(crate) trait HasScopedHostSlot: 'static {
    fn host_slot_mut(&mut self) -> &mut ScopedHostSlot;
}

/// Installs `host` into `store` for the exact dynamic extent of `f`, clearing the pointer
/// unconditionally in an RAII `Drop` guard on normal return, error, or panic unwind.
pub(crate) fn with_scoped_host<T, R>(
    store: &mut Store<T>,
    host: &mut dyn HostContext,
    f: impl FnOnce(&mut Store<T>) -> R,
) -> R
where
    T: HasScopedHostSlot,
{
    struct ClearGuard<'s, T: HasScopedHostSlot> {
        store: &'s mut Store<T>,
    }

    impl<T: HasScopedHostSlot> Drop for ClearGuard<'_, T> {
        fn drop(&mut self) {
            self.store.data_mut().host_slot_mut().clear();
        }
    }

    store.data_mut().host_slot_mut().install(host);
    let guard = ClearGuard { store };
    f(guard.store)
}
