//! Lightweight OS thread-stack remaining-space probe for Wasmtime native-stack safety (PRR-075).
//!
//! Wasmtime's synchronous execution runs directly on the calling OS thread's native stack and
//! computes its `stack_limit` as `current_sp - max_wasm_stack`. If `max_wasm_stack` exceeds the
//! executing thread's remaining OS stack, deep legal WebAssembly recursion can cross the thread's
//! OS guard page before hitting Wasmtime's software check, aborting the process with SIGSEGV /
//! `STATUS_STACK_OVERFLOW`.
//!
//! This module caches the current OS thread's stack base (`low_limit`) once per thread in a
//! `thread_local!` cell so hot-path remaining-stack checks cost a single subtraction (~1 ns).

#![allow(unsafe_code)]

use std::cell::OnceCell;

thread_local! {
    static CURRENT_THREAD_STACK_LOW: OnceCell<Option<usize>> = const { OnceCell::new() };
}

/// Returns a conservative lower bound on the number of stack bytes remaining between the
/// current stack pointer and the bottom (guard boundary) of the calling OS thread's stack,
/// or `None` on platforms where stack bounds are not queried.
#[inline]
#[must_use]
pub fn current_thread_stack_remaining_bytes() -> Option<usize> {
    let low = CURRENT_THREAD_STACK_LOW.with(|cell| *cell.get_or_init(query_thread_stack_low))?;
    let anchor: usize = 0;
    let current_sp = (&anchor as *const usize) as usize;
    Some(current_sp.saturating_sub(low))
}

#[cfg(windows)]
fn query_thread_stack_low() -> Option<usize> {
    unsafe extern "system" {
        fn GetCurrentThreadStackLimits(low_limit: *mut usize, high_limit: *mut usize);
    }

    let mut low: usize = 0;
    let mut high: usize = 0;
    // SAFETY: `GetCurrentThreadStackLimits` (kernel32, Windows 8+) writes the calling thread's
    // stack bounds from the TEB into the two valid, aligned `usize` out-pointers.
    unsafe {
        GetCurrentThreadStackLimits(&mut low, &mut high);
    }
    (low != 0 && high > low).then_some(low)
}

#[cfg(target_os = "linux")]
fn query_thread_stack_low() -> Option<usize> {
    use core::ffi::c_void;

    // `pthread_attr_t` is 56–64 bytes across glibc/musl Linux architectures; 128 bytes aligned
    // to `u64` strictly covers all Linux targets without requiring an external `libc` crate.
    #[repr(C, align(8))]
    struct RawPthreadAttr([u64; 16]);

    unsafe extern "C" {
        fn pthread_self() -> usize;
        fn pthread_getattr_np(thread: usize, attr: *mut RawPthreadAttr) -> i32;
        fn pthread_attr_getstack(
            attr: *const RawPthreadAttr,
            stackaddr: *mut *mut c_void,
            stacksize: *mut usize,
        ) -> i32;
        fn pthread_attr_destroy(attr: *mut RawPthreadAttr) -> i32;
    }

    let mut attr = RawPthreadAttr([0u64; 16]);
    // SAFETY: `pthread_getattr_np` initializes `attr` for the calling thread; we unconditionally
    // call `pthread_attr_destroy` on success before returning.
    unsafe {
        if pthread_getattr_np(pthread_self(), &mut attr) != 0 {
            return None;
        }
        let mut stack_addr: *mut c_void = core::ptr::null_mut();
        let mut stack_size: usize = 0;
        let rc = pthread_attr_getstack(&attr, &mut stack_addr, &mut stack_size);
        let _ = pthread_attr_destroy(&mut attr);
        if rc != 0 || stack_addr.is_null() || stack_size == 0 {
            return None;
        }
        Some(stack_addr as usize)
    }
}

#[cfg(target_os = "macos")]
fn query_thread_stack_low() -> Option<usize> {
    use core::ffi::c_void;

    unsafe extern "C" {
        fn pthread_self() -> *mut c_void;
        fn pthread_get_stackaddr_np(thread: *mut c_void) -> *mut c_void;
        fn pthread_get_stacksize_np(thread: *mut c_void) -> usize;
    }

    // SAFETY: `pthread_self()` is always valid for the calling thread; on macOS,
    // `pthread_get_stackaddr_np` returns the highest stack address and `pthread_get_stacksize_np`
    // returns the stack size in bytes.
    unsafe {
        let self_tid = pthread_self();
        let top = pthread_get_stackaddr_np(self_tid) as usize;
        let size = pthread_get_stacksize_np(self_tid);
        (top > size && size > 0).then(|| top - size)
    }
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
fn query_thread_stack_low() -> Option<usize> {
    None
}
