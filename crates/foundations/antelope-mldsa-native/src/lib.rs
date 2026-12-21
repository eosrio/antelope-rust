//! Isolated verify-only FFI crate wrapping vendored PQCA `mldsa-native` (`v2.1.0`).
//!
//! Security and platform invariants:
//! - Active ONLY when the `native` Cargo feature is enabled on
//!   `cfg(all(target_os = "linux", target_arch = "x86_64", not(target_env = "msvc")))`.
//!   When `native` is off or on any other target (Windows MSVC, macOS, AArch64, `wasm32`), this
//!   crate compiles as a zero-C stub reporting [`is_supported`] `== false`.
//! - All `unsafe` code is strictly isolated in this crate with `#![deny(unsafe_op_in_unsafe_fn)]`.
//! - C units are compiled strictly for baseline x86-64 (`-march=x86-64 -mtune=generic` without
//!   `-mavx`/`-mavx2`, `0` `%ymm` instructions), while upstream `.S` kernels are assembled with
//!   GNU `as` and `-mavx2`.
//! - Runtime CPU dispatch uses a panic-free strict allow-list capability callback
//!   (`antelope_mldsa_sys_check_capability`) answering `1` ONLY for `MLD_SYS_CAP_X86_64_AVX2`
//!   when both `avx2` and `popcnt` are detected at runtime and forced-portable mode is inactive.

#![deny(unsafe_op_in_unsafe_fn)]

use core::cell::Cell;
#[cfg(any(test, feature = "test-hooks"))]
use core::marker::PhantomData;
use core::sync::atomic::{AtomicU64, Ordering};

/// Raw byte length of a FIPS 204 `ML-DSA-44` public key (`1,312` bytes).
pub const MLDSA44_PUBLIC_KEY_LEN: usize = 1_312;
/// Raw byte length of a FIPS 204 `ML-DSA-44` signature (`2,420` bytes).
pub const MLDSA44_SIGNATURE_LEN: usize = 2_420;

/// Raw byte length of a FIPS 204 `ML-DSA-65` public key (`1,952` bytes).
pub const MLDSA65_PUBLIC_KEY_LEN: usize = 1_952;
/// Raw byte length of a FIPS 204 `ML-DSA-65` signature (`3,309` bytes).
pub const MLDSA65_SIGNATURE_LEN: usize = 3_309;

/// Raw byte length of a FIPS 204 `ML-DSA-87` public key (`2,592` bytes).
pub const MLDSA87_PUBLIC_KEY_LEN: usize = 2_592;
/// Raw byte length of a FIPS 204 `ML-DSA-87` signature (`4,627` bytes).
pub const MLDSA87_SIGNATURE_LEN: usize = 4_627;

/// Maximum FIPS 204 context string length (`255` bytes).
pub const MLDSA_MAX_CONTEXT_LEN: usize = 255;

/// Observed counts of runtime capability probe decisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CapabilityProbeCounts {
    /// Number of probes where `cap == MLD_SYS_CAP_X86_64_AVX2` and the callback answered `1`.
    pub avx2_yes: u64,
    /// Number of probes where the callback answered `0` (portable fallback or disallowed cap).
    pub avx2_no: u64,
}

static CAP_AVX2_YES: AtomicU64 = AtomicU64::new(0);
static CAP_AVX2_NO: AtomicU64 = AtomicU64::new(0);

thread_local! {
    #[cfg(any(test, feature = "test-hooks"))]
    static FORCE_PORTABLE: Cell<bool> = const { Cell::new(false) };
    static TL_CAP_AVX2_YES: Cell<u64> = const { Cell::new(0) };
    static TL_CAP_AVX2_NO: Cell<u64> = const { Cell::new(0) };
}

/// Returns `true` when the native Linux x86-64 `mldsa-native` backend is compiled in.
#[must_use]
pub const fn is_supported() -> bool {
    cfg!(antelope_mldsa_native_enabled)
}

/// Returns `true` when [`is_supported`] is `true` and this CPU advertises both `avx2` and `popcnt`.
#[must_use]
pub fn has_runtime_avx2() -> bool {
    #[cfg(antelope_mldsa_native_enabled)]
    {
        std::arch::is_x86_feature_detected!("avx2") && std::arch::is_x86_feature_detected!("popcnt")
    }
    #[cfg(not(antelope_mldsa_native_enabled))]
    {
        false
    }
}

/// Returns cumulative process-wide capability probe counts (`AtomicU64` witness counters).
#[must_use]
pub fn global_capability_probe_counts() -> CapabilityProbeCounts {
    CapabilityProbeCounts {
        avx2_yes: CAP_AVX2_YES.load(Ordering::Relaxed),
        avx2_no: CAP_AVX2_NO.load(Ordering::Relaxed),
    }
}

/// Returns cumulative capability probe counts recorded on the calling thread.
///
/// Using per-thread deltas lets parallel tests positively distinguish AVX2 execution from forced
/// portable-C execution without interference from background threads.
#[must_use]
pub fn thread_capability_probe_counts() -> CapabilityProbeCounts {
    CapabilityProbeCounts {
        avx2_yes: TL_CAP_AVX2_YES.try_with(Cell::get).unwrap_or(0),
        avx2_no: TL_CAP_AVX2_NO.try_with(Cell::get).unwrap_or(0),
    }
}

/// RAII guard forcing the calling thread's capability probe to answer `0` (portable C path).
///
/// Not `Send` or `Sync`: scoped strictly to the creating thread. Compiled ONLY in tests or when
/// the `test-hooks` feature is explicitly enabled.
#[cfg(any(test, feature = "test-hooks"))]
pub struct ForcePortableGuard {
    prev: bool,
    _not_send_sync: PhantomData<*mut ()>,
}

#[cfg(any(test, feature = "test-hooks"))]
impl Drop for ForcePortableGuard {
    fn drop(&mut self) {
        let prev = self.prev;
        let _ = FORCE_PORTABLE.try_with(|c| c.set(prev));
    }
}

#[cfg(any(test, feature = "test-hooks"))]
fn enter_force_portable() -> ForcePortableGuard {
    let prev = FORCE_PORTABLE
        .try_with(|c| c.replace(true))
        .unwrap_or(false);
    ForcePortableGuard {
        prev,
        _not_send_sync: PhantomData,
    }
}

/// Test-only helper that executes `f` on the calling thread with AVX2 dispatch forced off so
/// `mldsa-native` runs its portable C fallback path.
///
/// Strictly gated behind `#[cfg(any(test, feature = "test-hooks"))]` so it is never compiled into
/// production builds and never exposed to node configuration or HTTP endpoints.
#[cfg(any(test, feature = "test-hooks"))]
#[doc(hidden)]
pub fn verify_with_forced_portable<R>(f: impl FnOnce() -> R) -> R {
    let _guard = enter_force_portable();
    f()
}

/// Acquires a thread-local RAII guard forcing the portable C path until dropped.
#[cfg(any(test, feature = "test-hooks"))]
#[must_use]
pub fn force_portable_guard() -> ForcePortableGuard {
    enter_force_portable()
}

#[cfg(antelope_mldsa_native_enabled)]
mod ffi {
    use super::*;
    use core::ffi::c_int;

    /// `MLD_SYS_CAP_X86_64_AVX2` enum value (static-asserted `== 0` in `csrc/build_checks.h`).
    const MLD_SYS_CAP_X86_64_AVX2: c_int = 0;

    /// Valid non-null sentinel pointer passed alongside length `0` for empty slices.
    static EMPTY_SLICE_SENTINEL: [u8; 1] = [0];

    #[inline]
    pub(super) fn slice_ptr_for_c(bytes: &[u8]) -> *const u8 {
        if bytes.is_empty() {
            EMPTY_SLICE_SENTINEL.as_ptr()
        } else {
            bytes.as_ptr()
        }
    }

    /// Panic-free strict allow-list runtime capability callback invoked by `mldsa-native` C code.
    ///
    /// Answers `1` ONLY when `cap == MLD_SYS_CAP_X86_64_AVX2`, forced-portable mode is inactive,
    /// and runtime detection confirms both `avx2` and `popcnt`. Returns `0` for every other value
    /// (including `MLD_SYS_CAP_X86_64_AVX512` and unknown enum values).
    #[unsafe(no_mangle)]
    pub extern "C" fn antelope_mldsa_sys_check_capability(cap: c_int) -> c_int {
        #[cfg(any(test, feature = "test-hooks"))]
        let forced_portable = FORCE_PORTABLE.try_with(Cell::get).unwrap_or(false);
        #[cfg(not(any(test, feature = "test-hooks")))]
        let forced_portable = false;

        let supported = cap == MLD_SYS_CAP_X86_64_AVX2
            && !forced_portable
            && std::arch::is_x86_feature_detected!("avx2")
            && std::arch::is_x86_feature_detected!("popcnt");

        if supported {
            CAP_AVX2_YES.fetch_add(1, Ordering::Relaxed);
            let _ = TL_CAP_AVX2_YES.try_with(|c| c.set(c.get().wrapping_add(1)));
            1
        } else {
            CAP_AVX2_NO.fetch_add(1, Ordering::Relaxed);
            let _ = TL_CAP_AVX2_NO.try_with(|c| c.set(c.get().wrapping_add(1)));
            0
        }
    }

    unsafe extern "C" {
        pub(super) fn antelope_mldsa44_verify(
            sig: *const u8,
            m: *const u8,
            mlen: usize,
            ctx: *const u8,
            ctxlen: usize,
            pk: *const u8,
        ) -> c_int;

        pub(super) fn antelope_mldsa65_verify(
            sig: *const u8,
            m: *const u8,
            mlen: usize,
            ctx: *const u8,
            ctxlen: usize,
            pk: *const u8,
        ) -> c_int;

        pub(super) fn antelope_mldsa87_verify(
            sig: *const u8,
            m: *const u8,
            mlen: usize,
            ctx: *const u8,
            ctxlen: usize,
            pk: *const u8,
        ) -> c_int;
    }
}

/// Direct test hook to exercise the raw C capability allow-list callback with arbitrary `cap` IDs.
#[cfg(any(test, feature = "test-hooks"))]
#[must_use]
pub fn raw_check_capability(cap: i32) -> i32 {
    #[cfg(antelope_mldsa_native_enabled)]
    {
        ffi::antelope_mldsa_sys_check_capability(cap as core::ffi::c_int) as i32
    }
    #[cfg(not(antelope_mldsa_native_enabled))]
    {
        let _ = cap;
        0
    }
}

/// Verifies a FIPS 204 `ML-DSA-44` signature using vendored `mldsa-native`.
///
/// Returns `false` if `ctx.len() > 255`, if the target is unsupported ([`is_supported`] `== false`),
/// or if C returns any non-zero error code.
#[must_use]
pub fn verify_44(
    pk: &[u8; MLDSA44_PUBLIC_KEY_LEN],
    msg: &[u8],
    ctx: &[u8],
    sig: &[u8; MLDSA44_SIGNATURE_LEN],
) -> bool {
    if ctx.len() > MLDSA_MAX_CONTEXT_LEN {
        return false;
    }
    #[cfg(antelope_mldsa_native_enabled)]
    {
        // SAFETY: `sig` points to 2,420 valid readable bytes, `pk` points to 1,312 valid readable
        // bytes, `msg`/`ctx` pointers are non-null and valid for `msg.len()`/`ctx.len()` bytes,
        // and `ctx.len() <= 255` was checked above.
        let rc = unsafe {
            ffi::antelope_mldsa44_verify(
                sig.as_ptr(),
                ffi::slice_ptr_for_c(msg),
                msg.len(),
                ffi::slice_ptr_for_c(ctx),
                ctx.len(),
                pk.as_ptr(),
            )
        };
        rc == 0
    }
    #[cfg(not(antelope_mldsa_native_enabled))]
    {
        let _ = (pk, msg, sig);
        false
    }
}

/// Verifies a FIPS 204 `ML-DSA-65` signature using vendored `mldsa-native`.
///
/// Returns `false` if `ctx.len() > 255`, if the target is unsupported ([`is_supported`] `== false`),
/// or if C returns any non-zero error code.
#[must_use]
pub fn verify_65(
    pk: &[u8; MLDSA65_PUBLIC_KEY_LEN],
    msg: &[u8],
    ctx: &[u8],
    sig: &[u8; MLDSA65_SIGNATURE_LEN],
) -> bool {
    if ctx.len() > MLDSA_MAX_CONTEXT_LEN {
        return false;
    }
    #[cfg(antelope_mldsa_native_enabled)]
    {
        // SAFETY: `sig` points to 3,309 valid readable bytes, `pk` points to 1,952 valid readable
        // bytes, `msg`/`ctx` pointers are non-null and valid for `msg.len()`/`ctx.len()` bytes,
        // and `ctx.len() <= 255` was checked above.
        let rc = unsafe {
            ffi::antelope_mldsa65_verify(
                sig.as_ptr(),
                ffi::slice_ptr_for_c(msg),
                msg.len(),
                ffi::slice_ptr_for_c(ctx),
                ctx.len(),
                pk.as_ptr(),
            )
        };
        rc == 0
    }
    #[cfg(not(antelope_mldsa_native_enabled))]
    {
        let _ = (pk, msg, sig);
        false
    }
}

/// Verifies a FIPS 204 `ML-DSA-87` signature using vendored `mldsa-native`.
///
/// Returns `false` if `ctx.len() > 255`, if the target is unsupported ([`is_supported`] `== false`),
/// or if C returns any non-zero error code.
#[must_use]
pub fn verify_87(
    pk: &[u8; MLDSA87_PUBLIC_KEY_LEN],
    msg: &[u8],
    ctx: &[u8],
    sig: &[u8; MLDSA87_SIGNATURE_LEN],
) -> bool {
    if ctx.len() > MLDSA_MAX_CONTEXT_LEN {
        return false;
    }
    #[cfg(antelope_mldsa_native_enabled)]
    {
        // SAFETY: `sig` points to 4,627 valid readable bytes, `pk` points to 2,592 valid readable
        // bytes, `msg`/`ctx` pointers are non-null and valid for `msg.len()`/`ctx.len()` bytes,
        // and `ctx.len() <= 255` was checked above.
        let rc = unsafe {
            ffi::antelope_mldsa87_verify(
                sig.as_ptr(),
                ffi::slice_ptr_for_c(msg),
                msg.len(),
                ffi::slice_ptr_for_c(ctx),
                ctx.len(),
                pk.as_ptr(),
            )
        };
        rc == 0
    }
    #[cfg(not(antelope_mldsa_native_enabled))]
    {
        let _ = (pk, msg, sig);
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn support_flag_matches_target_platform() {
        let expected = cfg!(all(
            feature = "native",
            target_os = "linux",
            target_arch = "x86_64",
            not(target_env = "msvc")
        ));
        assert_eq!(is_supported(), expected);
        if !expected {
            assert!(!has_runtime_avx2());
        }
    }

    #[test]
    fn rejects_context_longer_than_255_before_ffi() {
        let pk44 = [0u8; MLDSA44_PUBLIC_KEY_LEN];
        let sig44 = [0u8; MLDSA44_SIGNATURE_LEN];
        let pk65 = [0u8; MLDSA65_PUBLIC_KEY_LEN];
        let sig65 = [0u8; MLDSA65_SIGNATURE_LEN];
        let pk87 = [0u8; MLDSA87_PUBLIC_KEY_LEN];
        let sig87 = [0u8; MLDSA87_SIGNATURE_LEN];
        let long_ctx = [0xAAu8; MLDSA_MAX_CONTEXT_LEN + 1];

        let before = thread_capability_probe_counts();
        assert!(!verify_44(&pk44, b"hello", &long_ctx, &sig44));
        assert!(!verify_65(&pk65, b"hello", &long_ctx, &sig65));
        assert!(!verify_87(&pk87, b"hello", &long_ctx, &sig87));
        let after = thread_capability_probe_counts();
        assert_eq!(
            before, after,
            "ctx.len() > 255 must short-circuit in Rust before entering C"
        );
    }

    #[test]
    fn capability_probe_strict_allow_list_and_force_portable() {
        // Non-AVX2 capability IDs (including AVX-512 = 1 and out-of-range IDs) ALWAYS return 0.
        for disallowed in [1, 2, 3, 4, -1, 42, i32::MAX, i32::MIN] {
            assert_eq!(
                raw_check_capability(disallowed),
                0,
                "capability id {disallowed} must be strictly denied"
            );
        }

        if !is_supported() {
            assert_eq!(raw_check_capability(0), 0);
            return;
        }

        // Forced-portable RAII guard must suppress AVX2 and restore state on drop.
        let before = thread_capability_probe_counts();
        {
            let _guard = force_portable_guard();
            assert_eq!(raw_check_capability(0), 0);
        }
        let mid = thread_capability_probe_counts();
        assert_eq!(mid.avx2_yes, before.avx2_yes);
        assert_eq!(mid.avx2_no, before.avx2_no + 1);

        // Outside the guard, capability 0 tracks runtime avx2+popcnt detection.
        let auto = raw_check_capability(0);
        let after = thread_capability_probe_counts();
        if has_runtime_avx2() {
            assert_eq!(auto, 1);
            assert_eq!(after.avx2_yes, mid.avx2_yes + 1);
            assert_eq!(after.avx2_no, mid.avx2_no);
        } else {
            assert_eq!(auto, 0);
            assert_eq!(after.avx2_yes, mid.avx2_yes);
            assert_eq!(after.avx2_no, mid.avx2_no + 1);
        }

        let global = global_capability_probe_counts();
        assert!(global.avx2_yes + global.avx2_no > 0);
    }

    #[test]
    fn mldsa87_verify_fits_within_256kib_thread_stack() {
        let handle = std::thread::Builder::new()
            .name("mldsa87-stack-check".to_owned())
            .stack_size(256 * 1024)
            .spawn(|| {
                let pk = Box::new([0u8; MLDSA87_PUBLIC_KEY_LEN]);
                let sig = Box::new([0u8; MLDSA87_SIGNATURE_LEN]);
                let auto_ok = verify_87(&pk, b"stack-headroom", b"ctx", &sig);
                let portable_ok =
                    verify_with_forced_portable(|| verify_87(&pk, b"stack-headroom", b"ctx", &sig));
                assert!(!auto_ok);
                assert!(!portable_ok);
            })
            .expect("spawn 256 KiB stack test thread");
        handle
            .join()
            .expect("ML-DSA-87 verify must complete cleanly within 256 KiB stack");
    }
}
