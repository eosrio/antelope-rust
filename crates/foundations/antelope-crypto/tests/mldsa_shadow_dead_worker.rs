//! Dedicated single-purpose integration test exercising real global shadow worker exit.
//!
//! Runs in its own process so stopping the global `DISPATCHER` worker thread cannot interfere
//! with any other test binary.

#![cfg(all(feature = "native-mldsa", feature = "test-hooks"))]

use antelope_crypto::mldsa::mldsa_native_shadow_flush;
use antelope_crypto::{
    MlDsaSecretKey, mldsa_fips204_verify_bytes, mldsa_native_shadow_checked,
    mldsa_native_shadow_disconnected, mldsa_native_shadow_dropped, mldsa_verifier_status,
    stop_mldsa_shadow_worker_for_test,
};

#[test]
fn dead_global_shadow_worker_reports_inactive_counts_disconnected_and_preserves_decider() {
    let sk = MlDsaSecretKey::generate_from_seed(&[0x44u8; 32]);
    let pk = sk.public_key();
    let msg = b"dead-worker-e2e";
    let sig = sk.sign_with_context(msg, b"").expect("sign ML-DSA-87");

    // 1. Trigger a real verification so the global shadow worker spawns and processes a job.
    assert!(mldsa_fips204_verify_bytes(pk.as_bytes(), msg, b"", sig.as_bytes()).unwrap());
    mldsa_native_shadow_flush();

    let supported = antelope_mldsa_native::is_supported();
    let status_before = mldsa_verifier_status();
    let expected_decider = if cfg!(feature = "fast-mldsa") {
        "fast-ml-dsa 0.1.1"
    } else {
        "ml-dsa 0.1.2"
    };
    assert_eq!(status_before.decider, expected_decider);
    assert_eq!(
        status_before.fast_mldsa_compiled,
        cfg!(feature = "fast-mldsa")
    );
    assert!(status_before.native_compiled);
    assert_eq!(status_before.native_shadow_active, supported);
    if supported {
        assert!(
            mldsa_native_shadow_checked() >= 1,
            "live global shadow worker must process initial verification"
        );
        assert_eq!(mldsa_native_shadow_disconnected(), 0);
    }

    // 2. Stop the real global shadow worker thread; `native_shadow_active` MUST flip to false.
    stop_mldsa_shadow_worker_for_test();
    let status_after = mldsa_verifier_status();
    assert!(
        !status_after.native_shadow_active,
        "mldsa_verifier_status().native_shadow_active must report false once the worker thread exits"
    );

    // 3. Subsequent verifications keep returning exact deciding results while counting disconnects.
    let disconnected_before = mldsa_native_shadow_disconnected();
    let dropped_before = mldsa_native_shadow_dropped();
    assert!(mldsa_fips204_verify_bytes(pk.as_bytes(), msg, b"", sig.as_bytes()).unwrap());
    assert!(!mldsa_fips204_verify_bytes(pk.as_bytes(), b"wrong-msg", b"", sig.as_bytes()).unwrap());

    if supported {
        assert!(
            mldsa_native_shadow_disconnected() >= disconnected_before + 2,
            "verifications after worker exit must increment disconnected counter"
        );
        assert_eq!(
            mldsa_native_shadow_dropped(),
            dropped_before,
            "dead worker must count in disconnected, not full-queue dropped"
        );
    }
}
