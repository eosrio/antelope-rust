//! Pure-Rust Antelope VM test contract suite & differential runner.
//!
//! Generates WebAssembly 1.0 MVP smart contracts directly in Rust (`wasm-encoder`, zero C/C++
//! toolchain dependency) covering 160+ Spring `env.*` host intrinsics, SoftFloat `f32`/`f64`/NaN
//! canonicalization, all 43 `i128`/`f128` compiler builtins, primary + all 5 secondary multi-index
//! tables, `CRYPTO_PRIMITIVES` (BN254, mod_exp, blake2_f, sha3, k1_recover), all 10
//! `BLS_PRIMITIVES2` BLS12-381 operations, cross-contract inline & notification routing,
//! context-free actions, 14 negative runtime traps, and 6 invalid-WASM `setcode` validation cases.

#![forbid(unsafe_code)]

pub mod abi;
pub mod builder;
pub mod invalid_wasm;
pub mod live_runner;
pub mod local_runner;
pub mod peer;
pub mod primary;

#[cfg(test)]
mod tests {
    use super::local_runner::run_local_lockstep_suite;

    #[test]
    fn full_vm_suite_passes_triple_tier_lockstep_wasmi_winch_cranelift() {
        let cases = run_local_lockstep_suite().expect("local triple-tier lockstep VM suite");
        // 2 valid contracts + 6 invalid WASMs + 9 positive actions + 1 xcall roundtrip + 1 cfa + 14 traps = 33 cases
        assert_eq!(cases.len(), 33);
        for c in &cases {
            assert!(c.passed, "case {} failed: {}", c.name, c.detail);
        }
    }
}
