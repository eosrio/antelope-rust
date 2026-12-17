//! Step 3 PR 3 end-to-end verification via the dev-only `test_v0` profile module:
//!
//! 1. Registering `test_v0` host functions and executing them strictly by numeric registry ID
//!    across ALL 3 engines (`wasmi`, `winch`, `cranelift` with zero Winch fallback) plus
//!    triple `LockstepEngine`, alongside numeric-ID dispatch for built-in extensions
//!    (`ed25519_verify`) with ZERO per-call string dispatch.
//! 2. Proving Spring safety: `test_v0` host functions are unlinkable under Spring's
//!    `LegacyProfile` at both `setcode` and `apply`, and a `test_v0`-prepared module fails
//!    closed against a Spring `HostRuntime` via registry fingerprint mismatch on all 3 engines.
//! 3. Proving `registered != callable`: inactive protocol-feature host functions (both
//!    `test_v0_gated_xor` and built-in extensions) stay unlinkable at BOTH `setcode` and `apply`,
//!    and become linkable and callable across all 3 engines once activated.
//! 4. Proving fail-closed core ownership validation: registering a core-owned name, reusing a
//!    core ID, altering a core signature or activation gate, or shadowing a built-in extension
//!    all fail closed at registry/dispatch-table construction.
//! 5. Proving the deterministic SHA-256 registry fingerprint is stable across runs and
//!    registration order, and changes when any `(name, signature, id, activation)` mutates.

use std::path::PathBuf;
use std::sync::Arc;

use antelope_host::{HostDispatchTableBuilder, HostError, HostRuntime, InMemoryHostBackend};
use antelope_primitives::{Checksum256, Name};
use antelope_profile_test_v0::host_registry::{
    TEST_V0_ADD_NAME, TEST_V0_GATED_FEATURE_DIGEST, TEST_V0_GATED_XOR_NAME, TEST_V0_MEM_SUM_NAME,
    build_test_v0_execution_host, test_v0_module_host_specs,
};
use antelope_wasm_engine::{
    ApplyInvocation, EngineError, ExecutionOutcome, HostContext, TrapKind, UNKNOWN_INTRINSIC_ID,
    WasmEngine,
};
use antelope_wasm_frontend::{
    BUILTIN_EXTENSION_ID_COUNT, ExecutionProfile, FEAT_ALL, HostActivation, HostActivationPolicy,
    HostFunctionId, HostFunctionOwnership, HostFunctionRegistry, HostRegistryError,
    INTRINSIC_ID_COUNT, IntrinsicId, LegacyProfile, ModuleHostFunctionSpec, ValidationMode,
    WasmConfig, WasmFrontend, WasmValType, whitelisted_intrinsics_for_mask,
};
use antelope_wasm_wasmi::{WasmiEngine, WasmiEngineConfig};
use antelope_wasm_wasmtime::{LockstepEngine, WasmtimeEngine};
use sha2::{Digest, Sha256};

fn sha256_checksum(bytes: &[u8]) -> Checksum256 {
    let digest: [u8; 32] = Sha256::digest(bytes).into();
    Checksum256::from_bytes(digest)
}

fn find_cranelift_compiler_bin() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let bin_name = format!(
        "antelope-cranelift-compiler{}",
        std::env::consts::EXE_SUFFIX
    );
    for ancestor in exe.ancestors().skip(1).take(5) {
        let candidate = ancestor.join(&bin_name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn build_cranelift_engine(wasm_cfg: &WasmConfig) -> WasmtimeEngine {
    let engine = WasmtimeEngine::cranelift(wasm_cfg).expect("cranelift engine");
    match find_cranelift_compiler_bin() {
        Some(bin) => engine.with_compiler_bin(bin),
        None => engine,
    }
}

fn test_invocation(receiver_raw: u64, action_raw: u64) -> ApplyInvocation {
    ApplyInvocation {
        receiver: Name::from_raw(receiver_raw),
        code: Name::from_raw(receiver_raw),
        action: Name::from_raw(action_raw),
        max_pages: WasmConfig::SPRING_DEFAULT.max_pages,
        max_call_depth: WasmConfig::SPRING_DEFAULT.max_call_depth,
        deadline_us: 30_000_000,
    }
}

/// Spy [`HostContext`] wrapping a real [`HostRuntime`] that asserts EVERY engine host call
/// arrives through [`HostContext::call_host_id`] with a resolved numeric ID (NEVER falling
/// back to string-based `call_host` / `call_host_with_memory` or `UNKNOWN_INTRINSIC_ID`).
struct NumericIdSpyHost {
    inner: HostRuntime<InMemoryHostBackend>,
    seen_calls: Vec<(u16, String)>,
}

impl NumericIdSpyHost {
    fn new(inner: HostRuntime<InMemoryHostBackend>) -> Self {
        Self {
            inner,
            seen_calls: Vec::new(),
        }
    }
}

impl HostContext for NumericIdSpyHost {
    fn receiver(&self) -> Name {
        self.inner.receiver()
    }

    fn host_registry(&self) -> Option<&HostFunctionRegistry> {
        Some(self.inner.host_registry())
    }

    fn check_deadline(&self) -> Result<(), TrapKind> {
        self.inner.check_deadline()
    }

    fn call_host(
        &mut self,
        symbol: &str,
        _args: &[u64],
        _linear_memory: &mut [u8],
    ) -> Result<Option<u64>, TrapKind> {
        panic!("engine unexpectedly used string call_host for `{symbol}` instead of call_host_id");
    }

    fn call_host_with_memory(
        &mut self,
        symbol: &str,
        _args: &[u64],
        _linear_memory: Option<&mut [u8]>,
    ) -> Result<Option<u64>, TrapKind> {
        panic!(
            "engine unexpectedly used string call_host_with_memory for `{symbol}` instead of call_host_id"
        );
    }

    fn call_host_id(
        &mut self,
        intrinsic_id: u16,
        symbol: &str,
        args: &[u64],
        linear_memory: Option<&mut [u8]>,
    ) -> Result<Option<u64>, TrapKind> {
        assert_ne!(
            intrinsic_id, UNKNOWN_INTRINSIC_ID,
            "engine passed UNKNOWN_INTRINSIC_ID for `{symbol}`"
        );
        self.seen_calls.push((intrinsic_id, symbol.to_owned()));
        self.inner
            .call_host_id(intrinsic_id, symbol, args, linear_memory)
    }

    fn exit_code(&self) -> Option<i32> {
        self.inner.exit_code()
    }
}

fn compile_wat(src: &str) -> Vec<u8> {
    wat::parse_str(src).expect("valid WAT test contract")
}

#[test]
fn test_v0_host_function_executes_by_numeric_id_across_wasmi_winch_cranelift_and_lockstep() {
    let (profile, dispatch_table) =
        build_test_v0_execution_host().expect("test_v0 host registry builds");
    let reg = dispatch_table.registry();
    assert_eq!(
        reg.len(),
        INTRINSIC_ID_COUNT + BUILTIN_EXTENSION_ID_COUNT + 3
    );

    let add_id = reg
        .lookup_id(TEST_V0_ADD_NAME)
        .expect("test_v0_add registered");
    let mem_sum_id = reg
        .lookup_id(TEST_V0_MEM_SUM_NAME)
        .expect("test_v0_mem_sum registered");
    let set_ret_id = IntrinsicId::SetActionReturnValue.host_id();
    assert!(add_id.as_usize() >= INTRINSIC_ID_COUNT);
    assert!(mem_sum_id.as_usize() >= INTRINSIC_ID_COUNT);
    assert!(
        add_id < mem_sum_id,
        "test_v0_add sorts before test_v0_mem_sum"
    );

    // Contract invokes `test_v0_add(receiver, action)`, `test_v0_mem_sum(0, 8)`, writes
    // `[sum_u64_le || mem_sum_u32_le]` at offset 32, and emits it via `set_action_return_value`.
    let wasm = compile_wat(
        r#"
        (module
          (import "env" "test_v0_add" (func $add (param i64 i64) (result i64)))
          (import "env" "test_v0_mem_sum" (func $mem_sum (param i32 i32) (result i32)))
          (import "env" "set_action_return_value" (func $set_ret (param i32 i32)))
          (memory 1)
          (data (i32.const 0) "\01\02\03\04\05\06\07\08")
          (func (export "apply") (param $r i64) (param $c i64) (param $a i64)
            (i64.store (i32.const 32) (call $add (local.get $r) (local.get $a)))
            (i32.store (i32.const 40) (call $mem_sum (i32.const 0) (i32.const 8)))
            (call $set_ret (i32.const 32) (i32.const 12))
          )
        )
        "#,
    );

    let cfg = WasmConfig::SPRING_DEFAULT;
    let wl = whitelisted_intrinsics_for_mask(FEAT_ALL);
    let code_hash = sha256_checksum(&wasm);

    let wasmi_fe =
        WasmFrontend::for_wasmi_with_profile(Arc::clone(&profile) as Arc<dyn ExecutionProfile>);
    let compiled_fe = WasmFrontend::for_in_module_softfloat_with_profile(
        Arc::clone(&profile) as Arc<dyn ExecutionProfile>
    );

    let rw_wasmi = wasmi_fe
        .validate_and_rewrite(code_hash, &wasm, ValidationMode::Setcode, &cfg, &wl)
        .expect("wasmi frontend validates test_v0 contract");
    let rw_compiled = compiled_fe
        .validate_and_rewrite(code_hash, &wasm, ValidationMode::Setcode, &cfg, &wl)
        .expect("compiled frontend validates test_v0 contract");

    assert_eq!(rw_wasmi.host_registry_fingerprint, Some(reg.fingerprint()));
    assert_eq!(
        rw_wasmi.resolved_env_import_id(TEST_V0_ADD_NAME),
        Some(add_id)
    );
    assert_eq!(
        rw_wasmi.resolved_env_import_id(TEST_V0_MEM_SUM_NAME),
        Some(mem_sum_id)
    );
    assert_eq!(
        rw_wasmi.resolved_env_import_id("set_action_return_value"),
        Some(set_ret_id)
    );

    let receiver_raw = 0x1122_3344_5566_7788u64;
    let action_raw = 0x0000_0001_0000_0002u64;
    let expected_sum = receiver_raw.wrapping_add(action_raw);
    let expected_mem_sum: u32 = 1 + 2 + 3 + 4 + 5 + 6 + 7 + 8;
    let mut expected_ret = Vec::with_capacity(12);
    expected_ret.extend_from_slice(&expected_sum.to_le_bytes());
    expected_ret.extend_from_slice(&expected_mem_sum.to_le_bytes());
    let expected_calls = vec![
        (add_id.as_u16(), TEST_V0_ADD_NAME.to_owned()),
        (mem_sum_id.as_u16(), TEST_V0_MEM_SUM_NAME.to_owned()),
        (set_ret_id.as_u16(), "set_action_return_value".to_owned()),
    ];
    let inv = test_invocation(receiver_raw, action_raw);

    // 1. Wasmi interpreter
    let wasmi = WasmiEngine::new(WasmiEngineConfig::default(), &cfg).expect("wasmi engine");
    let wasmi_mod = wasmi.prepare(&rw_wasmi).expect("wasmi prepare");
    {
        let backend = InMemoryHostBackend::new(Name::from_raw(receiver_raw));
        let rt = HostRuntime::new(backend).with_dispatch_table(Arc::clone(&dispatch_table));
        let mut spy = NumericIdSpyHost::new(rt);
        let outcome = wasmi
            .execute(&wasmi_mod, &inv, &mut spy)
            .expect("wasmi exec");
        assert_eq!(outcome, ExecutionOutcome::Completed);
        assert_eq!(spy.inner.backend().return_value, expected_ret);
        assert_eq!(spy.seen_calls, expected_calls);
    }

    // 2. Wasmtime Winch baseline
    let winch = WasmtimeEngine::winch(&cfg).expect("winch engine");
    let winch_mod = winch.prepare(&rw_compiled).expect("winch prepare");
    {
        let backend = InMemoryHostBackend::new(Name::from_raw(receiver_raw));
        let rt = HostRuntime::new(backend).with_dispatch_table(Arc::clone(&dispatch_table));
        let mut spy = NumericIdSpyHost::new(rt);
        let outcome = winch
            .execute(&winch_mod, &inv, &mut spy)
            .expect("winch exec");
        assert_eq!(outcome, ExecutionOutcome::Completed);
        assert_eq!(spy.inner.backend().return_value, expected_ret);
        assert_eq!(spy.seen_calls, expected_calls);
    }

    // 3. Wasmtime OOP Cranelift optimizing compiler (must NOT fall back to Winch)
    let cranelift = build_cranelift_engine(&cfg);
    let cl_mod = cranelift.prepare(&rw_compiled).expect("cranelift prepare");
    assert!(
        !cl_mod.fell_back_to_winch(),
        "OOP Cranelift must compile test_v0 module without Winch fallback (reason={:?}); build `antelope-cranelift-compiler` first",
        cl_mod.fallback_reason()
    );
    {
        let backend = InMemoryHostBackend::new(Name::from_raw(receiver_raw));
        let rt = HostRuntime::new(backend).with_dispatch_table(Arc::clone(&dispatch_table));
        let mut spy = NumericIdSpyHost::new(rt);
        let outcome = cranelift
            .execute(&cl_mod, &inv, &mut spy)
            .expect("cranelift exec");
        assert_eq!(outcome, ExecutionOutcome::Completed);
        assert_eq!(spy.inner.backend().return_value, expected_ret);
        assert_eq!(spy.seen_calls, expected_calls);
    }

    // 4. Triple Lockstep (`wasmi == winch == cranelift`) verifies identical numeric host_fn_id!
    let lockstep = LockstepEngine::with_cranelift(wasmi, winch, cranelift);
    let ls_mod = lockstep.prepare(&rw_compiled).expect("lockstep prepare");
    {
        let backend = InMemoryHostBackend::new(Name::from_raw(receiver_raw));
        let mut rt = HostRuntime::new(backend).with_dispatch_table(Arc::clone(&dispatch_table));
        let outcome = lockstep
            .execute(&ls_mod, &inv, &mut rt)
            .expect("triple lockstep succeeds");
        assert_eq!(outcome, ExecutionOutcome::Completed);
        assert_eq!(rt.backend().return_value, expected_ret);
    }
}

#[test]
fn builtin_extension_ed25519_verify_dispatches_by_numeric_id_across_all_3_engines() {
    // Verify built-in extensions (like `ed25519_verify`) also bind to their numeric registry ID
    // at link time and NEVER touch string dispatch on `wasmi`, `winch`, or `cranelift`.
    let wasm = compile_wat(
        r#"
        (module
          (import "env" "ed25519_verify" (func $ed (param i32 i32 i32 i32 i32 i32) (result i32)))
          (import "env" "set_action_return_value" (func $set_ret (param i32 i32)))
          (memory 1)
          (func (export "apply") (param $r i64) (param $c i64) (param $a i64)
            ;; Invalid 1-byte sig/pk returns -1 cleanly without trapping.
            (i32.store (i32.const 128)
              (call $ed (i32.const 0) (i32.const 4) (i32.const 16) (i32.const 1) (i32.const 32) (i32.const 1)))
            (call $set_ret (i32.const 128) (i32.const 4))
          )
        )
        "#,
    );

    let cfg = WasmConfig::SPRING_DEFAULT;
    let mut wl = whitelisted_intrinsics_for_mask(FEAT_ALL);
    wl.push("ed25519_verify");
    let policy = HostActivationPolicy::with_custom_intrinsics(&["ed25519_verify"]);
    let code_hash = sha256_checksum(&wasm);

    let ed_id = HostFunctionRegistry::builtin()
        .lookup_id("ed25519_verify")
        .expect("ed25519_verify in builtin registry");
    assert_eq!(ed_id.as_u16(), 203);

    let rw_wasmi = WasmFrontend::for_wasmi()
        .validate_and_rewrite_with_policy(
            code_hash,
            &wasm,
            ValidationMode::Setcode,
            &cfg,
            &wl,
            &policy,
        )
        .expect("ed25519_verify contract validates");
    let rw_compiled = WasmFrontend::for_in_module_softfloat()
        .validate_and_rewrite_with_policy(
            code_hash,
            &wasm,
            ValidationMode::Setcode,
            &cfg,
            &wl,
            &policy,
        )
        .expect("ed25519_verify contract validates for compiled engines");
    assert_eq!(
        rw_wasmi.resolved_env_import_id("ed25519_verify"),
        Some(ed_id)
    );

    let inv = test_invocation(1, 2);
    let expected_ret = (-1i32).to_le_bytes().to_vec();
    let expected_calls = vec![
        (ed_id.as_u16(), "ed25519_verify".to_owned()),
        (
            IntrinsicId::SetActionReturnValue.as_u16(),
            "set_action_return_value".to_owned(),
        ),
    ];

    let make_spy = || {
        let backend = InMemoryHostBackend::new(Name::from_raw(1));
        NumericIdSpyHost::new(HostRuntime::new(backend).with_modern_crypto_v1(true))
    };

    let wasmi = WasmiEngine::new(WasmiEngineConfig::default(), &cfg).expect("wasmi");
    let wasmi_mod = wasmi.prepare(&rw_wasmi).expect("wasmi prepare");
    let mut spy = make_spy();
    assert_eq!(
        wasmi
            .execute(&wasmi_mod, &inv, &mut spy)
            .expect("wasmi exec"),
        ExecutionOutcome::Completed
    );
    assert_eq!(spy.inner.backend().return_value, expected_ret);
    assert_eq!(spy.seen_calls, expected_calls);

    let winch = WasmtimeEngine::winch(&cfg).expect("winch");
    let winch_mod = winch.prepare(&rw_compiled).expect("winch prepare");
    let mut spy = make_spy();
    assert_eq!(
        winch
            .execute(&winch_mod, &inv, &mut spy)
            .expect("winch exec"),
        ExecutionOutcome::Completed
    );
    assert_eq!(spy.inner.backend().return_value, expected_ret);
    assert_eq!(spy.seen_calls, expected_calls);

    let cranelift = build_cranelift_engine(&cfg);
    let cl_mod = cranelift.prepare(&rw_compiled).expect("cranelift prepare");
    assert!(!cl_mod.fell_back_to_winch());
    let mut spy = make_spy();
    assert_eq!(
        cranelift
            .execute(&cl_mod, &inv, &mut spy)
            .expect("cranelift exec"),
        ExecutionOutcome::Completed
    );
    assert_eq!(spy.inner.backend().return_value, expected_ret);
    assert_eq!(spy.seen_calls, expected_calls);
}

#[test]
fn spring_rejects_test_v0_host_functions_at_validation_and_runtime_fingerprint_check() {
    let wasm = compile_wat(
        r#"
        (module
          (import "env" "test_v0_add" (func $add (param i64 i64) (result i64)))
          (func (export "apply") (param i64 i64 i64)
            (drop (call $add (local.get 0) (local.get 2)))
          )
        )
        "#,
    );

    let cfg = WasmConfig::SPRING_DEFAULT;
    let code_hash = sha256_checksum(&wasm);
    let mut forged_wl = whitelisted_intrinsics_for_mask(FEAT_ALL);
    forged_wl.push(TEST_V0_ADD_NAME);
    let forged_policy = HostActivationPolicy::with_custom_intrinsics(&[TEST_V0_ADD_NAME]);

    // 1. Spring (`LegacyProfile`) rejects `test_v0_add` at BOTH `Setcode` and `Apply`, even if
    //    someone attempts to forge it into `whitelisted_intrinsics` or `enabled_custom_intrinsics`.
    let spring = LegacyProfile;
    for mode in [ValidationMode::Setcode, ValidationMode::Apply] {
        assert!(
            spring
                .validate_with_policy(code_hash, &wasm, mode, &cfg, &forged_wl, &forged_policy)
                .is_err(),
            "Spring must reject test_v0_add in {mode:?}"
        );
    }

    // 2. Stock Spring `HostRuntime::dispatch` reports `UnknownIntrinsic` for `test_v0_add`.
    let mut spring_rt = HostRuntime::new(InMemoryHostBackend::new(Name::from_raw(1)));
    assert!(matches!(
        spring_rt.dispatch(TEST_V0_ADD_NAME, &[1, 2], None),
        Err(HostError::UnknownIntrinsic { ref symbol }) if symbol == TEST_V0_ADD_NAME
    ));

    // 3. Even a module already validated & prepared under `test_v0` MUST fail closed on ALL 3
    //    engines when executed against a Spring `HostRuntime` (registry fingerprint mismatch!).
    let (test_v0_profile, _table) = build_test_v0_execution_host().expect("test_v0 host");
    let rw_wasmi = WasmFrontend::for_wasmi_with_profile(
        Arc::clone(&test_v0_profile) as Arc<dyn ExecutionProfile>
    )
    .validate_and_rewrite(code_hash, &wasm, ValidationMode::Setcode, &cfg, &forged_wl)
    .expect("test_v0 accepts test_v0_add");
    let rw_compiled = WasmFrontend::for_in_module_softfloat_with_profile(
        test_v0_profile as Arc<dyn ExecutionProfile>,
    )
    .validate_and_rewrite(code_hash, &wasm, ValidationMode::Setcode, &cfg, &forged_wl)
    .expect("test_v0 accepts test_v0_add for compiled engines");

    let inv = test_invocation(1, 2);

    let wasmi = WasmiEngine::new(WasmiEngineConfig::default(), &cfg).expect("wasmi");
    let wasmi_mod = wasmi.prepare(&rw_wasmi).expect("wasmi prepare");
    let err = wasmi
        .execute(&wasmi_mod, &inv, &mut spring_rt)
        .expect_err("wasmi must reject mismatched host registry fingerprint");
    assert!(
        matches!(err, EngineError::InstantiationFailed { ref reason } if reason.contains("fingerprint mismatch")),
        "unexpected wasmi error: {err:?}"
    );

    let winch = WasmtimeEngine::winch(&cfg).expect("winch");
    let winch_mod = winch.prepare(&rw_compiled).expect("winch prepare");
    let err = winch
        .execute(&winch_mod, &inv, &mut spring_rt)
        .expect_err("winch must reject mismatched host registry fingerprint");
    assert!(
        matches!(err, EngineError::InstantiationFailed { ref reason } if reason.contains("fingerprint mismatch")),
        "unexpected winch error: {err:?}"
    );

    let cranelift = build_cranelift_engine(&cfg);
    let cl_mod = cranelift.prepare(&rw_compiled).expect("cranelift prepare");
    assert!(!cl_mod.fell_back_to_winch());
    let err = cranelift
        .execute(&cl_mod, &inv, &mut spring_rt)
        .expect_err("cranelift must reject mismatched host registry fingerprint");
    assert!(
        matches!(err, EngineError::InstantiationFailed { ref reason } if reason.contains("fingerprint mismatch")),
        "unexpected cranelift error: {err:?}"
    );
}

#[test]
fn inactive_protocol_feature_host_functions_stay_unlinkable_at_both_setcode_and_apply() {
    let (profile, dispatch_table) = build_test_v0_execution_host().expect("test_v0 host");
    let reg = dispatch_table.registry();
    let xor_id = reg
        .lookup_id(TEST_V0_GATED_XOR_NAME)
        .expect("test_v0_gated_xor registered");

    let wasm = compile_wat(
        r#"
        (module
          (import "env" "test_v0_gated_xor" (func $xor (param i64 i64) (result i64)))
          (import "env" "set_action_return_value" (func $set_ret (param i32 i32)))
          (memory 1)
          (func (export "apply") (param $r i64) (param $c i64) (param $a i64)
            (i64.store (i32.const 0) (call $xor (local.get $r) (local.get $a)))
            (call $set_ret (i32.const 0) (i32.const 8))
          )
        )
        "#,
    );

    let cfg = WasmConfig::SPRING_DEFAULT;
    let wl = whitelisted_intrinsics_for_mask(FEAT_ALL);
    let code_hash = sha256_checksum(&wasm);

    // 1. Registered != callable: when TEST_V0_GATED_FEATURE_DIGEST is inactive, BOTH Setcode
    //    AND Apply reject the module.
    for mode in [ValidationMode::Setcode, ValidationMode::Apply] {
        let err = profile
            .validate_with_policy(
                code_hash,
                &wasm,
                mode,
                &cfg,
                &wl,
                &HostActivationPolicy::EMPTY,
            )
            .expect_err("inactive feature host function must be unlinkable");
        assert!(
            err.to_string().contains(TEST_V0_GATED_XOR_NAME),
            "unexpected error for {mode:?}: {err}"
        );
    }

    // 2. Runtime defense-in-depth: direct numeric-ID dispatch while feature is inactive also fails.
    {
        let backend = InMemoryHostBackend::new(Name::from_raw(1));
        let mut rt = HostRuntime::new(backend).with_dispatch_table(Arc::clone(&dispatch_table));
        assert!(matches!(
            rt.dispatch_host_id(xor_id.as_u16(), TEST_V0_GATED_XOR_NAME, &[0xAA, 0x55], None),
            Err(HostError::ProtocolFeatureInactive(ref err))
                if err.digest == TEST_V0_GATED_FEATURE_DIGEST && err.name == TEST_V0_GATED_XOR_NAME
        ));
    }

    // 3. Once activated, BOTH Setcode and Apply accept, and ALL 3 engines execute by numeric ID!
    let active_digests = [TEST_V0_GATED_FEATURE_DIGEST];
    let active_policy = HostActivationPolicy::with_active_features(&active_digests);
    let wasmi_fe =
        WasmFrontend::for_wasmi_with_profile(Arc::clone(&profile) as Arc<dyn ExecutionProfile>);
    let compiled_fe = WasmFrontend::for_in_module_softfloat_with_profile(
        Arc::clone(&profile) as Arc<dyn ExecutionProfile>
    );
    for mode in [ValidationMode::Setcode, ValidationMode::Apply] {
        profile
            .validate_with_policy(code_hash, &wasm, mode, &cfg, &wl, &active_policy)
            .expect("activated feature host function validates");
    }
    let rw_wasmi = wasmi_fe
        .validate_and_rewrite_with_policy(
            code_hash,
            &wasm,
            ValidationMode::Apply,
            &cfg,
            &wl,
            &active_policy,
        )
        .expect("wasmi rewrite");
    let rw_compiled = compiled_fe
        .validate_and_rewrite_with_policy(
            code_hash,
            &wasm,
            ValidationMode::Apply,
            &cfg,
            &wl,
            &active_policy,
        )
        .expect("compiled rewrite");

    let r_raw = 0xDEAD_BEEF_CAFE_BABEu64;
    let a_raw = 0x0123_4567_89AB_CDEFu64;
    let expected_ret = (r_raw ^ a_raw).to_le_bytes().to_vec();
    let inv = test_invocation(r_raw, a_raw);

    let make_active_spy = || {
        let mut backend = InMemoryHostBackend::new(Name::from_raw(r_raw));
        backend
            .activated_features
            .insert(TEST_V0_GATED_FEATURE_DIGEST);
        NumericIdSpyHost::new(
            HostRuntime::new(backend).with_dispatch_table(Arc::clone(&dispatch_table)),
        )
    };

    let wasmi = WasmiEngine::new(WasmiEngineConfig::default(), &cfg).expect("wasmi");
    let wasmi_mod = wasmi.prepare(&rw_wasmi).expect("wasmi prepare");
    let mut spy = make_active_spy();
    assert_eq!(
        wasmi
            .execute(&wasmi_mod, &inv, &mut spy)
            .expect("wasmi exec"),
        ExecutionOutcome::Completed
    );
    assert_eq!(spy.inner.backend().return_value, expected_ret);
    assert_eq!(spy.seen_calls[0].0, xor_id.as_u16());

    let winch = WasmtimeEngine::winch(&cfg).expect("winch");
    let winch_mod = winch.prepare(&rw_compiled).expect("winch prepare");
    let mut spy = make_active_spy();
    assert_eq!(
        winch
            .execute(&winch_mod, &inv, &mut spy)
            .expect("winch exec"),
        ExecutionOutcome::Completed
    );
    assert_eq!(spy.inner.backend().return_value, expected_ret);
    assert_eq!(spy.seen_calls[0].0, xor_id.as_u16());

    let cranelift = build_cranelift_engine(&cfg);
    let cl_mod = cranelift.prepare(&rw_compiled).expect("cranelift prepare");
    assert!(!cl_mod.fell_back_to_winch());
    let mut spy = make_active_spy();
    assert_eq!(
        cranelift
            .execute(&cl_mod, &inv, &mut spy)
            .expect("cranelift exec"),
        ExecutionOutcome::Completed
    );
    assert_eq!(spy.inner.backend().return_value, expected_ret);
    assert_eq!(spy.seen_calls[0].0, xor_id.as_u16());

    // 4. Built-in extensions registered in `HostFunctionRegistry::builtin()` also stay unlinkable
    //    under Spring (`LegacyProfile`) at both `Setcode` and `Apply` when disabled!
    let disabled_ext_wasm = compile_wat(
        r#"
        (module
          (import "env" "ed25519_verify" (func (param i32 i32 i32 i32 i32 i32) (result i32)))
          (func (export "apply") (param i64 i64 i64))
        )
        "#,
    );
    let ext_hash = sha256_checksum(&disabled_ext_wasm);
    for mode in [ValidationMode::Setcode, ValidationMode::Apply] {
        assert!(
            LegacyProfile
                .validate_with_policy(
                    ext_hash,
                    &disabled_ext_wasm,
                    mode,
                    &cfg,
                    &wl,
                    &HostActivationPolicy::EMPTY,
                )
                .is_err(),
            "inactive built-in extension must stay unlinkable in {mode:?}"
        );
    }
}

#[test]
fn core_ownership_id_reuse_and_signature_or_activation_mutation_fail_closed() {
    let noop = |_ctx: &mut antelope_host::CustomHostCallContext<'_>| Ok(None);

    // 1. Registering a core-owned name (`sha256`, `mldsa_verify`) fails closed.
    let core_name_spec = ModuleHostFunctionSpec::new(
        "sha256",
        vec![WasmValType::I32, WasmValType::I32, WasmValType::I32],
        vec![],
        HostActivation::SpringGenesis,
    );
    assert!(matches!(
        HostFunctionRegistry::with_module_functions(std::slice::from_ref(&core_name_spec)),
        Err(HostRegistryError::CoreNameOwned { ref name, core_id })
            if name == "sha256" && core_id == IntrinsicId::Sha256.as_u16()
    ));
    assert!(matches!(
        HostDispatchTableBuilder::new()
            .register(core_name_spec, noop)
            .build(),
        Err(HostRegistryError::CoreNameOwned { .. })
    ));

    // 2. Reusing any core numeric ID (`0`, `120`, `199`) fails closed.
    for core_id in [
        0u16,
        IntrinsicId::Sha256.as_u16(),
        IntrinsicId::FndsaVerify.as_u16(),
    ] {
        let reuse_id = ModuleHostFunctionSpec::new(
            "test_v0_steal_core_id",
            vec![],
            vec![],
            HostActivation::ProfileGenesis,
        )
        .with_requested_id(core_id);
        assert!(matches!(
            HostDispatchTableBuilder::new()
                .register(reuse_id, noop)
                .build(),
            Err(HostRegistryError::CoreIdReserved { requested_id, .. }) if requested_id == core_id
        ));
    }

    // 3. Altering a core function's signature (params or results) fails closed.
    let altered_sig = ModuleHostFunctionSpec::new(
        "db_get_i64",
        vec![WasmValType::I64],
        vec![WasmValType::I64],
        HostActivation::SpringGenesis,
    );
    assert!(matches!(
        HostDispatchTableBuilder::new()
            .register(altered_sig, noop)
            .build(),
        Err(HostRegistryError::CoreSignatureMutation { ref name, core_id, .. })
            if name == "db_get_i64" && core_id == IntrinsicId::DbGetI64.as_u16()
    ));

    // 4. Altering a core function's activation gate fails closed.
    let altered_act = ModuleHostFunctionSpec::new(
        "bls_g1_add",
        vec![WasmValType::I32; 6],
        vec![WasmValType::I32],
        HostActivation::ProfileGenesis,
    );
    assert!(matches!(
        HostDispatchTableBuilder::new()
            .register(altered_act, noop)
            .build(),
        Err(HostRegistryError::CoreActivationMutation { ref name, core_id, .. })
            if name == "bls_g1_add" && core_id == IntrinsicId::BlsG1Add.as_u16()
    ));

    // 5. Shadowing a built-in extension name fails closed.
    let shadow_ext = ModuleHostFunctionSpec::new(
        "ed25519_verify",
        vec![WasmValType::I32; 6],
        vec![WasmValType::I32],
        HostActivation::ProfileGenesis,
    );
    assert!(matches!(
        HostDispatchTableBuilder::new()
            .register(shadow_ext, noop)
            .build(),
        Err(HostRegistryError::BuiltinExtensionNameOwned { ref name }) if name == "ed25519_verify"
    ));

    // 6. Duplicate module names, empty names, and >1 MVP results all fail closed.
    let dup = ModuleHostFunctionSpec::new(
        "test_v0_dup",
        vec![],
        vec![],
        HostActivation::ProfileGenesis,
    );
    assert!(matches!(
        HostFunctionRegistry::with_module_functions(&[dup.clone(), dup]),
        Err(HostRegistryError::DuplicateFunctionName { ref name }) if name == "test_v0_dup"
    ));
    let empty_name =
        ModuleHostFunctionSpec::new("", vec![], vec![], HostActivation::ProfileGenesis);
    assert!(matches!(
        HostFunctionRegistry::with_module_functions(&[empty_name]),
        Err(HostRegistryError::EmptyFunctionName)
    ));
    let multi_res = ModuleHostFunctionSpec::new(
        "test_v0_multi_res",
        vec![],
        vec![WasmValType::I32, WasmValType::I32],
        HostActivation::ProfileGenesis,
    );
    assert!(matches!(
        HostFunctionRegistry::with_module_functions(&[multi_res]),
        Err(HostRegistryError::TooManyResults { count: 2, .. })
    ));
}

#[test]
fn deterministic_registry_fingerprint_is_stable_and_sensitive_to_every_tuple_field() {
    let specs_fwd = test_v0_module_host_specs();
    let mut specs_rev = specs_fwd.clone();
    specs_rev.reverse();

    let reg_fwd = HostFunctionRegistry::with_module_functions(&specs_fwd).expect("fwd registry");
    let reg_rev = HostFunctionRegistry::with_module_functions(&specs_rev).expect("rev registry");
    let (_, table) = build_test_v0_execution_host().expect("test_v0 host");

    // Identical across repeated constructions and reversed registration order.
    assert_eq!(reg_fwd, reg_rev);
    assert_eq!(reg_fwd.fingerprint(), reg_rev.fingerprint());
    assert_eq!(reg_fwd.fingerprint(), table.fingerprint());
    assert_ne!(
        reg_fwd.fingerprint(),
        HostFunctionRegistry::builtin().fingerprint()
    );

    // Core 0..200 unchanged; non-core 200..N strictly sorted by name.
    for i in 0..INTRINSIC_ID_COUNT {
        assert_eq!(
            reg_fwd.entries()[i],
            HostFunctionRegistry::builtin().entries()[i]
        );
        assert_eq!(reg_fwd.entries()[i].ownership, HostFunctionOwnership::Core);
    }
    for pair in reg_fwd.entries()[INTRINSIC_ID_COUNT..].windows(2) {
        assert!(pair[0].name < pair[1].name);
        assert_eq!(pair[0].id.as_u16() + 1, pair[1].id.as_u16());
    }

    let base_entries = reg_fwd.entries().to_vec();
    let base_fp = reg_fwd.fingerprint();
    let xor_idx = reg_fwd
        .lookup_id(TEST_V0_GATED_XOR_NAME)
        .expect("xor id")
        .as_usize();

    // 1. Mutating `name` changes fingerprint.
    let mut m_name = base_entries.clone();
    m_name[xor_idx].name.push_str("_v2");
    assert_ne!(
        HostFunctionRegistry::compute_fingerprint_for_entries(&m_name),
        base_fp
    );

    // 2. Mutating `params` changes fingerprint.
    let mut m_params = base_entries.clone();
    m_params[xor_idx].params = vec![WasmValType::I32, WasmValType::I32];
    assert_ne!(
        HostFunctionRegistry::compute_fingerprint_for_entries(&m_params),
        base_fp
    );

    // 3. Mutating `results` changes fingerprint.
    let mut m_results = base_entries.clone();
    m_results[xor_idx].results = vec![WasmValType::I32];
    assert_ne!(
        HostFunctionRegistry::compute_fingerprint_for_entries(&m_results),
        base_fp
    );

    // 4. Mutating `id` changes fingerprint.
    let mut m_id = base_entries.clone();
    m_id[xor_idx].id = HostFunctionId::from_raw(999);
    assert_ne!(
        HostFunctionRegistry::compute_fingerprint_for_entries(&m_id),
        base_fp
    );

    // 5. Mutating `activation` (both kind AND single bit in protocol feature digest) changes fingerprint.
    let mut m_act_kind = base_entries.clone();
    m_act_kind[xor_idx].activation = HostActivation::ProfileGenesis;
    assert_ne!(
        HostFunctionRegistry::compute_fingerprint_for_entries(&m_act_kind),
        base_fp
    );

    let mut m_act_bit = base_entries.clone();
    let mut flipped = *TEST_V0_GATED_FEATURE_DIGEST.as_bytes();
    flipped[31] ^= 0x01;
    m_act_bit[xor_idx].activation =
        HostActivation::ProtocolFeature(Checksum256::from_bytes(flipped));
    assert_ne!(
        HostFunctionRegistry::compute_fingerprint_for_entries(&m_act_bit),
        base_fp
    );

    // 6. Mutating each precondition flag (`context_free_allowed`, `context_free_only`,
    //    `privileged_only`) changes the fingerprint.
    let mut m_cf_allowed = base_entries.clone();
    m_cf_allowed[xor_idx].context_free_allowed = !m_cf_allowed[xor_idx].context_free_allowed;
    assert_ne!(
        HostFunctionRegistry::compute_fingerprint_for_entries(&m_cf_allowed),
        base_fp
    );

    let mut m_cf_only = base_entries.clone();
    m_cf_only[xor_idx].context_free_only = !m_cf_only[xor_idx].context_free_only;
    assert_ne!(
        HostFunctionRegistry::compute_fingerprint_for_entries(&m_cf_only),
        base_fp
    );

    let mut m_priv_only = base_entries;
    m_priv_only[xor_idx].privileged_only = !m_priv_only[xor_idx].privileged_only;
    assert_ne!(
        HostFunctionRegistry::compute_fingerprint_for_entries(&m_priv_only),
        base_fp
    );
}

#[test]
fn unfingerprinted_module_non_core_import_dispatches_safely_with_shifted_host_table() {
    use antelope_host::{HostDispatchTableBuilder, HostError};

    let wasm = compile_wat(
        r#"
        (module
          (import "env" "ed25519_verify" (func $ed (param i32 i32 i32 i32 i32 i32) (result i32)))
          (import "env" "set_action_return_value" (func $set_ret (param i32 i32)))
          (memory 1)
          (func (export "apply") (param $r i64) (param $c i64) (param $a i64)
            ;; Invalid 1-byte sig/pk returns -1 cleanly without trapping.
            (i32.store (i32.const 128)
              (call $ed (i32.const 0) (i32.const 4) (i32.const 16) (i32.const 1) (i32.const 32) (i32.const 1)))
            (call $set_ret (i32.const 128) (i32.const 4))
          )
        )
        "#,
    );

    // Build a custom HostDispatchTable registering `"aaa_shift_slot"`, which sorts strictly
    // before `"ed25519_verify"`, shifting `ed25519_verify` from builtin ID 203 to ID 204.
    let shifted_table = Arc::new(
        HostDispatchTableBuilder::new()
            .register(
                ModuleHostFunctionSpec::new(
                    "aaa_shift_slot",
                    vec![WasmValType::I64],
                    vec![WasmValType::I64],
                    HostActivation::ProfileGenesis,
                ),
                |ctx| {
                    ctx.check_deadline()?;
                    Err(HostError::Execution {
                        reason: "aaa_shift_slot must not be mis-dispatched".to_owned(),
                    })
                },
            )
            .build()
            .expect("shifted dispatch table"),
    );
    assert_eq!(
        shifted_table
            .lookup_id("aaa_shift_slot")
            .map(|id| id.as_u16()),
        Some(200)
    );
    assert_eq!(
        shifted_table
            .lookup_id("ed25519_verify")
            .map(|id| id.as_u16()),
        Some(204),
        "ed25519_verify must shift from 203 to 204 when aaa_shift_slot sorts before it"
    );

    let cfg = WasmConfig::SPRING_DEFAULT;
    let mut wl = whitelisted_intrinsics_for_mask(FEAT_ALL);
    wl.push("ed25519_verify");
    let policy = HostActivationPolicy::with_custom_intrinsics(&["ed25519_verify"]);
    let code_hash = sha256_checksum(&wasm);

    let mut rw_wasmi = WasmFrontend::for_wasmi()
        .validate_and_rewrite_with_policy(
            code_hash,
            &wasm,
            ValidationMode::Setcode,
            &cfg,
            &wl,
            &policy,
        )
        .expect("wasmi validate");
    rw_wasmi.host_registry_fingerprint = None;
    rw_wasmi.resolved_env_imports.clear();

    let mut rw_compiled = WasmFrontend::for_in_module_softfloat()
        .validate_and_rewrite_with_policy(
            code_hash,
            &wasm,
            ValidationMode::Setcode,
            &cfg,
            &wl,
            &policy,
        )
        .expect("compiled validate");
    rw_compiled.host_registry_fingerprint = None;
    rw_compiled.resolved_env_imports.clear();

    let inv = test_invocation(1, 2);
    let expected_ret = (-1i32).to_le_bytes().to_vec();

    // 1. Wasmi: unfingerprinted module resolves `ed25519_verify` to UNKNOWN_INTRINSIC_ID
    //    and dispatches by name through the shifted HostDispatchTable cleanly.
    let wasmi = WasmiEngine::new(WasmiEngineConfig::default(), &cfg).expect("wasmi");
    let wasmi_mod = wasmi.prepare(&rw_wasmi).expect("wasmi prepare");
    {
        let backend = InMemoryHostBackend::new(Name::from_raw(1));
        let mut rt = HostRuntime::new(backend)
            .with_modern_crypto_v1(true)
            .with_dispatch_table(Arc::clone(&shifted_table));
        assert_eq!(
            wasmi
                .execute(&wasmi_mod, &inv, &mut rt)
                .expect("wasmi exec"),
            ExecutionOutcome::Completed
        );
        assert_eq!(rt.backend().return_value, expected_ret);
    }

    // 2. Wasmtime Winch: identical behavior on the shifted HostDispatchTable.
    let winch = WasmtimeEngine::winch(&cfg).expect("winch");
    let winch_mod = winch.prepare(&rw_compiled).expect("winch prepare");
    {
        let backend = InMemoryHostBackend::new(Name::from_raw(1));
        let mut rt = HostRuntime::new(backend)
            .with_modern_crypto_v1(true)
            .with_dispatch_table(Arc::clone(&shifted_table));
        assert_eq!(
            winch
                .execute(&winch_mod, &inv, &mut rt)
                .expect("winch exec"),
            ExecutionOutcome::Completed
        );
        assert_eq!(rt.backend().return_value, expected_ret);
    }
}

#[test]
fn custom_host_function_enforces_structured_preconditions_and_deadline_checkpoints() {
    use antelope_host::{HostDispatchTableBuilder, HostError};

    let mut priv_spec = ModuleHostFunctionSpec::new(
        "test_v0_priv_op",
        vec![],
        vec![WasmValType::I32],
        HostActivation::ProfileGenesis,
    );
    priv_spec.context_free_allowed = false;
    priv_spec.privileged_only = true;

    let table = Arc::new(
        HostDispatchTableBuilder::new()
            .register(priv_spec, |ctx| {
                ctx.check_deadline()?;
                Ok(Some(7))
            })
            .build()
            .expect("table build"),
    );

    let mut backend = InMemoryHostBackend::new(Name::from_raw(42));
    backend.context_free = true;
    let mut rt = HostRuntime::new(backend).with_dispatch_table(table);
    assert!(matches!(
        rt.dispatch("test_v0_priv_op", &[], None),
        Err(HostError::ContextFreeViolation { ref name }) if name == "test_v0_priv_op"
    ));

    rt.backend_mut().context_free = false;
    rt.backend_mut().privileged_receiver = false;
    assert!(matches!(
        rt.dispatch("test_v0_priv_op", &[], None),
        Err(HostError::PrivilegedRequired { ref name, .. }) if name.as_ref() == "test_v0_priv_op"
    ));

    rt.backend_mut().privileged_receiver = true;
    assert_eq!(rt.dispatch("test_v0_priv_op", &[], None).unwrap(), Some(7));
}
