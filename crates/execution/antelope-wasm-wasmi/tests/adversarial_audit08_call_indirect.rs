//! Independent Audit #08 adversarial suite for `antelope-wasm-frontend` +
//! `antelope-wasm-wasmi`:
//!
//! 1. **Fork #2 (High-Arity `call_indirect` Signature Identity):**
//!    - Reproduces Audit #08's exact PoC: a table containing a `1,000 × i32`
//!      function invoked via `call_indirect` with a `999 × i32` type MUST TRAP
//!      on `WasmiEngine`, while invoking with the matching `1,000 × i32` type
//!      MUST SUCCEED and return the exact computed value!
//!    - Also proves `1,000 × i32` vs `1,000 × i64`, `1,001 × i32` vs
//!      `1,000 × i32`, uninitialized table slots, out-of-bounds table indices,
//!      and overlapping `elem` segments (last-segment-wins per W3C WASM 1.0 MVP)
//!      all enforce exact original signature identity.
//! 2. **Pooled `WasmiPreparedModule` Clean-Slate Isolation After `DeadlineExceeded`
//!    and `HostAbort`:**
//!    - Closes Audit #08's `WasmiEngine` reuse coverage gap: mutates globals,
//!      clobbers active data segments, dirties zero holes (with and without
//!      `memory.grow`), then terminates via `TrapKind::DeadlineExceeded` AND via
//!      `TrapKind::HostAbort`; asserts subsequent actions on the SAME pooled
//!      `WasmiPreparedModule` observe 100% pristine initial globals, active data
//!      segments, `memory.size`, and zeroed pages.

use std::str::FromStr;
use std::sync::atomic::{AtomicU32, Ordering};

use antelope_primitives::{Checksum256, Name};
use antelope_wasm_engine::{ApplyInvocation, ExecutionOutcome, HostContext, TrapKind, WasmEngine};
use antelope_wasm_frontend::{ValidationMode, WasmConfig, WasmFrontend};
use antelope_wasm_wasmi::{FuelSliceContract, WasmiEngine, WasmiEngineConfig};
use sha2::{Digest, Sha256};

// =============================================================================
// Clean-Room WASM 1.0 MVP Binary Builder
// =============================================================================

const WASM_HEADER: [u8; 8] = [0x00, b'a', b's', b'm', 0x01, 0x00, 0x00, 0x00];
const SEC_TYPE: u8 = 1;
const SEC_IMPORT: u8 = 2;
const SEC_FUNCTION: u8 = 3;
const SEC_TABLE: u8 = 4;
const SEC_MEMORY: u8 = 5;
const SEC_GLOBAL: u8 = 6;
const SEC_EXPORT: u8 = 7;
const SEC_ELEMENT: u8 = 9;
const SEC_CODE: u8 = 10;
const SEC_DATA: u8 = 11;

const TY_I32: u8 = 0x7F;
const TY_I64: u8 = 0x7E;

fn n(s: &str) -> Name {
    Name::from_str(s).expect("valid antelope name")
}

fn sha256_hash(bytes: &[u8]) -> Checksum256 {
    let mut h = Sha256::new();
    h.update(bytes);
    Checksum256::from_bytes(h.finalize().into())
}

fn push_leb_u32(out: &mut Vec<u8>, mut val: u32) {
    loop {
        let mut byte = (val & 0x7F) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if val == 0 {
            break;
        }
    }
}

fn push_leb_i32(out: &mut Vec<u8>, mut val: i32) {
    loop {
        let byte = (val & 0x7F) as u8;
        val >>= 7;
        let done = (val == 0 && (byte & 0x40) == 0) || (val == -1 && (byte & 0x40) != 0);
        out.push(if done { byte } else { byte | 0x80 });
        if done {
            break;
        }
    }
}

fn push_leb_i64(out: &mut Vec<u8>, mut val: i64) {
    loop {
        let byte = (val & 0x7F) as u8;
        val >>= 7;
        let done = (val == 0 && (byte & 0x40) == 0) || (val == -1 && (byte & 0x40) != 0);
        out.push(if done { byte } else { byte | 0x80 });
        if done {
            break;
        }
    }
}

fn push_str(out: &mut Vec<u8>, s: &str) {
    push_leb_u32(out, u32::try_from(s.len()).unwrap());
    out.extend_from_slice(s.as_bytes());
}

fn push_section(wasm: &mut Vec<u8>, id: u8, body: &[u8]) {
    wasm.push(id);
    push_leb_u32(wasm, u32::try_from(body.len()).unwrap());
    wasm.extend_from_slice(body);
}

fn push_func_type(sec: &mut Vec<u8>, params: &[u8], results: &[u8]) {
    sec.push(0x60);
    push_leb_u32(sec, u32::try_from(params.len()).unwrap());
    sec.extend_from_slice(params);
    push_leb_u32(sec, u32::try_from(results.len()).unwrap());
    sec.extend_from_slice(results);
}

fn push_import_func(sec: &mut Vec<u8>, module: &str, field: &str, type_idx: u32) {
    push_str(sec, module);
    push_str(sec, field);
    sec.push(0x00);
    push_leb_u32(sec, type_idx);
}

fn push_i32_const(code: &mut Vec<u8>, v: i32) {
    code.push(0x41);
    push_leb_i32(code, v);
}

fn push_i64_const(code: &mut Vec<u8>, v: i64) {
    code.push(0x42);
    push_leb_i64(code, v);
}

fn push_local_get(code: &mut Vec<u8>, idx: u32) {
    code.push(0x20);
    push_leb_u32(code, idx);
}

fn push_global_get(code: &mut Vec<u8>, idx: u32) {
    code.push(0x23);
    push_leb_u32(code, idx);
}

fn push_global_set(code: &mut Vec<u8>, idx: u32) {
    code.push(0x24);
    push_leb_u32(code, idx);
}

fn push_i32_load(code: &mut Vec<u8>, offset: u32) {
    code.push(0x28);
    push_leb_u32(code, 2);
    push_leb_u32(code, offset);
}

fn push_i64_load(code: &mut Vec<u8>, offset: u32) {
    code.push(0x29);
    push_leb_u32(code, 3);
    push_leb_u32(code, offset);
}

fn push_i32_store(code: &mut Vec<u8>, offset: u32) {
    code.push(0x36);
    push_leb_u32(code, 2);
    push_leb_u32(code, offset);
}

fn push_i64_store(code: &mut Vec<u8>, offset: u32) {
    code.push(0x37);
    push_leb_u32(code, 3);
    push_leb_u32(code, offset);
}

fn push_call(code: &mut Vec<u8>, func_idx: u32) {
    code.push(0x10);
    push_leb_u32(code, func_idx);
}

fn push_call_indirect(code: &mut Vec<u8>, type_idx: u32) {
    code.push(0x11);
    push_leb_u32(code, type_idx);
    code.push(0x00); // table 0
}

fn push_body(code_sec: &mut Vec<u8>, locals: &[(u32, u8)], ops: &[u8]) {
    let mut b = Vec::new();
    push_leb_u32(&mut b, u32::try_from(locals.len()).unwrap());
    for &(cnt, ty) in locals {
        push_leb_u32(&mut b, cnt);
        b.push(ty);
    }
    b.extend_from_slice(ops);
    b.push(0x0B);
    push_leb_u32(code_sec, u32::try_from(b.len()).unwrap());
    code_sec.extend_from_slice(&b);
}

fn push_elem_segment(sec: &mut Vec<u8>, offset: u32, func_indices: &[u32]) {
    sec.push(0x00); // table 0
    push_i32_const(sec, offset as i32);
    sec.push(0x0B); // end
    push_leb_u32(sec, u32::try_from(func_indices.len()).unwrap());
    for &idx in func_indices {
        push_leb_u32(sec, idx);
    }
}

fn push_data_segment(sec: &mut Vec<u8>, mem_offset: u32, payload: &[u8]) {
    sec.push(0x00);
    push_i32_const(sec, mem_offset as i32);
    sec.push(0x0B);
    push_leb_u32(sec, u32::try_from(payload.len()).unwrap());
    sec.extend_from_slice(payload);
}

// =============================================================================
// Minimal HostContext Harness
// =============================================================================

struct RecordingHost {
    receiver: Name,
    recorded_values: Vec<u64>,
    max_deadline_polls: Option<u32>,
    deadline_polls: AtomicU32,
}

impl RecordingHost {
    fn new(receiver: Name) -> Self {
        Self {
            receiver,
            recorded_values: Vec::new(),
            max_deadline_polls: None,
            deadline_polls: AtomicU32::new(0),
        }
    }

    fn with_deadline_after_polls(receiver: Name, polls: u32) -> Self {
        Self {
            receiver,
            recorded_values: Vec::new(),
            max_deadline_polls: Some(polls),
            deadline_polls: AtomicU32::new(0),
        }
    }
}

impl HostContext for RecordingHost {
    fn receiver(&self) -> Name {
        self.receiver
    }

    fn check_deadline(&self) -> Result<(), TrapKind> {
        let count = self.deadline_polls.fetch_add(1, Ordering::Relaxed) + 1;
        if let Some(limit) = self.max_deadline_polls
            && count > limit
        {
            return Err(TrapKind::DeadlineExceeded);
        }
        Ok(())
    }

    fn call_host(
        &mut self,
        symbol: &str,
        args: &[u64],
        _linear_memory: &mut [u8],
    ) -> Result<Option<u64>, TrapKind> {
        match symbol {
            // `env.printui(i64)` used to record observed return values cleanly
            "printui" => {
                self.recorded_values.push(args[0]);
                Ok(None)
            }
            // `env.eosio_assert(i32 cond, i32 msg_ptr)` aborts with HostAbort when cond == 0
            "eosio_assert" => {
                if (args[0] as u32) == 0 {
                    Err(TrapKind::HostAbort {
                        message: "eosio_assert failed".to_string(),
                    })
                } else {
                    Ok(None)
                }
            }
            other => Err(TrapKind::HostAbort {
                message: format!("unexpected host call {other}"),
            }),
        }
    }
}

fn prepare_module(engine: &WasmiEngine, wasm: &[u8]) -> antelope_wasm_wasmi::WasmiPreparedModule {
    let cfg = WasmConfig::default();
    let frontend = WasmFrontend::for_wasmi();
    let whitelist: &[&str] = &["printui", "eosio_assert"];
    let validated = frontend
        .validate(
            sha256_hash(wasm),
            wasm,
            ValidationMode::Setcode,
            &cfg,
            whitelist,
        )
        .expect("contract MUST validate under Antelope WasmConfig");
    let rewritten = frontend
        .rewrite(&validated)
        .expect("contract MUST rewrite cleanly");
    engine
        .prepare(&rewritten)
        .expect("WasmiEngine MUST prepare rewritten contract")
}

fn run_action(
    engine: &WasmiEngine,
    prepared: &antelope_wasm_wasmi::WasmiPreparedModule,
    action: &str,
    host: &mut RecordingHost,
) -> ExecutionOutcome {
    let inv = ApplyInvocation {
        receiver: n("alice"),
        code: n("alice"),
        action: n(action),
        max_pages: WasmConfig::default().max_pages,
        max_call_depth: WasmConfig::default().max_call_depth,
        deadline_us: 100_000,
    };
    engine
        .execute(prepared, &inv, host)
        .expect("engine.execute must not return EngineError")
}

fn assert_trapped_type_mismatch(outcome: &ExecutionOutcome, label: &str) {
    assert_eq!(
        outcome,
        &ExecutionOutcome::Trapped(TrapKind::IndirectCallTypeMismatch),
        "{label}: expected strictly TrapKind::IndirectCallTypeMismatch, got {outcome:?}"
    );
}

fn assert_trapped_undefined_element(outcome: &ExecutionOutcome, label: &str) {
    assert_eq!(
        outcome,
        &ExecutionOutcome::Trapped(TrapKind::UndefinedTableElement),
        "{label}: expected strictly TrapKind::UndefinedTableElement, got {outcome:?}"
    );
}

// =============================================================================
// Test 1: Audit #08 Fork #2 PoC — 1,000 x i32 vs 999 x i32, 1,001 x i32,
//         1,000 x i64, uninitialized slot, and out-of-bounds slot
// =============================================================================

fn build_fork2_high_arity_call_indirect_wasm() -> Vec<u8> {
    let mut wasm = WASM_HEADER.to_vec();

    // Types:
    //  0: (i64, i64, i64) -> ()   [apply]
    //  1: (i64) -> ()             [env.printui]
    //  2: (1000 x i32) -> i32     [target_1000]
    //  3: (999  x i32) -> i32     [mismatched arity -1]
    //  4: (1001 x i32) -> i32     [mismatched arity +1]
    //  5: (1000 x i64) -> i32     [same arity 1000, mismatched param type i64 vs i32]
    let p1000_i32 = vec![TY_I32; 1_000];
    let p999_i32 = vec![TY_I32; 999];
    let p1001_i32 = vec![TY_I32; 1_001];
    let p1000_i64 = vec![TY_I64; 1_000];

    let mut type_sec = Vec::new();
    push_leb_u32(&mut type_sec, 6);
    push_func_type(&mut type_sec, &[TY_I64, TY_I64, TY_I64], &[]);
    push_func_type(&mut type_sec, &[TY_I64], &[]);
    push_func_type(&mut type_sec, &p1000_i32, &[TY_I32]);
    push_func_type(&mut type_sec, &p999_i32, &[TY_I32]);
    push_func_type(&mut type_sec, &p1001_i32, &[TY_I32]);
    push_func_type(&mut type_sec, &p1000_i64, &[TY_I32]);
    push_section(&mut wasm, SEC_TYPE, &type_sec);

    // Import func 0: env.printui (type 1)
    let mut imp_sec = Vec::new();
    push_leb_u32(&mut imp_sec, 1);
    push_import_func(&mut imp_sec, "env", "printui", 1);
    push_section(&mut wasm, SEC_IMPORT, &imp_sec);

    // Defined functions:
    //  func 1: apply (type 0)
    //  func 2: target_1000 (type 2: 1000 x i32 -> i32)
    let mut func_sec = Vec::new();
    push_leb_u32(&mut func_sec, 2);
    push_leb_u32(&mut func_sec, 0);
    push_leb_u32(&mut func_sec, 2);
    push_section(&mut wasm, SEC_FUNCTION, &func_sec);

    // Table: min=4, max=4 funcref
    let mut tbl_sec = Vec::new();
    push_leb_u32(&mut tbl_sec, 1);
    tbl_sec.push(0x70); // funcref
    tbl_sec.push(0x01); // has max
    push_leb_u32(&mut tbl_sec, 4);
    push_leb_u32(&mut tbl_sec, 4);
    push_section(&mut wasm, SEC_TABLE, &tbl_sec);

    // Memory: min=1, max=1
    let mut mem_sec = Vec::new();
    push_leb_u32(&mut mem_sec, 1);
    mem_sec.push(0x01);
    push_leb_u32(&mut mem_sec, 1);
    push_leb_u32(&mut mem_sec, 1);
    push_section(&mut wasm, SEC_MEMORY, &mem_sec);

    // Exports: memory + apply
    let mut exp_sec = Vec::new();
    push_leb_u32(&mut exp_sec, 2);
    push_str(&mut exp_sec, "memory");
    exp_sec.push(0x02);
    push_leb_u32(&mut exp_sec, 0);
    push_str(&mut exp_sec, "apply");
    exp_sec.push(0x00);
    push_leb_u32(&mut exp_sec, 1);
    push_section(&mut wasm, SEC_EXPORT, &exp_sec);

    // Element section: slot 0 = func 2 (target_1000); slots 1..=3 remain uninitialized!
    let mut elem_sec = Vec::new();
    push_leb_u32(&mut elem_sec, 1);
    push_elem_segment(&mut elem_sec, 0, &[2]);
    push_section(&mut wasm, SEC_ELEMENT, &elem_sec);

    // Function 1 (`apply`) dispatches on action name:
    let mut apply_ops = Vec::new();

    // Branch "oka": matching 1,000 x i32 -> i32 call_indirect on slot 0
    push_local_get(&mut apply_ops, 2);
    push_i64_const(&mut apply_ops, n("oka").as_u64() as i64);
    apply_ops.push(0x51);
    apply_ops.push(0x04);
    apply_ops.push(0x40);
    {
        for i in 0..1_000u32 {
            let val = match i {
                0 => 10,
                998 => 20,
                999 => 30,
                _ => 0,
            };
            push_i32_const(&mut apply_ops, val);
        }
        push_i32_const(&mut apply_ops, 0); // table slot 0
        push_call_indirect(&mut apply_ops, 2); // type 2 (1000 x i32 -> i32)
        apply_ops.push(0xAD); // i64.extend_i32_u
        push_call(&mut apply_ops, 0); // env.printui
        apply_ops.push(0x0F); // return
    }
    apply_ops.push(0x0B);

    // Branch "badone": Audit #08 PoC — 999 x i32 call_indirect on slot 0 (which holds 1000 x i32)!
    push_local_get(&mut apply_ops, 2);
    push_i64_const(&mut apply_ops, n("badone").as_u64() as i64);
    apply_ops.push(0x51);
    apply_ops.push(0x04);
    apply_ops.push(0x40);
    {
        for _ in 0..999u32 {
            push_i32_const(&mut apply_ops, 1);
        }
        push_i32_const(&mut apply_ops, 0); // slot 0 = target_1000
        push_call_indirect(&mut apply_ops, 3); // type 3 (999 x i32 -> i32)
        apply_ops.push(0xAD);
        push_call(&mut apply_ops, 0);
        apply_ops.push(0x0F);
    }
    apply_ops.push(0x0B);

    // Branch "badtwo": 1,001 x i32 call_indirect on slot 0 (which holds 1,000 x i32)!
    push_local_get(&mut apply_ops, 2);
    push_i64_const(&mut apply_ops, n("badtwo").as_u64() as i64);
    apply_ops.push(0x51);
    apply_ops.push(0x04);
    apply_ops.push(0x40);
    {
        for _ in 0..1_001u32 {
            push_i32_const(&mut apply_ops, 1);
        }
        push_i32_const(&mut apply_ops, 0);
        push_call_indirect(&mut apply_ops, 4); // type 4 (1001 x i32 -> i32)
        apply_ops.push(0xAD);
        push_call(&mut apply_ops, 0);
        apply_ops.push(0x0F);
    }
    apply_ops.push(0x0B);

    // Branch "badthree": 1,000 x i64 call_indirect on slot 0 (which holds 1,000 x i32)!
    push_local_get(&mut apply_ops, 2);
    push_i64_const(&mut apply_ops, n("badthree").as_u64() as i64);
    apply_ops.push(0x51);
    apply_ops.push(0x04);
    apply_ops.push(0x40);
    {
        for _ in 0..1_000u32 {
            push_i64_const(&mut apply_ops, 1);
        }
        push_i32_const(&mut apply_ops, 0);
        push_call_indirect(&mut apply_ops, 5); // type 5 (1000 x i64 -> i32)
        apply_ops.push(0xAD);
        push_call(&mut apply_ops, 0);
        apply_ops.push(0x0F);
    }
    apply_ops.push(0x0B);

    // Branch "uninit": matching type 2 on uninitialized table slot 2!
    push_local_get(&mut apply_ops, 2);
    push_i64_const(&mut apply_ops, n("uninit").as_u64() as i64);
    apply_ops.push(0x51);
    apply_ops.push(0x04);
    apply_ops.push(0x40);
    {
        for _ in 0..1_000u32 {
            push_i32_const(&mut apply_ops, 0);
        }
        push_i32_const(&mut apply_ops, 2); // slot 2 uninitialized!
        push_call_indirect(&mut apply_ops, 2);
        apply_ops.push(0x1A);
        apply_ops.push(0x0F);
    }
    apply_ops.push(0x0B);

    // Branch "oob": matching type 2 on out-of-bounds table slot 99!
    push_local_get(&mut apply_ops, 2);
    push_i64_const(&mut apply_ops, n("oob").as_u64() as i64);
    apply_ops.push(0x51);
    apply_ops.push(0x04);
    apply_ops.push(0x40);
    {
        for _ in 0..1_000u32 {
            push_i32_const(&mut apply_ops, 0);
        }
        push_i32_const(&mut apply_ops, 99); // out of bounds (table len == 4)!
        push_call_indirect(&mut apply_ops, 2);
        apply_ops.push(0x1A);
        apply_ops.push(0x0F);
    }
    apply_ops.push(0x0B);

    // Function 2 (`target_1000`): returns param[0] + param[998] + param[999]
    let mut target_ops = Vec::new();
    push_local_get(&mut target_ops, 0);
    push_local_get(&mut target_ops, 998);
    target_ops.push(0x6A); // i32.add
    push_local_get(&mut target_ops, 999);
    target_ops.push(0x6A); // i32.add

    let mut code_sec = Vec::new();
    push_leb_u32(&mut code_sec, 2);
    push_body(&mut code_sec, &[], &apply_ops);
    push_body(&mut code_sec, &[], &target_ops);
    push_section(&mut wasm, SEC_CODE, &code_sec);

    wasm
}

#[test]
fn audit08_fork2_high_arity_call_indirect_1000_vs_999_traps_and_exact_1000_succeeds() {
    let wasm = build_fork2_high_arity_call_indirect_wasm();
    let cfg = WasmConfig::default();
    let engine = WasmiEngine::new(WasmiEngineConfig::default(), &cfg).expect("init WasmiEngine");
    let prepared = prepare_module(&engine, &wasm);

    // 1. Exact matching type (1,000 x i32 -> i32) MUST succeed and return 10 + 20 + 30 = 60!
    let mut host_ok = RecordingHost::new(n("alice"));
    let out_ok = run_action(&engine, &prepared, "oka", &mut host_ok);
    assert_eq!(out_ok, ExecutionOutcome::Completed);
    assert_eq!(
        host_ok.recorded_values,
        vec![60],
        "matching 1000 x i32 call_indirect must pass all spilled parameters accurately"
    );

    // 2. Audit #08 PoC: 999 x i32 call_indirect targeting a 1,000 x i32 function MUST TRAP
    //    with `TrapKind::IndirectCallTypeMismatch`!
    let mut host_999 = RecordingHost::new(n("alice"));
    let out_999 = run_action(&engine, &prepared, "badone", &mut host_999);
    assert_trapped_type_mismatch(&out_999, "1000 x i32 invoked as 999 x i32");
    assert!(host_999.recorded_values.is_empty());

    // 3. 1,001 x i32 call_indirect targeting a 1,000 x i32 function MUST TRAP
    //    with `TrapKind::IndirectCallTypeMismatch`!
    let mut host_1001 = RecordingHost::new(n("alice"));
    let out_1001 = run_action(&engine, &prepared, "badtwo", &mut host_1001);
    assert_trapped_type_mismatch(&out_1001, "1000 x i32 invoked as 1001 x i32");
    assert!(host_1001.recorded_values.is_empty());

    // 4. 1,000 x i64 call_indirect targeting a 1,000 x i32 function MUST TRAP
    //    with `TrapKind::IndirectCallTypeMismatch`!
    let mut host_i64 = RecordingHost::new(n("alice"));
    let out_i64 = run_action(&engine, &prepared, "badthree", &mut host_i64);
    assert_trapped_type_mismatch(&out_i64, "1000 x i32 invoked as 1000 x i64");
    assert!(host_i64.recorded_values.is_empty());

    // 5. Uninitialized table slot MUST TRAP with `TrapKind::UndefinedTableElement`!
    let mut host_uninit = RecordingHost::new(n("alice"));
    let out_uninit = run_action(&engine, &prepared, "uninit", &mut host_uninit);
    assert_trapped_undefined_element(&out_uninit, "uninitialized table slot");

    // 6. Out-of-bounds table slot MUST TRAP with `TrapKind::UndefinedTableElement`!
    let mut host_oob = RecordingHost::new(n("alice"));
    let out_oob = run_action(&engine, &prepared, "oob", &mut host_oob);
    assert_trapped_undefined_element(&out_oob, "out-of-bounds table slot");
}

// =============================================================================
// Test 2: Audit #08 Fork #2 — Overlapping `elem` Segments (Last-Segment-Wins)
// =============================================================================

fn build_overlapping_elem_high_arity_wasm() -> Vec<u8> {
    let mut wasm = WASM_HEADER.to_vec();

    // Types:
    //  0: (i64, i64, i64) -> ()   [apply]
    //  1: (i64) -> ()             [env.printui]
    //  2: (1000 x i32) -> i32     [fn_a, fn_c]
    //  3: (1001 x i32) -> i32     [fn_b]
    let p1000 = vec![TY_I32; 1_000];
    let p1001 = vec![TY_I32; 1_001];

    let mut type_sec = Vec::new();
    push_leb_u32(&mut type_sec, 4);
    push_func_type(&mut type_sec, &[TY_I64, TY_I64, TY_I64], &[]);
    push_func_type(&mut type_sec, &[TY_I64], &[]);
    push_func_type(&mut type_sec, &p1000, &[TY_I32]);
    push_func_type(&mut type_sec, &p1001, &[TY_I32]);
    push_section(&mut wasm, SEC_TYPE, &type_sec);

    let mut imp_sec = Vec::new();
    push_leb_u32(&mut imp_sec, 1);
    push_import_func(&mut imp_sec, "env", "printui", 1);
    push_section(&mut wasm, SEC_IMPORT, &imp_sec);

    // Defined functions:
    //  func 1: apply (type 0)
    //  func 2: fn_a  (type 2 -> returns 1111)
    //  func 3: fn_b  (type 3 -> returns 2222)
    //  func 4: fn_c  (type 2 -> returns 3333)
    let mut func_sec = Vec::new();
    push_leb_u32(&mut func_sec, 4);
    push_leb_u32(&mut func_sec, 0);
    push_leb_u32(&mut func_sec, 2);
    push_leb_u32(&mut func_sec, 3);
    push_leb_u32(&mut func_sec, 2);
    push_section(&mut wasm, SEC_FUNCTION, &func_sec);

    let mut tbl_sec = Vec::new();
    push_leb_u32(&mut tbl_sec, 1);
    tbl_sec.push(0x70);
    tbl_sec.push(0x01);
    push_leb_u32(&mut tbl_sec, 4);
    push_leb_u32(&mut tbl_sec, 4);
    push_section(&mut wasm, SEC_TABLE, &tbl_sec);

    let mut mem_sec = Vec::new();
    push_leb_u32(&mut mem_sec, 1);
    mem_sec.push(0x01);
    push_leb_u32(&mut mem_sec, 1);
    push_leb_u32(&mut mem_sec, 1);
    push_section(&mut wasm, SEC_MEMORY, &mem_sec);

    let mut exp_sec = Vec::new();
    push_leb_u32(&mut exp_sec, 2);
    push_str(&mut exp_sec, "memory");
    exp_sec.push(0x02);
    push_leb_u32(&mut exp_sec, 0);
    push_str(&mut exp_sec, "apply");
    exp_sec.push(0x00);
    push_leb_u32(&mut exp_sec, 1);
    push_section(&mut wasm, SEC_EXPORT, &exp_sec);

    // TWO overlapping active elem segments (last-segment-wins!):
    //   elem 0 @ offset 0: [fn_a(2), fn_a(2), fn_b(3)]
    //   elem 1 @ offset 1: [fn_b(3), fn_c(4)]
    // Final effective table:
    //   slot 0 = fn_a (type 2: 1000 x i32 -> 1111)
    //   slot 1 = fn_b (type 3: 1001 x i32 -> 2222)  <-- overwrote fn_a!
    //   slot 2 = fn_c (type 2: 1000 x i32 -> 3333)  <-- overwrote fn_b!
    //   slot 3 = uninitialized
    let mut elem_sec = Vec::new();
    push_leb_u32(&mut elem_sec, 2);
    push_elem_segment(&mut elem_sec, 0, &[2, 2, 3]);
    push_elem_segment(&mut elem_sec, 1, &[3, 4]);
    push_section(&mut wasm, SEC_ELEMENT, &elem_sec);

    // apply(receiver, code=slot_index, action="ta" | "tb"):
    let mut apply_ops = Vec::new();
    // if action == "ta": call_indirect type 2 at slot `code as i32`
    push_local_get(&mut apply_ops, 2);
    push_i64_const(&mut apply_ops, n("ta").as_u64() as i64);
    apply_ops.push(0x51);
    apply_ops.push(0x04);
    apply_ops.push(0x40);
    {
        for _ in 0..1_000u32 {
            push_i32_const(&mut apply_ops, 0);
        }
        push_local_get(&mut apply_ops, 1); // code param carries slot index
        apply_ops.push(0xA7); // i32.wrap_i64
        push_call_indirect(&mut apply_ops, 2);
        apply_ops.push(0xAD);
        push_call(&mut apply_ops, 0);
        apply_ops.push(0x0F);
    }
    apply_ops.push(0x0B);

    // else ("tb"): call_indirect type 3 at slot `code as i32`
    for _ in 0..1_001u32 {
        push_i32_const(&mut apply_ops, 0);
    }
    push_local_get(&mut apply_ops, 1);
    apply_ops.push(0xA7);
    push_call_indirect(&mut apply_ops, 3);
    apply_ops.push(0xAD);
    push_call(&mut apply_ops, 0);

    let mut fn_a_ops = Vec::new();
    push_i32_const(&mut fn_a_ops, 1111);
    let mut fn_b_ops = Vec::new();
    push_i32_const(&mut fn_b_ops, 2222);
    let mut fn_c_ops = Vec::new();
    push_i32_const(&mut fn_c_ops, 3333);

    let mut code_sec = Vec::new();
    push_leb_u32(&mut code_sec, 4);
    push_body(&mut code_sec, &[], &apply_ops);
    push_body(&mut code_sec, &[], &fn_a_ops);
    push_body(&mut code_sec, &[], &fn_b_ops);
    push_body(&mut code_sec, &[], &fn_c_ops);
    push_section(&mut wasm, SEC_CODE, &code_sec);

    wasm
}

#[test]
fn audit08_fork2_overlapping_elem_segments_last_segment_wins_and_traps_old_type() {
    let wasm = build_overlapping_elem_high_arity_wasm();
    let cfg = WasmConfig::default();
    let engine = WasmiEngine::new(WasmiEngineConfig::default(), &cfg).expect("init WasmiEngine");
    let prepared = prepare_module(&engine, &wasm);

    let call_slot = |slot: u64, action: &str| -> (ExecutionOutcome, Vec<u64>) {
        let mut host = RecordingHost::new(n("alice"));
        let inv = ApplyInvocation {
            receiver: n("alice"),
            code: Name::from_raw(slot),
            action: n(action),
            max_pages: cfg.max_pages,
            max_call_depth: cfg.max_call_depth,
            deadline_us: 100_000,
        };
        let out = engine.execute(&prepared, &inv, &mut host).unwrap();
        (out, host.recorded_values)
    };

    // Slot 0 = fn_a (type 2: 1000 x i32 -> 1111)
    assert_eq!(
        call_slot(0, "ta"),
        (ExecutionOutcome::Completed, vec![1111])
    );
    let (out, vals) = call_slot(0, "tb");
    assert_trapped_type_mismatch(&out, "slot 0 (fn_a) as tb");
    assert!(vals.is_empty());

    // Slot 1 = fn_b (type 3: 1001 x i32 -> 2222, OVERWROTE fn_a!)
    let (out, vals) = call_slot(1, "ta");
    assert_trapped_type_mismatch(&out, "slot 1 overwritten by fn_b invoked as old ta");
    assert!(vals.is_empty());
    assert_eq!(
        call_slot(1, "tb"),
        (ExecutionOutcome::Completed, vec![2222])
    );

    // Slot 2 = fn_c (type 2: 1000 x i32 -> 3333, OVERWROTE fn_b!)
    let (out, vals) = call_slot(2, "tb");
    assert_trapped_type_mismatch(&out, "slot 2 overwritten by fn_c invoked as old tb");
    assert!(vals.is_empty());
    assert_eq!(
        call_slot(2, "ta"),
        (ExecutionOutcome::Completed, vec![3333])
    );

    // Slot 3 = uninitialized -> traps under both types with `UndefinedTableElement`!
    let (out, _) = call_slot(3, "ta");
    assert_trapped_undefined_element(&out, "slot 3 uninit as ta");
    let (out, _) = call_slot(3, "tb");
    assert_trapped_undefined_element(&out, "slot 3 uninit as tb");
}

// =============================================================================
// Test 3: Audit #08 Reuse Coverage Gap — Clean-Slate Isolation After
//         `TrapKind::DeadlineExceeded` AND `TrapKind::HostAbort`
// =============================================================================

const CANARY_G0: i32 = 0x1234_5678;
const CANARY_G1: i64 = 0x0102_0304_0506_0708;
const CANARY_SEG_OFF: u32 = 16;
const CANARY_SEG_BYTES: &[u8; 16] = b"INIT_CANARY_1234";

fn build_deadline_and_host_abort_reuse_canary() -> Vec<u8> {
    let mut wasm = WASM_HEADER.to_vec();

    // Types:
    //  0: (i64, i64, i64) -> ()   [apply]
    //  1: (i64) -> ()             [env.printui]
    //  2: (i32, i32) -> ()        [env.eosio_assert]
    let mut type_sec = Vec::new();
    push_leb_u32(&mut type_sec, 3);
    push_func_type(&mut type_sec, &[TY_I64, TY_I64, TY_I64], &[]);
    push_func_type(&mut type_sec, &[TY_I64], &[]);
    push_func_type(&mut type_sec, &[TY_I32, TY_I32], &[]);
    push_section(&mut wasm, SEC_TYPE, &type_sec);

    let mut imp_sec = Vec::new();
    push_leb_u32(&mut imp_sec, 2);
    push_import_func(&mut imp_sec, "env", "printui", 1);
    push_import_func(&mut imp_sec, "env", "eosio_assert", 2);
    push_section(&mut wasm, SEC_IMPORT, &imp_sec);

    // func 2: apply
    let mut func_sec = Vec::new();
    push_leb_u32(&mut func_sec, 1);
    push_leb_u32(&mut func_sec, 0);
    push_section(&mut wasm, SEC_FUNCTION, &func_sec);

    // Memory: min=1, max=4
    let mut mem_sec = Vec::new();
    push_leb_u32(&mut mem_sec, 1);
    mem_sec.push(0x01);
    push_leb_u32(&mut mem_sec, 1);
    push_leb_u32(&mut mem_sec, 4);
    push_section(&mut wasm, SEC_MEMORY, &mem_sec);

    // 2 mutable globals: g0 = CANARY_G0, g1 = CANARY_G1
    let mut glob_sec = Vec::new();
    push_leb_u32(&mut glob_sec, 2);
    glob_sec.push(TY_I32);
    glob_sec.push(0x01);
    push_i32_const(&mut glob_sec, CANARY_G0);
    glob_sec.push(0x0B);
    glob_sec.push(TY_I64);
    glob_sec.push(0x01);
    push_i64_const(&mut glob_sec, CANARY_G1);
    glob_sec.push(0x0B);
    push_section(&mut wasm, SEC_GLOBAL, &glob_sec);

    let mut exp_sec = Vec::new();
    push_leb_u32(&mut exp_sec, 2);
    push_str(&mut exp_sec, "memory");
    exp_sec.push(0x02);
    push_leb_u32(&mut exp_sec, 0);
    push_str(&mut exp_sec, "apply");
    exp_sec.push(0x00);
    push_leb_u32(&mut exp_sec, 2);
    push_section(&mut wasm, SEC_EXPORT, &exp_sec);

    let emit_pollute = |ops: &mut Vec<u8>, fill: u8| {
        let fill32 = u32::from_le_bytes([fill; 4]) as i32;
        let fill64 = u64::from_le_bytes([fill; 8]) as i64;
        push_i32_const(ops, 0xDEAD_BEEFu32 as i32);
        push_global_set(ops, 0);
        push_i64_const(ops, 0xCAFE_BABE_1234_5678u64 as i64);
        push_global_set(ops, 1);
        for i in 0..4u32 {
            push_i32_const(ops, 0);
            push_i32_const(ops, fill32);
            push_i32_store(ops, CANARY_SEG_OFF + i * 4);
        }
        push_i32_const(ops, 0);
        push_i64_const(ops, fill64);
        push_i64_store(ops, 256);
        push_i32_const(ops, 0);
        push_i64_const(ops, fill64);
        push_i64_store(ops, 264);
    };

    let emit_assert = |ops: &mut Vec<u8>| {
        push_i32_const(ops, 0);
        push_call(ops, 1); // eosio_assert(cond, 0)
    };

    let mut ops = Vec::new();

    // Branch 1: "deadline" — dirties globals + segment + zero holes (no grow -> stays pooled), then loops forever!
    push_local_get(&mut ops, 2);
    push_i64_const(&mut ops, n("deadline").as_u64() as i64);
    ops.push(0x51);
    ops.push(0x04);
    ops.push(0x40);
    {
        emit_pollute(&mut ops, 0xAA);
        // Infinite loop: (loop (br 0))
        ops.push(0x03);
        ops.push(0x40);
        ops.push(0x0C);
        push_leb_u32(&mut ops, 0);
        ops.push(0x0B);
        ops.push(0x0F);
    }
    ops.push(0x0B);

    // Branch 2: "growdead" — dirties globals + segment + grows +2 pages & writes 0xDD, then loops forever!
    push_local_get(&mut ops, 2);
    push_i64_const(&mut ops, n("growdead").as_u64() as i64);
    ops.push(0x51);
    ops.push(0x04);
    ops.push(0x40);
    {
        emit_pollute(&mut ops, 0xDD);
        push_i32_const(&mut ops, 2);
        ops.push(0x40); // memory.grow 0
        ops.push(0x00);
        ops.push(0x1A);
        push_i32_const(&mut ops, 0);
        push_i64_const(&mut ops, 0xDDDD_DDDD_DDDD_DDDDu64 as i64);
        push_i64_store(&mut ops, 65_536);
        ops.push(0x03);
        ops.push(0x40);
        ops.push(0x0C);
        push_leb_u32(&mut ops, 0);
        ops.push(0x0B);
        ops.push(0x0F);
    }
    ops.push(0x0B);

    // Branch 3: "hostabort" — dirties globals + segment + zero holes (no grow -> stays pooled), then eosio_assert(0)!
    push_local_get(&mut ops, 2);
    push_i64_const(&mut ops, n("hostabort").as_u64() as i64);
    ops.push(0x51);
    ops.push(0x04);
    ops.push(0x40);
    {
        emit_pollute(&mut ops, 0xBB);
        push_i32_const(&mut ops, 0);
        push_i32_const(&mut ops, 0);
        push_call(&mut ops, 1); // eosio_assert(0, 0) -> TrapKind::HostAbort
        ops.push(0x0F);
    }
    ops.push(0x0B);

    // Default / "verify": assert 100% pristine state (and stays at 1 page so pool is actively exercised!)
    ops.push(0x3F); // memory.size 0
    ops.push(0x00);
    push_i32_const(&mut ops, 1);
    ops.push(0x46);
    emit_assert(&mut ops);

    push_global_get(&mut ops, 0);
    push_i32_const(&mut ops, CANARY_G0);
    ops.push(0x46);
    emit_assert(&mut ops);

    push_global_get(&mut ops, 1);
    push_i64_const(&mut ops, CANARY_G1);
    ops.push(0x51);
    emit_assert(&mut ops);

    for i in 0..4usize {
        let exp = i32::from_le_bytes(CANARY_SEG_BYTES[i * 4..(i + 1) * 4].try_into().unwrap());
        push_i32_const(&mut ops, 0);
        push_i32_load(&mut ops, CANARY_SEG_OFF + (i as u32) * 4);
        push_i32_const(&mut ops, exp);
        ops.push(0x46);
        emit_assert(&mut ops);
    }

    for hole in [256u32, 264] {
        push_i32_const(&mut ops, 0);
        push_i64_load(&mut ops, hole);
        ops.push(0x50); // i64.eqz
        emit_assert(&mut ops);
    }

    // Also allow "verifygrow" to check grown page 1 is strictly zeroed after `growdead`!
    push_local_get(&mut ops, 2);
    push_i64_const(&mut ops, n("verifygrow").as_u64() as i64);
    ops.push(0x51);
    ops.push(0x04);
    ops.push(0x40);
    {
        push_i32_const(&mut ops, 2);
        ops.push(0x40);
        ops.push(0x00);
        push_i32_const(&mut ops, 1);
        ops.push(0x46);
        emit_assert(&mut ops);
        push_i32_const(&mut ops, 0);
        push_i64_load(&mut ops, 65_536);
        ops.push(0x50);
        emit_assert(&mut ops);
    }
    ops.push(0x0B);

    // Record 777 on pristine verification
    push_i64_const(&mut ops, 777);
    push_call(&mut ops, 0);

    let mut code_sec = Vec::new();
    push_leb_u32(&mut code_sec, 1);
    push_body(&mut code_sec, &[], &ops);
    push_section(&mut wasm, SEC_CODE, &code_sec);

    let mut data_sec = Vec::new();
    push_leb_u32(&mut data_sec, 1);
    push_data_segment(&mut data_sec, CANARY_SEG_OFF, CANARY_SEG_BYTES);
    push_section(&mut wasm, SEC_DATA, &data_sec);

    wasm
}

#[test]
fn audit08_wasmi_pooled_reuse_clean_slate_isolation_after_deadline_exceeded_and_host_abort() {
    let wasm = build_deadline_and_host_abort_reuse_canary();
    let cfg = WasmConfig::default();
    let engine_cfg = WasmiEngineConfig {
        reuse_instances: true,
        fuel_slice: FuelSliceContract {
            fuel_per_slice: 1_000,
            resumable_deadline_polling: true,
        },
        ..WasmiEngineConfig::default()
    };
    let engine = WasmiEngine::new(engine_cfg, &cfg).expect("init pooled WasmiEngine");
    let prepared = prepare_module(&engine, &wasm);

    // 1. Prime the instance pool with a clean `verify` run.
    let mut host = RecordingHost::new(n("alice"));
    assert_eq!(
        run_action(&engine, &prepared, "verify", &mut host),
        ExecutionOutcome::Completed
    );
    assert_eq!(host.recorded_values, vec![777]);
    assert!(
        prepared.cached_instance_count() >= 1,
        "pooled WasmiPreparedModule must cache instance after clean 1-page run"
    );

    // 2. Repeated alternating `DeadlineExceeded` (pooled AND grown) and `HostAbort`
    //    followed immediately by `verify` / `verifygrow` on the SAME `WasmiPreparedModule`!
    for round in 0..5u32 {
        // 2a. Dirty globals + memory + zero holes, then trigger `DeadlineExceeded`!
        let mut dl_host = RecordingHost::with_deadline_after_polls(n("alice"), 2);
        let dl_out = run_action(&engine, &prepared, "deadline", &mut dl_host);
        assert_eq!(
            dl_out,
            ExecutionOutcome::Trapped(TrapKind::DeadlineExceeded),
            "round {round}: infinite loop must trap with DeadlineExceeded"
        );

        let mut v_host = RecordingHost::new(n("alice"));
        let v_out = run_action(&engine, &prepared, "verify", &mut v_host);
        assert_eq!(
            v_out,
            ExecutionOutcome::Completed,
            "round {round}: verify after DeadlineExceeded MUST see pristine state"
        );
        assert_eq!(v_host.recorded_values, vec![777]);

        // 2b. Dirty globals + memory + zero holes, then trigger `HostAbort` (`eosio_assert(0)`)!
        let mut abort_host = RecordingHost::new(n("alice"));
        let abort_out = run_action(&engine, &prepared, "hostabort", &mut abort_host);
        assert!(
            matches!(
                abort_out,
                ExecutionOutcome::Trapped(TrapKind::HostAbort { .. })
            ),
            "round {round}: eosio_assert(0) must trap with HostAbort, got {abort_out:?}"
        );

        let mut v2_host = RecordingHost::new(n("alice"));
        let v2_out = run_action(&engine, &prepared, "verify", &mut v2_host);
        assert_eq!(
            v2_out,
            ExecutionOutcome::Completed,
            "round {round}: verify after HostAbort MUST see pristine state"
        );
        assert_eq!(v2_host.recorded_values, vec![777]);

        // 2c. Grow +2 pages, dirty page 1, then trigger `DeadlineExceeded` -> verify grown page 1 is zeroed!
        let mut gdl_host = RecordingHost::with_deadline_after_polls(n("alice"), 2);
        let gdl_out = run_action(&engine, &prepared, "growdead", &mut gdl_host);
        assert_eq!(
            gdl_out,
            ExecutionOutcome::Trapped(TrapKind::DeadlineExceeded),
            "round {round}: growdead must trap with DeadlineExceeded"
        );

        let mut vg_host = RecordingHost::new(n("alice"));
        let vg_out = run_action(&engine, &prepared, "verifygrow", &mut vg_host);
        assert_eq!(
            vg_out,
            ExecutionOutcome::Completed,
            "round {round}: verifygrow after grown DeadlineExceeded MUST see pristine zeroed page 1"
        );
        assert_eq!(vg_host.recorded_values, vec![777]);
    }
}
