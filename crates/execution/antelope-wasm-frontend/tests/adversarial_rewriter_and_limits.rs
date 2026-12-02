//! Independent Spring-derived adversarial tests for `antelope-wasm-frontend`:
//! - **Fork #5:** Adversarial contracts exporting `__antelope_set_max_depth`,
//!   `__antelope_memory`, `__antelope_depth_cur`, `__antelope_mem_bytes` (plus
//!   all other internal hook names and suffixed variants) MUST validate and
//!   rewrite cleanly with ZERO duplicate exports, preserving contract exports
//!   and exposing collision-free engine hooks via `RewrittenModule::internal_exports`.
//! - **Fork #10:** Contracts exercising legal Antelope `wasm_config` limits beyond
//!   `wasmparser`'s tighter defaults (>1,000 function parameters; >7.6 MB function
//!   body up to Spring's 20 MiB `max_code_bytes`; >1,000 locals within
//!   `max_func_local_bytes`) MUST validate and rewrite cleanly.
//! - **Apply-mode untrusted allocation hardening:** Crafted modules claiming huge
//!   element/section/local counts (e.g. `0x7fff_ffff`) with truncated payloads
//!   MUST return `Err(FrontendError::ValidationFailed { .. })` immediately without
//!   OOM or panic in both `ValidationMode::Apply` and `ValidationMode::Setcode`.
//! - **Legacy `Apply` vs `Setcode` parser relaxations:** The 3 Spring post-
//!   `CONFIGURABLE_WASM_LIMITS2` relaxations (`allow_u32_limits_flags`,
//!   `allow_invalid_empty_local_set`, `allow_zero_blocktype`) pass in `Apply` and
//!   fail in `Setcode`, while trailing bytecode after `end` fails in both.
//!
//! Derived directly from MIT `AntelopeIO/spring` (`e6a99f68b`):
//! - `libraries/chain/include/eosio/chain/wasm_config.hpp`
//! - `libraries/chain/include/eosio/chain/wasm_eosio_constraints.hpp`
//! - `libraries/chain/include/eosio/chain/config.hpp`
//! - `review/07-progress-review.md` (Fork #5, Fork #10, Unbounded allocation)

use std::collections::{BTreeMap, BTreeSet};

use antelope_primitives::Checksum256;
use antelope_wasm_frontend::{
    FEAT_ALL, FrontendError, SoftFloatPlacement, ValidationMode, WasmConfig, WasmFrontend,
    whitelisted_intrinsics_for_mask,
};
use sha2::{Digest, Sha256};

// ---------------------------------------------------------------------------
// Minimal clean-room WebAssembly 1.0 MVP binary encoder & export parser
// ---------------------------------------------------------------------------

const WASM_HEADER: [u8; 8] = [0x00, b'a', b's', b'm', 0x01, 0x00, 0x00, 0x00];

const SEC_TYPE: u8 = 1;
const SEC_FUNCTION: u8 = 3;
const SEC_TABLE: u8 = 4;
const SEC_MEMORY: u8 = 5;
const SEC_GLOBAL: u8 = 6;
const SEC_EXPORT: u8 = 7;
const SEC_ELEMENT: u8 = 9;
const SEC_CODE: u8 = 10;
const SEC_DATA: u8 = 11;

const VAL_I32: u8 = 0x7F;
const VAL_I64: u8 = 0x7E;

const KIND_FUNC: u8 = 0x00;
const KIND_MEMORY: u8 = 0x02;
const KIND_GLOBAL: u8 = 0x03;

fn push_leb_u32(out: &mut Vec<u8>, mut v: u32) {
    loop {
        let mut byte = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if v == 0 {
            break;
        }
    }
}

fn push_leb_i64(out: &mut Vec<u8>, mut v: i64) {
    loop {
        let byte = (v & 0x7F) as u8;
        v >>= 7;
        let done = (v == 0 && (byte & 0x40) == 0) || (v == -1 && (byte & 0x40) != 0);
        if done {
            out.push(byte);
            break;
        }
        out.push(byte | 0x80);
    }
}

fn push_section(out: &mut Vec<u8>, id: u8, payload: &[u8]) {
    out.push(id);
    push_leb_u32(
        out,
        u32::try_from(payload.len()).expect("section len fits u32"),
    );
    out.extend_from_slice(payload);
}

fn encode_name(out: &mut Vec<u8>, s: &str) {
    push_leb_u32(out, u32::try_from(s.len()).expect("name len fits u32"));
    out.extend_from_slice(s.as_bytes());
}

fn encode_func_type(out: &mut Vec<u8>, params: &[u8], results: &[u8]) {
    out.push(0x60);
    push_leb_u32(out, u32::try_from(params.len()).expect("params len"));
    out.extend_from_slice(params);
    push_leb_u32(out, u32::try_from(results.len()).expect("results len"));
    out.extend_from_slice(results);
}

fn encode_export(out: &mut Vec<u8>, name: &str, kind: u8, index: u32) {
    encode_name(out, name);
    out.push(kind);
    push_leb_u32(out, index);
}

fn encode_body(out: &mut Vec<u8>, locals: &[(u32, u8)], code: &[u8]) {
    let mut body = Vec::with_capacity(code.len() + 16);
    push_leb_u32(
        &mut body,
        u32::try_from(locals.len()).expect("locals groups"),
    );
    for &(count, ty) in locals {
        push_leb_u32(&mut body, count);
        body.push(ty);
    }
    body.extend_from_slice(code);
    body.push(0x0B); // end
    push_leb_u32(out, u32::try_from(body.len()).expect("body len fits u32"));
    out.extend_from_slice(&body);
}

fn sha256_hash(bytes: &[u8]) -> Checksum256 {
    let digest = Sha256::digest(bytes);
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&digest);
    Checksum256::from_bytes(arr)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedExport {
    name: String,
    kind: u8,
    index: u32,
}

fn read_leb_u32(bytes: &[u8], pos: &mut usize) -> Result<u32, String> {
    let mut result = 0u32;
    let mut shift = 0u32;
    for _ in 0..5 {
        let b = *bytes
            .get(*pos)
            .ok_or_else(|| "unexpected EOF in u32 LEB128".to_string())?;
        *pos += 1;
        result |= u32::from(b & 0x7F) << shift;
        if (b & 0x80) == 0 {
            return Ok(result);
        }
        shift += 7;
    }
    Err("overlong u32 LEB128".to_string())
}

/// Independently parse the export section of a rewritten WASM binary to verify
/// zero duplicate exports and exact export kinds/indices.
fn parse_wasm_exports(wasm: &[u8]) -> Result<Vec<ParsedExport>, String> {
    if wasm.len() < 8 || wasm[..8] != WASM_HEADER {
        return Err("invalid WASM header".to_string());
    }
    let mut pos = 8usize;
    let mut exports = Vec::new();
    while pos < wasm.len() {
        let sec_id = wasm[pos];
        pos += 1;
        let sec_len = read_leb_u32(wasm, &mut pos)? as usize;
        let end = pos
            .checked_add(sec_len)
            .ok_or_else(|| "section length overflow".to_string())?;
        if end > wasm.len() {
            return Err("section extends past EOF".to_string());
        }
        if sec_id == SEC_EXPORT {
            let mut p = pos;
            let count = read_leb_u32(wasm, &mut p)?;
            for _ in 0..count {
                let name_len = read_leb_u32(wasm, &mut p)? as usize;
                let name_end = p
                    .checked_add(name_len)
                    .ok_or_else(|| "export name len overflow".to_string())?;
                if name_end > end {
                    return Err("export name extends past section".to_string());
                }
                let name = std::str::from_utf8(&wasm[p..name_end])
                    .map_err(|e| format!("non-UTF8 export name: {e}"))?
                    .to_string();
                p = name_end;
                if p >= end {
                    return Err("missing export kind".to_string());
                }
                let kind = wasm[p];
                p += 1;
                let index = read_leb_u32(wasm, &mut p)?;
                exports.push(ParsedExport { name, kind, index });
            }
            if p != end {
                return Err("trailing bytes in export section".to_string());
            }
        }
        pos = end;
    }
    Ok(exports)
}

/// Build an adversarial Antelope contract exporting all engine-internal-looking
/// symbol names (plus optional extra colliding export names), while exercising
/// `memory.grow` and floating-point arithmetic (`f64.add`) so every rewriter
/// instrumentation path activates.
fn build_adversarial_colliding_exports_contract(extra_func_exports: &[&str]) -> Vec<u8> {
    let mut wasm = WASM_HEADER.to_vec();

    // Type section:
    //   0: (i64, i64, i64) -> ()   [apply]
    //   1: (i32) -> ()             [decoy __antelope_set_max_depth]
    //   2: () -> (i32)             [decoy __antelope_get_depth / __antelope_get_shrunk_page]
    //   3: (i64) -> ()             [decoy __antelope_set_mem_bytes]
    let mut ty = Vec::new();
    push_leb_u32(&mut ty, 4);
    encode_func_type(&mut ty, &[VAL_I64, VAL_I64, VAL_I64], &[]);
    encode_func_type(&mut ty, &[VAL_I32], &[]);
    encode_func_type(&mut ty, &[], &[VAL_I32]);
    encode_func_type(&mut ty, &[VAL_I64], &[]);
    push_section(&mut wasm, SEC_TYPE, &ty);

    // Function section:
    //   0: type 0 (apply)
    //   1: type 1 (decoy set_max_depth)
    //   2: type 2 (decoy get_depth / get_shrunk_page)
    //   3: type 3 (decoy set_mem_bytes)
    let mut funcs = Vec::new();
    push_leb_u32(&mut funcs, 4);
    push_leb_u32(&mut funcs, 0);
    push_leb_u32(&mut funcs, 1);
    push_leb_u32(&mut funcs, 2);
    push_leb_u32(&mut funcs, 3);
    push_section(&mut wasm, SEC_FUNCTION, &funcs);

    // Memory section: 1 memory, initial=1, max=4
    let mut mem = Vec::new();
    push_leb_u32(&mut mem, 1);
    mem.push(0x01); // has max
    push_leb_u32(&mut mem, 1);
    push_leb_u32(&mut mem, 4);
    push_section(&mut wasm, SEC_MEMORY, &mem);

    // Global section:
    //   0: mutable i32 = 42  (decoy __antelope_depth_cur)
    //   1: mutable i64 = 123 (decoy __antelope_mem_bytes)
    let mut globals = Vec::new();
    push_leb_u32(&mut globals, 2);
    // global 0: i32 mut = 42
    globals.push(VAL_I32);
    globals.push(0x01); // mut
    globals.push(0x41); // i32.const
    push_leb_u32(&mut globals, 42);
    globals.push(0x0B);
    // global 1: i64 mut = 123
    globals.push(VAL_I64);
    globals.push(0x01); // mut
    globals.push(0x42); // i64.const
    push_leb_i64(&mut globals, 123);
    globals.push(0x0B);
    push_section(&mut wasm, SEC_GLOBAL, &globals);

    // Export section: contract exports ALL 7 reserved-looking names + apply + memory
    let mut exp = Vec::new();
    let base_count = 9u32 + u32::try_from(extra_func_exports.len()).expect("extra exports");
    push_leb_u32(&mut exp, base_count);
    encode_export(&mut exp, "apply", KIND_FUNC, 0);
    encode_export(&mut exp, "memory", KIND_MEMORY, 0);
    encode_export(&mut exp, "__antelope_memory", KIND_MEMORY, 0);
    encode_export(&mut exp, "__antelope_set_max_depth", KIND_FUNC, 1);
    encode_export(&mut exp, "__antelope_get_depth", KIND_FUNC, 2);
    encode_export(&mut exp, "__antelope_set_mem_bytes", KIND_FUNC, 3);
    encode_export(&mut exp, "__antelope_get_shrunk_page", KIND_FUNC, 2);
    encode_export(&mut exp, "__antelope_depth_cur", KIND_GLOBAL, 0);
    encode_export(&mut exp, "__antelope_mem_bytes", KIND_GLOBAL, 1);
    for &extra in extra_func_exports {
        encode_export(&mut exp, extra, KIND_FUNC, 1);
    }
    push_section(&mut wasm, SEC_EXPORT, &exp);

    // Code section:
    //   func 0 (apply): exercises memory.grow(1), f64.add(1.5, 2.25), and drops both
    let mut code_sec = Vec::new();
    push_leb_u32(&mut code_sec, 4);

    // i32.const 1; memory.grow 0; drop; f64.const 1.5; f64.const 2.25; f64.add; drop
    let mut apply_body = vec![0x41, 0x01, 0x40, 0x00, 0x1A, 0x44];
    apply_body.extend_from_slice(&1.5_f64.to_le_bytes());
    apply_body.push(0x44);
    apply_body.extend_from_slice(&2.25_f64.to_le_bytes());
    apply_body.push(0xA0); // f64.add
    apply_body.push(0x1A);
    encode_body(&mut code_sec, &[], &apply_body);

    // func 1 (decoy set_max_depth): nop
    encode_body(&mut code_sec, &[], &[0x01]);
    // func 2 (decoy get_depth): i32.const 999999
    let mut decoy_get = vec![0x41];
    push_leb_u32(&mut decoy_get, 999_999);
    encode_body(&mut code_sec, &[], &decoy_get);
    // func 3 (decoy set_mem_bytes): nop
    encode_body(&mut code_sec, &[], &[0x01]);

    push_section(&mut wasm, SEC_CODE, &code_sec);
    wasm
}

// ============================================================================
// Fork #5: Adversarial reserved-name exports MUST NOT fail or hijack internals
// ============================================================================

#[test]
fn fork5_adversarial_reserved_export_names_rewrite_without_collision_or_hijack() {
    let extra_collisions = [
        "__antelope_set_max_depth_0",
        "__antelope_set_max_depth_1",
        "__antelope_set_max_depth$0",
        "__antelope_set_max_depth$1",
        "__antelope_memory_0",
        "__antelope_depth_cur_0",
        "__antelope_mem_bytes_0",
    ];
    let contract = build_adversarial_colliding_exports_contract(&extra_collisions);
    let hash = sha256_hash(&contract);
    let config = WasmConfig::default();
    let whitelist = whitelisted_intrinsics_for_mask(FEAT_ALL);

    for placement in [
        SoftFloatPlacement::HostCalls,
        SoftFloatPlacement::InModulePureWasm,
    ] {
        let frontend = WasmFrontend::new(placement);
        let rewritten = frontend
            .validate_and_rewrite(hash, &contract, ValidationMode::Setcode, &config, &whitelist)
            .unwrap_or_else(|e| {
                panic!(
                    "Fork #5: contract exporting __antelope_* names MUST validate & rewrite cleanly ({placement:?}): {e}"
                )
            });

        assert!(
            rewritten.may_shrink_memory,
            "contract contains memory.grow so memory-grow hooks must be synthesized ({placement:?})"
        );

        let exports = parse_wasm_exports(&rewritten.wasm_bytes).unwrap_or_else(|e| {
            panic!("rewritten module export section must parse ({placement:?}): {e}")
        });

        // 1. ZERO duplicate export names in the rewritten module.
        let mut by_name: BTreeMap<String, &ParsedExport> = BTreeMap::new();
        for exp in &exports {
            assert!(
                by_name.insert(exp.name.clone(), exp).is_none(),
                "Fork #5 violation: duplicate export `{}` in rewritten WASM ({placement:?})",
                exp.name
            );
        }

        // 2. All original contract exports must still exist with their original kinds.
        let contract_exports: [(&str, u8); 9] = [
            ("apply", KIND_FUNC),
            ("memory", KIND_MEMORY),
            ("__antelope_memory", KIND_MEMORY),
            ("__antelope_set_max_depth", KIND_FUNC),
            ("__antelope_get_depth", KIND_FUNC),
            ("__antelope_set_mem_bytes", KIND_FUNC),
            ("__antelope_get_shrunk_page", KIND_FUNC),
            ("__antelope_depth_cur", KIND_GLOBAL),
            ("__antelope_mem_bytes", KIND_GLOBAL),
        ];
        for (name, expected_kind) in contract_exports {
            let found = by_name
                .get(name)
                .unwrap_or_else(|| panic!("contract export `{name}` was dropped during rewrite"));
            assert_eq!(
                found.kind, expected_kind,
                "contract export `{name}` kind mutated during rewrite"
            );
        }
        for extra in extra_collisions {
            assert!(
                by_name.contains_key(extra),
                "contract export `{extra}` was dropped during rewrite"
            );
        }

        // 3. All 7 internal engine hooks must be present, collision-free, and
        //    pointing to distinct engine items (NOT hijacked by contract decoys).
        let ie = &rewritten.internal_exports;
        let mem_hook = ie
            .memory
            .as_deref()
            .expect("internal_exports.memory must be set when memory is declared");
        let set_max_depth = ie
            .set_max_depth
            .as_deref()
            .expect("internal_exports.set_max_depth must be set");
        let get_depth = ie
            .get_depth
            .as_deref()
            .expect("internal_exports.get_depth must be set");
        let depth_cur_global = ie
            .depth_cur_global
            .as_deref()
            .expect("internal_exports.depth_cur_global must be set");
        let set_mem_bytes = ie
            .set_mem_bytes
            .as_deref()
            .expect("internal_exports.set_mem_bytes must be set when memory.grow is present");
        let get_shrunk_page = ie
            .get_shrunk_page
            .as_deref()
            .expect("internal_exports.get_shrunk_page must be set when memory.grow is present");
        let mem_bytes_global = ie
            .mem_bytes_global
            .as_deref()
            .expect("internal_exports.mem_bytes_global must be set when memory.grow is present");

        let all_hooks = [
            (mem_hook, KIND_MEMORY, "__antelope_memory"),
            (set_max_depth, KIND_FUNC, "__antelope_set_max_depth"),
            (get_depth, KIND_FUNC, "__antelope_get_depth"),
            (depth_cur_global, KIND_GLOBAL, "__antelope_depth_cur"),
            (set_mem_bytes, KIND_FUNC, "__antelope_set_mem_bytes"),
            (get_shrunk_page, KIND_FUNC, "__antelope_get_shrunk_page"),
            (mem_bytes_global, KIND_GLOBAL, "__antelope_mem_bytes"),
        ];

        // Internal hook names must be pairwise distinct and never equal to any decoy name.
        let mut hook_names = BTreeSet::new();
        for (hook_name, expected_kind, decoy_name) in all_hooks {
            assert!(
                hook_names.insert(hook_name),
                "duplicate internal hook name `{hook_name}`"
            );
            assert_ne!(
                hook_name, decoy_name,
                "Fork #5 hijack: internal hook reused contract decoy name `{decoy_name}`"
            );
            assert!(
                !extra_collisions.contains(&hook_name),
                "Fork #5 hijack: internal hook reused extra colliding contract export `{hook_name}`"
            );
            let hook_exp = by_name.get(hook_name).unwrap_or_else(|| {
                panic!("internal hook `{hook_name}` missing from rewritten export section")
            });
            assert_eq!(
                hook_exp.kind, expected_kind,
                "internal hook `{hook_name}` has wrong export kind"
            );

            // For functions & globals, the engine hook MUST point to a DIFFERENT index
            // than the contract's decoy export of the same kind (cannot hijack engine state).
            if expected_kind != KIND_MEMORY {
                let decoy_exp = by_name[decoy_name];
                assert_ne!(
                    hook_exp.index, decoy_exp.index,
                    "Fork #5 hijack: internal hook `{hook_name}` points to same index ({}) as contract decoy `{decoy_name}`",
                    decoy_exp.index
                );
            }
        }
    }
}

// ============================================================================
// Fork #10: Antelope legal limits beyond wasmparser's tighter defaults
// ============================================================================

#[test]
fn fork10_function_with_over_1000_params_accepted_under_antelope_wasm_config() {
    // wasmparser defaults cap function parameters at 1,000, whereas Spring's
    // wasm_config allows up to `max_section_elements` (default 8,192) and
    // parameters do not consume `max_func_local_bytes`.
    const PARAM_COUNT: usize = 1_200;

    let mut wasm = WASM_HEADER.to_vec();

    let mut ty = Vec::new();
    push_leb_u32(&mut ty, 2);
    encode_func_type(&mut ty, &[VAL_I64, VAL_I64, VAL_I64], &[]);
    let many_params = vec![VAL_I32; PARAM_COUNT];
    encode_func_type(&mut ty, &many_params, &[VAL_I32]);
    push_section(&mut wasm, SEC_TYPE, &ty);

    let mut funcs = Vec::new();
    push_leb_u32(&mut funcs, 2);
    push_leb_u32(&mut funcs, 0);
    push_leb_u32(&mut funcs, 1);
    push_section(&mut wasm, SEC_FUNCTION, &funcs);

    let mut exp = Vec::new();
    push_leb_u32(&mut exp, 1);
    encode_export(&mut exp, "apply", KIND_FUNC, 0);
    push_section(&mut wasm, SEC_EXPORT, &exp);

    let mut code = Vec::new();
    push_leb_u32(&mut code, 2);
    // func 0: apply -> nop
    encode_body(&mut code, &[], &[0x01]);
    // func 1: helper(1200 i32s) -> return param 1199
    let mut helper_body = vec![0x20]; // local.get
    push_leb_u32(&mut helper_body, (PARAM_COUNT - 1) as u32);
    encode_body(&mut code, &[], &helper_body);
    push_section(&mut wasm, SEC_CODE, &code);

    let config = WasmConfig::default();
    let whitelist = whitelisted_intrinsics_for_mask(FEAT_ALL);
    let frontend = WasmFrontend::for_wasmi();

    let rewritten = frontend
        .validate_and_rewrite(
            sha256_hash(&wasm),
            &wasm,
            ValidationMode::Setcode,
            &config,
            &whitelist,
        )
        .expect("Fork #10: 1,200-param function is legal under Spring default wasm_config and MUST pass");

    let exports = parse_wasm_exports(&rewritten.wasm_bytes).expect("rewritten exports parse");
    assert!(exports.iter().any(|e| e.name == "apply"));
}

#[test]
fn fork10_function_body_above_wasmparser_7_6mb_limit_accepted_up_to_max_code_bytes() {
    // wasmparser's default MAX_WASM_FUNCTION_SIZE is 7,654,321 bytes (~7.3 MiB),
    // whereas Spring's `default_max_wasm_code_bytes` is 20 MiB (20,971,520 bytes).
    // Build a legal 8,100,000-byte function body using `i32.const 1; drop` (3 bytes each)
    // so the payload cannot be trivially nop-stripped.
    const PAIR_COUNT: usize = 2_700_000;
    const LARGE_BODY_OPS: usize = PAIR_COUNT * 3;

    let mut wasm = Vec::with_capacity(LARGE_BODY_OPS + 128);
    wasm.extend_from_slice(&WASM_HEADER);

    let mut ty = Vec::new();
    push_leb_u32(&mut ty, 1);
    encode_func_type(&mut ty, &[VAL_I64, VAL_I64, VAL_I64], &[]);
    push_section(&mut wasm, SEC_TYPE, &ty);

    let mut funcs = Vec::new();
    push_leb_u32(&mut funcs, 1);
    push_leb_u32(&mut funcs, 0);
    push_section(&mut wasm, SEC_FUNCTION, &funcs);

    let mut exp = Vec::new();
    push_leb_u32(&mut exp, 1);
    encode_export(&mut exp, "apply", KIND_FUNC, 0);
    push_section(&mut wasm, SEC_EXPORT, &exp);

    let mut body = Vec::with_capacity(LARGE_BODY_OPS + 2);
    body.push(0x00); // 0 local groups
    for _ in 0..PAIR_COUNT {
        body.push(0x41); // i32.const
        body.push(0x01); // 1
        body.push(0x1A); // drop
    }
    body.push(0x0B); // end

    let mut code = Vec::with_capacity(body.len() + 8);
    push_leb_u32(&mut code, 1);
    push_leb_u32(
        &mut code,
        u32::try_from(body.len()).expect("body len fits u32"),
    );
    code.extend_from_slice(&body);
    push_section(&mut wasm, SEC_CODE, &code);

    let config = WasmConfig::default();
    let whitelist = whitelisted_intrinsics_for_mask(FEAT_ALL);
    let frontend = WasmFrontend::for_wasmi();

    let validated = frontend
        .validate(
            sha256_hash(&wasm),
            &wasm,
            ValidationMode::Setcode,
            &config,
            &whitelist,
        )
        .expect("Fork #10: 8.1 MB function body is well under Spring 20 MiB max_code_bytes and MUST validate");
    assert_eq!(validated.mode, ValidationMode::Setcode);

    // And rewriting the 8.1 MB module must also succeed without hitting a 7.6 MB parser ceiling
    // and must preserve the full body (not silently drop/truncate it).
    let rewritten = frontend
        .rewrite(&validated)
        .expect("Fork #10: 8.1 MB function body MUST rewrite cleanly");
    assert!(
        rewritten.wasm_bytes.len() >= LARGE_BODY_OPS,
        "rewritten module shrunk unexpectedly: got {} bytes, expected >= {LARGE_BODY_OPS}",
        rewritten.wasm_bytes.len()
    );

    // Conversely, tightening `config.max_code_bytes` below the body size MUST reject it.
    let tighter = WasmConfig {
        max_code_bytes: 2_000_000,
        ..WasmConfig::default()
    };
    let err = frontend
        .validate(
            sha256_hash(&wasm),
            &wasm,
            ValidationMode::Setcode,
            &tighter,
            &whitelist,
        )
        .expect_err("function body exceeding configured max_code_bytes MUST fail validation");
    assert!(
        matches!(err, FrontendError::ValidationFailed { .. }),
        "expected ValidationFailed, got {err:?}"
    );
}

#[test]
fn fork10_section_elements_and_locals_follow_spring_wasm_config_bounds() {
    // 2,048 i32 locals = 8,192 bytes == default_max_wasm_func_local_bytes (legal).
    // 2,049 i32 locals = 8,196 bytes > default_max_wasm_func_local_bytes (must reject).
    let build_with_i32_locals = |local_count: u32| -> Vec<u8> {
        let mut wasm = WASM_HEADER.to_vec();
        let mut ty = Vec::new();
        push_leb_u32(&mut ty, 1);
        encode_func_type(&mut ty, &[VAL_I64, VAL_I64, VAL_I64], &[]);
        push_section(&mut wasm, SEC_TYPE, &ty);

        let mut funcs = Vec::new();
        push_leb_u32(&mut funcs, 1);
        push_leb_u32(&mut funcs, 0);
        push_section(&mut wasm, SEC_FUNCTION, &funcs);

        let mut exp = Vec::new();
        push_leb_u32(&mut exp, 1);
        encode_export(&mut exp, "apply", KIND_FUNC, 0);
        push_section(&mut wasm, SEC_EXPORT, &exp);

        let mut code = Vec::new();
        push_leb_u32(&mut code, 1);
        encode_body(&mut code, &[(local_count, VAL_I32)], &[]);
        push_section(&mut wasm, SEC_CODE, &code);
        wasm
    };

    let config = WasmConfig::default();
    let whitelist = whitelisted_intrinsics_for_mask(FEAT_ALL);
    let frontend = WasmFrontend::for_wasmi();

    let exact_ok = build_with_i32_locals(2_048);
    frontend
        .validate_and_rewrite(
            sha256_hash(&exact_ok),
            &exact_ok,
            ValidationMode::Setcode,
            &config,
            &whitelist,
        )
        .expect("2,048 i32 locals (8,192 bytes) == default_max_wasm_func_local_bytes MUST pass");

    let one_over = build_with_i32_locals(2_049);
    let err = frontend
        .validate(
            sha256_hash(&one_over),
            &one_over,
            ValidationMode::Setcode,
            &config,
            &whitelist,
        )
        .expect_err("2,049 i32 locals (8,196 bytes) > default_max_wasm_func_local_bytes MUST fail");
    assert!(matches!(err, FrontendError::ValidationFailed { .. }));
}

// ============================================================================
// Untrusted Apply-mode & Setcode-mode huge element count MUST NOT OOM or panic
// ============================================================================

#[test]
fn untrusted_huge_element_counts_fail_cleanly_without_oom_in_apply_and_setcode() {
    let config = WasmConfig::default();
    let whitelist = whitelisted_intrinsics_for_mask(FEAT_ALL);
    let frontend = WasmFrontend::for_wasmi();

    let huge: u32 = 0x7FFF_FFFF;

    let mut payload_huge = Vec::new();
    push_leb_u32(&mut payload_huge, huge);

    let mut bad_type = WASM_HEADER.to_vec();
    push_section(&mut bad_type, SEC_TYPE, &payload_huge);

    let mut bad_func = WASM_HEADER.to_vec();
    push_section(&mut bad_func, SEC_FUNCTION, &payload_huge);

    let mut bad_export = WASM_HEADER.to_vec();
    push_section(&mut bad_export, SEC_EXPORT, &payload_huge);

    let mut bad_elem = WASM_HEADER.to_vec();
    let mut tbl = Vec::new();
    push_leb_u32(&mut tbl, 1);
    tbl.push(0x70);
    tbl.push(0x00);
    push_leb_u32(&mut tbl, 1);
    push_section(&mut bad_elem, SEC_TABLE, &tbl);
    let mut elem = Vec::new();
    push_leb_u32(&mut elem, 1);
    push_leb_u32(&mut elem, 0);
    elem.push(0x41);
    elem.push(0x00);
    elem.push(0x0B);
    push_leb_u32(&mut elem, huge);
    push_section(&mut bad_elem, SEC_ELEMENT, &elem);

    let mut bad_data = WASM_HEADER.to_vec();
    let mut mem = Vec::new();
    push_leb_u32(&mut mem, 1);
    mem.push(0x00);
    push_leb_u32(&mut mem, 1);
    push_section(&mut bad_data, SEC_MEMORY, &mem);
    let mut data = Vec::new();
    push_leb_u32(&mut data, 1);
    push_leb_u32(&mut data, 0);
    data.push(0x41);
    data.push(0x00);
    data.push(0x0B);
    push_leb_u32(&mut data, huge);
    push_section(&mut bad_data, SEC_DATA, &data);

    let mut bad_locals = WASM_HEADER.to_vec();
    let mut ty = Vec::new();
    push_leb_u32(&mut ty, 1);
    encode_func_type(&mut ty, &[VAL_I64, VAL_I64, VAL_I64], &[]);
    push_section(&mut bad_locals, SEC_TYPE, &ty);
    let mut fn_sec = Vec::new();
    push_leb_u32(&mut fn_sec, 1);
    push_leb_u32(&mut fn_sec, 0);
    push_section(&mut bad_locals, SEC_FUNCTION, &fn_sec);
    let mut exp_sec = Vec::new();
    push_leb_u32(&mut exp_sec, 1);
    encode_export(&mut exp_sec, "apply", KIND_FUNC, 0);
    push_section(&mut bad_locals, SEC_EXPORT, &exp_sec);
    let mut code_sec = Vec::new();
    push_leb_u32(&mut code_sec, 1);
    push_leb_u32(&mut code_sec, u32::try_from(payload_huge.len()).unwrap());
    code_sec.extend_from_slice(&payload_huge);
    push_section(&mut bad_locals, SEC_CODE, &code_sec);

    for mode in [ValidationMode::Apply, ValidationMode::Setcode] {
        for (label, bytes) in [
            ("forged huge type count", bad_type.as_slice()),
            ("forged huge function count", bad_func.as_slice()),
            ("forged huge export count", bad_export.as_slice()),
            ("forged huge element func-index count", bad_elem.as_slice()),
            ("forged huge data segment byte count", bad_data.as_slice()),
            ("forged huge local group count", bad_locals.as_slice()),
        ] {
            let err = frontend
                .validate(sha256_hash(bytes), bytes, mode, &config, &whitelist)
                .expect_err(&format!("{label} MUST be rejected in {mode:?} without OOM"));
            assert!(
                matches!(err, FrontendError::ValidationFailed { .. }),
                "{label} ({mode:?}) expected ValidationFailed, got {err:?}"
            );
        }
    }
}

// ============================================================================
// Apply vs Setcode legacy relaxation matrix (Spring CONFIGURABLE_WASM_LIMITS2)
// ============================================================================

#[test]
fn apply_vs_setcode_legacy_relaxations_and_trailing_code_rejection() {
    let config = WasmConfig::default();
    let whitelist = whitelisted_intrinsics_for_mask(FEAT_ALL);
    let frontend = WasmFrontend::for_wasmi();

    let build_minimal = |mem_flag: u8, locals: &[(u32, u8)], raw_body_tail: &[u8]| -> Vec<u8> {
        let mut wasm = WASM_HEADER.to_vec();
        let mut ty = Vec::new();
        push_leb_u32(&mut ty, 1);
        encode_func_type(&mut ty, &[VAL_I64, VAL_I64, VAL_I64], &[]);
        push_section(&mut wasm, SEC_TYPE, &ty);

        let mut funcs = Vec::new();
        push_leb_u32(&mut funcs, 1);
        push_leb_u32(&mut funcs, 0);
        push_section(&mut wasm, SEC_FUNCTION, &funcs);

        let mut mem = Vec::new();
        push_leb_u32(&mut mem, 1);
        mem.push(mem_flag);
        push_leb_u32(&mut mem, 1);
        if (mem_flag & 1) != 0 {
            push_leb_u32(&mut mem, 2);
        }
        push_section(&mut wasm, SEC_MEMORY, &mem);

        let mut exp = Vec::new();
        push_leb_u32(&mut exp, 1);
        encode_export(&mut exp, "apply", KIND_FUNC, 0);
        push_section(&mut wasm, SEC_EXPORT, &exp);

        let mut body = Vec::new();
        push_leb_u32(&mut body, u32::try_from(locals.len()).unwrap());
        for &(c, t) in locals {
            push_leb_u32(&mut body, c);
            body.push(t);
        }
        body.extend_from_slice(raw_body_tail);

        let mut code = Vec::new();
        push_leb_u32(&mut code, 1);
        push_leb_u32(&mut code, u32::try_from(body.len()).unwrap());
        code.extend_from_slice(&body);
        push_section(&mut wasm, SEC_CODE, &code);
        wasm
    };

    // Relaxation 1: non-standard limits flag (0x02) -> rejected in Setcode, accepted in Apply.
    let weird_flag = build_minimal(0x02, &[], &[0x0B]);
    assert!(
        frontend
            .validate(
                sha256_hash(&weird_flag),
                &weird_flag,
                ValidationMode::Setcode,
                &config,
                &whitelist
            )
            .is_err()
    );
    frontend
        .validate_and_rewrite(
            sha256_hash(&weird_flag),
            &weird_flag,
            ValidationMode::Apply,
            &config,
            &whitelist,
        )
        .expect("Apply mode MUST allow legacy u32 limits flags");

    // Relaxation 2: zero-count local entry -> rejected in Setcode, accepted in Apply.
    let empty_local_set = build_minimal(0x00, &[(0, VAL_I32)], &[0x0B]);
    assert!(
        frontend
            .validate(
                sha256_hash(&empty_local_set),
                &empty_local_set,
                ValidationMode::Setcode,
                &config,
                &whitelist
            )
            .is_err()
    );
    frontend
        .validate_and_rewrite(
            sha256_hash(&empty_local_set),
            &empty_local_set,
            ValidationMode::Apply,
            &config,
            &whitelist,
        )
        .expect("Apply mode MUST allow legacy empty local set");

    // Relaxation 3: 0x00 empty blocktype -> rejected in Setcode, accepted in Apply.
    let zero_blocktype = build_minimal(0x00, &[], &[0x02, 0x00, 0x0B, 0x0B]);
    assert!(
        frontend
            .validate(
                sha256_hash(&zero_blocktype),
                &zero_blocktype,
                ValidationMode::Setcode,
                &config,
                &whitelist
            )
            .is_err()
    );
    frontend
        .validate_and_rewrite(
            sha256_hash(&zero_blocktype),
            &zero_blocktype,
            ValidationMode::Apply,
            &config,
            &whitelist,
        )
        .expect("Apply mode MUST allow legacy 0x00 blocktype");

    // Trailing bytecode after function `end` -> rejected in BOTH Setcode and Apply!
    let trailing_after_end = build_minimal(0x00, &[], &[0x0B, 0x01]);
    for mode in [ValidationMode::Setcode, ValidationMode::Apply] {
        assert!(
            frontend
                .validate(
                    sha256_hash(&trailing_after_end),
                    &trailing_after_end,
                    mode,
                    &config,
                    &whitelist
                )
                .is_err(),
            "trailing bytecode after function `end` MUST be rejected in {mode:?}"
        );
    }
}
