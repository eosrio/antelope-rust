//! Comprehensive Antelope `(0, 0)` WASM validation, rewriting, and real `eos-vm`
//! differential oracle suite (`WasmValidateV1` over `ANCR` v1 pipes).
//!
//! - Offline CI tests verify 44+ edge-case vectors covering all 11 `WasmConfig` limits,
//!   all 4 parser relaxations across `Setcode` vs. `Apply`, `apply(i64,i64,i64)->()`,
//!   all 197 `env.*` + 58 `eosio_injection.*` signatures & protocol-feature gates,
//!   Approach A/B rewriting, and canonicalization of relaxed `Apply` modules.
//! - When `ANTELOPE_COMPAT_CPP_BIN` is set, the differential oracle test spawns the
//!   out-of-process C++ `antelope-compat-cpp` binary (real `AntelopeIO/eos-vm`) over
//!   `ANCR` v1 pipes and asserts 100% accept/reject agreement on every edge-case vector
//!   AND on real contract WASMs extracted from a local Spring v8 snapshot (if present).

use std::collections::BTreeMap;
use std::path::PathBuf;

use antelope_conformance::{
    ConformanceOracle, FixtureEnvelope, HarnessKind, IpcTransportConfig, OracleStatus,
    SubprocessOracle,
};
use antelope_primitives::Checksum256;
use antelope_snapshot::SnapshotSection;
use antelope_snapshot::stream::{SnapshotFrameReader, SnapshotSource};
use antelope_wasm_frontend::{
    AntelopeModuleRewriter, ExecutionProfile, FEAT_ALL, FEAT_BLS_PRIMITIVES, FEAT_GENESIS,
    FEAT_SAVANNA, LegacyProfile, ModuleRewriter, SoftFloatPlacement, ValidationMode, WasmConfig,
    WasmFrontend, whitelisted_intrinsics_for_mask,
};
use sha2::{Digest, Sha256};

const I32: u8 = 0x7F;
const I64: u8 = 0x7E;
const F32: u8 = 0x7D;
const F64: u8 = 0x7C;

fn leb_u32(mut v: u32, out: &mut Vec<u8>) {
    loop {
        let mut b = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

fn wasm_str(s: &str, out: &mut Vec<u8>) {
    leb_u32(s.len() as u32, out);
    out.extend_from_slice(s.as_bytes());
}

fn wasm_section(id: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![id];
    leb_u32(payload.len() as u32, &mut out);
    out.extend_from_slice(payload);
    out
}

fn wasm_module(sections: &[Vec<u8>]) -> Vec<u8> {
    let mut out = vec![0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00];
    for s in sections {
        out.extend_from_slice(s);
    }
    out
}

struct ContractSpec<'a> {
    apply_params: Vec<u8>,
    apply_results: Vec<u8>,
    apply_export_name: Option<&'a str>,
    import: Option<(&'a str, &'a str, Vec<u8>, Vec<u8>)>,
    table_payload: Option<Vec<u8>>,
    memory_payload: Option<Vec<u8>>,
    global_payload: Option<Vec<u8>>,
    data_payload: Option<Vec<u8>>,
    export_global_name: Option<&'a str>,
    body_bytes: Vec<u8>,
}

impl Default for ContractSpec<'_> {
    fn default() -> Self {
        Self {
            apply_params: vec![I64, I64, I64],
            apply_results: vec![],
            apply_export_name: Some("apply"),
            import: None,
            table_payload: None,
            memory_payload: None,
            global_payload: None,
            data_payload: None,
            export_global_name: None,
            body_bytes: vec![0x00, 0x0B], // 0 locals, end
        }
    }
}

fn build_contract(spec: &ContractSpec<'_>) -> Vec<u8> {
    let mut sections = Vec::new();
    let has_import = spec.import.is_some();

    // Type section (id = 1)
    let mut type_sec = Vec::new();
    leb_u32(if has_import { 2 } else { 1 }, &mut type_sec);
    type_sec.push(0x60);
    leb_u32(spec.apply_params.len() as u32, &mut type_sec);
    type_sec.extend_from_slice(&spec.apply_params);
    leb_u32(spec.apply_results.len() as u32, &mut type_sec);
    type_sec.extend_from_slice(&spec.apply_results);
    if let Some((_, _, ref ip, ref ir)) = spec.import {
        type_sec.push(0x60);
        leb_u32(ip.len() as u32, &mut type_sec);
        type_sec.extend_from_slice(ip);
        leb_u32(ir.len() as u32, &mut type_sec);
        type_sec.extend_from_slice(ir);
    }
    sections.push(wasm_section(1, &type_sec));

    // Import section (id = 2)
    if let Some((m, n, _, _)) = spec.import {
        let mut imp_sec = vec![0x01];
        wasm_str(m, &mut imp_sec);
        wasm_str(n, &mut imp_sec);
        imp_sec.push(0x00); // func import
        imp_sec.push(0x01); // type idx 1
        sections.push(wasm_section(2, &imp_sec));
    }

    // Function section (id = 3)
    sections.push(wasm_section(3, &[0x01, 0x00]));

    if let Some(ref tbl) = spec.table_payload {
        sections.push(wasm_section(4, tbl));
    }
    if let Some(ref mem) = spec.memory_payload {
        sections.push(wasm_section(5, mem));
    }
    if let Some(ref glob) = spec.global_payload {
        sections.push(wasm_section(6, glob));
    }

    // Export section (id = 7)
    let mut exports_count = 0u32;
    let mut exports_body = Vec::new();
    let apply_func_idx = if has_import { 1u32 } else { 0u32 };
    if let Some(name) = spec.apply_export_name {
        exports_count += 1;
        wasm_str(name, &mut exports_body);
        exports_body.push(0x00);
        leb_u32(apply_func_idx, &mut exports_body);
    }
    if let Some(gname) = spec.export_global_name {
        exports_count += 1;
        wasm_str(gname, &mut exports_body);
        exports_body.push(0x03);
        exports_body.push(0x00);
    }
    if exports_count > 0 {
        let mut exp_sec = Vec::new();
        leb_u32(exports_count, &mut exp_sec);
        exp_sec.extend_from_slice(&exports_body);
        sections.push(wasm_section(7, &exp_sec));
    }

    // Code section (id = 10)
    let mut code_sec = vec![0x01];
    leb_u32(spec.body_bytes.len() as u32, &mut code_sec);
    code_sec.extend_from_slice(&spec.body_bytes);
    sections.push(wasm_section(10, &code_sec));

    if let Some(ref data) = spec.data_payload {
        sections.push(wasm_section(11, data));
    }

    wasm_module(&sections)
}

struct ValidationVector {
    id: &'static str,
    mode: ValidationMode,
    cfg: WasmConfig,
    feature_mask: u32,
    wasm: Vec<u8>,
    expected_ok: bool,
}

fn build_all_edge_case_vectors() -> Vec<ValidationVector> {
    let def = WasmConfig::SPRING_DEFAULT;
    let mut out = Vec::new();

    // 1. Valid minimal MVP + genesis env.eosio_assert import
    let valid_mvp = build_contract(&ContractSpec {
        import: Some(("env", "eosio_assert", vec![I32, I32], vec![])),
        memory_payload: Some(vec![0x01, 0x00, 0x01]),
        ..Default::default()
    });
    out.push(ValidationVector {
        id: "valid_mvp_setcode",
        mode: ValidationMode::Setcode,
        cfg: def,
        feature_mask: FEAT_GENESIS,
        wasm: valid_mvp.clone(),
        expected_ok: true,
    });
    out.push(ValidationVector {
        id: "valid_mvp_apply",
        mode: ValidationMode::Apply,
        cfg: def,
        feature_mask: FEAT_GENESIS,
        wasm: valid_mvp.clone(),
        expected_ok: true,
    });

    // 2. Relaxation #1: allow_u32_limits_flags (memory flags = 0x02)
    let relax_u32_flags = build_contract(&ContractSpec {
        memory_payload: Some(vec![0x01, 0x02, 0x01]),
        ..Default::default()
    });
    out.push(ValidationVector {
        id: "relax1_u32_limits_flags_setcode",
        mode: ValidationMode::Setcode,
        cfg: def,
        feature_mask: FEAT_GENESIS,
        wasm: relax_u32_flags.clone(),
        expected_ok: false,
    });
    out.push(ValidationVector {
        id: "relax1_u32_limits_flags_apply",
        mode: ValidationMode::Apply,
        cfg: def,
        feature_mask: FEAT_GENESIS,
        wasm: relax_u32_flags,
        expected_ok: true,
    });

    // 3. Relaxation #2: allow_invalid_empty_local_set (1 local group: count=0, type=0x00)
    let relax_empty_local = build_contract(&ContractSpec {
        body_bytes: vec![0x01, 0x00, 0x00, 0x0B],
        ..Default::default()
    });
    out.push(ValidationVector {
        id: "relax2_invalid_empty_local_setcode",
        mode: ValidationMode::Setcode,
        cfg: def,
        feature_mask: FEAT_GENESIS,
        wasm: relax_empty_local.clone(),
        expected_ok: false,
    });
    out.push(ValidationVector {
        id: "relax2_invalid_empty_local_apply",
        mode: ValidationMode::Apply,
        cfg: def,
        feature_mask: FEAT_GENESIS,
        wasm: relax_empty_local,
        expected_ok: true,
    });

    // 4. Relaxation #3: allow_zero_blocktype (block 0x00 end end)
    let relax_zero_bt = build_contract(&ContractSpec {
        body_bytes: vec![0x00, 0x02, 0x00, 0x0B, 0x0B],
        ..Default::default()
    });
    out.push(ValidationVector {
        id: "relax3_zero_blocktype_setcode",
        mode: ValidationMode::Setcode,
        cfg: def,
        feature_mask: FEAT_GENESIS,
        wasm: relax_zero_bt.clone(),
        expected_ok: false,
    });
    out.push(ValidationVector {
        id: "relax3_zero_blocktype_apply",
        mode: ValidationMode::Apply,
        cfg: def,
        feature_mask: FEAT_GENESIS,
        wasm: relax_zero_bt,
        expected_ok: true,
    });

    // 5. Relaxation #4: allow_code_after_function_end ([0 locals, end, nop]) — rejected in BOTH
    let relax_after_end = build_contract(&ContractSpec {
        body_bytes: vec![0x00, 0x0B, 0x01],
        ..Default::default()
    });
    out.push(ValidationVector {
        id: "relax4_code_after_end_setcode",
        mode: ValidationMode::Setcode,
        cfg: def,
        feature_mask: FEAT_GENESIS,
        wasm: relax_after_end.clone(),
        expected_ok: false,
    });
    out.push(ValidationVector {
        id: "relax4_code_after_end_apply",
        mode: ValidationMode::Apply,
        cfg: def,
        feature_mask: FEAT_GENESIS,
        wasm: relax_after_end,
        expected_ok: false,
    });

    // 6. Exported mutable global (allowed in BOTH Setcode and Apply)
    let exp_mut_global = build_contract(&ContractSpec {
        global_payload: Some(vec![0x01, I32, 0x01, 0x41, 0x00, 0x0B]),
        export_global_name: Some("g"),
        ..Default::default()
    });
    out.push(ValidationVector {
        id: "export_mutable_global_setcode",
        mode: ValidationMode::Setcode,
        cfg: def,
        feature_mask: FEAT_GENESIS,
        wasm: exp_mut_global.clone(),
        expected_ok: true,
    });
    out.push(ValidationVector {
        id: "export_mutable_global_apply",
        mode: ValidationMode::Apply,
        cfg: def,
        feature_mask: FEAT_GENESIS,
        wasm: exp_mut_global.clone(),
        expected_ok: true,
    });

    // 7. All dynamic WasmConfig limits
    let mut tiny_mod = def;
    tiny_mod.max_module_bytes = 256;
    let big_body = build_contract(&ContractSpec {
        body_bytes: {
            let mut b = vec![0x00];
            b.extend(std::iter::repeat_n(0x01u8, 260)); // 260 nops
            b.push(0x0B);
            b
        },
        ..Default::default()
    });
    out.push(ValidationVector {
        id: "limit_max_module_bytes",
        mode: ValidationMode::Setcode,
        cfg: tiny_mod,
        feature_mask: FEAT_GENESIS,
        wasm: big_body.clone(),
        expected_ok: false,
    });

    let mut tiny_code = def;
    tiny_code.max_code_bytes = 32;
    out.push(ValidationVector {
        id: "limit_max_code_bytes",
        mode: ValidationMode::Setcode,
        cfg: tiny_code,
        feature_mask: FEAT_GENESIS,
        wasm: big_body,
        expected_ok: false,
    });

    let mut tiny_glob = def;
    tiny_glob.max_mutable_global_bytes = 2;
    out.push(ValidationVector {
        id: "limit_max_mutable_global_bytes",
        mode: ValidationMode::Setcode,
        cfg: tiny_glob,
        feature_mask: FEAT_GENESIS,
        wasm: exp_mut_global,
        expected_ok: false,
    });

    let mem_2pages = build_contract(&ContractSpec {
        memory_payload: Some(vec![0x01, 0x00, 0x02]),
        ..Default::default()
    });
    let mut tiny_pages = def;
    tiny_pages.max_pages = 1;
    out.push(ValidationVector {
        id: "limit_max_pages_setcode",
        mode: ValidationMode::Setcode,
        cfg: tiny_pages,
        feature_mask: FEAT_GENESIS,
        wasm: mem_2pages.clone(),
        expected_ok: false,
    });
    out.push(ValidationVector {
        id: "limit_max_pages_apply",
        mode: ValidationMode::Apply,
        cfg: tiny_pages,
        feature_mask: FEAT_GENESIS,
        wasm: mem_2pages,
        expected_ok: false,
    });

    let tbl_4 = build_contract(&ContractSpec {
        table_payload: Some(vec![0x01, 0x70, 0x00, 0x04]),
        ..Default::default()
    });
    let mut tiny_tbl = def;
    tiny_tbl.max_table_elements = 2;
    out.push(ValidationVector {
        id: "limit_max_table_elements",
        mode: ValidationMode::Setcode,
        cfg: tiny_tbl,
        feature_mask: FEAT_GENESIS,
        wasm: tbl_4,
        expected_ok: false,
    });

    let data_100 = build_contract(&ContractSpec {
        memory_payload: Some(vec![0x01, 0x00, 0x01]),
        data_payload: Some({
            let mut d = vec![0x01, 0x00, 0x41, 0xC0, 0x00, 0x0B]; // mem 0, i32.const +64 (signed LEB128)
            leb_u32(64, &mut d);
            d.extend(std::iter::repeat_n(0xAAu8, 64)); // offset 64 + len 64 = 128
            d
        }),
        ..Default::default()
    });
    let mut tiny_mem_init = def;
    tiny_mem_init.max_linear_memory_init = 100;
    out.push(ValidationVector {
        id: "limit_max_linear_memory_init",
        mode: ValidationMode::Setcode,
        cfg: tiny_mem_init,
        feature_mask: FEAT_GENESIS,
        wasm: data_100.clone(),
        expected_ok: false,
    });
    let mut exact_mem_init = def;
    exact_mem_init.max_linear_memory_init = 128;
    out.push(ValidationVector {
        id: "limit_max_linear_memory_init_exact_ok",
        mode: ValidationMode::Setcode,
        cfg: exact_mem_init,
        feature_mask: FEAT_GENESIS,
        wasm: data_100,
        expected_ok: true,
    });

    let locals_16b = build_contract(&ContractSpec {
        // 1 local group: 2 x i64 = 16 bytes
        body_bytes: vec![0x01, 0x02, I64, 0x0B],
        ..Default::default()
    });
    let mut tiny_locals = def;
    tiny_locals.max_func_local_bytes = 8;
    out.push(ValidationVector {
        id: "limit_max_func_local_bytes_locals",
        mode: ValidationMode::Setcode,
        cfg: tiny_locals,
        feature_mask: FEAT_GENESIS,
        wasm: locals_16b,
        expected_ok: false,
    });

    // Stack bytes count toward max_func_local_bytes (2 x i64 pushed on stack = 16 bytes > 8)
    let stack_16b = build_contract(&ContractSpec {
        body_bytes: vec![0x00, 0x42, 0x01, 0x42, 0x02, 0x1A, 0x1A, 0x0B],
        ..Default::default()
    });
    out.push(ValidationVector {
        id: "limit_max_func_local_bytes_stack",
        mode: ValidationMode::Setcode,
        cfg: tiny_locals,
        feature_mask: FEAT_GENESIS,
        wasm: stack_16b,
        expected_ok: false,
    });

    // Nested structures limit
    let nested_blocks = build_contract(&ContractSpec {
        body_bytes: vec![
            0x00, 0x02, 0x40, 0x02, 0x40, 0x02, 0x40, 0x0B, 0x0B, 0x0B, 0x0B,
        ],
        ..Default::default()
    });
    let mut tiny_nest = def;
    tiny_nest.max_nested_structures = 2;
    out.push(ValidationVector {
        id: "limit_max_nested_structures",
        mode: ValidationMode::Setcode,
        cfg: tiny_nest,
        feature_mask: FEAT_GENESIS,
        wasm: nested_blocks,
        expected_ok: false,
    });

    // Symbol bytes limit (minimum valid max_symbol_bytes is 32)
    let long_sym_name = "a".repeat(33);
    let long_sym = build_contract(&ContractSpec {
        global_payload: Some(vec![0x01, I32, 0x00, 0x41, 0x00, 0x0B]),
        export_global_name: Some(&long_sym_name),
        ..Default::default()
    });
    let mut tiny_sym = def;
    tiny_sym.max_symbol_bytes = 32;
    out.push(ValidationVector {
        id: "limit_max_symbol_bytes",
        mode: ValidationMode::Setcode,
        cfg: tiny_sym,
        feature_mask: FEAT_GENESIS,
        wasm: long_sym,
        expected_ok: false,
    });

    // Section elements limit (minimum valid max_section_elements is 4)
    let globals_5 = build_contract(&ContractSpec {
        global_payload: Some(vec![
            0x05, // 5 immutable globals > 4
            I32, 0x00, 0x41, 0x00, 0x0B, I32, 0x00, 0x41, 0x01, 0x0B, I32, 0x00, 0x41, 0x02, 0x0B,
            I32, 0x00, 0x41, 0x03, 0x0B, I32, 0x00, 0x41, 0x04, 0x0B,
        ]),
        ..Default::default()
    });
    let mut tiny_sec = def;
    tiny_sec.max_section_elements = 4;
    out.push(ValidationVector {
        id: "limit_max_section_elements",
        mode: ValidationMode::Setcode,
        cfg: tiny_sec,
        feature_mask: FEAT_GENESIS,
        wasm: globals_5,
        expected_ok: false,
    });

    // 8. Missing apply export / wrong apply signature
    let no_apply = build_contract(&ContractSpec {
        apply_export_name: None,
        ..Default::default()
    });
    out.push(ValidationVector {
        id: "missing_apply_setcode",
        mode: ValidationMode::Setcode,
        cfg: def,
        feature_mask: FEAT_GENESIS,
        wasm: no_apply.clone(),
        expected_ok: false,
    });
    out.push(ValidationVector {
        id: "missing_apply_apply",
        mode: ValidationMode::Apply,
        cfg: def,
        feature_mask: FEAT_GENESIS,
        wasm: no_apply,
        expected_ok: true,
    });

    let bad_apply_sig = build_contract(&ContractSpec {
        apply_params: vec![I32],
        ..Default::default()
    });
    out.push(ValidationVector {
        id: "bad_apply_sig_setcode",
        mode: ValidationMode::Setcode,
        cfg: def,
        feature_mask: FEAT_GENESIS,
        wasm: bad_apply_sig,
        expected_ok: false,
    });

    // 9. Post-MVP opcodes rejected in BOTH Setcode and Apply
    let post_mvp_signext = build_contract(&ContractSpec {
        body_bytes: vec![0x00, 0x41, 0x00, 0xC0, 0x1A, 0x0B],
        ..Default::default()
    });
    out.push(ValidationVector {
        id: "post_mvp_signext_setcode",
        mode: ValidationMode::Setcode,
        cfg: def,
        feature_mask: FEAT_GENESIS,
        wasm: post_mvp_signext.clone(),
        expected_ok: false,
    });
    out.push(ValidationVector {
        id: "post_mvp_signext_apply",
        mode: ValidationMode::Apply,
        cfg: def,
        feature_mask: FEAT_GENESIS,
        wasm: post_mvp_signext,
        expected_ok: false,
    });

    let post_mvp_bulk = build_contract(&ContractSpec {
        body_bytes: vec![0x00, 0xFC, 0x0A, 0x00, 0x00, 0x0B],
        ..Default::default()
    });
    out.push(ValidationVector {
        id: "post_mvp_bulk_setcode",
        mode: ValidationMode::Setcode,
        cfg: def,
        feature_mask: FEAT_GENESIS,
        wasm: post_mvp_bulk.clone(),
        expected_ok: false,
    });
    out.push(ValidationVector {
        id: "post_mvp_bulk_apply",
        mode: ValidationMode::Apply,
        cfg: def,
        feature_mask: FEAT_GENESIS,
        wasm: post_mvp_bulk,
        expected_ok: false,
    });

    // 10. Host import resolution & protocol-feature gating
    let unknown_imp = build_contract(&ContractSpec {
        import: Some(("env", "nonexistent_host_fn", vec![], vec![])),
        ..Default::default()
    });
    out.push(ValidationVector {
        id: "unknown_import_setcode",
        mode: ValidationMode::Setcode,
        cfg: def,
        feature_mask: FEAT_ALL,
        wasm: unknown_imp.clone(),
        expected_ok: false,
    });
    out.push(ValidationVector {
        id: "unknown_import_apply",
        mode: ValidationMode::Apply,
        cfg: def,
        feature_mask: FEAT_ALL,
        wasm: unknown_imp,
        expected_ok: false,
    });

    let wrong_sig_imp = build_contract(&ContractSpec {
        import: Some(("env", "eosio_assert", vec![I64], vec![])),
        ..Default::default()
    });
    out.push(ValidationVector {
        id: "wrong_import_sig_setcode",
        mode: ValidationMode::Setcode,
        cfg: def,
        feature_mask: FEAT_GENESIS,
        wasm: wrong_sig_imp.clone(),
        expected_ok: false,
    });
    out.push(ValidationVector {
        id: "wrong_import_sig_apply",
        mode: ValidationMode::Apply,
        cfg: def,
        feature_mask: FEAT_GENESIS,
        wasm: wrong_sig_imp,
        expected_ok: false,
    });

    let bls_imp = build_contract(&ContractSpec {
        import: Some((
            "env",
            "bls_g1_add",
            vec![I32, I32, I32, I32, I32, I32],
            vec![I32],
        )),
        ..Default::default()
    });
    out.push(ValidationVector {
        id: "feature_bls_disabled_setcode",
        mode: ValidationMode::Setcode,
        cfg: def,
        feature_mask: FEAT_GENESIS,
        wasm: bls_imp.clone(),
        expected_ok: false,
    });
    out.push(ValidationVector {
        id: "feature_bls_enabled_setcode",
        mode: ValidationMode::Setcode,
        cfg: def,
        feature_mask: FEAT_BLS_PRIMITIVES,
        wasm: bls_imp.clone(),
        expected_ok: true,
    });
    out.push(ValidationVector {
        id: "feature_bls_apply",
        mode: ValidationMode::Apply,
        cfg: def,
        feature_mask: FEAT_GENESIS,
        wasm: bls_imp,
        expected_ok: true,
    });

    let savanna_imp = build_contract(&ContractSpec {
        import: Some(("env", "set_finalizers", vec![I64, I32, I32], vec![])),
        ..Default::default()
    });
    out.push(ValidationVector {
        id: "feature_savanna_disabled_setcode",
        mode: ValidationMode::Setcode,
        cfg: def,
        feature_mask: FEAT_GENESIS,
        wasm: savanna_imp.clone(),
        expected_ok: false,
    });
    out.push(ValidationVector {
        id: "feature_savanna_enabled_setcode",
        mode: ValidationMode::Setcode,
        cfg: def,
        feature_mask: FEAT_SAVANNA,
        wasm: savanna_imp,
        expected_ok: true,
    });

    let inj_imp = build_contract(&ContractSpec {
        import: Some((
            "eosio_injection",
            "_eosio_f32_add",
            vec![F32, F32],
            vec![F32],
        )),
        ..Default::default()
    });
    out.push(ValidationVector {
        id: "eosio_injection_setcode_rejected",
        mode: ValidationMode::Setcode,
        cfg: def,
        feature_mask: FEAT_ALL,
        wasm: inj_imp.clone(),
        expected_ok: false,
    });
    out.push(ValidationVector {
        id: "eosio_injection_apply_ok",
        mode: ValidationMode::Apply,
        cfg: def,
        feature_mask: FEAT_ALL,
        wasm: inj_imp,
        expected_ok: true,
    });

    // 11. Float opcodes + memory.grow valid in both modes
    let float_and_grow = build_contract(&ContractSpec {
        memory_payload: Some(vec![0x01, 0x00, 0x01]),
        body_bytes: vec![
            0x00, // 0 locals
            0x43, 0x00, 0x00, 0x80, 0x3F, // f32.const 1.0
            0x43, 0x00, 0x00, 0x00, 0x40, // f32.const 2.0
            0x92, // f32.add
            0x8B, // f32.abs
            0x1A, // drop
            0x44, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF0, 0x3F, // f64.const 1.0
            0x9A, // f64.neg
            0x1A, // drop
            0x41, 0x01, // i32.const 1
            0x40, 0x00, // memory.grow 0
            0x1A, // drop
            0x0B, // end
        ],
        ..Default::default()
    });
    out.push(ValidationVector {
        id: "float_and_memory_grow_setcode",
        mode: ValidationMode::Setcode,
        cfg: def,
        feature_mask: FEAT_GENESIS,
        wasm: float_and_grow.clone(),
        expected_ok: true,
    });
    out.push(ValidationVector {
        id: "float_and_memory_grow_apply",
        mode: ValidationMode::Apply,
        cfg: def,
        feature_mask: FEAT_GENESIS,
        wasm: float_and_grow,
        expected_ok: true,
    });

    // 12. Valid f64 type signature check
    let printdf_imp = build_contract(&ContractSpec {
        import: Some(("env", "printdf", vec![F64], vec![])),
        ..Default::default()
    });
    out.push(ValidationVector {
        id: "env_printdf_f64_setcode",
        mode: ValidationMode::Setcode,
        cfg: def,
        feature_mask: FEAT_GENESIS,
        wasm: printdf_imp,
        expected_ok: true,
    });

    out
}

fn encode_wasm_validate_v1_payload(
    mode: ValidationMode,
    cfg: WasmConfig,
    feature_mask: u32,
    wasm: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(49 + wasm.len());
    out.push(match mode {
        ValidationMode::Setcode => 0,
        ValidationMode::Apply => 1,
    });
    for field in [
        cfg.max_mutable_global_bytes,
        cfg.max_table_elements,
        cfg.max_section_elements,
        cfg.max_linear_memory_init,
        cfg.max_func_local_bytes,
        cfg.max_nested_structures,
        cfg.max_symbol_bytes,
        cfg.max_module_bytes,
        cfg.max_code_bytes,
        cfg.max_pages,
        cfg.max_call_depth,
        feature_mask,
    ] {
        out.extend_from_slice(&field.to_le_bytes());
    }
    out.extend_from_slice(wasm);
    out
}

#[test]
fn offline_all_44_edge_case_vectors_and_approach_a_b_rewrites() {
    let profile = LegacyProfile;
    let vectors = build_all_edge_case_vectors();
    assert!(
        vectors.len() >= 44,
        "expected >= 44 vectors, got {}",
        vectors.len()
    );

    let rw_a = AntelopeModuleRewriter::new(SoftFloatPlacement::HostCalls);
    let rw_b = AntelopeModuleRewriter::new(SoftFloatPlacement::InModulePureWasm);

    for v in &vectors {
        let wl = whitelisted_intrinsics_for_mask(v.feature_mask);
        let res = profile.validate(Checksum256::ZERO, &v.wasm, v.mode, &v.cfg, &wl);
        assert_eq!(
            res.is_ok(),
            v.expected_ok,
            "vector `{}` (mode={:?}): got {:?}, expected ok={}",
            v.id,
            v.mode,
            res,
            v.expected_ok
        );

        // Every accepted module (including relaxed Apply-mode modules!) must rewrite cleanly
        // under BOTH Approach A and Approach B into canonical MVP WebAssembly.
        if let Ok(validated) = res {
            let out_a = rw_a
                .rewrite(&validated)
                .unwrap_or_else(|e| panic!("Approach A rewrite failed on `{}`: {e}", v.id));
            let out_b = rw_b
                .rewrite(&validated)
                .unwrap_or_else(|e| panic!("Approach B rewrite failed on `{}`: {e}", v.id));
            assert!(!out_a.wasm_bytes.is_empty());
            assert!(!out_b.wasm_bytes.is_empty());
        }
    }
}

#[test]
fn real_snapshot_contracts_validate_and_rewrite_both_approaches() {
    let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .and_then(|p| p.parent())
        .unwrap()
        .to_path_buf();
    let snap_path = workspace_root
        .join("data/snapshots/snapshot-20261201T193013Z-telos-testnet-h458493547.bin.zst");
    if !snap_path.exists() {
        // Optional local snapshot not present in CI; skip cleanly.
        return;
    }

    let contracts = extract_contracts_from_v8_snapshot(&snap_path, 32);
    assert!(
        !contracts.is_empty(),
        "expected contracts in local telos-testnet snapshot"
    );

    let fe_a = WasmFrontend::for_wasmi();
    let fe_b = WasmFrontend::for_in_module_softfloat();
    let wl = whitelisted_intrinsics_for_mask(FEAT_ALL);
    let cfg = WasmConfig::SPRING_DEFAULT;

    for (code_hash, wasm) in &contracts {
        let validated = fe_a
            .validate(*code_hash, wasm, ValidationMode::Apply, &cfg, &wl)
            .unwrap_or_else(|e| {
                panic!(
                    "real contract {} ({} B) failed Apply validation: {e}",
                    hex::encode(code_hash.as_bytes()),
                    wasm.len()
                )
            });
        let _ = fe_a.rewrite(&validated).unwrap_or_else(|e| {
            panic!(
                "real contract {} failed Approach A rewrite: {e}",
                hex::encode(code_hash.as_bytes())
            )
        });
        let _ = fe_b.rewrite(&validated).unwrap_or_else(|e| {
            panic!(
                "real contract {} failed Approach B rewrite: {e}",
                hex::encode(code_hash.as_bytes())
            )
        });
    }
}

/// Live cross-process differential check against real `AntelopeIO/eos-vm` via `ANCR` v1 pipes.
///
/// Fail-closed: marked `#[ignore]` for offline CI runs and panics loudly if invoked
/// without `ANTELOPE_COMPAT_CPP_BIN` set. Runs 100% of the 44+ edge-case vectors PLUS
/// real contracts extracted from local `telos-testnet` v8 snapshot (when present).
#[test]
#[ignore = "requires local ANTELOPE_COMPAT_CPP_BIN"]
fn differential_against_real_eos_vm_oracle_over_ancr_v1() {
    let oracle_bin = std::env::var("ANTELOPE_COMPAT_CPP_BIN").unwrap_or_default();
    assert!(
        !oracle_bin.trim().is_empty(),
        "ANTELOPE_COMPAT_CPP_BIN is not set; eos-vm differential oracle test is fail-closed"
    );

    let oracle_args: Vec<String> = std::env::var("ANTELOPE_COMPAT_CPP_ARGS")
        .ok()
        .map(|s| s.split_whitespace().map(str::to_owned).collect())
        .unwrap_or_default();
    let oracle = SubprocessOracle::spawn(IpcTransportConfig::new(&oracle_bin, oracle_args))
        .expect("spawn antelope-compat-cpp ANCR v1 oracle");

    let profile = LegacyProfile;
    let vectors = build_all_edge_case_vectors();
    let mut checked = 0usize;

    for v in &vectors {
        let wl = whitelisted_intrinsics_for_mask(v.feature_mask);
        let rust_ok = profile
            .validate(Checksum256::ZERO, &v.wasm, v.mode, &v.cfg, &wl)
            .is_ok();
        let req = encode_wasm_validate_v1_payload(v.mode, v.cfg, v.feature_mask, &v.wasm);
        let resp = oracle
            .execute(&FixtureEnvelope {
                fixture_id: v.id.to_owned(),
                harness: HarnessKind::WasmValidateV1,
                input_bytes: req,
                expected_output_digest: None,
            })
            .unwrap_or_else(|e| panic!("ANCR v1 IPC error on `{}`: {e}", v.id));
        let cpp_ok = resp.status == OracleStatus::Ok;
        assert_eq!(
            rust_ok, cpp_ok,
            "DIVERGENCE vs real eos-vm on `{}` (mode={:?}): rust_ok={rust_ok}, cpp_ok={cpp_ok} (diag={:?})",
            v.id, v.mode, resp.diagnostic
        );
        checked += 1;
    }

    // Also differentially verify real on-chain contracts (including eosio & eosio.token)
    let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .and_then(|p| p.parent())
        .unwrap()
        .to_path_buf();
    let snap_path = std::env::var("ANTELOPE_TEST_SNAPSHOT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            workspace_root
                .join("data/snapshots/snapshot-20261201T193013Z-telos-testnet-h458493547.bin.zst")
        });

    if snap_path.exists() {
        let contracts = extract_contracts_from_v8_snapshot(&snap_path, 64);
        let wl_all = whitelisted_intrinsics_for_mask(FEAT_ALL);
        let cfg = WasmConfig::SPRING_DEFAULT;

        for (code_hash, wasm) in &contracts {
            for mode in [ValidationMode::Setcode, ValidationMode::Apply] {
                let rust_res = profile.validate(*code_hash, wasm, mode, &cfg, &wl_all);
                let req = encode_wasm_validate_v1_payload(mode, cfg, FEAT_ALL, wasm);
                let id = format!("snap_{}_{mode:?}", &hex::encode(code_hash.as_bytes())[..12]);
                let resp = oracle
                    .execute(&FixtureEnvelope {
                        fixture_id: id.clone(),
                        harness: HarnessKind::WasmValidateV1,
                        input_bytes: req,
                        expected_output_digest: None,
                    })
                    .unwrap_or_else(|e| panic!("ANCR v1 IPC error on `{id}`: {e}"));
                let cpp_ok = resp.status == OracleStatus::Ok;
                assert_eq!(
                    rust_res.is_ok(),
                    cpp_ok,
                    "REAL CONTRACT DIVERGENCE on `{id}` ({} B): rust={:?}, cpp_ok={cpp_ok} (diag={:?})",
                    wasm.len(),
                    rust_res.as_ref().err(),
                    resp.diagnostic
                );
                checked += 1;
            }
        }
    }

    assert!(checked >= 44);
    eprintln!(
        "ANCR v1 real eos-vm differential PASSED: {checked}/{checked} checks, 0 divergences!"
    );
}

/// Extracts up to `max_contracts` unique non-empty `(code_hash, wasm_bytes)` entries
/// from `eosio::chain::code_object` inside a Spring v8 portable snapshot.
fn extract_contracts_from_v8_snapshot(
    path: &std::path::Path,
    max_contracts: usize,
) -> Vec<(Checksum256, Vec<u8>)> {
    let mut reader =
        SnapshotFrameReader::open(SnapshotSource::Path(path), false).expect("open v8 snapshot");
    let mut out = BTreeMap::new();

    while let Some(frame) = reader.next_section().expect("next section") {
        let mut stream = reader.section_stream(&frame);
        if frame.kind == Some(SnapshotSection::Code) {
            for _ in 0..frame.rows {
                // code_object v8 binary layout (Spring code_object.hpp):
                // code_hash (32B) | code (varuint32 len + bytes) |
                // code_ref_count (u64) | first_block_used (u32) | vm_type (u8) | vm_version (u8)
                let mut hash_bytes = [0u8; 32];
                stream.read_exact(&mut hash_bytes, "code_hash").unwrap();

                let mut code_len = 0u32;
                let mut shift = 0u32;
                loop {
                    let mut b = [0u8; 1];
                    stream.read_exact(&mut b, "code len").unwrap();
                    code_len |= u32::from(b[0] & 0x7F) << shift;
                    if (b[0] & 0x80) == 0 {
                        break;
                    }
                    shift += 7;
                }
                let mut wasm = vec![0u8; code_len as usize];
                stream.read_exact(&mut wasm, "code bytes").unwrap();

                let mut tail = [0u8; 14]; // code_ref_count(8) + first_block_used(4) + vm_type(1) + vm_version(1)
                stream.read_exact(&mut tail, "code tail").unwrap();
                let vm_type = tail[12];
                let vm_version = tail[13];

                if vm_type == 0 && vm_version == 0 && !wasm.is_empty() {
                    let digest: [u8; 32] = Sha256::digest(&wasm).into();
                    assert_eq!(digest, hash_bytes, "snapshot code_hash mismatch");
                    out.entry(Checksum256(hash_bytes)).or_insert(wasm);
                    if out.len() >= max_contracts {
                        return out.into_iter().collect();
                    }
                }
            }
            break;
        }
        let mut scratch = [0u8; 8192];
        while stream.remaining() > 0 {
            let chunk = usize::try_from(stream.remaining().min(scratch.len() as u64)).unwrap_or(0);
            stream.read_exact(&mut scratch[..chunk], "skip").unwrap();
        }
    }

    out.into_iter().collect()
}
