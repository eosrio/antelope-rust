//! Pure-Rust generator for `vmtest_primary` (deployed on the primary test account, e.g. `antrusttest1`).

pub mod core_float;
pub mod crypto_bls;
pub mod db_tests;
pub mod sys_xcall_traps;

use wasm_encoder::{BlockType, ConstExpr, Function, Instruction, ValType};

use crate::builder::{AntelopeWasmBuilder, name_i64};

/// All `env.*` host intrinsics imported by `vmtest_primary`.
const PRIMARY_IMPORTS: &[&str] = &[
    // Memory
    "memcpy",
    "memmove",
    "memset",
    "memcmp",
    // Action & system
    "read_action_data",
    "action_data_size",
    "current_receiver",
    "set_action_return_value",
    "current_time",
    "publication_time",
    "get_block_num",
    "get_sender",
    "is_feature_activated",
    "get_code_hash",
    "get_active_producers",
    "get_account_creation_time",
    // Auth & inline & CFA
    "require_auth",
    "require_auth2",
    "has_auth",
    "require_recipient",
    "is_account",
    "send_inline",
    "get_context_free_data",
    // Transaction introspection
    "read_transaction",
    "transaction_size",
    "expiration",
    "tapos_block_num",
    "tapos_block_prefix",
    "get_action",
    // Abort / assert / exit
    "abort",
    "eosio_assert",
    "eosio_assert_code",
    "eosio_exit",
    // Console (all 11)
    "prints",
    "prints_l",
    "printi",
    "printui",
    "printi128",
    "printui128",
    "printsf",
    "printdf",
    "printqf",
    "printn",
    "printhex",
    // Core crypto
    "sha256",
    "assert_sha256",
    "sha1",
    "assert_sha1",
    "sha512",
    "assert_sha512",
    "ripemd160",
    "assert_ripemd160",
    "recover_key",
    "assert_recover_key",
    // CRYPTO_PRIMITIVES (all 7)
    "sha3",
    "blake2_f",
    "mod_exp",
    "k1_recover",
    "alt_bn128_add",
    "alt_bn128_mul",
    "alt_bn128_pair",
    // BLS_PRIMITIVES2 (all 10)
    "bls_g1_add",
    "bls_g2_add",
    "bls_g1_weighted_sum",
    "bls_g2_weighted_sum",
    "bls_pairing",
    "bls_g1_map",
    "bls_g2_map",
    "bls_fp_mod",
    "bls_fp_mul",
    "bls_fp_exp",
    // Primary DB (all 10)
    "db_store_i64",
    "db_update_i64",
    "db_remove_i64",
    "db_get_i64",
    "db_next_i64",
    "db_previous_i64",
    "db_find_i64",
    "db_lowerbound_i64",
    "db_upperbound_i64",
    "db_end_i64",
    // Secondary DB idx64 (all 10)
    "db_idx64_store",
    "db_idx64_update",
    "db_idx64_remove",
    "db_idx64_find_secondary",
    "db_idx64_find_primary",
    "db_idx64_lowerbound",
    "db_idx64_upperbound",
    "db_idx64_end",
    "db_idx64_next",
    "db_idx64_previous",
    // Secondary DB idx128 (all 10)
    "db_idx128_store",
    "db_idx128_update",
    "db_idx128_remove",
    "db_idx128_find_secondary",
    "db_idx128_find_primary",
    "db_idx128_lowerbound",
    "db_idx128_upperbound",
    "db_idx128_end",
    "db_idx128_next",
    "db_idx128_previous",
    // Secondary DB idx256 (all 10)
    "db_idx256_store",
    "db_idx256_update",
    "db_idx256_remove",
    "db_idx256_find_secondary",
    "db_idx256_find_primary",
    "db_idx256_lowerbound",
    "db_idx256_upperbound",
    "db_idx256_end",
    "db_idx256_next",
    "db_idx256_previous",
    // Secondary DB idx_double (all 10)
    "db_idx_double_store",
    "db_idx_double_update",
    "db_idx_double_remove",
    "db_idx_double_find_secondary",
    "db_idx_double_find_primary",
    "db_idx_double_lowerbound",
    "db_idx_double_upperbound",
    "db_idx_double_end",
    "db_idx_double_next",
    "db_idx_double_previous",
    // Secondary DB idx_long_double (all 10)
    "db_idx_long_double_store",
    "db_idx_long_double_update",
    "db_idx_long_double_remove",
    "db_idx_long_double_find_secondary",
    "db_idx_long_double_find_primary",
    "db_idx_long_double_lowerbound",
    "db_idx_long_double_upperbound",
    "db_idx_long_double_end",
    "db_idx_long_double_next",
    "db_idx_long_double_previous",
    // Compiler builtins (all 43: 9 i128 + 34 float/f128)
    "__ashlti3",
    "__lshlti3",
    "__ashrti3",
    "__lshrti3",
    "__multi3",
    "__divti3",
    "__udivti3",
    "__modti3",
    "__umodti3",
    "__addtf3",
    "__subtf3",
    "__multf3",
    "__divtf3",
    "__negtf2",
    "__extendsftf2",
    "__extenddftf2",
    "__trunctfdf2",
    "__trunctfsf2",
    "__fixtfsi",
    "__fixtfdi",
    "__fixtfti",
    "__fixunstfsi",
    "__fixunstfdi",
    "__fixunstfti",
    "__fixsfti",
    "__fixdfti",
    "__fixunssfti",
    "__fixunsdfti",
    "__floatsidf",
    "__floatsitf",
    "__floatditf",
    "__floatunsitf",
    "__floatunditf",
    "__floattidf",
    "__floatuntidf",
    "__cmptf2",
    "__eqtf2",
    "__netf2",
    "__getf2",
    "__gttf2",
    "__letf2",
    "__lttf2",
    "__unordtf2",
];

/// Builds the complete pure-Rust WebAssembly 1.0 MVP binary for `vmtest_primary`.
///
/// Exercises **160+ distinct Spring `env.*` host intrinsics** plus SoftFloat `f32`/`f64`,
/// NaN canonicalization, WebAssembly 1.0 MVP core ops, cross-contract inline & notification
/// routing, context-free actions, and 14 negative runtime trap cases.
#[must_use]
pub fn build_primary_wasm() -> Vec<u8> {
    let mut b = AntelopeWasmBuilder::new();
    for &sym in PRIMARY_IMPORTS {
        b.import_env(sym);
    }
    b.freeze_imports();

    // Non-exported mutable global for testing global read/write semantics
    let g_counter = b.add_global(ValType::I32, true, ConstExpr::i32_const(100));

    let (fn_wcore, table_funcs, ty_i32_i32, _ty_i64_i64) =
        core_float::build_wcore_module_parts(&mut b, g_counter);
    b.set_table_funcs(&table_funcs);

    let fn_float = core_float::build_float_action(&mut b);
    let fn_dbprim = db_tests::build_dbprim_action(&mut b);
    let fn_dbidx = db_tests::build_dbidx_action(&mut b);
    let fn_crypto1 = crypto_bls::build_crypto1_action(&mut b);
    let fn_crypto2 = crypto_bls::build_crypto2_action(&mut b);
    let fn_bls = crypto_bls::build_bls_action(&mut b);
    let fn_sysinfo = sys_xcall_traps::build_sysinfo_action(&mut b);
    let fn_exitok = sys_xcall_traps::build_exitok_action(&mut b);
    let fn_xcall = sys_xcall_traps::build_xcall_action(&mut b);
    let fn_pong = sys_xcall_traps::build_pong_action(&mut b);
    let fn_cfa = sys_xcall_traps::build_cfa_action(&mut b);
    let fn_traps = sys_xcall_traps::build_traps_action(&mut b, ty_i32_i32);

    // apply(receiver: i64 [0], code: i64 [1], action: i64 [2])
    let mut f = Function::new([]);
    let p_recv = 0;
    let p_code = 1;
    let p_act = 2;

    // Only handle actions addressed to self (receiver == code)
    f.instruction(&Instruction::LocalGet(p_recv));
    f.instruction(&Instruction::LocalGet(p_code));
    f.instruction(&Instruction::I64Eq);
    f.instruction(&Instruction::If(BlockType::Empty));
    {
        for (act_name, target_fn, pass_self) in [
            ("wcore", fn_wcore, true),
            ("float", fn_float, true),
            ("dbprim", fn_dbprim, true),
            ("dbidx", fn_dbidx, true),
            ("crypto1", fn_crypto1, true),
            ("crypto2", fn_crypto2, true),
            ("bls", fn_bls, true),
            ("sysinfo", fn_sysinfo, true),
            ("exitok", fn_exitok, true),
            ("xcall", fn_xcall, true),
            ("pong", fn_pong, true),
            ("cfa", fn_cfa, false),
            ("traps", fn_traps, true),
        ] {
            f.instruction(&Instruction::LocalGet(p_act));
            f.instruction(&Instruction::I64Const(name_i64(act_name)));
            f.instruction(&Instruction::I64Eq);
            f.instruction(&Instruction::If(BlockType::Empty));
            if pass_self {
                f.instruction(&Instruction::LocalGet(p_recv));
            }
            f.instruction(&Instruction::Call(target_fn));
            f.instruction(&Instruction::Return);
            f.instruction(&Instruction::End);
        }
    }
    f.instruction(&Instruction::End);
    f.instruction(&Instruction::End);

    let apply_idx = b.add_func(&[ValType::I64, ValType::I64, ValType::I64], &[], f);
    b.set_apply(apply_idx);
    b.finish()
}
