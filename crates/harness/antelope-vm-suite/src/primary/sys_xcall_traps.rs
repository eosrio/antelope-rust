//! `sysinfo`, `exitok`, `xcall`, `pong`, `cfa` (context-free action), and `traps`
//! (14 parameterized negative runtime traps).

use antelope_primitives::FcSha256Writer;
use wasm_encoder::{BlockType, Function, Ieee32, Ieee64, Instruction, ValType};

use crate::builder::{
    ACTION_DATA_BUF, AntelopeWasmBuilder, HASH_OUT, SCRATCH_AUX, SCRATCH_OUT, SCRATCH_WORK,
    emit_finalize_hash_return, emit_init_cursor, emit_push_i32, emit_push_i64, emit_push_mem,
    emit_upsert_result_row, mem_arg, name_i64,
};

/// Computes the exact Spring builtin protocol feature digest (`protocol_feature_manager.cpp:446`).
fn spring_builtin_feature_digest(desc_hex: &str, id: u32) -> [u8; 32] {
    let desc = hex::decode(desc_hex).expect("valid desc hex");
    let mut h = FcSha256Writer::new();
    h.write_u32(0); // builtin = 0
    h.write_raw(&desc);
    h.write_varuint32(0); // 0 deps for ActionReturnValue & BlsPrimitives
    h.write_u32(id);
    h.finalize().0
}

/// Adds `sysinfo`: tests system, auth, code hash, transaction introspection, active producers,
/// protocol feature checks, and all 11 console print intrinsics.
pub fn build_sysinfo_action(b: &mut AntelopeWasmBuilder) -> u32 {
    let fn_cur_recv = b.env_fn("current_receiver");
    let fn_get_sender = b.env_fn("get_sender");
    let fn_is_acct = b.env_fn("is_account");
    let fn_has_auth = b.env_fn("has_auth");
    let fn_req_auth = b.env_fn("require_auth");
    let fn_req_auth2 = b.env_fn("require_auth2");
    let fn_cur_time = b.env_fn("current_time");
    let fn_pub_time = b.env_fn("publication_time");
    let fn_blk_num = b.env_fn("get_block_num");
    let fn_exp = b.env_fn("expiration");
    let fn_tapos_num = b.env_fn("tapos_block_num");
    let fn_tapos_pfx = b.env_fn("tapos_block_prefix");
    let fn_code_hash = b.env_fn("get_code_hash");
    let fn_trx_size = b.env_fn("transaction_size");
    let fn_read_trx = b.env_fn("read_transaction");
    let fn_get_action = b.env_fn("get_action");
    let fn_act_prods = b.env_fn("get_active_producers");
    let fn_feat_act = b.env_fn("is_feature_activated");

    // All 11 console print intrinsics
    let fn_prints = b.env_fn("prints");
    let fn_prints_l = b.env_fn("prints_l");
    let fn_printi = b.env_fn("printi");
    let fn_printui = b.env_fn("printui");
    let fn_printi128 = b.env_fn("printi128");
    let fn_printui128 = b.env_fn("printui128");
    let fn_printsf = b.env_fn("printsf");
    let fn_printdf = b.env_fn("printdf");
    let fn_printqf = b.env_fn("printqf");
    let fn_printn = b.env_fn("printn");
    let fn_printhex = b.env_fn("printhex");

    let fn_memcpy = b.env_fn("memcpy");
    let fn_sha256 = b.env_fn("sha256");
    let fn_set_ret = b.env_fn("set_action_return_value");
    let fn_db_find = b.env_fn("db_find_i64");
    let fn_db_update = b.env_fn("db_update_i64");
    let fn_db_store = b.env_fn("db_store_i64");

    // Static feature digests & print samples
    let feat_arv = spring_builtin_feature_digest(
        "69b064c5178e2738e144ed6caa9349a3995370d78db29e494b3126ebd9111966",
        13,
    );
    let feat_bls = spring_builtin_feature_digest(
        "c0cce5bcd8ea19a28d9e12eafda65ebe6d0e0177e280d4f20c7ad66dcd9e011b",
        21,
    );
    let p_feat_arv = b.add_data(&feat_arv).0;
    let p_feat_bls = b.add_data(&feat_bls).0;
    let p_feat_zero = b.add_data(&[0u8; 32]).0;
    let p_cstr = b.add_cstr("vm-sysinfo:");
    let (p_sbuf, len_sbuf) = b.add_data(b"ok");
    let p_i128_sample = b.add_data(&(-123456789012345i128).to_le_bytes()).0;
    let p_u128_sample = b.add_data(&123456789012345u128.to_le_bytes()).0;
    let mut f128_one = [0u8; 16];
    f128_one[8..16].copy_from_slice(&0x3FFF_0000_0000_0000u64.to_le_bytes());
    let p_f128_sample = b.add_data(&f128_one).0;

    // sysinfo(self_acct: i64 [0])
    // locals: 1=cur(i32), 2=t32(i32), 3=t64(i64), 4=itr(i32), 5=nbytes(i32)
    let mut f = Function::new([(2, ValType::I32), (1, ValType::I64), (2, ValType::I32)]);
    let p_self = 0;
    let l_cur = 1;
    let l_t32 = 2;
    let l_t64 = 3;
    let l_itr = 4;
    let l_n = 5;

    emit_init_cursor(&mut f, l_cur);

    // 1. Auth & account checks
    f.instruction(&Instruction::LocalGet(p_self));
    f.instruction(&Instruction::Call(fn_req_auth));
    f.instruction(&Instruction::LocalGet(p_self));
    f.instruction(&Instruction::I64Const(name_i64("active")));
    f.instruction(&Instruction::Call(fn_req_auth2));

    f.instruction(&Instruction::Call(fn_cur_recv));
    emit_push_i64(&mut f, l_cur, l_t64);
    f.instruction(&Instruction::Call(fn_get_sender));
    emit_push_i64(&mut f, l_cur, l_t64);

    for acct in [name_i64("eosio"), name_i64("zzzzzzzzzzzz")] {
        f.instruction(&Instruction::I64Const(acct));
        f.instruction(&Instruction::Call(fn_is_acct));
        emit_push_i32(&mut f, l_cur, l_t32);
    }
    f.instruction(&Instruction::LocalGet(p_self));
    f.instruction(&Instruction::Call(fn_is_acct));
    emit_push_i32(&mut f, l_cur, l_t32);

    f.instruction(&Instruction::LocalGet(p_self));
    f.instruction(&Instruction::Call(fn_has_auth));
    emit_push_i32(&mut f, l_cur, l_t32);
    f.instruction(&Instruction::I64Const(name_i64("eosio")));
    f.instruction(&Instruction::Call(fn_has_auth));
    emit_push_i32(&mut f, l_cur, l_t32);

    // 2. Time, block num & TaPoS (100% deterministic within any applied block!)
    f.instruction(&Instruction::Call(fn_cur_time));
    emit_push_i64(&mut f, l_cur, l_t64);
    f.instruction(&Instruction::Call(fn_pub_time));
    emit_push_i64(&mut f, l_cur, l_t64);
    f.instruction(&Instruction::Call(fn_blk_num));
    emit_push_i32(&mut f, l_cur, l_t32);
    f.instruction(&Instruction::Call(fn_exp));
    emit_push_i32(&mut f, l_cur, l_t32);
    f.instruction(&Instruction::Call(fn_tapos_num));
    emit_push_i32(&mut f, l_cur, l_t32);
    f.instruction(&Instruction::Call(fn_tapos_pfx));
    emit_push_i32(&mut f, l_cur, l_t32);

    // 3. get_code_hash(self) and get_code_hash(eosio.token)
    // First call with len=0 to probe exact serialized length, then read into SCRATCH_WORK.
    for use_self in [true, false] {
        if use_self {
            f.instruction(&Instruction::LocalGet(p_self));
        } else {
            f.instruction(&Instruction::I64Const(name_i64("eosio.token")));
        }
        f.instruction(&Instruction::I32Const(0)); // struct_version = 0
        f.instruction(&Instruction::I32Const(SCRATCH_WORK));
        f.instruction(&Instruction::I32Const(128));
        f.instruction(&Instruction::Call(fn_code_hash));
        f.instruction(&Instruction::LocalTee(l_n));
        emit_push_i32(&mut f, l_cur, l_t32);
        // Hash the returned packed code_hash_response bytes with sha256 -> fixed 32 bytes
        f.instruction(&Instruction::I32Const(SCRATCH_WORK));
        f.instruction(&Instruction::LocalGet(l_n));
        f.instruction(&Instruction::I32Const(SCRATCH_AUX));
        f.instruction(&Instruction::Call(fn_sha256));
        emit_push_mem(&mut f, l_cur, SCRATCH_AUX, 32, fn_memcpy);
    }

    // 4. transaction_size + read_transaction + get_action(1, 0) + get_active_producers
    f.instruction(&Instruction::Call(fn_trx_size));
    emit_push_i32(&mut f, l_cur, l_t32);

    f.instruction(&Instruction::I32Const(SCRATCH_WORK));
    f.instruction(&Instruction::I32Const(1024));
    f.instruction(&Instruction::Call(fn_read_trx));
    f.instruction(&Instruction::LocalTee(l_n));
    emit_push_i32(&mut f, l_cur, l_t32);
    f.instruction(&Instruction::I32Const(SCRATCH_WORK));
    f.instruction(&Instruction::LocalGet(l_n));
    f.instruction(&Instruction::I32Const(SCRATCH_AUX));
    f.instruction(&Instruction::Call(fn_sha256));
    emit_push_mem(&mut f, l_cur, SCRATCH_AUX, 32, fn_memcpy);

    // get_action(type=1 [normal], index=0)
    f.instruction(&Instruction::I32Const(1));
    f.instruction(&Instruction::I32Const(0));
    f.instruction(&Instruction::I32Const(SCRATCH_WORK));
    f.instruction(&Instruction::I32Const(256));
    f.instruction(&Instruction::Call(fn_get_action));
    f.instruction(&Instruction::LocalTee(l_n));
    emit_push_i32(&mut f, l_cur, l_t32);
    f.instruction(&Instruction::I32Const(SCRATCH_WORK));
    f.instruction(&Instruction::LocalGet(l_n));
    f.instruction(&Instruction::I32Const(SCRATCH_AUX));
    f.instruction(&Instruction::Call(fn_sha256));
    emit_push_mem(&mut f, l_cur, SCRATCH_AUX, 32, fn_memcpy);

    // get_active_producers
    f.instruction(&Instruction::I32Const(SCRATCH_WORK));
    f.instruction(&Instruction::I32Const(512));
    f.instruction(&Instruction::Call(fn_act_prods));
    f.instruction(&Instruction::LocalTee(l_n));
    emit_push_i32(&mut f, l_cur, l_t32);
    f.instruction(&Instruction::I32Const(SCRATCH_WORK));
    f.instruction(&Instruction::LocalGet(l_n));
    f.instruction(&Instruction::I32Const(SCRATCH_AUX));
    f.instruction(&Instruction::Call(fn_sha256));
    emit_push_mem(&mut f, l_cur, SCRATCH_AUX, 32, fn_memcpy);

    // 5. is_feature_activated(ACTION_RETURN_VALUE, BLS_PRIMITIVES2, zero)
    for pf in [p_feat_arv, p_feat_bls, p_feat_zero] {
        f.instruction(&Instruction::I32Const(pf));
        f.instruction(&Instruction::Call(fn_feat_act));
        emit_push_i32(&mut f, l_cur, l_t32);
    }

    // 6. Exercise all 11 console print intrinsics (non-consensus, verifies zero host traps)
    f.instruction(&Instruction::I32Const(p_cstr));
    f.instruction(&Instruction::Call(fn_prints));
    f.instruction(&Instruction::I32Const(p_sbuf));
    f.instruction(&Instruction::I32Const(len_sbuf));
    f.instruction(&Instruction::Call(fn_prints_l));
    f.instruction(&Instruction::I64Const(-42));
    f.instruction(&Instruction::Call(fn_printi));
    f.instruction(&Instruction::I64Const(42));
    f.instruction(&Instruction::Call(fn_printui));
    f.instruction(&Instruction::I32Const(p_i128_sample));
    f.instruction(&Instruction::Call(fn_printi128));
    f.instruction(&Instruction::I32Const(p_u128_sample));
    f.instruction(&Instruction::Call(fn_printui128));
    f.instruction(&Instruction::F32Const(Ieee32::new(1.25f32.to_bits())));
    f.instruction(&Instruction::Call(fn_printsf));
    f.instruction(&Instruction::F64Const(Ieee64::new(3.5f64.to_bits())));
    f.instruction(&Instruction::Call(fn_printdf));
    f.instruction(&Instruction::I32Const(p_f128_sample));
    f.instruction(&Instruction::Call(fn_printqf));
    f.instruction(&Instruction::LocalGet(p_self));
    f.instruction(&Instruction::Call(fn_printn));
    f.instruction(&Instruction::I32Const(p_sbuf));
    f.instruction(&Instruction::I32Const(len_sbuf));
    f.instruction(&Instruction::Call(fn_printhex));

    emit_finalize_hash_return(&mut f, l_cur, fn_sha256, fn_set_ret);
    emit_upsert_result_row(
        &mut f,
        p_self,
        l_itr,
        8,
        fn_db_find,
        fn_db_update,
        fn_db_store,
    );
    f.instruction(&Instruction::End);

    b.add_func(&[ValType::I64], &[], f)
}

/// Adds `exitok`: sets return value, upserts row 9, calls `eosio_exit(0)`, followed by
/// `unreachable` (which MUST never be reached).
pub fn build_exitok_action(b: &mut AntelopeWasmBuilder) -> u32 {
    let fn_sha256 = b.env_fn("sha256");
    let fn_set_ret = b.env_fn("set_action_return_value");
    let fn_exit = b.env_fn("eosio_exit");
    let fn_db_find = b.env_fn("db_find_i64");
    let fn_db_update = b.env_fn("db_update_i64");
    let fn_db_store = b.env_fn("db_store_i64");

    let (p_tag, len_tag) = b.add_data(b"antelope-vm-exitok-clean-unwind");

    let mut f = Function::new([(1, ValType::I32)]);
    let p_self = 0;
    let l_itr = 1;

    f.instruction(&Instruction::I32Const(p_tag));
    f.instruction(&Instruction::I32Const(len_tag));
    f.instruction(&Instruction::I32Const(HASH_OUT));
    f.instruction(&Instruction::Call(fn_sha256));

    f.instruction(&Instruction::I32Const(HASH_OUT));
    f.instruction(&Instruction::I32Const(32));
    f.instruction(&Instruction::Call(fn_set_ret));

    emit_upsert_result_row(
        &mut f,
        p_self,
        l_itr,
        9,
        fn_db_find,
        fn_db_update,
        fn_db_store,
    );

    f.instruction(&Instruction::I32Const(0));
    f.instruction(&Instruction::Call(fn_exit));
    f.instruction(&Instruction::Unreachable);
    f.instruction(&Instruction::End);

    b.add_func(&[ValType::I64], &[], f)
}

/// Adds `xcall(peer: name, nonce: uint64)`:
/// calls `require_recipient(peer)` + `send_inline(peer::ping(self, nonce))` + sets return value.
pub fn build_xcall_action(b: &mut AntelopeWasmBuilder) -> u32 {
    let fn_req_auth = b.env_fn("require_auth");
    let fn_req_recip = b.env_fn("require_recipient");
    let fn_read_data = b.env_fn("read_action_data");
    let fn_send_inline = b.env_fn("send_inline");
    let fn_sha256 = b.env_fn("sha256");
    let fn_set_ret = b.env_fn("set_action_return_value");
    let fn_db_find = b.env_fn("db_find_i64");
    let fn_db_update = b.env_fn("db_update_i64");
    let fn_db_store = b.env_fn("db_store_i64");

    // locals: 1=cur(i32), 2=t64(i64), 3=peer(i64), 4=nonce(i64), 5=itr(i32)
    let mut f = Function::new([(1, ValType::I32), (3, ValType::I64), (1, ValType::I32)]);
    let p_self = 0;
    let l_cur = 1;
    let l_t64 = 2;
    let l_peer = 3;
    let l_nonce = 4;
    let l_itr = 5;

    f.instruction(&Instruction::LocalGet(p_self));
    f.instruction(&Instruction::Call(fn_req_auth));

    f.instruction(&Instruction::I32Const(ACTION_DATA_BUF));
    f.instruction(&Instruction::I32Const(16));
    f.instruction(&Instruction::Call(fn_read_data));
    f.instruction(&Instruction::Drop);

    f.instruction(&Instruction::I32Const(ACTION_DATA_BUF));
    f.instruction(&Instruction::I64Load(mem_arg(0, 0)));
    f.instruction(&Instruction::LocalSet(l_peer));

    f.instruction(&Instruction::I32Const(ACTION_DATA_BUF + 8));
    f.instruction(&Instruction::I64Load(mem_arg(0, 0)));
    f.instruction(&Instruction::LocalSet(l_nonce));

    // Notify peer via require_recipient
    f.instruction(&Instruction::LocalGet(l_peer));
    f.instruction(&Instruction::Call(fn_req_recip));

    // Pack 50-byte inline action: peer::ping(caller=self, nonce=nonce) auth=[{self, active}]
    f.instruction(&Instruction::I32Const(SCRATCH_WORK));
    f.instruction(&Instruction::LocalGet(l_peer));
    f.instruction(&Instruction::I64Store(mem_arg(0, 0)));
    f.instruction(&Instruction::I32Const(SCRATCH_WORK + 8));
    f.instruction(&Instruction::I64Const(name_i64("ping")));
    f.instruction(&Instruction::I64Store(mem_arg(0, 0)));
    f.instruction(&Instruction::I32Const(SCRATCH_WORK + 16));
    f.instruction(&Instruction::I32Const(1)); // auth_len = 1
    f.instruction(&Instruction::I32Store8(mem_arg(0, 0)));
    f.instruction(&Instruction::I32Const(SCRATCH_WORK + 17));
    f.instruction(&Instruction::LocalGet(p_self));
    f.instruction(&Instruction::I64Store(mem_arg(0, 0)));
    f.instruction(&Instruction::I32Const(SCRATCH_WORK + 25));
    f.instruction(&Instruction::I64Const(name_i64("active")));
    f.instruction(&Instruction::I64Store(mem_arg(0, 0)));
    f.instruction(&Instruction::I32Const(SCRATCH_WORK + 33));
    f.instruction(&Instruction::I32Const(16)); // data_len = 16
    f.instruction(&Instruction::I32Store8(mem_arg(0, 0)));
    f.instruction(&Instruction::I32Const(SCRATCH_WORK + 34));
    f.instruction(&Instruction::LocalGet(p_self));
    f.instruction(&Instruction::I64Store(mem_arg(0, 0)));
    f.instruction(&Instruction::I32Const(SCRATCH_WORK + 42));
    f.instruction(&Instruction::LocalGet(l_nonce));
    f.instruction(&Instruction::I64Store(mem_arg(0, 0)));

    f.instruction(&Instruction::I32Const(SCRATCH_WORK));
    f.instruction(&Instruction::I32Const(50));
    f.instruction(&Instruction::Call(fn_send_inline));

    emit_init_cursor(&mut f, l_cur);
    f.instruction(&Instruction::LocalGet(p_self));
    emit_push_i64(&mut f, l_cur, l_t64);
    f.instruction(&Instruction::LocalGet(l_peer));
    emit_push_i64(&mut f, l_cur, l_t64);
    f.instruction(&Instruction::LocalGet(l_nonce));
    emit_push_i64(&mut f, l_cur, l_t64);

    emit_finalize_hash_return(&mut f, l_cur, fn_sha256, fn_set_ret);
    emit_upsert_result_row(
        &mut f,
        p_self,
        l_itr,
        10,
        fn_db_find,
        fn_db_update,
        fn_db_store,
    );
    f.instruction(&Instruction::End);

    b.add_func(&[ValType::I64], &[], f)
}

/// Adds `pong(nonce: uint64)`: receives nested inline callback from `vmtest_peer::ping`.
pub fn build_pong_action(b: &mut AntelopeWasmBuilder) -> u32 {
    let fn_get_sender = b.env_fn("get_sender");
    let fn_req_auth = b.env_fn("require_auth");
    let fn_assert = b.env_fn("eosio_assert");
    let fn_read_data = b.env_fn("read_action_data");
    let fn_sha256 = b.env_fn("sha256");
    let fn_set_ret = b.env_fn("set_action_return_value");
    let fn_db_find = b.env_fn("db_find_i64");
    let fn_db_update = b.env_fn("db_update_i64");
    let fn_db_store = b.env_fn("db_store_i64");

    let msg_no_sender = b.add_cstr("pong: must be invoked inline by peer");

    // locals: 1=cur(i32), 2=t64(i64), 3=sender(i64), 4=nonce(i64), 5=itr(i32)
    let mut f = Function::new([(1, ValType::I32), (3, ValType::I64), (1, ValType::I32)]);
    let p_self = 0;
    let l_cur = 1;
    let l_t64 = 2;
    let l_sender = 3;
    let l_nonce = 4;
    let l_itr = 5;

    f.instruction(&Instruction::Call(fn_get_sender));
    f.instruction(&Instruction::LocalTee(l_sender));
    f.instruction(&Instruction::I64Const(0));
    f.instruction(&Instruction::I64Ne);
    f.instruction(&Instruction::I32Const(msg_no_sender));
    f.instruction(&Instruction::Call(fn_assert));

    f.instruction(&Instruction::LocalGet(l_sender));
    f.instruction(&Instruction::Call(fn_req_auth));

    f.instruction(&Instruction::I32Const(ACTION_DATA_BUF));
    f.instruction(&Instruction::I32Const(8));
    f.instruction(&Instruction::Call(fn_read_data));
    f.instruction(&Instruction::Drop);

    f.instruction(&Instruction::I32Const(ACTION_DATA_BUF));
    f.instruction(&Instruction::I64Load(mem_arg(0, 0)));
    f.instruction(&Instruction::LocalSet(l_nonce));

    emit_init_cursor(&mut f, l_cur);
    f.instruction(&Instruction::LocalGet(p_self));
    emit_push_i64(&mut f, l_cur, l_t64);
    f.instruction(&Instruction::LocalGet(l_sender));
    emit_push_i64(&mut f, l_cur, l_t64);
    f.instruction(&Instruction::LocalGet(l_nonce));
    emit_push_i64(&mut f, l_cur, l_t64);

    emit_finalize_hash_return(&mut f, l_cur, fn_sha256, fn_set_ret);
    emit_upsert_result_row(
        &mut f,
        p_self,
        l_itr,
        11,
        fn_db_find,
        fn_db_update,
        fn_db_store,
    );
    f.instruction(&Instruction::End);

    b.add_func(&[ValType::I64], &[], f)
}

/// Adds `cfa(expected_sha256: checksum256)`: context-free action reading `get_context_free_data(0)`
/// and validating its SHA-256 against the 32-byte action argument via `assert_sha256`.
pub fn build_cfa_action(b: &mut AntelopeWasmBuilder) -> u32 {
    let fn_read_data = b.env_fn("read_action_data");
    let fn_get_cfd = b.env_fn("get_context_free_data");
    let fn_assert_sha256 = b.env_fn("assert_sha256");
    let fn_assert = b.env_fn("eosio_assert");

    let msg_no_cfd = b.add_cstr("cfa: missing context_free_data[0]");

    let mut f = Function::new([(1, ValType::I32)]);
    let l_len = 0;

    // Read 32-byte expected sha256 into ACTION_DATA_BUF
    f.instruction(&Instruction::I32Const(ACTION_DATA_BUF));
    f.instruction(&Instruction::I32Const(32));
    f.instruction(&Instruction::Call(fn_read_data));
    f.instruction(&Instruction::Drop);

    // Read context_free_data[0] into SCRATCH_WORK (up to 256 bytes)
    f.instruction(&Instruction::I32Const(0));
    f.instruction(&Instruction::I32Const(SCRATCH_WORK));
    f.instruction(&Instruction::I32Const(256));
    f.instruction(&Instruction::Call(fn_get_cfd));
    f.instruction(&Instruction::LocalTee(l_len));
    f.instruction(&Instruction::I32Const(0));
    f.instruction(&Instruction::I32GtS);
    f.instruction(&Instruction::I32Const(msg_no_cfd));
    f.instruction(&Instruction::Call(fn_assert));

    // assert_sha256(SCRATCH_WORK, l_len, ACTION_DATA_BUF)
    f.instruction(&Instruction::I32Const(SCRATCH_WORK));
    f.instruction(&Instruction::LocalGet(l_len));
    f.instruction(&Instruction::I32Const(ACTION_DATA_BUF));
    f.instruction(&Instruction::Call(fn_assert_sha256));

    let _ = SCRATCH_OUT;
    f.instruction(&Instruction::End);

    b.add_func(&[], &[], f)
}

/// Adds `traps(mode: u32, other_account: name)` covering 14 distinct runtime trap/error modes.
pub fn build_traps_action(b: &mut AntelopeWasmBuilder, ty_i32_i32: u32) -> u32 {
    let fn_read_data = b.env_fn("read_action_data");
    let fn_assert = b.env_fn("eosio_assert");
    let fn_assert_code = b.env_fn("eosio_assert_code");
    let fn_abort = b.env_fn("abort");
    let fn_db_store = b.env_fn("db_store_i64");
    let fn_idx_dbl_store = b.env_fn("db_idx_double_store");

    let msg_trap0 = b.add_cstr("vm trap: eosio_assert");

    // Deep-recursion helper: recurse(n: i32) -> i32
    let (idx_rec, rec_slot) = b.reserve_func(&[ValType::I32], &[ValType::I32]);
    let mut frec = Function::new([]);
    frec.instruction(&Instruction::LocalGet(0));
    frec.instruction(&Instruction::I32Eqz);
    frec.instruction(&Instruction::If(BlockType::Result(ValType::I32)));
    frec.instruction(&Instruction::I32Const(0));
    frec.instruction(&Instruction::Else);
    frec.instruction(&Instruction::LocalGet(0));
    frec.instruction(&Instruction::I32Const(1));
    frec.instruction(&Instruction::I32Sub);
    frec.instruction(&Instruction::Call(idx_rec));
    frec.instruction(&Instruction::I32Const(1));
    frec.instruction(&Instruction::I32Add);
    frec.instruction(&Instruction::End);
    frec.instruction(&Instruction::End);
    b.set_func_body(rec_slot, frec);

    // traps(self_acct: i64 [0])
    // locals: 1=mode(i32), 2=other(i64)
    let mut f = Function::new([(1, ValType::I32), (1, ValType::I64)]);
    let p_self = 0;
    let l_mode = 1;
    let l_other = 2;

    f.instruction(&Instruction::I32Const(ACTION_DATA_BUF));
    f.instruction(&Instruction::I32Const(12));
    f.instruction(&Instruction::Call(fn_read_data));
    f.instruction(&Instruction::Drop);

    f.instruction(&Instruction::I32Const(ACTION_DATA_BUF));
    f.instruction(&Instruction::I32Load(mem_arg(0, 0)));
    f.instruction(&Instruction::LocalSet(l_mode));

    f.instruction(&Instruction::I32Const(ACTION_DATA_BUF + 4));
    f.instruction(&Instruction::I64Load(mem_arg(0, 0)));
    f.instruction(&Instruction::LocalSet(l_other));

    let emit_case = |f: &mut Function, mode: i32, body: &dyn Fn(&mut Function)| {
        f.instruction(&Instruction::LocalGet(l_mode));
        f.instruction(&Instruction::I32Const(mode));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::If(BlockType::Empty));
        body(f);
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);
    };

    // 0: eosio_assert(0, msg)
    emit_case(&mut f, 0, &|f| {
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I32Const(msg_trap0));
        f.instruction(&Instruction::Call(fn_assert));
    });

    // 1: eosio_assert_code(0, 424242)
    emit_case(&mut f, 1, &|f| {
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I64Const(424_242));
        f.instruction(&Instruction::Call(fn_assert_code));
    });

    // 2: unreachable
    emit_case(&mut f, 2, &|f| {
        f.instruction(&Instruction::Unreachable);
    });

    // 3: i32.div_s divide by zero
    emit_case(&mut f, 3, &|f| {
        f.instruction(&Instruction::I32Const(42));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I32DivS);
        f.instruction(&Instruction::Drop);
    });

    // 4: i32.div_s signed overflow (i32::MIN / -1)
    emit_case(&mut f, 4, &|f| {
        f.instruction(&Instruction::I32Const(i32::MIN));
        f.instruction(&Instruction::I32Const(-1));
        f.instruction(&Instruction::I32DivS);
        f.instruction(&Instruction::Drop);
    });

    // 5: i64.div_u divide by zero
    emit_case(&mut f, 5, &|f| {
        f.instruction(&Instruction::I64Const(42));
        f.instruction(&Instruction::I64Const(0));
        f.instruction(&Instruction::I64DivU);
        f.instruction(&Instruction::Drop);
    });

    // 6: OOB memory load past 64 KiB single initial page
    emit_case(&mut f, 6, &|f| {
        f.instruction(&Instruction::I32Const(0x20000));
        f.instruction(&Instruction::I32Load(mem_arg(0, 0)));
        f.instruction(&Instruction::Drop);
    });

    // 7: call_indirect out-of-bounds table index
    emit_case(&mut f, 7, &|f| {
        f.instruction(&Instruction::I32Const(7));
        f.instruction(&Instruction::I32Const(99));
        f.instruction(&Instruction::CallIndirect {
            type_index: ty_i32_i32,
            table_index: 0,
        });
        f.instruction(&Instruction::Drop);
    });

    // 8: call_indirect signature mismatch (slot 3 is (i64)->i64, invoked as (i32)->i32)
    emit_case(&mut f, 8, &|f| {
        f.instruction(&Instruction::I32Const(7));
        f.instruction(&Instruction::I32Const(3));
        f.instruction(&Instruction::CallIndirect {
            type_index: ty_i32_i32,
            table_index: 0,
        });
        f.instruction(&Instruction::Drop);
    });

    // 9: i32.trunc_f64_s(NaN) invalid conversion trap
    emit_case(&mut f, 9, &|f| {
        f.instruction(&Instruction::F64Const(Ieee64::new(0x7FF8_0000_0000_0000)));
        f.instruction(&Instruction::I32TruncF64S);
        f.instruction(&Instruction::Drop);
    });

    // 10: call depth overflow (> 1024 Antelope max_call_depth)
    emit_case(&mut f, 10, &|f| {
        f.instruction(&Instruction::I32Const(1200));
        f.instruction(&Instruction::Call(idx_rec));
        f.instruction(&Instruction::Drop);
    });

    // 11: abort()
    emit_case(&mut f, 11, &|f| {
        f.instruction(&Instruction::Call(fn_abort));
    });

    // 12: RAM_RESTRICTIONS violation (charge RAM to `other_account` without its authorization)
    emit_case(&mut f, 12, &|f| {
        f.instruction(&Instruction::LocalGet(p_self));
        f.instruction(&Instruction::I64Const(name_i64("tprim")));
        f.instruction(&Instruction::LocalGet(l_other));
        f.instruction(&Instruction::I64Const(999_999));
        f.instruction(&Instruction::I32Const(SCRATCH_WORK));
        f.instruction(&Instruction::I32Const(16));
        f.instruction(&Instruction::Call(fn_db_store));
        f.instruction(&Instruction::Drop);
    });

    // 13: db_idx_double_store with NaN secondary key -> rejected by host DB check
    emit_case(&mut f, 13, &|f| {
        f.instruction(&Instruction::I32Const(SCRATCH_WORK));
        f.instruction(&Instruction::I64Const(0x7FF8_0000_0000_0000));
        f.instruction(&Instruction::I64Store(mem_arg(0, 0)));
        f.instruction(&Instruction::LocalGet(p_self));
        f.instruction(&Instruction::I64Const(name_i64("sidxd")));
        f.instruction(&Instruction::LocalGet(p_self));
        f.instruction(&Instruction::I64Const(777_777));
        f.instruction(&Instruction::I32Const(SCRATCH_WORK));
        f.instruction(&Instruction::Call(fn_idx_dbl_store));
        f.instruction(&Instruction::Drop);
    });

    f.instruction(&Instruction::End);

    b.add_func(&[ValType::I64], &[], f)
}
