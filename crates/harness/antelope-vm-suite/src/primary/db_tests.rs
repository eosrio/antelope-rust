//! `dbprim` (primary i64 multi-index CRUD + RAM accounting) and `dbidx`
//! (all 5 secondary index families: idx64, idx128, idx256, idx_double, idx_long_double).

use wasm_encoder::{BlockType, Function, Instruction, ValType};

use crate::builder::{
    AntelopeWasmBuilder, SCRATCH_AUX, SCRATCH_WORK, emit_finalize_hash_return, emit_init_cursor,
    emit_push_i32, emit_push_i64, emit_push_mem, emit_upsert_result_row, mem_arg, name_i64,
};

/// Adds `dbprim`: idempotently clears `tprim` rows `{10, 20, 30, 40}`, stores 4 rows out-of-order,
/// updates row 20 (growing then shrinking payload), tests `find`/`get`/`lowerbound`/`upperbound`/
/// `next`/`previous`/`end`, removes row 30 (leaving `{10, 20, 40}` persisted for `get_table_rows`
/// parity checks!), and publishes the SHA-256 commitment.
pub fn build_dbprim_action(b: &mut AntelopeWasmBuilder) -> u32 {
    let fn_store = b.env_fn("db_store_i64");
    let fn_update = b.env_fn("db_update_i64");
    let fn_remove = b.env_fn("db_remove_i64");
    let fn_get = b.env_fn("db_get_i64");
    let fn_next = b.env_fn("db_next_i64");
    let fn_prev = b.env_fn("db_previous_i64");
    let fn_find = b.env_fn("db_find_i64");
    let fn_lb = b.env_fn("db_lowerbound_i64");
    let fn_ub = b.env_fn("db_upperbound_i64");
    let fn_end = b.env_fn("db_end_i64");
    let fn_memcpy = b.env_fn("memcpy");
    let fn_sha256 = b.env_fn("sha256");
    let fn_set_ret = b.env_fn("set_action_return_value");

    let tbl = name_i64("tprim");

    // dbprim(self_acct: i64 [0])
    // locals: 1=cur(i32), 2=t32(i32), 3=t64(i64), 4=itr(i32)
    let mut f = Function::new([(2, ValType::I32), (1, ValType::I64), (1, ValType::I32)]);
    let p_self = 0;
    let l_cur = 1;
    let l_t32 = 2;
    let l_t64 = 3;
    let l_itr = 4;

    emit_init_cursor(&mut f, l_cur);

    // Idempotent cleanup of keys 10, 20, 30, 40 if already present
    for pk in [10i64, 20, 30, 40] {
        f.instruction(&Instruction::LocalGet(p_self));
        f.instruction(&Instruction::LocalGet(p_self));
        f.instruction(&Instruction::I64Const(tbl));
        f.instruction(&Instruction::I64Const(pk));
        f.instruction(&Instruction::Call(fn_find));
        f.instruction(&Instruction::LocalTee(l_itr));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I32GeS);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(l_itr));
        f.instruction(&Instruction::Call(fn_remove));
        f.instruction(&Instruction::End);
    }

    // Store 4 rows out-of-order: (30, 300), (10, 100), (40, 400), (20, 200) -> 16-byte rows (id, val)
    for (pk, val) in [(30i64, 300i64), (10, 100), (40, 400), (20, 200)] {
        f.instruction(&Instruction::I32Const(SCRATCH_WORK));
        f.instruction(&Instruction::I64Const(pk));
        f.instruction(&Instruction::I64Store(mem_arg(0, 0)));
        f.instruction(&Instruction::I32Const(SCRATCH_WORK + 8));
        f.instruction(&Instruction::I64Const(val));
        f.instruction(&Instruction::I64Store(mem_arg(0, 0)));

        f.instruction(&Instruction::LocalGet(p_self));
        f.instruction(&Instruction::I64Const(tbl));
        f.instruction(&Instruction::LocalGet(p_self));
        f.instruction(&Instruction::I64Const(pk));
        f.instruction(&Instruction::I32Const(SCRATCH_WORK));
        f.instruction(&Instruction::I32Const(16));
        f.instruction(&Instruction::Call(fn_store));
        f.instruction(&Instruction::Drop);
    }

    // Update row 20: grow to 24 bytes, then shrink back to 16 bytes with val = 2020
    f.instruction(&Instruction::LocalGet(p_self));
    f.instruction(&Instruction::LocalGet(p_self));
    f.instruction(&Instruction::I64Const(tbl));
    f.instruction(&Instruction::I64Const(20));
    f.instruction(&Instruction::Call(fn_find));
    f.instruction(&Instruction::LocalSet(l_itr));

    f.instruction(&Instruction::I32Const(SCRATCH_WORK));
    f.instruction(&Instruction::I64Const(20));
    f.instruction(&Instruction::I64Store(mem_arg(0, 0)));
    f.instruction(&Instruction::I32Const(SCRATCH_WORK + 8));
    f.instruction(&Instruction::I64Const(2099));
    f.instruction(&Instruction::I64Store(mem_arg(0, 0)));
    f.instruction(&Instruction::I32Const(SCRATCH_WORK + 16));
    f.instruction(&Instruction::I64Const(0x7777));
    f.instruction(&Instruction::I64Store(mem_arg(0, 0)));

    f.instruction(&Instruction::LocalGet(l_itr));
    f.instruction(&Instruction::LocalGet(p_self));
    f.instruction(&Instruction::I32Const(SCRATCH_WORK));
    f.instruction(&Instruction::I32Const(24));
    f.instruction(&Instruction::Call(fn_update));

    // Probe db_get_i64 with len = 0 (must return 24!)
    f.instruction(&Instruction::LocalGet(l_itr));
    f.instruction(&Instruction::I32Const(0));
    f.instruction(&Instruction::I32Const(0));
    f.instruction(&Instruction::Call(fn_get));
    emit_push_i32(&mut f, l_cur, l_t32);

    // Shrink back to 16 bytes with val = 2020
    f.instruction(&Instruction::I32Const(SCRATCH_WORK + 8));
    f.instruction(&Instruction::I64Const(2020));
    f.instruction(&Instruction::I64Store(mem_arg(0, 0)));
    f.instruction(&Instruction::LocalGet(l_itr));
    f.instruction(&Instruction::LocalGet(p_self));
    f.instruction(&Instruction::I32Const(SCRATCH_WORK));
    f.instruction(&Instruction::I32Const(16));
    f.instruction(&Instruction::Call(fn_update));

    // Read row 20 into SCRATCH_AUX and hash its bytes
    f.instruction(&Instruction::LocalGet(l_itr));
    f.instruction(&Instruction::I32Const(SCRATCH_AUX));
    f.instruction(&Instruction::I32Const(16));
    f.instruction(&Instruction::Call(fn_get));
    emit_push_i32(&mut f, l_cur, l_t32);
    emit_push_mem(&mut f, l_cur, SCRATCH_AUX, 16, fn_memcpy);

    // Remove row 30 -> remaining ordered keys: 10, 20, 40
    f.instruction(&Instruction::LocalGet(p_self));
    f.instruction(&Instruction::LocalGet(p_self));
    f.instruction(&Instruction::I64Const(tbl));
    f.instruction(&Instruction::I64Const(30));
    f.instruction(&Instruction::Call(fn_find));
    f.instruction(&Instruction::Call(fn_remove));

    // Verify db_find_i64(30) == db_end_i64()
    f.instruction(&Instruction::LocalGet(p_self));
    f.instruction(&Instruction::LocalGet(p_self));
    f.instruction(&Instruction::I64Const(tbl));
    f.instruction(&Instruction::I64Const(30));
    f.instruction(&Instruction::Call(fn_find));
    f.instruction(&Instruction::LocalGet(p_self));
    f.instruction(&Instruction::LocalGet(p_self));
    f.instruction(&Instruction::I64Const(tbl));
    f.instruction(&Instruction::Call(fn_end));
    f.instruction(&Instruction::I32Eq);
    emit_push_i32(&mut f, l_cur, l_t32);

    // lowerbound(21) -> should land on 40
    f.instruction(&Instruction::LocalGet(p_self));
    f.instruction(&Instruction::LocalGet(p_self));
    f.instruction(&Instruction::I64Const(tbl));
    f.instruction(&Instruction::I64Const(21));
    f.instruction(&Instruction::Call(fn_lb));
    f.instruction(&Instruction::LocalTee(l_itr));
    f.instruction(&Instruction::I32Const(SCRATCH_AUX));
    f.instruction(&Instruction::I32Const(16));
    f.instruction(&Instruction::Call(fn_get));
    f.instruction(&Instruction::Drop);
    emit_push_mem(&mut f, l_cur, SCRATCH_AUX, 16, fn_memcpy);

    // db_previous_i64(itr@40, &pk) -> 20, then db_previous_i64 -> 10
    f.instruction(&Instruction::LocalGet(l_itr));
    f.instruction(&Instruction::I32Const(SCRATCH_WORK));
    f.instruction(&Instruction::Call(fn_prev));
    f.instruction(&Instruction::LocalSet(l_itr));
    f.instruction(&Instruction::I32Const(SCRATCH_WORK));
    f.instruction(&Instruction::I64Load(mem_arg(0, 0)));
    emit_push_i64(&mut f, l_cur, l_t64);

    f.instruction(&Instruction::LocalGet(l_itr));
    f.instruction(&Instruction::I32Const(SCRATCH_WORK));
    f.instruction(&Instruction::Call(fn_prev));
    f.instruction(&Instruction::LocalSet(l_itr));
    f.instruction(&Instruction::I32Const(SCRATCH_WORK));
    f.instruction(&Instruction::I64Load(mem_arg(0, 0)));
    emit_push_i64(&mut f, l_cur, l_t64);

    // db_upperbound_i64(10) -> 20, then db_next_i64 -> 40
    f.instruction(&Instruction::LocalGet(p_self));
    f.instruction(&Instruction::LocalGet(p_self));
    f.instruction(&Instruction::I64Const(tbl));
    f.instruction(&Instruction::I64Const(10));
    f.instruction(&Instruction::Call(fn_ub));
    f.instruction(&Instruction::LocalTee(l_itr));
    f.instruction(&Instruction::I32Const(SCRATCH_AUX));
    f.instruction(&Instruction::I32Const(16));
    f.instruction(&Instruction::Call(fn_get));
    f.instruction(&Instruction::Drop);
    emit_push_mem(&mut f, l_cur, SCRATCH_AUX, 16, fn_memcpy);

    f.instruction(&Instruction::LocalGet(l_itr));
    f.instruction(&Instruction::I32Const(SCRATCH_WORK));
    f.instruction(&Instruction::Call(fn_next));
    f.instruction(&Instruction::Drop);
    f.instruction(&Instruction::I32Const(SCRATCH_WORK));
    f.instruction(&Instruction::I64Load(mem_arg(0, 0)));
    emit_push_i64(&mut f, l_cur, l_t64);

    // db_previous_i64(end_itr, &pk) -> 40 (crucial Antelope reverse-from-end edge case!)
    f.instruction(&Instruction::LocalGet(p_self));
    f.instruction(&Instruction::LocalGet(p_self));
    f.instruction(&Instruction::I64Const(tbl));
    f.instruction(&Instruction::Call(fn_end));
    f.instruction(&Instruction::I32Const(SCRATCH_WORK));
    f.instruction(&Instruction::Call(fn_prev));
    f.instruction(&Instruction::Drop);
    f.instruction(&Instruction::I32Const(SCRATCH_WORK));
    f.instruction(&Instruction::I64Load(mem_arg(0, 0)));
    emit_push_i64(&mut f, l_cur, l_t64);

    emit_finalize_hash_return(&mut f, l_cur, fn_sha256, fn_set_ret);
    emit_upsert_result_row(&mut f, p_self, l_itr, 3, fn_find, fn_update, fn_store);
    f.instruction(&Instruction::End);

    b.add_func(&[ValType::I64], &[], f)
}

struct SecIdxFns {
    store: u32,
    update: u32,
    remove: u32,
    find_sec: u32,
    find_prim: u32,
    lb: u32,
    ub: u32,
    end: u32,
    next: u32,
    prev: u32,
    is_span256: bool,
    key_bytes: i32,
}

/// Emits a complete lifecycle test for one secondary index family (store 3 rows with duplicate
/// secondary keys, find_primary, find_secondary, lowerbound, upperbound, next, previous-from-end,
/// update, remove all 3 rows cleanly so action is 100% idempotent & zero leaked RAM).
#[allow(clippy::too_many_arguments)]
fn emit_sec_family_test(
    f: &mut Function,
    p_self: u32,
    l_cur: u32,
    l_t32: u32,
    l_t64: u32,
    l_itr: u32,
    tbl: i64,
    fns: &SecIdxFns,
    k1_ptr: i32, // smallest key (pk=10)
    k2_ptr: i32, // middle key (pk=20 & duplicate pk=25!)
    k3_ptr: i32, // largest key (pk=30), then updated to k4_ptr
    k4_ptr: i32, // updated key for pk=30
    fn_memcpy: u32,
) {
    let key_buf = SCRATCH_WORK; // query/out key scratch (up to 32 bytes)
    let pk_buf = SCRATCH_WORK + 64; // out u64 primary scratch

    // Helper to copy static key into key_buf
    let copy_key = |f: &mut Function, src: i32| {
        f.instruction(&Instruction::I32Const(key_buf));
        f.instruction(&Instruction::I32Const(src));
        f.instruction(&Instruction::I32Const(fns.key_bytes));
        f.instruction(&Instruction::Call(fn_memcpy));
        f.instruction(&Instruction::Drop);
    };

    // Store 4 entries: (pk=10, k1), (pk=25, k2), (pk=20, k2) [dup key!], (pk=30, k3)
    for (pk, kp) in [(10i64, k1_ptr), (25, k2_ptr), (20, k2_ptr), (30, k3_ptr)] {
        copy_key(f, kp);
        f.instruction(&Instruction::LocalGet(p_self));
        f.instruction(&Instruction::I64Const(tbl));
        f.instruction(&Instruction::LocalGet(p_self));
        f.instruction(&Instruction::I64Const(pk));
        f.instruction(&Instruction::I32Const(key_buf));
        if fns.is_span256 {
            f.instruction(&Instruction::I32Const(2));
        }
        f.instruction(&Instruction::Call(fns.store));
        f.instruction(&Instruction::Drop);
    }

    // find_primary(pk=20) -> verify returned secondary key bytes
    f.instruction(&Instruction::LocalGet(p_self));
    f.instruction(&Instruction::LocalGet(p_self));
    f.instruction(&Instruction::I64Const(tbl));
    f.instruction(&Instruction::I32Const(key_buf));
    if fns.is_span256 {
        f.instruction(&Instruction::I32Const(2));
    }
    f.instruction(&Instruction::I64Const(20));
    f.instruction(&Instruction::Call(fns.find_prim));
    f.instruction(&Instruction::I32Const(0));
    f.instruction(&Instruction::I32GeS);
    emit_push_i32(f, l_cur, l_t32);
    emit_push_mem(f, l_cur, key_buf, fns.key_bytes, fn_memcpy);

    // find_secondary(k2) -> must return lowest primary among duplicates (pk=20!)
    copy_key(f, k2_ptr);
    f.instruction(&Instruction::LocalGet(p_self));
    f.instruction(&Instruction::LocalGet(p_self));
    f.instruction(&Instruction::I64Const(tbl));
    f.instruction(&Instruction::I32Const(key_buf));
    if fns.is_span256 {
        f.instruction(&Instruction::I32Const(2));
    }
    f.instruction(&Instruction::I32Const(pk_buf));
    f.instruction(&Instruction::Call(fns.find_sec));
    f.instruction(&Instruction::LocalSet(l_itr));
    f.instruction(&Instruction::I32Const(pk_buf));
    f.instruction(&Instruction::I64Load(mem_arg(0, 0)));
    emit_push_i64(f, l_cur, l_t64);

    // next(itr@20) -> must advance to duplicate pk=25!
    f.instruction(&Instruction::LocalGet(l_itr));
    f.instruction(&Instruction::I32Const(pk_buf));
    f.instruction(&Instruction::Call(fns.next));
    f.instruction(&Instruction::LocalSet(l_itr));
    f.instruction(&Instruction::I32Const(pk_buf));
    f.instruction(&Instruction::I64Load(mem_arg(0, 0)));
    emit_push_i64(f, l_cur, l_t64);

    // upperbound(k2) -> must land on pk=30 (k3)!
    copy_key(f, k2_ptr);
    f.instruction(&Instruction::LocalGet(p_self));
    f.instruction(&Instruction::LocalGet(p_self));
    f.instruction(&Instruction::I64Const(tbl));
    f.instruction(&Instruction::I32Const(key_buf));
    if fns.is_span256 {
        f.instruction(&Instruction::I32Const(2));
    }
    f.instruction(&Instruction::I32Const(pk_buf));
    f.instruction(&Instruction::Call(fns.ub));
    f.instruction(&Instruction::LocalSet(l_itr));
    f.instruction(&Instruction::I32Const(pk_buf));
    f.instruction(&Instruction::I64Load(mem_arg(0, 0)));
    emit_push_i64(f, l_cur, l_t64);
    emit_push_mem(f, l_cur, key_buf, fns.key_bytes, fn_memcpy);

    // update(itr@30, self, k4) -> moves pk=30 to new key k4!
    copy_key(f, k4_ptr);
    f.instruction(&Instruction::LocalGet(l_itr));
    f.instruction(&Instruction::LocalGet(p_self));
    f.instruction(&Instruction::I32Const(key_buf));
    if fns.is_span256 {
        f.instruction(&Instruction::I32Const(2));
    }
    f.instruction(&Instruction::Call(fns.update));

    // lowerbound(k1) -> verify pk=10 (or pk=30 if k4 < k1)
    copy_key(f, k1_ptr);
    f.instruction(&Instruction::LocalGet(p_self));
    f.instruction(&Instruction::LocalGet(p_self));
    f.instruction(&Instruction::I64Const(tbl));
    f.instruction(&Instruction::I32Const(key_buf));
    if fns.is_span256 {
        f.instruction(&Instruction::I32Const(2));
    }
    f.instruction(&Instruction::I32Const(pk_buf));
    f.instruction(&Instruction::Call(fns.lb));
    f.instruction(&Instruction::Drop);
    f.instruction(&Instruction::I32Const(pk_buf));
    f.instruction(&Instruction::I64Load(mem_arg(0, 0)));
    emit_push_i64(f, l_cur, l_t64);

    // previous(end) -> largest entry in index
    f.instruction(&Instruction::LocalGet(p_self));
    f.instruction(&Instruction::LocalGet(p_self));
    f.instruction(&Instruction::I64Const(tbl));
    f.instruction(&Instruction::Call(fns.end));
    f.instruction(&Instruction::I32Const(pk_buf));
    f.instruction(&Instruction::Call(fns.prev));
    f.instruction(&Instruction::Drop);
    f.instruction(&Instruction::I32Const(pk_buf));
    f.instruction(&Instruction::I64Load(mem_arg(0, 0)));
    emit_push_i64(f, l_cur, l_t64);

    // Cleanly remove all 4 entries via find_primary -> remove
    for pk in [10i64, 20, 25, 30] {
        f.instruction(&Instruction::LocalGet(p_self));
        f.instruction(&Instruction::LocalGet(p_self));
        f.instruction(&Instruction::I64Const(tbl));
        f.instruction(&Instruction::I32Const(key_buf));
        if fns.is_span256 {
            f.instruction(&Instruction::I32Const(2));
        }
        f.instruction(&Instruction::I64Const(pk));
        f.instruction(&Instruction::Call(fns.find_prim));
        f.instruction(&Instruction::Call(fns.remove));
    }
}

/// Adds `dbidx`: tests ALL 5 secondary index families (`idx64`, `idx128`, `idx256`, `idx_double`,
/// `idx_long_double`) including duplicate keys, negative/signed floats, and `-0.0` normalization.
pub fn build_dbidx_action(b: &mut AntelopeWasmBuilder) -> u32 {
    let fn_memcpy = b.env_fn("memcpy");
    let fn_sha256 = b.env_fn("sha256");
    let fn_set_ret = b.env_fn("set_action_return_value");
    let fn_db_find = b.env_fn("db_find_i64");
    let fn_db_update = b.env_fn("db_update_i64");
    let fn_db_store = b.env_fn("db_store_i64");

    let idx64 = SecIdxFns {
        store: b.env_fn("db_idx64_store"),
        update: b.env_fn("db_idx64_update"),
        remove: b.env_fn("db_idx64_remove"),
        find_sec: b.env_fn("db_idx64_find_secondary"),
        find_prim: b.env_fn("db_idx64_find_primary"),
        lb: b.env_fn("db_idx64_lowerbound"),
        ub: b.env_fn("db_idx64_upperbound"),
        end: b.env_fn("db_idx64_end"),
        next: b.env_fn("db_idx64_next"),
        prev: b.env_fn("db_idx64_previous"),
        is_span256: false,
        key_bytes: 8,
    };
    let idx128 = SecIdxFns {
        store: b.env_fn("db_idx128_store"),
        update: b.env_fn("db_idx128_update"),
        remove: b.env_fn("db_idx128_remove"),
        find_sec: b.env_fn("db_idx128_find_secondary"),
        find_prim: b.env_fn("db_idx128_find_primary"),
        lb: b.env_fn("db_idx128_lowerbound"),
        ub: b.env_fn("db_idx128_upperbound"),
        end: b.env_fn("db_idx128_end"),
        next: b.env_fn("db_idx128_next"),
        prev: b.env_fn("db_idx128_previous"),
        is_span256: false,
        key_bytes: 16,
    };
    let idx256 = SecIdxFns {
        store: b.env_fn("db_idx256_store"),
        update: b.env_fn("db_idx256_update"),
        remove: b.env_fn("db_idx256_remove"),
        find_sec: b.env_fn("db_idx256_find_secondary"),
        find_prim: b.env_fn("db_idx256_find_primary"),
        lb: b.env_fn("db_idx256_lowerbound"),
        ub: b.env_fn("db_idx256_upperbound"),
        end: b.env_fn("db_idx256_end"),
        next: b.env_fn("db_idx256_next"),
        prev: b.env_fn("db_idx256_previous"),
        is_span256: true,
        key_bytes: 32,
    };
    let idx_dbl = SecIdxFns {
        store: b.env_fn("db_idx_double_store"),
        update: b.env_fn("db_idx_double_update"),
        remove: b.env_fn("db_idx_double_remove"),
        find_sec: b.env_fn("db_idx_double_find_secondary"),
        find_prim: b.env_fn("db_idx_double_find_primary"),
        lb: b.env_fn("db_idx_double_lowerbound"),
        ub: b.env_fn("db_idx_double_upperbound"),
        end: b.env_fn("db_idx_double_end"),
        next: b.env_fn("db_idx_double_next"),
        prev: b.env_fn("db_idx_double_previous"),
        is_span256: false,
        key_bytes: 8,
    };
    let idx_ldbl = SecIdxFns {
        store: b.env_fn("db_idx_long_double_store"),
        update: b.env_fn("db_idx_long_double_update"),
        remove: b.env_fn("db_idx_long_double_remove"),
        find_sec: b.env_fn("db_idx_long_double_find_secondary"),
        find_prim: b.env_fn("db_idx_long_double_find_primary"),
        lb: b.env_fn("db_idx_long_double_lowerbound"),
        ub: b.env_fn("db_idx_long_double_upperbound"),
        end: b.env_fn("db_idx_long_double_end"),
        next: b.env_fn("db_idx_long_double_next"),
        prev: b.env_fn("db_idx_long_double_previous"),
        is_span256: false,
        key_bytes: 16,
    };

    // Static test keys for each index family
    // idx64: 100, 500, 900, 1200
    let k64_1 = b.add_data(&100u64.to_le_bytes()).0;
    let k64_2 = b.add_data(&500u64.to_le_bytes()).0;
    let k64_3 = b.add_data(&900u64.to_le_bytes()).0;
    let k64_4 = b.add_data(&1200u64.to_le_bytes()).0;

    // idx128: (lo, hi) ascending
    let k128_1 = b.add_data(&(100u128 | (1u128 << 64)).to_le_bytes()).0;
    let k128_2 = b.add_data(&(50u128 | (2u128 << 64)).to_le_bytes()).0;
    let k128_3 = b.add_data(&(999u128 | (2u128 << 64)).to_le_bytes()).0;
    let k128_4 = b.add_data(&(1u128 | (5u128 << 64)).to_le_bytes()).0;

    // idx256: [u128; 2] (Spring orders word[0] first, then word[1]!)
    let mut k256_b = |w0: u128, w1: u128| {
        let mut arr = [0u8; 32];
        arr[..16].copy_from_slice(&w0.to_le_bytes());
        arr[16..].copy_from_slice(&w1.to_le_bytes());
        b.add_data(&arr).0
    };
    let k256_1 = k256_b(10, 500);
    let k256_2 = k256_b(20, 100);
    let k256_3 = k256_b(20, 900);
    let k256_4 = k256_b(30, 1);

    // idx_double: -12.5, -0.0 (normalizes to +0.0!), 3.25, 99.5
    let kdbl_1 = b.add_data(&(-12.5f64).to_le_bytes()).0;
    let kdbl_2 = b.add_data(&(-0.0f64).to_le_bytes()).0;
    let kdbl_3 = b.add_data(&3.25f64.to_le_bytes()).0;
    let kdbl_4 = b.add_data(&99.5f64.to_le_bytes()).0;

    // idx_long_double (IEEE-754 binary128 LE: [lo: u64, hi: u64]):
    //   -2.5Q = hi 0xC000_4000_0000_0000, lo 0
    //   +0.0Q = hi 0x0000_0000_0000_0000, lo 0
    //   +1.5Q = hi 0x3FFF_8000_0000_0000, lo 0
    //   +3.5Q = hi 0x4000_C000_0000_0000, lo 0
    let mut kld_b = |lo: u64, hi: u64| {
        let mut arr = [0u8; 16];
        arr[..8].copy_from_slice(&lo.to_le_bytes());
        arr[8..].copy_from_slice(&hi.to_le_bytes());
        b.add_data(&arr).0
    };
    let kld_1 = kld_b(0, 0xC000_4000_0000_0000);
    let kld_2 = kld_b(0, 0x0000_0000_0000_0000);
    let kld_3 = kld_b(0, 0x3FFF_8000_0000_0000);
    let kld_4 = kld_b(0, 0x4000_C000_0000_0000);

    // dbidx(self_acct: i64 [0])
    let mut f = Function::new([(2, ValType::I32), (1, ValType::I64), (1, ValType::I32)]);
    let p_self = 0;
    let l_cur = 1;
    let l_t32 = 2;
    let l_t64 = 3;
    let l_itr = 4;

    emit_init_cursor(&mut f, l_cur);

    emit_sec_family_test(
        &mut f,
        p_self,
        l_cur,
        l_t32,
        l_t64,
        l_itr,
        name_i64("sidxa"),
        &idx64,
        k64_1,
        k64_2,
        k64_3,
        k64_4,
        fn_memcpy,
    );
    emit_sec_family_test(
        &mut f,
        p_self,
        l_cur,
        l_t32,
        l_t64,
        l_itr,
        name_i64("sidxb"),
        &idx128,
        k128_1,
        k128_2,
        k128_3,
        k128_4,
        fn_memcpy,
    );
    emit_sec_family_test(
        &mut f,
        p_self,
        l_cur,
        l_t32,
        l_t64,
        l_itr,
        name_i64("sidxc"),
        &idx256,
        k256_1,
        k256_2,
        k256_3,
        k256_4,
        fn_memcpy,
    );
    emit_sec_family_test(
        &mut f,
        p_self,
        l_cur,
        l_t32,
        l_t64,
        l_itr,
        name_i64("sidxd"),
        &idx_dbl,
        kdbl_1,
        kdbl_2,
        kdbl_3,
        kdbl_4,
        fn_memcpy,
    );
    emit_sec_family_test(
        &mut f,
        p_self,
        l_cur,
        l_t32,
        l_t64,
        l_itr,
        name_i64("sidxe"),
        &idx_ldbl,
        kld_1,
        kld_2,
        kld_3,
        kld_4,
        fn_memcpy,
    );

    // Silence unused SCRATCH_AUX warning if needed
    let _ = SCRATCH_AUX;

    emit_finalize_hash_return(&mut f, l_cur, fn_sha256, fn_set_ret);
    emit_upsert_result_row(
        &mut f,
        p_self,
        l_itr,
        4,
        fn_db_find,
        fn_db_update,
        fn_db_store,
    );
    f.instruction(&Instruction::End);

    b.add_func(&[ValType::I64], &[], f)
}
