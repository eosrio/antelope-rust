//! Pure-Rust generator for `vmtest_peer` (deployed on the second test account, e.g. `antrusttest2`).
//!
//! Tests cross-contract execution paths:
//! 1. Notification handler (`receiver != code`, `action == "xcall"`):
//!    - Verifies `get_sender() == code` (Spring `apply_context::get_sender()` returns
//!      `creator_trace.receiver`, which for `require_recipient` is the notifying contract).
//!    - Reads `(peer: u64, nonce: u64)` from `action_data`.
//!    - Hashes `(receiver || code || action || sender || nonce)` and upserts row `key = 100`
//!      into `results` table (paid by `receiver`).
//! 2. Inline action `ping(caller: name, nonce: uint64)` (`receiver == code`):
//!    - Verifies `get_sender() == caller` and `require_auth(caller)`.
//!    - Hashes `(receiver || code || action || sender || caller || nonce)`, calls
//!      `set_action_return_value(HASH_OUT, 32)`, and upserts row `key = 101` into `results`.
//!    - Dispatches nested inline callback `caller::pong(nonce)` authorized by `receiver@active`
//!      (exercises bidirectional `eosio.code` permission delegation!).

use wasm_encoder::{BlockType, Function, Instruction, ValType};

use crate::builder::{
    ACTION_DATA_BUF, AntelopeWasmBuilder, HASH_OUT, SCRATCH_WORK, emit_finalize_hash_return,
    emit_init_cursor, emit_push_i64, emit_upsert_result_row, mem_arg, name_i64,
};

/// Builds the pure WebAssembly 1.0 MVP binary for `vmtest_peer`.
#[must_use]
pub fn build_peer_wasm() -> Vec<u8> {
    let mut b = AntelopeWasmBuilder::new();

    let fn_read_action_data = b.import_env("read_action_data");
    let fn_action_data_size = b.import_env("action_data_size");
    let fn_get_sender = b.import_env("get_sender");
    let fn_require_auth = b.import_env("require_auth");
    let fn_eosio_assert = b.import_env("eosio_assert");
    let fn_sha256 = b.import_env("sha256");
    let fn_set_ret = b.import_env("set_action_return_value");
    let fn_send_inline = b.import_env("send_inline");
    let fn_db_find = b.import_env("db_find_i64");
    let fn_db_update = b.import_env("db_update_i64");
    let fn_db_store = b.import_env("db_store_i64");
    b.freeze_imports();

    let msg_bad_sender = b.add_cstr("peer: unexpected get_sender()");
    let msg_bad_len = b.add_cstr("peer: unexpected action_data_size");
    let msg_notify_sender = b.add_cstr("peer: notification expected sender == code");

    // apply(receiver: i64 [0], code: i64 [1], action: i64 [2])
    // locals:
    //   3: cursor (i32)
    //   4: tmp_i64 (i64)
    //   5: sender (i64)
    //   6: arg0_name (i64)
    //   7: arg1_nonce (i64)
    //   8: itr (i32)
    let mut f = Function::new([(1, ValType::I32), (4, ValType::I64), (1, ValType::I32)]);
    let p_recv = 0;
    let p_code = 1;
    let p_act = 2;
    let l_cursor = 3;
    let l_tmp64 = 4;
    let l_sender = 5;
    let l_arg0 = 6;
    let l_arg1 = 7;
    let l_itr = 8;

    // Branch 1: notification (receiver != code && action == "xcall")
    f.instruction(&Instruction::LocalGet(p_recv));
    f.instruction(&Instruction::LocalGet(p_code));
    f.instruction(&Instruction::I64Ne);
    f.instruction(&Instruction::If(BlockType::Empty));
    {
        f.instruction(&Instruction::LocalGet(p_act));
        f.instruction(&Instruction::I64Const(name_i64("xcall")));
        f.instruction(&Instruction::I64Eq);
        f.instruction(&Instruction::If(BlockType::Empty));
        {
            // Check action_data_size() == 16
            f.instruction(&Instruction::Call(fn_action_data_size));
            f.instruction(&Instruction::I32Const(16));
            f.instruction(&Instruction::I32Eq);
            f.instruction(&Instruction::I32Const(msg_bad_len));
            f.instruction(&Instruction::Call(fn_eosio_assert));

            // read_action_data(ACTION_DATA_BUF, 16)
            f.instruction(&Instruction::I32Const(ACTION_DATA_BUF));
            f.instruction(&Instruction::I32Const(16));
            f.instruction(&Instruction::Call(fn_read_action_data));
            f.instruction(&Instruction::Drop);

            // nonce = *(u64*)(ACTION_DATA_BUF + 8)
            f.instruction(&Instruction::I32Const(ACTION_DATA_BUF + 8));
            f.instruction(&Instruction::I64Load(mem_arg(0, 0)));
            f.instruction(&Instruction::LocalSet(l_arg1));

            // sender = get_sender(); assert sender == code (Spring apply_context.cpp:1080)
            f.instruction(&Instruction::Call(fn_get_sender));
            f.instruction(&Instruction::LocalTee(l_sender));
            f.instruction(&Instruction::LocalGet(p_code));
            f.instruction(&Instruction::I64Eq);
            f.instruction(&Instruction::I32Const(msg_notify_sender));
            f.instruction(&Instruction::Call(fn_eosio_assert));

            emit_init_cursor(&mut f, l_cursor);
            f.instruction(&Instruction::LocalGet(p_recv));
            emit_push_i64(&mut f, l_cursor, l_tmp64);
            f.instruction(&Instruction::LocalGet(p_code));
            emit_push_i64(&mut f, l_cursor, l_tmp64);
            f.instruction(&Instruction::LocalGet(p_act));
            emit_push_i64(&mut f, l_cursor, l_tmp64);
            f.instruction(&Instruction::LocalGet(l_sender));
            emit_push_i64(&mut f, l_cursor, l_tmp64);
            f.instruction(&Instruction::LocalGet(l_arg1));
            emit_push_i64(&mut f, l_cursor, l_tmp64);

            // sha256 into HASH_OUT (notifications don't set action return value; persist row 100)
            f.instruction(&Instruction::I32Const(crate::builder::SCRATCH_OUT));
            f.instruction(&Instruction::LocalGet(l_cursor));
            f.instruction(&Instruction::I32Const(crate::builder::SCRATCH_OUT));
            f.instruction(&Instruction::I32Sub);
            f.instruction(&Instruction::I32Const(HASH_OUT));
            f.instruction(&Instruction::Call(fn_sha256));

            emit_upsert_result_row(
                &mut f,
                p_recv,
                l_itr,
                100,
                fn_db_find,
                fn_db_update,
                fn_db_store,
            );
        }
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::Return);
    }
    f.instruction(&Instruction::End);

    // Branch 2: direct/inline action `ping(caller: name, nonce: uint64)`
    f.instruction(&Instruction::LocalGet(p_act));
    f.instruction(&Instruction::I64Const(name_i64("ping")));
    f.instruction(&Instruction::I64Eq);
    f.instruction(&Instruction::If(BlockType::Empty));
    {
        f.instruction(&Instruction::Call(fn_action_data_size));
        f.instruction(&Instruction::I32Const(16));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::I32Const(msg_bad_len));
        f.instruction(&Instruction::Call(fn_eosio_assert));

        f.instruction(&Instruction::I32Const(ACTION_DATA_BUF));
        f.instruction(&Instruction::I32Const(16));
        f.instruction(&Instruction::Call(fn_read_action_data));
        f.instruction(&Instruction::Drop);

        f.instruction(&Instruction::I32Const(ACTION_DATA_BUF));
        f.instruction(&Instruction::I64Load(mem_arg(0, 0)));
        f.instruction(&Instruction::LocalSet(l_arg0)); // caller

        f.instruction(&Instruction::I32Const(ACTION_DATA_BUF + 8));
        f.instruction(&Instruction::I64Load(mem_arg(0, 0)));
        f.instruction(&Instruction::LocalSet(l_arg1)); // nonce

        // require_auth(caller)
        f.instruction(&Instruction::LocalGet(l_arg0));
        f.instruction(&Instruction::Call(fn_require_auth));

        // verify get_sender() == caller
        f.instruction(&Instruction::Call(fn_get_sender));
        f.instruction(&Instruction::LocalTee(l_sender));
        f.instruction(&Instruction::LocalGet(l_arg0));
        f.instruction(&Instruction::I64Eq);
        f.instruction(&Instruction::I32Const(msg_bad_sender));
        f.instruction(&Instruction::Call(fn_eosio_assert));

        emit_init_cursor(&mut f, l_cursor);
        f.instruction(&Instruction::LocalGet(p_recv));
        emit_push_i64(&mut f, l_cursor, l_tmp64);
        f.instruction(&Instruction::LocalGet(p_code));
        emit_push_i64(&mut f, l_cursor, l_tmp64);
        f.instruction(&Instruction::LocalGet(p_act));
        emit_push_i64(&mut f, l_cursor, l_tmp64);
        f.instruction(&Instruction::LocalGet(l_sender));
        emit_push_i64(&mut f, l_cursor, l_tmp64);
        f.instruction(&Instruction::LocalGet(l_arg0));
        emit_push_i64(&mut f, l_cursor, l_tmp64);
        f.instruction(&Instruction::LocalGet(l_arg1));
        emit_push_i64(&mut f, l_cursor, l_tmp64);

        emit_finalize_hash_return(&mut f, l_cursor, fn_sha256, fn_set_ret);
        emit_upsert_result_row(
            &mut f,
            p_recv,
            l_itr,
            101,
            fn_db_find,
            fn_db_update,
            fn_db_store,
        );

        // Serialize nested inline callback: caller::pong(nonce) with auth [{receiver, active}] (42 bytes)
        // [0..8]: account = caller
        f.instruction(&Instruction::I32Const(SCRATCH_WORK));
        f.instruction(&Instruction::LocalGet(l_arg0));
        f.instruction(&Instruction::I64Store(mem_arg(0, 0)));
        // [8..16]: name = "pong"
        f.instruction(&Instruction::I32Const(SCRATCH_WORK + 8));
        f.instruction(&Instruction::I64Const(name_i64("pong")));
        f.instruction(&Instruction::I64Store(mem_arg(0, 0)));
        // [16]: auth_len = 1
        f.instruction(&Instruction::I32Const(SCRATCH_WORK + 16));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Store8(mem_arg(0, 0)));
        // [17..25]: actor = receiver
        f.instruction(&Instruction::I32Const(SCRATCH_WORK + 17));
        f.instruction(&Instruction::LocalGet(p_recv));
        f.instruction(&Instruction::I64Store(mem_arg(0, 0)));
        // [25..33]: permission = "active"
        f.instruction(&Instruction::I32Const(SCRATCH_WORK + 25));
        f.instruction(&Instruction::I64Const(name_i64("active")));
        f.instruction(&Instruction::I64Store(mem_arg(0, 0)));
        // [33]: data_len = 8
        f.instruction(&Instruction::I32Const(SCRATCH_WORK + 33));
        f.instruction(&Instruction::I32Const(8));
        f.instruction(&Instruction::I32Store8(mem_arg(0, 0)));
        // [34..42]: nonce
        f.instruction(&Instruction::I32Const(SCRATCH_WORK + 34));
        f.instruction(&Instruction::LocalGet(l_arg1));
        f.instruction(&Instruction::I64Store(mem_arg(0, 0)));

        f.instruction(&Instruction::I32Const(SCRATCH_WORK));
        f.instruction(&Instruction::I32Const(42));
        f.instruction(&Instruction::Call(fn_send_inline));
    }
    f.instruction(&Instruction::End);

    f.instruction(&Instruction::End);

    let apply_idx = b.add_func(&[ValType::I64, ValType::I64, ValType::I64], &[], f);
    b.set_apply(apply_idx);
    b.finish()
}
