//! `wcore` (WebAssembly 1.0 MVP core opcodes, control flow, call_indirect, memory.grow,
//! memory builtins) and `float` (SoftFloat f32/f64, NaN canonicalization, i128 & f128 builtins).

use wasm_encoder::{BlockType, Function, Ieee32, Ieee64, Instruction, ValType};

use crate::builder::{
    AntelopeWasmBuilder, SCRATCH_AUX, SCRATCH_WORK, emit_finalize_hash_return, emit_init_cursor,
    emit_push_f32_bits, emit_push_f64_bits, emit_push_i32, emit_push_i64, emit_push_mem,
    emit_upsert_result_row, mem_arg,
};

/// Adds the helper table functions (`t0`, `t1`, `t2`, `wrong_sig`), recursive `fib`, and `wcore` action.
/// Returns `(wcore_fn_idx, table_fn_indices, indirect_i32_type_idx, wrong_sig_type_idx)`.
pub fn build_wcore_module_parts(
    b: &mut AntelopeWasmBuilder,
    g_counter: u32,
) -> (u32, Vec<u32>, u32, u32) {
    let fn_memcpy = b.env_fn("memcpy");
    let fn_memmove = b.env_fn("memmove");
    let fn_memset = b.env_fn("memset");
    let fn_memcmp = b.env_fn("memcmp");
    let fn_sha256 = b.env_fn("sha256");
    let fn_set_ret = b.env_fn("set_action_return_value");
    let fn_db_find = b.env_fn("db_find_i64");
    let fn_db_update = b.env_fn("db_update_i64");
    let fn_db_store = b.env_fn("db_store_i64");

    // Table entry 0: (i32) -> i32: x * 3 + 7
    let ty_i32_i32 = b.intern_type(&[ValType::I32], &[ValType::I32]);
    let mut f0 = Function::new([]);
    f0.instruction(&Instruction::LocalGet(0));
    f0.instruction(&Instruction::I32Const(3));
    f0.instruction(&Instruction::I32Mul);
    f0.instruction(&Instruction::I32Const(7));
    f0.instruction(&Instruction::I32Add);
    f0.instruction(&Instruction::End);
    let idx_t0 = b.add_func(&[ValType::I32], &[ValType::I32], f0);

    // Table entry 1: (i32) -> i32: x ^ 0x5A5A_1234
    let mut f1 = Function::new([]);
    f1.instruction(&Instruction::LocalGet(0));
    f1.instruction(&Instruction::I32Const(0x5A5A_1234));
    f1.instruction(&Instruction::I32Xor);
    f1.instruction(&Instruction::End);
    let idx_t1 = b.add_func(&[ValType::I32], &[ValType::I32], f1);

    // Table entry 2: (i32) -> i32: rotl(x, 5)
    let mut f2 = Function::new([]);
    f2.instruction(&Instruction::LocalGet(0));
    f2.instruction(&Instruction::I32Const(5));
    f2.instruction(&Instruction::I32Rotl);
    f2.instruction(&Instruction::End);
    let idx_t2 = b.add_func(&[ValType::I32], &[ValType::I32], f2);

    // Table entry 3: (i64) -> i64 (different signature for negative call_indirect trap test)
    let ty_i64_i64 = b.intern_type(&[ValType::I64], &[ValType::I64]);
    let mut f3 = Function::new([]);
    f3.instruction(&Instruction::LocalGet(0));
    f3.instruction(&Instruction::I64Const(1));
    f3.instruction(&Instruction::I64Add);
    f3.instruction(&Instruction::End);
    let idx_t3 = b.add_func(&[ValType::I64], &[ValType::I64], f3);

    // Recursive fib(n: i32) -> i32 (tests call stack frames + branching)
    let (idx_fib, fib_slot) = b.reserve_func(&[ValType::I32], &[ValType::I32]);
    let mut ffib = Function::new([]);
    ffib.instruction(&Instruction::LocalGet(0));
    ffib.instruction(&Instruction::I32Const(2));
    ffib.instruction(&Instruction::I32LtS);
    ffib.instruction(&Instruction::If(BlockType::Result(ValType::I32)));
    ffib.instruction(&Instruction::LocalGet(0));
    ffib.instruction(&Instruction::Else);
    ffib.instruction(&Instruction::LocalGet(0));
    ffib.instruction(&Instruction::I32Const(1));
    ffib.instruction(&Instruction::I32Sub);
    ffib.instruction(&Instruction::Call(idx_fib));
    ffib.instruction(&Instruction::LocalGet(0));
    ffib.instruction(&Instruction::I32Const(2));
    ffib.instruction(&Instruction::I32Sub);
    ffib.instruction(&Instruction::Call(idx_fib));
    ffib.instruction(&Instruction::I32Add);
    ffib.instruction(&Instruction::End);
    ffib.instruction(&Instruction::End);
    b.set_func_body(fib_slot, ffib);

    // br_table switch helper: (sel: i32) -> i32
    let mut fsw = Function::new([]);
    fsw.instruction(&Instruction::Block(BlockType::Empty)); // outer default -> 999
    fsw.instruction(&Instruction::Block(BlockType::Empty)); // case 2 -> 202
    fsw.instruction(&Instruction::Block(BlockType::Empty)); // case 1 -> 101
    fsw.instruction(&Instruction::Block(BlockType::Empty)); // case 0 -> 10
    fsw.instruction(&Instruction::LocalGet(0));
    fsw.instruction(&Instruction::BrTable(
        std::borrow::Cow::Borrowed(&[0, 1, 2]),
        3,
    ));
    fsw.instruction(&Instruction::End);
    fsw.instruction(&Instruction::I32Const(10));
    fsw.instruction(&Instruction::Return);
    fsw.instruction(&Instruction::End);
    fsw.instruction(&Instruction::I32Const(101));
    fsw.instruction(&Instruction::Return);
    fsw.instruction(&Instruction::End);
    fsw.instruction(&Instruction::I32Const(202));
    fsw.instruction(&Instruction::Return);
    fsw.instruction(&Instruction::End);
    fsw.instruction(&Instruction::I32Const(999));
    fsw.instruction(&Instruction::End);
    let idx_switch = b.add_func(&[ValType::I32], &[ValType::I32], fsw);

    // wcore(self_acct: i64 [0])
    // locals: 1=cursor(i32), 2=tmp32(i32), 3=tmp64(i64), 4=loop_i(i32), 5=itr(i32)
    let mut f = Function::new([(2, ValType::I32), (1, ValType::I64), (2, ValType::I32)]);
    let p_self = 0;
    let l_cur = 1;
    let l_t32 = 2;
    let l_t64 = 3;
    let l_i = 4;
    let l_itr = 5;

    emit_init_cursor(&mut f, l_cur);

    // 1. i32 arithmetic, bitops, shifts, rotates, clz/ctz/popcnt
    let push32 = |f: &mut Function| emit_push_i32(f, l_cur, l_t32);
    let push64 = |f: &mut Function| emit_push_i64(f, l_cur, l_t64);

    // (-123456789) / 37 (signed) and rem_s
    f.instruction(&Instruction::I32Const(-123_456_789));
    f.instruction(&Instruction::I32Const(37));
    f.instruction(&Instruction::I32DivS);
    push32(&mut f);

    f.instruction(&Instruction::I32Const(-123_456_789));
    f.instruction(&Instruction::I32Const(37));
    f.instruction(&Instruction::I32RemS);
    push32(&mut f);

    // unsigned div/rem on high-bit value
    f.instruction(&Instruction::I32Const(0xDEAD_BEEF_u32 as i32));
    f.instruction(&Instruction::I32Const(97));
    f.instruction(&Instruction::I32DivU);
    push32(&mut f);

    f.instruction(&Instruction::I32Const(0xDEAD_BEEF_u32 as i32));
    f.instruction(&Instruction::I32Const(97));
    f.instruction(&Instruction::I32RemU);
    push32(&mut f);

    // shifts (including shift count >= 32 modulo semantics!) & rotates & bitcounts
    f.instruction(&Instruction::I32Const(-1024));
    f.instruction(&Instruction::I32Const(35)); // effective shift 3
    f.instruction(&Instruction::I32ShrS);
    push32(&mut f);

    f.instruction(&Instruction::I32Const(0x8001_00F0_u32 as i32));
    f.instruction(&Instruction::I32Const(7));
    f.instruction(&Instruction::I32Rotr);
    push32(&mut f);

    f.instruction(&Instruction::I32Const(0x0010_8000));
    f.instruction(&Instruction::I32Clz);
    push32(&mut f);

    f.instruction(&Instruction::I32Const(0x0010_8000));
    f.instruction(&Instruction::I32Ctz);
    push32(&mut f);

    f.instruction(&Instruction::I32Const(0x5A5A_F0F3));
    f.instruction(&Instruction::I32Popcnt);
    push32(&mut f);

    // 2. i64 ops + conversions (extend_i32_s/u, wrap_i64)
    f.instruction(&Instruction::I64Const(-9_000_000_000_000_000_013));
    f.instruction(&Instruction::I64Const(1_000_000_007));
    f.instruction(&Instruction::I64DivS);
    push64(&mut f);

    f.instruction(&Instruction::I64Const(-9_000_000_000_000_000_013));
    f.instruction(&Instruction::I64Const(1_000_000_007));
    f.instruction(&Instruction::I64RemS);
    push64(&mut f);

    f.instruction(&Instruction::I64Const(0xFEDC_BA98_7654_3210_u64 as i64));
    f.instruction(&Instruction::I64Const(19));
    f.instruction(&Instruction::I64Rotl);
    push64(&mut f);

    f.instruction(&Instruction::I64Const(0xFEDC_BA98_7654_3210_u64 as i64));
    f.instruction(&Instruction::I64Popcnt);
    push64(&mut f);

    f.instruction(&Instruction::I32Const(-42));
    f.instruction(&Instruction::I64ExtendI32S);
    push64(&mut f);

    f.instruction(&Instruction::I32Const(-42));
    f.instruction(&Instruction::I64ExtendI32U);
    push64(&mut f);

    // 3. select + mutable global mutation
    f.instruction(&Instruction::I32Const(111));
    f.instruction(&Instruction::I32Const(222));
    f.instruction(&Instruction::I32Const(1));
    f.instruction(&Instruction::Select);
    push32(&mut f);

    f.instruction(&Instruction::GlobalGet(g_counter));
    f.instruction(&Instruction::I32Const(17));
    f.instruction(&Instruction::I32Add);
    f.instruction(&Instruction::GlobalSet(g_counter));
    f.instruction(&Instruction::GlobalGet(g_counter));
    push32(&mut f);

    // 4. br_table cases (0, 1, 2, 99, -1)
    for sel in [0, 1, 2, 99, -1] {
        f.instruction(&Instruction::I32Const(sel));
        f.instruction(&Instruction::Call(idx_switch));
        push32(&mut f);
    }

    // 5. call_indirect across table indices 0, 1, 2
    for tidx in 0..3i32 {
        f.instruction(&Instruction::I32Const(0x1357_2468));
        f.instruction(&Instruction::I32Const(tidx));
        f.instruction(&Instruction::CallIndirect {
            type_index: ty_i32_i32,
            table_index: 0,
        });
        push32(&mut f);
    }

    // 6. Recursion: fib(16) == 987
    f.instruction(&Instruction::I32Const(16));
    f.instruction(&Instruction::Call(idx_fib));
    push32(&mut f);

    // 7. Loop accumulator (sum i^2 for i in 0..50)
    f.instruction(&Instruction::I32Const(0));
    f.instruction(&Instruction::LocalSet(l_i));
    f.instruction(&Instruction::I64Const(0));
    f.instruction(&Instruction::LocalSet(l_t64));
    f.instruction(&Instruction::Loop(BlockType::Empty));
    {
        f.instruction(&Instruction::LocalGet(l_i));
        f.instruction(&Instruction::I64ExtendI32U);
        f.instruction(&Instruction::LocalGet(l_i));
        f.instruction(&Instruction::I64ExtendI32U);
        f.instruction(&Instruction::I64Mul);
        f.instruction(&Instruction::LocalGet(l_t64));
        f.instruction(&Instruction::I64Add);
        f.instruction(&Instruction::LocalSet(l_t64));

        f.instruction(&Instruction::LocalGet(l_i));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalTee(l_i));
        f.instruction(&Instruction::I32Const(50));
        f.instruction(&Instruction::I32LtU);
        f.instruction(&Instruction::BrIf(0));
    }
    f.instruction(&Instruction::End);
    f.instruction(&Instruction::LocalGet(l_t64));
    push64(&mut f);

    // 8. Unaligned loads/stores (byte/half/word/qword at odd offset SCRATCH_WORK + 3)
    f.instruction(&Instruction::I32Const(SCRATCH_WORK + 3));
    f.instruction(&Instruction::I64Const(0x0102_0304_8586_8788_u64 as i64));
    f.instruction(&Instruction::I64Store(mem_arg(0, 0)));

    f.instruction(&Instruction::I32Const(SCRATCH_WORK + 3));
    f.instruction(&Instruction::I32Load8S(mem_arg(0, 0)));
    push32(&mut f);
    f.instruction(&Instruction::I32Const(SCRATCH_WORK + 3));
    f.instruction(&Instruction::I32Load8U(mem_arg(0, 0)));
    push32(&mut f);
    f.instruction(&Instruction::I32Const(SCRATCH_WORK + 3));
    f.instruction(&Instruction::I32Load16S(mem_arg(0, 0)));
    push32(&mut f);
    f.instruction(&Instruction::I32Const(SCRATCH_WORK + 3));
    f.instruction(&Instruction::I32Load16U(mem_arg(0, 0)));
    push32(&mut f);
    f.instruction(&Instruction::I32Const(SCRATCH_WORK + 3));
    f.instruction(&Instruction::I64Load32S(mem_arg(0, 0)));
    push64(&mut f);
    f.instruction(&Instruction::I32Const(SCRATCH_WORK + 3));
    f.instruction(&Instruction::I64Load32U(mem_arg(0, 0)));
    push64(&mut f);

    // 9. memory.size & memory.grow(1) + write/read in newly grown page (0x10000)
    f.instruction(&Instruction::MemorySize(0));
    push32(&mut f);
    f.instruction(&Instruction::I32Const(1));
    f.instruction(&Instruction::MemoryGrow(0)); // returns previous page count (1)
    push32(&mut f);
    f.instruction(&Instruction::MemorySize(0)); // now 2
    push32(&mut f);
    // Write magic i64 into page 1 offset 0x10010 and read it back
    f.instruction(&Instruction::I32Const(0x10010));
    f.instruction(&Instruction::I64Const(0xCAFE_BABE_1234_5678_u64 as i64));
    f.instruction(&Instruction::I64Store(mem_arg(0, 0)));
    f.instruction(&Instruction::I32Const(0x10010));
    f.instruction(&Instruction::I64Load(mem_arg(0, 0)));
    push64(&mut f);
    // Exceeding memory max (16 pages): memory.grow(32) MUST return -1 cleanly without trapping!
    f.instruction(&Instruction::I32Const(32));
    f.instruction(&Instruction::MemoryGrow(0));
    push32(&mut f);

    // 10. Host memory intrinsics: memset, memcpy, overlapping memmove, memcmp
    f.instruction(&Instruction::I32Const(SCRATCH_AUX));
    f.instruction(&Instruction::I32Const(0xAB));
    f.instruction(&Instruction::I32Const(32));
    f.instruction(&Instruction::Call(fn_memset));
    f.instruction(&Instruction::Drop);

    f.instruction(&Instruction::I32Const(SCRATCH_AUX + 4));
    f.instruction(&Instruction::I64Const(0x1122_3344_5566_7788));
    f.instruction(&Instruction::I64Store(mem_arg(0, 0)));

    // Overlapping forward memmove (dst = src + 4, len = 12)
    f.instruction(&Instruction::I32Const(SCRATCH_AUX + 8));
    f.instruction(&Instruction::I32Const(SCRATCH_AUX + 4));
    f.instruction(&Instruction::I32Const(12));
    f.instruction(&Instruction::Call(fn_memmove));
    f.instruction(&Instruction::Drop);

    // memcmp equal vs unequal
    f.instruction(&Instruction::I32Const(SCRATCH_AUX + 8));
    f.instruction(&Instruction::I32Const(SCRATCH_AUX + 4));
    f.instruction(&Instruction::I32Const(4));
    f.instruction(&Instruction::Call(fn_memcmp));
    push32(&mut f);

    emit_push_mem(&mut f, l_cur, SCRATCH_AUX, 32, fn_memcpy);

    emit_finalize_hash_return(&mut f, l_cur, fn_sha256, fn_set_ret);
    emit_upsert_result_row(
        &mut f,
        p_self,
        l_itr,
        1,
        fn_db_find,
        fn_db_update,
        fn_db_store,
    );
    f.instruction(&Instruction::End);

    let idx_wcore = b.add_func(&[ValType::I64], &[], f);
    (
        idx_wcore,
        vec![idx_t0, idx_t1, idx_t2, idx_t3],
        ty_i32_i32,
        ty_i64_i64,
    )
}

/// Adds the `float` action: exercises SoftFloat `f32`/`f64`, NaN canonicalization, subnormals,
/// `-0.0` semantics, all 9 `i128` builtins, and 26 `f128` quad-precision builtins.
pub fn build_float_action(b: &mut AntelopeWasmBuilder) -> u32 {
    let fn_memcpy = b.env_fn("memcpy");
    let fn_sha256 = b.env_fn("sha256");
    let fn_set_ret = b.env_fn("set_action_return_value");
    let fn_db_find = b.env_fn("db_find_i64");
    let fn_db_update = b.env_fn("db_update_i64");
    let fn_db_store = b.env_fn("db_store_i64");

    // Compiler builtins
    let fn_ashlti3 = b.env_fn("__ashlti3");
    let fn_lshlti3 = b.env_fn("__lshlti3");
    let fn_ashrti3 = b.env_fn("__ashrti3");
    let fn_lshrti3 = b.env_fn("__lshrti3");
    let fn_multi3 = b.env_fn("__multi3");
    let fn_divti3 = b.env_fn("__divti3");
    let fn_udivti3 = b.env_fn("__udivti3");
    let fn_modti3 = b.env_fn("__modti3");
    let fn_umodti3 = b.env_fn("__umodti3");

    let fn_addtf3 = b.env_fn("__addtf3");
    let fn_subtf3 = b.env_fn("__subtf3");
    let fn_multf3 = b.env_fn("__multf3");
    let fn_divtf3 = b.env_fn("__divtf3");
    let fn_negtf2 = b.env_fn("__negtf2");
    let fn_extendsftf2 = b.env_fn("__extendsftf2");
    let fn_extenddftf2 = b.env_fn("__extenddftf2");
    let fn_trunctfdf2 = b.env_fn("__trunctfdf2");
    let fn_trunctfsf2 = b.env_fn("__trunctfsf2");
    let fn_fixtfsi = b.env_fn("__fixtfsi");
    let fn_fixtfdi = b.env_fn("__fixtfdi");
    let fn_fixtfti = b.env_fn("__fixtfti");
    let fn_fixunstfsi = b.env_fn("__fixunstfsi");
    let fn_fixunstfdi = b.env_fn("__fixunstfdi");
    let fn_fixunstfti = b.env_fn("__fixunstfti");
    let fn_fixsfti = b.env_fn("__fixsfti");
    let fn_fixdfti = b.env_fn("__fixdfti");
    let fn_fixunssfti = b.env_fn("__fixunssfti");
    let fn_fixunsdfti = b.env_fn("__fixunsdfti");
    let fn_floatsidf = b.env_fn("__floatsidf");
    let fn_floatsitf = b.env_fn("__floatsitf");
    let fn_floatditf = b.env_fn("__floatditf");
    let fn_floatunsitf = b.env_fn("__floatunsitf");
    let fn_floatunditf = b.env_fn("__floatunditf");
    let fn_floattidf = b.env_fn("__floattidf");
    let fn_floatuntidf = b.env_fn("__floatuntidf");
    let fn_cmptf2 = b.env_fn("__cmptf2");
    let fn_eqtf2 = b.env_fn("__eqtf2");
    let fn_netf2 = b.env_fn("__netf2");
    let fn_getf2 = b.env_fn("__getf2");
    let fn_gttf2 = b.env_fn("__gttf2");
    let fn_letf2 = b.env_fn("__letf2");
    let fn_lttf2 = b.env_fn("__lttf2");
    let fn_unordtf2 = b.env_fn("__unordtf2");

    // float(self_acct: i64 [0])
    // locals: 1=cursor(i32), 2=t32(i32), 3=t64(i64), 4=itr(i32)
    let mut f = Function::new([(2, ValType::I32), (1, ValType::I64), (1, ValType::I32)]);
    let p_self = 0;
    let l_cur = 1;
    let l_t32 = 2;
    let l_t64 = 3;
    let l_itr = 4;

    emit_init_cursor(&mut f, l_cur);

    // ---- Part A: f32 SoftFloat + subnormals + -0.0 + NaN canonicalization ----
    let f32_a = Ieee32::new(1.5f32.to_bits());
    let f32_b = Ieee32::new(0.1f32.to_bits());
    let f32_sub = Ieee32::new(0x0000_0003); // tiny subnormal
    let f32_neg0 = Ieee32::new(0x8000_0000); // -0.0
    let f32_pos0 = Ieee32::new(0x0000_0000); // +0.0
    let f32_snan = Ieee32::new(0x7F81_2345); // signaling NaN with payload
    let f32_qnan = Ieee32::new(0xFFC5_4321); // negative quiet NaN with payload

    for (a, b_val, op) in [
        (f32_a, f32_b, Instruction::F32Add),
        (f32_a, f32_b, Instruction::F32Sub),
        (f32_a, f32_b, Instruction::F32Mul),
        (f32_a, f32_b, Instruction::F32Div),
        (f32_sub, f32_sub, Instruction::F32Add),
        (f32_neg0, f32_pos0, Instruction::F32Min),
        (f32_neg0, f32_pos0, Instruction::F32Max),
        (f32_a, f32_neg0, Instruction::F32Copysign),
        (f32_snan, f32_a, Instruction::F32Add), // tests canonical NaN output!
        (f32_qnan, f32_b, Instruction::F32Mul),
        (f32_snan, f32_a, Instruction::F32Min),
        (f32_qnan, f32_a, Instruction::F32Max),
    ] {
        f.instruction(&Instruction::F32Const(a));
        f.instruction(&Instruction::F32Const(b_val));
        f.instruction(&op);
        emit_push_f32_bits(&mut f, l_cur, l_t32);
    }

    for (a, op) in [
        (Ieee32::new(2.0f32.to_bits()), Instruction::F32Sqrt),
        (Ieee32::new((-2.0f32).to_bits()), Instruction::F32Sqrt), // NaN from negative sqrt
        (Ieee32::new((-3.5f32).to_bits()), Instruction::F32Abs),
        (Ieee32::new(3.5f32.to_bits()), Instruction::F32Neg),
        (Ieee32::new(2.5f32.to_bits()), Instruction::F32Nearest), // tie-to-even -> 2.0
        (Ieee32::new(3.5f32.to_bits()), Instruction::F32Nearest), // tie-to-even -> 4.0
        (Ieee32::new((-2.3f32).to_bits()), Instruction::F32Ceil),
        (Ieee32::new((-2.3f32).to_bits()), Instruction::F32Floor),
        (Ieee32::new((-2.7f32).to_bits()), Instruction::F32Trunc),
    ] {
        f.instruction(&Instruction::F32Const(a));
        f.instruction(&op);
        emit_push_f32_bits(&mut f, l_cur, l_t32);
    }

    // ---- Part B: f64 SoftFloat + subnormals + -0.0 + NaN canonicalization + conversions ----
    let f64_a = Ieee64::new(core::f64::consts::PI.to_bits());
    let f64_b = Ieee64::new(0.3f64.to_bits());
    let f64_sub = Ieee64::new(0x0000_0000_0000_0005);
    let f64_neg0 = Ieee64::new(0x8000_0000_0000_0000);
    let f64_pos0 = Ieee64::new(0x0000_0000_0000_0000);
    let f64_snan = Ieee64::new(0x7FF0_0000_1234_5678);
    let f64_qnan = Ieee64::new(0xFFF8_ABCD_EF01_2345);

    for (a, b_val, op) in [
        (f64_a, f64_b, Instruction::F64Add),
        (f64_a, f64_b, Instruction::F64Sub),
        (f64_a, f64_b, Instruction::F64Mul),
        (f64_a, f64_b, Instruction::F64Div),
        (f64_sub, f64_sub, Instruction::F64Add),
        (f64_neg0, f64_pos0, Instruction::F64Min),
        (f64_neg0, f64_pos0, Instruction::F64Max),
        (f64_a, f64_neg0, Instruction::F64Copysign),
        (f64_snan, f64_a, Instruction::F64Add),
        (f64_qnan, f64_b, Instruction::F64Div),
        (f64_snan, f64_a, Instruction::F64Min),
        (f64_qnan, f64_a, Instruction::F64Max),
    ] {
        f.instruction(&Instruction::F64Const(a));
        f.instruction(&Instruction::F64Const(b_val));
        f.instruction(&op);
        emit_push_f64_bits(&mut f, l_cur, l_t64);
    }

    for (a, op) in [
        (Ieee64::new(2.0f64.to_bits()), Instruction::F64Sqrt),
        (Ieee64::new((-1.0f64).to_bits()), Instruction::F64Sqrt),
        (Ieee64::new(4.5f64.to_bits()), Instruction::F64Nearest),
        (Ieee64::new(5.5f64.to_bits()), Instruction::F64Nearest),
        (Ieee64::new((-4.2f64).to_bits()), Instruction::F64Ceil),
        (Ieee64::new((-4.2f64).to_bits()), Instruction::F64Floor),
        (Ieee64::new((-4.9f64).to_bits()), Instruction::F64Trunc),
    ] {
        f.instruction(&Instruction::F64Const(a));
        f.instruction(&op);
        emit_push_f64_bits(&mut f, l_cur, l_t64);
    }

    // promote / demote (including NaN payload canonicalization)
    f.instruction(&Instruction::F32Const(f32_snan));
    f.instruction(&Instruction::F64PromoteF32);
    emit_push_f64_bits(&mut f, l_cur, l_t64);

    f.instruction(&Instruction::F64Const(f64_snan));
    f.instruction(&Instruction::F32DemoteF64);
    emit_push_f32_bits(&mut f, l_cur, l_t32);

    // float comparisons with -0.0, +0.0, NaN
    for (a, b_val, op) in [
        (f64_neg0, f64_pos0, Instruction::F64Eq),
        (f64_neg0, f64_pos0, Instruction::F64Lt),
        (f64_snan, f64_snan, Instruction::F64Eq),
        (f64_snan, f64_snan, Instruction::F64Ne),
        (f64_a, f64_b, Instruction::F64Gt),
        (f64_b, f64_a, Instruction::F64Le),
    ] {
        f.instruction(&Instruction::F64Const(a));
        f.instruction(&Instruction::F64Const(b_val));
        f.instruction(&op);
        emit_push_i32(&mut f, l_cur, l_t32);
    }

    // int <-> float conversions at large boundary values
    f.instruction(&Instruction::I64Const(i64::MAX - 7));
    f.instruction(&Instruction::F64ConvertI64S);
    emit_push_f64_bits(&mut f, l_cur, l_t64);

    f.instruction(&Instruction::I64Const(-1)); // u64::MAX
    f.instruction(&Instruction::F32ConvertI64U);
    emit_push_f32_bits(&mut f, l_cur, l_t32);

    f.instruction(&Instruction::F64Const(Ieee64::new(
        (-2147483648.0f64).to_bits(),
    )));
    f.instruction(&Instruction::I32TruncF64S);
    emit_push_i32(&mut f, l_cur, l_t32);

    f.instruction(&Instruction::F64Const(Ieee64::new(
        (4294967295.0f64).to_bits(),
    )));
    f.instruction(&Instruction::I32TruncF64U);
    emit_push_i32(&mut f, l_cur, l_t32);

    // ---- Part C: All 9 i128 compiler builtins ----
    // Helper closure: call 16-byte out-ptr builtin into SCRATCH_WORK then append 16 bytes
    let append16 = |f: &mut Function| emit_push_mem(f, l_cur, SCRATCH_WORK, 16, fn_memcpy);

    // __ashlti3 / __lshlti3 / __ashrti3 (negative + shift >= 128!) / __lshrti3
    for (shift_fn, lo, hi, sh) in [
        (
            fn_ashlti3,
            0x1234_5678_9ABC_DEF0_u64 as i64,
            0x00FF_u64 as i64,
            17,
        ),
        (
            fn_lshlti3,
            0x1234_5678_9ABC_DEF0_u64 as i64,
            0x00FF_u64 as i64,
            129,
        ),
        (
            fn_ashrti3,
            0x0000_0000_0000_0000,
            0x8000_0000_0000_0001_u64 as i64,
            33,
        ),
        (
            fn_ashrti3,
            0x0000_0000_0000_0000,
            0x8000_0000_0000_0000_u64 as i64,
            130,
        ),
        (
            fn_lshrti3,
            0xFFFF_0000_1111_2222_u64 as i64,
            0x8000_0000_0000_0001_u64 as i64,
            33,
        ),
    ] {
        f.instruction(&Instruction::I32Const(SCRATCH_WORK));
        f.instruction(&Instruction::I64Const(lo));
        f.instruction(&Instruction::I64Const(hi));
        f.instruction(&Instruction::I32Const(sh));
        f.instruction(&Instruction::Call(shift_fn));
        append16(&mut f);
    }

    // __multi3, __divti3 (including i128::MIN / -1), __udivti3, __modti3 (i128::MIN % -1), __umodti3
    for (bin_fn, alo, ahi, blo, bhi) in [
        (
            fn_multi3,
            0xFEDC_BA98_7654_3210_u64 as i64,
            3,
            0x0123_4567_89AB_CDEF,
            5,
        ),
        (fn_divti3, 0x0000_0000_0000_0000, -100, 17, 0),
        (fn_divti3, 0, i64::MIN, -1, -1), // i128::MIN / -1 edge case!
        (
            fn_udivti3,
            0x1234_5678_u64 as i64,
            0xFFFF_0000_u64 as i64,
            0x0001_0003,
            0,
        ),
        (fn_modti3, 0, i64::MIN, -1, -1), // i128::MIN % -1 == 0!
        (fn_modti3, -1000, -1, 37, 0),
        (
            fn_umodti3,
            0x1234_5678_u64 as i64,
            0xFFFF_0000_u64 as i64,
            0x0001_0003,
            0,
        ),
    ] {
        f.instruction(&Instruction::I32Const(SCRATCH_WORK));
        f.instruction(&Instruction::I64Const(alo));
        f.instruction(&Instruction::I64Const(ahi));
        f.instruction(&Instruction::I64Const(blo));
        f.instruction(&Instruction::I64Const(bhi));
        f.instruction(&Instruction::Call(bin_fn));
        append16(&mut f);
    }

    // ---- Part D: f128 quad-precision & i128-float compiler builtins (all 34!) ----
    // Produce two f128 values: A = 123456.75 (via __extenddftf2 -> SCRATCH_AUX+0),
    // B = -7.125 (via __extenddftf2 -> SCRATCH_AUX+16), and C = qNaN (SCRATCH_AUX+32).
    f.instruction(&Instruction::I32Const(SCRATCH_AUX));
    f.instruction(&Instruction::F64Const(Ieee64::new(123456.75f64.to_bits())));
    f.instruction(&Instruction::Call(fn_extenddftf2));
    emit_push_mem(&mut f, l_cur, SCRATCH_AUX, 16, fn_memcpy);

    f.instruction(&Instruction::I32Const(SCRATCH_AUX + 16));
    f.instruction(&Instruction::F64Const(Ieee64::new((-7.125f64).to_bits())));
    f.instruction(&Instruction::Call(fn_extenddftf2));
    emit_push_mem(&mut f, l_cur, SCRATCH_AUX + 16, 16, fn_memcpy);

    f.instruction(&Instruction::I32Const(SCRATCH_AUX + 32));
    f.instruction(&Instruction::F32Const(f32_snan));
    f.instruction(&Instruction::Call(fn_extendsftf2));
    emit_push_mem(&mut f, l_cur, SCRATCH_AUX + 32, 16, fn_memcpy);

    // Load A = (A_lo, A_hi), B = (B_lo, B_hi) for binary f128 ops
    let push_f128_bin = |f: &mut Function, op_fn: u32, off_a: i32, off_b: i32| {
        f.instruction(&Instruction::I32Const(SCRATCH_WORK));
        f.instruction(&Instruction::I32Const(off_a));
        f.instruction(&Instruction::I64Load(mem_arg(0, 0)));
        f.instruction(&Instruction::I32Const(off_a + 8));
        f.instruction(&Instruction::I64Load(mem_arg(0, 0)));
        f.instruction(&Instruction::I32Const(off_b));
        f.instruction(&Instruction::I64Load(mem_arg(0, 0)));
        f.instruction(&Instruction::I32Const(off_b + 8));
        f.instruction(&Instruction::I64Load(mem_arg(0, 0)));
        f.instruction(&Instruction::Call(op_fn));
        emit_push_mem(f, l_cur, SCRATCH_WORK, 16, fn_memcpy);
    };

    push_f128_bin(&mut f, fn_addtf3, SCRATCH_AUX, SCRATCH_AUX + 16);
    push_f128_bin(&mut f, fn_subtf3, SCRATCH_AUX, SCRATCH_AUX + 16);
    push_f128_bin(&mut f, fn_multf3, SCRATCH_AUX, SCRATCH_AUX + 16);
    push_f128_bin(&mut f, fn_divtf3, SCRATCH_AUX, SCRATCH_AUX + 16);
    // NaN propagation in __addtf3
    push_f128_bin(&mut f, fn_addtf3, SCRATCH_AUX, SCRATCH_AUX + 32);

    // __negtf2(A)
    f.instruction(&Instruction::I32Const(SCRATCH_WORK));
    f.instruction(&Instruction::I32Const(SCRATCH_AUX));
    f.instruction(&Instruction::I64Load(mem_arg(0, 0)));
    f.instruction(&Instruction::I32Const(SCRATCH_AUX + 8));
    f.instruction(&Instruction::I64Load(mem_arg(0, 0)));
    f.instruction(&Instruction::Call(fn_negtf2));
    append16(&mut f);

    // __trunctfdf2(A), __trunctfsf2(A), __fixtfsi(A), __fixtfdi(A), __fixunstfsi(A), __fixunstfdi(A)
    let load_a = |f: &mut Function| {
        f.instruction(&Instruction::I32Const(SCRATCH_AUX));
        f.instruction(&Instruction::I64Load(mem_arg(0, 0)));
        f.instruction(&Instruction::I32Const(SCRATCH_AUX + 8));
        f.instruction(&Instruction::I64Load(mem_arg(0, 0)));
    };
    load_a(&mut f);
    f.instruction(&Instruction::Call(fn_trunctfdf2));
    emit_push_f64_bits(&mut f, l_cur, l_t64);

    load_a(&mut f);
    f.instruction(&Instruction::Call(fn_trunctfsf2));
    emit_push_f32_bits(&mut f, l_cur, l_t32);

    load_a(&mut f);
    f.instruction(&Instruction::Call(fn_fixtfsi));
    emit_push_i32(&mut f, l_cur, l_t32);

    load_a(&mut f);
    f.instruction(&Instruction::Call(fn_fixtfdi));
    emit_push_i64(&mut f, l_cur, l_t64);

    load_a(&mut f);
    f.instruction(&Instruction::Call(fn_fixunstfsi));
    emit_push_i32(&mut f, l_cur, l_t32);

    load_a(&mut f);
    f.instruction(&Instruction::Call(fn_fixunstfdi));
    emit_push_i64(&mut f, l_cur, l_t64);

    // __fixtfti, __fixunstfti, __fixsfti, __fixdfti, __fixunssfti, __fixunsdfti
    f.instruction(&Instruction::I32Const(SCRATCH_WORK));
    load_a(&mut f);
    f.instruction(&Instruction::Call(fn_fixtfti));
    append16(&mut f);

    f.instruction(&Instruction::I32Const(SCRATCH_WORK));
    load_a(&mut f);
    f.instruction(&Instruction::Call(fn_fixunstfti));
    append16(&mut f);

    f.instruction(&Instruction::I32Const(SCRATCH_WORK));
    f.instruction(&Instruction::F32Const(Ieee32::new((-9876.5f32).to_bits())));
    f.instruction(&Instruction::Call(fn_fixsfti));
    append16(&mut f);

    f.instruction(&Instruction::I32Const(SCRATCH_WORK));
    f.instruction(&Instruction::F64Const(Ieee64::new(
        (-1234567890.5f64).to_bits(),
    )));
    f.instruction(&Instruction::Call(fn_fixdfti));
    append16(&mut f);

    f.instruction(&Instruction::I32Const(SCRATCH_WORK));
    f.instruction(&Instruction::F32Const(Ieee32::new(9876.5f32.to_bits())));
    f.instruction(&Instruction::Call(fn_fixunssfti));
    append16(&mut f);

    f.instruction(&Instruction::I32Const(SCRATCH_WORK));
    f.instruction(&Instruction::F64Const(Ieee64::new(
        1234567890.5f64.to_bits(),
    )));
    f.instruction(&Instruction::Call(fn_fixunsdfti));
    append16(&mut f);

    // __floatsidf, __floatsitf, __floatditf, __floatunsitf, __floatunditf, __floattidf, __floatuntidf
    f.instruction(&Instruction::I32Const(-123456));
    f.instruction(&Instruction::Call(fn_floatsidf));
    emit_push_f64_bits(&mut f, l_cur, l_t64);

    f.instruction(&Instruction::I32Const(SCRATCH_WORK));
    f.instruction(&Instruction::I32Const(-99999));
    f.instruction(&Instruction::Call(fn_floatsitf));
    append16(&mut f);

    f.instruction(&Instruction::I32Const(SCRATCH_WORK));
    f.instruction(&Instruction::I64Const(-9_876_543_210));
    f.instruction(&Instruction::Call(fn_floatditf));
    append16(&mut f);

    f.instruction(&Instruction::I32Const(SCRATCH_WORK));
    f.instruction(&Instruction::I32Const(0xF000_0001_u32 as i32));
    f.instruction(&Instruction::Call(fn_floatunsitf));
    append16(&mut f);

    f.instruction(&Instruction::I32Const(SCRATCH_WORK));
    f.instruction(&Instruction::I64Const(0xF000_0000_0000_0001_u64 as i64));
    f.instruction(&Instruction::Call(fn_floatunditf));
    append16(&mut f);

    f.instruction(&Instruction::I64Const(-1));
    f.instruction(&Instruction::I64Const(-1)); // -1i128
    f.instruction(&Instruction::Call(fn_floattidf));
    emit_push_f64_bits(&mut f, l_cur, l_t64);

    f.instruction(&Instruction::I64Const(0x1234_5678));
    f.instruction(&Instruction::I64Const(0x0001));
    f.instruction(&Instruction::Call(fn_floatuntidf));
    emit_push_f64_bits(&mut f, l_cur, l_t64);

    // All 8 f128 comparisons on (A, B), (A, A), and (A, NaN)
    for cmp_fn in [
        fn_cmptf2,
        fn_eqtf2,
        fn_netf2,
        fn_getf2,
        fn_gttf2,
        fn_letf2,
        fn_lttf2,
        fn_unordtf2,
    ] {
        for (oa, ob) in [
            (SCRATCH_AUX, SCRATCH_AUX + 16),
            (SCRATCH_AUX, SCRATCH_AUX),
            (SCRATCH_AUX, SCRATCH_AUX + 32),
        ] {
            f.instruction(&Instruction::I32Const(oa));
            f.instruction(&Instruction::I64Load(mem_arg(0, 0)));
            f.instruction(&Instruction::I32Const(oa + 8));
            f.instruction(&Instruction::I64Load(mem_arg(0, 0)));
            f.instruction(&Instruction::I32Const(ob));
            f.instruction(&Instruction::I64Load(mem_arg(0, 0)));
            f.instruction(&Instruction::I32Const(ob + 8));
            f.instruction(&Instruction::I64Load(mem_arg(0, 0)));
            f.instruction(&Instruction::Call(cmp_fn));
            emit_push_i32(&mut f, l_cur, l_t32);
        }
    }

    emit_finalize_hash_return(&mut f, l_cur, fn_sha256, fn_set_ret);
    emit_upsert_result_row(
        &mut f,
        p_self,
        l_itr,
        2,
        fn_db_find,
        fn_db_update,
        fn_db_store,
    );
    f.instruction(&Instruction::End);

    b.add_func(&[ValType::I64], &[], f)
}
