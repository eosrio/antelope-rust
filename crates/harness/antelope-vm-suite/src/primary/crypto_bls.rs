//! `crypto1` (core hash + K1 key recovery + permission/account time),
//! `crypto2` (`CRYPTO_PRIMITIVES`: sha3/keccak, blake2_f, mod_exp, k1_recover, alt_bn128_*),
//! and `bls` (all 10 `BLS_PRIMITIVES2` BLS12-381 host intrinsics).

use antelope_crypto::PrivateKey;
use antelope_primitives::{Checksum256, FcEncode, WireSignature};
use sha2::{Digest as _, Sha256};
use wasm_encoder::{Function, Instruction, ValType};

use crate::builder::{
    AntelopeWasmBuilder, SCRATCH_AUX, SCRATCH_WORK, emit_finalize_hash_return, emit_init_cursor,
    emit_push_i32, emit_push_i64, emit_push_mem, emit_upsert_result_row,
};

/// Adds `crypto1`: `sha256`, `assert_sha256`, `sha1`, `assert_sha1`, `sha512`, `assert_sha512`,
/// `ripemd160`, `assert_ripemd160`, `recover_key`, `assert_recover_key`, and
/// `get_account_creation_time`.
pub fn build_crypto1_action(b: &mut AntelopeWasmBuilder) -> u32 {
    let fn_sha256 = b.env_fn("sha256");
    let fn_assert_sha256 = b.env_fn("assert_sha256");
    let fn_sha1 = b.env_fn("sha1");
    let fn_assert_sha1 = b.env_fn("assert_sha1");
    let fn_sha512 = b.env_fn("sha512");
    let fn_assert_sha512 = b.env_fn("assert_sha512");
    let fn_ripemd160 = b.env_fn("ripemd160");
    let fn_assert_ripemd160 = b.env_fn("assert_ripemd160");
    let fn_recover_key = b.env_fn("recover_key");
    let fn_assert_recover_key = b.env_fn("assert_recover_key");
    let fn_acct_created = b.env_fn("get_account_creation_time");
    let fn_memcpy = b.env_fn("memcpy");
    let fn_set_ret = b.env_fn("set_action_return_value");
    let fn_db_find = b.env_fn("db_find_i64");
    let fn_db_update = b.env_fn("db_update_i64");
    let fn_db_store = b.env_fn("db_store_i64");

    // Known NIST test vector input `"abc"`
    let (p_abc, len_abc) = b.add_data(b"abc");
    let exp_sha256 =
        hex::decode("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
            .expect("hex");
    let exp_sha1 = hex::decode("a9993e364706816aba3e25717850c26c9cd0d89d").expect("hex");
    let exp_sha512 = hex::decode(
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
         2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
    )
    .expect("hex");
    let exp_ripemd = hex::decode("8eb208f7e05d987a9b044a8e98c6b087f15a0bfc").expect("hex");
    let p_exp_sha256 = b.add_data(&exp_sha256).0;
    let p_exp_sha1 = b.add_data(&exp_sha1).0;
    let p_exp_sha512 = b.add_data(&exp_sha512).0;
    let p_exp_ripemd = b.add_data(&exp_ripemd).0;

    // Deterministic build-time K1 signature for recover_key / assert_recover_key
    let sk = PrivateKey::from_k1_bytes([0x42u8; 32]).expect("valid deterministic K1 test key");
    let dig: [u8; 32] = Sha256::digest(b"antelope-vm-suite-recover-key").into();
    let wire_sig = sk.sign_digest(&Checksum256(dig)).expect("sign K1 digest");
    let wire_pub = sk.public_key();
    let packed_sig = wire_sig.to_fc_bytes().expect("pack WireSignature");
    let packed_pub = wire_pub.to_fc_bytes().expect("pack WirePublicKey");
    let p_dig = b.add_data(&dig).0;
    let (p_sig, len_sig) = b.add_data(&packed_sig);
    let (p_pub, len_pub) = b.add_data(&packed_pub);

    // crypto1(self_acct: i64 [0])
    let mut f = Function::new([(2, ValType::I32), (1, ValType::I64), (1, ValType::I32)]);
    let p_self = 0;
    let l_cur = 1;
    let l_t32 = 2;
    let l_t64 = 3;
    let l_itr = 4;

    emit_init_cursor(&mut f, l_cur);

    // 1. sha256 + assert_sha256
    f.instruction(&Instruction::I32Const(p_abc));
    f.instruction(&Instruction::I32Const(len_abc));
    f.instruction(&Instruction::I32Const(SCRATCH_WORK));
    f.instruction(&Instruction::Call(fn_sha256));
    emit_push_mem(&mut f, l_cur, SCRATCH_WORK, 32, fn_memcpy);
    f.instruction(&Instruction::I32Const(p_abc));
    f.instruction(&Instruction::I32Const(len_abc));
    f.instruction(&Instruction::I32Const(p_exp_sha256));
    f.instruction(&Instruction::Call(fn_assert_sha256));

    // 2. sha1 + assert_sha1
    f.instruction(&Instruction::I32Const(p_abc));
    f.instruction(&Instruction::I32Const(len_abc));
    f.instruction(&Instruction::I32Const(SCRATCH_WORK));
    f.instruction(&Instruction::Call(fn_sha1));
    emit_push_mem(&mut f, l_cur, SCRATCH_WORK, 20, fn_memcpy);
    f.instruction(&Instruction::I32Const(p_abc));
    f.instruction(&Instruction::I32Const(len_abc));
    f.instruction(&Instruction::I32Const(p_exp_sha1));
    f.instruction(&Instruction::Call(fn_assert_sha1));

    // 3. sha512 + assert_sha512
    f.instruction(&Instruction::I32Const(p_abc));
    f.instruction(&Instruction::I32Const(len_abc));
    f.instruction(&Instruction::I32Const(SCRATCH_WORK));
    f.instruction(&Instruction::Call(fn_sha512));
    emit_push_mem(&mut f, l_cur, SCRATCH_WORK, 64, fn_memcpy);
    f.instruction(&Instruction::I32Const(p_abc));
    f.instruction(&Instruction::I32Const(len_abc));
    f.instruction(&Instruction::I32Const(p_exp_sha512));
    f.instruction(&Instruction::Call(fn_assert_sha512));

    // 4. ripemd160 + assert_ripemd160
    f.instruction(&Instruction::I32Const(p_abc));
    f.instruction(&Instruction::I32Const(len_abc));
    f.instruction(&Instruction::I32Const(SCRATCH_WORK));
    f.instruction(&Instruction::Call(fn_ripemd160));
    emit_push_mem(&mut f, l_cur, SCRATCH_WORK, 20, fn_memcpy);
    f.instruction(&Instruction::I32Const(p_abc));
    f.instruction(&Instruction::I32Const(len_abc));
    f.instruction(&Instruction::I32Const(p_exp_ripemd));
    f.instruction(&Instruction::Call(fn_assert_ripemd160));

    // 5. recover_key + assert_recover_key
    f.instruction(&Instruction::I32Const(p_dig));
    f.instruction(&Instruction::I32Const(p_sig));
    f.instruction(&Instruction::I32Const(len_sig));
    f.instruction(&Instruction::I32Const(SCRATCH_WORK));
    f.instruction(&Instruction::I32Const(64));
    f.instruction(&Instruction::Call(fn_recover_key));
    emit_push_i32(&mut f, l_cur, l_t32); // expected 34
    emit_push_mem(&mut f, l_cur, SCRATCH_WORK, 34, fn_memcpy);

    f.instruction(&Instruction::I32Const(p_dig));
    f.instruction(&Instruction::I32Const(p_sig));
    f.instruction(&Instruction::I32Const(len_sig));
    f.instruction(&Instruction::I32Const(p_pub));
    f.instruction(&Instruction::I32Const(len_pub));
    f.instruction(&Instruction::Call(fn_assert_recover_key));

    // 6. get_account_creation_time(self_acct)
    f.instruction(&Instruction::LocalGet(p_self));
    f.instruction(&Instruction::Call(fn_acct_created));
    emit_push_i64(&mut f, l_cur, l_t64);

    emit_finalize_hash_return(&mut f, l_cur, fn_sha256, fn_set_ret);
    emit_upsert_result_row(
        &mut f,
        p_self,
        l_itr,
        5,
        fn_db_find,
        fn_db_update,
        fn_db_store,
    );
    f.instruction(&Instruction::End);

    b.add_func(&[ValType::I64], &[], f)
}

/// Adds `crypto2`: exercises all 7 `CRYPTO_PRIMITIVES` intrinsics (`sha3` NIST + Keccak,
/// `blake2_f`, `mod_exp`, `k1_recover` valid + invalid, `alt_bn128_add`, `alt_bn128_mul`,
/// and `alt_bn128_pair` valid + invalid + empty).
pub fn build_crypto2_action(b: &mut AntelopeWasmBuilder) -> u32 {
    let fn_sha3 = b.env_fn("sha3");
    let fn_blake2_f = b.env_fn("blake2_f");
    let fn_mod_exp = b.env_fn("mod_exp");
    let fn_k1_recover = b.env_fn("k1_recover");
    let fn_bn_add = b.env_fn("alt_bn128_add");
    let fn_bn_mul = b.env_fn("alt_bn128_mul");
    let fn_bn_pair = b.env_fn("alt_bn128_pair");
    let fn_memcpy = b.env_fn("memcpy");
    let fn_sha256 = b.env_fn("sha256");
    let fn_set_ret = b.env_fn("set_action_return_value");
    let fn_db_find = b.env_fn("db_find_i64");
    let fn_db_update = b.env_fn("db_update_i64");
    let fn_db_store = b.env_fn("db_store_i64");

    // 1. sha3 / keccak input
    let (p_msg, len_msg) = b.add_data(b"antelope-rust-crypto-primitives-v1");

    // 2. blake2_f EIP-152 vector (12 rounds on "abc")
    let blake_h: [u64; 8] = [
        0x6a09e667f3bcc908 ^ 0x0101_0040,
        0xbb67ae8584caa73b,
        0x3c6ef372fe94f82b,
        0xa54ff53a5f1d36f1,
        0x510e527fade682d1,
        0x9b05688c2b3e6c1f,
        0x1f83d9abfb41bd6b,
        0x5be0cd19137e2179,
    ];
    let mut h_bytes = [0u8; 64];
    for (i, w) in blake_h.iter().enumerate() {
        h_bytes[i * 8..i * 8 + 8].copy_from_slice(&w.to_le_bytes());
    }
    let mut m_bytes = [0u8; 128];
    m_bytes[..3].copy_from_slice(b"abc");
    let p_bh = b.add_data(&h_bytes).0;
    let p_bm = b.add_data(&m_bytes).0;
    let p_bt0 = b.add_data(&3u64.to_le_bytes()).0;
    let p_bt1 = b.add_data(&0u64.to_le_bytes()).0;

    // 3. mod_exp: 3^(p-1) mod p == 1 (secp256k1 prime p) AND 0x12345678^65537 mod p
    let p_me_base1 = b.add_data(&[3u8]).0;
    let exp1 =
        hex::decode("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2e").unwrap();
    let mod1 =
        hex::decode("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f").unwrap();
    let p_me_exp1 = b.add_data(&exp1).0;
    let p_me_mod1 = b.add_data(&mod1).0;
    let p_me_base2 = b.add_data(&0x1234_5678u32.to_be_bytes()).0;
    let p_me_exp2 = b.add_data(&[0x01, 0x00, 0x01]).0;

    // 4. k1_recover: valid 65-byte raw compact K1 signature + invalid all-zero 65-byte sig
    let sk = PrivateKey::from_k1_bytes([0x42u8; 32]).expect("valid K1 key");
    let k1_dig: [u8; 32] = Sha256::digest(b"antelope-vm-suite-k1-recover").into();
    let WireSignature::K1(k1_sig_raw) = sk.sign_digest(&Checksum256(k1_dig)).expect("sign K1")
    else {
        unreachable!()
    };
    let p_k1_sig = b.add_data(&k1_sig_raw).0;
    let p_k1_dig = b.add_data(&k1_dig).0;
    let p_k1_bad = b.add_data(&[0u8; 65]).0;

    // 5. alt_bn128_add & alt_bn128_mul: G1 = (1, 2), scalar = 2 & scalar = 7
    let mut g1 = [0u8; 64];
    g1[31] = 1;
    g1[63] = 2;
    let mut sc2 = [0u8; 32];
    sc2[31] = 2;
    let mut sc7 = [0u8; 32];
    sc7[31] = 7;
    let p_bn_g1 = b.add_data(&g1).0;
    let p_bn_g1_b = b.add_data(&g1).0;
    let p_bn_sc2 = b.add_data(&sc2).0;
    let p_bn_sc7 = b.add_data(&sc7).0;

    // 6. alt_bn128_pair: Spring crypto_primitives_tests.cpp:300-320 (384 bytes -> 0; 192 bytes -> 1)
    let pair_bytes = hex::decode(concat!(
        "0f25929bcb43d5a57391564615c9e70a992b10eafa4db109709649cf48c50dd2",
        "16da2f5cb6be7a0aa72c440c53c9bbdfec6c36c7d515536431b3a865468acbba",
        "2e89718ad33c8bed92e210e81d1853435399a271913a6520736a4729cf0d51eb",
        "01a9e2ffa2e92599b68e44de5bcf354fa2642bd4f26b259daa6f7ce3ed57aeb3",
        "14a9a87b789a58af499b314e13c3d65bede56c07ea2d418d6874857b70763713",
        "178fb49a2d6cd347dc58973ff49613a20757d0fcc22079f9abd10c3baee24590",
        "1b9e027bd5cfc2cb5db82d4dc9677ac795ec500ecd47deee3b5da006d6d049b8",
        "11d7511c78158de484232fc68daf8a45cf217d1c2fae693ff5871e8752d73b21",
        "198e9393920d483a7260bfb731fb5d25f1aa493335a9e71297e485b7aef312c2",
        "1800deef121f1e76426a00665e5c4479674322d4f75edadd46debd5cd992f6ed",
        "090689d0585ff075ec9e99ad690c3395bc4b313370b38ef355acdadcd122975b",
        "12c85ea5db8c6deb4aab71808dcb408fe3d1e7690c43d37b4ce6cc0166fa7daa",
    ))
    .unwrap();
    let (p_bn_pairs, len_bn_pairs) = b.add_data(&pair_bytes);

    // crypto2(self_acct: i64 [0])
    let mut f = Function::new([(2, ValType::I32), (1, ValType::I32)]);
    let p_self = 0;
    let l_cur = 1;
    let l_t32 = 2;
    let l_itr = 3;

    emit_init_cursor(&mut f, l_cur);

    // sha3 (NIST = 0) & sha3 (Keccak = 1)
    for is_keccak in [0i32, 1] {
        f.instruction(&Instruction::I32Const(p_msg));
        f.instruction(&Instruction::I32Const(len_msg));
        f.instruction(&Instruction::I32Const(SCRATCH_WORK));
        f.instruction(&Instruction::I32Const(32));
        f.instruction(&Instruction::I32Const(is_keccak));
        f.instruction(&Instruction::Call(fn_sha3));
        emit_push_mem(&mut f, l_cur, SCRATCH_WORK, 32, fn_memcpy);
    }

    // blake2_f
    f.instruction(&Instruction::I32Const(12));
    f.instruction(&Instruction::I32Const(p_bh));
    f.instruction(&Instruction::I32Const(64));
    f.instruction(&Instruction::I32Const(p_bm));
    f.instruction(&Instruction::I32Const(128));
    f.instruction(&Instruction::I32Const(p_bt0));
    f.instruction(&Instruction::I32Const(8));
    f.instruction(&Instruction::I32Const(p_bt1));
    f.instruction(&Instruction::I32Const(8));
    f.instruction(&Instruction::I32Const(1));
    f.instruction(&Instruction::I32Const(SCRATCH_WORK));
    f.instruction(&Instruction::I32Const(64));
    f.instruction(&Instruction::Call(fn_blake2_f));
    emit_push_i32(&mut f, l_cur, l_t32);
    emit_push_mem(&mut f, l_cur, SCRATCH_WORK, 64, fn_memcpy);

    // mod_exp (2 cases)
    for (pb, lb, pe, le) in [
        (p_me_base1, 1, p_me_exp1, 32),
        (p_me_base2, 4, p_me_exp2, 3),
    ] {
        f.instruction(&Instruction::I32Const(pb));
        f.instruction(&Instruction::I32Const(lb));
        f.instruction(&Instruction::I32Const(pe));
        f.instruction(&Instruction::I32Const(le));
        f.instruction(&Instruction::I32Const(p_me_mod1));
        f.instruction(&Instruction::I32Const(32));
        f.instruction(&Instruction::I32Const(SCRATCH_WORK));
        f.instruction(&Instruction::I32Const(32));
        f.instruction(&Instruction::Call(fn_mod_exp));
        emit_push_i32(&mut f, l_cur, l_t32);
        emit_push_mem(&mut f, l_cur, SCRATCH_WORK, 32, fn_memcpy);
    }

    // k1_recover (valid -> 0 + 65 bytes; invalid -> -1)
    f.instruction(&Instruction::I32Const(p_k1_sig));
    f.instruction(&Instruction::I32Const(65));
    f.instruction(&Instruction::I32Const(p_k1_dig));
    f.instruction(&Instruction::I32Const(32));
    f.instruction(&Instruction::I32Const(SCRATCH_WORK));
    f.instruction(&Instruction::I32Const(65));
    f.instruction(&Instruction::Call(fn_k1_recover));
    emit_push_i32(&mut f, l_cur, l_t32);
    emit_push_mem(&mut f, l_cur, SCRATCH_WORK, 65, fn_memcpy);

    f.instruction(&Instruction::I32Const(p_k1_bad));
    f.instruction(&Instruction::I32Const(65));
    f.instruction(&Instruction::I32Const(p_k1_dig));
    f.instruction(&Instruction::I32Const(32));
    f.instruction(&Instruction::I32Const(SCRATCH_AUX));
    f.instruction(&Instruction::I32Const(65));
    f.instruction(&Instruction::Call(fn_k1_recover));
    emit_push_i32(&mut f, l_cur, l_t32); // expected -1

    // alt_bn128_add(G1, G1) -> 2*G1 (distinct non-aliasing input spans per Spring core_precondition!)
    f.instruction(&Instruction::I32Const(p_bn_g1));
    f.instruction(&Instruction::I32Const(64));
    f.instruction(&Instruction::I32Const(p_bn_g1_b));
    f.instruction(&Instruction::I32Const(64));
    f.instruction(&Instruction::I32Const(SCRATCH_WORK));
    f.instruction(&Instruction::I32Const(64));
    f.instruction(&Instruction::Call(fn_bn_add));
    emit_push_i32(&mut f, l_cur, l_t32);
    emit_push_mem(&mut f, l_cur, SCRATCH_WORK, 64, fn_memcpy);

    // alt_bn128_mul(G1, 2) and alt_bn128_mul(G1, 7)
    for sc_ptr in [p_bn_sc2, p_bn_sc7] {
        f.instruction(&Instruction::I32Const(p_bn_g1));
        f.instruction(&Instruction::I32Const(64));
        f.instruction(&Instruction::I32Const(sc_ptr));
        f.instruction(&Instruction::I32Const(32));
        f.instruction(&Instruction::I32Const(SCRATCH_WORK));
        f.instruction(&Instruction::I32Const(64));
        f.instruction(&Instruction::Call(fn_bn_mul));
        emit_push_i32(&mut f, l_cur, l_t32);
        emit_push_mem(&mut f, l_cur, SCRATCH_WORK, 64, fn_memcpy);
    }

    // alt_bn128_pair: full 384 bytes (0), single 192 bytes (1), empty 0 bytes (0), invalid 191 bytes (-1)
    for len in [len_bn_pairs, 192, 0, 191] {
        f.instruction(&Instruction::I32Const(p_bn_pairs));
        f.instruction(&Instruction::I32Const(len));
        f.instruction(&Instruction::Call(fn_bn_pair));
        emit_push_i32(&mut f, l_cur, l_t32);
    }

    emit_finalize_hash_return(&mut f, l_cur, fn_sha256, fn_set_ret);
    emit_upsert_result_row(
        &mut f,
        p_self,
        l_itr,
        6,
        fn_db_find,
        fn_db_update,
        fn_db_store,
    );
    f.instruction(&Instruction::End);

    b.add_func(&[ValType::I64], &[], f)
}

/// Adds `bls`: exercises ALL 10 `BLS_PRIMITIVES2` BLS12-381 host intrinsics
/// (`bls_fp_mod`, `bls_fp_mul`, `bls_fp_exp`, `bls_g1_map`, `bls_g2_map`,
/// `bls_g1_add`, `bls_g2_add`, `bls_g1_weighted_sum`, `bls_g2_weighted_sum`, `bls_pairing`).
pub fn build_bls_action(b: &mut AntelopeWasmBuilder) -> u32 {
    let fn_g1_add = b.env_fn("bls_g1_add");
    let fn_g2_add = b.env_fn("bls_g2_add");
    let fn_g1_wsum = b.env_fn("bls_g1_weighted_sum");
    let fn_g2_wsum = b.env_fn("bls_g2_weighted_sum");
    let fn_pairing = b.env_fn("bls_pairing");
    let fn_g1_map = b.env_fn("bls_g1_map");
    let fn_g2_map = b.env_fn("bls_g2_map");
    let fn_fp_mod = b.env_fn("bls_fp_mod");
    let fn_fp_mul = b.env_fn("bls_fp_mul");
    let fn_fp_exp = b.env_fn("bls_fp_exp");
    let fn_memcpy = b.env_fn("memcpy");
    let fn_sha256 = b.env_fn("sha256");
    let fn_set_ret = b.env_fn("set_action_return_value");
    let fn_db_find = b.env_fn("db_find_i64");
    let fn_db_update = b.env_fn("db_update_i64");
    let fn_db_store = b.env_fn("db_store_i64");

    // Exact Spring bls_primitives_tests.cpp vectors
    let g1_one = hex::decode(
        "bbc622db0af03afbef1a7af93fe8556c58ac1b173f3a4ea105b974974f8c68c3\
         0faca94f8c63952694d79731a7d3f117e1e7c5462923aa0ce48a88a244c73cd0\
         edb3042ccb18db00f60ad0d595e0f5fce48a1d74ed309ea0f1a0aae381f4b308",
    )
    .unwrap();
    let g2_one = hex::decode(
        "b8bd21c1c85680d4efbb05a82603ac0b77d1e37a640b51b4023b40fad47ae4c6\
         5110c52d27050826910a8ff0b2a24a027e2b045d057dace5575d941312f14c33\
         49507fdcbb61dab51ab62099d0d06b59654f2788a0d3ac7d609f7152602be013\
         0128b808865493e189a2ac3bccc93a922cd16051699a426da7d3bd8caa9bfdad\
         1a352edac6cdc98c116e7d7227d5e50cbe795ff05f07a9aaa11dec5c270d373f\
         ab992e57ab927426af63a7857e283ecb998bc22bb0d2ac32cc34a72ea0c40606",
    )
    .unwrap();
    let e1 = hex::decode(
        "6de1c03023f2b4e454559b97266ebc1f96cd5510c4f48e2acafbe73a536a1477\
         f2c8d1c9b5f6615d01968ea59ef4fd07",
    )
    .unwrap();
    let e2 = hex::decode(
        "1449dbb73bbcb48b3b752e02dfa0edb5ede9419d8b601d3caf6d4298447b1db2\
         fad35b44e4203eb885f3ad27785d770eca5e3e2d0530cf2d49254ead13700b82\
         77167500205e7f30efce24ae70d4b1fb160aa7ca820ce7b767a21b7107bc5f02",
    )
    .unwrap();
    let fp_p_minus_1 = hex::decode(
        "AAAAFFFFFFFFFEB9FFFF53B1FEFFAB1E24F6B0F6A0D23067BF1285F3844B7764\
         D7AC4B43B6A71B4B9AE67F39EA11011A",
    )
    .unwrap();
    let mut fp_p_plus_1_64 = [0u8; 64];
    fp_p_plus_1_64[..48].copy_from_slice(
        &hex::decode(
            "ACAAFFFFFFFFFEB9FFFF53B1FEFFAB1E24F6B0F6A0D23067BF1285F3844B7764\
             D7AC4B43B6A71B4B9AE67F39EA11011A",
        )
        .unwrap(),
    );
    let mut fp_exp_64 = [0u8; 64];
    fp_exp_64[0] = 5;
    let mut g1_2pts = Vec::with_capacity(192);
    g1_2pts.extend_from_slice(&g1_one);
    g1_2pts.extend_from_slice(&g1_one);
    let mut g2_2pts = Vec::with_capacity(384);
    g2_2pts.extend_from_slice(&g2_one);
    g2_2pts.extend_from_slice(&g2_one);
    let mut two_scalars = [0u8; 64];
    two_scalars[0] = 2; // scalar 0 = 2
    two_scalars[32] = 3; // scalar 1 = 3 (total = 5*G)

    let p_g1 = b.add_data(&g1_one).0;
    let p_g1_b = b.add_data(&g1_one).0;
    let p_g2 = b.add_data(&g2_one).0;
    let p_g2_b = b.add_data(&g2_one).0;
    let p_e1 = b.add_data(&e1).0;
    let p_e2 = b.add_data(&e2).0;
    let p_pm1 = b.add_data(&fp_p_minus_1).0;
    let p_pm1_b = b.add_data(&fp_p_minus_1).0;
    let p_pp1 = b.add_data(&fp_p_plus_1_64).0;
    let p_fexp = b.add_data(&fp_exp_64).0;
    let p_g1_2pts = b.add_data(&g1_2pts).0;
    let p_g2_2pts = b.add_data(&g2_2pts).0;
    let p_2scs = b.add_data(&two_scalars).0;

    // bls(self_acct: i64 [0])
    let mut f = Function::new([(2, ValType::I32), (1, ValType::I32)]);
    let p_self = 0;
    let l_cur = 1;
    let l_t32 = 2;
    let l_itr = 3;

    emit_init_cursor(&mut f, l_cur);

    // 1. bls_fp_mod(p+1) -> 1
    f.instruction(&Instruction::I32Const(p_pp1));
    f.instruction(&Instruction::I32Const(64));
    f.instruction(&Instruction::I32Const(SCRATCH_WORK));
    f.instruction(&Instruction::I32Const(48));
    f.instruction(&Instruction::Call(fn_fp_mod));
    emit_push_i32(&mut f, l_cur, l_t32);
    emit_push_mem(&mut f, l_cur, SCRATCH_WORK, 48, fn_memcpy);

    // 2. bls_fp_mul(p-1, p-1) -> 1 (non-aliasing spans)
    f.instruction(&Instruction::I32Const(p_pm1));
    f.instruction(&Instruction::I32Const(48));
    f.instruction(&Instruction::I32Const(p_pm1_b));
    f.instruction(&Instruction::I32Const(48));
    f.instruction(&Instruction::I32Const(SCRATCH_WORK));
    f.instruction(&Instruction::I32Const(48));
    f.instruction(&Instruction::Call(fn_fp_mul));
    emit_push_i32(&mut f, l_cur, l_t32);
    emit_push_mem(&mut f, l_cur, SCRATCH_WORK, 48, fn_memcpy);

    // 3. bls_fp_exp(e1, 5)
    f.instruction(&Instruction::I32Const(p_e1));
    f.instruction(&Instruction::I32Const(48));
    f.instruction(&Instruction::I32Const(p_fexp));
    f.instruction(&Instruction::I32Const(64));
    f.instruction(&Instruction::I32Const(SCRATCH_WORK));
    f.instruction(&Instruction::I32Const(48));
    f.instruction(&Instruction::Call(fn_fp_exp));
    emit_push_i32(&mut f, l_cur, l_t32);
    emit_push_mem(&mut f, l_cur, SCRATCH_WORK, 48, fn_memcpy);

    // 4. bls_g1_map(e1) -> 96 bytes
    f.instruction(&Instruction::I32Const(p_e1));
    f.instruction(&Instruction::I32Const(48));
    f.instruction(&Instruction::I32Const(SCRATCH_WORK));
    f.instruction(&Instruction::I32Const(96));
    f.instruction(&Instruction::Call(fn_g1_map));
    emit_push_i32(&mut f, l_cur, l_t32);
    emit_push_mem(&mut f, l_cur, SCRATCH_WORK, 96, fn_memcpy);

    // 5. bls_g2_map(e2) -> 192 bytes
    f.instruction(&Instruction::I32Const(p_e2));
    f.instruction(&Instruction::I32Const(96));
    f.instruction(&Instruction::I32Const(SCRATCH_WORK));
    f.instruction(&Instruction::I32Const(192));
    f.instruction(&Instruction::Call(fn_g2_map));
    emit_push_i32(&mut f, l_cur, l_t32);
    emit_push_mem(&mut f, l_cur, SCRATCH_WORK, 192, fn_memcpy);

    // 6. bls_g1_add(G1, G1) -> 96 bytes (non-aliasing spans)
    f.instruction(&Instruction::I32Const(p_g1));
    f.instruction(&Instruction::I32Const(96));
    f.instruction(&Instruction::I32Const(p_g1_b));
    f.instruction(&Instruction::I32Const(96));
    f.instruction(&Instruction::I32Const(SCRATCH_WORK));
    f.instruction(&Instruction::I32Const(96));
    f.instruction(&Instruction::Call(fn_g1_add));
    emit_push_i32(&mut f, l_cur, l_t32);
    emit_push_mem(&mut f, l_cur, SCRATCH_WORK, 96, fn_memcpy);

    // 7. bls_g2_add(G2, G2) -> 192 bytes (non-aliasing spans)
    f.instruction(&Instruction::I32Const(p_g2));
    f.instruction(&Instruction::I32Const(192));
    f.instruction(&Instruction::I32Const(p_g2_b));
    f.instruction(&Instruction::I32Const(192));
    f.instruction(&Instruction::I32Const(SCRATCH_WORK));
    f.instruction(&Instruction::I32Const(192));
    f.instruction(&Instruction::Call(fn_g2_add));
    emit_push_i32(&mut f, l_cur, l_t32);
    emit_push_mem(&mut f, l_cur, SCRATCH_WORK, 192, fn_memcpy);

    // 8. bls_g1_weighted_sum([G1, G1], [2, 3], 2) -> 5*G1
    f.instruction(&Instruction::I32Const(p_g1_2pts));
    f.instruction(&Instruction::I32Const(192));
    f.instruction(&Instruction::I32Const(p_2scs));
    f.instruction(&Instruction::I32Const(64));
    f.instruction(&Instruction::I32Const(2));
    f.instruction(&Instruction::I32Const(SCRATCH_WORK));
    f.instruction(&Instruction::I32Const(96));
    f.instruction(&Instruction::Call(fn_g1_wsum));
    emit_push_i32(&mut f, l_cur, l_t32);
    emit_push_mem(&mut f, l_cur, SCRATCH_WORK, 96, fn_memcpy);

    // 9. bls_g2_weighted_sum([G2, G2], [2, 3], 2) -> 5*G2
    f.instruction(&Instruction::I32Const(p_g2_2pts));
    f.instruction(&Instruction::I32Const(384));
    f.instruction(&Instruction::I32Const(p_2scs));
    f.instruction(&Instruction::I32Const(64));
    f.instruction(&Instruction::I32Const(2));
    f.instruction(&Instruction::I32Const(SCRATCH_WORK));
    f.instruction(&Instruction::I32Const(192));
    f.instruction(&Instruction::Call(fn_g2_wsum));
    emit_push_i32(&mut f, l_cur, l_t32);
    emit_push_mem(&mut f, l_cur, SCRATCH_WORK, 192, fn_memcpy);

    // 10. bls_pairing(G1, G2, 1) -> full 576-byte Fp12 result
    f.instruction(&Instruction::I32Const(p_g1));
    f.instruction(&Instruction::I32Const(96));
    f.instruction(&Instruction::I32Const(p_g2));
    f.instruction(&Instruction::I32Const(192));
    f.instruction(&Instruction::I32Const(1));
    f.instruction(&Instruction::I32Const(SCRATCH_WORK));
    f.instruction(&Instruction::I32Const(576));
    f.instruction(&Instruction::Call(fn_pairing));
    emit_push_i32(&mut f, l_cur, l_t32);
    emit_push_mem(&mut f, l_cur, SCRATCH_WORK, 576, fn_memcpy);

    emit_finalize_hash_return(&mut f, l_cur, fn_sha256, fn_set_ret);
    emit_upsert_result_row(
        &mut f,
        p_self,
        l_itr,
        7,
        fn_db_find,
        fn_db_update,
        fn_db_store,
    );
    f.instruction(&Instruction::End);

    b.add_func(&[ValType::I64], &[], f)
}
