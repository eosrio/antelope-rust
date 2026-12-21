//! Verbatim Spring compiler builtins (all 43: 9 `i128` integer + 34 float/`f128`)
//! and pure-Rust cryptographic host intrinsics (`sha256`, `sha1`, `sha512`, `ripemd160`,
//! `recover_key`, `assert_recover_key`, `k1_recover`).
//!
//! Reference provenance: `AntelopeIO/spring` (`e6a99f68b`):
//! - `libraries/chain/webassembly/compiler_builtins.cpp:10-267`
//! - `libraries/chain/webassembly/crypto.cpp:33-127, 245-261`

use core::ops::Range;

use antelope_crypto::{
    BIP340_PUBLIC_KEY_LEN, BIP340_SIGNATURE_LEN, CanonicalCheckMode, CryptoBackend,
    DefaultCryptoBackend, ED25519_PUBLIC_KEY_LEN, ED25519_SIGNATURE_LEN, FNDSA512_PUBLIC_KEY_LEN,
    FNDSA512_SIGNATURE_LEN, FNDSA512_WIRE_SIGNATURE_PAYLOAD_LEN, FNDSA1024_PUBLIC_KEY_LEN,
    FNDSA1024_SIGNATURE_LEN, FNDSA1024_WIRE_SIGNATURE_PAYLOAD_LEN, MLDSA_MAX_CONTEXT_LEN,
    MLDSA44_PUBLIC_KEY_LEN, MLDSA44_SIGNATURE_LEN, MLDSA65_PUBLIC_KEY_LEN, MLDSA65_SIGNATURE_LEN,
    MLDSA87_PUBLIC_KEY_LEN, MLDSA87_SIGNATURE_LEN, P256_COMPRESSED_PUBLIC_KEY_LEN, P256_DIGEST_LEN,
    P256_SIGNATURE_LEN, P256_UNCOMPRESSED_PUBLIC_KEY_LEN, PublicKey, Signature, fndsa_verify_bytes,
    lms_verify_bytes, mldsa_fips204_verify_bytes, recover_k1, recover_k1_uncompressed, recover_r1,
    verify_ed25519, verify_p256_ecdsa, verify_schnorr_bip340,
};
use antelope_primitives::{
    Checksum256, FcDecode, FcEncode, FcReader, FcWriter, MAX_WIRE_LMS_HSS_PUBLIC_KEY_LEN,
    MAX_WIRE_LMS_SIGNATURE_LEN, WirePublicKey, WireSignature,
};
use antelope_softfloat::{
    F32Bits, F64Bits, F128Bits, f32_to_f128, f32_to_i128, f32_to_ui128, f64_to_f128, f64_to_i128,
    f64_to_ui128, f128_add, f128_cmptf2, f128_div, f128_eqtf2, f128_getf2, f128_gttf2, f128_letf2,
    f128_lttf2, f128_mul, f128_neg, f128_netf2, f128_sub, f128_to_f32, f128_to_f64, f128_to_i32,
    f128_to_i64, f128_to_i128, f128_to_ui32, f128_to_ui64, f128_to_ui128, f128_unordtf2,
    i32_to_f64, i32_to_f128, i64_to_f128, i128_to_f64, ui32_to_f128, ui64_to_f128, ui128_to_f64,
};
use num_bigint::BigUint;
use ripemd::Ripemd160;
use sha2::{Digest as Sha2Digest, Sha256, Sha512};

use crate::backend::{HostBackend, HostError};
use crate::bls12_381_ops::{
    bls_fp_exp, bls_fp_mod, bls_fp_mul, bls_g1_add, bls_g1_map, bls_g1_weighted_sum_in_memory,
    bls_g2_add, bls_g2_map, bls_g2_weighted_sum_in_memory, bls_pairing_in_memory,
};
use crate::bn254_ops::{alt_bn128_add, alt_bn128_mul, alt_bn128_pair};
use crate::memory::{GuardPageSemantics, LinearMemoryView};
use crate::registry::{IntrinsicId, lookup_intrinsic_id};

#[cold]
#[inline(never)]
fn err_aliasing() -> HostError {
    HostError::Execution {
        reason: "pointers not allowed to alias".to_owned(),
    }
}

#[cold]
#[inline(never)]
fn err_hash_mismatch() -> HostError {
    HostError::Crypto {
        reason: "hash mismatch".to_owned(),
    }
}

#[cold]
#[inline(never)]
fn err_wrong_arity(name: &'static str, required: usize, got: usize) -> HostError {
    HostError::Execution {
        reason: format!("{name} requires {required} arguments, got {got}"),
    }
}

#[cold]
#[inline(never)]
fn err_msg_cap(name: &'static str, len: usize, cap: usize) -> HostError {
    HostError::Crypto {
        reason: format!("{name} message length {len} exceeds cap {cap}"),
    }
}

/// Spring `core_precondition` (`preconditions.hpp:131-143`): rejects any pair of
/// non-empty linear-memory spans that overlap.
pub(crate) fn check_no_aliasing(ranges: &[&Range<usize>]) -> Result<(), HostError> {
    for i in 0..ranges.len() {
        for j in (i + 1)..ranges.len() {
            if GuardPageSemantics::ranges_alias(ranges[i], ranges[j]) {
                return Err(err_aliasing());
            }
        }
    }
    Ok(())
}

/// The part of `mem` a contract can address: `view.byte_len` bytes, never more than `mem` holds.
fn accessible(mem: &[u8], view: LinearMemoryView) -> &[u8] {
    &mem[..mem.len().min(view.byte_len as usize)]
}

/// Chunk size used by Spring's `hash_with_checktime` (`config::hashing_checktime_block_size`).
const HASH_CHECKTIME_CHUNK: usize = 1024;

/// Maximum message byte length accepted by `env.mldsa_verify` and `env.lms_verify` (`64 KiB`)
/// to bound per-call hashing and verification CPU against memory-flooding DoS.
pub const MAX_PQ_VERIFY_MESSAGE_LEN: usize = 64 * 1024;

/// Maximum message byte length accepted by Modern Profile `(0, 1)` cross-chain verification
/// intrinsics `env.ed25519_verify` and `env.schnorr_bip340_verify` (`64 KiB`) to bound
/// per-call hashing CPU against linear-memory DoS.
pub const MAX_MODERN_CRYPTO_MESSAGE_LEN: usize = 64 * 1024;

#[inline]
fn write_u128_le(
    mem: &mut [u8],
    view: LinearMemoryView,
    ptr: u32,
    val: u128,
) -> Result<(), HostError> {
    let range = GuardPageSemantics::validate_legacy_ptr(view, ptr, 16)?;
    mem[range].copy_from_slice(&val.to_le_bytes());
    Ok(())
}

#[inline]
fn write_f128_le(
    mem: &mut [u8],
    view: LinearMemoryView,
    ptr: u32,
    val: F128Bits,
) -> Result<(), HostError> {
    let range = GuardPageSemantics::validate_legacy_ptr(view, ptr, 16)?;
    let dst = &mut mem[range];
    dst[..8].copy_from_slice(&val.lo().to_le_bytes());
    dst[8..16].copy_from_slice(&val.hi().to_le_bytes());
    Ok(())
}

#[inline]
const fn u128_from_halves(lo: u64, hi: u64) -> u128 {
    (lo as u128) | ((hi as u128) << 64)
}

/// Dispatches any of the 43 Spring compiler builtins (`compiler_builtins.cpp`) by exact
/// symbol name.
///
/// Returns `Ok(Some(ret))` if `symbol` matched a compiler builtin, or `Ok(None)` if not.
pub fn try_dispatch_compiler_builtin(
    symbol: &str,
    args: &[u64],
    mem: &mut [u8],
    view: LinearMemoryView,
) -> Result<Option<Option<u64>>, HostError> {
    let Some(id) = lookup_intrinsic_id(symbol) else {
        return Ok(None);
    };
    try_dispatch_compiler_builtin_id(id, args, mem, view)
}

/// Dispatches any of the 43 Spring compiler builtins (`compiler_builtins.cpp`) by compact
/// [`IntrinsicId`], skipping all string comparisons via a dense jump table.
///
/// Returns `Ok(Some(ret))` if `id` is a compiler builtin, or `Ok(None)` otherwise.
#[inline(never)]
pub fn try_dispatch_compiler_builtin_id(
    id: IntrinsicId,
    args: &[u64],
    mem: &mut [u8],
    view: LinearMemoryView,
) -> Result<Option<Option<u64>>, HostError> {
    let res: Option<u64> = match id {
        // ---- 9 integer 128-bit builtins (compiler_builtins.cpp:10-125) ----
        IntrinsicId::Ashlti3 | IntrinsicId::Lshlti3 => {
            let v = u128_from_halves(args[1], args[2]);
            let shift = args[3] as u32;
            let shifted = if shift >= 128 { 0 } else { v << shift };
            write_u128_le(mem, view, args[0] as u32, shifted)?;
            None
        }
        IntrinsicId::Ashrti3 => {
            // Spring `compiler_builtins.cpp:17-23` executes native C++ `*ret >>= shift` on
            // `__int128` without an explicit `shift >= 128` branch (unlike `__ashlti3`/`__lshlti3`/
            // `__lshrti3`, which go through `fc::uint128` and clamp `>= 128` to 0). On x86-64
            // Linux `nodeos` builds, `(__int128)x >> shift` lowers to `shrd`/`sar` masking the
            // shift count modulo 128 (`wrapping_shr`). Verified live against Spring v1.2.2 on
            // Alcor Testnet block #5,418,634 (`antrusttest1::float`).
            let v = u128_from_halves(args[1], args[2]) as i128;
            let shift = args[3] as u32;
            let shifted = v.wrapping_shr(shift);
            write_u128_le(mem, view, args[0] as u32, shifted as u128)?;
            None
        }
        IntrinsicId::Lshrti3 => {
            let v = u128_from_halves(args[1], args[2]);
            let shift = args[3] as u32;
            let shifted = if shift >= 128 { 0 } else { v >> shift };
            write_u128_le(mem, view, args[0] as u32, shifted)?;
            None
        }
        IntrinsicId::Divti3 => {
            let lhs = u128_from_halves(args[1], args[2]) as i128;
            let rhs = u128_from_halves(args[3], args[4]) as i128;
            if rhs == 0 {
                return Err(HostError::Arithmetic {
                    reason: "divide by zero",
                });
            }
            let out = if lhs == i128::MIN && rhs == -1 {
                lhs
            } else {
                lhs / rhs
            };
            write_u128_le(mem, view, args[0] as u32, out as u128)?;
            None
        }
        IntrinsicId::Udivti3 => {
            let lhs = u128_from_halves(args[1], args[2]);
            let rhs = u128_from_halves(args[3], args[4]);
            if rhs == 0 {
                return Err(HostError::Arithmetic {
                    reason: "divide by zero",
                });
            }
            write_u128_le(mem, view, args[0] as u32, lhs / rhs)?;
            None
        }
        IntrinsicId::Multi3 => {
            let lhs = u128_from_halves(args[1], args[2]);
            let rhs = u128_from_halves(args[3], args[4]);
            write_u128_le(mem, view, args[0] as u32, lhs.wrapping_mul(rhs))?;
            None
        }
        IntrinsicId::Modti3 => {
            let lhs = u128_from_halves(args[1], args[2]) as i128;
            let rhs = u128_from_halves(args[3], args[4]) as i128;
            if rhs == 0 {
                return Err(HostError::Arithmetic {
                    reason: "divide by zero",
                });
            }
            let out = if lhs == i128::MIN && rhs == -1 {
                0
            } else {
                lhs % rhs
            };
            write_u128_le(mem, view, args[0] as u32, out as u128)?;
            None
        }
        IntrinsicId::Umodti3 => {
            let lhs = u128_from_halves(args[1], args[2]);
            let rhs = u128_from_halves(args[3], args[4]);
            if rhs == 0 {
                return Err(HostError::Arithmetic {
                    reason: "divide by zero",
                });
            }
            write_u128_le(mem, view, args[0] as u32, lhs % rhs)?;
            None
        }

        // ---- 34 float / f128 compiler builtins (compiler_builtins.cpp:128-266) ----
        IntrinsicId::Addtf3 => {
            let out = f128_add(F128Bits([args[1], args[2]]), F128Bits([args[3], args[4]]));
            write_f128_le(mem, view, args[0] as u32, out)?;
            None
        }
        IntrinsicId::Subtf3 => {
            let out = f128_sub(F128Bits([args[1], args[2]]), F128Bits([args[3], args[4]]));
            write_f128_le(mem, view, args[0] as u32, out)?;
            None
        }
        IntrinsicId::Multf3 => {
            let out = f128_mul(F128Bits([args[1], args[2]]), F128Bits([args[3], args[4]]));
            write_f128_le(mem, view, args[0] as u32, out)?;
            None
        }
        IntrinsicId::Divtf3 => {
            let out = f128_div(F128Bits([args[1], args[2]]), F128Bits([args[3], args[4]]));
            write_f128_le(mem, view, args[0] as u32, out)?;
            None
        }
        IntrinsicId::Negtf2 => {
            let out = f128_neg(F128Bits([args[1], args[2]]));
            write_f128_le(mem, view, args[0] as u32, out)?;
            None
        }
        IntrinsicId::Extendsftf2 => {
            let out = f32_to_f128(F32Bits(args[1] as u32));
            write_f128_le(mem, view, args[0] as u32, out)?;
            None
        }
        IntrinsicId::Extenddftf2 => {
            let out = f64_to_f128(F64Bits(args[1]));
            write_f128_le(mem, view, args[0] as u32, out)?;
            None
        }
        IntrinsicId::Trunctfdf2 => Some(f128_to_f64(F128Bits([args[0], args[1]])).0),
        IntrinsicId::Trunctfsf2 => Some(u64::from(f128_to_f32(F128Bits([args[0], args[1]])).0)),
        IntrinsicId::Fixtfsi => Some(u64::from(f128_to_i32(F128Bits([args[0], args[1]])) as u32)),
        IntrinsicId::Fixtfdi => Some(f128_to_i64(F128Bits([args[0], args[1]])) as u64),
        IntrinsicId::Fixtfti => {
            let out = f128_to_i128(F128Bits([args[1], args[2]]));
            write_u128_le(mem, view, args[0] as u32, out as u128)?;
            None
        }
        IntrinsicId::Fixunstfsi => Some(u64::from(f128_to_ui32(F128Bits([args[0], args[1]])))),
        IntrinsicId::Fixunstfdi => Some(f128_to_ui64(F128Bits([args[0], args[1]]))),
        IntrinsicId::Fixunstfti => {
            let out = f128_to_ui128(F128Bits([args[1], args[2]]));
            write_u128_le(mem, view, args[0] as u32, out)?;
            None
        }
        IntrinsicId::Fixsfti => {
            let out = f32_to_i128(F32Bits(args[1] as u32));
            write_u128_le(mem, view, args[0] as u32, out as u128)?;
            None
        }
        IntrinsicId::Fixdfti => {
            let out = f64_to_i128(F64Bits(args[1]));
            write_u128_le(mem, view, args[0] as u32, out as u128)?;
            None
        }
        IntrinsicId::Fixunssfti => {
            let out = f32_to_ui128(F32Bits(args[1] as u32));
            write_u128_le(mem, view, args[0] as u32, out)?;
            None
        }
        IntrinsicId::Fixunsdfti => {
            let out = f64_to_ui128(F64Bits(args[1]));
            write_u128_le(mem, view, args[0] as u32, out)?;
            None
        }
        IntrinsicId::Floatsidf => Some(i32_to_f64(args[0] as i32).0),
        IntrinsicId::Floatsitf => {
            let out = i32_to_f128(args[1] as i32);
            write_f128_le(mem, view, args[0] as u32, out)?;
            None
        }
        IntrinsicId::Floatditf => {
            let out = i64_to_f128(args[1] as i64);
            write_f128_le(mem, view, args[0] as u32, out)?;
            None
        }
        IntrinsicId::Floatunsitf => {
            let out = ui32_to_f128(args[1] as u32);
            write_f128_le(mem, view, args[0] as u32, out)?;
            None
        }
        IntrinsicId::Floatunditf => {
            let out = ui64_to_f128(args[1]);
            write_f128_le(mem, view, args[0] as u32, out)?;
            None
        }
        IntrinsicId::Floattidf => Some(i128_to_f64(u128_from_halves(args[0], args[1]) as i128).0),
        IntrinsicId::Floatuntidf => Some(ui128_to_f64(u128_from_halves(args[0], args[1])).0),
        IntrinsicId::Cmptf2 => Some(u64::from(f128_cmptf2(
            F128Bits([args[0], args[1]]),
            F128Bits([args[2], args[3]]),
        ) as u32)),
        IntrinsicId::Eqtf2 => Some(u64::from(f128_eqtf2(
            F128Bits([args[0], args[1]]),
            F128Bits([args[2], args[3]]),
        ) as u32)),
        IntrinsicId::Netf2 => Some(u64::from(f128_netf2(
            F128Bits([args[0], args[1]]),
            F128Bits([args[2], args[3]]),
        ) as u32)),
        IntrinsicId::Getf2 => Some(u64::from(f128_getf2(
            F128Bits([args[0], args[1]]),
            F128Bits([args[2], args[3]]),
        ) as u32)),
        IntrinsicId::Gttf2 => Some(u64::from(f128_gttf2(
            F128Bits([args[0], args[1]]),
            F128Bits([args[2], args[3]]),
        ) as u32)),
        IntrinsicId::Letf2 => Some(u64::from(f128_letf2(
            F128Bits([args[0], args[1]]),
            F128Bits([args[2], args[3]]),
        ) as u32)),
        IntrinsicId::Lttf2 => Some(u64::from(f128_lttf2(
            F128Bits([args[0], args[1]]),
            F128Bits([args[2], args[3]]),
        ) as u32)),
        IntrinsicId::Unordtf2 => Some(u64::from(f128_unordtf2(
            F128Bits([args[0], args[1]]),
            F128Bits([args[2], args[3]]),
        ) as u32)),
        _ => return Ok(None),
    };
    Ok(Some(res))
}

// =============================================================================
// Cryptographic Host Intrinsics (crypto.cpp:33-127, 245-261)
// =============================================================================

/// Pure-Rust zero-dependency RFC 3174 SHA-1 implementation with periodic checktime hooks.
pub fn sha1_bytes<B: HostBackend>(data: &[u8], backend: &B) -> Result<[u8; 20], HostError> {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut blocks_done = 0usize;

    let process_block = |block: &[u8], h: &mut [u32; 5]| {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = *h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    };

    let (blocks, rem) = data.as_chunks::<64>();
    for blk in blocks {
        process_block(blk, &mut h);
        blocks_done += 1;
        if blocks_done.is_multiple_of(16) {
            backend
                .check_deadline()
                .map_err(|_| HostError::DeadlineExceeded)?;
        }
    }

    let mut tail = [0u8; 128];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;
    let total_tail = if rem.len() < 56 { 64 } else { 128 };
    tail[total_tail - 8..total_tail].copy_from_slice(&bit_len.to_be_bytes());
    process_block(&tail[..64], &mut h);
    if total_tail == 128 {
        process_block(&tail[64..128], &mut h);
    }

    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    Ok(out)
}

#[inline]
pub(crate) fn sha256_checked_with_deadline(
    data: &[u8],
    check_deadline: &dyn Fn() -> Result<(), HostError>,
) -> Result<[u8; 32], HostError> {
    if data.len() <= HASH_CHECKTIME_CHUNK {
        return Ok(Sha256::digest(data).into());
    }
    sha256_checked_chunked(data, check_deadline)
}

#[inline(never)]
fn sha256_checked_chunked(
    data: &[u8],
    check_deadline: &dyn Fn() -> Result<(), HostError>,
) -> Result<[u8; 32], HostError> {
    let mut hasher = Sha256::new();
    for chunk in data.chunks(HASH_CHECKTIME_CHUNK) {
        hasher.update(chunk);
        check_deadline()?;
    }
    Ok(hasher.finalize().into())
}

#[inline]
pub(crate) fn sha256_checked<B: HostBackend>(
    data: &[u8],
    backend: &B,
) -> Result<[u8; 32], HostError> {
    if data.len() <= HASH_CHECKTIME_CHUNK {
        return Ok(Sha256::digest(data).into());
    }
    sha256_checked_chunked(data, &|| {
        backend
            .check_deadline()
            .map_err(|_| HostError::DeadlineExceeded)
    })
}

#[inline]
fn sha512_checked<B: HostBackend>(data: &[u8], backend: &B) -> Result<[u8; 64], HostError> {
    if data.len() <= HASH_CHECKTIME_CHUNK {
        return Ok(Sha512::digest(data).into());
    }
    let mut hasher = Sha512::new();
    for chunk in data.chunks(HASH_CHECKTIME_CHUNK) {
        hasher.update(chunk);
        backend
            .check_deadline()
            .map_err(|_| HostError::DeadlineExceeded)?;
    }
    Ok(hasher.finalize().into())
}

#[inline]
fn ripemd160_checked<B: HostBackend>(data: &[u8], backend: &B) -> Result<[u8; 20], HostError> {
    use ripemd::Digest as _;
    if data.len() <= HASH_CHECKTIME_CHUNK {
        return Ok(Ripemd160::digest(data).into());
    }
    let mut hasher = Ripemd160::new();
    for chunk in data.chunks(HASH_CHECKTIME_CHUNK) {
        hasher.update(chunk);
        backend
            .check_deadline()
            .map_err(|_| HostError::DeadlineExceeded)?;
    }
    Ok(hasher.finalize().into())
}

fn wire_key_type_index(sig: &WireSignature) -> u32 {
    match sig {
        WireSignature::K1(_) => 0,
        WireSignature::R1(_) => 1,
        WireSignature::WebAuthn(_) => 2,
        WireSignature::Em(_) => 3,
        WireSignature::Ed(_) => 4,
        WireSignature::MlDsa { .. } => 5,
        WireSignature::Lms { .. } => 6,
        WireSignature::MlDsa65 { .. } => 7,
        WireSignature::FnDsa512 { .. } => 8,
        WireSignature::FnDsa1024 { .. } => 9,
    }
}

fn wire_pubkey_type_index(pk: &WirePublicKey) -> u32 {
    match pk {
        WirePublicKey::K1(_) => 0,
        WirePublicKey::R1(_) => 1,
        WirePublicKey::WebAuthn(_) => 2,
        WirePublicKey::Em(_) => 3,
        WirePublicKey::Ed(_) => 4,
        WirePublicKey::MlDsa(_) => 5,
        WirePublicKey::Lms(_) => 6,
        WirePublicKey::MlDsa65(_) => 7,
        WirePublicKey::FnDsa512(_) => 8,
        WirePublicKey::FnDsa1024(_) => 9,
    }
}

fn public_key_to_wire(pk: &PublicKey) -> Result<WirePublicKey, HostError> {
    match pk {
        PublicKey::K1(bytes) => {
            let arr: [u8; 33] = bytes.as_slice().try_into().map_err(|_| HostError::Crypto {
                reason: "invalid K1 key length".to_owned(),
            })?;
            Ok(WirePublicKey::K1(arr))
        }
        PublicKey::R1(bytes) => {
            let arr: [u8; 33] = bytes.as_slice().try_into().map_err(|_| HostError::Crypto {
                reason: "invalid R1 key length".to_owned(),
            })?;
            Ok(WirePublicKey::R1(arr))
        }
        PublicKey::WebAuthn(bytes) => {
            let mut r = FcReader::new(bytes);
            let wa =
                antelope_primitives::WireWebAuthnPublicKey::fc_decode(&mut r).map_err(|e| {
                    HostError::Crypto {
                        reason: format!("decode recovered WebAuthn key: {e}"),
                    }
                })?;
            Ok(WirePublicKey::WebAuthn(wa))
        }
        PublicKey::Em(bytes) => {
            let arr: [u8; 33] = bytes.as_slice().try_into().map_err(|_| HostError::Crypto {
                reason: "invalid EM key length".to_owned(),
            })?;
            Ok(WirePublicKey::Em(arr))
        }
        PublicKey::Ed(bytes) => {
            let arr: [u8; 32] = bytes.as_slice().try_into().map_err(|_| HostError::Crypto {
                reason: "invalid ED key length".to_owned(),
            })?;
            Ok(WirePublicKey::Ed(arr))
        }
        _ => Err(HostError::Crypto {
            reason: "unsupported recovered key type".to_owned(),
        }),
    }
}

/// Dispatches core cryptographic, BLS12-381, BN254, and CNSA 2.0 PQ intrinsics by exact symbol name.
pub fn try_dispatch_crypto<B: HostBackend>(
    symbol: &str,
    args: &[u64],
    mem: &mut [u8],
    view: LinearMemoryView,
    backend: &B,
) -> Result<Option<Option<u64>>, HostError> {
    let Some(id) = lookup_intrinsic_id(symbol) else {
        return Ok(None);
    };
    try_dispatch_crypto_id(id, args, mem, view, backend)
}

/// Dispatches core cryptographic, BLS12-381, BN254, and CNSA 2.0 PQ intrinsics by compact
/// [`IntrinsicId`], skipping all string comparisons via a dense jump table.
#[inline(never)]
pub fn try_dispatch_crypto_id<B: HostBackend>(
    id: IntrinsicId,
    args: &[u64],
    mem: &mut [u8],
    view: LinearMemoryView,
    backend: &B,
) -> Result<Option<Option<u64>>, HostError> {
    let res: Option<u64> = match id {
        IntrinsicId::Sha256 => {
            let data_r =
                GuardPageSemantics::validate_span(view, args[0] as u32, args[1] as u32, 1)?;
            let out_r = GuardPageSemantics::validate_legacy_ptr(view, args[2] as u32, 32)?;
            let digest = sha256_checked(&mem[data_r], backend)?;
            mem[out_r].copy_from_slice(&digest);
            None
        }
        IntrinsicId::AssertSha256 => {
            let data_r =
                GuardPageSemantics::validate_span(view, args[0] as u32, args[1] as u32, 1)?;
            let exp_r = GuardPageSemantics::validate_legacy_ptr(view, args[2] as u32, 32)?;
            let digest = sha256_checked(&mem[data_r], backend)?;
            if digest.as_slice() != &mem[exp_r] {
                return Err(err_hash_mismatch());
            }
            None
        }
        IntrinsicId::Sha1 => {
            let data_r =
                GuardPageSemantics::validate_span(view, args[0] as u32, args[1] as u32, 1)?;
            let out_r = GuardPageSemantics::validate_legacy_ptr(view, args[2] as u32, 20)?;
            let digest = sha1_bytes(&mem[data_r], backend)?;
            mem[out_r].copy_from_slice(&digest);
            None
        }
        IntrinsicId::AssertSha1 => {
            let data_r =
                GuardPageSemantics::validate_span(view, args[0] as u32, args[1] as u32, 1)?;
            let exp_r = GuardPageSemantics::validate_legacy_ptr(view, args[2] as u32, 20)?;
            let digest = sha1_bytes(&mem[data_r], backend)?;
            if digest.as_slice() != &mem[exp_r] {
                return Err(err_hash_mismatch());
            }
            None
        }
        IntrinsicId::Sha512 => {
            let data_r =
                GuardPageSemantics::validate_span(view, args[0] as u32, args[1] as u32, 1)?;
            let out_r = GuardPageSemantics::validate_legacy_ptr(view, args[2] as u32, 64)?;
            let digest = sha512_checked(&mem[data_r], backend)?;
            mem[out_r].copy_from_slice(&digest);
            None
        }
        IntrinsicId::AssertSha512 => {
            let data_r =
                GuardPageSemantics::validate_span(view, args[0] as u32, args[1] as u32, 1)?;
            let exp_r = GuardPageSemantics::validate_legacy_ptr(view, args[2] as u32, 64)?;
            let digest = sha512_checked(&mem[data_r], backend)?;
            if digest.as_slice() != &mem[exp_r] {
                return Err(err_hash_mismatch());
            }
            None
        }
        IntrinsicId::Ripemd160 => {
            let data_r =
                GuardPageSemantics::validate_span(view, args[0] as u32, args[1] as u32, 1)?;
            let out_r = GuardPageSemantics::validate_legacy_ptr(view, args[2] as u32, 20)?;
            let digest = ripemd160_checked(&mem[data_r], backend)?;
            mem[out_r].copy_from_slice(&digest);
            None
        }
        IntrinsicId::AssertRipemd160 => {
            let data_r =
                GuardPageSemantics::validate_span(view, args[0] as u32, args[1] as u32, 1)?;
            let exp_r = GuardPageSemantics::validate_legacy_ptr(view, args[2] as u32, 20)?;
            let digest = ripemd160_checked(&mem[data_r], backend)?;
            if digest.as_slice() != &mem[exp_r] {
                return Err(err_hash_mismatch());
            }
            None
        }
        IntrinsicId::RecoverKey => {
            dispatch_recover_key(args, mem, view, &|| backend.num_supported_key_types())?
        }
        IntrinsicId::AssertRecoverKey => {
            dispatch_assert_recover_key(args, mem, view, &|| backend.num_supported_key_types())?
        }
        IntrinsicId::K1Recover => dispatch_k1_recover(args, mem, view)?,
        IntrinsicId::Sha3 => {
            // crypto.cpp:226-243: span<const char> input, span<char> output, int32_t keccak
            let in_r = GuardPageSemantics::validate_span(view, args[0] as u32, args[1] as u32, 1)?;
            let out_r = GuardPageSemantics::validate_span(view, args[2] as u32, args[3] as u32, 1)?;
            check_no_aliasing(&[&in_r, &out_r])?;
            let is_keccak = (args[4] as i32) == 1;
            let digest = sha3_256_checked(&mem[in_r], is_keccak, backend)?;
            let copy_len = out_r.len().min(digest.len());
            mem[out_r.start..out_r.start + copy_len].copy_from_slice(&digest[..copy_len]);
            None
        }
        IntrinsicId::Blake2F => {
            // crypto.cpp:196-224: rounds, state, message, t0, t1, final, out -> i32 (0=ok, -1=fail)
            let rounds = args[0] as u32;
            let state_r =
                GuardPageSemantics::validate_span(view, args[1] as u32, args[2] as u32, 1)?;
            let msg_r = GuardPageSemantics::validate_span(view, args[3] as u32, args[4] as u32, 1)?;
            let t0_r = GuardPageSemantics::validate_span(view, args[5] as u32, args[6] as u32, 1)?;
            let t1_r = GuardPageSemantics::validate_span(view, args[7] as u32, args[8] as u32, 1)?;
            let is_final = (args[9] as i32) == 1;
            let out_r =
                GuardPageSemantics::validate_span(view, args[10] as u32, args[11] as u32, 1)?;
            check_no_aliasing(&[&state_r, &msg_r, &t0_r, &t1_r, &out_r])?;
            match blake2_f_checked(
                rounds,
                &mem[state_r],
                &mem[msg_r],
                &mem[t0_r],
                &mem[t1_r],
                is_final,
                backend,
            )? {
                Some(res) if out_r.len() >= 64 => {
                    mem[out_r.start..out_r.start + 64].copy_from_slice(&res);
                    Some(0)
                }
                _ => Some(u64::from((-1i32) as u32)),
            }
        }
        IntrinsicId::ModExp => {
            dispatch_mod_exp(args, mem, view, &|| backend.is_speculative_block(), &|| {
                backend
                    .check_deadline()
                    .map_err(|_| HostError::DeadlineExceeded)
            })?
        }
        IntrinsicId::AltBn128Add => {
            let op1_r = GuardPageSemantics::validate_span(view, args[0] as u32, args[1] as u32, 1)?;
            let op2_r = GuardPageSemantics::validate_span(view, args[2] as u32, args[3] as u32, 1)?;
            let out_r = GuardPageSemantics::validate_span(view, args[4] as u32, args[5] as u32, 1)?;
            check_no_aliasing(&[&op1_r, &op2_r, &out_r])?;
            let mut tmp = [0u8; 64];
            let rc = if out_r.len() < 64 {
                -1
            } else {
                alt_bn128_add(&mem[op1_r], &mem[op2_r], &mut tmp)
            };
            if rc == 0 {
                mem[out_r.start..out_r.start + 64].copy_from_slice(&tmp);
            }
            Some(u64::from(rc as u32))
        }
        IntrinsicId::AltBn128Mul => {
            let pt_r = GuardPageSemantics::validate_span(view, args[0] as u32, args[1] as u32, 1)?;
            let sc_r = GuardPageSemantics::validate_span(view, args[2] as u32, args[3] as u32, 1)?;
            let out_r = GuardPageSemantics::validate_span(view, args[4] as u32, args[5] as u32, 1)?;
            check_no_aliasing(&[&pt_r, &sc_r, &out_r])?;
            let mut tmp = [0u8; 64];
            let rc = if out_r.len() < 64 {
                -1
            } else {
                alt_bn128_mul(&mem[pt_r], &mem[sc_r], &mut tmp)
            };
            if rc == 0 {
                mem[out_r.start..out_r.start + 64].copy_from_slice(&tmp);
            }
            Some(u64::from(rc as u32))
        }
        IntrinsicId::AltBn128Pair => dispatch_alt_bn128_pair(args, mem, view, &|| {
            backend
                .check_deadline()
                .map_err(|_| HostError::DeadlineExceeded)
        })?,
        IntrinsicId::BlsG1Add => {
            let op1_r = GuardPageSemantics::validate_span(view, args[0] as u32, args[1] as u32, 1)?;
            let op2_r = GuardPageSemantics::validate_span(view, args[2] as u32, args[3] as u32, 1)?;
            let out_r = GuardPageSemantics::validate_span(view, args[4] as u32, args[5] as u32, 1)?;
            check_no_aliasing(&[&op1_r, &op2_r, &out_r])?;
            let mut tmp = [0u8; 96];
            let rc = if out_r.len() != 96 {
                -1
            } else {
                bls_g1_add(&mem[op1_r], &mem[op2_r], &mut tmp)
            };
            if rc == 0 {
                mem[out_r].copy_from_slice(&tmp);
            }
            Some(u64::from(rc as u32))
        }
        IntrinsicId::BlsG2Add => {
            let op1_r = GuardPageSemantics::validate_span(view, args[0] as u32, args[1] as u32, 1)?;
            let op2_r = GuardPageSemantics::validate_span(view, args[2] as u32, args[3] as u32, 1)?;
            let out_r = GuardPageSemantics::validate_span(view, args[4] as u32, args[5] as u32, 1)?;
            check_no_aliasing(&[&op1_r, &op2_r, &out_r])?;
            let mut tmp = [0u8; 192];
            let rc = if out_r.len() != 192 {
                -1
            } else {
                bls_g2_add(&mem[op1_r], &mem[op2_r], &mut tmp)
            };
            if rc == 0 {
                mem[out_r].copy_from_slice(&tmp);
            }
            Some(u64::from(rc as u32))
        }
        IntrinsicId::BlsG1WeightedSum => {
            let pts_r = GuardPageSemantics::validate_span(view, args[0] as u32, args[1] as u32, 1)?;
            let scs_r = GuardPageSemantics::validate_span(view, args[2] as u32, args[3] as u32, 1)?;
            let n = args[4] as u32;
            let out_r = GuardPageSemantics::validate_span(view, args[5] as u32, args[6] as u32, 1)?;
            check_no_aliasing(&[&pts_r, &scs_r, &out_r])?;
            let mut tmp = [0u8; 96];
            let rc = if out_r.len() != 96 {
                -1
            } else {
                bls_g1_weighted_sum_in_memory(
                    backend.bls_count_size_check(),
                    accessible(mem, view),
                    pts_r,
                    scs_r,
                    n,
                    &mut tmp,
                    || {
                        backend
                            .check_deadline()
                            .map_err(|_| HostError::DeadlineExceeded)
                    },
                )?
            };
            if rc == 0 {
                mem[out_r].copy_from_slice(&tmp);
            }
            Some(u64::from(rc as u32))
        }
        IntrinsicId::BlsG2WeightedSum => {
            let pts_r = GuardPageSemantics::validate_span(view, args[0] as u32, args[1] as u32, 1)?;
            let scs_r = GuardPageSemantics::validate_span(view, args[2] as u32, args[3] as u32, 1)?;
            let n = args[4] as u32;
            let out_r = GuardPageSemantics::validate_span(view, args[5] as u32, args[6] as u32, 1)?;
            check_no_aliasing(&[&pts_r, &scs_r, &out_r])?;
            let mut tmp = [0u8; 192];
            let rc = if out_r.len() != 192 {
                -1
            } else {
                bls_g2_weighted_sum_in_memory(
                    backend.bls_count_size_check(),
                    accessible(mem, view),
                    pts_r,
                    scs_r,
                    n,
                    &mut tmp,
                    || {
                        backend
                            .check_deadline()
                            .map_err(|_| HostError::DeadlineExceeded)
                    },
                )?
            };
            if rc == 0 {
                mem[out_r].copy_from_slice(&tmp);
            }
            Some(u64::from(rc as u32))
        }
        IntrinsicId::BlsPairing => {
            let g1_r = GuardPageSemantics::validate_span(view, args[0] as u32, args[1] as u32, 1)?;
            let g2_r = GuardPageSemantics::validate_span(view, args[2] as u32, args[3] as u32, 1)?;
            let n = args[4] as u32;
            let out_r = GuardPageSemantics::validate_span(view, args[5] as u32, args[6] as u32, 1)?;
            check_no_aliasing(&[&g1_r, &g2_r, &out_r])?;
            let mut tmp = [0u8; 576];
            let rc = if out_r.len() != 576 {
                -1
            } else {
                bls_pairing_in_memory(
                    backend.bls_count_size_check(),
                    accessible(mem, view),
                    g1_r,
                    g2_r,
                    n,
                    &mut tmp,
                    || {
                        backend
                            .check_deadline()
                            .map_err(|_| HostError::DeadlineExceeded)
                    },
                )?
            };
            if rc == 0 {
                mem[out_r].copy_from_slice(&tmp);
            }
            Some(u64::from(rc as u32))
        }
        IntrinsicId::BlsG1Map => {
            let e_r = GuardPageSemantics::validate_span(view, args[0] as u32, args[1] as u32, 1)?;
            let out_r = GuardPageSemantics::validate_span(view, args[2] as u32, args[3] as u32, 1)?;
            check_no_aliasing(&[&e_r, &out_r])?;
            let mut tmp = [0u8; 96];
            let rc = if out_r.len() != 96 {
                -1
            } else {
                bls_g1_map(&mem[e_r], &mut tmp)
            };
            if rc == 0 {
                mem[out_r].copy_from_slice(&tmp);
            }
            Some(u64::from(rc as u32))
        }
        IntrinsicId::BlsG2Map => {
            let e_r = GuardPageSemantics::validate_span(view, args[0] as u32, args[1] as u32, 1)?;
            let out_r = GuardPageSemantics::validate_span(view, args[2] as u32, args[3] as u32, 1)?;
            check_no_aliasing(&[&e_r, &out_r])?;
            let mut tmp = [0u8; 192];
            let rc = if out_r.len() != 192 {
                -1
            } else {
                bls_g2_map(&mem[e_r], &mut tmp)
            };
            if rc == 0 {
                mem[out_r].copy_from_slice(&tmp);
            }
            Some(u64::from(rc as u32))
        }
        IntrinsicId::BlsFpMod => {
            let s_r = GuardPageSemantics::validate_span(view, args[0] as u32, args[1] as u32, 1)?;
            let out_r = GuardPageSemantics::validate_span(view, args[2] as u32, args[3] as u32, 1)?;
            check_no_aliasing(&[&s_r, &out_r])?;
            let mut tmp = [0u8; 48];
            let rc = if out_r.len() != 48 {
                -1
            } else {
                bls_fp_mod(&mem[s_r], &mut tmp)
            };
            if rc == 0 {
                mem[out_r].copy_from_slice(&tmp);
            }
            Some(u64::from(rc as u32))
        }
        IntrinsicId::BlsFpMul => {
            let op1_r = GuardPageSemantics::validate_span(view, args[0] as u32, args[1] as u32, 1)?;
            let op2_r = GuardPageSemantics::validate_span(view, args[2] as u32, args[3] as u32, 1)?;
            let out_r = GuardPageSemantics::validate_span(view, args[4] as u32, args[5] as u32, 1)?;
            check_no_aliasing(&[&op1_r, &op2_r, &out_r])?;
            let mut tmp = [0u8; 48];
            let rc = if out_r.len() != 48 {
                -1
            } else {
                bls_fp_mul(&mem[op1_r], &mem[op2_r], &mut tmp)
            };
            if rc == 0 {
                mem[out_r].copy_from_slice(&tmp);
            }
            Some(u64::from(rc as u32))
        }
        IntrinsicId::BlsFpExp => {
            let base_r =
                GuardPageSemantics::validate_span(view, args[0] as u32, args[1] as u32, 1)?;
            let exp_r = GuardPageSemantics::validate_span(view, args[2] as u32, args[3] as u32, 1)?;
            let out_r = GuardPageSemantics::validate_span(view, args[4] as u32, args[5] as u32, 1)?;
            check_no_aliasing(&[&base_r, &exp_r, &out_r])?;
            let mut tmp = [0u8; 48];
            let rc = if out_r.len() != 48 {
                -1
            } else {
                bls_fp_exp(&mem[base_r], &mem[exp_r], &mut tmp)
            };
            if rc == 0 {
                mem[out_r].copy_from_slice(&tmp);
            }
            Some(u64::from(rc as u32))
        }
        IntrinsicId::MldsaVerify => dispatch_mldsa_verify(args, mem, view, &|| {
            backend
                .check_deadline()
                .map_err(|_| HostError::DeadlineExceeded)
        })?,
        IntrinsicId::FndsaVerify => dispatch_fndsa_verify(args, mem, view, &|| {
            backend
                .check_deadline()
                .map_err(|_| HostError::DeadlineExceeded)
        })?,
        IntrinsicId::LmsVerify => dispatch_lms_verify(args, mem, view, &|| {
            backend
                .check_deadline()
                .map_err(|_| HostError::DeadlineExceeded)
        })?,
        _ => return Ok(None),
    };
    Ok(Some(res))
}

#[inline(never)]
fn dispatch_recover_key(
    args: &[u64],
    mem: &mut [u8],
    view: LinearMemoryView,
    num_supported_key_types: &dyn Fn() -> u32,
) -> Result<Option<u64>, HostError> {
    let dig_r = GuardPageSemantics::validate_legacy_ptr(view, args[0] as u32, 32)?;
    let sig_r = GuardPageSemantics::validate_span(view, args[1] as u32, args[2] as u32, 1)?;
    let pub_r = GuardPageSemantics::validate_span(view, args[3] as u32, args[4] as u32, 1)?;

    let mut dig_arr = [0u8; 32];
    dig_arr.copy_from_slice(&mem[dig_r]);
    let digest = Checksum256(dig_arr);

    let mut sig_reader = FcReader::new(&mem[sig_r]);
    let wire_sig = WireSignature::fc_decode(&mut sig_reader).map_err(|e| HostError::Crypto {
        reason: format!("invalid packed signature: {e}"),
    })?;
    let sig_which = wire_key_type_index(&wire_sig);
    if sig_which >= num_supported_key_types() {
        return Err(HostError::Crypto {
            reason: "Unactivated signature type used during recover_key".to_owned(),
        });
    }

    // Zero-heap-allocation stack path for K1/R1 (Spring crypto.cpp:72 passes
    // check_canonical = false / AllowNonCanonicalK1; packed key is always 34 bytes).
    match &wire_sig {
        WireSignature::K1(sig_bytes) => {
            let recovered = recover_k1(&digest, sig_bytes, CanonicalCheckMode::AllowNonCanonicalK1)
                .map_err(|e| HostError::Crypto {
                    reason: format!("recover_key failed: {e}"),
                })?;
            if pub_r.len() < 34 {
                return Err(HostError::Crypto {
                    reason: "destination buffer too small for recovered public key".to_owned(),
                });
            }
            mem[pub_r.start] = 0;
            mem[pub_r.start + 1..pub_r.start + 34].copy_from_slice(&recovered);
            Ok(Some(34))
        }
        WireSignature::R1(sig_bytes) => {
            let recovered = recover_r1(&digest, sig_bytes).map_err(|e| HostError::Crypto {
                reason: format!("recover_key failed: {e}"),
            })?;
            if pub_r.len() < 34 {
                return Err(HostError::Crypto {
                    reason: "destination buffer too small for recovered public key".to_owned(),
                });
            }
            mem[pub_r.start] = 1;
            mem[pub_r.start + 1..pub_r.start + 34].copy_from_slice(&recovered);
            Ok(Some(34))
        }
        _ => {
            let sig = Signature::try_from(&wire_sig).map_err(|e| HostError::Crypto {
                reason: format!("convert signature: {e}"),
            })?;
            let recovered = DefaultCryptoBackend
                .recover_key(&digest, &sig, CanonicalCheckMode::AllowNonCanonicalK1)
                .map_err(|e| HostError::Crypto {
                    reason: format!("recover_key failed: {e}"),
                })?;
            let packed = match &recovered {
                // Spring packs the recovered WebAuthn key as it is (crypto.cpp:77). Its
                // "non empty rpid" rule belongs to unpacking a key
                // (elliptic_webauthn.hpp:55-63), so it must not run on this path: an origin
                // of `https://` or `https://:port` recovers a key with an empty relying
                // party ID, and the call returns it.
                PublicKey::WebAuthn(key) => {
                    let mut packed = Vec::with_capacity(1 + key.len());
                    packed.push(sig_which as u8);
                    packed.extend_from_slice(key);
                    packed
                }
                other => {
                    let wire_pk = public_key_to_wire(other)?;
                    let mut w = FcWriter::new();
                    wire_pk.fc_encode(&mut w).map_err(|e| HostError::Crypto {
                        reason: format!("pack recovered key: {e}"),
                    })?;
                    w.into_bytes()
                }
            };

            // Exact Spring crypto.cpp:75-90 destination buffer sizing rules:
            // - Key types >= 2 (WebAuthn): require pub_len >= 33, copy min(pub_len, packed.len()), return packed.len()
            // - Key types 0, 1 (K1/R1): packed is 34 bytes (1-byte variant tag + 33-byte key); must fit in pub_len!
            if sig_which >= 2 {
                if pub_r.len() < 33 {
                    return Err(HostError::Crypto {
                        reason:
                            "destination buffer must at least be able to hold an ECC public key"
                                .to_owned(),
                    });
                }
                let copy_len = pub_r.len().min(packed.len());
                mem[pub_r.start..pub_r.start + copy_len].copy_from_slice(&packed[..copy_len]);
                Ok(Some(u64::from(packed.len() as u32)))
            } else {
                if pub_r.len() < packed.len() {
                    return Err(HostError::Crypto {
                        reason: "destination buffer too small for recovered public key".to_owned(),
                    });
                }
                mem[pub_r.start..pub_r.start + packed.len()].copy_from_slice(&packed);
                Ok(Some(u64::from(packed.len() as u32)))
            }
        }
    }
}

#[inline(never)]
fn dispatch_assert_recover_key(
    args: &[u64],
    mem: &[u8],
    view: LinearMemoryView,
    num_supported_key_types: &dyn Fn() -> u32,
) -> Result<Option<u64>, HostError> {
    let dig_r = GuardPageSemantics::validate_legacy_ptr(view, args[0] as u32, 32)?;
    let sig_r = GuardPageSemantics::validate_span(view, args[1] as u32, args[2] as u32, 1)?;
    let pub_r = GuardPageSemantics::validate_span(view, args[3] as u32, args[4] as u32, 1)?;

    let mut dig_arr = [0u8; 32];
    dig_arr.copy_from_slice(&mem[dig_r]);
    let digest = Checksum256(dig_arr);

    let mut sig_reader = FcReader::new(&mem[sig_r]);
    let wire_sig = WireSignature::fc_decode(&mut sig_reader).map_err(|e| HostError::Crypto {
        reason: format!("invalid packed signature: {e}"),
    })?;
    let mut pub_reader = FcReader::new(&mem[pub_r]);
    let wire_pub = WirePublicKey::fc_decode(&mut pub_reader).map_err(|e| HostError::Crypto {
        reason: format!("invalid packed public key: {e}"),
    })?;
    if wire_key_type_index(&wire_sig) >= num_supported_key_types() {
        return Err(HostError::Crypto {
            reason: "Unactivated signature type used during assert_recover_key".to_owned(),
        });
    }
    if wire_pubkey_type_index(&wire_pub) >= num_supported_key_types() {
        return Err(HostError::Crypto {
            reason: "Unactivated key type used when creating assert_recover_key".to_owned(),
        });
    }
    match (&wire_sig, &wire_pub) {
        (WireSignature::K1(sig_bytes), WirePublicKey::K1(exp_bytes)) => {
            let recovered = recover_k1(&digest, sig_bytes, CanonicalCheckMode::AllowNonCanonicalK1)
                .map_err(|e| HostError::Crypto {
                    reason: format!("assert_recover_key failed: {e}"),
                })?;
            if &recovered != exp_bytes {
                return Err(HostError::Crypto {
                    reason: "Error expected key different than recovered key".to_owned(),
                });
            }
        }
        (WireSignature::R1(sig_bytes), WirePublicKey::R1(exp_bytes)) => {
            let recovered = recover_r1(&digest, sig_bytes).map_err(|e| HostError::Crypto {
                reason: format!("assert_recover_key failed: {e}"),
            })?;
            if &recovered != exp_bytes {
                return Err(HostError::Crypto {
                    reason: "Error expected key different than recovered key".to_owned(),
                });
            }
        }
        _ => {
            let sig = Signature::try_from(&wire_sig).map_err(|e| HostError::Crypto {
                reason: e.to_string(),
            })?;
            let expected_pk = PublicKey::try_from(&wire_pub).map_err(|e| HostError::Crypto {
                reason: e.to_string(),
            })?;
            let recovered = DefaultCryptoBackend
                .recover_key(&digest, &sig, CanonicalCheckMode::AllowNonCanonicalK1)
                .map_err(|e| HostError::Crypto {
                    reason: format!("assert_recover_key failed: {e}"),
                })?;
            if recovered != expected_pk {
                return Err(HostError::Crypto {
                    reason: "Error expected key different than recovered key".to_owned(),
                });
            }
        }
    }
    Ok(None)
}

#[inline(never)]
fn dispatch_k1_recover(
    args: &[u64],
    mem: &mut [u8],
    view: LinearMemoryView,
) -> Result<Option<u64>, HostError> {
    // crypto.cpp:245-261: span<const char> sig, span<const char> digest, span<char> pub -> i32 (0=ok, -1=fail)
    let sig_r = GuardPageSemantics::validate_span(view, args[0] as u32, args[1] as u32, 1)?;
    let dig_r = GuardPageSemantics::validate_span(view, args[2] as u32, args[3] as u32, 1)?;
    let pub_r = GuardPageSemantics::validate_span(view, args[4] as u32, args[5] as u32, 1)?;
    check_no_aliasing(&[&sig_r, &dig_r, &pub_r])?;
    if sig_r.len() != 65 || dig_r.len() != 32 || pub_r.len() < 65 {
        return Ok(Some(u64::from((-1i32) as u32)));
    }
    let mut dig_arr = [0u8; 32];
    dig_arr.copy_from_slice(&mem[dig_r]);
    match recover_k1_uncompressed(&Checksum256(dig_arr), &mem[sig_r]) {
        Ok(uncompressed) => {
            mem[pub_r.start..pub_r.start + 65].copy_from_slice(&uncompressed);
            Ok(Some(0))
        }
        Err(_) => Ok(Some(u64::from((-1i32) as u32))),
    }
}

#[inline(never)]
fn dispatch_mod_exp(
    args: &[u64],
    mem: &mut [u8],
    view: LinearMemoryView,
    is_speculative_block: &dyn Fn() -> bool,
    check_deadline: &dyn Fn() -> Result<(), HostError>,
) -> Result<Option<u64>, HostError> {
    // crypto.cpp:156-194: base, exp, modulus, out -> i32 (0=ok, -1=fail)
    let base_r = GuardPageSemantics::validate_span(view, args[0] as u32, args[1] as u32, 1)?;
    let exp_r = GuardPageSemantics::validate_span(view, args[2] as u32, args[3] as u32, 1)?;
    let mod_r = GuardPageSemantics::validate_span(view, args[4] as u32, args[5] as u32, 1)?;
    let out_r = GuardPageSemantics::validate_span(view, args[6] as u32, args[7] as u32, 1)?;
    check_no_aliasing(&[&base_r, &exp_r, &mod_r, &out_r])?;
    match mod_exp_checked_impl(
        &mem[base_r],
        &mem[exp_r],
        &mem[mod_r],
        is_speculative_block(),
        check_deadline,
    )? {
        Some(res) if out_r.len() >= res.len() => {
            mem[out_r.start..out_r.start + res.len()].copy_from_slice(&res);
            Ok(Some(0))
        }
        _ => Ok(Some(u64::from((-1i32) as u32))),
    }
}

#[inline(never)]
fn dispatch_alt_bn128_pair(
    args: &[u64],
    mem: &[u8],
    view: LinearMemoryView,
    check_deadline: &dyn Fn() -> Result<(), HostError>,
) -> Result<Option<u64>, HostError> {
    let pairs_r = GuardPageSemantics::validate_span(view, args[0] as u32, args[1] as u32, 1)?;
    let rc = alt_bn128_pair(&mem[pairs_r], check_deadline)?;
    Ok(Some(u64::from(rc as u32)))
}

#[inline(never)]
fn dispatch_mldsa_verify(
    args: &[u64],
    mem: &[u8],
    view: LinearMemoryView,
    check_deadline: &dyn Fn() -> Result<(), HostError>,
) -> Result<Option<u64>, HostError> {
    // Cross-client FIPS 204 pure ML-DSA verification (Algorithm 3 with context string),
    // aligned bit-for-bit with Spring C++ (`alcor-chain` `MLDSA_VERIFY`):
    //   env.mldsa_verify(msg_ptr, msg_len, ctx_ptr, ctx_len,
    //                    sig_ptr, sig_len, pub_ptr, pub_len) -> i32
    //
    // Parameter set follows strictly from raw FIPS 204 Table 2 sizes (no key_hint):
    //   - ML-DSA-44: 1312 B pub / 2420 B sig
    //   - ML-DSA-65: 1952 B pub / 3309 B sig
    //   - ML-DSA-87: 2592 B pub / 4627 B sig
    //
    // Consensus rules:
    //   - Span bounds checked via GuardPageSemantics::validate_span (OOB or missing
    //     memory traps, including len==0 with ptr > mem_len).
    //   - Non-empty overlapping spans trap (`core_precondition` / `check_no_aliasing`).
    //   - Returns `0` if valid, `-1` if invalid, wrong sizes, `ctx_len > 255`, or
    //     `msg_len > 64 KiB` (never traps on oversized msg/ctx or mismatched sizes).
    if args.len() < 8 {
        return Err(err_wrong_arity("mldsa_verify", 8, args.len()));
    }
    let msg_r = GuardPageSemantics::validate_span(view, args[0] as u32, args[1] as u32, 1)?;
    let ctx_r = GuardPageSemantics::validate_span(view, args[2] as u32, args[3] as u32, 1)?;
    let sig_r = GuardPageSemantics::validate_span(view, args[4] as u32, args[5] as u32, 1)?;
    let pub_r = GuardPageSemantics::validate_span(view, args[6] as u32, args[7] as u32, 1)?;
    check_no_aliasing(&[&msg_r, &ctx_r, &sig_r, &pub_r])?;
    if msg_r.len() > MAX_PQ_VERIFY_MESSAGE_LEN || ctx_r.len() > MLDSA_MAX_CONTEXT_LEN {
        return Ok(Some(u64::from((-1i32) as u32)));
    }
    let valid_dims = matches!(
        (pub_r.len(), sig_r.len()),
        (MLDSA44_PUBLIC_KEY_LEN, MLDSA44_SIGNATURE_LEN)
            | (MLDSA65_PUBLIC_KEY_LEN, MLDSA65_SIGNATURE_LEN)
            | (MLDSA87_PUBLIC_KEY_LEN, MLDSA87_SIGNATURE_LEN)
    );
    if !valid_dims {
        return Ok(Some(u64::from((-1i32) as u32)));
    }
    let ok = mldsa_fips204_verify_bytes(&mem[pub_r], &mem[msg_r], &mem[ctx_r], &mem[sig_r])
        .unwrap_or(false);
    check_deadline()?;
    Ok(Some(if ok { 0 } else { u64::from((-1i32) as u32) }))
}

#[inline(never)]
fn dispatch_fndsa_verify(
    args: &[u64],
    mem: &[u8],
    view: LinearMemoryView,
    check_deadline: &dyn Fn() -> Result<(), HostError>,
) -> Result<Option<u64>, HostError> {
    // Draft FIPS 206 FN-DSA-512 (897 B pk / 666 or 698 B sig) & FN-DSA-1024 (1793 B pk / 1280 or 1312 B sig):
    // env.fndsa_verify(msg_ptr, msg_len, sig_ptr, sig_len, pk_ptr, pk_len) -> i32
    // Returns 1 if valid, 0 if invalid; traps on out-of-bounds memory or DoS cap breach.
    let msg_r = GuardPageSemantics::validate_span(view, args[0] as u32, args[1] as u32, 1)?;
    let sig_r = GuardPageSemantics::validate_span(view, args[2] as u32, args[3] as u32, 1)?;
    let pk_r = GuardPageSemantics::validate_span(view, args[4] as u32, args[5] as u32, 1)?;
    // Spring `core_precondition`: no two non-empty spans may overlap, read-only or not.
    check_no_aliasing(&[&msg_r, &sig_r, &pk_r])?;
    if msg_r.len() > MAX_PQ_VERIFY_MESSAGE_LEN {
        return Err(err_msg_cap(
            "fndsa_verify",
            msg_r.len(),
            MAX_PQ_VERIFY_MESSAGE_LEN,
        ));
    }
    check_deadline()?;
    let valid_dims = match pk_r.len() {
        FNDSA512_PUBLIC_KEY_LEN => {
            sig_r.len() == FNDSA512_SIGNATURE_LEN
                || sig_r.len() == FNDSA512_WIRE_SIGNATURE_PAYLOAD_LEN
        }
        FNDSA1024_PUBLIC_KEY_LEN => {
            sig_r.len() == FNDSA1024_SIGNATURE_LEN
                || sig_r.len() == FNDSA1024_WIRE_SIGNATURE_PAYLOAD_LEN
        }
        _ => false,
    };
    if !valid_dims {
        Ok(Some(0))
    } else {
        let ok = fndsa_verify_bytes(&mem[pk_r], &mem[msg_r], &mem[sig_r]).unwrap_or(false);
        Ok(Some(u64::from(ok)))
    }
}

#[inline(never)]
fn dispatch_lms_verify(
    args: &[u64],
    mem: &[u8],
    view: LinearMemoryView,
    check_deadline: &dyn Fn() -> Result<(), HostError>,
) -> Result<Option<u64>, HostError> {
    // CNSA 2.0 RFC 8554 / SP 800-208 LMS/HSS verification:
    // env.lms_verify(msg_ptr, msg_len, sig_ptr, sig_len, pk_ptr, pk_len) -> i32
    // Returns 1 if valid, 0 if invalid; traps on out-of-bounds memory or DoS cap breach.
    let msg_r = GuardPageSemantics::validate_span(view, args[0] as u32, args[1] as u32, 1)?;
    let sig_r = GuardPageSemantics::validate_span(view, args[2] as u32, args[3] as u32, 1)?;
    let pk_r = GuardPageSemantics::validate_span(view, args[4] as u32, args[5] as u32, 1)?;
    // Spring `core_precondition`: no two non-empty spans may overlap, read-only or not.
    check_no_aliasing(&[&msg_r, &sig_r, &pk_r])?;
    if msg_r.len() > MAX_PQ_VERIFY_MESSAGE_LEN {
        return Err(err_msg_cap(
            "lms_verify",
            msg_r.len(),
            MAX_PQ_VERIFY_MESSAGE_LEN,
        ));
    }
    if sig_r.len() > MAX_WIRE_LMS_SIGNATURE_LEN {
        return Err(HostError::Crypto {
            reason: format!(
                "lms_verify signature length {} exceeds cap {MAX_WIRE_LMS_SIGNATURE_LEN}",
                sig_r.len()
            ),
        });
    }
    if pk_r.len() > MAX_WIRE_LMS_HSS_PUBLIC_KEY_LEN {
        return Err(HostError::Crypto {
            reason: format!(
                "lms_verify public key length {} exceeds cap {MAX_WIRE_LMS_HSS_PUBLIC_KEY_LEN}",
                pk_r.len()
            ),
        });
    }
    check_deadline()?;
    let ok = lms_verify_bytes(&mem[pk_r], &mem[msg_r], &mem[sig_r]).unwrap_or(false);
    Ok(Some(u64::from(ok)))
}

/// Direct numeric-ID dispatch helper for `env.ed25519_verify` (zero per-call string matching).
///
/// Callers MUST verify activation gating before invoking this dispatcher (enforced by
/// [`crate::HostRuntime`]).
#[inline]
pub(crate) fn dispatch_ed25519_verify<B: HostBackend>(
    args: &[u64],
    mem: &[u8],
    view: LinearMemoryView,
    backend: &B,
) -> Result<Option<u64>, HostError> {
    if args.len() < 6 {
        return Err(err_wrong_arity("ed25519_verify", 6, args.len()));
    }
    let first_r = GuardPageSemantics::validate_span(view, args[0] as u32, args[1] as u32, 1)?;
    let sig_r = GuardPageSemantics::validate_span(view, args[2] as u32, args[3] as u32, 1)?;
    let pub_r = GuardPageSemantics::validate_span(view, args[4] as u32, args[5] as u32, 1)?;
    check_no_aliasing(&[&first_r, &sig_r, &pub_r])?;
    if sig_r.len() != ED25519_SIGNATURE_LEN
        || pub_r.len() != ED25519_PUBLIC_KEY_LEN
        || first_r.len() > MAX_MODERN_CRYPTO_MESSAGE_LEN
    {
        return Ok(Some(u64::from((-1i32) as u32)));
    }
    let ok = verify_ed25519(&mem[pub_r], &mem[first_r], &mem[sig_r]).unwrap_or(false);
    backend
        .check_deadline()
        .map_err(|_| HostError::DeadlineExceeded)?;
    Ok(Some(if ok { 0 } else { u64::from((-1i32) as u32) }))
}

/// Direct numeric-ID dispatch helper for `env.schnorr_bip340_verify` (zero per-call string matching).
#[inline]
pub(crate) fn dispatch_schnorr_bip340_verify<B: HostBackend>(
    args: &[u64],
    mem: &[u8],
    view: LinearMemoryView,
    backend: &B,
) -> Result<Option<u64>, HostError> {
    if args.len() < 6 {
        return Err(err_wrong_arity("schnorr_bip340_verify", 6, args.len()));
    }
    let first_r = GuardPageSemantics::validate_span(view, args[0] as u32, args[1] as u32, 1)?;
    let sig_r = GuardPageSemantics::validate_span(view, args[2] as u32, args[3] as u32, 1)?;
    let pub_r = GuardPageSemantics::validate_span(view, args[4] as u32, args[5] as u32, 1)?;
    // Spring `core_precondition`: no two non-empty spans may overlap, read-only or not.
    check_no_aliasing(&[&first_r, &sig_r, &pub_r])?;
    if first_r.len() > MAX_MODERN_CRYPTO_MESSAGE_LEN {
        return Err(err_msg_cap(
            "schnorr_bip340_verify",
            first_r.len(),
            MAX_MODERN_CRYPTO_MESSAGE_LEN,
        ));
    }
    backend
        .check_deadline()
        .map_err(|_| HostError::DeadlineExceeded)?;
    let ok = if sig_r.len() != BIP340_SIGNATURE_LEN || pub_r.len() != BIP340_PUBLIC_KEY_LEN {
        false
    } else {
        verify_schnorr_bip340(&mem[pub_r], &mem[first_r], &mem[sig_r]).unwrap_or(false)
    };
    Ok(Some(u64::from(ok)))
}

/// Direct numeric-ID dispatch helper for `env.p256_verify` (zero per-call string matching).
///
/// Returns `0` on a valid signature and `-1` otherwise, like `ed25519_verify` and
/// ModernCryptoV2.
#[inline]
pub(crate) fn dispatch_p256_verify<B: HostBackend>(
    args: &[u64],
    mem: &[u8],
    view: LinearMemoryView,
    backend: &B,
) -> Result<Option<u64>, HostError> {
    if args.len() < 6 {
        return Err(err_wrong_arity("p256_verify", 6, args.len()));
    }
    let first_r = GuardPageSemantics::validate_span(view, args[0] as u32, args[1] as u32, 1)?;
    let sig_r = GuardPageSemantics::validate_span(view, args[2] as u32, args[3] as u32, 1)?;
    let pub_r = GuardPageSemantics::validate_span(view, args[4] as u32, args[5] as u32, 1)?;
    // Spring `core_precondition`: no two non-empty spans may overlap, read-only or not.
    check_no_aliasing(&[&first_r, &sig_r, &pub_r])?;
    backend
        .check_deadline()
        .map_err(|_| HostError::DeadlineExceeded)?;
    let ok = if first_r.len() != P256_DIGEST_LEN
        || sig_r.len() != P256_SIGNATURE_LEN
        || (pub_r.len() != P256_COMPRESSED_PUBLIC_KEY_LEN
            && pub_r.len() != P256_UNCOMPRESSED_PUBLIC_KEY_LEN)
    {
        false
    } else {
        verify_p256_ecdsa(&mem[pub_r], &mem[first_r], &mem[sig_r]).unwrap_or(false)
    };
    Ok(Some(if ok { 0 } else { u64::from((-1i32) as u32) }))
}

/// Dispatches cross-chain cryptographic verification intrinsics
/// (`ed25519_verify`, `schnorr_bip340_verify`, `p256_verify`).
///
/// Callers MUST verify activation gating before invoking this dispatcher (enforced by
/// [`crate::HostRuntime`]).
///
/// Semantics:
/// - `ed25519_verify(msg_ptr, msg_len, sig_ptr, sig_len, pub_ptr, pub_len) -> i32`:
///   aligned bit-for-bit with Spring C++ (`crypto.cpp:228-235`):
///   enforces `core_precondition` no-aliasing on non-empty spans, returns **`0`** on a valid
///   strict Ed25519 signature and **`-1`** (`u64::from((-1i32) as u32)`) on invalid signature,
///   wrong sizes, small-order/non-canonical encodings, or `msg_len > 64 KiB` (never traps on
///   oversized messages).
/// - `p256_verify(digest_ptr, 32, sig_ptr, 64, pub_ptr, 33 | 65) -> i32`: returns **`0`** on a
///   valid signature (high `s` included, as in RIP-7212) and **`-1`** on an invalid signature,
///   wrong sizes or an off-curve key; traps on OOB pointers and overlapping spans.
/// - `schnorr_bip340_verify`:
///   returns `1` on valid, `0` on invalid/wrong-length/off-curve, and traps on OOB pointers
///   or an oversized message buffer (`> 64 KiB`).
#[inline(never)]
pub fn try_dispatch_modern_crypto<B: HostBackend>(
    symbol: &str,
    args: &[u64],
    mem: &[u8],
    view: LinearMemoryView,
    backend: &B,
) -> Result<Option<Option<u64>>, HostError> {
    match symbol {
        "ed25519_verify" => dispatch_ed25519_verify(args, mem, view, backend).map(Some),
        "schnorr_bip340_verify" => {
            dispatch_schnorr_bip340_verify(args, mem, view, backend).map(Some)
        }
        "p256_verify" => dispatch_p256_verify(args, mem, view, backend).map(Some),
        _ => Ok(None),
    }
}

// =============================================================================
// Pure-Rust FIPS-202 SHA3-256 / Keccak-256 (`sha3`)
// =============================================================================

const KECCAK_RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

const KECCAK_RHO: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

const KECCAK_PI: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

fn keccak_f1600(st: &mut [u64; 25]) {
    for &rc in &KECCAK_RC {
        // Theta
        let mut bc = [0u64; 5];
        for i in 0..5 {
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        }
        for i in 0..5 {
            let t = bc[(i + 4) % 5] ^ bc[(i + 1) % 5].rotate_left(1);
            for j in (0..25).step_by(5) {
                st[j + i] ^= t;
            }
        }
        // Rho and Pi
        let mut t = st[1];
        for i in 0..24 {
            let j = KECCAK_PI[i];
            let tmp = st[j];
            st[j] = t.rotate_left(KECCAK_RHO[i]);
            t = tmp;
        }
        // Chi
        for j in (0..25).step_by(5) {
            let b0 = st[j];
            let b1 = st[j + 1];
            let b2 = st[j + 2];
            let b3 = st[j + 3];
            let b4 = st[j + 4];
            st[j] = b0 ^ ((!b1) & b2);
            st[j + 1] = b1 ^ ((!b2) & b3);
            st[j + 2] = b2 ^ ((!b3) & b4);
            st[j + 3] = b3 ^ ((!b4) & b0);
            st[j + 4] = b4 ^ ((!b0) & b1);
        }
        // Iota
        st[0] ^= rc;
    }
}

/// Pure-Rust SHA3-256 (`is_keccak == false`, pad `0x06`) / Keccak-256 (`is_keccak == true`,
/// pad `0x01`) with periodic `check_deadline` matching Spring `crypto.cpp:226-243`.
pub fn sha3_256_checked<B: HostBackend>(
    data: &[u8],
    is_keccak: bool,
    backend: &B,
) -> Result<[u8; 32], HostError> {
    const RATE: usize = 136; // (1600 - 2*256) / 8
    const BLOCKS_PER_CHECK: usize = HASH_CHECKTIME_CHUNK / RATE; // 7 blocks = 952 bytes <= 1024
    let mut st = [0u64; 25];
    let (blocks, rem) = data.as_chunks::<RATE>();
    let mut blocks_since_check = 0usize;

    for blk in blocks {
        for (i, chunk) in blk.as_chunks::<8>().0.iter().enumerate() {
            st[i] ^= u64::from_le_bytes(*chunk);
        }
        keccak_f1600(&mut st);
        blocks_since_check += 1;
        if blocks_since_check >= BLOCKS_PER_CHECK {
            blocks_since_check = 0;
            backend
                .check_deadline()
                .map_err(|_| HostError::DeadlineExceeded)?;
        }
    }

    // Domain separation padding: 0x01 for Keccak-256, 0x06 for NIST SHA3-256.
    let mut buf = [0u8; RATE];
    buf[..rem.len()].copy_from_slice(rem);
    buf[rem.len()] = if is_keccak { 0x01 } else { 0x06 };
    buf[RATE - 1] |= 0x80;
    for (i, chunk) in buf.as_chunks::<8>().0.iter().enumerate() {
        st[i] ^= u64::from_le_bytes(*chunk);
    }
    keccak_f1600(&mut st);

    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..i * 8 + 8].copy_from_slice(&st[i].to_le_bytes());
    }
    Ok(out)
}

// =============================================================================
// Pure-Rust EIP-152 BLAKE2b Compression Function (`blake2_f`)
// =============================================================================

pub(crate) const BLAKE2B_IV: [u64; 8] = [
    0x6a09_e667_f3bc_c908,
    0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b,
    0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1,
    0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b,
    0x5be0_cd19_137e_2179,
];

pub(crate) const BLAKE2B_SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

#[inline]
pub(crate) fn blake2_g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

/// Pure-Rust EIP-152 `blake2_f` compression matching Spring `libfc/src/crypto/blake2.cpp`.
pub fn blake2_f_checked<B: HostBackend>(
    rounds: u32,
    state: &[u8],
    message: &[u8],
    t0_offset: &[u8],
    t1_offset: &[u8],
    is_final: bool,
    backend: &B,
) -> Result<Option<[u8; 64]>, HostError> {
    if state.len() != 64 || message.len() != 128 || t0_offset.len() != 8 || t1_offset.len() != 8 {
        return Ok(None);
    }
    let mut h = [0u64; 8];
    for i in 0..8 {
        h[i] = u64::from_le_bytes(state[i * 8..i * 8 + 8].try_into().expect("8B"));
    }
    let mut m = [0u64; 16];
    for i in 0..16 {
        m[i] = u64::from_le_bytes(message[i * 8..i * 8 + 8].try_into().expect("8B"));
    }
    let t0 = u64::from_le_bytes(t0_offset.try_into().expect("8B"));
    let t1 = u64::from_le_bytes(t1_offset.try_into().expect("8B"));

    let mut v = [0u64; 16];
    v[..8].copy_from_slice(&h);
    v[8..16].copy_from_slice(&BLAKE2B_IV);
    v[12] ^= t0;
    v[13] ^= t1;
    if is_final {
        v[14] = !v[14];
    }

    for r in 0..rounds {
        let s = &BLAKE2B_SIGMA[(r % 10) as usize];
        blake2_g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
        blake2_g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
        blake2_g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
        blake2_g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
        blake2_g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
        blake2_g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        blake2_g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
        blake2_g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        if r % 100 == 99 {
            backend
                .check_deadline()
                .map_err(|_| HostError::DeadlineExceeded)?;
        }
    }

    let mut out = [0u8; 64];
    for i in 0..8 {
        let word = h[i] ^ v[i] ^ v[i + 8];
        out[i * 8..i * 8 + 8].copy_from_slice(&word.to_le_bytes());
    }
    Ok(Some(out))
}

// =============================================================================
// Pure-Rust EIP-198 Modular Exponentiation (`mod_exp`)
// =============================================================================

/// Exact Spring `ceil_log2` helper (`libraries/chain/webassembly/crypto.cpp:15-21`).
const fn ceil_log2(n: u32) -> u32 {
    if n <= 1 {
        0
    } else {
        32 - (n - 1).leading_zeros()
    }
}

/// Fast-path thresholds below which a single `BigUint::modpow` finishes in sub-millisecond time.
const MODPOW_FAST_SMALL_EXP_BITS: u64 = 64;
const MODPOW_FAST_SMALL_EXP_MOD_BITS: u64 = 4096;
const MODPOW_FAST_MEDIUM_EXP_BITS: u64 = 256;
const MODPOW_FAST_MEDIUM_MOD_BITS: u64 = 512;

/// Above this modulus bit-width, switch from 4-bit windowed to 1-bit binary square-and-multiply
/// so we pay zero table-precomputation cost and poll `check_deadline()` before every single
/// squaring/multiplication.
const MODPOW_BINARY_MOD_BITS_THRESHOLD: u64 = 4096;

/// Deadline-aware MSB-first 1-bit binary square-and-multiply modular exponentiation
/// (`b_red^exp mod modulus`, requiring `modulus > 1`, `exp > 0`, `b_red < modulus`).
fn modpow_binary_with_deadline(
    b_red: &BigUint,
    exp: &BigUint,
    modulus: &BigUint,
    check_deadline: &dyn Fn() -> Result<(), HostError>,
) -> Result<BigUint, HostError> {
    let e_bytes = exp.to_bytes_be();
    let mut acc = BigUint::from(1u8);
    let mut started = false;
    for byte in e_bytes {
        for shift in (0..8).rev() {
            let bit = ((byte >> shift) & 1) != 0;
            if !started {
                if !bit {
                    continue;
                }
                acc = b_red.clone();
                started = true;
            } else {
                check_deadline()?;
                acc = (&acc * &acc) % modulus;
                if bit {
                    check_deadline()?;
                    acc = (&acc * b_red) % modulus;
                }
            }
        }
    }
    Ok(acc)
}

/// Deadline-aware MSB-first 4-bit fixed-window modular exponentiation
/// (`b_red^exp mod modulus`, requiring `modulus > 1`, `exp > 0`, `b_red < modulus`).
fn modpow_window4_with_deadline(
    b_red: &BigUint,
    exp: &BigUint,
    modulus: &BigUint,
    check_deadline: &dyn Fn() -> Result<(), HostError>,
) -> Result<BigUint, HostError> {
    let mut table: Vec<BigUint> = Vec::with_capacity(16);
    table.push(BigUint::from(1u8));
    table.push(b_red.clone());
    for i in 2..16 {
        check_deadline()?;
        let next = (&table[i - 1] * b_red) % modulus;
        table.push(next);
    }

    let check_stride: usize = if modulus.bits() >= 1024 { 1 } else { 4 };
    let e_bytes = exp.to_bytes_be();
    let mut acc = BigUint::from(1u8);
    let mut started = false;
    let mut nibbles_since_check = 0usize;

    for byte in e_bytes {
        for nib in [(byte >> 4) & 0x0f, byte & 0x0f] {
            if !started {
                if nib == 0 {
                    continue;
                }
                acc = table[usize::from(nib)].clone();
                started = true;
            } else {
                nibbles_since_check += 1;
                if nibbles_since_check >= check_stride {
                    nibbles_since_check = 0;
                    check_deadline()?;
                }
                for _ in 0..4 {
                    acc = (&acc * &acc) % modulus;
                }
                if nib != 0 {
                    acc = (&acc * &table[usize::from(nib)]) % modulus;
                }
            }
        }
    }
    Ok(acc)
}

/// Computes `base^exp mod modulus` (`modulus > 1`, `exp > 0`), using `BigUint::modpow` directly
/// for small fast-path inputs and polling `check_deadline` periodically on large
/// inputs so a single `mod_exp` host call can never stall a block producer or validator past
/// its transaction deadline.
#[inline(never)]
pub(crate) fn modpow_with_deadline(
    base: &BigUint,
    exp: &BigUint,
    modulus: &BigUint,
    check_deadline: &dyn Fn() -> Result<(), HostError>,
) -> Result<BigUint, HostError> {
    let e_bits = exp.bits();
    let m_bits = modulus.bits();
    if (e_bits <= MODPOW_FAST_SMALL_EXP_BITS && m_bits <= MODPOW_FAST_SMALL_EXP_MOD_BITS)
        || (e_bits <= MODPOW_FAST_MEDIUM_EXP_BITS && m_bits <= MODPOW_FAST_MEDIUM_MOD_BITS)
    {
        check_deadline()?;
        return Ok(base.modpow(exp, modulus));
    }

    check_deadline()?;
    let b_red = base % modulus;
    if b_red == BigUint::ZERO {
        return Ok(BigUint::ZERO);
    }
    let one = BigUint::from(1u8);
    if b_red == one {
        return Ok(one);
    }

    if m_bits >= MODPOW_BINARY_MOD_BITS_THRESHOLD {
        modpow_binary_with_deadline(&b_red, exp, modulus, check_deadline)
    } else {
        modpow_window4_with_deadline(&b_red, exp, modulus, check_deadline)
    }
}

/// Pure-Rust big-endian arbitrary-precision modular exponentiation (`base^exp mod modulus`)
/// matching Spring `libfc/src/crypto/modular_arithmetic.cpp:7-45` and speculative production
/// guards in `libraries/chain/webassembly/crypto.cpp:160-176`:
/// - During speculative block production (`backend.is_speculative_block()`), rejects when
///   `max(base.len(), modulus.len()) < exp.len()` or
///   `5 * ceil_log2(exp.len()) + 8 * ceil_log2(max(base.len(), modulus.len())) > 106`.
/// - Empty `modulus` -> `None` (`-1`).
/// - All-zero `modulus` -> `modulus.len()` zero bytes (`0`).
/// - Result is right-aligned big-endian in `modulus.len()` bytes with leading zero padding.
/// - Polls `backend.check_deadline()` periodically on large operands so non-speculative
///   validation or production cannot hang uninterruptibly inside `mod_exp`.
pub fn mod_exp_checked<B: HostBackend>(
    base: &[u8],
    exp: &[u8],
    modulus: &[u8],
    backend: &B,
) -> Result<Option<Vec<u8>>, HostError> {
    mod_exp_checked_impl(base, exp, modulus, backend.is_speculative_block(), &|| {
        backend
            .check_deadline()
            .map_err(|_| HostError::DeadlineExceeded)
    })
}

#[inline(never)]
fn mod_exp_checked_impl(
    base: &[u8],
    exp: &[u8],
    modulus: &[u8],
    is_speculative_block: bool,
    check_deadline: &dyn Fn() -> Result<(), HostError>,
) -> Result<Option<Vec<u8>>, HostError> {
    if is_speculative_block {
        let base_size = u32::try_from(base.len()).unwrap_or(u32::MAX);
        let exp_size = u32::try_from(exp.len()).unwrap_or(u32::MAX);
        let modulus_size = u32::try_from(modulus.len()).unwrap_or(u32::MAX);
        let base_modulus_size = base_size.max(modulus_size);

        if base_modulus_size < exp_size {
            return Err(HostError::Crypto {
                reason: "mod_exp restriction: exponent bit size cannot exceed bit size of either base or modulus".to_owned(),
            });
        }

        const BIT_CALC_LIMIT: u64 = 106;
        let bit_calc =
            5u64 * u64::from(ceil_log2(exp_size)) + 8u64 * u64::from(ceil_log2(base_modulus_size));
        if BIT_CALC_LIMIT < bit_calc {
            return Err(HostError::Crypto {
                reason: "mod_exp restriction: bit size too large for input arguments".to_owned(),
            });
        }
    }

    if modulus.is_empty() {
        return Ok(None);
    }
    check_deadline()?;

    let m = BigUint::from_bytes_be(modulus);
    if m == BigUint::ZERO || m == BigUint::from(1u8) {
        return Ok(Some(vec![0u8; modulus.len()]));
    }
    let e = BigUint::from_bytes_be(exp);
    if e == BigUint::ZERO {
        let mut out = vec![0u8; modulus.len()];
        if let Some(last) = out.last_mut() {
            *last = 1;
        }
        return Ok(Some(out));
    }
    let b = BigUint::from_bytes_be(base);
    let r = modpow_with_deadline(&b, &e, &m, check_deadline)?;
    let raw = r.to_bytes_be();
    let mut out = vec![0u8; modulus.len()];
    if r != BigUint::ZERO {
        let start = modulus.len().saturating_sub(raw.len());
        out[start..].copy_from_slice(&raw);
    }
    Ok(Some(out))
}

#[cfg(test)]
mod tests {
    use core::str::FromStr;

    use antelope_primitives::Name;

    use super::*;
    use crate::backend::InMemoryHostBackend;

    #[test]
    fn ceil_log2_matches_spring_test_modular_arithmetic_vectors() {
        assert_eq!(ceil_log2(0), 0);
        assert_eq!(ceil_log2(1), 0);
        assert_eq!(ceil_log2(2), 1);
        assert_eq!(ceil_log2(3), 2);
        assert_eq!(ceil_log2(4), 2);
        assert_eq!(ceil_log2(5), 3);
        assert_eq!(ceil_log2(15), 4);
        assert_eq!(ceil_log2(16), 4);
        assert_eq!(ceil_log2(17), 5);
    }

    #[test]
    fn mod_exp_speculative_guards_match_spring_crypto_cpp() {
        let alice = Name::from_str("alice").unwrap();
        let mut backend = InMemoryHostBackend::new(alice);
        let b256 = vec![0x02u8; 256];
        let e256 = vec![0x01u8; 256];
        let m256 = vec![0x03u8; 256];
        let b257 = vec![0x02u8; 257];
        let e257 = vec![0x01u8; 257];
        let m257 = vec![0x03u8; 257];

        // Non-speculative (default): both 256B and 257B and exp > max(base, mod) succeed!
        assert!(!backend.is_speculative_block());
        assert!(mod_exp_checked(&b257, &e257, &m257, &backend).is_ok());
        assert!(mod_exp_checked(&[2], &[1, 1], &[3], &backend).is_ok());

        // Speculative block production:
        backend.is_speculative_block = true;
        // 256B: 5*8 + 8*8 = 104 <= 106 -> allowed
        assert!(mod_exp_checked(&b256, &e256, &m256, &backend).is_ok());
        // 257B: 5*9 + 8*9 = 117 > 106 -> rejected
        assert!(matches!(
            mod_exp_checked(&b257, &e257, &m257, &backend),
            Err(HostError::Crypto { .. })
        ));
        // exp.len() > max(base.len(), modulus.len()) -> rejected
        assert!(matches!(
            mod_exp_checked(&[2], &[1, 1], &[3], &backend),
            Err(HostError::Crypto { .. })
        ));
    }

    #[test]
    fn ashrti3_shift_ge_128_matches_spring_x86_64_wrapping_shr() {
        let mut mem = [0u8; 64];
        let view = LinearMemoryView::with_bytes(mem.len() as u32);
        // i128::MIN (lo=0, hi=0x8000_0000_0000_0000) shifted right by 130 (130 & 127 == 2)
        // matches Spring v1.2.2 x86-64 `compiler_builtins.cpp:17-23` -> hi = 0xE000_0000_0000_0000.
        let res = try_dispatch_compiler_builtin(
            "__ashrti3",
            &[16, 0, 0x8000_0000_0000_0000, 130],
            &mut mem,
            view,
        )
        .unwrap();
        assert_eq!(res, Some(None));
        let lo = u64::from_le_bytes(mem[16..24].try_into().unwrap());
        let hi = u64::from_le_bytes(mem[24..32].try_into().unwrap());
        assert_eq!(lo, 0);
        assert_eq!(hi, 0xE000_0000_0000_0000);
    }

    #[test]
    fn pq_host_intrinsics_verify_valid_tampered_and_bounds() {
        use antelope_crypto::{LmsParamSet, LmsSecretState, MlDsaSecretKey};

        let alice = Name::from_str("alice").unwrap();
        let backend = InMemoryHostBackend::new(alice);

        // 1. ML-DSA-87 valid (0) + tampered (-1) + context ("ZOND") + wrong ctx (-1)
        //    + ctx > 255 (-1) + aliasing trap + OOB trap (incl. 0-len OOB!).
        let rc_fail = u64::from((-1i32) as u32);
        let mldsa_sk = MlDsaSecretKey::generate_from_seed(&[0x42u8; 32]);
        let mldsa_pk = mldsa_sk.public_key();
        let msg = b"antelope-cnsa2-host-mldsa";
        let sig = mldsa_sk.sign(msg).expect("mldsa sign");

        let mut mem = vec![0u8; 65_536];
        let view = LinearMemoryView::with_bytes(mem.len() as u32);
        let msg_ptr = 64u32;
        let ctx_ptr = 512u32;
        let sig_ptr = 1024u32;
        let pk_ptr = 8192u32;
        mem[msg_ptr as usize..msg_ptr as usize + msg.len()].copy_from_slice(msg);
        mem[sig_ptr as usize..sig_ptr as usize + sig.as_bytes().len()]
            .copy_from_slice(sig.as_bytes());
        mem[pk_ptr as usize..pk_ptr as usize + mldsa_pk.as_bytes().len()]
            .copy_from_slice(mldsa_pk.as_bytes());

        // Empty context (ctx_ptr = 0, ctx_len = 0) and exact end-of-memory boundary (ctx_ptr = 65536, ctx_len = 0) both return 0.
        let valid = try_dispatch_crypto(
            "mldsa_verify",
            &[
                u64::from(msg_ptr),
                msg.len() as u64,
                0,
                0,
                u64::from(sig_ptr),
                sig.as_bytes().len() as u64,
                u64::from(pk_ptr),
                mldsa_pk.as_bytes().len() as u64,
            ],
            &mut mem,
            view,
            &backend,
        )
        .expect("mldsa_verify dispatch");
        assert_eq!(valid, Some(Some(0)));

        let valid_end_boundary = try_dispatch_crypto(
            "mldsa_verify",
            &[
                u64::from(msg_ptr),
                msg.len() as u64,
                mem.len() as u64,
                0,
                u64::from(sig_ptr),
                sig.as_bytes().len() as u64,
                u64::from(pk_ptr),
                mldsa_pk.as_bytes().len() as u64,
            ],
            &mut mem,
            view,
            &backend,
        )
        .expect("mldsa_verify 0-len at mem_len");
        assert_eq!(valid_end_boundary, Some(Some(0)));

        // 0-length context with ptr == mem_len + 1 traps with Pointer OOB!
        assert!(matches!(
            try_dispatch_crypto(
                "mldsa_verify",
                &[
                    u64::from(msg_ptr),
                    msg.len() as u64,
                    (mem.len() + 1) as u64,
                    0,
                    u64::from(sig_ptr),
                    sig.as_bytes().len() as u64,
                    u64::from(pk_ptr),
                    mldsa_pk.as_bytes().len() as u64,
                ],
                &mut mem,
                view,
                &backend,
            ),
            Err(HostError::Pointer(_))
        ));

        // Explicit context string ("ZOND") verifies; wrong context returns -1; ctx_len == 256 returns -1 (no trap).
        let zond_ctx = b"ZOND";
        let zond_sig = mldsa_sk
            .sign_with_context(msg, zond_ctx)
            .expect("mldsa sign ZOND");
        mem[ctx_ptr as usize..ctx_ptr as usize + zond_ctx.len()].copy_from_slice(zond_ctx);
        mem[sig_ptr as usize..sig_ptr as usize + zond_sig.as_bytes().len()]
            .copy_from_slice(zond_sig.as_bytes());
        assert_eq!(
            try_dispatch_crypto(
                "mldsa_verify",
                &[
                    u64::from(msg_ptr),
                    msg.len() as u64,
                    u64::from(ctx_ptr),
                    zond_ctx.len() as u64,
                    u64::from(sig_ptr),
                    zond_sig.as_bytes().len() as u64,
                    u64::from(pk_ptr),
                    mldsa_pk.as_bytes().len() as u64,
                ],
                &mut mem,
                view,
                &backend,
            )
            .expect("mldsa_verify ZOND"),
            Some(Some(0))
        );
        assert_eq!(
            try_dispatch_crypto(
                "mldsa_verify",
                &[
                    u64::from(msg_ptr),
                    msg.len() as u64,
                    u64::from(ctx_ptr),
                    256,
                    u64::from(sig_ptr),
                    zond_sig.as_bytes().len() as u64,
                    u64::from(pk_ptr),
                    mldsa_pk.as_bytes().len() as u64,
                ],
                &mut mem,
                view,
                &backend,
            )
            .expect("ctx_len=256 returns -1"),
            Some(Some(rc_fail))
        );

        // Non-empty aliasing spans trap cleanly (`core_precondition`).
        assert!(matches!(
            try_dispatch_crypto(
                "mldsa_verify",
                &[
                    u64::from(msg_ptr),
                    msg.len() as u64,
                    u64::from(msg_ptr),
                    4,
                    u64::from(sig_ptr),
                    zond_sig.as_bytes().len() as u64,
                    u64::from(pk_ptr),
                    mldsa_pk.as_bytes().len() as u64,
                ],
                &mut mem,
                view,
                &backend,
            ),
            Err(HostError::Execution { .. })
        ));

        // Restore uncontextualized sig and flip 1 byte -> returns -1 (invalid).
        mem[sig_ptr as usize..sig_ptr as usize + sig.as_bytes().len()]
            .copy_from_slice(sig.as_bytes());
        mem[sig_ptr as usize + 100] ^= 0x01;
        let tampered = try_dispatch_crypto(
            "mldsa_verify",
            &[
                u64::from(msg_ptr),
                msg.len() as u64,
                0,
                0,
                u64::from(sig_ptr),
                sig.as_bytes().len() as u64,
                u64::from(pk_ptr),
                mldsa_pk.as_bytes().len() as u64,
            ],
            &mut mem,
            view,
            &backend,
        )
        .expect("tampered mldsa_verify");
        assert_eq!(tampered, Some(Some(rc_fail)));

        // Out-of-bounds memory pointer traps cleanly.
        assert!(matches!(
            try_dispatch_crypto(
                "mldsa_verify",
                &[
                    u64::from(msg_ptr),
                    msg.len() as u64,
                    0,
                    0,
                    u64::from(sig_ptr),
                    sig.as_bytes().len() as u64,
                    65_500,
                    mldsa_pk.as_bytes().len() as u64,
                ],
                &mut mem,
                view,
                &backend,
            ),
            Err(HostError::Pointer(_))
        ));

        // 2. LMS valid + tampered + oversized sig cap.
        let mut lms_sk = LmsSecretState::from_seed(&[0x33u8; 32], [0x77u8; 16], LmsParamSet::H5_W8)
            .expect("lms keygen");
        let lms_pk = lms_sk.public_key().to_bytes();
        let lms_sig = lms_sk.sign_next(msg).expect("lms sign").to_bytes();
        mem[sig_ptr as usize..sig_ptr as usize + lms_sig.len()].copy_from_slice(&lms_sig);
        mem[pk_ptr as usize..pk_ptr as usize + lms_pk.len()].copy_from_slice(&lms_pk);

        let lms_ok = try_dispatch_crypto(
            "lms_verify",
            &[
                u64::from(msg_ptr),
                msg.len() as u64,
                u64::from(sig_ptr),
                lms_sig.len() as u64,
                u64::from(pk_ptr),
                lms_pk.len() as u64,
            ],
            &mut mem,
            view,
            &backend,
        )
        .expect("lms_verify dispatch");
        assert_eq!(lms_ok, Some(Some(1)));

        mem[sig_ptr as usize + 64] ^= 0x80;
        let lms_bad = try_dispatch_crypto(
            "lms_verify",
            &[
                u64::from(msg_ptr),
                msg.len() as u64,
                u64::from(sig_ptr),
                lms_sig.len() as u64,
                u64::from(pk_ptr),
                lms_pk.len() as u64,
            ],
            &mut mem,
            view,
            &backend,
        )
        .expect("tampered lms_verify");
        assert_eq!(lms_bad, Some(Some(0)));

        // Message length > 64 KiB cap returns -1 (no trap, matching Spring/alcor-chain).
        let mut big_mem = vec![0u8; 131_072];
        let big_view = LinearMemoryView::with_bytes(big_mem.len() as u32);
        assert_eq!(
            try_dispatch_crypto(
                "mldsa_verify",
                &[
                    0,
                    (MAX_PQ_VERIFY_MESSAGE_LEN + 1) as u64,
                    70_000,
                    0,
                    70_000,
                    MLDSA87_SIGNATURE_LEN as u64,
                    80_000,
                    MLDSA87_PUBLIC_KEY_LEN as u64,
                ],
                &mut big_mem,
                big_view,
                &backend,
            )
            .expect("oversized mldsa_verify returns -1"),
            Some(Some(rc_fail))
        );

        // 3. ML-DSA-65 via env.mldsa_verify (valid 0 + tampered -1).
        let m65_sk = antelope_crypto::MlDsa65SecretKey::generate_from_seed(&[0x65u8; 32]);
        let m65_pk = m65_sk.public_key();
        let m65_sig = m65_sk.sign(msg).expect("mldsa65 sign");
        mem[sig_ptr as usize..sig_ptr as usize + m65_sig.as_bytes().len()]
            .copy_from_slice(m65_sig.as_bytes());
        mem[pk_ptr as usize..pk_ptr as usize + m65_pk.as_bytes().len()]
            .copy_from_slice(m65_pk.as_bytes());
        assert_eq!(
            try_dispatch_crypto(
                "mldsa_verify",
                &[
                    u64::from(msg_ptr),
                    msg.len() as u64,
                    0,
                    0,
                    u64::from(sig_ptr),
                    m65_sig.as_bytes().len() as u64,
                    u64::from(pk_ptr),
                    m65_pk.as_bytes().len() as u64,
                ],
                &mut mem,
                view,
                &backend,
            )
            .expect("mldsa65 verify"),
            Some(Some(0))
        );
        mem[sig_ptr as usize + 50] ^= 0x01;
        assert_eq!(
            try_dispatch_crypto(
                "mldsa_verify",
                &[
                    u64::from(msg_ptr),
                    msg.len() as u64,
                    0,
                    0,
                    u64::from(sig_ptr),
                    m65_sig.as_bytes().len() as u64,
                    u64::from(pk_ptr),
                    m65_pk.as_bytes().len() as u64,
                ],
                &mut mem,
                view,
                &backend,
            )
            .expect("tampered mldsa65"),
            Some(Some(rc_fail))
        );

        // 4. FN-DSA-512 & FN-DSA-1024 via env.fndsa_verify (valid + tampered + wrong dims + cap).
        let f512_sk = antelope_crypto::FnDsa512SecretKey::generate_from_seed(&[0x51u8; 32]);
        let f512_pk = f512_sk.public_key();
        let f512_sig = f512_sk.sign(msg).expect("fndsa512 sign");
        mem[sig_ptr as usize..sig_ptr as usize + f512_sig.as_bytes().len()]
            .copy_from_slice(f512_sig.as_bytes());
        mem[pk_ptr as usize..pk_ptr as usize + f512_pk.as_bytes().len()]
            .copy_from_slice(f512_pk.as_bytes());
        assert_eq!(
            try_dispatch_crypto(
                "fndsa_verify",
                &[
                    u64::from(msg_ptr),
                    msg.len() as u64,
                    u64::from(sig_ptr),
                    f512_sig.as_bytes().len() as u64,
                    u64::from(pk_ptr),
                    f512_pk.as_bytes().len() as u64,
                ],
                &mut mem,
                view,
                &backend,
            )
            .expect("fndsa512 verify"),
            Some(Some(1))
        );
        mem[sig_ptr as usize + 80] ^= 0x01;
        assert_eq!(
            try_dispatch_crypto(
                "fndsa_verify",
                &[
                    u64::from(msg_ptr),
                    msg.len() as u64,
                    u64::from(sig_ptr),
                    f512_sig.as_bytes().len() as u64,
                    u64::from(pk_ptr),
                    f512_pk.as_bytes().len() as u64,
                ],
                &mut mem,
                view,
                &backend,
            )
            .expect("tampered fndsa512"),
            Some(Some(0))
        );

        let f1024_sk = antelope_crypto::FnDsa1024SecretKey::generate_from_seed(&[0x10u8; 32]);
        let f1024_pk = f1024_sk.public_key();
        let f1024_sig = f1024_sk.sign(msg).expect("fndsa1024 sign");
        mem[sig_ptr as usize..sig_ptr as usize + f1024_sig.as_bytes().len()]
            .copy_from_slice(f1024_sig.as_bytes());
        mem[pk_ptr as usize..pk_ptr as usize + f1024_pk.as_bytes().len()]
            .copy_from_slice(f1024_pk.as_bytes());
        assert_eq!(
            try_dispatch_crypto(
                "fndsa_verify",
                &[
                    u64::from(msg_ptr),
                    msg.len() as u64,
                    u64::from(sig_ptr),
                    f1024_sig.as_bytes().len() as u64,
                    u64::from(pk_ptr),
                    f1024_pk.as_bytes().len() as u64,
                ],
                &mut mem,
                view,
                &backend,
            )
            .expect("fndsa1024 verify"),
            Some(Some(1))
        );
        // Cross-length mismatch returns 0 cleanly (not a trap).
        assert_eq!(
            try_dispatch_crypto(
                "fndsa_verify",
                &[
                    u64::from(msg_ptr),
                    msg.len() as u64,
                    u64::from(sig_ptr),
                    f512_sig.as_bytes().len() as u64,
                    u64::from(pk_ptr),
                    f1024_pk.as_bytes().len() as u64,
                ],
                &mut mem,
                view,
                &backend,
            )
            .expect("cross-length fndsa"),
            Some(Some(0))
        );
        // Oversized message cap traps cleanly.
        assert!(matches!(
            try_dispatch_crypto(
                "fndsa_verify",
                &[
                    0,
                    (MAX_PQ_VERIFY_MESSAGE_LEN + 1) as u64,
                    70_000,
                    FNDSA512_SIGNATURE_LEN as u64,
                    71_000,
                    FNDSA512_PUBLIC_KEY_LEN as u64,
                ],
                &mut big_mem,
                big_view,
                &backend,
            ),
            Err(HostError::Crypto { .. })
        ));
        // Overlapping spans trap before any length rule, for each pair of arguments.
        for name in ["mldsa_verify", "fndsa_verify", "lms_verify"] {
            let extra: &[u64] = if name == "mldsa_verify" {
                &[90_000, 0]
            } else {
                &[]
            };
            for (msg, sig, pk) in [
                (
                    (0, (MAX_PQ_VERIFY_MESSAGE_LEN + 1) as u64),
                    (0, 64),
                    (0, 32),
                ),
                ((0, 32), (16, 64), (1000, 32)),
                ((0, 32), (1000, 64), (1063, 32)),
                ((1031, 32), (2000, 64), (1000, 32)),
            ] {
                let mut args = vec![msg.0, msg.1];
                args.extend_from_slice(extra);
                args.extend_from_slice(&[sig.0, sig.1, pk.0, pk.1]);
                assert!(
                    matches!(
                        try_dispatch_crypto(name, &args, &mut big_mem, big_view, &backend),
                        Err(HostError::Execution { .. })
                    ),
                    "{name} {args:?}"
                );
            }
            // Adjacent spans do not overlap.
            let mut args = vec![0, 32];
            args.extend_from_slice(extra);
            args.extend_from_slice(&[32, 64, 96, 32]);
            assert!(
                !matches!(
                    try_dispatch_crypto(name, &args, &mut big_mem, big_view, &backend),
                    Err(HostError::Execution { .. })
                ),
                "{name} {args:?}"
            );
        }
    }

    #[test]
    fn prr040_mod_exp_interruptible_equivalence_and_deadline_abort() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Instant;

        use antelope_wasm_engine::TrapKind;

        /// Non-speculative backend whose `check_deadline()` fails after `allow_checks` calls.
        struct CountdownDeadlineBackend {
            inner: InMemoryHostBackend,
            remaining: AtomicUsize,
            checks: AtomicUsize,
        }

        impl CountdownDeadlineBackend {
            fn new(allow_checks: usize) -> Self {
                Self {
                    inner: InMemoryHostBackend::new(Name::from_str("alice").unwrap()),
                    remaining: AtomicUsize::new(allow_checks),
                    checks: AtomicUsize::new(0),
                }
            }
        }

        impl HostBackend for CountdownDeadlineBackend {
            fn receiver(&self) -> Name {
                self.inner.receiver()
            }
            fn action_data(&self) -> &[u8] {
                self.inner.action_data()
            }
            fn set_action_return_value(&mut self, data: &[u8]) -> Result<(), HostError> {
                self.inner.set_action_return_value(data)
            }
            fn current_time_us(&self) -> u64 {
                self.inner.current_time_us()
            }
            fn publication_time_us(&self) -> u64 {
                self.inner.publication_time_us()
            }
            fn block_num(&self) -> u32 {
                self.inner.block_num()
            }
            fn sender(&self) -> Name {
                self.inner.sender()
            }
            fn is_feature_activated(&self, feature_digest: &Checksum256) -> bool {
                self.inner.is_feature_activated(feature_digest)
            }
            fn get_code_hash(
                &self,
                account: Name,
            ) -> Result<crate::backend::CodeHashInfo, HostError> {
                self.inner.get_code_hash(account)
            }
            fn check_deadline(&self) -> Result<(), TrapKind> {
                self.checks.fetch_add(1, Ordering::Relaxed);
                let prev = self.remaining.load(Ordering::Relaxed);
                if prev == 0 {
                    return Err(TrapKind::DeadlineExceeded);
                }
                self.remaining.fetch_sub(1, Ordering::Relaxed);
                Ok(())
            }
            fn require_auth(&mut self, account: Name) -> Result<(), HostError> {
                self.inner.require_auth(account)
            }
            fn require_auth2(&mut self, account: Name, permission: Name) -> Result<(), HostError> {
                self.inner.require_auth2(account, permission)
            }
            fn has_auth(&self, account: Name) -> bool {
                self.inner.has_auth(account)
            }
            fn require_recipient(&mut self, recipient: Name) -> Result<(), HostError> {
                self.inner.require_recipient(recipient)
            }
            fn is_account(&self, account: Name) -> bool {
                self.inner.is_account(account)
            }
            fn send_inline(&mut self, packed_action: &[u8]) -> Result<(), HostError> {
                self.inner.send_inline(packed_action)
            }
            fn send_context_free_inline(&mut self, packed_action: &[u8]) -> Result<(), HostError> {
                self.inner.send_context_free_inline(packed_action)
            }
            fn db_store_i64(
                &mut self,
                scope: Name,
                table: Name,
                payer: Name,
                id: u64,
                data: &[u8],
            ) -> Result<i32, HostError> {
                self.inner.db_store_i64(scope, table, payer, id, data)
            }
            fn db_update_i64(
                &mut self,
                iterator: i32,
                payer: Name,
                data: &[u8],
            ) -> Result<(), HostError> {
                self.inner.db_update_i64(iterator, payer, data)
            }
            fn db_remove_i64(&mut self, iterator: i32) -> Result<(), HostError> {
                self.inner.db_remove_i64(iterator)
            }
            fn db_get_i64(&self, iterator: i32) -> Result<Vec<u8>, HostError> {
                self.inner.db_get_i64(iterator)
            }
            fn db_next_i64(&mut self, iterator: i32) -> Result<(i32, Option<u64>), HostError> {
                self.inner.db_next_i64(iterator)
            }
            fn db_previous_i64(&mut self, iterator: i32) -> Result<(i32, Option<u64>), HostError> {
                self.inner.db_previous_i64(iterator)
            }
            fn db_find_i64(
                &mut self,
                code: Name,
                scope: Name,
                table: Name,
                id: u64,
            ) -> Result<i32, HostError> {
                self.inner.db_find_i64(code, scope, table, id)
            }
            fn db_lowerbound_i64(
                &mut self,
                code: Name,
                scope: Name,
                table: Name,
                id: u64,
            ) -> Result<i32, HostError> {
                self.inner.db_lowerbound_i64(code, scope, table, id)
            }
            fn db_upperbound_i64(
                &mut self,
                code: Name,
                scope: Name,
                table: Name,
                id: u64,
            ) -> Result<i32, HostError> {
                self.inner.db_upperbound_i64(code, scope, table, id)
            }
            fn db_end_i64(
                &mut self,
                code: Name,
                scope: Name,
                table: Name,
            ) -> Result<i32, HostError> {
                self.inner.db_end_i64(code, scope, table)
            }
            fn db_sec_store(
                &mut self,
                scope: Name,
                table: Name,
                payer: Name,
                id: u64,
                secondary: crate::backend::DbSecondaryKey,
            ) -> Result<i32, HostError> {
                self.inner.db_sec_store(scope, table, payer, id, secondary)
            }
            fn db_sec_update(
                &mut self,
                kind: crate::backend::DbSecondaryKind,
                iterator: i32,
                payer: Name,
                secondary: crate::backend::DbSecondaryKey,
            ) -> Result<(), HostError> {
                self.inner.db_sec_update(kind, iterator, payer, secondary)
            }
            fn db_sec_remove(
                &mut self,
                kind: crate::backend::DbSecondaryKind,
                iterator: i32,
            ) -> Result<(), HostError> {
                self.inner.db_sec_remove(kind, iterator)
            }
            fn db_sec_find_primary(
                &mut self,
                kind: crate::backend::DbSecondaryKind,
                code: Name,
                scope: Name,
                table: Name,
                primary: u64,
            ) -> Result<(i32, Option<crate::backend::DbSecondaryKey>), HostError> {
                self.inner
                    .db_sec_find_primary(kind, code, scope, table, primary)
            }
            fn db_sec_find_secondary(
                &mut self,
                code: Name,
                scope: Name,
                table: Name,
                secondary: crate::backend::DbSecondaryKey,
            ) -> Result<(i32, Option<u64>), HostError> {
                self.inner
                    .db_sec_find_secondary(code, scope, table, secondary)
            }
            fn db_sec_lowerbound(
                &mut self,
                code: Name,
                scope: Name,
                table: Name,
                secondary: crate::backend::DbSecondaryKey,
            ) -> Result<(i32, Option<(u64, crate::backend::DbSecondaryKey)>), HostError>
            {
                self.inner.db_sec_lowerbound(code, scope, table, secondary)
            }
            fn db_sec_upperbound(
                &mut self,
                code: Name,
                scope: Name,
                table: Name,
                secondary: crate::backend::DbSecondaryKey,
            ) -> Result<(i32, Option<(u64, crate::backend::DbSecondaryKey)>), HostError>
            {
                self.inner.db_sec_upperbound(code, scope, table, secondary)
            }
            fn db_sec_end(
                &mut self,
                kind: crate::backend::DbSecondaryKind,
                code: Name,
                scope: Name,
                table: Name,
            ) -> Result<i32, HostError> {
                self.inner.db_sec_end(kind, code, scope, table)
            }
            fn db_sec_next(
                &mut self,
                kind: crate::backend::DbSecondaryKind,
                iterator: i32,
            ) -> Result<(i32, Option<u64>), HostError> {
                self.inner.db_sec_next(kind, iterator)
            }
            fn db_sec_previous(
                &mut self,
                kind: crate::backend::DbSecondaryKind,
                iterator: i32,
            ) -> Result<(i32, Option<u64>), HostError> {
                self.inner.db_sec_previous(kind, iterator)
            }
        }

        let ok_backend = InMemoryHostBackend::new(Name::from_str("alice").unwrap());

        // 1. Edge cases: empty modulus, zero modulus, modulus=1, exp=0, base=0/1.
        assert_eq!(mod_exp_checked(&[2], &[3], &[], &ok_backend).unwrap(), None);
        assert_eq!(
            mod_exp_checked(&[2], &[3], &[0, 0, 0], &ok_backend).unwrap(),
            Some(vec![0, 0, 0])
        );
        assert_eq!(
            mod_exp_checked(&[0], &[0], &[0, 1], &ok_backend).unwrap(),
            Some(vec![0, 0])
        );
        assert_eq!(
            mod_exp_checked(&[0], &[0], &[0, 7], &ok_backend).unwrap(),
            Some(vec![0, 1])
        );

        // 2. Direct mathematical equivalence of BOTH window4 AND binary paths against
        //    `BigUint::modpow` across odd & even moduli and varied exponents.
        let make_bytes = |len: usize, seed: u8, make_odd: bool| -> Vec<u8> {
            let mut v = vec![0u8; len];
            let mut x = seed.wrapping_add(17);
            for b in &mut v {
                x = x.wrapping_mul(131).wrapping_add(53);
                *b = x;
            }
            v[0] |= 0x80; // full bit width
            if make_odd {
                *v.last_mut().unwrap() |= 1;
            } else {
                *v.last_mut().unwrap() &= !1;
            }
            v
        };

        for (mod_len, exp_len, odd) in [
            (16, 1, true),
            (16, 2, false),
            (32, 17, true),
            (64, 48, false),
            (128, 96, true),
            (256, 128, true),
            (256, 128, false),
        ] {
            let base_bytes = make_bytes(mod_len + 4, mod_len as u8, true);
            let exp_bytes = make_bytes(exp_len, (exp_len * 3) as u8, true);
            let mod_bytes = make_bytes(mod_len, (mod_len * 7) as u8, odd);

            let b = BigUint::from_bytes_be(&base_bytes);
            let e = BigUint::from_bytes_be(&exp_bytes);
            let m = BigUint::from_bytes_be(&mod_bytes);
            let expected = b.modpow(&e, &m);
            let b_red = &b % &m;

            let check_ok = || {
                ok_backend
                    .check_deadline()
                    .map_err(|_| HostError::DeadlineExceeded)
            };
            assert_eq!(
                modpow_window4_with_deadline(&b_red, &e, &m, &check_ok).unwrap(),
                expected,
                "window4 mismatch for mod_len={mod_len} exp_len={exp_len} odd={odd}"
            );
            assert_eq!(
                modpow_binary_with_deadline(&b_red, &e, &m, &check_ok).unwrap(),
                expected,
                "binary mismatch for mod_len={mod_len} exp_len={exp_len} odd={odd}"
            );

            // End-to-end `mod_exp_checked` byte-for-byte parity.
            let got_bytes = mod_exp_checked(&base_bytes, &exp_bytes, &mod_bytes, &ok_backend)
                .unwrap()
                .unwrap();
            let raw = expected.to_bytes_be();
            let mut exp_padded = vec![0u8; mod_len];
            if expected != BigUint::ZERO {
                let start = mod_len - raw.len();
                exp_padded[start..].copy_from_slice(&raw);
            }
            assert_eq!(got_bytes, exp_padded);
        }

        // 3. Adversarial deadline abort on huge 16 KiB operands (binary path, m_bits >= 4096):
        //    even with `is_speculative_block == false`, a non-speculative deadline MUST abort
        //    promptly instead of hanging inside `BigUint::modpow`.
        let huge_base = make_bytes(16_384, 1, true);
        let huge_exp = make_bytes(16_384, 2, true);
        let huge_mod = make_bytes(16_384, 3, true);
        let countdown_binary = CountdownDeadlineBackend::new(4);
        let t0 = Instant::now();
        let res = mod_exp_checked(&huge_base, &huge_exp, &huge_mod, &countdown_binary);
        let elapsed_bin = t0.elapsed();
        assert!(
            matches!(res, Err(HostError::DeadlineExceeded)),
            "expected DeadlineExceeded on huge 16 KiB mod_exp, got {res:?}"
        );
        assert!(
            elapsed_bin.as_secs_f64() < 2.0,
            "16 KiB binary mod_exp deadline abort took {:.3}s (expected fast abort)",
            elapsed_bin.as_secs_f64()
        );
        assert!(countdown_binary.checks.load(Ordering::Relaxed) >= 4);

        // 4. Adversarial deadline abort on window4 path (1024-bit modulus, 16 KiB exponent).
        let med_mod = make_bytes(128, 9, true);
        let countdown_w4 = CountdownDeadlineBackend::new(20);
        let t1 = Instant::now();
        let res_w4 = mod_exp_checked(&huge_base, &huge_exp, &med_mod, &countdown_w4);
        let elapsed_w4 = t1.elapsed();
        assert!(
            matches!(res_w4, Err(HostError::DeadlineExceeded)),
            "expected DeadlineExceeded on window4 mod_exp, got {res_w4:?}"
        );
        assert!(
            elapsed_w4.as_secs_f64() < 2.0,
            "window4 mod_exp deadline abort took {:.3}s",
            elapsed_w4.as_secs_f64()
        );
        assert!(countdown_w4.checks.load(Ordering::Relaxed) >= 20);
    }
}
