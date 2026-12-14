//! Ultra (`ProtocolProfile::UltraV1`) Host ABI definitions, exact 5-entry intrinsic registry,
//! and pure-Rust implementations for `env.string_to_public_key` and
//! `env.eosio_assert_code_name_what_message`.
//!
//! Strictly isolated behind [`crate::wire_abi::HostAbiProfile::UltraV1`]: none of these 5
//! symbols are ever added to Spring's 197-entry [`crate::registry::HOST_INTRINSICS`] table
//! or exposed under [`crate::wire_abi::HostAbiProfile::Spring`] /
//! [`crate::wire_abi::HostAbiProfile::WireSysioV1`].

use antelope_crypto::{parse_ecdsa_public_key_str, parse_webauthn_public_key_str};
use antelope_primitives::{Checksum256, FcEncode, WirePublicKey};

use crate::backend::HostError;
use crate::memory::{GuardPageSemantics, LinearMemoryView, PointerError};
use crate::registry::{ActivationGate, HostIntrinsic, IntrinsicCategory};
use crate::wire_abi::{HostFnSig, WasmValType};

/// Default digest of Ultra's single-stage `DISABLE_DEFERRED` feature (ordinal 14):
/// `b0baddd967e7910b905696224a1134ca832c51cb61d91a6a222652a82715c63f`.
pub const ULTRA_DISABLE_DEFERRED_DIGEST: Checksum256 = Checksum256([
    0xb0, 0xba, 0xdd, 0xd9, 0x67, 0xe7, 0x91, 0x0b, 0x90, 0x56, 0x96, 0x22, 0x4a, 0x11, 0x34, 0xca,
    0x83, 0x2c, 0x51, 0xcb, 0x61, 0xd9, 0x1a, 0x6a, 0x22, 0x26, 0x52, 0xa8, 0x27, 0x15, 0xc6, 0x3f,
]);

/// Default digest of Ultra's shifted `DISABLE_DEFERRED_TRXS_STAGE_1` feature (ordinal 24):
/// `b11a68e046b634a060c3e9592330b3f742abd197b1d4457bbd9501fe549659d4`.
pub const ULTRA_DISABLE_DEFERRED_TRXS_STAGE_1_DIGEST: Checksum256 = Checksum256([
    0xb1, 0x1a, 0x68, 0xe0, 0x46, 0xb6, 0x34, 0xa0, 0x60, 0xc3, 0xe9, 0x59, 0x23, 0x30, 0xb3, 0xf7,
    0x42, 0xab, 0xd1, 0x97, 0xb1, 0xd4, 0x45, 0x7b, 0xbd, 0x95, 0x01, 0xfe, 0x54, 0x96, 0x59, 0xd4,
]);

/// Exact count of Ultra-only `env.*` host intrinsics.
pub const ULTRA_ONLY_INTRINSIC_COUNT: usize = 5;

/// Maximum untrusted input span scanned by `env.string_to_public_key` before rejecting
/// non-NUL-terminated oversized buffers without heap allocation.
pub const MAX_PUBLIC_KEY_STRING_BYTES: usize = 1024;

/// Maximum byte length of `name`, `what`, and `message` strings extracted by
/// `env.eosio_assert_code_name_what_message`.
pub const MAX_ULTRA_ASSERT_MESSAGE_BYTES: usize = 1024;

/// Reserved system error code threshold (`10^19 = system_error_code::generic_system_error`).
pub const ULTRA_SYSTEM_ERROR_CODE_MIN: u64 = 10_000_000_000_000_000_000;

/// System error code reported when `eosio_assert_code_name_what_message` is invoked with
/// `error_code >= 10^19` (`contract_restricted_error_code`).
pub const ULTRA_CONTRACT_RESTRICTED_ERROR_CODE: u64 = 10_000_000_000_000_000_001;

/// Minimum output buffer size for `string_to_public_key` when `which >= 2` (WebAuthn).
const ECC_PUBLIC_KEY_MIN_DEST_LEN: usize = 33;

/// Exact packed byte length of K1/R1 (`which < 2`) public keys (`1B tag + 33B compressed point`).
const ECC_PUBLIC_KEY_PACKED_LEN: usize = 34;

/// Metadata for all 5 Ultra-only `env.*` host intrinsics.
pub const ULTRA_ONLY_HOST_INTRINSICS: [HostIntrinsic; ULTRA_ONLY_INTRINSIC_COUNT] = [
    HostIntrinsic {
        name: "get_account_ram_usage",
        gate: ActivationGate::UltraV1,
        category: IntrinsicCategory::Privileged,
        context_free_allowed: false,
        context_free_only: false,
        privileged_only: true,
    },
    HostIntrinsic {
        name: "get_account_power_usage",
        gate: ActivationGate::UltraV1,
        category: IntrinsicCategory::Privileged,
        context_free_allowed: false,
        context_free_only: false,
        privileged_only: true,
    },
    HostIntrinsic {
        name: "set_tx_ranking_algorithm",
        gate: ActivationGate::UltraV1,
        category: IntrinsicCategory::Privileged,
        context_free_allowed: false,
        context_free_only: false,
        privileged_only: true,
    },
    HostIntrinsic {
        name: "string_to_public_key",
        gate: ActivationGate::UltraV1,
        category: IntrinsicCategory::Crypto,
        context_free_allowed: true,
        context_free_only: false,
        privileged_only: false,
    },
    HostIntrinsic {
        name: "eosio_assert_code_name_what_message",
        gate: ActivationGate::UltraV1,
        category: IntrinsicCategory::ContextFreeSystem,
        context_free_allowed: true,
        context_free_only: false,
        privileged_only: false,
    },
];

/// Exact WebAssembly 1.0 MVP signatures for all 5 Ultra-only `env.*` host intrinsics.
pub const ULTRA_ONLY_SIGNATURES: [HostFnSig; ULTRA_ONLY_INTRINSIC_COUNT] = [
    HostFnSig {
        name: "get_account_ram_usage",
        params: &[WasmValType::I64, WasmValType::I32],
        results: &[],
    },
    HostFnSig {
        name: "get_account_power_usage",
        params: &[WasmValType::I64, WasmValType::I32],
        results: &[],
    },
    HostFnSig {
        name: "set_tx_ranking_algorithm",
        params: &[WasmValType::I32],
        results: &[],
    },
    HostFnSig {
        name: "string_to_public_key",
        params: &[
            WasmValType::I32,
            WasmValType::I32,
            WasmValType::I32,
            WasmValType::I32,
        ],
        results: &[WasmValType::I32],
    },
    HostFnSig {
        name: "eosio_assert_code_name_what_message",
        params: &[
            WasmValType::I32,
            WasmValType::I64,
            WasmValType::I32,
            WasmValType::I32,
            WasmValType::I32,
        ],
        results: &[],
    },
];

/// Looks up one of the 5 Ultra-only `env.*` intrinsic metadata entries.
#[inline]
#[must_use]
pub fn lookup_ultra_only_intrinsic(name: &str) -> Option<&'static HostIntrinsic> {
    ULTRA_ONLY_HOST_INTRINSICS
        .iter()
        .find(|meta| meta.name == name)
}

/// Looks up the exact WASM signature for one of the 5 Ultra-only `env.*` intrinsics.
#[inline]
#[must_use]
pub fn lookup_ultra_only_signature(name: &str) -> Option<&'static HostFnSig> {
    ULTRA_ONLY_SIGNATURES.iter().find(|sig| sig.name == name)
}

/// Executes `env.string_to_public_key(pubkey_str_ptr, pubkey_str_len, pub_ptr, pub_len) -> i32`.
///
/// Validates both spans against linear memory bounds first, scans up to
/// `min(pubkey_str_len, MAX_PUBLIC_KEY_STRING_BYTES)` stopping at the first NUL byte,
/// parses `EOS...` / `PUB_K1_...` / `PUB_R1_...` / `PUB_WA_...` strictly without trimming
/// whitespace, validates curve/WebAuthn structure, and packs into `pub` with exact
/// `which >= 2` (truncating return of full length, min 33B) vs `which < 2` (exact 34B, abort
/// on `< 34B`) semantics.
pub fn dispatch_ultra_string_to_public_key(
    mem: &mut [u8],
    view: LinearMemoryView,
    pubkey_str_ptr: u32,
    pubkey_str_len: u32,
    pub_ptr: u32,
    pub_len: u32,
) -> Result<i32, HostError> {
    let str_range = GuardPageSemantics::validate_span(view, pubkey_str_ptr, pubkey_str_len, 1)?;
    let out_range = GuardPageSemantics::validate_span(view, pub_ptr, pub_len, 1)?;

    // Read input completely before touching `out_range` so overlapping legacy spans work cleanly.
    let raw_span = &mem[str_range];
    let scan_limit = raw_span.len().min(MAX_PUBLIC_KEY_STRING_BYTES);
    let prefix_window = &raw_span[..scan_limit];
    let key_bytes = match prefix_window.iter().position(|&b| b == 0) {
        Some(nul) => &prefix_window[..nul],
        None => {
            if raw_span.len() > MAX_PUBLIC_KEY_STRING_BYTES {
                return Err(HostError::Execution {
                    reason: format!(
                        "public key string exceeds maximum length of {MAX_PUBLIC_KEY_STRING_BYTES} bytes"
                    ),
                });
            }
            prefix_window
        }
    };

    let key_str = core::str::from_utf8(key_bytes).map_err(|_| HostError::Execution {
        reason: "public key string is not valid UTF-8".to_owned(),
    })?;

    let pubkey = parse_ultra_public_key_str(key_str)?;
    let (which, packed) = pack_ultra_public_key(&pubkey)?;

    if which >= 2 {
        if out_range.len() < ECC_PUBLIC_KEY_MIN_DEST_LEN {
            return Err(HostError::Execution {
                reason: "destination buffer must at least be able to hold an ECC public key"
                    .to_owned(),
            });
        }
        let copy_len = out_range.len().min(packed.len());
        mem[out_range.start..out_range.start + copy_len].copy_from_slice(&packed[..copy_len]);
        i32::try_from(packed.len()).map_err(|_| HostError::Execution {
            reason: "packed public key length exceeds i32::MAX".to_owned(),
        })
    } else {
        if out_range.len() < ECC_PUBLIC_KEY_PACKED_LEN || packed.len() != ECC_PUBLIC_KEY_PACKED_LEN
        {
            return Err(HostError::Execution {
                reason: "destination buffer too small for packed public key".to_owned(),
            });
        }
        mem[out_range.start..out_range.start + ECC_PUBLIC_KEY_PACKED_LEN]
            .copy_from_slice(&packed[..ECC_PUBLIC_KEY_PACKED_LEN]);
        Ok(ECC_PUBLIC_KEY_PACKED_LEN as i32)
    }
}

fn parse_ultra_public_key_str(key_str: &str) -> Result<WirePublicKey, HostError> {
    if key_str.is_empty() || key_str.trim() != key_str {
        return Err(HostError::Execution {
            reason: "public key was invalid".to_owned(),
        });
    }

    if let Some(after_pub) = key_str.strip_prefix("PUB_") {
        if after_pub.starts_with("K1_") || after_pub.starts_with("R1_") {
            parse_ecdsa_public_key_str(key_str).map_err(|_| HostError::Execution {
                reason: "public key was invalid".to_owned(),
            })
        } else if after_pub.starts_with("WA_") {
            let pk = parse_webauthn_public_key_str(key_str).map_err(|_| HostError::Execution {
                reason: "public key was invalid".to_owned(),
            })?;
            if let WirePublicKey::WebAuthn(ref wa) = pk
                && wa.rpid.is_empty()
            {
                return Err(HostError::Execution {
                    reason: "public key was invalid".to_owned(),
                });
            }
            Ok(pk)
        } else {
            Err(HostError::Execution {
                reason: "public key was invalid".to_owned(),
            })
        }
    } else if key_str.starts_with("EOS") && !key_str.contains('_') {
        parse_ecdsa_public_key_str(key_str).map_err(|_| HostError::Execution {
            reason: "public key was invalid".to_owned(),
        })
    } else {
        Err(HostError::Execution {
            reason: "public key was invalid".to_owned(),
        })
    }
}

fn pack_ultra_public_key(key: &WirePublicKey) -> Result<(u32, Vec<u8>), HostError> {
    let which = match key {
        WirePublicKey::K1(_) => 0u32,
        WirePublicKey::R1(_) => 1u32,
        WirePublicKey::WebAuthn(_) => 2u32,
        _ => {
            return Err(HostError::Execution {
                reason: "public key was invalid".to_owned(),
            });
        }
    };
    let packed = key.to_fc_bytes().map_err(|e| HostError::Execution {
        reason: format!("failed to pack public key: {e}"),
    })?;
    Ok((which, packed))
}

/// Validates a `null_terminated_ptr` argument against linear memory bounds (`ptr < mem.len()`,
/// matching Ultra/Spring legacy argument translation) and extracts up to
/// `min(MAX_ULTRA_ASSERT_MESSAGE_BYTES, mem.len() - ptr)` bytes stopping at the first `0x00`.
fn read_bounded_null_terminated(
    mem: &[u8],
    has_memory_section: bool,
    ptr: u32,
) -> Result<&[u8], PointerError> {
    if !has_memory_section {
        return Err(PointerError::NoMemorySection);
    }
    let start = ptr as usize;
    let mem_len = u32::try_from(mem.len()).unwrap_or(u32::MAX);
    if start >= mem.len() {
        return Err(PointerError::UnterminatedCString { ptr, mem_len });
    }
    let max_end = start
        .saturating_add(MAX_ULTRA_ASSERT_MESSAGE_BYTES)
        .min(mem.len());
    let window = &mem[start..max_end];
    let len = window.iter().position(|&b| b == 0).unwrap_or(window.len());
    Ok(&window[..len])
}

/// Transforms `what` per Ultra's `eosio_assert_code_name_what_message` rules:
/// when `what` contains no ASCII space `' '`, replaces every `'_'` with `' '` and strips
/// any prefix up to and including the last `"::"`.
#[must_use]
pub fn format_ultra_assert_what(raw_what: &str) -> String {
    if raw_what.contains(' ') {
        return raw_what.to_owned();
    }
    let replaced = raw_what.replace('_', " ");
    match replaced.rfind("::") {
        Some(pos) => replaced[pos + 2..].to_owned(),
        None => replaced,
    }
}

/// Executes `env.eosio_assert_code_name_what_message(cond, code, name_ptr, what_ptr, msg_ptr)`.
pub fn dispatch_ultra_assert_code_name_what_message(
    mem: &[u8],
    view: LinearMemoryView,
    condition: u32,
    error_code: u64,
    error_name_ptr: u32,
    error_what_ptr: u32,
    error_message_ptr: u32,
) -> Result<(), HostError> {
    // Legacy `null_terminated_ptr` argument translation validates all 3 pointers BEFORE checking
    // `condition != 0`, so out-of-bounds pointers trap even when the assertion succeeds.
    let name_bytes = read_bounded_null_terminated(mem, view.has_memory_section, error_name_ptr)?;
    let what_bytes = read_bounded_null_terminated(mem, view.has_memory_section, error_what_ptr)?;
    let msg_bytes = read_bounded_null_terminated(mem, view.has_memory_section, error_message_ptr)?;

    if condition != 0 {
        return Ok(());
    }

    if error_code >= ULTRA_SYSTEM_ERROR_CODE_MIN {
        return Err(HostError::RestrictedErrorCode { code: error_code });
    }

    let name = String::from_utf8_lossy(name_bytes).into_owned();
    let raw_what = String::from_utf8_lossy(what_bytes);
    let what = format_ultra_assert_what(&raw_what);
    let raw_msg = String::from_utf8_lossy(msg_bytes).into_owned();
    let message = if raw_msg.is_empty() {
        what.clone()
    } else {
        raw_msg
    };

    Err(HostError::AssertionCodeNameWhatMessage {
        error_code,
        name,
        what,
        message,
    })
}
