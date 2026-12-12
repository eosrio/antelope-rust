//! Spring WAX consensus module compatibility (verify_rsa_sha256_sig.cpp).
//! The message is raw bytes. The signature, exponent and modulus are ASCII
//! hexadecimal strings. Their textual lengths are part of the historical ABI.

use num_bigint::BigUint;

use crate::builtins::{modpow_with_deadline, sha256_checked};
use crate::{GuardPageSemantics, HostBackend, HostError, LinearMemoryView};

// RFC 8017 §9.2, DER DigestInfo prefix for SHA-256, including the NULL parameter.
const SHA256_PREFIX: &[u8] =
    b"\x30\x31\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x05\x00\x04\x20";
const DIGEST_INFO_LEN: usize = SHA256_PREFIX.len() + 32;

fn invalid(backend: &mut impl HostBackend, reason: &str) -> u64 {
    if backend.contracts_console() {
        backend.console_append(&format!("[ERROR] verify_rsa_sha256_sig: {reason}\n"));
    }
    0
}

fn hex_integer(input: &[u8]) -> Option<BigUint> {
    // num-bigint accepts separators and a leading '+'. The original host
    // prepends "0x" and expects hex digits. Exponents can have odd length.
    // Boost converts std::string via c_str(), so a NUL terminates the
    // integer only. The length checks still use the full Wasm spans.
    let input = input.split(|&b| b == 0).next()?;
    if !input.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    BigUint::parse_bytes(input, 16)
}

pub(crate) fn dispatch(
    args: &[u64],
    mem: &[u8],
    view: LinearMemoryView,
    backend: &mut impl HostBackend,
) -> Result<u64, HostError> {
    if args.len() != 8 {
        return Err(HostError::Execution {
            reason: format!(
                "verify_rsa_sha256_sig requires 8 arguments, got {}",
                args.len()
            ),
        });
    }
    let span =
        |i: usize| GuardPageSemantics::validate_span(view, args[i] as u32, args[i + 1] as u32, 1);
    let (msg, sig, exp, modulus) = (span(0)?, span(2)?, span(4)?, span(6)?);
    // Spring registers only legacy_static_check_wl_args for these read-only
    // spans. They may overlap, unlike calls that use core_precondition.
    if msg.is_empty()
        || sig.is_empty()
        || exp.is_empty()
        || modulus.len() != sig.len()
        || !modulus.len().is_multiple_of(2)
    {
        return Ok(invalid(backend, "At least 1 param has an invalid length"));
    }

    let digest = sha256_checked(&mem[msg], backend)?;
    let width = modulus.len() / 2;
    if width < DIGEST_INFO_LEN + 11 {
        // Preserve the original contract console text.
        return Ok(invalid(
            backend,
            "Intended encoding message lenght too short",
        ));
    }
    let parse = || {
        Some((
            hex_integer(&mem[sig])?,
            hex_integer(&mem[exp])?,
            hex_integer(&mem[modulus])?,
        ))
    };
    let Some((s, e, n)) = parse() else {
        return Ok(invalid(
            backend,
            "Unexpected content found while parsing character string.",
        ));
    };
    if n == BigUint::ZERO {
        return Ok(invalid(backend, "Integer Division by zero."));
    }
    // An encoded message starts with 00 01. A smaller modulus or an
    // exponent of zero cannot produce that many significant bits.
    if e == BigUint::ZERO || n.bits() <= (width as u64 - 2) * 8 {
        return Ok(0);
    }
    // The fork compares integers directly. Preserve its modular reduction
    // and the width from the original string, including any leading zeros.
    // Use the same interruptible arithmetic as mod_exp without importing
    // that separate intrinsic's speculative limits.
    let recovered = modpow_with_deadline(&s, &e, &n, backend)?.to_bytes_be();
    backend
        .check_deadline()
        .map_err(|_| HostError::DeadlineExceeded)?;
    // BigUint omits the first 00 of 00 01 FF ... FF 00 DigestInfo.
    let separator = width - DIGEST_INFO_LEN - 2;
    let valid = recovered.len() == width - 1
        && recovered[0] == 1
        && recovered[1..separator].iter().all(|b| *b == 0xff)
        && recovered[separator] == 0
        && recovered[separator + 1..].starts_with(SHA256_PREFIX)
        && recovered.ends_with(&digest);
    Ok(u64::from(valid))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ActivationGate, HostRuntime, InMemoryHostBackend};
    use antelope_primitives::Name;

    const SYMBOL: &str = "verify_rsa_sha256_sig";
    const ARGS: [u64; 8] = [0, 1, 1, 124, 125, 1, 126, 124];

    fn runtime() -> HostRuntime<InMemoryHostBackend> {
        let mut backend = InMemoryHostBackend::new(Name::from_raw(1));
        backend.rsa_sha256_verify_active = true;
        HostRuntime::new(backend)
    }

    #[test]
    fn separate_gate_and_transaction_deadline() {
        let mut rt = runtime().with_modern_crypto_v1(true);
        rt.backend_mut().rsa_sha256_verify_active = false;
        rt.backend_mut().modern_crypto_v2_active = true;
        assert!(matches!(
            rt.dispatch(SYMBOL, &ARGS, None),
            Err(HostError::FeatureGateInactive {
                gate: ActivationGate::RsaSha256Verify,
                ..
            })
        ));
        rt.backend_mut().rsa_sha256_verify_active = true;
        rt.backend_mut().deadline_exceeded = true;
        assert!(matches!(
            rt.dispatch(SYMBOL, &ARGS, None),
            Err(HostError::DeadlineExceeded)
        ));
    }

    #[test]
    fn validates_all_spans_before_reading() {
        let mut rt = runtime();
        let mut mem = [b'f'; 250];
        assert!(matches!(
            rt.dispatch(SYMBOL, &ARGS, None),
            Err(HostError::Pointer(_))
        ));
        assert!(matches!(
            rt.dispatch(SYMBOL, &ARGS[..7], Some(&mut mem)),
            Err(HostError::Execution { .. })
        ));
        for i in 0..8 {
            let mut args = ARGS;
            args[i] = u32::MAX.into();
            assert!(
                matches!(
                    rt.dispatch(SYMBOL, &args, Some(&mut mem)),
                    Err(HostError::Pointer(_))
                ),
                "arg {i}"
            );
        }
    }

    #[test]
    fn overlapping_legacy_read_only_spans_return_a_result() {
        let mut rt = runtime();
        let mut mem = [b'f'; 124];
        // Message and exponent are slices of the shared signature/modulus.
        let args = [1, 2, 0, 124, 2, 1, 0, 124];
        assert_eq!(rt.dispatch(SYMBOL, &args, Some(&mut mem)).unwrap(), Some(0));
        assert_eq!(mem, [b'f'; 124]);
    }

    #[test]
    fn malformed_values_return_zero_and_respect_console_capture() {
        let mut rt = runtime();
        let mut mem = [b'f'; 250];
        let mut args = ARGS;
        args[3] -= 1;
        assert_eq!(rt.dispatch(SYMBOL, &args, Some(&mut mem)).unwrap(), Some(0));
        assert_eq!(
            rt.backend().console,
            "[ERROR] verify_rsa_sha256_sig: At least 1 param has an invalid length\n"
        );
        rt.backend_mut().capture_console = false;
        rt.backend_mut().console.clear();
        for ptr in [1, 125, 126] {
            mem[ptr] = b'_';
            assert_eq!(rt.dispatch(SYMBOL, &ARGS, Some(&mut mem)).unwrap(), Some(0));
            mem[ptr] = b'f';
        }
        mem[126..].fill(b'0');
        assert_eq!(rt.dispatch(SYMBOL, &ARGS, Some(&mut mem)).unwrap(), Some(0));
        assert!(rt.backend().console.is_empty());
    }
}
