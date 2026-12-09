//! Exact Spring `fc::base64url_encode` / `fc::base64url_decode` implementation
//! (`libraries/libfc/include/fc/crypto/base64.hpp:170-372`).

use crate::CryptoError;

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Encodes `input` into unpadded URL-safe Base64 (matching Spring `fc::base64url_encode`).
#[must_use]
pub fn encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i];
        out.push(ALPHABET[(b0 >> 2) as usize] as char);
        if i + 1 < input.len() {
            let b1 = input[i + 1];
            out.push(ALPHABET[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
            if i + 2 < input.len() {
                let b2 = input[i + 2];
                out.push(ALPHABET[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
                out.push(ALPHABET[(b2 & 0x3f) as usize] as char);
            } else {
                out.push(ALPHABET[((b1 & 0x0f) << 2) as usize] as char);
            }
        } else {
            out.push(ALPHABET[((b0 & 0x03) << 4) as usize] as char);
        }
        i += 3;
    }
    out
}

fn decode_char(byte: u8) -> Result<u8, CryptoError> {
    match byte {
        b'A'..=b'Z' => Ok(byte - b'A'),
        b'a'..=b'z' => Ok(byte - b'a' + 26),
        b'0'..=b'9' => Ok(byte - b'0' + 52),
        b'-' => Ok(62),
        b'_' => Ok(63),
        _ => Err(CryptoError::InvalidSignature {
            reason: "encountered non-base64url character",
        }),
    }
}

/// Decodes URL-safe Base64 from raw bytes matching Spring `fc::base64url_decode`
/// (`base64.hpp:252-328`): rejects `+`, `/`, `.`, and any non-base64url byte at
/// decoded positions without performing UTF-8 validation; stops at `=` chunk
/// boundaries and skips bytes skipped by `=` padding identically to Spring.
pub fn decode_bytes(bytes: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }

    let len = bytes.len();
    let mut out = Vec::with_capacity((len / 4) * 3 + 3);
    let mut pos = 0usize;

    while pos < len && bytes[pos] != b'=' {
        if pos + 1 >= len {
            return Err(CryptoError::InvalidSignature {
                reason: "truncated base64url chunk",
            });
        }
        let c0 = decode_char(bytes[pos])?;
        let c1 = decode_char(bytes[pos + 1])?;
        out.push((c0 << 2) | ((c1 & 0x30) >> 4));

        if pos + 2 < len && bytes[pos + 2] != b'=' {
            let c2 = decode_char(bytes[pos + 2])?;
            out.push(((c1 & 0x0f) << 4) | ((c2 & 0x3c) >> 2));

            if pos + 3 < len && bytes[pos + 3] != b'=' {
                let c3 = decode_char(bytes[pos + 3])?;
                out.push(((c2 & 0x03) << 6) | c3);
            }
        }
        pos += 4;
    }

    Ok(out)
}

/// Decodes URL-safe Base64 matching Spring `fc::base64url_decode` (`base64.hpp:252-328`):
/// accepts `&str`, `&[u8]`, or any `AsRef<[u8]>` without UTF-8 validation; rejects `+`,
/// `/`, `.`, and any non-base64url byte at decoded positions; accepts optional trailing `=`.
pub fn decode(input: impl AsRef<[u8]>) -> Result<Vec<u8>, CryptoError> {
    decode_bytes(input.as_ref())
}
