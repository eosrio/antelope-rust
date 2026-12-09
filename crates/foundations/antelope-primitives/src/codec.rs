//! Consensus `fc::raw` binary serialization traits: canonical write (`FcEncode`)
//! and Spring-compatible lenient read (`FcDecode`).
//!
//! Mirrors Spring `libraries/libfc/include/fc/io/raw.hpp` and `fc/utility.hpp`.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::{BlockSlot, Checksum256, Name};

/// Consensus byte-array size limit from Spring `libraries/libfc/include/fc/utility.hpp:20`.
pub const MAX_SIZE_OF_BYTE_ARRAYS: usize = 20 * 1024 * 1024;

/// Consensus array element limit from Spring `libraries/libfc/include/fc/utility.hpp:19`.
pub const MAX_NUM_ARRAY_ELEMENTS: usize = 1024 * 1024;

/// Tight upper bound on `BlockHeader::header_extensions` entries decoded from the wire (`PRR-050`).
///
/// Spring defines only 3 header extension types (`0`, `1`, `2`) with strictly ascending unique IDs;
/// capping at `64` leaves generous future/fork headroom while preventing O(10x) RAM amplification
/// from crafted blocks carrying hundreds of thousands of empty 3-byte extensions.
pub const MAX_HEADER_EXTENSIONS: usize = 64;

/// Tight upper bound on `SignedBlock::block_extensions` entries decoded from the wire (`PRR-050`).
///
/// Spring defines only 2 block extension types (`0`, `1`) with strictly ascending unique IDs;
/// capping at `64` eliminates million-entry empty extension memory bombs at the codec boundary.
pub const MAX_BLOCK_EXTENSIONS: usize = 64;

/// Tight upper bound on `Transaction::transaction_extensions` entries decoded from the wire (`PRR-050`).
pub const MAX_TRANSACTION_EXTENSIONS: usize = 64;

/// Error returned during `fc::raw` binary encoding or decoding.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CodecError {
    /// Input buffer ended before the expected value could be read.
    #[error("unexpected end of input: needed {needed} bytes, remaining {remaining}")]
    UnexpectedEof {
        /// Bytes required.
        needed: usize,
        /// Bytes remaining in the slice.
        remaining: usize,
    },
    /// `varuint32` exceeded the 5-byte `fc::raw::unpack` cutoff or overflowed `u32`.
    #[error("invalid varuint32 encoding")]
    InvalidVarUint32,
    /// `varint32` exceeded the 5-byte cutoff or overflowed `u32`.
    #[error("invalid varint32 encoding")]
    InvalidVarInt32,
    /// `bool` byte was neither `0` nor `1`.
    #[error("invalid bool byte: expected 0 or 1, got {0}")]
    InvalidBool(u8),
    /// Byte array or string exceeded [`MAX_SIZE_OF_BYTE_ARRAYS`].
    #[error("byte array length {len} exceeds MAX_SIZE_OF_BYTE_ARRAYS ({MAX_SIZE_OF_BYTE_ARRAYS})")]
    ByteArrayTooLarge {
        /// Decoded or encoded byte length.
        len: usize,
    },
    /// Container element count exceeded [`MAX_NUM_ARRAY_ELEMENTS`].
    #[error("array length {len} exceeds MAX_NUM_ARRAY_ELEMENTS ({MAX_NUM_ARRAY_ELEMENTS})")]
    ArrayTooLarge {
        /// Decoded or encoded element count.
        len: usize,
    },
    /// Invalid UTF-8 encountered while decoding a string.
    #[error("invalid UTF-8 string: {0}")]
    InvalidUtf8(#[from] core::str::Utf8Error),
    /// Encountered an unknown `std::variant` / `fc::static_variant` discriminant.
    #[error("invalid variant tag {tag} for {kind}")]
    InvalidVariantTag {
        /// Type name of the variant.
        kind: &'static str,
        /// Decoded discriminant.
        tag: u32,
    },
    /// Fixed-length payload encoded with a mismatched length prefix.
    #[error("invalid fixed length for {kind}: expected {expected}, got {actual}")]
    InvalidFixedLength {
        /// Type name.
        kind: &'static str,
        /// Expected byte length.
        expected: usize,
        /// Actual byte length.
        actual: usize,
    },
    /// Trailing unread bytes remained when decoding an exact-size container/extension.
    #[error("unexpected trailing {remaining} bytes when decoding {kind}")]
    TrailingBytes {
        /// Type name.
        kind: &'static str,
        /// Remaining unread byte count.
        remaining: usize,
    },
    /// Header or block extension failed Spring validation rules.
    #[error("invalid extension: {reason}")]
    InvalidExtension {
        /// Diagnostic reason.
        reason: &'static str,
    },
    /// `OrderedDiff` failed monotonic index or bounds checks.
    #[error("invalid ordered diff: {reason}")]
    InvalidDiff {
        /// Diagnostic reason.
        reason: &'static str,
    },
    /// Semantic constraint rejected during wire decoding (e.g. empty WebAuthn `rpid`).
    #[error("invalid wire value: {reason}")]
    InvalidValue {
        /// Diagnostic reason.
        reason: &'static str,
    },
}

/// Variable-length unsigned 32-bit integer matching Spring `fc::unsigned_int`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct VarUint32(pub u32);

/// Variable-length ZigZag-encoded signed 32-bit integer matching Spring `fc::signed_int`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct VarInt32(pub i32);

/// Byte vector wrapper enforcing [`MAX_SIZE_OF_BYTE_ARRAYS`] (20 MiB), matching
/// Spring `fc::raw` serialization of `std::vector<char>` / `eosio::chain::bytes`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct FcBytes(pub Vec<u8>);

/// Raw byte-string wrapper matching Spring `fc::raw::unpack(std::string)`
/// (`libraries/libfc/include/fc/io/raw.hpp:309-320`), which enforces
/// [`MAX_SIZE_OF_BYTE_ARRAYS`] without performing UTF-8 validation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct FcRawString(pub Vec<u8>);

impl FcRawString {
    /// Returns the underlying raw bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Consumes the wrapper and returns the inner `Vec<u8>`.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }

    /// Returns `true` if the byte string is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Returns the length in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }
}

impl From<Vec<u8>> for FcRawString {
    fn from(v: Vec<u8>) -> Self {
        Self(v)
    }
}

impl From<String> for FcRawString {
    fn from(s: String) -> Self {
        Self(s.into_bytes())
    }
}

impl From<&str> for FcRawString {
    fn from(s: &str) -> Self {
        Self(s.as_bytes().to_vec())
    }
}

impl AsRef<[u8]> for FcRawString {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// Canonical `fc::raw::pack` byte sink.
#[derive(Debug, Default, Clone)]
pub struct FcWriter {
    buf: Vec<u8>,
}

impl FcWriter {
    /// Creates an empty writer.
    #[must_use]
    pub const fn new() -> Self {
        Self { buf: Vec::new() }
    }

    /// Creates a writer with preallocated capacity.
    #[must_use]
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
        }
    }

    /// Consumes the writer and returns the encoded byte vector.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    /// Returns the bytes written so far.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    /// Appends raw bytes directly.
    pub fn write_raw(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// Appends a single byte.
    pub fn write_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    /// Appends a canonical boolean byte (`0` or `1`).
    pub fn write_bool(&mut self, v: bool) {
        self.write_u8(u8::from(v));
    }

    /// Appends a little-endian `u16`.
    pub fn write_u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    /// Appends a little-endian `u32`.
    pub fn write_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    /// Appends a little-endian `u64`.
    pub fn write_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    /// Appends a little-endian `i64`.
    pub fn write_i64(&mut self, v: i64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    /// Appends a canonical `fc::unsigned_int` (`varuint32`).
    pub fn write_varuint32(&mut self, mut v: u32) {
        loop {
            let mut byte = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                byte |= 0x80;
            }
            self.buf.push(byte);
            if v == 0 {
                break;
            }
        }
    }

    /// Appends a canonical ZigZag-encoded `fc::signed_int` (`varint32`).
    pub fn write_varint32(&mut self, v: i32) {
        let zigzag = ((v as u32) << 1) ^ ((v >> 31) as u32);
        self.write_varuint32(zigzag);
    }

    /// Appends a length-prefixed byte slice, enforcing [`MAX_SIZE_OF_BYTE_ARRAYS`].
    pub fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), CodecError> {
        if bytes.len() > MAX_SIZE_OF_BYTE_ARRAYS {
            return Err(CodecError::ByteArrayTooLarge { len: bytes.len() });
        }
        let len = u32::try_from(bytes.len())
            .map_err(|_| CodecError::ByteArrayTooLarge { len: bytes.len() })?;
        self.write_varuint32(len);
        self.write_raw(bytes);
        Ok(())
    }

    /// Appends a length-prefixed UTF-8 string, enforcing [`MAX_SIZE_OF_BYTE_ARRAYS`].
    pub fn write_str(&mut self, s: &str) -> Result<(), CodecError> {
        self.write_bytes(s.as_bytes())
    }

    /// Appends a length-prefixed raw byte string (`std::string`), enforcing [`MAX_SIZE_OF_BYTE_ARRAYS`]
    /// without requiring valid UTF-8 (`libraries/libfc/include/fc/io/raw.hpp:309-313`).
    pub fn write_raw_string(&mut self, bytes: &[u8]) -> Result<(), CodecError> {
        self.write_bytes(bytes)
    }
}

/// Zero-allocation streaming `fc::raw` SHA-256 hasher.
///
/// Mirrors [`FcWriter`]'s exact canonical `fc::raw::pack` byte encoding while streaming
/// directly into `sha2::Sha256::update` without allocating an intermediate `Vec<u8>`.
#[derive(Debug, Default, Clone)]
pub struct FcSha256Writer {
    hasher: Sha256,
}

impl FcSha256Writer {
    /// Creates a fresh streaming `fc::raw` SHA-256 writer.
    #[must_use]
    pub fn new() -> Self {
        Self {
            hasher: Sha256::new(),
        }
    }

    /// Streams raw bytes directly into the SHA-256 state.
    #[inline]
    pub fn write_raw(&mut self, bytes: &[u8]) {
        self.hasher.update(bytes);
    }

    /// Streams a single byte.
    #[inline]
    pub fn write_u8(&mut self, v: u8) {
        self.hasher.update([v]);
    }

    /// Streams a canonical boolean byte (`0` or `1`).
    #[inline]
    pub fn write_bool(&mut self, v: bool) {
        self.write_u8(u8::from(v));
    }

    /// Streams a little-endian `u16`.
    #[inline]
    pub fn write_u16(&mut self, v: u16) {
        self.hasher.update(v.to_le_bytes());
    }

    /// Streams a little-endian `u32`.
    #[inline]
    pub fn write_u32(&mut self, v: u32) {
        self.hasher.update(v.to_le_bytes());
    }

    /// Streams a little-endian `u64`.
    #[inline]
    pub fn write_u64(&mut self, v: u64) {
        self.hasher.update(v.to_le_bytes());
    }

    /// Streams a little-endian `i64`.
    #[inline]
    pub fn write_i64(&mut self, v: i64) {
        self.hasher.update(v.to_le_bytes());
    }

    /// Streams an Antelope [`Name`] (`u64` little-endian).
    #[inline]
    pub fn write_name(&mut self, name: Name) {
        self.write_u64(name.as_u64());
    }

    /// Streams a [`BlockSlot`] (`u32` little-endian).
    #[inline]
    pub fn write_block_slot(&mut self, slot: BlockSlot) {
        self.write_u32(slot.as_u32());
    }

    /// Streams a 32-byte [`Checksum256`].
    #[inline]
    pub fn write_checksum(&mut self, digest: &Checksum256) {
        self.hasher.update(digest.as_bytes());
    }

    /// Streams a canonical `fc::unsigned_int` (`varuint32`) without heap allocation.
    #[inline]
    pub fn write_varuint32(&mut self, mut v: u32) {
        let mut buf = [0u8; 5];
        let mut idx = 0usize;
        loop {
            let mut byte = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                byte |= 0x80;
            }
            buf[idx] = byte;
            idx += 1;
            if v == 0 {
                break;
            }
        }
        self.hasher.update(&buf[..idx]);
    }

    /// Streams a canonical ZigZag-encoded `fc::signed_int` (`varint32`).
    #[inline]
    pub fn write_varint32(&mut self, v: i32) {
        let zigzag = ((v as u32) << 1) ^ ((v >> 31) as u32);
        self.write_varuint32(zigzag);
    }

    /// Streams a length-prefixed byte slice, enforcing [`MAX_SIZE_OF_BYTE_ARRAYS`].
    #[inline]
    pub fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), CodecError> {
        if bytes.len() > MAX_SIZE_OF_BYTE_ARRAYS {
            return Err(CodecError::ByteArrayTooLarge { len: bytes.len() });
        }
        let len = u32::try_from(bytes.len())
            .map_err(|_| CodecError::ByteArrayTooLarge { len: bytes.len() })?;
        self.write_varuint32(len);
        self.write_raw(bytes);
        Ok(())
    }

    /// Streams a length-prefixed UTF-8 string, enforcing [`MAX_SIZE_OF_BYTE_ARRAYS`].
    #[inline]
    pub fn write_str(&mut self, s: &str) -> Result<(), CodecError> {
        self.write_bytes(s.as_bytes())
    }

    /// Streams a length-prefixed raw byte string (`std::string`), enforcing [`MAX_SIZE_OF_BYTE_ARRAYS`].
    #[inline]
    pub fn write_raw_string(&mut self, bytes: &[u8]) -> Result<(), CodecError> {
        self.write_bytes(bytes)
    }

    /// Finalizes the SHA-256 digest.
    #[must_use]
    pub fn finalize(self) -> Checksum256 {
        let d = self.hasher.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&d);
        Checksum256(out)
    }
}

/// Returns the canonical `fc::unsigned_int` (`varuint32`) encoded byte length (`1..=5`).
#[inline]
#[must_use]
pub const fn varuint32_encoded_len(mut v: u32) -> usize {
    let mut len = 1usize;
    while v >= 0x80 {
        v >>= 7;
        len += 1;
    }
    len
}

/// Lenient `fc::raw::unpack` byte cursor matching Spring consensus deserialization.
///
/// Specifically mirrors `fc::raw::unpack(unsigned_int)` (stops after 5 bytes and
/// truncates, never errors except on EOF), `fc::raw::unpack(signed_int)` (unbounded
/// continuation loop with x86-64 mod-32 shift wrapping), `fc::raw::unpack(std::string)`
/// via [`FcReader::read_raw_string`] (no UTF-8 check), strict `0`/`1` booleans
/// (`raw.hpp:327`), [`MAX_SIZE_OF_BYTE_ARRAYS`], and [`MAX_NUM_ARRAY_ELEMENTS`].
#[derive(Debug, Clone)]
pub struct FcReader<'a> {
    input: &'a [u8],
    pos: usize,
}

impl<'a> FcReader<'a> {
    /// Creates a reader over `input`.
    #[must_use]
    pub const fn new(input: &'a [u8]) -> Self {
        Self { input, pos: 0 }
    }

    /// Returns the number of unread bytes remaining.
    #[must_use]
    pub const fn remaining(&self) -> usize {
        self.input.len().saturating_sub(self.pos)
    }

    /// Returns the current cursor offset.
    #[must_use]
    pub const fn position(&self) -> usize {
        self.pos
    }

    /// Reads an exact-length borrowed slice.
    pub fn read_exact(&mut self, len: usize) -> Result<&'a [u8], CodecError> {
        if self.remaining() < len {
            return Err(CodecError::UnexpectedEof {
                needed: len,
                remaining: self.remaining(),
            });
        }
        let slice = &self.input[self.pos..self.pos + len];
        self.pos += len;
        Ok(slice)
    }

    /// Reads a fixed-size byte array.
    pub fn read_exact_array<const N: usize>(&mut self) -> Result<[u8; N], CodecError> {
        let slice = self.read_exact(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    /// Reads a single byte.
    pub fn read_u8(&mut self) -> Result<u8, CodecError> {
        Ok(self.read_exact(1)?[0])
    }

    /// Reads a strict boolean (`0` or `1`), matching Spring `fc::raw::unpack(bool)` (`raw.hpp:327`).
    pub fn read_bool(&mut self) -> Result<bool, CodecError> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(CodecError::InvalidBool(other)),
        }
    }

    /// Reads a lenient boolean (`0 => false`, any non-zero byte `=> true`).
    pub fn read_bool_lenient(&mut self) -> Result<bool, CodecError> {
        Ok(self.read_u8()? != 0)
    }

    /// Reads an `fc::unsigned_int` (`varuint32`) matching Spring `fc::raw::unpack`
    /// (`libraries/libfc/include/fc/io/raw.hpp:245-253`):
    /// stops after at most 5 bytes (`by < 32`), truncating bits beyond bit 31 and
    /// never returning an error except on EOF.
    pub fn read_varuint32(&mut self) -> Result<u32, CodecError> {
        let mut value: u32 = 0;
        let mut by: u32 = 0;
        loop {
            let byte = self.read_u8()?;
            value |= u32::from(byte & 0x7f).wrapping_shl(by);
            by += 7;
            if (byte & 0x80) == 0 || by >= 32 {
                break;
            }
        }
        Ok(value)
    }

    /// Reads a ZigZag-encoded `fc::signed_int` (`varint32`) matching Spring
    /// `fc::raw::unpack` (`libraries/libfc/include/fc/io/raw.hpp:235-243`):
    /// loops without a byte-count cutoff until a byte with MSB `0` is read (or EOF),
    /// matching x86-64 shift-by-`by & 31` wrapping semantics.
    pub fn read_varint32(&mut self) -> Result<i32, CodecError> {
        let mut zigzag: u32 = 0;
        let mut by: u32 = 0;
        loop {
            let byte = self.read_u8()?;
            zigzag |= u32::from(byte & 0x7f).wrapping_shl(by);
            by = by.wrapping_add(7);
            if (byte & 0x80) == 0 {
                break;
            }
        }
        let value = ((zigzag >> 1) as i32) ^ -((zigzag & 1) as i32);
        Ok(value)
    }

    /// Reads a length-prefixed byte slice, enforcing [`MAX_SIZE_OF_BYTE_ARRAYS`].
    pub fn read_bytes(&mut self) -> Result<&'a [u8], CodecError> {
        let len = self.read_varuint32()? as usize;
        if len > MAX_SIZE_OF_BYTE_ARRAYS {
            return Err(CodecError::ByteArrayTooLarge { len });
        }
        self.read_exact(len)
    }

    /// Reads a length-prefixed raw byte string (`std::string`) without UTF-8 validation,
    /// matching Spring `fc::raw::unpack(std::string)` (`raw.hpp:315-320`).
    pub fn read_raw_string(&mut self) -> Result<Vec<u8>, CodecError> {
        Ok(self.read_bytes()?.to_vec())
    }

    /// Reads a length-prefixed UTF-8 string, enforcing [`MAX_SIZE_OF_BYTE_ARRAYS`].
    pub fn read_string(&mut self) -> Result<String, CodecError> {
        let bytes = self.read_bytes()?;
        let s = core::str::from_utf8(bytes)?;
        Ok(s.to_owned())
    }

    /// Decodes a length-prefixed `Vec<T>` enforcing an explicit element cap `max_len`
    /// (clamped to [`MAX_NUM_ARRAY_ELEMENTS`]) BEFORE allocating (`PRR-050`).
    pub fn read_vec_bounded<T: FcDecode>(&mut self, max_len: usize) -> Result<Vec<T>, CodecError> {
        let len = self.read_varuint32()? as usize;
        let cap = max_len.min(MAX_NUM_ARRAY_ELEMENTS);
        if len > cap {
            return Err(CodecError::ArrayTooLarge { len });
        }
        let mut out = Vec::with_capacity(len.min(1024));
        for _ in 0..len {
            out.push(T::fc_decode(self)?);
        }
        Ok(out)
    }
}

/// Canonical `fc::raw::pack` encoder for consensus types.
pub trait FcEncode {
    /// Encodes `self` canonically into `writer`.
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError>;

    /// Convenience helper encoding `self` into a newly allocated byte vector.
    fn to_fc_bytes(&self) -> Result<Vec<u8>, CodecError> {
        let mut writer = FcWriter::new();
        self.fc_encode(&mut writer)?;
        Ok(writer.into_bytes())
    }
}

/// Lenient `fc::raw::unpack` decoder for consensus types.
pub trait FcDecode: Sized {
    /// Decodes an instance of `Self` from `reader`.
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError>;

    /// Convenience helper decoding from a byte slice (allows trailing bytes unless
    /// checked with [`FcDecode::from_fc_bytes_exact`]).
    fn from_fc_bytes(bytes: &[u8]) -> Result<Self, CodecError> {
        let mut reader = FcReader::new(bytes);
        Self::fc_decode(&mut reader)
    }

    /// Convenience helper decoding from a byte slice and rejecting trailing unread bytes.
    fn from_fc_bytes_exact(bytes: &[u8], kind: &'static str) -> Result<Self, CodecError> {
        let mut reader = FcReader::new(bytes);
        let value = Self::fc_decode(&mut reader)?;
        if reader.remaining() != 0 {
            return Err(CodecError::TrailingBytes {
                kind,
                remaining: reader.remaining(),
            });
        }
        Ok(value)
    }
}

impl FcEncode for bool {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        writer.write_u8(u8::from(*self));
        Ok(())
    }
}

impl FcDecode for bool {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        reader.read_bool()
    }
}

impl FcEncode for u8 {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        writer.write_u8(*self);
        Ok(())
    }
}

impl FcDecode for u8 {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        reader.read_u8()
    }
}

impl FcEncode for i8 {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        writer.write_u8(*self as u8);
        Ok(())
    }
}

impl FcDecode for i8 {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(reader.read_u8()? as Self)
    }
}

macro_rules! impl_le_int_codec {
    ($($ty:ty => $len:expr),* $(,)?) => {
        $(
            impl FcEncode for $ty {
                fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
                    writer.write_raw(&self.to_le_bytes());
                    Ok(())
                }
            }

            impl FcDecode for $ty {
                fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
                    Ok(Self::from_le_bytes(reader.read_exact_array::<$len>()?))
                }
            }
        )*
    };
}

impl_le_int_codec!(
    u16 => 2,
    i16 => 2,
    u32 => 4,
    i32 => 4,
    u64 => 8,
    i64 => 8,
    u128 => 16,
    i128 => 16,
);

impl FcEncode for VarUint32 {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        writer.write_varuint32(self.0);
        Ok(())
    }
}

impl FcDecode for VarUint32 {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self(reader.read_varuint32()?))
    }
}

impl FcEncode for VarInt32 {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        writer.write_varint32(self.0);
        Ok(())
    }
}

impl FcDecode for VarInt32 {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self(reader.read_varint32()?))
    }
}

impl FcEncode for FcBytes {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        writer.write_bytes(&self.0)
    }
}

impl FcDecode for FcBytes {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self(reader.read_bytes()?.to_vec()))
    }
}

impl FcEncode for FcRawString {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        writer.write_raw_string(&self.0)
    }
}

impl FcDecode for FcRawString {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self(reader.read_raw_string()?))
    }
}

impl FcEncode for str {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        writer.write_str(self)
    }
}

impl FcEncode for String {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        writer.write_str(self)
    }
}

impl FcDecode for String {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        reader.read_string()
    }
}

impl<const N: usize> FcEncode for [u8; N] {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        writer.write_raw(self);
        Ok(())
    }
}

impl<const N: usize> FcDecode for [u8; N] {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        reader.read_exact_array::<N>()
    }
}

impl<T: FcEncode> FcEncode for Option<T> {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        match self {
            None => false.fc_encode(writer),
            Some(v) => {
                true.fc_encode(writer)?;
                v.fc_encode(writer)
            }
        }
    }
}

impl<T: FcDecode> FcDecode for Option<T> {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        if reader.read_bool()? {
            Ok(Some(T::fc_decode(reader)?))
        } else {
            Ok(None)
        }
    }
}

impl<T: FcEncode> FcEncode for Vec<T> {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        if self.len() > MAX_NUM_ARRAY_ELEMENTS {
            return Err(CodecError::ArrayTooLarge { len: self.len() });
        }
        let len =
            u32::try_from(self.len()).map_err(|_| CodecError::ArrayTooLarge { len: self.len() })?;
        writer.write_varuint32(len);
        for item in self {
            item.fc_encode(writer)?;
        }
        Ok(())
    }
}

impl<T: FcDecode> FcDecode for Vec<T> {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        let len = reader.read_varuint32()? as usize;
        if len > MAX_NUM_ARRAY_ELEMENTS {
            return Err(CodecError::ArrayTooLarge { len });
        }
        // Cap preallocation to prevent OOM on adversarial huge counts with tiny buffers.
        let mut out = Self::with_capacity(len.min(1024));
        for _ in 0..len {
            out.push(T::fc_decode(reader)?);
        }
        Ok(out)
    }
}

impl<A: FcEncode, B: FcEncode> FcEncode for (A, B) {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.0.fc_encode(writer)?;
        self.1.fc_encode(writer)
    }
}

impl<A: FcDecode, B: FcDecode> FcDecode for (A, B) {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        let a = A::fc_decode(reader)?;
        let b = B::fc_decode(reader)?;
        Ok((a, b))
    }
}

impl FcEncode for Name {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.0.fc_encode(writer)
    }
}

impl FcDecode for Name {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self(u64::fc_decode(reader)?))
    }
}

impl FcEncode for BlockSlot {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.0.fc_encode(writer)
    }
}

impl FcDecode for BlockSlot {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self(u32::fc_decode(reader)?))
    }
}

impl FcEncode for Checksum256 {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        writer.write_raw(&self.0);
        Ok(())
    }
}

impl FcDecode for Checksum256 {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self(reader.read_exact_array::<32>()?))
    }
}

#[cfg(test)]
mod tests {
    use core::str::FromStr;

    use super::*;

    #[test]
    fn canonical_varuint32_and_lenient_decode() {
        for value in [0u32, 1, 127, 128, 16_384, u32::MAX] {
            let mut w = FcWriter::new();
            w.write_varuint32(value);
            let mut r = FcReader::new(w.as_slice());
            assert_eq!(r.read_varuint32().expect("decode"), value);
            assert_eq!(r.remaining(), 0);
        }

        // Lenient fc::raw::unpack accepts non-canonical overlong encodings within 5 bytes.
        let mut lenient = FcReader::new(&[0x80, 0x00]);
        assert_eq!(lenient.read_varuint32().expect("lenient zero"), 0);

        // Spring `fc::raw::unpack(unsigned_int)` stops after 5 bytes (`by < 32`), truncating
        // upper bits of byte 5 and ignoring byte 5's continuation bit without erroring.
        let mut five_plus = FcReader::new(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x42]);
        assert_eq!(five_plus.read_varuint32(), Ok(0));
        assert_eq!(five_plus.remaining(), 1);
        assert_eq!(five_plus.read_u8(), Ok(0x42));

        let mut trunc_hi = FcReader::new(&[0xff, 0xff, 0xff, 0xff, 0x7f]);
        assert_eq!(trunc_hi.read_varuint32(), Ok(u32::MAX));

        // Spring `fc::raw::unpack(signed_int)` has no 5-byte length cutoff and consumes
        // continuation bytes until MSB == 0.
        let mut long_varint = FcReader::new(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x00]);
        assert_eq!(long_varint.read_varint32(), Ok(0));
        assert_eq!(long_varint.remaining(), 0);

        // Spring `fc::raw::unpack(std::string)` allows arbitrary non-UTF-8 bytes.
        let raw_bytes = vec![0xff, 0xfe, 0x00, b'a'];
        let packed_raw = FcRawString(raw_bytes.clone())
            .to_fc_bytes()
            .expect("pack raw str");
        let unpacked_raw =
            FcRawString::from_fc_bytes_exact(&packed_raw, "FcRawString").expect("unpack raw str");
        assert_eq!(unpacked_raw.0, raw_bytes);
    }

    #[test]
    fn zigzag_varint32_matches_spring() {
        // Spring ZigZag mapping: 0 -> 0, -1 -> 1, 1 -> 2, -2 -> 3, 2 -> 4, i32::MAX -> u32::MAX - 1, i32::MIN -> u32::MAX.
        let known_pairs = [
            (0i32, vec![0x00]),
            (-1, vec![0x01]),
            (1, vec![0x02]),
            (-2, vec![0x03]),
            (2, vec![0x04]),
            (63, vec![0x7e]),
            (-64, vec![0x7f]),
            (64, vec![0x80, 0x01]),
            (i32::MAX, vec![0xfe, 0xff, 0xff, 0xff, 0x0f]),
            (i32::MIN, vec![0xff, 0xff, 0xff, 0xff, 0x0f]),
        ];
        for (val, expected) in known_pairs {
            let encoded = VarInt32(val).to_fc_bytes().expect("encode varint32");
            assert_eq!(encoded, expected, "varint32 encoding mismatch for {val}");
            let decoded =
                VarInt32::from_fc_bytes_exact(&encoded, "VarInt32").expect("decode varint32");
            assert_eq!(decoded.0, val);
        }
    }

    #[test]
    fn strict_bool_and_primitives_round_trip() {
        assert_eq!(bool::from_fc_bytes(&[0]), Ok(false));
        assert_eq!(bool::from_fc_bytes(&[1]), Ok(true));
        assert_eq!(bool::from_fc_bytes(&[2]), Err(CodecError::InvalidBool(2)));
        assert_eq!(FcReader::new(&[2]).read_bool_lenient(), Ok(true));

        let name = Name::from_str("eosio.token").expect("valid");
        let encoded = name.to_fc_bytes().expect("encode");
        assert_eq!(Name::from_fc_bytes(&encoded).expect("decode"), name);

        let slot = BlockSlot(42_000);
        let slot_bytes = slot.to_fc_bytes().expect("encode slot");
        assert_eq!(BlockSlot::from_fc_bytes(&slot_bytes).expect("decode"), slot);

        // Signed/unsigned integer widths + containers.
        assert_eq!(
            i16::from_fc_bytes(&(-1234i16).to_fc_bytes().expect("enc")).expect("dec"),
            -1234
        );
        assert_eq!(
            i128::from_fc_bytes(&i128::MIN.to_fc_bytes().expect("enc")).expect("dec"),
            i128::MIN
        );
        assert_eq!(
            u128::from_fc_bytes(&u128::MAX.to_fc_bytes().expect("enc")).expect("dec"),
            u128::MAX
        );

        let opt_some: Option<String> = Some("savanna".to_owned());
        let opt_none: Option<String> = None;
        assert_eq!(
            Option::<String>::from_fc_bytes_exact(
                &opt_some.to_fc_bytes().expect("enc"),
                "Option<String>"
            )
            .expect("dec"),
            opt_some
        );
        assert_eq!(
            Option::<String>::from_fc_bytes_exact(
                &opt_none.to_fc_bytes().expect("enc"),
                "Option<String>"
            )
            .expect("dec"),
            opt_none
        );

        let pairs: Vec<(u16, String)> = vec![(0, "a".into()), (2, "bc".into())];
        let packed = pairs.to_fc_bytes().expect("encode vec");
        assert_eq!(
            Vec::<(u16, String)>::from_fc_bytes_exact(&packed, "Vec").expect("decode vec"),
            pairs
        );
    }

    #[test]
    fn rejects_oversized_array_count() {
        let mut w = FcWriter::new();
        w.write_varuint32((MAX_NUM_ARRAY_ELEMENTS + 1) as u32);
        let err = Vec::<u32>::from_fc_bytes(w.as_slice()).expect_err("must reject > 1M elements");
        assert_eq!(
            err,
            CodecError::ArrayTooLarge {
                len: MAX_NUM_ARRAY_ELEMENTS + 1
            }
        );
    }
}
