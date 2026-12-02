//! Consensus `fc::raw` binary serialization traits: canonical write (`FcEncode`)
//! and Spring-compatible lenient read (`FcDecode`).

use thiserror::Error;

use crate::{BlockSlot, Checksum256, Name};

/// Consensus byte-array size limit from Spring `libraries/chain/include/eosio/chain/config.hpp:93`.
pub const MAX_SIZE_OF_BYTE_ARRAYS: usize = 20 * 1024 * 1024;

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
    /// `bool` byte was neither `0` nor `1`.
    #[error("invalid bool byte: expected 0 or 1, got {0}")]
    InvalidBool(u8),
    /// Byte array or vector exceeded [`MAX_SIZE_OF_BYTE_ARRAYS`].
    #[error("byte array length {len} exceeds MAX_SIZE_OF_BYTE_ARRAYS ({MAX_SIZE_OF_BYTE_ARRAYS})")]
    ByteArrayTooLarge {
        /// Decoded or encoded byte length.
        len: usize,
    },
    /// Invalid UTF-8 encountered while decoding a string.
    #[error("invalid UTF-8 string: {0}")]
    InvalidUtf8(#[from] core::str::Utf8Error),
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
}

/// Lenient `fc::raw::unpack` byte cursor matching Spring consensus deserialization.
///
/// Specifically mirrors `fc::raw::unpack(unsigned_int)` by accepting non-canonical
/// multi-byte `varuint32` encodings up to the 5-byte shift boundary (`shift < 35`),
/// while enforcing strict `0`/`1` booleans and [`MAX_SIZE_OF_BYTE_ARRAYS`].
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

    /// Reads a single byte.
    pub fn read_u8(&mut self) -> Result<u8, CodecError> {
        Ok(self.read_exact(1)?[0])
    }

    /// Reads a strict boolean (`0` or `1`).
    pub fn read_bool(&mut self) -> Result<bool, CodecError> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(CodecError::InvalidBool(other)),
        }
    }

    /// Reads an `fc::unsigned_int` (`varuint32`) using Spring's lenient 5-byte cutoff.
    pub fn read_varuint32(&mut self) -> Result<u32, CodecError> {
        let mut value: u64 = 0;
        let mut shift: u32 = 0;
        loop {
            let byte = self.read_u8()?;
            value |= u64::from(byte & 0x7f) << shift;
            if (byte & 0x80) == 0 {
                break;
            }
            shift += 7;
            if shift >= 35 {
                return Err(CodecError::InvalidVarUint32);
            }
        }
        u32::try_from(value).map_err(|_| CodecError::InvalidVarUint32)
    }

    /// Reads a length-prefixed byte slice, enforcing [`MAX_SIZE_OF_BYTE_ARRAYS`].
    pub fn read_bytes(&mut self) -> Result<&'a [u8], CodecError> {
        let len = self.read_varuint32()? as usize;
        if len > MAX_SIZE_OF_BYTE_ARRAYS {
            return Err(CodecError::ByteArrayTooLarge { len });
        }
        self.read_exact(len)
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

    /// Convenience helper decoding from a byte slice.
    fn from_fc_bytes(bytes: &[u8]) -> Result<Self, CodecError> {
        let mut reader = FcReader::new(bytes);
        Self::fc_decode(&mut reader)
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

impl FcEncode for u32 {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        writer.write_raw(&self.to_le_bytes());
        Ok(())
    }
}

impl FcDecode for u32 {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        let bytes = reader.read_exact(4)?;
        Ok(Self::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3],
        ]))
    }
}

impl FcEncode for u64 {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        writer.write_raw(&self.to_le_bytes());
        Ok(())
    }
}

impl FcDecode for u64 {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        let bytes = reader.read_exact(8)?;
        let mut arr = [0u8; 8];
        arr.copy_from_slice(bytes);
        Ok(Self::from_le_bytes(arr))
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
        let bytes = reader.read_exact(32)?;
        let mut arr = [0u8; 32];
        arr.copy_from_slice(bytes);
        Ok(Self(arr))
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

        // 6-byte continuation sequence exceeds the 5-byte cutoff and must fail.
        let mut too_long = FcReader::new(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x00]);
        assert_eq!(too_long.read_varuint32(), Err(CodecError::InvalidVarUint32));
    }

    #[test]
    fn strict_bool_and_primitives_round_trip() {
        assert_eq!(bool::from_fc_bytes(&[0]), Ok(false));
        assert_eq!(bool::from_fc_bytes(&[1]), Ok(true));
        assert_eq!(bool::from_fc_bytes(&[2]), Err(CodecError::InvalidBool(2)));

        let name = Name::from_str("eosio.token").expect("valid");
        let encoded = name.to_fc_bytes().expect("encode");
        assert_eq!(Name::from_fc_bytes(&encoded).expect("decode"), name);

        let slot = BlockSlot(42_000);
        let slot_bytes = slot.to_fc_bytes().expect("encode slot");
        assert_eq!(BlockSlot::from_fc_bytes(&slot_bytes).expect("decode"), slot);
    }
}
