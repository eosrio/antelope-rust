//! 256-bit digest/identifier type (`fc::sha256` / `eosio::chain::checksum256_type`).

use core::fmt;
use core::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use thiserror::Error;

/// Error returned when decoding a [`Checksum256`] from hex or bytes.
#[derive(Debug, Clone, PartialEq, Error)]
pub enum ChecksumError {
    /// Hex string did not decode to exactly 32 bytes.
    #[error("invalid checksum256 length: expected 32 bytes (64 hex chars), got {actual} bytes")]
    InvalidLength {
        /// Actual decoded byte length.
        actual: usize,
    },
    /// Hex string contained invalid hexadecimal characters or odd length.
    #[error("invalid hex in checksum256: {0}")]
    InvalidHex(#[from] hex::FromHexError),
}

/// 256-bit SHA-256 digest used for block IDs, transaction IDs, chain IDs,
/// merkle roots, and protocol feature digests.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Checksum256(pub [u8; 32]);

impl Checksum256 {
    /// All-zero 32-byte digest.
    pub const ZERO: Self = Self([0u8; 32]);

    /// Constructs a [`Checksum256`] from a raw 32-byte array.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns a reference to the underlying 32 bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Returns `true` if all 32 bytes are zero.
    #[must_use]
    pub fn is_zero(&self) -> bool {
        self.0 == [0u8; 32]
    }
}

impl From<[u8; 32]> for Checksum256 {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl From<Checksum256> for [u8; 32] {
    fn from(value: Checksum256) -> Self {
        value.0
    }
}

impl AsRef<[u8]> for Checksum256 {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl FromStr for Checksum256 {
    type Err = ChecksumError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let decoded = hex::decode(s)?;
        if decoded.len() != 32 {
            return Err(ChecksumError::InvalidLength {
                actual: decoded.len(),
            });
        }
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&decoded);
        Ok(Self(bytes))
    }
}

impl fmt::Display for Checksum256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

impl fmt::Debug for Checksum256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Checksum256({self})")
    }
}

impl Serialize for Checksum256 {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for Checksum256 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::from_str(&raw).map_err(de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_round_trip() {
        let vaulta = "aca376f206b8fc25a6ed44dbdc66547c36c6c33e3a119ffbeaef943642f0e906";
        let id = Checksum256::from_str(vaulta).expect("valid 64-char hex");
        assert_eq!(id.to_string(), vaulta);
        assert!(!id.is_zero());
    }

    #[test]
    fn rejects_bad_lengths_and_hex() {
        assert!(matches!(
            Checksum256::from_str("abcd"),
            Err(ChecksumError::InvalidLength { actual: 2 })
        ));
        assert!(matches!(
            Checksum256::from_str("zzzz"),
            Err(ChecksumError::InvalidHex(_))
        ));
    }
}
