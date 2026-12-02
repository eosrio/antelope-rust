//! Canonical Antelope 64-bit base32 account/action/table name (`eosio::chain::name`).

use core::fmt;
use core::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use thiserror::Error;

const CHARMAP: &[u8; 32] = b".12345abcdefghijklmnopqrstuvwxyz";

/// Error returned when parsing a string into a canonical Antelope [`Name`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum NameError {
    /// Input exceeded the 13-character Antelope name limit.
    #[error("name is longer than 13 characters: '{input}'")]
    TooLong {
        /// The offending input string.
        input: String,
    },
    /// Input was not normalized (invalid character, trailing dot, or 13th char > `'j'`).
    #[error("name is not properly normalized: input '{input}', normalized '{normalized}'")]
    NotNormalized {
        /// The offending input string.
        input: String,
        /// The canonical round-tripped form of the encoded bits.
        normalized: String,
    },
}

/// Canonical Antelope 64-bit base32-encoded name (`eosio::chain::name`).
///
/// Mirrors Spring `libraries/chain/include/eosio/chain/name.hpp` and `name.cpp`:
/// the first 12 characters occupy 5 bits each (bits `63..4`) and the optional
/// 13th character occupies the low 4 bits (`3..0`, restricted to `.12345abcdefghij`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Name(pub u64);

impl Name {
    /// Empty name (`0`, displayed as `""`).
    pub const EMPTY: Self = Self(0);

    /// Constructs a [`Name`] directly from its raw 64-bit integer value.
    #[must_use]
    pub const fn from_raw(value: u64) -> Self {
        Self(value)
    }

    /// Returns the raw 64-bit integer representation.
    #[must_use]
    pub const fn as_u64(self) -> u64 {
        self.0
    }

    /// Returns `true` if the name is empty (`0`).
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Converts an ASCII byte into its 5-bit Antelope symbol value (`0..=31`).
    #[must_use]
    pub const fn char_to_symbol(c: u8) -> u64 {
        match c {
            b'a'..=b'z' => (c - b'a') as u64 + 6,
            b'1'..=b'5' => (c - b'1') as u64 + 1,
            _ => 0,
        }
    }

    /// Encodes a string using Spring's `string_to_uint64_t` bit layout without
    /// enforcing normalization checks.
    #[must_use]
    pub const fn encode_unchecked(s: &str) -> u64 {
        let bytes = s.as_bytes();
        let mut n = 0u64;
        let mut i = 0usize;
        while i < bytes.len() && i < 12 {
            n |= (Self::char_to_symbol(bytes[i]) & 0x1f) << (64 - 5 * (i + 1));
            i += 1;
        }
        if i < bytes.len() && i == 12 {
            n |= Self::char_to_symbol(bytes[12]) & 0x0f;
        }
        n
    }

    /// Returns the dot-separated prefix matching Spring `name::prefix()`.
    ///
    /// For example, `"eosio.token"` -> `"eosio"`, `"eosio"` -> `"eosio"`.
    #[must_use]
    pub const fn prefix(self) -> Self {
        let mut result = self.0;
        let mut not_dot_seen = false;
        let mut mask = 0x0fu64;
        let mut offset = 0u32;

        while offset <= 59 {
            let c = (self.0 >> offset) & mask;
            if c == 0 {
                if not_dot_seen {
                    result = (self.0 >> offset) << offset;
                    break;
                }
            } else {
                not_dot_seen = true;
            }

            if offset == 0 {
                offset += 4;
                mask = 0x1f;
            } else {
                offset += 5;
            }
        }

        Self(result)
    }
}

impl FromStr for Name {
    type Err = NameError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.len() > 13 {
            return Err(NameError::TooLong {
                input: s.to_owned(),
            });
        }
        let encoded = Self(Self::encode_unchecked(s));
        let normalized = encoded.to_string();
        if normalized != s {
            return Err(NameError::NotNormalized {
                input: s.to_owned(),
                normalized,
            });
        }
        Ok(encoded)
    }
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut buf = [b'.'; 13];
        let mut tmp = self.0;
        for i in 0..=12usize {
            let mask = if i == 0 { 0x0f } else { 0x1f };
            let idx = (tmp & mask) as usize;
            buf[12 - i] = CHARMAP[idx];
            tmp >>= if i == 0 { 4 } else { 5 };
        }
        let mut end = 13;
        while end > 0 && buf[end - 1] == b'.' {
            end -= 1;
        }
        // SAFETY-FREE: every byte in CHARMAP is valid ASCII.
        let s = core::str::from_utf8(&buf[..end]).unwrap_or("");
        f.write_str(s)
    }
}

impl Serialize for Name {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for Name {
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
    fn canonical_names_round_trip() {
        let cases = [
            ("", 0u64),
            ("eosio", 0x5530_ea00_0000_0000),
            ("eosio.token", 0x5530_ea03_3482_a600),
            ("eosio.prods", 0x5530_ea02_b7a2_7000),
            ("1", 0x0800_0000_0000_0000),
            ("a", 0x3000_0000_0000_0000),
            ("zzzzzzzzzzzzj", u64::MAX),
            ("12345abcdefgj", Name::encode_unchecked("12345abcdefgj")),
        ];

        for (text, expected_raw) in cases {
            let parsed = Name::from_str(text).expect("valid canonical name");
            assert_eq!(parsed.as_u64(), expected_raw, "raw mismatch for '{text}'");
            assert_eq!(parsed.to_string(), text, "display mismatch for '{text}'");
        }
    }

    #[test]
    fn rejects_invalid_and_unnormalized_names() {
        assert!(matches!(
            Name::from_str("abcdefghijklmn"),
            Err(NameError::TooLong { .. })
        ));
        // Trailing dot is unnormalized in Spring name::set.
        assert!(matches!(
            Name::from_str("eosio."),
            Err(NameError::NotNormalized { .. })
        ));
        // 13th char 'k' exceeds the 4-bit range (0..=15 -> '.12345abcdefghij').
        assert!(matches!(
            Name::from_str("zzzzzzzzzzzzk"),
            Err(NameError::NotNormalized { .. })
        ));
        // Uppercase and digits 6..9 are invalid.
        assert!(Name::from_str("EOSIO").is_err());
        assert!(Name::from_str("acct6").is_err());
    }

    #[test]
    fn prefix_matches_spring() {
        let token = Name::from_str("eosio.token").expect("valid");
        let eosio = Name::from_str("eosio").expect("valid");
        assert_eq!(token.prefix(), eosio);
        assert_eq!(eosio.prefix(), eosio);
    }
}
