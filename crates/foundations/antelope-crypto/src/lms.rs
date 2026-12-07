//! Pure-Rust, zero-dependency RFC 8554 / NIST SP 800-208 **LMS & 2-level HSS**
//! stateful hash-based signatures implemented directly over `sha2 0.10`.
//!
//! Specification compliance:
//! - Exact RFC 8554 domain separation constants (`D_PBLC = 0x8080`, `D_MESG = 0x8181`,
//!   `D_LEAF = 0x8282`, `D_INTR = 0x8383`).
//! - LMOTS parameter sets:
//!   - `LMOTS_SHA256_N32_W4` (`typecode = 3`, `n = 32`, `w = 4`, `p = 67`, `ls = 4`)
//!   - `LMOTS_SHA256_N32_W8` (`typecode = 4`, `n = 32`, `w = 8`, `p = 34`, `ls = 0`)
//! - LMS tree parameter sets:
//!   - `LMS_SHA256_M32_H5` (`typecode = 5`, `32` leaves — instant unit tests)
//!   - `LMS_SHA256_M32_H10` (`typecode = 6`, `1,024` leaves)
//!   - `LMS_SHA256_M32_H15` (`typecode = 7`, `32,768` leaves)
//!   - `LMS_SHA256_M32_H20` (`typecode = 8`, `1,048,576` leaves)
//!   - `LMS_SHA256_M32_H25` (`typecode = 9`, `33,554,432` leaves)
//! - 2-level HSS (`HssPublicKey` = `60` B, `HssSignature`, `HssSecretState` with automatic
//!   bottom-tree rollover and strict top/bottom monotonicity).
//! - Monotonic stateful signing guards:
//!   - [`LmsSecretState::sign_next`] increments `next_leaf_index` strictly monotonically and
//!     returns [`CryptoError::LmsExhausted`] once `q >= max_leaves`.
//!   - [`LmsSecretState::sign_at_leaf`] fails closed with [`CryptoError::LmsLeafReuse`] whenever
//!     `q < next_leaf_index` and advances `next_leaf_index = q + 1`.
//! - Secret material is `ZeroizeOnDrop` and strictly redacted in `Debug`. Zero `unsafe` code.

use antelope_primitives::{
    WIRE_LMS_PUBLIC_KEY_LEN, WIRE_PQ_KEY_HINT_LEN, WirePublicKey, WireSignature,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::keys::CryptoError;
use crate::signer::{base58_decode, base58_encode};

/// RFC 8554 §4.3 LMOTS public key domain separator (`0x8080`).
pub const D_PBLC: [u8; 2] = [0x80, 0x80];

/// RFC 8554 §4.5 LMOTS message hashing domain separator (`0x8181`).
pub const D_MESG: [u8; 2] = [0x81, 0x81];

/// RFC 8554 §5.3 LMS leaf node hashing domain separator (`0x8282`).
pub const D_LEAF: [u8; 2] = [0x82, 0x82];

/// RFC 8554 §5.3 LMS internal node hashing domain separator (`0x8383`).
pub const D_INTR: [u8; 2] = [0x83, 0x83];

/// Hash output length `n = m = 32` bytes (SHA-256).
pub const LMS_HASH_LEN: usize = 32;

/// LMS tree identifier `I` length (`16` bytes, RFC 8554 §5.3).
pub const LMS_ID_LEN: usize = 16;

/// Seed length for RFC 8554 Appendix A deterministic secret-chain derivation (`32` bytes).
pub const LMS_SEED_LEN: usize = 32;

/// Wire byte length of a single-tree RFC 8554 LMS public key (`56` bytes).
pub const LMS_PUBLIC_KEY_LEN: usize = WIRE_LMS_PUBLIC_KEY_LEN;

/// Wire byte length of a 2-level RFC 8554 HSS public key (`4 + 56 = 60` bytes).
pub const HSS_PUBLIC_KEY_LEN: usize = 4 + LMS_PUBLIC_KEY_LEN;

/// Serialized `PVT_LMS_` private-state payload length (`4 + 4 + 16 + 32 + 8 = 64` bytes).
pub const LMS_PRIVATE_STATE_LEN: usize = 64;

/// Antelope string prefix for LMS public keys.
pub const LMS_PUBLIC_KEY_PREFIX: &str = "PUB_LMS_";

/// Antelope string prefix for LMS private states.
pub const LMS_PRIVATE_KEY_PREFIX: &str = "PVT_LMS_";

/// Antelope string prefix for LMS signatures.
pub const LMS_SIGNATURE_PREFIX: &str = "SIG_LMS_";

/// Checksum domain tag appended before SHA-256 truncation for `*_LMS_*` Base58 strings.
pub const LMS_CHECKSUM_DOMAIN: &[u8] = b"LMS";

/// Domain prefix for RFC 8554 LMS Proof-of-Possession signing.
pub const ANTELOPE_LMS_POP_DOMAIN: &[u8] = b"ANTELOPE_LMS_POP_V1";

const CHECKSUM_LEN: usize = 4;

/// Maximum tree height constructed eagerly in memory by [`LmsSecretState::from_seed`].
/// `H15` holds `32,768` leaves (`2 MiB` tree table); `H20`/`H25` exceed fast single-shot
/// RAM builds and should use 2-level HSS or externally persisted subtrees.
pub const MAX_IN_MEMORY_TREE_HEIGHT: u32 = 15;

/// RFC 8554 LMOTS parameter set (`SHA-256`, `n = 32`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum LmotsParam {
    /// `LMOTS_SHA256_N32_W4`: `typecode = 3`, `w = 4`, `p = 67`, `ls = 4`, OTS sig = `2,180` B.
    Sha256N32W4,
    /// `LMOTS_SHA256_N32_W8`: `typecode = 4`, `w = 8`, `p = 34`, `ls = 0`, OTS sig = `1,124` B.
    Sha256N32W8,
}

impl LmotsParam {
    /// RFC 8554 Table 1 numeric typecode.
    #[must_use]
    pub const fn typecode(self) -> u32 {
        match self {
            Self::Sha256N32W4 => 0x0000_0003,
            Self::Sha256N32W8 => 0x0000_0004,
        }
    }

    /// Parses an RFC 8554 LMOTS typecode.
    pub const fn from_typecode(code: u32) -> Result<Self, CryptoError> {
        match code {
            0x0000_0003 => Ok(Self::Sha256N32W4),
            0x0000_0004 => Ok(Self::Sha256N32W8),
            _ => Err(CryptoError::InvalidPublicKey {
                reason: "unsupported RFC 8554 LMOTS typecode",
            }),
        }
    }

    /// Winternitz bit width `w` (`4` or `8`).
    #[must_use]
    pub const fn w(self) -> usize {
        match self {
            Self::Sha256N32W4 => 4,
            Self::Sha256N32W8 => 8,
        }
    }

    /// Number of hash chains `p` (`67` for W4, `34` for W8).
    #[must_use]
    pub const fn p(self) -> usize {
        match self {
            Self::Sha256N32W4 => 67,
            Self::Sha256N32W8 => 34,
        }
    }

    /// Checksum left-shift `ls` (`4` for W4, `0` for W8).
    #[must_use]
    pub const fn ls(self) -> u32 {
        match self {
            Self::Sha256N32W4 => 4,
            Self::Sha256N32W8 => 0,
        }
    }

    /// Maximum Winternitz digit value `2^w - 1` (`15` for W4, `255` for W8).
    #[must_use]
    pub const fn max_digit(self) -> u8 {
        match self {
            Self::Sha256N32W4 => 15,
            Self::Sha256N32W8 => 255,
        }
    }

    /// Serialized LMOTS signature byte length (`4 + 32 + p * 32`).
    #[must_use]
    pub const fn signature_len(self) -> usize {
        4 + LMS_HASH_LEN + self.p() * LMS_HASH_LEN
    }
}

/// RFC 8554 LMS Merkle tree height parameter set (`SHA-256`, `m = 32`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum LmsTreeParam {
    /// `LMS_SHA256_M32_H5`: `typecode = 5`, `h = 5`, `32` leaves.
    H5,
    /// `LMS_SHA256_M32_H10`: `typecode = 6`, `h = 10`, `1,024` leaves.
    H10,
    /// `LMS_SHA256_M32_H15`: `typecode = 7`, `h = 15`, `32,768` leaves.
    H15,
    /// `LMS_SHA256_M32_H20`: `typecode = 8`, `h = 20`, `1,048,576` leaves.
    H20,
    /// `LMS_SHA256_M32_H25`: `typecode = 9`, `h = 25`, `33,554,432` leaves.
    H25,
}

impl LmsTreeParam {
    /// RFC 8554 Table 2 numeric typecode.
    #[must_use]
    pub const fn typecode(self) -> u32 {
        match self {
            Self::H5 => 0x0000_0005,
            Self::H10 => 0x0000_0006,
            Self::H15 => 0x0000_0007,
            Self::H20 => 0x0000_0008,
            Self::H25 => 0x0000_0009,
        }
    }

    /// Parses an RFC 8554 LMS typecode.
    pub const fn from_typecode(code: u32) -> Result<Self, CryptoError> {
        match code {
            0x0000_0005 => Ok(Self::H5),
            0x0000_0006 => Ok(Self::H10),
            0x0000_0007 => Ok(Self::H15),
            0x0000_0008 => Ok(Self::H20),
            0x0000_0009 => Ok(Self::H25),
            _ => Err(CryptoError::InvalidPublicKey {
                reason: "unsupported RFC 8554 LMS tree typecode",
            }),
        }
    }

    /// Merkle tree height `h`.
    #[must_use]
    pub const fn height(self) -> u32 {
        match self {
            Self::H5 => 5,
            Self::H10 => 10,
            Self::H15 => 15,
            Self::H20 => 20,
            Self::H25 => 25,
        }
    }

    /// Total one-time signature capacity `2^h`.
    #[must_use]
    pub const fn max_leaves(self) -> u64 {
        1u64 << self.height()
    }
}

/// Complete RFC 8554 LMS parameter tuple `(tree_param, lmots_param)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct LmsParamSet {
    /// LMS Merkle tree height (`H5`, `H10`, `H15`, `H20`, or `H25`).
    pub tree: LmsTreeParam,
    /// LMOTS Winternitz parameter (`W4` or `W8`).
    pub ots: LmotsParam,
}

impl LmsParamSet {
    /// `LMS_SHA256_M32_H5` + `LMOTS_SHA256_N32_W4` (`32` leaves, `2,348` B sig).
    pub const H5_W4: Self = Self {
        tree: LmsTreeParam::H5,
        ots: LmotsParam::Sha256N32W4,
    };
    /// `LMS_SHA256_M32_H5` + `LMOTS_SHA256_N32_W8` (`32` leaves, `1,292` B sig).
    pub const H5_W8: Self = Self {
        tree: LmsTreeParam::H5,
        ots: LmotsParam::Sha256N32W8,
    };
    /// `LMS_SHA256_M32_H10` + `LMOTS_SHA256_N32_W4` (`1,024` leaves, `2,508` B sig).
    pub const H10_W4: Self = Self {
        tree: LmsTreeParam::H10,
        ots: LmotsParam::Sha256N32W4,
    };
    /// `LMS_SHA256_M32_H10` + `LMOTS_SHA256_N32_W8` (`1,024` leaves, `1,452` B sig).
    pub const H10_W8: Self = Self {
        tree: LmsTreeParam::H10,
        ots: LmotsParam::Sha256N32W8,
    };
    /// `LMS_SHA256_M32_H15` + `LMOTS_SHA256_N32_W4` (`32,768` leaves, `2,668` B sig).
    pub const H15_W4: Self = Self {
        tree: LmsTreeParam::H15,
        ots: LmotsParam::Sha256N32W4,
    };
    /// `LMS_SHA256_M32_H15` + `LMOTS_SHA256_N32_W8` (`32,768` leaves, `1,612` B sig).
    pub const H15_W8: Self = Self {
        tree: LmsTreeParam::H15,
        ots: LmotsParam::Sha256N32W8,
    };
    /// `LMS_SHA256_M32_H20` + `LMOTS_SHA256_N32_W4` (`1,048,576` leaves, `2,828` B sig).
    pub const H20_W4: Self = Self {
        tree: LmsTreeParam::H20,
        ots: LmotsParam::Sha256N32W4,
    };
    /// `LMS_SHA256_M32_H20` + `LMOTS_SHA256_N32_W8` (`1,048,576` leaves, `1,772` B sig).
    pub const H20_W8: Self = Self {
        tree: LmsTreeParam::H20,
        ots: LmotsParam::Sha256N32W8,
    };
    /// `LMS_SHA256_M32_H25` + `LMOTS_SHA256_N32_W4` (`33,554,432` leaves, `2,988` B sig).
    pub const H25_W4: Self = Self {
        tree: LmsTreeParam::H25,
        ots: LmotsParam::Sha256N32W4,
    };
    /// `LMS_SHA256_M32_H25` + `LMOTS_SHA256_N32_W8` (`33,554,432` leaves, `1,932` B sig).
    pub const H25_W8: Self = Self {
        tree: LmsTreeParam::H25,
        ots: LmotsParam::Sha256N32W8,
    };

    /// Constructs a parameter set from explicit RFC 8554 tree and OTS parameters.
    #[must_use]
    pub const fn new(tree: LmsTreeParam, ots: LmotsParam) -> Self {
        Self { tree, ots }
    }

    /// Parses a parameter set from RFC 8554 `(lms_typecode, lmots_typecode)`.
    pub const fn from_typecodes(lms_type: u32, lmots_type: u32) -> Result<Self, CryptoError> {
        let tree = match LmsTreeParam::from_typecode(lms_type) {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
        let ots = match LmotsParam::from_typecode(lmots_type) {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
        Ok(Self { tree, ots })
    }

    /// Merkle tree height `h`.
    #[must_use]
    pub const fn height(self) -> u32 {
        self.tree.height()
    }

    /// Maximum one-time signatures `2^h`.
    #[must_use]
    pub const fn max_leaves(self) -> u64 {
        self.tree.max_leaves()
    }

    /// Exact RFC 8554 §5.4 serialized LMS signature byte length (`44 + (p + h) * 32`).
    #[must_use]
    pub const fn signature_len(self) -> usize {
        4 + self.ots.signature_len() + 4 + (self.tree.height() as usize) * LMS_HASH_LEN
    }
}

/// RFC 8554 §5.3 LMS public key (`56` bytes: `u32(lms_type) || u32(lmots_type) || I(16) || T[1](32)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LmsPublicKey {
    /// LMS & LMOTS parameter tuple.
    pub param_set: LmsParamSet,
    /// 16-byte unique LMS tree identifier `I`.
    pub id: [u8; LMS_ID_LEN],
    /// 32-byte Merkle tree root `T[1]`.
    pub root: [u8; LMS_HASH_LEN],
}

impl LmsPublicKey {
    /// Serializes into the canonical 56-byte RFC 8554 §5.3 representation.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; LMS_PUBLIC_KEY_LEN] {
        let mut out = [0u8; LMS_PUBLIC_KEY_LEN];
        out[0..4].copy_from_slice(&self.param_set.tree.typecode().to_be_bytes());
        out[4..8].copy_from_slice(&self.param_set.ots.typecode().to_be_bytes());
        out[8..24].copy_from_slice(&self.id);
        out[24..56].copy_from_slice(&self.root);
        out
    }

    /// Parses a 56-byte RFC 8554 §5.3 LMS public key, validating typecodes.
    pub fn from_bytes(bytes: &[u8; LMS_PUBLIC_KEY_LEN]) -> Result<Self, CryptoError> {
        let lms_type = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let lmots_type = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let param_set = LmsParamSet::from_typecodes(lms_type, lmots_type)?;
        let mut id = [0u8; LMS_ID_LEN];
        id.copy_from_slice(&bytes[8..24]);
        let mut root = [0u8; LMS_HASH_LEN];
        root.copy_from_slice(&bytes[24..56]);
        Ok(Self {
            param_set,
            id,
            root,
        })
    }

    /// Parses an RFC 8554 LMS public key from a byte slice, enforcing exact 56-byte length.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != LMS_PUBLIC_KEY_LEN {
            return Err(CryptoError::InvalidLength {
                kind: "LmsPublicKey",
                expected: LMS_PUBLIC_KEY_LEN,
                actual: bytes.len(),
            });
        }
        let mut arr = [0u8; LMS_PUBLIC_KEY_LEN];
        arr.copy_from_slice(bytes);
        Self::from_bytes(&arr)
    }

    /// Computes `key_hint = SHA-256(pk_bytes)` (`32` bytes).
    #[must_use]
    pub fn key_hint(&self) -> [u8; WIRE_PQ_KEY_HINT_LEN] {
        let raw = self.to_bytes();
        let digest = Sha256::digest(raw);
        let mut out = [0u8; WIRE_PQ_KEY_HINT_LEN];
        out.copy_from_slice(&digest);
        out
    }

    /// Converts into [`WirePublicKey::Lms`].
    #[must_use]
    pub fn to_wire(&self) -> WirePublicKey {
        WirePublicKey::Lms(Box::new(self.to_bytes()))
    }

    /// Formats as canonical Antelope `PUB_LMS_...` (Base58 + 4-byte SHA-256 checksum).
    #[must_use]
    pub fn to_pub_string(&self) -> String {
        lms_public_key_to_str(self)
    }

    /// Parses a `PUB_LMS_...` string.
    pub fn from_pub_str(s: &str) -> Result<Self, CryptoError> {
        lms_public_key_from_str(s)
    }

    /// Verifies an RFC 8554 [`LmsSignature`] over `msg`.
    pub fn verify(&self, msg: &[u8], sig: &LmsSignature) -> Result<bool, CryptoError> {
        lms_verify(self, msg, sig)
    }

    /// Verifies a domain-separated Proof-of-Possession signature produced by [`LmsSecretState::sign_pop`].
    pub fn verify_pop(&self, pop: &LmsSignature) -> Result<bool, CryptoError> {
        lms_verify_pop(self, pop)
    }
}

impl Serialize for LmsPublicKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(&self.to_bytes())
    }
}

impl<'de> Deserialize<'de> for LmsPublicKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = Vec::<u8>::deserialize(deserializer)?;
        Self::from_slice(&bytes).map_err(de::Error::custom)
    }
}

/// RFC 8554 §5.4 LMS signature.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct LmsSignature {
    /// Leaf index `q` (`0 <= q < 2^h`).
    pub leaf_index: u32,
    /// LMOTS parameter set (`W4` or `W8`).
    pub lmots_param: LmotsParam,
    /// 32-byte LMOTS per-signature randomizer `C`.
    pub randomizer: [u8; LMS_HASH_LEN],
    /// LMOTS chain values `y[0..p]`.
    pub y: Vec<[u8; LMS_HASH_LEN]>,
    /// LMS Merkle tree parameter set (`H5..=H25`).
    pub tree_param: LmsTreeParam,
    /// Sibling authentication path `path[0..h]` from leaf to root.
    pub path: Vec<[u8; LMS_HASH_LEN]>,
}

impl LmsSignature {
    /// Serializes into the exact RFC 8554 §5.4 wire byte layout:
    /// `u32_be(q) || u32_be(lmots_type) || C(32) || y[0..p] || u32_be(lms_type) || path[0..h]`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let param_set = LmsParamSet::new(self.tree_param, self.lmots_param);
        let mut out = Vec::with_capacity(param_set.signature_len());
        out.extend_from_slice(&self.leaf_index.to_be_bytes());
        out.extend_from_slice(&self.lmots_param.typecode().to_be_bytes());
        out.extend_from_slice(&self.randomizer);
        for yi in &self.y {
            out.extend_from_slice(yi);
        }
        out.extend_from_slice(&self.tree_param.typecode().to_be_bytes());
        for node in &self.path {
            out.extend_from_slice(node);
        }
        out
    }

    /// Parses an exact RFC 8554 §5.4 LMS signature byte slice (rejecting trailing bytes).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let (sig, consumed) = Self::parse_prefix(bytes)?;
        if consumed != bytes.len() {
            return Err(CryptoError::InvalidLength {
                kind: "LmsSignature",
                expected: consumed,
                actual: bytes.len(),
            });
        }
        Ok(sig)
    }

    /// Parses one RFC 8554 LMS signature from the front of `bytes`, returning `(sig, bytes_consumed)`.
    pub(crate) fn parse_prefix(bytes: &[u8]) -> Result<(Self, usize), CryptoError> {
        if bytes.len() < 8 {
            return Err(CryptoError::InvalidSignature {
                reason: "LMS signature truncated before header",
            });
        }
        let leaf_index = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let lmots_type = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let lmots_param = LmotsParam::from_typecode(lmots_type)?;
        let p = lmots_param.p();
        let after_ots = 8 + LMS_HASH_LEN + p * LMS_HASH_LEN;
        if bytes.len() < after_ots + 4 {
            return Err(CryptoError::InvalidSignature {
                reason: "LMS signature truncated inside LMOTS body",
            });
        }
        let mut randomizer = [0u8; LMS_HASH_LEN];
        randomizer.copy_from_slice(&bytes[8..8 + LMS_HASH_LEN]);
        let mut y = Vec::with_capacity(p);
        let mut offset = 8 + LMS_HASH_LEN;
        for _ in 0..p {
            let mut elem = [0u8; LMS_HASH_LEN];
            elem.copy_from_slice(&bytes[offset..offset + LMS_HASH_LEN]);
            y.push(elem);
            offset += LMS_HASH_LEN;
        }
        let lms_type = u32::from_be_bytes([
            bytes[offset],
            bytes[offset + 1],
            bytes[offset + 2],
            bytes[offset + 3],
        ]);
        offset += 4;
        let tree_param = LmsTreeParam::from_typecode(lms_type)?;
        let h = tree_param.height() as usize;
        let total = offset + h * LMS_HASH_LEN;
        if bytes.len() < total {
            return Err(CryptoError::InvalidSignature {
                reason: "LMS signature truncated inside Merkle authentication path",
            });
        }
        if u64::from(leaf_index) >= tree_param.max_leaves() {
            return Err(CryptoError::InvalidSignature {
                reason: "LMS signature leaf index exceeds tree capacity",
            });
        }
        let mut path = Vec::with_capacity(h);
        for _ in 0..h {
            let mut node = [0u8; LMS_HASH_LEN];
            node.copy_from_slice(&bytes[offset..offset + LMS_HASH_LEN]);
            path.push(node);
            offset += LMS_HASH_LEN;
        }
        Ok((
            Self {
                leaf_index,
                lmots_param,
                randomizer,
                y,
                tree_param,
                path,
            },
            total,
        ))
    }

    /// Packages this signature with `key_hint` into [`WireSignature::Lms`].
    #[must_use]
    pub fn to_wire(&self, key_hint: [u8; WIRE_PQ_KEY_HINT_LEN]) -> WireSignature {
        WireSignature::Lms {
            key_hint,
            sig: self.to_bytes(),
        }
    }

    /// Formats as `SIG_LMS_...` (Base58 + 4-byte SHA-256 domain checksum).
    #[must_use]
    pub fn to_sig_string(&self) -> String {
        lms_signature_to_str(self)
    }

    /// Parses a `SIG_LMS_...` string.
    pub fn from_sig_str(s: &str) -> Result<Self, CryptoError> {
        lms_signature_from_str(s)
    }
}

/// Stateful RFC 8554 LMS signer tracking `(seed, I, param_set, next_leaf_index, max_leaves)`.
///
/// Enforces strict one-time-key monotonicity:
/// - [`Self::sign_next`] uses `q = next_leaf_index`, increments `next_leaf_index`, and returns
///   [`CryptoError::LmsExhausted`] once `q >= max_leaves`.
/// - [`Self::sign_at_leaf`] rejects any `q < next_leaf_index` with [`CryptoError::LmsLeafReuse`].
/// - Secret seed and cached tree nodes are zeroized on drop and strictly redacted in `Debug`.
#[derive(Clone)]
pub struct LmsSecretState {
    seed: Zeroizing<[u8; LMS_SEED_LEN]>,
    id: [u8; LMS_ID_LEN],
    param_set: LmsParamSet,
    next_leaf_index: u64,
    max_leaves: u64,
    /// 1-indexed Merkle tree nodes (`tree[1]` = root `T[1]`, `tree[2^h + q]` = leaf `q`).
    tree: Vec<[u8; LMS_HASH_LEN]>,
}

impl Drop for LmsSecretState {
    fn drop(&mut self) {
        self.seed.zeroize();
        for node in &mut self.tree {
            node.zeroize();
        }
    }
}

impl ZeroizeOnDrop for LmsSecretState {}

impl PartialEq for LmsSecretState {
    fn eq(&self, other: &Self) -> bool {
        ct_eq_slice(self.seed.as_slice(), other.seed.as_slice())
            && self.id == other.id
            && self.param_set == other.param_set
            && self.next_leaf_index == other.next_leaf_index
            && self.max_leaves == other.max_leaves
    }
}

impl Eq for LmsSecretState {}

impl core::fmt::Debug for LmsSecretState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LmsSecretState")
            .field("seed", &"<redacted>")
            .field("id_head", &&self.id[..4])
            .field("param_set", &self.param_set)
            .field("next_leaf_index", &self.next_leaf_index)
            .field("max_leaves", &self.max_leaves)
            .finish()
    }
}

impl LmsSecretState {
    /// Deterministically builds an LMS tree and secret state from `(seed, id, param_set)`
    /// starting at `next_leaf_index = 0`.
    ///
    /// Supports eager in-memory tree construction for `H5` (`32`), `H10` (`1,024`), and `H15`
    /// (`32,768`). For `H20`/`H25` (>1M leaves), use 2-level HSS (`HssSecretState`) or
    /// externally cached subtrees.
    pub fn from_seed(
        seed: &[u8; LMS_SEED_LEN],
        id: [u8; LMS_ID_LEN],
        param_set: LmsParamSet,
    ) -> Result<Self, CryptoError> {
        Self::from_seed_at(seed, id, param_set, 0)
    }

    /// Deterministically builds an LMS tree with an explicit persisted `next_leaf_index`
    /// (for restoring state from `SB-04` `safety.dat` v2 or `PVT_LMS_...`).
    pub fn from_seed_at(
        seed: &[u8; LMS_SEED_LEN],
        id: [u8; LMS_ID_LEN],
        param_set: LmsParamSet,
        next_leaf_index: u64,
    ) -> Result<Self, CryptoError> {
        let h = param_set.height();
        if h > MAX_IN_MEMORY_TREE_HEIGHT {
            return Err(CryptoError::InvalidPublicKey {
                reason: "LMS tree height exceeds in-memory build cap (H15); use 2-level HSS for >32k leaves",
            });
        }
        let max_leaves = param_set.max_leaves();
        if next_leaf_index > max_leaves {
            return Err(CryptoError::LmsExhausted);
        }
        let num_leaves = max_leaves as usize;
        let mut tree = vec![[0u8; LMS_HASH_LEN]; 2 * num_leaves];

        // Compute all 2^h LMOTS leaf public keys and hash into T[2^h + q] with D_LEAF.
        for q in 0..num_leaves {
            let k_q = lmots_public_key_for_leaf(seed, &id, q as u32, param_set.ots);
            let node_num = (num_leaves + q) as u32;
            tree[num_leaves + q] = lms_hash_leaf(&id, node_num, &k_q);
        }
        // Build internal nodes T[r] = SHA-256(I || u32_be(r) || D_INTR || T[2r] || T[2r+1]).
        for r in (1..num_leaves).rev() {
            tree[r] = lms_hash_internal(&id, r as u32, &tree[2 * r], &tree[2 * r + 1]);
        }

        Ok(Self {
            seed: Zeroizing::new(*seed),
            id,
            param_set,
            next_leaf_index,
            max_leaves,
            tree,
        })
    }

    /// Generates a fresh random LMS keypair for `param_set` using the OS CSPRNG.
    pub fn generate_random(param_set: LmsParamSet) -> Result<Self, CryptoError> {
        let mut raw = Zeroizing::new([0u8; LMS_SEED_LEN + LMS_ID_LEN]);
        fill_os_random(&mut raw[..])?;
        let mut seed = Zeroizing::new([0u8; LMS_SEED_LEN]);
        seed.copy_from_slice(&raw[..LMS_SEED_LEN]);
        let mut id = [0u8; LMS_ID_LEN];
        id.copy_from_slice(&raw[LMS_SEED_LEN..]);
        Self::from_seed(&seed, id, param_set)
    }

    /// Returns the 56-byte RFC 8554 [`LmsPublicKey`] for this tree.
    #[must_use]
    pub fn public_key(&self) -> LmsPublicKey {
        LmsPublicKey {
            param_set: self.param_set,
            id: self.id,
            root: self.tree[1],
        }
    }

    /// Returns `SHA-256(public_key_bytes)`.
    #[must_use]
    pub fn key_hint(&self) -> [u8; WIRE_PQ_KEY_HINT_LEN] {
        self.public_key().key_hint()
    }

    /// Returns this tree's RFC 8554 parameter set.
    #[must_use]
    pub const fn param_set(&self) -> LmsParamSet {
        self.param_set
    }

    /// Returns this tree's 16-byte identifier `I`.
    #[must_use]
    pub const fn id(&self) -> &[u8; LMS_ID_LEN] {
        &self.id
    }

    /// Returns the next unused monotonic leaf index `q`.
    #[must_use]
    pub const fn next_leaf_index(&self) -> u64 {
        self.next_leaf_index
    }

    /// Returns total one-time signature capacity `2^h`.
    #[must_use]
    pub const fn max_leaves(&self) -> u64 {
        self.max_leaves
    }

    /// Returns remaining unused one-time signatures (`max_leaves - next_leaf_index`).
    #[must_use]
    pub const fn leaves_remaining(&self) -> u64 {
        self.max_leaves.saturating_sub(self.next_leaf_index)
    }

    /// Advances `next_leaf_index` by `stride` (e.g. crash-recovery jump stride), saturating at
    /// `max_leaves`.
    pub fn advance_leaf_stride(&mut self, stride: u64) {
        self.next_leaf_index = self
            .next_leaf_index
            .saturating_add(stride)
            .min(self.max_leaves);
    }

    /// Signs `msg` using the next unused leaf `q = next_leaf_index`, strictly advancing
    /// `next_leaf_index = q + 1`. Returns [`CryptoError::LmsExhausted`] if no leaves remain.
    pub fn sign_next(&mut self, msg: &[u8]) -> Result<LmsSignature, CryptoError> {
        let q = self.next_leaf_index;
        self.sign_at_leaf(q, msg)
    }

    /// Signs `msg` at explicit leaf index `q` with fail-closed reuse & exhaustion checks:
    /// - Rejects `q >= max_leaves` with [`CryptoError::LmsExhausted`].
    /// - Rejects `q < next_leaf_index` with [`CryptoError::LmsLeafReuse`].
    /// - Advances `next_leaf_index = q + 1` strictly before computing the signature.
    pub fn sign_at_leaf(&mut self, q: u64, msg: &[u8]) -> Result<LmsSignature, CryptoError> {
        if q >= self.max_leaves {
            return Err(CryptoError::LmsExhausted);
        }
        if q < self.next_leaf_index {
            return Err(CryptoError::LmsLeafReuse {
                requested: q,
                next_leaf_index: self.next_leaf_index,
            });
        }
        // Fail-closed monotonic advance BEFORE producing any OTS signature bytes.
        self.next_leaf_index = q + 1;

        let q_u32 = q as u32;
        let (randomizer, y) = lmots_sign_leaf(&self.seed, &self.id, q_u32, self.param_set.ots, msg);
        let h = self.param_set.height() as usize;
        let mut node = (self.max_leaves as usize) + (q as usize);
        let mut path = Vec::with_capacity(h);
        for _ in 0..h {
            path.push(self.tree[node ^ 1]);
            node >>= 1;
        }
        Ok(LmsSignature {
            leaf_index: q_u32,
            lmots_param: self.param_set.ots,
            randomizer,
            y,
            tree_param: self.param_set.tree,
            path,
        })
    }

    /// Signs `msg` with [`Self::sign_next`] and packages `(key_hint, sig)` into [`WireSignature::Lms`].
    pub fn sign_next_wire(&mut self, msg: &[u8]) -> Result<WireSignature, CryptoError> {
        let sig = self.sign_next(msg)?;
        Ok(sig.to_wire(self.key_hint()))
    }

    /// Consumes the next leaf index to produce a domain-separated Proof-of-Possession signature
    /// over `ANTELOPE_LMS_POP_DOMAIN || public_key_bytes`.
    pub fn sign_pop(&mut self) -> Result<LmsSignature, CryptoError> {
        let pop_msg = build_lms_pop_message(&self.public_key());
        self.sign_next(&pop_msg)
    }

    /// Serializes private state `(lms_type, lmots_type, I, seed, next_leaf_index)` as `PVT_LMS_...`.
    #[must_use]
    pub fn to_pvt_string(&self) -> String {
        lms_secret_state_to_str(self)
    }

    /// Parses `PVT_LMS_...` and rebuilds the stateful [`LmsSecretState`] at its persisted
    /// `next_leaf_index`.
    pub fn from_pvt_str(s: &str) -> Result<Self, CryptoError> {
        lms_secret_state_from_str(s)
    }
}

/// 2-level RFC 8554 §6.1 Hierarchical Signature System (HSS) public key (`60` bytes:
/// `u32_be(L = 2) || root_lms_pubkey(56)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HssPublicKey {
    /// Hierarchy depth (`2` for 2-level HSS).
    pub levels: u32,
    /// Top-level (level 0) LMS root public key.
    pub root: LmsPublicKey,
}

impl HssPublicKey {
    /// Serializes into the canonical 60-byte RFC 8554 §6.1 HSS public key.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HSS_PUBLIC_KEY_LEN] {
        let mut out = [0u8; HSS_PUBLIC_KEY_LEN];
        out[0..4].copy_from_slice(&self.levels.to_be_bytes());
        out[4..60].copy_from_slice(&self.root.to_bytes());
        out
    }

    /// Parses a 60-byte RFC 8554 §6.1 HSS public key (enforcing `L == 2`).
    pub fn from_slice(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != HSS_PUBLIC_KEY_LEN {
            return Err(CryptoError::InvalidLength {
                kind: "HssPublicKey",
                expected: HSS_PUBLIC_KEY_LEN,
                actual: bytes.len(),
            });
        }
        let levels = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        if levels != 2 {
            return Err(CryptoError::InvalidPublicKey {
                reason: "only 2-level HSS (L=2) is supported",
            });
        }
        let root = LmsPublicKey::from_slice(&bytes[4..60])?;
        Ok(Self { levels, root })
    }

    /// Computes `SHA-256(hss_pubkey_bytes)`.
    #[must_use]
    pub fn key_hint(&self) -> [u8; WIRE_PQ_KEY_HINT_LEN] {
        let raw = self.to_bytes();
        let digest = Sha256::digest(raw);
        let mut out = [0u8; WIRE_PQ_KEY_HINT_LEN];
        out.copy_from_slice(&digest);
        out
    }

    /// Verifies a 2-level RFC 8554 §6.2 [`HssSignature`] over `msg`.
    pub fn verify(&self, msg: &[u8], sig: &HssSignature) -> Result<bool, CryptoError> {
        hss_verify(self, msg, sig)
    }
}

/// 2-level RFC 8554 §6.2 HSS signature (`Nspk = 1`, `top_sig`, `bottom_pub`, `bottom_sig`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct HssSignature {
    /// Level-0 LMS signature over the 56-byte serialized `bottom_public_key`.
    pub top_sig: LmsSignature,
    /// Level-1 (ephemeral subtree) 56-byte LMS public key.
    pub bottom_public_key: LmsPublicKey,
    /// Level-1 LMS signature over the message.
    pub bottom_sig: LmsSignature,
}

impl HssSignature {
    /// Serializes into the exact RFC 8554 §6.2 wire format:
    /// `u32_be(1) || top_sig || bottom_public_key(56) || bottom_sig`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let top_bytes = self.top_sig.to_bytes();
        let bottom_bytes = self.bottom_sig.to_bytes();
        let mut out =
            Vec::with_capacity(4 + top_bytes.len() + LMS_PUBLIC_KEY_LEN + bottom_bytes.len());
        out.extend_from_slice(&1u32.to_be_bytes());
        out.extend_from_slice(&top_bytes);
        out.extend_from_slice(&self.bottom_public_key.to_bytes());
        out.extend_from_slice(&bottom_bytes);
        out
    }

    /// Parses a 2-level RFC 8554 §6.2 HSS signature (`Nspk == 1`), rejecting trailing bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() < 4 {
            return Err(CryptoError::InvalidSignature {
                reason: "HSS signature truncated before Nspk header",
            });
        }
        let nspk = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        if nspk != 1 {
            return Err(CryptoError::InvalidSignature {
                reason: "HSS signature Nspk must be 1 for 2-level HSS",
            });
        }
        let (top_sig, top_len) = LmsSignature::parse_prefix(&bytes[4..])?;
        let pk_start = 4 + top_len;
        let pk_end = pk_start + LMS_PUBLIC_KEY_LEN;
        if bytes.len() < pk_end {
            return Err(CryptoError::InvalidSignature {
                reason: "HSS signature truncated inside level-1 public key",
            });
        }
        let bottom_public_key = LmsPublicKey::from_slice(&bytes[pk_start..pk_end])?;
        let bottom_sig = LmsSignature::from_bytes(&bytes[pk_end..])?;
        Ok(Self {
            top_sig,
            bottom_public_key,
            bottom_sig,
        })
    }
}

/// Stateful 2-level RFC 8554 HSS signer with automatic bottom-tree rollover.
///
/// Capacity equals `top_param.max_leaves() * bottom_param.max_leaves()` (e.g., `H5 x H5 = 1,024`,
/// `H10 x H10 = 1,048,576`, `H15 x H15 = 1,073,741,824`).
#[derive(Clone)]
pub struct HssSecretState {
    master_seed: Zeroizing<[u8; LMS_SEED_LEN]>,
    bottom_param: LmsParamSet,
    top_tree: LmsSecretState,
    bottom_tree: LmsSecretState,
    top_sig: LmsSignature,
    total_signed: u64,
}

impl Drop for HssSecretState {
    fn drop(&mut self) {
        self.master_seed.zeroize();
    }
}

impl ZeroizeOnDrop for HssSecretState {}

impl core::fmt::Debug for HssSecretState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HssSecretState")
            .field("master_seed", &"<redacted>")
            .field("top_param", &self.top_tree.param_set())
            .field("bottom_param", &self.bottom_param)
            .field("total_signed", &self.total_signed)
            .field("max_signatures", &self.max_signatures())
            .finish()
    }
}

impl HssSecretState {
    /// Initializes a 2-level HSS keypair deterministically from `(master_seed, root_id, top_param, bottom_param)`.
    pub fn from_seed(
        master_seed: &[u8; LMS_SEED_LEN],
        root_id: [u8; LMS_ID_LEN],
        top_param: LmsParamSet,
        bottom_param: LmsParamSet,
    ) -> Result<Self, CryptoError> {
        let mut top_tree = LmsSecretState::from_seed(master_seed, root_id, top_param)?;
        let (bottom_seed, bottom_id) = derive_hss_bottom_key_material(master_seed, &root_id, 0);
        let bottom_tree = LmsSecretState::from_seed(&bottom_seed, bottom_id, bottom_param)?;
        let top_sig = top_tree.sign_next(&bottom_tree.public_key().to_bytes())?;
        Ok(Self {
            master_seed: Zeroizing::new(*master_seed),
            bottom_param,
            top_tree,
            bottom_tree,
            top_sig,
            total_signed: 0,
        })
    }

    /// Returns the 60-byte RFC 8554 [`HssPublicKey`].
    #[must_use]
    pub fn public_key(&self) -> HssPublicKey {
        HssPublicKey {
            levels: 2,
            root: self.top_tree.public_key(),
        }
    }

    /// Total signature capacity (`top_max_leaves * bottom_max_leaves`).
    #[must_use]
    pub const fn max_signatures(&self) -> u64 {
        self.top_tree
            .max_leaves()
            .saturating_mul(self.bottom_param.max_leaves())
    }

    /// Number of signatures emitted so far across all rolled bottom trees.
    #[must_use]
    pub const fn total_signed(&self) -> u64 {
        self.total_signed
    }

    /// Remaining signatures before exhaustion.
    #[must_use]
    pub const fn signatures_remaining(&self) -> u64 {
        self.max_signatures().saturating_sub(self.total_signed)
    }

    /// Signs `msg`, automatically rolling over to the next signed bottom tree when the active
    /// bottom tree runs out of leaves, and returning [`CryptoError::LmsExhausted`] once the top
    /// tree is exhausted.
    pub fn sign_next(&mut self, msg: &[u8]) -> Result<HssSignature, CryptoError> {
        if self.bottom_tree.leaves_remaining() == 0 {
            if self.top_tree.leaves_remaining() == 0 {
                return Err(CryptoError::LmsExhausted);
            }
            let next_top_q = self.top_tree.next_leaf_index();
            let (bottom_seed, bottom_id) =
                derive_hss_bottom_key_material(&self.master_seed, self.top_tree.id(), next_top_q);
            let next_bottom =
                LmsSecretState::from_seed(&bottom_seed, bottom_id, self.bottom_param)?;
            let next_top_sig = self
                .top_tree
                .sign_next(&next_bottom.public_key().to_bytes())?;
            self.bottom_tree = next_bottom;
            self.top_sig = next_top_sig;
        }

        let bottom_sig = self.bottom_tree.sign_next(msg)?;
        self.total_signed = self.total_signed.saturating_add(1);
        Ok(HssSignature {
            top_sig: self.top_sig.clone(),
            bottom_public_key: self.bottom_tree.public_key(),
            bottom_sig,
        })
    }
}

/// Verifies an RFC 8554 §5.4.2 LMS signature over `msg` against `pk`.
pub fn lms_verify(pk: &LmsPublicKey, msg: &[u8], sig: &LmsSignature) -> Result<bool, CryptoError> {
    if sig.tree_param != pk.param_set.tree || sig.lmots_param != pk.param_set.ots {
        return Ok(false);
    }
    let h = pk.param_set.height() as usize;
    if sig.y.len() != pk.param_set.ots.p() || sig.path.len() != h {
        return Ok(false);
    }
    if u64::from(sig.leaf_index) >= pk.param_set.max_leaves() {
        return Ok(false);
    }

    let kc = lmots_recover_public_key(
        &pk.id,
        sig.leaf_index,
        sig.lmots_param,
        &sig.randomizer,
        &sig.y,
        msg,
    );
    let mut node_num = (1u32 << pk.param_set.height()) + sig.leaf_index;
    let mut tmp = lms_hash_leaf(&pk.id, node_num, &kc);
    for sibling in &sig.path {
        let parent = node_num >> 1;
        if (node_num & 1) == 1 {
            tmp = lms_hash_internal(&pk.id, parent, sibling, &tmp);
        } else {
            tmp = lms_hash_internal(&pk.id, parent, &tmp, sibling);
        }
        node_num = parent;
    }
    Ok(ct_eq_slice(&tmp, &pk.root))
}

/// Verifies raw LMS (56 B pk) or 2-level HSS (60 B pk) byte slices.
///
/// For single-tree LMS (`56 B` pk), accepts either a raw RFC 8554 LMS signature OR a wire
/// payload `key_hint(32) || lms_sig` (verifying `key_hint == SHA-256(pk)` when present).
pub fn lms_verify_bytes(
    pk_bytes: &[u8],
    msg: &[u8],
    sig_bytes: &[u8],
) -> Result<bool, CryptoError> {
    if pk_bytes.len() == HSS_PUBLIC_KEY_LEN {
        let hss_pk = HssPublicKey::from_slice(pk_bytes)?;
        let raw_sig = strip_optional_key_hint(&hss_pk.key_hint(), sig_bytes)?;
        let hss_sig = match HssSignature::from_bytes(raw_sig) {
            Ok(s) => s,
            Err(_) => return Ok(false),
        };
        return hss_verify(&hss_pk, msg, &hss_sig);
    }
    let pk = LmsPublicKey::from_slice(pk_bytes)?;
    // Determine whether `sig_bytes` is raw RFC 8554 LMS or `key_hint(32) || lms_sig`.
    let expected_raw_len = pk.param_set.signature_len();
    let raw_sig = if sig_bytes.len() == expected_raw_len {
        sig_bytes
    } else if sig_bytes.len() == WIRE_PQ_KEY_HINT_LEN + expected_raw_len {
        if !ct_eq_slice(&sig_bytes[..WIRE_PQ_KEY_HINT_LEN], &pk.key_hint()) {
            return Ok(false);
        }
        &sig_bytes[WIRE_PQ_KEY_HINT_LEN..]
    } else {
        return Ok(false);
    };
    let sig = match LmsSignature::from_bytes(raw_sig) {
        Ok(s) => s,
        Err(_) => return Ok(false),
    };
    lms_verify(&pk, msg, &sig)
}

fn strip_optional_key_hint<'a>(
    expected_hint: &[u8; WIRE_PQ_KEY_HINT_LEN],
    sig_bytes: &'a [u8],
) -> Result<&'a [u8], CryptoError> {
    if sig_bytes.len() > WIRE_PQ_KEY_HINT_LEN
        && ct_eq_slice(&sig_bytes[..WIRE_PQ_KEY_HINT_LEN], expected_hint)
        && HssSignature::from_bytes(&sig_bytes[WIRE_PQ_KEY_HINT_LEN..]).is_ok()
    {
        return Ok(&sig_bytes[WIRE_PQ_KEY_HINT_LEN..]);
    }
    Ok(sig_bytes)
}

/// Verifies a 2-level RFC 8554 §6.2 HSS signature over `msg` against `pk`.
pub fn hss_verify(pk: &HssPublicKey, msg: &[u8], sig: &HssSignature) -> Result<bool, CryptoError> {
    if pk.levels != 2 {
        return Ok(false);
    }
    let bottom_pk_bytes = sig.bottom_public_key.to_bytes();
    if !lms_verify(&pk.root, &bottom_pk_bytes, &sig.top_sig)? {
        return Ok(false);
    }
    lms_verify(&sig.bottom_public_key, msg, &sig.bottom_sig)
}

/// Verifies a domain-separated LMS Proof-of-Possession signature produced by [`LmsSecretState::sign_pop`].
pub fn lms_verify_pop(pk: &LmsPublicKey, pop: &LmsSignature) -> Result<bool, CryptoError> {
    let pop_msg = build_lms_pop_message(pk);
    lms_verify(pk, &pop_msg, pop)
}

/// Builds a single-leaf authentic RFC 8554 LMS `(LmsPublicKey, LmsSignature)` pair for ANY
/// supported height (`H5..=H25`) and Winternitz width (`W4`/`W8`) at leaf `q = 0` without
/// materializing all `2^h` unused sibling subtrees.
///
/// Useful for benchmarking and wire-size verification of production `H20` / `H25` parameter sets
/// while exercising 100% of the real RFC 8554 LMOTS chain and `h`-level Merkle verification path.
#[must_use]
pub fn build_single_leaf_lms_proof(
    seed: &[u8; LMS_SEED_LEN],
    id: [u8; LMS_ID_LEN],
    param_set: LmsParamSet,
    msg: &[u8],
) -> (LmsPublicKey, LmsSignature) {
    let q = 0u32;
    let k0 = lmots_public_key_for_leaf(seed, &id, q, param_set.ots);
    let (randomizer, y) = lmots_sign_leaf(seed, &id, q, param_set.ots, msg);

    let h = param_set.height() as usize;
    let mut node_num = (1u32 << param_set.height()) + q;
    let mut current = lms_hash_leaf(&id, node_num, &k0);
    let mut path = Vec::with_capacity(h);

    for level in 0..h {
        // Derive a deterministic synthetic sibling subtree root for unused right subtrees.
        let mut h_sib = Sha256::new();
        h_sib.update(id);
        h_sib.update((level as u32).to_be_bytes());
        h_sib.update(b"SYNTH_SIB");
        h_sib.update(seed);
        let sib_digest = h_sib.finalize();
        let mut sibling = [0u8; LMS_HASH_LEN];
        sibling.copy_from_slice(&sib_digest);
        path.push(sibling);

        let parent = node_num >> 1;
        // Leaf q=0 is always a left child (even node_num), so parent = H(I || parent || D_INTR || current || sibling).
        current = lms_hash_internal(&id, parent, &current, &sibling);
        node_num = parent;
    }

    let pk = LmsPublicKey {
        param_set,
        id,
        root: current,
    };
    let sig = LmsSignature {
        leaf_index: q,
        lmots_param: param_set.ots,
        randomizer,
        y,
        tree_param: param_set.tree,
        path,
    };
    (pk, sig)
}

/// Encodes an [`LmsPublicKey`] as `PUB_LMS_...` (Base58 + 4-byte SHA-256 domain checksum).
#[must_use]
pub fn lms_public_key_to_str(pk: &LmsPublicKey) -> String {
    encode_sha256_b58(LMS_PUBLIC_KEY_PREFIX, &pk.to_bytes(), LMS_CHECKSUM_DOMAIN)
}

/// Decodes a `PUB_LMS_...` string into an [`LmsPublicKey`].
pub fn lms_public_key_from_str(s: &str) -> Result<LmsPublicKey, CryptoError> {
    let trimmed = s.trim();
    let rest =
        trimmed
            .strip_prefix(LMS_PUBLIC_KEY_PREFIX)
            .ok_or(CryptoError::InvalidPublicKey {
                reason: "LMS public key must start with PUB_LMS_",
            })?;
    let payload = decode_sha256_b58(
        rest,
        LMS_CHECKSUM_DOMAIN,
        "PUB_LMS_ SHA-256 checksum mismatch",
    )?;
    LmsPublicKey::from_slice(&payload)
}

/// Encodes an [`LmsSecretState`] as `PVT_LMS_...` (`lms_type || lmots_type || I || seed || next_leaf_index`).
#[must_use]
pub fn lms_secret_state_to_str(state: &LmsSecretState) -> String {
    let mut payload = Zeroizing::new([0u8; LMS_PRIVATE_STATE_LEN]);
    payload[0..4].copy_from_slice(&state.param_set.tree.typecode().to_be_bytes());
    payload[4..8].copy_from_slice(&state.param_set.ots.typecode().to_be_bytes());
    payload[8..24].copy_from_slice(&state.id);
    payload[24..56].copy_from_slice(state.seed.as_slice());
    payload[56..64].copy_from_slice(&state.next_leaf_index.to_be_bytes());
    encode_sha256_b58(
        LMS_PRIVATE_KEY_PREFIX,
        payload.as_slice(),
        LMS_CHECKSUM_DOMAIN,
    )
}

/// Decodes a `PVT_LMS_...` string into an [`LmsSecretState`].
pub fn lms_secret_state_from_str(s: &str) -> Result<LmsSecretState, CryptoError> {
    let trimmed = s.trim();
    let rest =
        trimmed
            .strip_prefix(LMS_PRIVATE_KEY_PREFIX)
            .ok_or(CryptoError::InvalidPublicKey {
                reason: "LMS private state must start with PVT_LMS_",
            })?;
    let payload = decode_sha256_b58(
        rest,
        LMS_CHECKSUM_DOMAIN,
        "PVT_LMS_ SHA-256 checksum mismatch",
    )?;
    if payload.len() != LMS_PRIVATE_STATE_LEN {
        return Err(CryptoError::InvalidLength {
            kind: "PVT_LMS_ state",
            expected: LMS_PRIVATE_STATE_LEN,
            actual: payload.len(),
        });
    }
    let lms_type = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
    let lmots_type = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
    let param_set = LmsParamSet::from_typecodes(lms_type, lmots_type)?;
    let mut id = [0u8; LMS_ID_LEN];
    id.copy_from_slice(&payload[8..24]);
    let mut seed = Zeroizing::new([0u8; LMS_SEED_LEN]);
    seed.copy_from_slice(&payload[24..56]);
    let next_leaf_index = u64::from_be_bytes([
        payload[56],
        payload[57],
        payload[58],
        payload[59],
        payload[60],
        payload[61],
        payload[62],
        payload[63],
    ]);
    LmsSecretState::from_seed_at(&seed, id, param_set, next_leaf_index)
}

/// Encodes an [`LmsSignature`] as `SIG_LMS_...` (Base58 + 4-byte SHA-256 domain checksum).
#[must_use]
pub fn lms_signature_to_str(sig: &LmsSignature) -> String {
    encode_sha256_b58(LMS_SIGNATURE_PREFIX, &sig.to_bytes(), LMS_CHECKSUM_DOMAIN)
}

/// Decodes a `SIG_LMS_...` string into an [`LmsSignature`].
pub fn lms_signature_from_str(s: &str) -> Result<LmsSignature, CryptoError> {
    let trimmed = s.trim();
    let rest = trimmed
        .strip_prefix(LMS_SIGNATURE_PREFIX)
        .ok_or(CryptoError::InvalidSignature {
            reason: "LMS signature must start with SIG_LMS_",
        })?;
    let payload = decode_sha256_b58(
        rest,
        LMS_CHECKSUM_DOMAIN,
        "SIG_LMS_ SHA-256 checksum mismatch",
    )?;
    LmsSignature::from_bytes(&payload)
}

/// Encodes a wire LMS signature (`key_hint(32) || lms_sig`) as `SIG_LMS_...`.
#[must_use]
pub fn lms_wire_signature_to_str(
    key_hint: &[u8; WIRE_PQ_KEY_HINT_LEN],
    sig: &LmsSignature,
) -> String {
    let raw_sig = sig.to_bytes();
    let mut payload = Vec::with_capacity(WIRE_PQ_KEY_HINT_LEN + raw_sig.len());
    payload.extend_from_slice(key_hint);
    payload.extend_from_slice(&raw_sig);
    encode_sha256_b58(LMS_SIGNATURE_PREFIX, &payload, LMS_CHECKSUM_DOMAIN)
}

/// Decodes a wire `SIG_LMS_...` string (`key_hint(32) || lms_sig`) into `(key_hint, LmsSignature)`.
pub fn lms_wire_signature_from_str(
    s: &str,
) -> Result<([u8; WIRE_PQ_KEY_HINT_LEN], LmsSignature), CryptoError> {
    let trimmed = s.trim();
    let rest = trimmed
        .strip_prefix(LMS_SIGNATURE_PREFIX)
        .ok_or(CryptoError::InvalidSignature {
            reason: "LMS wire signature must start with SIG_LMS_",
        })?;
    let payload = decode_sha256_b58(
        rest,
        LMS_CHECKSUM_DOMAIN,
        "SIG_LMS_ SHA-256 checksum mismatch",
    )?;
    if payload.len() <= WIRE_PQ_KEY_HINT_LEN {
        return Err(CryptoError::InvalidLength {
            kind: "SIG_LMS_ wire payload",
            expected: WIRE_PQ_KEY_HINT_LEN + 1,
            actual: payload.len(),
        });
    }
    let mut hint = [0u8; WIRE_PQ_KEY_HINT_LEN];
    hint.copy_from_slice(&payload[..WIRE_PQ_KEY_HINT_LEN]);
    let sig = LmsSignature::from_bytes(&payload[WIRE_PQ_KEY_HINT_LEN..])?;
    Ok((hint, sig))
}

// ---------------------------------------------------------------------------
// Internal RFC 8554 SHA-256 primitives
// ---------------------------------------------------------------------------

fn build_lms_pop_message(pk: &LmsPublicKey) -> Vec<u8> {
    let mut msg = Vec::with_capacity(ANTELOPE_LMS_POP_DOMAIN.len() + LMS_PUBLIC_KEY_LEN);
    msg.extend_from_slice(ANTELOPE_LMS_POP_DOMAIN);
    msg.extend_from_slice(&pk.to_bytes());
    msg
}

/// RFC 8554 §3.1.3 coefficient extractor `coef(S, i, w)`.
#[inline]
fn coef(s: &[u8], i: usize, w: usize) -> u8 {
    match w {
        4 => {
            let byte = s[i >> 1];
            if (i & 1) == 0 {
                (byte >> 4) & 0x0f
            } else {
                byte & 0x0f
            }
        }
        8 => s[i],
        _ => unreachable!("only W4 and W8 LMOTS parameter sets exist"),
    }
}

/// RFC 8554 §4.4 checksum `Cksm(S)` shifted left by `ls`.
fn lmots_checksum(q_hash: &[u8; LMS_HASH_LEN], param: LmotsParam) -> [u8; 2] {
    let w = param.w();
    let u = (LMS_HASH_LEN * 8) / w;
    let max_digit = u16::from(param.max_digit());
    let mut sum = 0u16;
    for i in 0..u {
        sum += max_digit - u16::from(coef(q_hash, i, w));
    }
    (sum << param.ls()).to_be_bytes()
}

/// RFC 8554 Appendix A deterministic secret element `x[i] = SHA-256(I || u32(q) || u16(i) || 0xff || SEED)`.
fn lmots_derive_secret_chain(
    seed: &[u8; LMS_SEED_LEN],
    id: &[u8; LMS_ID_LEN],
    q: u32,
    i: u16,
) -> Zeroizing<[u8; LMS_HASH_LEN]> {
    let mut hasher = Sha256::new();
    hasher.update(id);
    hasher.update(q.to_be_bytes());
    hasher.update(i.to_be_bytes());
    hasher.update([0xffu8]);
    hasher.update(seed);
    let digest = hasher.finalize();
    let mut out = Zeroizing::new([0u8; LMS_HASH_LEN]);
    out.copy_from_slice(&digest);
    out
}

/// Deterministic hedged RFC 8554 per-signature randomizer `C` (domain-separated tag `0xfffd`
/// disjoint from all secret chain indices `i < 67`).
fn lmots_derive_randomizer(
    seed: &[u8; LMS_SEED_LEN],
    id: &[u8; LMS_ID_LEN],
    q: u32,
    msg: &[u8],
) -> [u8; LMS_HASH_LEN] {
    let msg_digest = Sha256::digest(msg);
    let mut hasher = Sha256::new();
    hasher.update(id);
    hasher.update(q.to_be_bytes());
    hasher.update(0xfffdu16.to_be_bytes());
    hasher.update([0xffu8]);
    hasher.update(seed);
    hasher.update(msg_digest);
    let digest = hasher.finalize();
    let mut out = [0u8; LMS_HASH_LEN];
    out.copy_from_slice(&digest);
    out
}

/// Single LMOTS hash-chain step: `SHA-256(I || u32_be(q) || u16_be(i) || u8(j) || tmp)`.
#[inline]
fn lmots_chain_step(
    id: &[u8; LMS_ID_LEN],
    q_be: &[u8; 4],
    i_be: &[u8; 2],
    j: u8,
    tmp: &mut [u8; LMS_HASH_LEN],
) {
    let mut hasher = Sha256::new();
    hasher.update(id);
    hasher.update(q_be);
    hasher.update(i_be);
    hasher.update([j]);
    hasher.update(*tmp);
    let digest = hasher.finalize();
    tmp.copy_from_slice(&digest);
}

/// RFC 8554 §4.3 Algorithm 1: computes leaf LMOTS public key `K`.
fn lmots_public_key_for_leaf(
    seed: &[u8; LMS_SEED_LEN],
    id: &[u8; LMS_ID_LEN],
    q: u32,
    param: LmotsParam,
) -> [u8; LMS_HASH_LEN] {
    let q_be = q.to_be_bytes();
    let p = param.p();
    let steps = param.max_digit();

    let mut k_hasher = Sha256::new();
    k_hasher.update(id);
    k_hasher.update(q_be);
    k_hasher.update(D_PBLC);

    for i in 0..p {
        let i_u16 = i as u16;
        let i_be = i_u16.to_be_bytes();
        let mut tmp = lmots_derive_secret_chain(seed, id, q, i_u16);
        for j in 0..steps {
            lmots_chain_step(id, &q_be, &i_be, j, &mut tmp);
        }
        k_hasher.update(tmp.as_slice());
    }

    let digest = k_hasher.finalize();
    let mut out = [0u8; LMS_HASH_LEN];
    out.copy_from_slice(&digest);
    out
}

/// RFC 8554 §4.5 Algorithm 3: computes `(C, y[0..p])` for leaf `q` and message `msg`.
fn lmots_sign_leaf(
    seed: &[u8; LMS_SEED_LEN],
    id: &[u8; LMS_ID_LEN],
    q: u32,
    param: LmotsParam,
    msg: &[u8],
) -> ([u8; LMS_HASH_LEN], Vec<[u8; LMS_HASH_LEN]>) {
    let q_be = q.to_be_bytes();
    let c = lmots_derive_randomizer(seed, id, q, msg);

    let mut q_hasher = Sha256::new();
    q_hasher.update(id);
    q_hasher.update(q_be);
    q_hasher.update(D_MESG);
    q_hasher.update(c);
    q_hasher.update(msg);
    let q_digest = q_hasher.finalize();
    let mut q_hash = [0u8; LMS_HASH_LEN];
    q_hash.copy_from_slice(&q_digest);

    let cksm = lmots_checksum(&q_hash, param);
    let mut q_with_cksm = [0u8; LMS_HASH_LEN + 2];
    q_with_cksm[..LMS_HASH_LEN].copy_from_slice(&q_hash);
    q_with_cksm[LMS_HASH_LEN..].copy_from_slice(&cksm);

    let p = param.p();
    let w = param.w();
    let mut y = Vec::with_capacity(p);
    for i in 0..p {
        let a = coef(&q_with_cksm, i, w);
        let i_u16 = i as u16;
        let i_be = i_u16.to_be_bytes();
        let mut tmp = lmots_derive_secret_chain(seed, id, q, i_u16);
        for j in 0..a {
            lmots_chain_step(id, &q_be, &i_be, j, &mut tmp);
        }
        y.push(*tmp);
    }
    (c, y)
}

/// RFC 8554 §4.6 Algorithm 4b: recovers candidate LMOTS public key `Kc` from signature.
fn lmots_recover_public_key(
    id: &[u8; LMS_ID_LEN],
    q: u32,
    param: LmotsParam,
    c: &[u8; LMS_HASH_LEN],
    y: &[[u8; LMS_HASH_LEN]],
    msg: &[u8],
) -> [u8; LMS_HASH_LEN] {
    let q_be = q.to_be_bytes();
    let mut q_hasher = Sha256::new();
    q_hasher.update(id);
    q_hasher.update(q_be);
    q_hasher.update(D_MESG);
    q_hasher.update(c);
    q_hasher.update(msg);
    let q_digest = q_hasher.finalize();
    let mut q_hash = [0u8; LMS_HASH_LEN];
    q_hash.copy_from_slice(&q_digest);

    let cksm = lmots_checksum(&q_hash, param);
    let mut q_with_cksm = [0u8; LMS_HASH_LEN + 2];
    q_with_cksm[..LMS_HASH_LEN].copy_from_slice(&q_hash);
    q_with_cksm[LMS_HASH_LEN..].copy_from_slice(&cksm);

    let p = param.p();
    let w = param.w();
    let max_digit = param.max_digit();

    let mut kc_hasher = Sha256::new();
    kc_hasher.update(id);
    kc_hasher.update(q_be);
    kc_hasher.update(D_PBLC);

    for (i, yi) in y.iter().enumerate().take(p) {
        let a = coef(&q_with_cksm, i, w);
        let i_be = (i as u16).to_be_bytes();
        let mut tmp = *yi;
        for j in a..max_digit {
            lmots_chain_step(id, &q_be, &i_be, j, &mut tmp);
        }
        kc_hasher.update(tmp);
    }

    let digest = kc_hasher.finalize();
    let mut out = [0u8; LMS_HASH_LEN];
    out.copy_from_slice(&digest);
    out
}

/// RFC 8554 §5.3 leaf hash: `T[r] = SHA-256(I || u32_be(r) || D_LEAF || K)`.
fn lms_hash_leaf(
    id: &[u8; LMS_ID_LEN],
    node_num: u32,
    ots_pk: &[u8; LMS_HASH_LEN],
) -> [u8; LMS_HASH_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(id);
    hasher.update(node_num.to_be_bytes());
    hasher.update(D_LEAF);
    hasher.update(ots_pk);
    let digest = hasher.finalize();
    let mut out = [0u8; LMS_HASH_LEN];
    out.copy_from_slice(&digest);
    out
}

/// RFC 8554 §5.3 internal hash: `T[r] = SHA-256(I || u32_be(r) || D_INTR || left || right)`.
fn lms_hash_internal(
    id: &[u8; LMS_ID_LEN],
    node_num: u32,
    left: &[u8; LMS_HASH_LEN],
    right: &[u8; LMS_HASH_LEN],
) -> [u8; LMS_HASH_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(id);
    hasher.update(node_num.to_be_bytes());
    hasher.update(D_INTR);
    hasher.update(left);
    hasher.update(right);
    let digest = hasher.finalize();
    let mut out = [0u8; LMS_HASH_LEN];
    out.copy_from_slice(&digest);
    out
}

fn derive_hss_bottom_key_material(
    master_seed: &[u8; LMS_SEED_LEN],
    root_id: &[u8; LMS_ID_LEN],
    top_leaf_index: u64,
) -> (Zeroizing<[u8; LMS_SEED_LEN]>, [u8; LMS_ID_LEN]) {
    let mut h_seed = Sha256::new();
    h_seed.update(b"ANTELOPE_HSS_L1_SEED");
    h_seed.update(root_id);
    h_seed.update(top_leaf_index.to_be_bytes());
    h_seed.update(master_seed);
    let seed_digest = h_seed.finalize();
    let mut child_seed = Zeroizing::new([0u8; LMS_SEED_LEN]);
    child_seed.copy_from_slice(&seed_digest);

    let mut h_id = Sha256::new();
    h_id.update(b"ANTELOPE_HSS_L1_ID");
    h_id.update(root_id);
    h_id.update(top_leaf_index.to_be_bytes());
    let id_digest = h_id.finalize();
    let mut child_id = [0u8; LMS_ID_LEN];
    child_id.copy_from_slice(&id_digest[..LMS_ID_LEN]);

    (child_seed, child_id)
}

fn fill_os_random(dst: &mut [u8]) -> Result<(), CryptoError> {
    // Use the OS CSPRNG already provided by `x25519-dalek` (`StaticSecret::random()` reads
    // raw OS randomness from `getrandom` without clamping until DH), avoiding any extra crate.
    let mut offset = 0usize;
    while offset < dst.len() {
        let secret = x25519_dalek::StaticSecret::random();
        let chunk = secret.as_bytes();
        let take = (dst.len() - offset).min(chunk.len());
        dst[offset..offset + take].copy_from_slice(&chunk[..take]);
        offset += take;
    }
    Ok(())
}

fn sha256_domain_checksum(payload: &[u8], domain: &[u8]) -> [u8; CHECKSUM_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(payload);
    hasher.update(domain);
    let digest = hasher.finalize();
    let mut out = [0u8; CHECKSUM_LEN];
    out.copy_from_slice(&digest[..CHECKSUM_LEN]);
    out
}

fn encode_sha256_b58(prefix: &str, payload: &[u8], domain: &[u8]) -> String {
    let check = sha256_domain_checksum(payload, domain);
    let mut raw = Zeroizing::new(Vec::with_capacity(payload.len() + CHECKSUM_LEN));
    raw.extend_from_slice(payload);
    raw.extend_from_slice(&check);
    format!("{prefix}{}", base58_encode(&raw))
}

fn decode_sha256_b58(
    encoded: &str,
    domain: &[u8],
    bad_checksum_reason: &'static str,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let raw = Zeroizing::new(base58_decode(encoded)?);
    if raw.len() < CHECKSUM_LEN {
        return Err(CryptoError::InvalidLength {
            kind: "LMS base58 payload",
            expected: CHECKSUM_LEN,
            actual: raw.len(),
        });
    }
    let split = raw.len() - CHECKSUM_LEN;
    let expected = sha256_domain_checksum(&raw[..split], domain);
    if !ct_eq_slice(&raw[split..], &expected) {
        return Err(CryptoError::InvalidPublicKey {
            reason: bad_checksum_reason,
        });
    }
    Ok(Zeroizing::new(raw[..split].to_vec()))
}

fn ct_eq_slice(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
