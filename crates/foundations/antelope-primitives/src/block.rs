//! Phase 1 Savanna block header, quorum certificate, policy, and extension wire types.
//!
//! Every `FcEncode` / `FcDecode` layout mirrors Spring `e6a99f68b` verbatim:
//! - `libraries/chain/include/eosio/chain/block_header.hpp` & `block_header.cpp`
//! - `libraries/chain/include/eosio/chain/block.hpp`
//! - `libraries/chain/include/eosio/chain/qc.hpp`
//! - `libraries/chain/include/eosio/chain/finality_extension.hpp`
//! - `libraries/chain/include/eosio/chain/finalizer_authority.hpp`
//! - `libraries/chain/include/eosio/chain/finalizer_policy.hpp`
//! - `libraries/chain/include/eosio/chain/proposer_policy.hpp`
//! - `libraries/chain/include/eosio/chain/producer_schedule.hpp`
//! - `libraries/chain/include/eosio/chain/protocol_feature_activation.hpp`
//! - `libraries/libfc/include/fc/container/ordered_diff.hpp`
//! - `libraries/libfc/include/fc/crypto/{bls_public_key,bls_signature,public_key,signature,elliptic_webauthn}.hpp`

use std::collections::BTreeSet;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use sha2::{Digest, Sha256};

use crate::bitset::DynamicBitset;
use crate::codec::{
    CodecError, FcDecode, FcEncode, FcReader, FcSha256Writer, FcWriter, varuint32_encoded_len,
};
use crate::{BlockSlot, Checksum256, Name};

/// Pure-Rust BLS12-381 wire point validation (`Fp` canonical `< p` and affine curve equations
/// `y^2 = x^3 + 4` for G1, `y^2 = x^3 + 4(1+u)` for G2) mirroring `AntelopeIO/bls12-381`
/// `g1::fromAffineBytesLE` and `g2::fromAffineBytesLE` with `{.check_valid = true}`:
/// - rejects non-canonical field elements (`>= p`),
/// - accepts all-zero point at infinity,
/// - rejects off-curve points,
/// - intentionally performs NO prime-order subgroup check at wire unpack (checked at verify).
mod bls_wire {
    /// BLS12-381 base field prime `p` in 6 little-endian 64-bit limbs:
    /// `0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab`.
    const P: [u64; 6] = [
        0xb9fe_ffff_ffff_aaab,
        0x1eab_fffe_b153_ffff,
        0x6730_d2a0_f6b0_f624,
        0x6477_4b84_f385_12bf,
        0x4b1b_a7b6_434b_acd7,
        0x1a01_11ea_397f_e69a,
    ];

    const ZERO: [u64; 6] = [0; 6];
    const FOUR: [u64; 6] = [4, 0, 0, 0, 0, 0];

    fn fp_lt(a: &[u64; 6], b: &[u64; 6]) -> bool {
        let mut i = 6;
        while i > 0 {
            i -= 1;
            if a[i] != b[i] {
                return a[i] < b[i];
            }
        }
        false
    }

    fn fp_from_le(bytes: &[u8]) -> Option<[u64; 6]> {
        let mut limbs = [0u64; 6];
        for (i, limb) in limbs.iter_mut().enumerate() {
            let start = i * 8;
            *limb = u64::from_le_bytes([
                bytes[start],
                bytes[start + 1],
                bytes[start + 2],
                bytes[start + 3],
                bytes[start + 4],
                bytes[start + 5],
                bytes[start + 6],
                bytes[start + 7],
            ]);
        }
        if fp_lt(&limbs, &P) { Some(limbs) } else { None }
    }

    fn raw_add(a: &[u64; 6], b: &[u64; 6]) -> [u64; 6] {
        let mut out = [0u64; 6];
        let mut carry = 0u128;
        for i in 0..6 {
            let sum = u128::from(a[i]) + u128::from(b[i]) + carry;
            out[i] = sum as u64;
            carry = sum >> 64;
        }
        out
    }

    fn raw_sub(a: &[u64; 6], b: &[u64; 6]) -> [u64; 6] {
        let mut out = [0u64; 6];
        let mut borrow = 0u64;
        for i in 0..6 {
            let (d1, b1) = a[i].overflowing_sub(b[i]);
            let (d2, b2) = d1.overflowing_sub(borrow);
            out[i] = d2;
            borrow = u64::from(b1) + u64::from(b2);
        }
        out
    }

    /// Modular addition in `Fp`. Safe without overflow because `P < 2^381`, so `a + b < 2^382 < 2^384`.
    fn fp_add(a: [u64; 6], b: [u64; 6]) -> [u64; 6] {
        let sum = raw_add(&a, &b);
        if !fp_lt(&sum, &P) {
            raw_sub(&sum, &P)
        } else {
            sum
        }
    }

    fn fp_sub(a: [u64; 6], b: [u64; 6]) -> [u64; 6] {
        if fp_lt(&a, &b) {
            raw_sub(&raw_add(&a, &P), &b)
        } else {
            raw_sub(&a, &b)
        }
    }

    fn fp_mul(a: [u64; 6], b: [u64; 6]) -> [u64; 6] {
        let mut acc = ZERO;
        for limb_idx in (0..6).rev() {
            let limb = b[limb_idx];
            for bit in (0..64).rev() {
                acc = fp_add(acc, acc);
                if ((limb >> bit) & 1) != 0 {
                    acc = fp_add(acc, a);
                }
            }
        }
        acc
    }

    type Fp2 = ([u64; 6], [u64; 6]);

    fn fp2_add(a: Fp2, b: Fp2) -> Fp2 {
        (fp_add(a.0, b.0), fp_add(a.1, b.1))
    }

    fn fp2_mul(a: Fp2, b: Fp2) -> Fp2 {
        let a0b0 = fp_mul(a.0, b.0);
        let a1b1 = fp_mul(a.1, b.1);
        let a0b1 = fp_mul(a.0, b.1);
        let a1b0 = fp_mul(a.1, b.0);
        (fp_sub(a0b0, a1b1), fp_add(a0b1, a1b0))
    }

    pub(super) fn validate_g1_le(bytes: &[u8; 96]) -> bool {
        let Some(x) = fp_from_le(&bytes[0..48]) else {
            return false;
        };
        let Some(y) = fp_from_le(&bytes[48..96]) else {
            return false;
        };
        if x == ZERO && y == ZERO {
            return true;
        }
        let y2 = fp_mul(y, y);
        let x2 = fp_mul(x, x);
        let x3 = fp_mul(x2, x);
        y2 == fp_add(x3, FOUR)
    }

    pub(super) fn validate_g2_le(bytes: &[u8; 192]) -> bool {
        let Some(x0) = fp_from_le(&bytes[0..48]) else {
            return false;
        };
        let Some(x1) = fp_from_le(&bytes[48..96]) else {
            return false;
        };
        let Some(y0) = fp_from_le(&bytes[96..144]) else {
            return false;
        };
        let Some(y1) = fp_from_le(&bytes[144..192]) else {
            return false;
        };
        if x0 == ZERO && x1 == ZERO && y0 == ZERO && y1 == ZERO {
            return true;
        }
        let x = (x0, x1);
        let y = (y0, y1);
        let y2 = fp2_mul(y, y);
        let x2 = fp2_mul(x, x);
        let x3 = fp2_mul(x2, x);
        y2 == fp2_add(x3, (FOUR, FOUR))
    }
}

/// Raw wire encoding of a Spring `fc::crypto::blslib::bls_public_key` (96-byte LE affine G1).
///
/// NOTE: Spring `bls_public_key.hpp:56-81` packs a `varuint32(96)` length prefix
/// immediately before the 96 raw bytes!
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WireBlsPublicKey(pub [u8; 96]);

impl WireBlsPublicKey {
    /// Wire byte length of an uncompressed LE affine BLS12-381 G1 point.
    pub const LEN: usize = 96;

    /// Returns the raw 96 bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 96] {
        &self.0
    }

    /// Validates that the 96-byte LE affine encoding has canonical `< p` coordinates
    /// and lies on BLS12-381 G1 (`y^2 = x^3 + 4`, accepting all-zero infinity; no
    /// subgroup check), matching Spring `bls_public_key::from_affine_bytes_le`.
    pub fn validate_wire_encoding(&self) -> Result<(), CodecError> {
        if bls_wire::validate_g1_le(&self.0) {
            Ok(())
        } else {
            Err(CodecError::InvalidValue {
                reason: "BLS G1 public key has non-canonical coordinate or is not on curve",
            })
        }
    }
}

impl core::fmt::Debug for WireBlsPublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "WireBlsPublicKey([96 bytes; head={:02x?})]",
            &self.0[..4]
        )
    }
}

impl Serialize for WireBlsPublicKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for WireBlsPublicKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = Vec::<u8>::deserialize(deserializer)?;
        if bytes.len() != Self::LEN {
            return Err(de::Error::invalid_length(bytes.len(), &"96 bytes"));
        }
        let mut out = [0u8; Self::LEN];
        out.copy_from_slice(&bytes);
        Ok(Self(out))
    }
}

impl FcEncode for WireBlsPublicKey {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        writer.write_varuint32(Self::LEN as u32);
        writer.write_raw(&self.0);
        Ok(())
    }
}

impl FcDecode for WireBlsPublicKey {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        let len = reader.read_varuint32()? as usize;
        if len != Self::LEN {
            return Err(CodecError::InvalidFixedLength {
                kind: "WireBlsPublicKey",
                expected: Self::LEN,
                actual: len,
            });
        }
        let key = Self(reader.read_exact_array::<96>()?);
        key.validate_wire_encoding()?;
        Ok(key)
    }
}

/// Raw wire encoding of a Spring `bls_signature` / `bls_aggregate_signature` (192-byte LE affine G2).
///
/// NOTE: Spring `bls_signature.hpp:54-137` packs a `varuint32(192)` length prefix
/// immediately before the 192 raw bytes!
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WireBlsSignature(pub [u8; 192]);

impl WireBlsSignature {
    /// Wire byte length of an uncompressed LE affine BLS12-381 G2 point.
    pub const LEN: usize = 192;

    /// Returns the raw 192 bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 192] {
        &self.0
    }

    /// Validates that the 192-byte LE affine encoding has canonical `< p` coordinates
    /// and lies on BLS12-381 G2 (`y^2 = x^3 + 4(1+u)`, accepting all-zero infinity; no
    /// subgroup check), matching Spring `bls_signature::to_jacobian_montgomery_le`.
    pub fn validate_wire_encoding(&self) -> Result<(), CodecError> {
        if bls_wire::validate_g2_le(&self.0) {
            Ok(())
        } else {
            Err(CodecError::InvalidValue {
                reason: "BLS G2 signature has non-canonical coordinate or is not on curve",
            })
        }
    }
}

impl core::fmt::Debug for WireBlsSignature {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "WireBlsSignature([192 bytes; head={:02x?})]",
            &self.0[..4]
        )
    }
}

impl Serialize for WireBlsSignature {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for WireBlsSignature {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = Vec::<u8>::deserialize(deserializer)?;
        if bytes.len() != Self::LEN {
            return Err(de::Error::invalid_length(bytes.len(), &"192 bytes"));
        }
        let mut out = [0u8; Self::LEN];
        out.copy_from_slice(&bytes);
        Ok(Self(out))
    }
}

impl FcEncode for WireBlsSignature {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        writer.write_varuint32(Self::LEN as u32);
        writer.write_raw(&self.0);
        Ok(())
    }
}

impl FcDecode for WireBlsSignature {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        let len = reader.read_varuint32()? as usize;
        if len != Self::LEN {
            return Err(CodecError::InvalidFixedLength {
                kind: "WireBlsSignature",
                expected: Self::LEN,
                actual: len,
            });
        }
        let sig = Self(reader.read_exact_array::<192>()?);
        sig.validate_wire_encoding()?;
        Ok(sig)
    }
}

/// Wire layout of `fc::crypto::webauthn::public_key` (`elliptic_webauthn.hpp:47-64`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct WireWebAuthnPublicKey {
    /// 33-byte compressed SEC1 P-256 public key.
    #[serde(with = "serde_bytes_33")]
    pub key_data: [u8; 33],
    /// `0 = USER_PRESENCE_NONE`, `1 = USER_PRESENCE_PRESENT`, `2 = USER_PRESENCE_VERIFIED`.
    pub user_verification_type: u8,
    /// Relying party identifier (non-empty arbitrary bytes matching C++ `std::string`,
    /// `elliptic_webauthn.hpp:55-64` & `elliptic_webauthn.cpp:276-278`).
    pub rpid: Vec<u8>,
}

impl FcEncode for WireWebAuthnPublicKey {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        writer.write_raw(&self.key_data);
        writer.write_u8(self.user_verification_type);
        writer.write_raw_string(&self.rpid)
    }
}

impl FcDecode for WireWebAuthnPublicKey {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        let key_data = reader.read_exact_array::<33>()?;
        let user_verification_type = reader.read_u8()?;
        let rpid = reader.read_raw_string()?;
        if rpid.is_empty() {
            return Err(CodecError::InvalidValue {
                reason: "webauthn pubkey must have non empty rpid",
            });
        }
        Ok(Self {
            key_data,
            user_verification_type,
            rpid,
        })
    }
}

/// Wire byte length of a FIPS 204 `ML-DSA-87` public key (`2,592` bytes).
pub const WIRE_MLDSA87_PUBLIC_KEY_LEN: usize = 2592;

/// Wire byte length of a FIPS 204 `ML-DSA-87` signature (`4,627` bytes).
pub const WIRE_MLDSA87_SIGNATURE_LEN: usize = 4627;

/// Wire byte length of a FIPS 204 `ML-DSA-65` public key (`1,952` bytes).
pub const WIRE_MLDSA65_PUBLIC_KEY_LEN: usize = 1952;

/// Wire byte length of a FIPS 204 `ML-DSA-65` signature (`3,309` bytes).
pub const WIRE_MLDSA65_SIGNATURE_LEN: usize = 3309;

/// Wire byte length of a draft FIPS 206 `FN-DSA-512` (Falcon-512) public key (`897` bytes).
pub const WIRE_FNDSA512_PUBLIC_KEY_LEN: usize = 897;

/// Wire byte length of a draft FIPS 206 `FN-DSA-512` (Falcon-512) signature (`666` bytes).
pub const WIRE_FNDSA512_SIGNATURE_LEN: usize = 666;

/// Wire byte length of a draft FIPS 206 `FN-DSA-1024` (Falcon-1024) public key (`1,793` bytes).
pub const WIRE_FNDSA1024_PUBLIC_KEY_LEN: usize = 1793;

/// Wire byte length of a draft FIPS 206 `FN-DSA-1024` (Falcon-1024) signature (`1,280` bytes).
pub const WIRE_FNDSA1024_SIGNATURE_LEN: usize = 1280;

/// Wire byte length of a single-tree RFC 8554 `LMS_SHA256_M32_*` public key (`56` bytes).
pub const WIRE_LMS_PUBLIC_KEY_LEN: usize = 56;

/// Wire byte length of a non-recoverable PQ signature `key_hint` (`SHA-256(pubkey)`).
pub const WIRE_PQ_KEY_HINT_LEN: usize = 32;

/// Maximum wire byte length accepted for a serialized LMS / 2-level HSS signature (`32 KiB`).
pub const MAX_WIRE_LMS_SIGNATURE_LEN: usize = 32 * 1024;

/// Maximum wire byte length accepted for a serialized LMS (`56 B`) or HSS (`60 B`) finalizer key.
pub const MAX_WIRE_LMS_HSS_PUBLIC_KEY_LEN: usize = 128;

/// Maximum distinct voter signatures permitted in a single [`PqQc`] deduplication table.
pub const MAX_PQ_QC_SIGNATURES: usize = 64;

/// Maximum serialized byte size permitted for a single [`PqQc`] extension payload (`512 KiB`).
pub const MAX_PQ_QC_BYTES: usize = 512 * 1024;

/// Wire layout of `fc::crypto::public_key` (`std::variant<K1, R1, WebAuthn, Em, Ed, MlDsa, Lms>`).
///
/// Core Antelope uses tags `0..=2` (`K1`, `R1`, `WebAuthn`); Alcor Chain fork extensions
/// add tags `3` (`EM`: 33-byte compressed secp256k1) and `4` (`ED`: 32-byte Ed25519);
/// CNSA 2.0 post-quantum extensions append tags `5` (`MLDSA`: 2,592-byte FIPS 204 ML-DSA-87)
/// and `6` (`LMS`: 56-byte RFC 8554 LMS public key), gated by `ChainSpec` & `PQ_SIGNATURES`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum WirePublicKey {
    /// Variant index 0: 33-byte compressed secp256k1 key.
    K1(#[serde(with = "serde_bytes_33")] [u8; 33]),
    /// Variant index 1: 33-byte compressed P-256 key.
    R1(#[serde(with = "serde_bytes_33")] [u8; 33]),
    /// Variant index 2: WebAuthn public key.
    WebAuthn(WireWebAuthnPublicKey),
    /// Variant index 3 (fork extension): 33-byte compressed secp256k1 Ethereum/MetaMask key (`PUB_EM_`).
    Em(#[serde(with = "serde_bytes_33")] [u8; 33]),
    /// Variant index 4 (fork extension): 32-byte Ed25519 Solana/Phantom key (`PUB_ED_`).
    Ed([u8; 32]),
    /// Variant index 5 (PQ extension): 2,592-byte FIPS 204 ML-DSA-87 public key (`PUB_MLDSA_`).
    MlDsa(#[serde(with = "serde_boxed_bytes_2592")] Box<[u8; WIRE_MLDSA87_PUBLIC_KEY_LEN]>),
    /// Variant index 6 (PQ extension): 56-byte RFC 8554 LMS public key (`PUB_LMS_`).
    Lms(#[serde(with = "serde_boxed_bytes_56")] Box<[u8; WIRE_LMS_PUBLIC_KEY_LEN]>),
    /// Variant index 7 (PQ extension): 1,952-byte FIPS 204 ML-DSA-65 public key (`PUB_MLDSA65_`).
    MlDsa65(#[serde(with = "serde_boxed_bytes_1952")] Box<[u8; WIRE_MLDSA65_PUBLIC_KEY_LEN]>),
    /// Variant index 8 (experimental PQ devnet extension): 897-byte draft FIPS 206 FN-DSA-512 public key (`PUB_FNDSA512_`).
    FnDsa512(#[serde(with = "serde_boxed_bytes_897")] Box<[u8; WIRE_FNDSA512_PUBLIC_KEY_LEN]>),
    /// Variant index 9 (experimental PQ devnet extension): 1,793-byte draft FIPS 206 FN-DSA-1024 public key (`PUB_FNDSA1024_`).
    FnDsa1024(#[serde(with = "serde_boxed_bytes_1793")] Box<[u8; WIRE_FNDSA1024_PUBLIC_KEY_LEN]>),
}

impl WirePublicKey {
    /// Returns the wire `std::variant` index
    /// (`0=K1, 1=R1, 2=WA, 3=EM, 4=ED, 5=MLDSA, 6=LMS, 7=MLDSA65, 8=FNDSA512, 9=FNDSA1024`).
    #[must_use]
    pub const fn key_type_tag(&self) -> u32 {
        match self {
            Self::K1(_) => 0,
            Self::R1(_) => 1,
            Self::WebAuthn(_) => 2,
            Self::Em(_) => 3,
            Self::Ed(_) => 4,
            Self::MlDsa(_) => 5,
            Self::Lms(_) => 6,
            Self::MlDsa65(_) => 7,
            Self::FnDsa512(_) => 8,
            Self::FnDsa1024(_) => 9,
        }
    }

    /// Returns the canonical `ChainSpec.extensions.key_types` name
    /// (`"K1"`, `"R1"`, `"WA"`, `"EM"`, `"ED"`, `"MLDSA"`, `"LMS"`, `"MLDSA65"`, `"FNDSA512"`, `"FNDSA1024"`).
    #[must_use]
    pub const fn key_type_name(&self) -> &'static str {
        match self {
            Self::K1(_) => "K1",
            Self::R1(_) => "R1",
            Self::WebAuthn(_) => "WA",
            Self::Em(_) => "EM",
            Self::Ed(_) => "ED",
            Self::MlDsa(_) => "MLDSA",
            Self::Lms(_) => "LMS",
            Self::MlDsa65(_) => "MLDSA65",
            Self::FnDsa512(_) => "FNDSA512",
            Self::FnDsa1024(_) => "FNDSA1024",
        }
    }

    /// Returns the exact canonical `fc::raw` packed byte length without allocating.
    #[must_use]
    pub fn fc_encoded_len(&self) -> usize {
        match self {
            Self::K1(_) | Self::R1(_) | Self::Em(_) => 1 + 33,
            Self::Ed(_) => 1 + 32,
            Self::WebAuthn(wa) => {
                1 + 33 + 1 + varuint32_encoded_len(wa.rpid.len() as u32) + wa.rpid.len()
            }
            Self::MlDsa(_) => 1 + WIRE_MLDSA87_PUBLIC_KEY_LEN,
            Self::Lms(_) => 1 + WIRE_LMS_PUBLIC_KEY_LEN,
            Self::MlDsa65(_) => 1 + WIRE_MLDSA65_PUBLIC_KEY_LEN,
            Self::FnDsa512(_) => 1 + WIRE_FNDSA512_PUBLIC_KEY_LEN,
            Self::FnDsa1024(_) => 1 + WIRE_FNDSA1024_PUBLIC_KEY_LEN,
        }
    }
}

impl FcEncode for WirePublicKey {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        match self {
            Self::K1(bytes) => {
                writer.write_varuint32(0);
                writer.write_raw(bytes);
                Ok(())
            }
            Self::R1(bytes) => {
                writer.write_varuint32(1);
                writer.write_raw(bytes);
                Ok(())
            }
            Self::WebAuthn(wa) => {
                writer.write_varuint32(2);
                wa.fc_encode(writer)
            }
            Self::Em(bytes) => {
                writer.write_varuint32(3);
                writer.write_raw(bytes);
                Ok(())
            }
            Self::Ed(bytes) => {
                writer.write_varuint32(4);
                writer.write_raw(bytes);
                Ok(())
            }
            Self::MlDsa(bytes) => {
                writer.write_varuint32(5);
                writer.write_raw(bytes.as_slice());
                Ok(())
            }
            Self::Lms(bytes) => {
                writer.write_varuint32(6);
                writer.write_raw(bytes.as_slice());
                Ok(())
            }
            Self::MlDsa65(bytes) => {
                writer.write_varuint32(7);
                writer.write_raw(bytes.as_slice());
                Ok(())
            }
            Self::FnDsa512(bytes) => {
                writer.write_varuint32(8);
                writer.write_raw(bytes.as_slice());
                Ok(())
            }
            Self::FnDsa1024(bytes) => {
                writer.write_varuint32(9);
                writer.write_raw(bytes.as_slice());
                Ok(())
            }
        }
    }
}

impl FcDecode for WirePublicKey {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        match reader.read_varuint32()? {
            0 => Ok(Self::K1(reader.read_exact_array::<33>()?)),
            1 => Ok(Self::R1(reader.read_exact_array::<33>()?)),
            2 => Ok(Self::WebAuthn(WireWebAuthnPublicKey::fc_decode(reader)?)),
            3 => Ok(Self::Em(reader.read_exact_array::<33>()?)),
            4 => Ok(Self::Ed(reader.read_exact_array::<32>()?)),
            5 => Ok(Self::MlDsa(Box::new(
                reader.read_exact_array::<WIRE_MLDSA87_PUBLIC_KEY_LEN>()?,
            ))),
            6 => Ok(Self::Lms(Box::new(
                reader.read_exact_array::<WIRE_LMS_PUBLIC_KEY_LEN>()?,
            ))),
            7 => Ok(Self::MlDsa65(Box::new(
                reader.read_exact_array::<WIRE_MLDSA65_PUBLIC_KEY_LEN>()?,
            ))),
            8 => Ok(Self::FnDsa512(Box::new(
                reader.read_exact_array::<WIRE_FNDSA512_PUBLIC_KEY_LEN>()?,
            ))),
            9 => Ok(Self::FnDsa1024(Box::new(
                reader.read_exact_array::<WIRE_FNDSA1024_PUBLIC_KEY_LEN>()?,
            ))),
            tag => Err(CodecError::InvalidVariantTag {
                kind: "WirePublicKey",
                tag,
            }),
        }
    }
}

/// Wire layout of `fc::crypto::webauthn::signature` (`elliptic_webauthn.hpp:148`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct WireWebAuthnSignature {
    /// 65-byte compact P-256 signature (`[nV, r(32), s(32)]`).
    #[serde(with = "serde_bytes_65")]
    pub compact_signature: [u8; 65],
    /// Authenticator data bytes (length-prefixed).
    pub auth_data: Vec<u8>,
    /// Client data JSON raw bytes (length-prefixed; matches C++ `std::string` without UTF-8 check).
    pub client_json: Vec<u8>,
}

impl FcEncode for WireWebAuthnSignature {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        writer.write_raw(&self.compact_signature);
        writer.write_bytes(&self.auth_data)?;
        writer.write_raw_string(&self.client_json)
    }
}

impl FcDecode for WireWebAuthnSignature {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        let compact_signature = reader.read_exact_array::<65>()?;
        let auth_data = reader.read_bytes()?.to_vec();
        let client_json = reader.read_raw_string()?;
        Ok(Self {
            compact_signature,
            auth_data,
            client_json,
        })
    }
}

/// Wire layout of `fc::crypto::signature` (`std::variant<K1, R1, WebAuthn, Em, Ed, MlDsa, Lms>`).
///
/// Core Antelope uses tags `0..=2`; Alcor Chain fork extensions add tags `3`
/// (`EM`: 65-byte Ethereum `r || s || v`, `v ∈ {27, 28}`, low-S) and `4`
/// (`ED`: 96-byte `ed25519_pubkey(32) || ed25519_sig(64)`); CNSA 2.0 post-quantum
/// extensions append tags `5` (`MLDSA`: `key_hint(32) || ml_dsa_87_sig(4627)`)
/// and `6` (`LMS`: `key_hint(32) || length-prefixed lms_sig`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum WireSignature {
    /// Variant index 0: 65-byte compact secp256k1 signature.
    K1(#[serde(with = "serde_bytes_65")] [u8; 65]),
    /// Variant index 1: 65-byte compact P-256 signature.
    R1(#[serde(with = "serde_bytes_65")] [u8; 65]),
    /// Variant index 2: WebAuthn signature.
    WebAuthn(WireWebAuthnSignature),
    /// Variant index 3 (fork extension): 65-byte Ethereum `r(32) || s(32) || v(1)` signature (`SIG_EM_`).
    Em(#[serde(with = "serde_bytes_65")] [u8; 65]),
    /// Variant index 4 (fork extension): 96-byte `pubkey(32) || ed25519_sig(64)` signature (`SIG_ED_`).
    Ed(#[serde(with = "serde_bytes_96")] [u8; 96]),
    /// Variant index 5 (PQ extension): non-recoverable FIPS 204 ML-DSA-87 signature (`SIG_MLDSA_`).
    MlDsa {
        /// `SHA-256(ml_dsa_87_pubkey)` for O(1) candidate lookup in `AuthorityChecker`.
        key_hint: [u8; WIRE_PQ_KEY_HINT_LEN],
        /// Raw 4,627-byte FIPS 204 ML-DSA-87 signature.
        #[serde(with = "serde_boxed_bytes_4627")]
        sig: Box<[u8; WIRE_MLDSA87_SIGNATURE_LEN]>,
    },
    /// Variant index 6 (PQ extension): non-recoverable RFC 8554 LMS / HSS signature (`SIG_LMS_`).
    Lms {
        /// `SHA-256(lms_pubkey)` for O(1) candidate lookup in `AuthorityChecker`.
        key_hint: [u8; WIRE_PQ_KEY_HINT_LEN],
        /// Length-prefixed RFC 8554 LMS (or HSS) signature bytes (capped at [`MAX_WIRE_LMS_SIGNATURE_LEN`]).
        sig: Vec<u8>,
    },
    /// Variant index 7 (PQ extension): non-recoverable FIPS 204 ML-DSA-65 signature (`SIG_MLDSA65_`).
    MlDsa65 {
        /// `SHA-256(ml_dsa_65_pubkey)` for O(1) candidate lookup in `AuthorityChecker`.
        key_hint: [u8; WIRE_PQ_KEY_HINT_LEN],
        /// Raw 3,309-byte FIPS 204 ML-DSA-65 signature.
        #[serde(with = "serde_boxed_bytes_3309")]
        sig: Box<[u8; WIRE_MLDSA65_SIGNATURE_LEN]>,
    },
    /// Variant index 8 (experimental PQ devnet extension): non-recoverable draft FIPS 206 FN-DSA-512 signature (`SIG_FNDSA512_`).
    FnDsa512 {
        /// `SHA-256(fn_dsa_512_pubkey)` for O(1) candidate lookup in `AuthorityChecker`.
        key_hint: [u8; WIRE_PQ_KEY_HINT_LEN],
        /// Raw 666-byte draft FIPS 206 FN-DSA-512 signature.
        #[serde(with = "serde_boxed_bytes_666")]
        sig: Box<[u8; WIRE_FNDSA512_SIGNATURE_LEN]>,
    },
    /// Variant index 9 (experimental PQ devnet extension): non-recoverable draft FIPS 206 FN-DSA-1024 signature (`SIG_FNDSA1024_`).
    FnDsa1024 {
        /// `SHA-256(fn_dsa_1024_pubkey)` for O(1) candidate lookup in `AuthorityChecker`.
        key_hint: [u8; WIRE_PQ_KEY_HINT_LEN],
        /// Raw 1,280-byte draft FIPS 206 FN-DSA-1024 signature.
        #[serde(with = "serde_boxed_bytes_1280")]
        sig: Box<[u8; WIRE_FNDSA1024_SIGNATURE_LEN]>,
    },
}

impl WireSignature {
    /// Returns the wire `std::variant` index
    /// (`0=K1, 1=R1, 2=WA, 3=EM, 4=ED, 5=MLDSA, 6=LMS, 7=MLDSA65, 8=FNDSA512, 9=FNDSA1024`).
    #[must_use]
    pub const fn key_type_tag(&self) -> u32 {
        match self {
            Self::K1(_) => 0,
            Self::R1(_) => 1,
            Self::WebAuthn(_) => 2,
            Self::Em(_) => 3,
            Self::Ed(_) => 4,
            Self::MlDsa { .. } => 5,
            Self::Lms { .. } => 6,
            Self::MlDsa65 { .. } => 7,
            Self::FnDsa512 { .. } => 8,
            Self::FnDsa1024 { .. } => 9,
        }
    }

    /// Returns the canonical `ChainSpec.extensions.key_types` name
    /// (`"K1"`, `"R1"`, `"WA"`, `"EM"`, `"ED"`, `"MLDSA"`, `"LMS"`, `"MLDSA65"`, `"FNDSA512"`, `"FNDSA1024"`).
    #[must_use]
    pub const fn key_type_name(&self) -> &'static str {
        match self {
            Self::K1(_) => "K1",
            Self::R1(_) => "R1",
            Self::WebAuthn(_) => "WA",
            Self::Em(_) => "EM",
            Self::Ed(_) => "ED",
            Self::MlDsa { .. } => "MLDSA",
            Self::Lms { .. } => "LMS",
            Self::MlDsa65 { .. } => "MLDSA65",
            Self::FnDsa512 { .. } => "FNDSA512",
            Self::FnDsa1024 { .. } => "FNDSA1024",
        }
    }

    /// Returns the exact canonical `fc::raw` packed byte length without allocating.
    #[must_use]
    pub fn fc_encoded_len(&self) -> usize {
        match self {
            Self::K1(_) | Self::R1(_) | Self::Em(_) => 1 + 65,
            Self::Ed(_) => 1 + 96,
            Self::WebAuthn(wa) => {
                1 + 65
                    + varuint32_encoded_len(wa.auth_data.len() as u32)
                    + wa.auth_data.len()
                    + varuint32_encoded_len(wa.client_json.len() as u32)
                    + wa.client_json.len()
            }
            Self::MlDsa { .. } => 1 + WIRE_PQ_KEY_HINT_LEN + WIRE_MLDSA87_SIGNATURE_LEN,
            Self::Lms { sig, .. } => {
                1 + WIRE_PQ_KEY_HINT_LEN + varuint32_encoded_len(sig.len() as u32) + sig.len()
            }
            Self::MlDsa65 { .. } => 1 + WIRE_PQ_KEY_HINT_LEN + WIRE_MLDSA65_SIGNATURE_LEN,
            Self::FnDsa512 { .. } => 1 + WIRE_PQ_KEY_HINT_LEN + WIRE_FNDSA512_SIGNATURE_LEN,
            Self::FnDsa1024 { .. } => 1 + WIRE_PQ_KEY_HINT_LEN + WIRE_FNDSA1024_SIGNATURE_LEN,
        }
    }

    /// Streams canonical `fc::raw` bytes directly into [`FcSha256Writer`] without allocating.
    pub fn write_to_sha256(&self, writer: &mut FcSha256Writer) -> Result<(), CodecError> {
        match self {
            Self::K1(bytes) => {
                writer.write_varuint32(0);
                writer.write_raw(bytes);
                Ok(())
            }
            Self::R1(bytes) => {
                writer.write_varuint32(1);
                writer.write_raw(bytes);
                Ok(())
            }
            Self::WebAuthn(wa) => {
                writer.write_varuint32(2);
                writer.write_raw(&wa.compact_signature);
                writer.write_bytes(&wa.auth_data)?;
                writer.write_raw_string(&wa.client_json)
            }
            Self::Em(bytes) => {
                writer.write_varuint32(3);
                writer.write_raw(bytes);
                Ok(())
            }
            Self::Ed(bytes) => {
                writer.write_varuint32(4);
                writer.write_raw(bytes);
                Ok(())
            }
            Self::MlDsa { key_hint, sig } => {
                writer.write_varuint32(5);
                writer.write_raw(key_hint);
                writer.write_raw(sig.as_slice());
                Ok(())
            }
            Self::Lms { key_hint, sig } => {
                validate_wire_lms_sig_len(sig.len())?;
                writer.write_varuint32(6);
                writer.write_raw(key_hint);
                writer.write_bytes(sig)
            }
            Self::MlDsa65 { key_hint, sig } => {
                writer.write_varuint32(7);
                writer.write_raw(key_hint);
                writer.write_raw(sig.as_slice());
                Ok(())
            }
            Self::FnDsa512 { key_hint, sig } => {
                writer.write_varuint32(8);
                writer.write_raw(key_hint);
                writer.write_raw(sig.as_slice());
                Ok(())
            }
            Self::FnDsa1024 { key_hint, sig } => {
                writer.write_varuint32(9);
                writer.write_raw(key_hint);
                writer.write_raw(sig.as_slice());
                Ok(())
            }
        }
    }
}

fn validate_wire_lms_sig_len(len: usize) -> Result<(), CodecError> {
    if len == 0 {
        return Err(CodecError::InvalidValue {
            reason: "LMS signature payload must not be empty",
        });
    }
    if len > MAX_WIRE_LMS_SIGNATURE_LEN {
        return Err(CodecError::ByteArrayTooLarge { len });
    }
    Ok(())
}

impl FcEncode for WireSignature {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        match self {
            Self::K1(bytes) => {
                writer.write_varuint32(0);
                writer.write_raw(bytes);
                Ok(())
            }
            Self::R1(bytes) => {
                writer.write_varuint32(1);
                writer.write_raw(bytes);
                Ok(())
            }
            Self::WebAuthn(wa) => {
                writer.write_varuint32(2);
                wa.fc_encode(writer)
            }
            Self::Em(bytes) => {
                writer.write_varuint32(3);
                writer.write_raw(bytes);
                Ok(())
            }
            Self::Ed(bytes) => {
                writer.write_varuint32(4);
                writer.write_raw(bytes);
                Ok(())
            }
            Self::MlDsa { key_hint, sig } => {
                writer.write_varuint32(5);
                writer.write_raw(key_hint);
                writer.write_raw(sig.as_slice());
                Ok(())
            }
            Self::Lms { key_hint, sig } => {
                validate_wire_lms_sig_len(sig.len())?;
                writer.write_varuint32(6);
                writer.write_raw(key_hint);
                writer.write_bytes(sig)
            }
            Self::MlDsa65 { key_hint, sig } => {
                writer.write_varuint32(7);
                writer.write_raw(key_hint);
                writer.write_raw(sig.as_slice());
                Ok(())
            }
            Self::FnDsa512 { key_hint, sig } => {
                writer.write_varuint32(8);
                writer.write_raw(key_hint);
                writer.write_raw(sig.as_slice());
                Ok(())
            }
            Self::FnDsa1024 { key_hint, sig } => {
                writer.write_varuint32(9);
                writer.write_raw(key_hint);
                writer.write_raw(sig.as_slice());
                Ok(())
            }
        }
    }
}

impl FcDecode for WireSignature {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        match reader.read_varuint32()? {
            0 => Ok(Self::K1(reader.read_exact_array::<65>()?)),
            1 => Ok(Self::R1(reader.read_exact_array::<65>()?)),
            2 => Ok(Self::WebAuthn(WireWebAuthnSignature::fc_decode(reader)?)),
            3 => Ok(Self::Em(reader.read_exact_array::<65>()?)),
            4 => Ok(Self::Ed(reader.read_exact_array::<96>()?)),
            5 => {
                let key_hint = reader.read_exact_array::<WIRE_PQ_KEY_HINT_LEN>()?;
                let sig = Box::new(reader.read_exact_array::<WIRE_MLDSA87_SIGNATURE_LEN>()?);
                Ok(Self::MlDsa { key_hint, sig })
            }
            6 => {
                let key_hint = reader.read_exact_array::<WIRE_PQ_KEY_HINT_LEN>()?;
                let sig_len = reader.read_varuint32()? as usize;
                validate_wire_lms_sig_len(sig_len)?;
                let sig = reader.read_exact(sig_len)?.to_vec();
                Ok(Self::Lms { key_hint, sig })
            }
            7 => {
                let key_hint = reader.read_exact_array::<WIRE_PQ_KEY_HINT_LEN>()?;
                let sig = Box::new(reader.read_exact_array::<WIRE_MLDSA65_SIGNATURE_LEN>()?);
                Ok(Self::MlDsa65 { key_hint, sig })
            }
            8 => {
                let key_hint = reader.read_exact_array::<WIRE_PQ_KEY_HINT_LEN>()?;
                let sig = Box::new(reader.read_exact_array::<WIRE_FNDSA512_SIGNATURE_LEN>()?);
                Ok(Self::FnDsa512 { key_hint, sig })
            }
            9 => {
                let key_hint = reader.read_exact_array::<WIRE_PQ_KEY_HINT_LEN>()?;
                let sig = Box::new(reader.read_exact_array::<WIRE_FNDSA1024_SIGNATURE_LEN>()?);
                Ok(Self::FnDsa1024 { key_hint, sig })
            }
            tag => Err(CodecError::InvalidVariantTag {
                kind: "WireSignature",
                tag,
            }),
        }
    }
}

/// Weighted public key entry (`eosio::chain::key_weight`, `authority.hpp:95-108`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct KeyWeight {
    /// Public key.
    pub key: WirePublicKey,
    /// Weight (`uint16_t`).
    pub weight: u16,
}

impl FcEncode for KeyWeight {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.key.fc_encode(writer)?;
        self.weight.fc_encode(writer)
    }
}

impl FcDecode for KeyWeight {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            key: WirePublicKey::fc_decode(reader)?,
            weight: u16::fc_decode(reader)?,
        })
    }
}

/// Weighted threshold multi-sig block-signing authority (`producer_schedule.hpp:109-156`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockSigningAuthorityV0 {
    /// Required cumulative key weight.
    pub threshold: u32,
    /// Weighted signing keys.
    pub keys: Vec<KeyWeight>,
}

impl FcEncode for BlockSigningAuthorityV0 {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.threshold.fc_encode(writer)?;
        self.keys.fc_encode(writer)
    }
}

impl FcDecode for BlockSigningAuthorityV0 {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            threshold: u32::fc_decode(reader)?,
            keys: Vec::<KeyWeight>::fc_decode(reader)?,
        })
    }
}

/// Variant `eosio::chain::block_signing_authority` (`producer_schedule.hpp:158`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BlockSigningAuthority {
    /// Variant index 0: `block_signing_authority_v0`.
    V0(BlockSigningAuthorityV0),
}

impl FcEncode for BlockSigningAuthority {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        match self {
            Self::V0(v0) => {
                writer.write_varuint32(0);
                v0.fc_encode(writer)
            }
        }
    }
}

impl FcDecode for BlockSigningAuthority {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        match reader.read_varuint32()? {
            0 => Ok(Self::V0(BlockSigningAuthorityV0::fc_decode(reader)?)),
            tag => Err(CodecError::InvalidVariantTag {
                kind: "BlockSigningAuthority",
                tag,
            }),
        }
    }
}

/// Producer account paired with its block signing authority (`producer_schedule.hpp:160-218`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProducerAuthority {
    /// Producer account name.
    pub producer_name: Name,
    /// Block signing authority.
    pub authority: BlockSigningAuthority,
}

impl FcEncode for ProducerAuthority {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.producer_name.fc_encode(writer)?;
        self.authority.fc_encode(writer)
    }
}

impl FcDecode for ProducerAuthority {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            producer_name: Name::fc_decode(reader)?,
            authority: BlockSigningAuthority::fc_decode(reader)?,
        })
    }
}

/// Versioned producer authority schedule (`producer_schedule.hpp:220-272`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ProducerAuthoritySchedule {
    /// Sequentially incrementing schedule version.
    pub version: u32,
    /// Ordered producer authorities.
    pub producers: Vec<ProducerAuthority>,
}

impl FcEncode for ProducerAuthoritySchedule {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.version.fc_encode(writer)?;
        self.producers.fc_encode(writer)
    }
}

impl FcDecode for ProducerAuthoritySchedule {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            version: u32::fc_decode(reader)?,
            producers: Vec::<ProducerAuthority>::fc_decode(reader)?,
        })
    }
}

/// Pre-WTMSIG legacy producer key entry (`eosio::chain::legacy::producer_key`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyProducerKey {
    /// Producer account name.
    pub producer_name: Name,
    /// Block signing public key.
    pub block_signing_key: WirePublicKey,
}

impl FcEncode for LegacyProducerKey {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.producer_name.fc_encode(writer)?;
        self.block_signing_key.fc_encode(writer)
    }
}

impl FcDecode for LegacyProducerKey {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            producer_name: Name::fc_decode(reader)?,
            block_signing_key: WirePublicKey::fc_decode(reader)?,
        })
    }
}

/// Pre-WTMSIG legacy producer schedule (`eosio::chain::legacy::producer_schedule_type`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LegacyProducerSchedule {
    /// Schedule version.
    pub version: u32,
    /// Ordered legacy producer keys.
    pub producers: Vec<LegacyProducerKey>,
}

impl FcEncode for LegacyProducerSchedule {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.version.fc_encode(writer)?;
        self.producers.fc_encode(writer)
    }
}

impl FcDecode for LegacyProducerSchedule {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            version: u32::fc_decode(reader)?,
            producers: Vec::<LegacyProducerKey>::fc_decode(reader)?,
        })
    }
}

/// Consensus ordered container diff matching Spring `fc::ordered_diff<T, uint16_t>::diff_result`
/// (`libraries/libfc/include/fc/container/ordered_diff.hpp`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrderedDiff<T> {
    /// Strictly monotonically increasing indices to remove from `source`.
    pub remove_indexes: Vec<u16>,
    /// Strictly monotonically increasing `(target_index, element)` pairs to insert after removals.
    pub insert_indexes: Vec<(u16, T)>,
}

impl<T> Default for OrderedDiff<T> {
    fn default() -> Self {
        Self {
            remove_indexes: Vec::new(),
            insert_indexes: Vec::new(),
        }
    }
}

impl<T: Clone + PartialEq> OrderedDiff<T> {
    /// Computes the exact Spring `fc::ordered_diff<T, uint16_t>::diff(source, target)`.
    pub fn diff(source: &[T], target: &[T]) -> Result<Self, CodecError> {
        if !source.is_empty() && source.len() - 1 > usize::from(u16::MAX) {
            return Err(CodecError::InvalidDiff {
                reason: "source length exceeds u16 index range",
            });
        }
        if !target.is_empty() && target.len() - 1 > usize::from(u16::MAX) {
            return Err(CodecError::InvalidDiff {
                reason: "target length exceeds u16 index range",
            });
        }

        let mut s = 0usize;
        let mut t = 0usize;
        let mut result = Self::default();

        while s < source.len() || t < target.len() {
            if s < source.len() && t < target.len() {
                if source[s] == target[t] {
                    s += 1;
                    t += 1;
                } else if (s + 1 == source.len() && t + 1 == target.len())
                    || (s + 1 < source.len()
                        && t + 1 < target.len()
                        && source[s + 1] == target[t + 1])
                {
                    result.remove_indexes.push(s as u16);
                    result.insert_indexes.push((t as u16, target[t].clone()));
                    s += 1;
                    t += 1;
                } else if t + 1 < target.len() && source[s] == target[t + 1] {
                    result.insert_indexes.push((t as u16, target[t].clone()));
                    t += 1;
                } else {
                    result.remove_indexes.push(s as u16);
                    s += 1;
                }
            } else if s < source.len() {
                result.remove_indexes.push(s as u16);
                s += 1;
            } else {
                result.insert_indexes.push((t as u16, target[t].clone()));
                t += 1;
            }
        }

        Ok(result)
    }

    /// Applies this diff to `source`, enforcing Spring's strict monotonicity and bounds checks
    /// (`ordered_diff.hpp:114-141`).
    pub fn apply(&self, source: &[T]) -> Result<Vec<T>, CodecError> {
        let mut out = source.to_vec();

        for (i, &raw_idx) in self.remove_indexes.iter().enumerate() {
            if i > 0 && raw_idx <= self.remove_indexes[i - 1] {
                return Err(CodecError::InvalidDiff {
                    reason: "remove_indexes not strictly monotonically increasing",
                });
            }
            let idx = usize::from(raw_idx);
            let updated_index = idx.checked_sub(i).ok_or(CodecError::InvalidDiff {
                reason: "remove_indexes underflow",
            })?;
            if updated_index >= out.len() {
                return Err(CodecError::InvalidDiff {
                    reason: "remove_indexes index out of range",
                });
            }
            out.remove(updated_index);
        }

        for (i, (raw_idx, value)) in self.insert_indexes.iter().enumerate() {
            if i > 0 && *raw_idx <= self.insert_indexes[i - 1].0 {
                return Err(CodecError::InvalidDiff {
                    reason: "insert_indexes not strictly monotonically increasing",
                });
            }
            let index = usize::from(*raw_idx);
            if index > out.len() {
                return Err(CodecError::InvalidDiff {
                    reason: "insert_indexes index out of range",
                });
            }
            out.insert(index, value.clone());
        }

        Ok(out)
    }
}

impl<T: FcEncode> FcEncode for OrderedDiff<T> {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.remove_indexes.fc_encode(writer)?;
        self.insert_indexes.fc_encode(writer)
    }
}

impl<T: FcDecode> FcDecode for OrderedDiff<T> {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            remove_indexes: Vec::<u16>::fc_decode(reader)?,
            insert_indexes: Vec::<(u16, T)>::fc_decode(reader)?,
        })
    }
}

/// Savanna finalizer authority wire type (`eosio::chain::finalizer_authority`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct FinalizerAuthority {
    /// Operator-supplied UTF-8 description.
    pub description: String,
    /// Voting weight.
    pub weight: u64,
    /// 96-byte uncompressed LE affine BLS12-381 G1 public key.
    pub public_key: WireBlsPublicKey,
}

impl FcEncode for FinalizerAuthority {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.description.fc_encode(writer)?;
        self.weight.fc_encode(writer)?;
        self.public_key.fc_encode(writer)
    }
}

impl FcDecode for FinalizerAuthority {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            description: String::fc_decode(reader)?,
            weight: u64::fc_decode(reader)?,
            public_key: WireBlsPublicKey::fc_decode(reader)?,
        })
    }
}

/// Savanna finalizer policy diff (`eosio::chain::finalizer_policy_diff`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FinalizerPolicyDiff {
    /// Sequentially incrementing policy generation.
    pub generation: u32,
    /// Vote weight threshold to finalize blocks.
    pub threshold: u64,
    /// Ordered diff against the previous policy's finalizers.
    pub finalizers_diff: OrderedDiff<FinalizerAuthority>,
}

impl FcEncode for FinalizerPolicyDiff {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.generation.fc_encode(writer)?;
        self.threshold.fc_encode(writer)?;
        self.finalizers_diff.fc_encode(writer)
    }
}

impl FcDecode for FinalizerPolicyDiff {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            generation: u32::fc_decode(reader)?,
            threshold: u64::fc_decode(reader)?,
            finalizers_diff: OrderedDiff::<FinalizerAuthority>::fc_decode(reader)?,
        })
    }
}

/// Savanna finalizer policy wire type (`eosio::chain::finalizer_policy`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FinalizerPolicy {
    /// Sequentially incrementing policy generation.
    pub generation: u32,
    /// Vote weight threshold to finalize blocks.
    pub threshold: u64,
    /// Instant Finality voter set.
    pub finalizers: Vec<FinalizerAuthority>,
}

impl FinalizerPolicy {
    /// Creates a [`FinalizerPolicyDiff`] transitioning from `self` to `target`.
    pub fn create_diff(&self, target: &Self) -> Result<FinalizerPolicyDiff, CodecError> {
        Ok(FinalizerPolicyDiff {
            generation: target.generation,
            threshold: target.threshold,
            finalizers_diff: OrderedDiff::diff(&self.finalizers, &target.finalizers)?,
        })
    }

    /// Applies `diff` to `self`, yielding the updated [`FinalizerPolicy`].
    pub fn apply_diff(&self, diff: &FinalizerPolicyDiff) -> Result<Self, CodecError> {
        Ok(Self {
            generation: diff.generation,
            threshold: diff.threshold,
            finalizers: diff.finalizers_diff.apply(&self.finalizers)?,
        })
    }
}

impl FcEncode for FinalizerPolicy {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.generation.fc_encode(writer)?;
        self.threshold.fc_encode(writer)?;
        self.finalizers.fc_encode(writer)
    }
}

impl FcDecode for FinalizerPolicy {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            generation: u32::fc_decode(reader)?,
            threshold: u64::fc_decode(reader)?,
            finalizers: Vec::<FinalizerAuthority>::fc_decode(reader)?,
        })
    }
}

/// Savanna proposer policy diff (`eosio::chain::proposer_policy_diff`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ProposerPolicyDiff {
    /// Sequentially incrementing version of `producer_authority_schedule`.
    pub version: u32,
    /// Block timestamp slot when schedule was proposed.
    pub proposal_time: BlockSlot,
    /// Ordered diff of producer authorities.
    pub producer_auth_diff: OrderedDiff<ProducerAuthority>,
}

impl FcEncode for ProposerPolicyDiff {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.version.fc_encode(writer)?;
        self.proposal_time.fc_encode(writer)?;
        self.producer_auth_diff.fc_encode(writer)
    }
}

impl FcDecode for ProposerPolicyDiff {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            version: u32::fc_decode(reader)?,
            proposal_time: BlockSlot::fc_decode(reader)?,
            producer_auth_diff: OrderedDiff::<ProducerAuthority>::fc_decode(reader)?,
        })
    }
}

/// Savanna proposer policy (`eosio::chain::proposer_policy`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ProposerPolicy {
    /// Block timestamp slot when schedule was proposed.
    pub proposal_time: BlockSlot,
    /// Active proposer authority schedule.
    pub proposer_schedule: ProducerAuthoritySchedule,
}

impl ProposerPolicy {
    /// Creates a [`ProposerPolicyDiff`] transitioning from `self` to `target`.
    pub fn create_diff(&self, target: &Self) -> Result<ProposerPolicyDiff, CodecError> {
        Ok(ProposerPolicyDiff {
            version: target.proposer_schedule.version,
            proposal_time: target.proposal_time,
            producer_auth_diff: OrderedDiff::diff(
                &self.proposer_schedule.producers,
                &target.proposer_schedule.producers,
            )?,
        })
    }

    /// Applies `diff` to `self`, yielding the updated [`ProposerPolicy`].
    pub fn apply_diff(&self, diff: &ProposerPolicyDiff) -> Result<Self, CodecError> {
        Ok(Self {
            proposal_time: diff.proposal_time,
            proposer_schedule: ProducerAuthoritySchedule {
                version: diff.version,
                producers: diff
                    .producer_auth_diff
                    .apply(&self.proposer_schedule.producers)?,
            },
        })
    }
}

impl FcEncode for ProposerPolicy {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.proposal_time.fc_encode(writer)?;
        self.proposer_schedule.fc_encode(writer)
    }
}

impl FcDecode for ProposerPolicy {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            proposal_time: BlockSlot::fc_decode(reader)?,
            proposer_schedule: ProducerAuthoritySchedule::fc_decode(reader)?,
        })
    }
}

/// Quorum certificate claim embedded in Savanna `finality_extension` (`eosio::chain::qc_claim_t`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub struct QcClaim {
    /// Target block number certified by the QC.
    pub block_num: u32,
    /// `true` for a strong QC, `false` for a weak QC.
    pub is_strong_qc: bool,
}

impl FcEncode for QcClaim {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.block_num.fc_encode(writer)?;
        self.is_strong_qc.fc_encode(writer)
    }
}

impl FcDecode for QcClaim {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            block_num: u32::fc_decode(reader)?,
            is_strong_qc: bool::fc_decode(reader)?,
        })
    }
}

/// Quorum certificate signature over one finalizer policy (`eosio::chain::qc_sig_t`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QcSig {
    /// Optional bitset of finalizers casting strong votes.
    pub strong_votes: Option<DynamicBitset>,
    /// Optional bitset of finalizers casting weak votes.
    pub weak_votes: Option<DynamicBitset>,
    /// Aggregated BLS12-381 G2 signature (192 bytes LE affine, length-prefixed on wire).
    pub sig: WireBlsSignature,
}

impl QcSig {
    /// Returns `true` if this QC signature contains weak votes (`qc.hpp:70`).
    #[must_use]
    pub const fn is_weak(&self) -> bool {
        self.weak_votes.is_some()
    }

    /// Returns `true` if this QC signature is purely strong (`qc.hpp:71`).
    #[must_use]
    pub const fn is_strong(&self) -> bool {
        self.weak_votes.is_none()
    }
}

impl FcEncode for QcSig {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.strong_votes.fc_encode(writer)?;
        self.weak_votes.fc_encode(writer)?;
        self.sig.fc_encode(writer)
    }
}

impl FcDecode for QcSig {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            strong_votes: Option::<DynamicBitset>::fc_decode(reader)?,
            weak_votes: Option::<DynamicBitset>::fc_decode(reader)?,
            sig: WireBlsSignature::fc_decode(reader)?,
        })
    }
}

/// Quorum certificate (`eosio::chain::qc_t`, `qc.hpp:87-103`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Qc {
    /// Block number certified by this QC.
    pub block_num: u32,
    /// Signature under the active finalizer policy.
    pub active_policy_sig: QcSig,
    /// Optional signature under a pending finalizer policy during policy transition.
    pub pending_policy_sig: Option<QcSig>,
}

impl Qc {
    /// Returns `true` iff active and (if present) pending policy signatures are strong.
    #[must_use]
    pub fn is_strong(&self) -> bool {
        self.active_policy_sig.is_strong()
            && self
                .pending_policy_sig
                .as_ref()
                .is_none_or(QcSig::is_strong)
    }

    /// Returns `true` iff this QC is weak.
    #[must_use]
    pub fn is_weak(&self) -> bool {
        !self.is_strong()
    }

    /// Derives the [`QcClaim`] summarizing this QC.
    #[must_use]
    pub fn to_qc_claim(&self) -> QcClaim {
        QcClaim {
            block_num: self.block_num,
            is_strong_qc: self.is_strong(),
        }
    }
}

impl FcEncode for Qc {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.block_num.fc_encode(writer)?;
        self.active_policy_sig.fc_encode(writer)?;
        self.pending_policy_sig.fc_encode(writer)
    }
}

impl FcDecode for Qc {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            block_num: u32::fc_decode(reader)?,
            active_policy_sig: QcSig::fc_decode(reader)?,
            pending_policy_sig: Option::<QcSig>::fc_decode(reader)?,
        })
    }
}

/// Raw typed extension pair `(uint16_t, std::vector<char>)` (`eosio::chain::extension`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Extension {
    /// Numeric extension ID.
    pub kind: u16,
    /// `fc::raw`-packed payload bytes.
    pub data: Vec<u8>,
}

impl FcEncode for Extension {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.kind.fc_encode(writer)?;
        writer.write_bytes(&self.data)
    }
}

impl FcDecode for Extension {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        let kind = u16::fc_decode(reader)?;
        let data = reader.read_bytes()?.to_vec();
        Ok(Self { kind, data })
    }
}

/// Header extension 0: protocol feature activation (`protocol_feature_activation.hpp`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ProtocolFeatureActivation {
    /// Activated protocol feature digests.
    pub protocol_features: Vec<Checksum256>,
}

impl ProtocolFeatureActivation {
    /// Extension ID `0`.
    pub const EXTENSION_ID: u16 = 0;
}

impl FcEncode for ProtocolFeatureActivation {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.protocol_features.fc_encode(writer)
    }
}

impl FcDecode for ProtocolFeatureActivation {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        let protocol_features = Vec::<Checksum256>::fc_decode(reader)?;
        // Mirrors Spring `protocol_feature_activation::reflector_init()`
        // (`libraries/chain/protocol_feature_activation.cpp:8-26`).
        if protocol_features.is_empty() {
            return Err(CodecError::InvalidExtension {
                reason: "protocol_feature_activation cannot have empty protocol_features",
            });
        }
        let mut seen = BTreeSet::new();
        for &digest in &protocol_features {
            if !seen.insert(digest) {
                return Err(CodecError::InvalidExtension {
                    reason: "protocol_feature_activation contains duplicate digest",
                });
            }
        }
        Ok(Self { protocol_features })
    }
}

/// Header extension 1: WTMSIG producer schedule change (`producer_schedule.hpp:277`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ProducerScheduleChangeExtension(pub ProducerAuthoritySchedule);

impl ProducerScheduleChangeExtension {
    /// Extension ID `1`.
    pub const EXTENSION_ID: u16 = 1;
}

impl FcEncode for ProducerScheduleChangeExtension {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.0.fc_encode(writer)
    }
}

impl FcDecode for ProducerScheduleChangeExtension {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self(ProducerAuthoritySchedule::fc_decode(reader)?))
    }
}

/// Header extension 2: Savanna finality extension (`finality_extension.hpp`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FinalityExtension {
    /// Latest QC claim referenced by this block.
    pub qc_claim: QcClaim,
    /// Optional proposed finalizer policy diff.
    pub new_finalizer_policy_diff: Option<FinalizerPolicyDiff>,
    /// Optional proposed proposer policy diff.
    pub new_proposer_policy_diff: Option<ProposerPolicyDiff>,
}

impl FinalityExtension {
    /// Extension ID `2`.
    pub const EXTENSION_ID: u16 = 2;
}

impl FcEncode for FinalityExtension {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.qc_claim.fc_encode(writer)?;
        self.new_finalizer_policy_diff.fc_encode(writer)?;
        self.new_proposer_policy_diff.fc_encode(writer)
    }
}

impl FcDecode for FinalityExtension {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            qc_claim: QcClaim::fc_decode(reader)?,
            new_finalizer_policy_diff: Option::<FinalizerPolicyDiff>::fc_decode(reader)?,
            new_proposer_policy_diff: Option::<ProposerPolicyDiff>::fc_decode(reader)?,
        })
    }
}

/// Decoded block header extension (`eosio::chain::block_header_extension`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HeaderExtension {
    /// ID 0: Protocol feature activations.
    ProtocolFeatureActivation(ProtocolFeatureActivation),
    /// ID 1: WTMSIG producer schedule change.
    ProducerScheduleChange(ProducerScheduleChangeExtension),
    /// ID 2: Savanna finality extension.
    Finality(FinalityExtension),
}

impl HeaderExtension {
    /// Returns the wire extension ID.
    #[must_use]
    pub const fn extension_id(&self) -> u16 {
        match self {
            Self::ProtocolFeatureActivation(_) => ProtocolFeatureActivation::EXTENSION_ID,
            Self::ProducerScheduleChange(_) => ProducerScheduleChangeExtension::EXTENSION_ID,
            Self::Finality(_) => FinalityExtension::EXTENSION_ID,
        }
    }

    /// Encodes this typed extension into a raw wire [`Extension`].
    pub fn to_extension(&self) -> Result<Extension, CodecError> {
        let data = match self {
            Self::ProtocolFeatureActivation(ext) => ext.to_fc_bytes()?,
            Self::ProducerScheduleChange(ext) => ext.to_fc_bytes()?,
            Self::Finality(ext) => ext.to_fc_bytes()?,
        };
        Ok(Extension {
            kind: self.extension_id(),
            data,
        })
    }

    /// Decodes a raw wire [`Extension`] into a typed [`HeaderExtension`], rejecting
    /// unsupported IDs while ignoring trailing unread bytes (matching Spring
    /// `block_header.cpp:28-66` `fc::raw::unpack`).
    pub fn from_extension(ext: &Extension) -> Result<Self, CodecError> {
        match ext.kind {
            ProtocolFeatureActivation::EXTENSION_ID => Ok(Self::ProtocolFeatureActivation(
                ProtocolFeatureActivation::from_fc_bytes(&ext.data)?,
            )),
            ProducerScheduleChangeExtension::EXTENSION_ID => Ok(Self::ProducerScheduleChange(
                ProducerScheduleChangeExtension::from_fc_bytes(&ext.data)?,
            )),
            FinalityExtension::EXTENSION_ID => {
                Ok(Self::Finality(FinalityExtension::from_fc_bytes(&ext.data)?))
            }
            _ => Err(CodecError::InvalidExtension {
                reason: "unsupported block header extension id",
            }),
        }
    }
}

/// Block extension 2: additional producer signatures (`block.hpp:55-62`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AdditionalBlockSignaturesExtension {
    /// Additional producer signatures beyond `producer_signature`.
    pub signatures: Vec<WireSignature>,
}

impl AdditionalBlockSignaturesExtension {
    /// Extension ID `2`.
    pub const EXTENSION_ID: u16 = 2;
}

impl FcEncode for AdditionalBlockSignaturesExtension {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.signatures.fc_encode(writer)
    }
}

impl FcDecode for AdditionalBlockSignaturesExtension {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        let signatures = Vec::<WireSignature>::fc_decode(reader)?;
        // Mirrors Spring `additional_block_signatures_extension::reflector_init()`
        // (`libraries/chain/block.cpp:4-21`).
        if signatures.is_empty() {
            return Err(CodecError::InvalidExtension {
                reason: "additional_block_signatures_extension must contain at least one signature",
            });
        }
        let mut seen = BTreeSet::new();
        for sig in &signatures {
            if !seen.insert(sig) {
                return Err(CodecError::InvalidExtension {
                    reason: "additional_block_signatures_extension contains duplicate signature",
                });
            }
        }
        Ok(Self { signatures })
    }
}

/// Block extension 3: Savanna quorum certificate (`block.hpp:64-71`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuorumCertificateExtension {
    /// Aggregated quorum certificate.
    pub qc: Qc,
}

impl QuorumCertificateExtension {
    /// Extension ID `3`.
    pub const EXTENSION_ID: u16 = 3;
}

impl FcEncode for QuorumCertificateExtension {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.qc.fc_encode(writer)
    }
}

impl FcDecode for QuorumCertificateExtension {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            qc: Qc::fc_decode(reader)?,
        })
    }
}

/// Tagged Savanna finalizer public key supporting classical BLS12-381 alongside
/// CNSA 2.0 post-quantum finalizer schemes (`ML-DSA-87` and stateful `LMS/HSS`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum WireFinalizerPublicKey {
    /// Variant index 0: 96-byte uncompressed LE affine BLS12-381 G1 public key.
    Bls(#[serde(with = "serde_bytes_96")] [u8; 96]),
    /// Variant index 1: 2,592-byte FIPS 204 ML-DSA-87 public key.
    MlDsa87(#[serde(with = "serde_boxed_bytes_2592")] Box<[u8; WIRE_MLDSA87_PUBLIC_KEY_LEN]>),
    /// Variant index 2: 56-byte RFC 8554 LMS or 60-byte HSS public key
    /// (bounded to `WIRE_LMS_PUBLIC_KEY_LEN..=MAX_WIRE_LMS_HSS_PUBLIC_KEY_LEN`).
    LmsHss(Vec<u8>),
    /// Variant index 3: 1,952-byte FIPS 204 ML-DSA-65 public key.
    MlDsa65(#[serde(with = "serde_boxed_bytes_1952")] Box<[u8; WIRE_MLDSA65_PUBLIC_KEY_LEN]>),
    /// Variant index 4: 897-byte draft FIPS 206 FN-DSA-512 (Falcon-512) public key.
    FnDsa512(#[serde(with = "serde_boxed_bytes_897")] Box<[u8; WIRE_FNDSA512_PUBLIC_KEY_LEN]>),
    /// Variant index 5: 1,793-byte draft FIPS 206 FN-DSA-1024 (Falcon-1024) public key.
    FnDsa1024(#[serde(with = "serde_boxed_bytes_1793")] Box<[u8; WIRE_FNDSA1024_PUBLIC_KEY_LEN]>),
}

impl WireFinalizerPublicKey {
    /// Returns the variant discriminant
    /// (`0=Bls, 1=MlDsa87, 2=LmsHss, 3=MlDsa65, 4=FnDsa512, 5=FnDsa1024`).
    #[must_use]
    pub const fn key_type_tag(&self) -> u32 {
        match self {
            Self::Bls(_) => 0,
            Self::MlDsa87(_) => 1,
            Self::LmsHss(_) => 2,
            Self::MlDsa65(_) => 3,
            Self::FnDsa512(_) => 4,
            Self::FnDsa1024(_) => 5,
        }
    }

    /// Returns the canonical `ChainSpec.extensions.key_types` name
    /// (`"BLS"`, `"MLDSA"`, `"LMS"`, `"MLDSA65"`, `"FNDSA512"`, `"FNDSA1024"`).
    #[must_use]
    pub const fn key_type_name(&self) -> &'static str {
        match self {
            Self::Bls(_) => "BLS",
            Self::MlDsa87(_) => "MLDSA",
            Self::LmsHss(_) => "LMS",
            Self::MlDsa65(_) => "MLDSA65",
            Self::FnDsa512(_) => "FNDSA512",
            Self::FnDsa1024(_) => "FNDSA1024",
        }
    }

    /// Returns the raw key payload bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Bls(bytes) => bytes,
            Self::MlDsa87(bytes) => bytes.as_slice(),
            Self::LmsHss(bytes) => bytes.as_slice(),
            Self::MlDsa65(bytes) => bytes.as_slice(),
            Self::FnDsa512(bytes) => bytes.as_slice(),
            Self::FnDsa1024(bytes) => bytes.as_slice(),
        }
    }

    /// Computes `SHA-256(raw_public_key_bytes)` for cross-policy voter deduplication.
    #[must_use]
    pub fn key_hint(&self) -> [u8; WIRE_PQ_KEY_HINT_LEN] {
        let digest = Sha256::digest(self.as_bytes());
        let mut out = [0u8; WIRE_PQ_KEY_HINT_LEN];
        out.copy_from_slice(&digest);
        out
    }

    /// Validates BLS G1 curve encoding if this key is [`Self::Bls`]; returns `Ok(())` for PQ keys
    /// whose length is already bounded.
    pub fn validate_wire_encoding(&self) -> Result<(), CodecError> {
        match self {
            Self::Bls(bytes) => WireBlsPublicKey(*bytes).validate_wire_encoding(),
            Self::MlDsa87(_) | Self::MlDsa65(_) | Self::FnDsa512(_) | Self::FnDsa1024(_) => Ok(()),
            Self::LmsHss(bytes) => validate_wire_lms_hss_pk_len(bytes.len()),
        }
    }
}

fn validate_wire_lms_hss_pk_len(len: usize) -> Result<(), CodecError> {
    if len < WIRE_LMS_PUBLIC_KEY_LEN {
        return Err(CodecError::InvalidValue {
            reason: "LMS/HSS finalizer public key shorter than 56 bytes",
        });
    }
    if len > MAX_WIRE_LMS_HSS_PUBLIC_KEY_LEN {
        return Err(CodecError::ByteArrayTooLarge { len });
    }
    Ok(())
}

impl FcEncode for WireFinalizerPublicKey {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        match self {
            Self::Bls(bytes) => {
                writer.write_varuint32(0);
                writer.write_raw(bytes);
                Ok(())
            }
            Self::MlDsa87(bytes) => {
                writer.write_varuint32(1);
                writer.write_raw(bytes.as_slice());
                Ok(())
            }
            Self::LmsHss(bytes) => {
                validate_wire_lms_hss_pk_len(bytes.len())?;
                writer.write_varuint32(2);
                writer.write_bytes(bytes)
            }
            Self::MlDsa65(bytes) => {
                writer.write_varuint32(3);
                writer.write_raw(bytes.as_slice());
                Ok(())
            }
            Self::FnDsa512(bytes) => {
                writer.write_varuint32(4);
                writer.write_raw(bytes.as_slice());
                Ok(())
            }
            Self::FnDsa1024(bytes) => {
                writer.write_varuint32(5);
                writer.write_raw(bytes.as_slice());
                Ok(())
            }
        }
    }
}

impl FcDecode for WireFinalizerPublicKey {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        match reader.read_varuint32()? {
            0 => Ok(Self::Bls(reader.read_exact_array::<96>()?)),
            1 => Ok(Self::MlDsa87(Box::new(
                reader.read_exact_array::<WIRE_MLDSA87_PUBLIC_KEY_LEN>()?,
            ))),
            2 => {
                let len = reader.read_varuint32()? as usize;
                validate_wire_lms_hss_pk_len(len)?;
                Ok(Self::LmsHss(reader.read_exact(len)?.to_vec()))
            }
            3 => Ok(Self::MlDsa65(Box::new(
                reader.read_exact_array::<WIRE_MLDSA65_PUBLIC_KEY_LEN>()?,
            ))),
            4 => Ok(Self::FnDsa512(Box::new(
                reader.read_exact_array::<WIRE_FNDSA512_PUBLIC_KEY_LEN>()?,
            ))),
            5 => Ok(Self::FnDsa1024(Box::new(
                reader.read_exact_array::<WIRE_FNDSA1024_PUBLIC_KEY_LEN>()?,
            ))),
            tag => Err(CodecError::InvalidVariantTag {
                kind: "WireFinalizerPublicKey",
                tag,
            }),
        }
    }
}

/// Cryptographic signature payload carried by a [`PqQcSignatureEntry`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PqQcVoteSignature {
    /// Variant index 0: 192-byte BLS12-381 G2 vote signature.
    Bls(WireBlsSignature),
    /// Variant index 1: 4,627-byte FIPS 204 ML-DSA-87 vote signature.
    MlDsa87(#[serde(with = "serde_boxed_bytes_4627")] Box<[u8; WIRE_MLDSA87_SIGNATURE_LEN]>),
    /// Variant index 2: RFC 8554 LMS or 2-level HSS vote signature.
    LmsHss(Vec<u8>),
    /// Variant index 3: 3,309-byte FIPS 204 ML-DSA-65 vote signature.
    MlDsa65(#[serde(with = "serde_boxed_bytes_3309")] Box<[u8; WIRE_MLDSA65_SIGNATURE_LEN]>),
    /// Variant index 4: 666-byte draft FIPS 206 FN-DSA-512 (Falcon-512) vote signature.
    FnDsa512(#[serde(with = "serde_boxed_bytes_666")] Box<[u8; WIRE_FNDSA512_SIGNATURE_LEN]>),
    /// Variant index 5: 1,280-byte draft FIPS 206 FN-DSA-1024 (Falcon-1024) vote signature.
    FnDsa1024(#[serde(with = "serde_boxed_bytes_1280")] Box<[u8; WIRE_FNDSA1024_SIGNATURE_LEN]>),
}

impl FcEncode for PqQcVoteSignature {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        match self {
            Self::Bls(sig) => {
                writer.write_varuint32(0);
                sig.fc_encode(writer)
            }
            Self::MlDsa87(sig) => {
                writer.write_varuint32(1);
                writer.write_raw(sig.as_slice());
                Ok(())
            }
            Self::LmsHss(sig) => {
                validate_wire_lms_sig_len(sig.len())?;
                writer.write_varuint32(2);
                writer.write_bytes(sig)
            }
            Self::MlDsa65(sig) => {
                writer.write_varuint32(3);
                writer.write_raw(sig.as_slice());
                Ok(())
            }
            Self::FnDsa512(sig) => {
                writer.write_varuint32(4);
                writer.write_raw(sig.as_slice());
                Ok(())
            }
            Self::FnDsa1024(sig) => {
                writer.write_varuint32(5);
                writer.write_raw(sig.as_slice());
                Ok(())
            }
        }
    }
}

impl FcDecode for PqQcVoteSignature {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        match reader.read_varuint32()? {
            0 => Ok(Self::Bls(WireBlsSignature::fc_decode(reader)?)),
            1 => Ok(Self::MlDsa87(Box::new(
                reader.read_exact_array::<WIRE_MLDSA87_SIGNATURE_LEN>()?,
            ))),
            2 => {
                let len = reader.read_varuint32()? as usize;
                validate_wire_lms_sig_len(len)?;
                Ok(Self::LmsHss(reader.read_exact(len)?.to_vec()))
            }
            3 => Ok(Self::MlDsa65(Box::new(
                reader.read_exact_array::<WIRE_MLDSA65_SIGNATURE_LEN>()?,
            ))),
            4 => Ok(Self::FnDsa512(Box::new(
                reader.read_exact_array::<WIRE_FNDSA512_SIGNATURE_LEN>()?,
            ))),
            5 => Ok(Self::FnDsa1024(Box::new(
                reader.read_exact_array::<WIRE_FNDSA1024_SIGNATURE_LEN>()?,
            ))),
            tag => Err(CodecError::InvalidVariantTag {
                kind: "PqQcVoteSignature",
                tag,
            }),
        }
    }
}

/// One distinct voter signature in a [`PqQc`] shared voter deduplication table.
///
/// During PQ-to-PQ dual-policy transitions, finalizers belonging to both active and
/// pending policies store their signature once in [`PqQc::signatures`] and are referenced
/// by table index from both policy vote records.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PqQcSignatureEntry {
    /// `SHA-256(finalizer_public_key_bytes)` uniquely identifying the signing finalizer.
    pub key_hint: [u8; WIRE_PQ_KEY_HINT_LEN],
    /// Post-quantum (or BLS) vote signature payload.
    pub signature: PqQcVoteSignature,
}

impl FcEncode for PqQcSignatureEntry {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        writer.write_raw(&self.key_hint);
        self.signature.fc_encode(writer)
    }
}

impl FcDecode for PqQcSignatureEntry {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        let key_hint = reader.read_exact_array::<WIRE_PQ_KEY_HINT_LEN>()?;
        let signature = PqQcVoteSignature::fc_decode(reader)?;
        Ok(Self {
            key_hint,
            signature,
        })
    }
}

/// Per-policy vote bitsets and signature references inside a [`PqQc`].
///
/// Supports both:
/// - **BLS12-381 leg during BLS->PQ cutover:** `bls_aggregate_sig = Some(...)` and `signature_indices = []`.
/// - **PQ policy leg (`ML-DSA-87` or `LMS/HSS`):** `bls_aggregate_sig = None` and
///   `signature_indices` referencing entries in [`PqQc::signatures`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PqQcPolicySig {
    /// Optional bitset of finalizers casting strong votes.
    pub strong_votes: Option<DynamicBitset>,
    /// Optional bitset of finalizers casting weak votes.
    pub weak_votes: Option<DynamicBitset>,
    /// Optional BLS12-381 aggregate signature (used only for the active BLS leg during BLS->PQ hot-swap).
    pub bls_aggregate_sig: Option<WireBlsSignature>,
    /// Distinct indices into [`PqQc::signatures`] for each participating PQ voter in this policy.
    pub signature_indices: Vec<u16>,
}

impl PqQcPolicySig {
    /// Returns `true` if this policy vote set contains weak votes.
    #[must_use]
    pub const fn is_weak(&self) -> bool {
        self.weak_votes.is_some()
    }

    /// Returns `true` if this policy vote set is purely strong.
    #[must_use]
    pub const fn is_strong(&self) -> bool {
        self.weak_votes.is_none()
    }
}

impl FcEncode for PqQcPolicySig {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        if self.signature_indices.len() > MAX_PQ_QC_SIGNATURES {
            return Err(CodecError::ArrayTooLarge {
                len: self.signature_indices.len(),
            });
        }
        self.strong_votes.fc_encode(writer)?;
        self.weak_votes.fc_encode(writer)?;
        self.bls_aggregate_sig.fc_encode(writer)?;
        self.signature_indices.fc_encode(writer)
    }
}

impl FcDecode for PqQcPolicySig {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        let strong_votes = Option::<DynamicBitset>::fc_decode(reader)?;
        let weak_votes = Option::<DynamicBitset>::fc_decode(reader)?;
        let bls_aggregate_sig = Option::<WireBlsSignature>::fc_decode(reader)?;
        let idx_len = reader.read_varuint32()? as usize;
        if idx_len > MAX_PQ_QC_SIGNATURES {
            return Err(CodecError::ArrayTooLarge { len: idx_len });
        }
        let mut signature_indices = Vec::with_capacity(idx_len);
        for _ in 0..idx_len {
            signature_indices.push(u16::fc_decode(reader)?);
        }
        Ok(Self {
            strong_votes,
            weak_votes,
            bls_aggregate_sig,
            signature_indices,
        })
    }
}

/// Post-quantum Savanna quorum certificate with shared voter signature deduplication
/// (`BlockExtension::PqQuorumCertificate`, ID `4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqQc {
    /// Block number certified by this QC.
    pub block_num: u32,
    /// Votes and signature references under the active finalizer policy.
    pub active_policy_sig: PqQcPolicySig,
    /// Optional votes and signature references under a pending finalizer policy during transition.
    pub pending_policy_sig: Option<PqQcPolicySig>,
    /// Shared voter signature table deduplicating identical votes across active and pending policies.
    pub signatures: Vec<PqQcSignatureEntry>,
}

impl PqQc {
    /// Returns `true` iff active and (if present) pending policy vote sets are strong.
    #[must_use]
    pub fn is_strong(&self) -> bool {
        self.active_policy_sig.is_strong()
            && self
                .pending_policy_sig
                .as_ref()
                .is_none_or(PqQcPolicySig::is_strong)
    }

    /// Returns `true` iff this QC is weak.
    #[must_use]
    pub fn is_weak(&self) -> bool {
        !self.is_strong()
    }

    /// Derives the [`QcClaim`] summarizing this PQ QC.
    #[must_use]
    pub fn to_qc_claim(&self) -> QcClaim {
        QcClaim {
            block_num: self.block_num,
            is_strong_qc: self.is_strong(),
        }
    }

    /// Looks up a deduplicated signature entry by table index.
    #[must_use]
    pub fn signature_for(&self, index: u16) -> Option<&PqQcSignatureEntry> {
        self.signatures.get(usize::from(index))
    }

    /// Returns the number of unique voter signatures stored in the deduplication table.
    #[must_use]
    pub fn unique_signature_count(&self) -> usize {
        self.signatures.len()
    }

    /// Validates structural wire invariants (table cap, distinct `key_hint`s, bounds-checked
    /// per-policy signature indices, mutual exclusion of BLS aggregate vs. PQ index list, and
    /// zero unreferenced junk entries in `signatures`).
    pub fn validate_structure(&self) -> Result<(), CodecError> {
        if self.signatures.len() > MAX_PQ_QC_SIGNATURES {
            return Err(CodecError::ArrayTooLarge {
                len: self.signatures.len(),
            });
        }
        let mut seen_hints = BTreeSet::new();
        for entry in &self.signatures {
            if !seen_hints.insert(entry.key_hint) {
                return Err(CodecError::InvalidValue {
                    reason: "PqQc signature table contains duplicate key_hint",
                });
            }
        }
        let mut referenced = vec![false; self.signatures.len()];
        let check_policy = |policy: &PqQcPolicySig,
                            referenced: &mut [bool]|
         -> Result<(), CodecError> {
            if policy.signature_indices.len() > MAX_PQ_QC_SIGNATURES {
                return Err(CodecError::ArrayTooLarge {
                    len: policy.signature_indices.len(),
                });
            }
            if policy.bls_aggregate_sig.is_some() && !policy.signature_indices.is_empty() {
                return Err(CodecError::InvalidValue {
                    reason: "PqQcPolicySig cannot mix bls_aggregate_sig with PQ signature_indices",
                });
            }
            let mut seen_in_policy = BTreeSet::new();
            for &idx in &policy.signature_indices {
                if !seen_in_policy.insert(idx) {
                    return Err(CodecError::InvalidValue {
                        reason: "PqQcPolicySig contains duplicate signature index",
                    });
                }
                let pos = usize::from(idx);
                if pos >= referenced.len() {
                    return Err(CodecError::InvalidValue {
                        reason: "PqQcPolicySig signature index out of bounds",
                    });
                }
                referenced[pos] = true;
            }
            Ok(())
        };
        check_policy(&self.active_policy_sig, &mut referenced)?;
        if let Some(pending) = &self.pending_policy_sig {
            check_policy(pending, &mut referenced)?;
        }
        if referenced.iter().any(|&used| !used) {
            return Err(CodecError::InvalidValue {
                reason: "PqQc signature table contains unreferenced signature entry",
            });
        }
        Ok(())
    }
}

impl FcEncode for PqQc {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.validate_structure()?;
        let start = writer.as_slice().len();
        self.block_num.fc_encode(writer)?;
        self.active_policy_sig.fc_encode(writer)?;
        self.pending_policy_sig.fc_encode(writer)?;
        self.signatures.fc_encode(writer)?;
        let encoded_len = writer.as_slice().len().saturating_sub(start);
        if encoded_len > MAX_PQ_QC_BYTES {
            return Err(CodecError::ByteArrayTooLarge { len: encoded_len });
        }
        Ok(())
    }
}

impl FcDecode for PqQc {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        let start = reader.position();
        let block_num = u32::fc_decode(reader)?;
        let active_policy_sig = PqQcPolicySig::fc_decode(reader)?;
        let pending_policy_sig = Option::<PqQcPolicySig>::fc_decode(reader)?;
        let sig_count = reader.read_varuint32()? as usize;
        if sig_count > MAX_PQ_QC_SIGNATURES {
            return Err(CodecError::ArrayTooLarge { len: sig_count });
        }
        let mut signatures = Vec::with_capacity(sig_count);
        for _ in 0..sig_count {
            signatures.push(PqQcSignatureEntry::fc_decode(reader)?);
            let consumed = reader.position().saturating_sub(start);
            if consumed > MAX_PQ_QC_BYTES {
                return Err(CodecError::ByteArrayTooLarge { len: consumed });
            }
        }
        let qc = Self {
            block_num,
            active_policy_sig,
            pending_policy_sig,
            signatures,
        };
        qc.validate_structure()?;
        Ok(qc)
    }
}

/// Block extension 4: post-quantum Savanna quorum certificate (gated by `PQ_SAVANNA_FINALITY`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqQuorumCertificateExtension {
    /// Post-quantum (or BLS->PQ dual-policy) quorum certificate.
    pub qc: PqQc,
}

impl PqQuorumCertificateExtension {
    /// Extension ID `4`.
    pub const EXTENSION_ID: u16 = 4;
}

impl FcEncode for PqQuorumCertificateExtension {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.qc.fc_encode(writer)
    }
}

impl FcDecode for PqQuorumCertificateExtension {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            qc: PqQc::fc_decode(reader)?,
        })
    }
}

/// Decoded signed-block extension (`eosio::chain::block_extension`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BlockExtension {
    /// ID 2: Additional WTMSIG block signatures.
    AdditionalBlockSignatures(AdditionalBlockSignaturesExtension),
    /// ID 3: Savanna quorum certificate (boxed to keep enum size compact).
    QuorumCertificate(Box<QuorumCertificateExtension>),
    /// ID 4: Post-quantum Savanna quorum certificate (gated by `PQ_SAVANNA_FINALITY`).
    PqQuorumCertificate(Box<PqQuorumCertificateExtension>),
}

impl BlockExtension {
    /// Returns the wire extension ID (`2`, `3`, or `4`).
    #[must_use]
    pub const fn extension_id(&self) -> u16 {
        match self {
            Self::AdditionalBlockSignatures(_) => AdditionalBlockSignaturesExtension::EXTENSION_ID,
            Self::QuorumCertificate(_) => QuorumCertificateExtension::EXTENSION_ID,
            Self::PqQuorumCertificate(_) => PqQuorumCertificateExtension::EXTENSION_ID,
        }
    }

    /// Encodes this typed block extension into a raw wire [`Extension`].
    pub fn to_extension(&self) -> Result<Extension, CodecError> {
        let data = match self {
            Self::AdditionalBlockSignatures(ext) => ext.to_fc_bytes()?,
            Self::QuorumCertificate(ext) => ext.to_fc_bytes()?,
            Self::PqQuorumCertificate(ext) => ext.to_fc_bytes()?,
        };
        Ok(Extension {
            kind: self.extension_id(),
            data,
        })
    }

    /// Decodes a raw wire [`Extension`] into a typed [`BlockExtension`], ignoring
    /// trailing unread bytes (matching Spring `block.cpp` `fc::raw::unpack`).
    pub fn from_extension(ext: &Extension) -> Result<Self, CodecError> {
        match ext.kind {
            AdditionalBlockSignaturesExtension::EXTENSION_ID => {
                Ok(Self::AdditionalBlockSignatures(
                    AdditionalBlockSignaturesExtension::from_fc_bytes(&ext.data)?,
                ))
            }
            QuorumCertificateExtension::EXTENSION_ID => Ok(Self::QuorumCertificate(Box::new(
                QuorumCertificateExtension::from_fc_bytes(&ext.data)?,
            ))),
            PqQuorumCertificateExtension::EXTENSION_ID => {
                if ext.data.len() > MAX_PQ_QC_BYTES {
                    return Err(CodecError::ByteArrayTooLarge {
                        len: ext.data.len(),
                    });
                }
                Ok(Self::PqQuorumCertificate(Box::new(
                    PqQuorumCertificateExtension::from_fc_bytes(&ext.data)?,
                )))
            }
            _ => Err(CodecError::InvalidExtension {
                reason: "unsupported signed block extension id",
            }),
        }
    }
}

/// Consensus block header (`eosio::chain::block_header`, `block_header.hpp:31-105`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockHeader {
    /// Block production slot.
    pub timestamp: BlockSlot,
    /// Block producer account name.
    pub producer: Name,
    /// Legacy confirmation count (`0` after Savanna instant finality activates).
    pub confirmed: u16,
    /// Previous block ID (`Checksum256::ZERO` for block 1).
    pub previous: Checksum256,
    /// Merkle root of transaction receipts.
    pub transaction_mroot: Checksum256,
    /// Legacy action receipt root, or Savanna finality tree root.
    pub action_mroot: Checksum256,
    /// Active producer schedule version (`PROPER_SVNN_SCHEDULE_VERSION` for Proper Savanna blocks).
    pub schedule_version: u32,
    /// Deprecated pre-WTMSIG producer schedule.
    pub new_producers: Option<LegacyProducerSchedule>,
    /// Strictly ascending typed header extensions.
    pub header_extensions: Vec<Extension>,
}

impl Default for BlockHeader {
    fn default() -> Self {
        Self {
            timestamp: BlockSlot::ZERO,
            producer: Name::EMPTY,
            confirmed: 1,
            previous: Checksum256::ZERO,
            transaction_mroot: Checksum256::ZERO,
            action_mroot: Checksum256::ZERO,
            schedule_version: 0,
            new_producers: None,
            header_extensions: Vec::new(),
        }
    }
}

impl BlockHeader {
    /// Schedule version sentinel indicating a Proper Savanna Block (`1 << 31`, `block_header.hpp:86`).
    pub const PROPER_SVNN_SCHEDULE_VERSION: u32 = 1u32 << 31;

    /// Extracts the big-endian block number embedded in bytes `0..4` of a block ID
    /// (`block_header.cpp:14-17`).
    #[must_use]
    pub const fn num_from_id(id: &Checksum256) -> u32 {
        u32::from_be_bytes([id.0[0], id.0[1], id.0[2], id.0[3]])
    }

    /// Computes this block's number as `num_from_id(previous) + 1`.
    #[must_use]
    pub const fn block_num(&self) -> u32 {
        Self::num_from_id(&self.previous).wrapping_add(1)
    }

    /// Computes `SHA-256(fc::raw::pack(header))` excluding `producer_signature`
    /// (`block_header.cpp:9-12`).
    pub fn digest(&self) -> Result<Checksum256, CodecError> {
        let packed = self.to_fc_bytes()?;
        let hash = Sha256::digest(&packed);
        let mut out = [0u8; 32];
        out.copy_from_slice(&hash);
        Ok(Checksum256(out))
    }

    /// Computes the consensus `block_id_type`: `digest()` with bytes `0..4` overwritten by
    /// `block_num().to_be_bytes()` (`block_header.cpp:19-26`).
    pub fn block_id(&self) -> Result<Checksum256, CodecError> {
        let mut id = self.digest()?;
        id.0[0..4].copy_from_slice(&self.block_num().to_be_bytes());
        Ok(id)
    }

    /// Returns `true` if `schedule_version == PROPER_SVNN_SCHEDULE_VERSION`.
    #[must_use]
    pub const fn is_proper_svnn_block(&self) -> bool {
        self.schedule_version == Self::PROPER_SVNN_SCHEDULE_VERSION
    }

    /// Returns `true` if no `finality_extension` (ID 2) is present.
    #[must_use]
    pub fn is_legacy_block(&self) -> bool {
        !self.contains_header_extension(FinalityExtension::EXTENSION_ID)
    }

    /// Returns `true` if `header_extensions` contains an entry with `extension_id`.
    #[must_use]
    pub fn contains_header_extension(&self, extension_id: u16) -> bool {
        self.header_extensions
            .iter()
            .any(|e| e.kind == extension_id)
    }

    /// Validates ascending order, uniqueness, and decoding of all `header_extensions`
    /// (`block_header.cpp:28-66`).
    pub fn validate_and_extract_header_extensions(
        &self,
    ) -> Result<Vec<HeaderExtension>, CodecError> {
        let mut out = Vec::with_capacity(self.header_extensions.len());
        let mut prev_id: Option<u16> = None;

        for ext in &self.header_extensions {
            if let Some(prev) = prev_id {
                if ext.kind < prev {
                    return Err(CodecError::InvalidExtension {
                        reason: "block header extensions are not in ascending id order",
                    });
                }
                // All 3 upstream header extensions (IDs 0, 1, 2) enforce_unique() == true.
                if ext.kind == prev {
                    return Err(CodecError::InvalidExtension {
                        reason: "duplicate unique block header extension id",
                    });
                }
            }
            out.push(HeaderExtension::from_extension(ext)?);
            prev_id = Some(ext.kind);
        }

        Ok(out)
    }

    /// Extracts and decodes the Savanna [`FinalityExtension`] (ID 2), if present,
    /// ignoring trailing bytes per Spring `fc::raw::unpack`.
    pub fn extract_finality_extension(&self) -> Result<Option<FinalityExtension>, CodecError> {
        for ext in &self.header_extensions {
            if ext.kind > FinalityExtension::EXTENSION_ID {
                break;
            }
            if ext.kind == FinalityExtension::EXTENSION_ID {
                return Ok(Some(FinalityExtension::from_fc_bytes(&ext.data)?));
            }
        }
        Ok(None)
    }
}

impl FcEncode for BlockHeader {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.timestamp.fc_encode(writer)?;
        self.producer.fc_encode(writer)?;
        self.confirmed.fc_encode(writer)?;
        self.previous.fc_encode(writer)?;
        self.transaction_mroot.fc_encode(writer)?;
        self.action_mroot.fc_encode(writer)?;
        self.schedule_version.fc_encode(writer)?;
        self.new_producers.fc_encode(writer)?;
        self.header_extensions.fc_encode(writer)
    }
}

impl FcDecode for BlockHeader {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            timestamp: BlockSlot::fc_decode(reader)?,
            producer: Name::fc_decode(reader)?,
            confirmed: u16::fc_decode(reader)?,
            previous: Checksum256::fc_decode(reader)?,
            transaction_mroot: Checksum256::fc_decode(reader)?,
            action_mroot: Checksum256::fc_decode(reader)?,
            schedule_version: u32::fc_decode(reader)?,
            new_producers: Option::<LegacyProducerSchedule>::fc_decode(reader)?,
            header_extensions: reader.read_vec_bounded(crate::codec::MAX_HEADER_EXTENSIONS)?,
        })
    }
}

/// Signed block header (`eosio::chain::signed_block_header`, `block_header.hpp:108-111`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedBlockHeader {
    /// Consensus block header.
    pub header: BlockHeader,
    /// Block producer signature (excluded from `header.digest()` / `header.block_id()`).
    pub producer_signature: WireSignature,
}

impl SignedBlockHeader {
    /// Delegates to [`BlockHeader::block_num`].
    #[must_use]
    pub const fn block_num(&self) -> u32 {
        self.header.block_num()
    }

    /// Delegates to [`BlockHeader::digest`] (excludes `producer_signature`).
    pub fn digest(&self) -> Result<Checksum256, CodecError> {
        self.header.digest()
    }

    /// Delegates to [`BlockHeader::block_id`] (excludes `producer_signature`).
    pub fn block_id(&self) -> Result<Checksum256, CodecError> {
        self.header.block_id()
    }
}

impl FcEncode for SignedBlockHeader {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.header.fc_encode(writer)?;
        self.producer_signature.fc_encode(writer)
    }
}

impl FcDecode for SignedBlockHeader {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            header: BlockHeader::fc_decode(reader)?,
            producer_signature: WireSignature::fc_decode(reader)?,
        })
    }
}

mod serde_bytes_33 {
    use serde::{Deserialize, Deserializer, Serializer, de};

    pub fn serialize<S: Serializer>(bytes: &[u8; 33], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(bytes)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 33], D::Error> {
        let v = Vec::<u8>::deserialize(d)?;
        if v.len() != 33 {
            return Err(de::Error::invalid_length(v.len(), &"33 bytes"));
        }
        let mut out = [0u8; 33];
        out.copy_from_slice(&v);
        Ok(out)
    }
}

mod serde_bytes_65 {
    use serde::{Deserialize, Deserializer, Serializer, de};

    pub fn serialize<S: Serializer>(bytes: &[u8; 65], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(bytes)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 65], D::Error> {
        let v = Vec::<u8>::deserialize(d)?;
        if v.len() != 65 {
            return Err(de::Error::invalid_length(v.len(), &"65 bytes"));
        }
        let mut out = [0u8; 65];
        out.copy_from_slice(&v);
        Ok(out)
    }
}

mod serde_bytes_96 {
    use serde::{Deserialize, Deserializer, Serializer, de};

    pub fn serialize<S: Serializer>(bytes: &[u8; 96], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(bytes)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 96], D::Error> {
        let v = Vec::<u8>::deserialize(d)?;
        if v.len() != 96 {
            return Err(de::Error::invalid_length(v.len(), &"96 bytes"));
        }
        let mut out = [0u8; 96];
        out.copy_from_slice(&v);
        Ok(out)
    }
}

macro_rules! define_serde_boxed_bytes {
    ($mod_name:ident, $len:expr, $expected:literal) => {
        mod $mod_name {
            use serde::{Deserialize, Deserializer, Serializer, de};

            pub fn serialize<S: Serializer>(bytes: &[u8; $len], s: S) -> Result<S::Ok, S::Error> {
                s.serialize_bytes(bytes)
            }

            pub fn deserialize<'de, D: Deserializer<'de>>(
                d: D,
            ) -> Result<Box<[u8; $len]>, D::Error> {
                let v = Vec::<u8>::deserialize(d)?;
                if v.len() != $len {
                    return Err(de::Error::invalid_length(v.len(), &$expected));
                }
                let mut out = Box::new([0u8; $len]);
                out.copy_from_slice(&v);
                Ok(out)
            }
        }
    };
}

define_serde_boxed_bytes!(serde_boxed_bytes_56, 56, "56 bytes");
define_serde_boxed_bytes!(serde_boxed_bytes_666, 666, "666 bytes");
define_serde_boxed_bytes!(serde_boxed_bytes_897, 897, "897 bytes");
define_serde_boxed_bytes!(serde_boxed_bytes_1280, 1280, "1280 bytes");
define_serde_boxed_bytes!(serde_boxed_bytes_1793, 1793, "1793 bytes");
define_serde_boxed_bytes!(serde_boxed_bytes_1952, 1952, "1952 bytes");
define_serde_boxed_bytes!(serde_boxed_bytes_2592, 2592, "2592 bytes");
define_serde_boxed_bytes!(serde_boxed_bytes_3309, 3309, "3309 bytes");
define_serde_boxed_bytes!(serde_boxed_bytes_4627, 4627, "4627 bytes");

#[cfg(test)]
mod tests {
    use core::str::FromStr;

    use super::*;

    #[test]
    fn ordered_diff_matches_spring_doc_example_and_edge_cases() {
        // Exact example from Spring `libraries/libfc/include/fc/container/ordered_diff.hpp:18-22`.
        let source = vec!['a', 'b', 'f', 'c', 'd'];
        let target = vec!['b', 'f', 'c', 'd', 'e', 'h'];
        let diff = OrderedDiff::diff(&source, &target).expect("diff");
        assert_eq!(diff.remove_indexes, vec![0]);
        assert_eq!(diff.insert_indexes, vec![(4, 'e'), (5, 'h')]);
        assert_eq!(diff.apply(&source).expect("apply"), target);

        // Replacement in the middle and at the end.
        let s2 = vec![1u32, 2, 3, 4];
        let t2 = vec![1u32, 9, 3, 8];
        let d2 = OrderedDiff::diff(&s2, &t2).expect("diff2");
        assert_eq!(d2.apply(&s2).expect("apply2"), t2);

        // Empty -> populated -> empty.
        let d3 = OrderedDiff::diff(&[], &t2).expect("diff3");
        assert_eq!(d3.apply(&[]).expect("apply3"), t2);
        let d4 = OrderedDiff::diff(&t2, &[]).expect("diff4");
        assert_eq!(d4.apply(&t2).expect("apply4"), Vec::<u32>::new());

        // Reject non-monotonic remove_indexes & out-of-range insert_indexes.
        let bad_rem = OrderedDiff::<u32> {
            remove_indexes: vec![2, 2],
            insert_indexes: vec![],
        };
        assert!(bad_rem.apply(&s2).is_err());

        let bad_ins = OrderedDiff::<u32> {
            remove_indexes: vec![],
            insert_indexes: vec![(5, 99)],
        };
        assert!(bad_ins.apply(&s2).is_err());
    }

    #[test]
    fn block_id_overwrites_first_four_bytes_with_be_block_num() {
        // Previous block ID encodes block 480_385_479 (0x1ca2_1ec7) in bytes 0..4 BE.
        let mut prev_bytes = [0xab_u8; 32];
        prev_bytes[0..4].copy_from_slice(&480_385_479u32.to_be_bytes());
        let header = BlockHeader {
            timestamp: BlockSlot(777_000_000),
            producer: Name::from_str("eosriobrazil").expect("valid name"),
            confirmed: 0,
            previous: Checksum256(prev_bytes),
            transaction_mroot: Checksum256([0x11; 32]),
            action_mroot: Checksum256([0x22; 32]),
            schedule_version: BlockHeader::PROPER_SVNN_SCHEDULE_VERSION,
            new_producers: None,
            header_extensions: vec![],
        };

        assert_eq!(header.block_num(), 480_385_480);
        assert!(header.is_proper_svnn_block());

        let digest = header.digest().expect("digest");
        let block_id = header.block_id().expect("block_id");
        assert_eq!(BlockHeader::num_from_id(&block_id), 480_385_480);
        assert_eq!(&block_id.0[0..4], &480_385_480u32.to_be_bytes());
        assert_eq!(&block_id.0[4..32], &digest.0[4..32]);

        // SignedBlockHeader::block_id() MUST exclude producer_signature!
        let signed = SignedBlockHeader {
            header: header.clone(),
            producer_signature: WireSignature::K1([0x1f; 65]),
        };
        assert_eq!(signed.block_id().expect("signed id"), block_id);
        let wire = signed.to_fc_bytes().expect("encode signed header");
        let decoded =
            SignedBlockHeader::from_fc_bytes_exact(&wire, "SignedBlockHeader").expect("decode");
        assert_eq!(decoded, signed);
    }

    #[test]
    fn savanna_finality_extension_and_qc_wire_round_trip() {
        // Mirrors Spring `unittests/block_header_tests.cpp:68-104`
        // (`finality_extension_with_values_test`).
        // Valid on-curve BLS12-381 G1 point (x = 0, y = 2: 2^2 == 0^3 + 4).
        let mut valid_g1 = [0u8; 96];
        valid_g1[48] = 2;
        let base_fin = FinalizerPolicy::default();
        let target_fin = FinalizerPolicy {
            generation: 1,
            threshold: 100,
            finalizers: vec![FinalizerAuthority {
                description: "test description".to_owned(),
                weight: 50,
                public_key: WireBlsPublicKey(valid_g1),
            }],
        };
        let fin_diff = base_fin.create_diff(&target_fin).expect("fin diff");
        assert_eq!(base_fin.apply_diff(&fin_diff).expect("apply"), target_fin);

        let prop_diff = ProposerPolicyDiff {
            version: 1,
            proposal_time: BlockSlot(200),
            producer_auth_diff: OrderedDiff::default(),
        };
        let finality_ext = FinalityExtension {
            qc_claim: QcClaim {
                block_num: 10,
                is_strong_qc: true,
            },
            new_finalizer_policy_diff: Some(fin_diff),
            new_proposer_policy_diff: Some(prop_diff),
        };

        // Verify BLS pubkey in FinalizerAuthority wire bytes carries Spring's `varuint32(96)` prefix.
        let fin_bytes = finality_ext.to_fc_bytes().expect("encode finality_ext");
        // qc_claim: u32(10) [4B] + bool(true) [1B] = 5B
        // opt Some(fin_diff): bool(true) [1B] + gen(1) [4B] + thresh(100) [8B]
        // remove_indexes: varuint32(0) [1B]
        // insert_indexes: varuint32(1) [1B] + idx(0u16) [2B] + desc(16 + "test description") [17B] + weight(50) [8B] + bls_pk(varuint32(96) [1B] + 96B)
        assert_eq!(&fin_bytes[0..5], &[10, 0, 0, 0, 1]);
        let bls_len_offset = 5 + 1 + 4 + 8 + 1 + 1 + 2 + (1 + 16) + 8;
        assert_eq!(fin_bytes[bls_len_offset], 96);
        assert_eq!(
            &fin_bytes[bls_len_offset + 1..bls_len_offset + 97],
            &valid_g1
        );

        let raw_ext = HeaderExtension::Finality(finality_ext.clone())
            .to_extension()
            .expect("to_extension");
        assert_eq!(raw_ext.kind, FinalityExtension::EXTENSION_ID);

        let header = BlockHeader {
            schedule_version: BlockHeader::PROPER_SVNN_SCHEDULE_VERSION,
            confirmed: 0,
            header_extensions: vec![raw_ext.clone()],
            ..BlockHeader::default()
        };
        assert!(!header.is_legacy_block());
        let extracted = header
            .validate_and_extract_header_extensions()
            .expect("validate");
        assert_eq!(
            extracted,
            vec![HeaderExtension::Finality(finality_ext.clone())]
        );
        assert_eq!(
            header.extract_finality_extension().expect("extract"),
            Some(finality_ext)
        );

        // Duplicate finality_extension MUST be rejected (`finality_extension_uniqueness_test`).
        let dup_header = BlockHeader {
            header_extensions: vec![raw_ext.clone(), raw_ext],
            ..BlockHeader::default()
        };
        assert!(dup_header.validate_and_extract_header_extensions().is_err());

        // QuorumCertificateExtension wire check (including varuint32(192) = [0xc0, 0x01] BLS sig prefix).
        let mut strong = DynamicBitset::new(21);
        for i in 0..15 {
            strong.set(i, true);
        }
        // Valid on-curve BLS12-381 G2 identity (all zeros accepted at wire unpack).
        let valid_g2 = [0u8; 192];
        let qc = Qc {
            block_num: 10,
            active_policy_sig: QcSig {
                strong_votes: Some(strong),
                weak_votes: None,
                sig: WireBlsSignature(valid_g2),
            },
            pending_policy_sig: None,
        };
        assert!(qc.is_strong());
        assert_eq!(
            qc.to_qc_claim(),
            QcClaim {
                block_num: 10,
                is_strong_qc: true
            }
        );
        let qc_ext = BlockExtension::QuorumCertificate(Box::new(QuorumCertificateExtension { qc }))
            .to_extension()
            .expect("encode qc ext");
        assert_eq!(qc_ext.kind, QuorumCertificateExtension::EXTENSION_ID);
        // Confirm varuint32(192) = [0xc0, 0x01] appears immediately before the 192 sig bytes:
        // block_num(4) + strong_some(1) + bitset(1 + 3) + weak_none(1) = 10
        assert_eq!(&qc_ext.data[10..12], &[0xc0, 0x01]);
        assert_eq!(&qc_ext.data[12..204], &valid_g2);
        let decoded_qc_ext = BlockExtension::from_extension(&qc_ext).expect("decode qc ext");
        assert_eq!(decoded_qc_ext.extension_id(), 3);
    }

    #[test]
    fn wire_bls_validates_canonical_and_curve_without_subgroup() {
        // Standard BLS12-381 G1 generator (LE affine) must pass wire decode.
        let g1_x_be: [u8; 48] = [
            0x17, 0xf1, 0xd3, 0xa7, 0x31, 0x97, 0xd7, 0x94, 0x26, 0x95, 0x63, 0x8c, 0x4f, 0xa9,
            0xac, 0x0f, 0xc3, 0x68, 0x8c, 0x4f, 0x97, 0x74, 0xb9, 0x05, 0xa1, 0x4e, 0x3a, 0x3f,
            0x17, 0x1b, 0xac, 0x58, 0x6c, 0x55, 0xe8, 0x3f, 0xf9, 0x7a, 0x1a, 0xef, 0xfb, 0x3a,
            0xf0, 0x0a, 0xdb, 0x22, 0xc6, 0xbb,
        ];
        let g1_y_be: [u8; 48] = [
            0x08, 0xb3, 0xf4, 0x81, 0xe3, 0xaa, 0xa0, 0xf1, 0xa0, 0x9e, 0x30, 0xed, 0x74, 0x1d,
            0x8a, 0xe4, 0xfc, 0xf5, 0xe0, 0x95, 0xd5, 0xd0, 0x0a, 0xf6, 0x00, 0xdb, 0x18, 0xcb,
            0x2c, 0x04, 0xb3, 0xed, 0xd0, 0x3c, 0xc7, 0x44, 0xa2, 0x88, 0x8a, 0xe4, 0x0c, 0xaa,
            0x23, 0x29, 0x46, 0xc5, 0xe7, 0xe1,
        ];
        let mut g1_le = [0u8; 96];
        for i in 0..48 {
            g1_le[i] = g1_x_be[47 - i];
            g1_le[48 + i] = g1_y_be[47 - i];
        }
        assert!(WireBlsPublicKey(g1_le).validate_wire_encoding().is_ok());

        // Infinity and on-curve non-subgroup (0, 2) must pass wire decode.
        assert!(WireBlsPublicKey([0u8; 96]).validate_wire_encoding().is_ok());
        let mut torsion = [0u8; 96];
        torsion[48] = 2;
        assert!(WireBlsPublicKey(torsion).validate_wire_encoding().is_ok());

        // Off-curve (0, 3) and non-canonical must fail wire decode.
        let mut off_curve = [0u8; 96];
        off_curve[48] = 3;
        assert!(
            WireBlsPublicKey(off_curve)
                .validate_wire_encoding()
                .is_err()
        );
        assert!(
            WireBlsPublicKey([0x42; 96])
                .validate_wire_encoding()
                .is_err()
        );

        // Standard BLS12-381 G2 generator (LE affine) must pass wire decode.
        let g2_be: [[u8; 48]; 4] = [
            [
                0x02, 0x4a, 0xa2, 0xb2, 0xf0, 0x8f, 0x0a, 0x91, 0x26, 0x08, 0x05, 0x27, 0x2d, 0xc5,
                0x10, 0x51, 0xc6, 0xe4, 0x7a, 0xd4, 0xfa, 0x40, 0x3b, 0x02, 0xb4, 0x51, 0x0b, 0x64,
                0x7a, 0xe3, 0xd1, 0x77, 0x0b, 0xac, 0x03, 0x26, 0xa8, 0x05, 0xbb, 0xef, 0xd4, 0x80,
                0x56, 0xc8, 0xc1, 0x21, 0xbd, 0xb8,
            ],
            [
                0x13, 0xe0, 0x2b, 0x60, 0x52, 0x71, 0x9f, 0x60, 0x7d, 0xac, 0xd3, 0xa0, 0x88, 0x27,
                0x4f, 0x65, 0x59, 0x6b, 0xd0, 0xd0, 0x99, 0x20, 0xb6, 0x1a, 0xb5, 0xda, 0x61, 0xbb,
                0xdc, 0x7f, 0x50, 0x49, 0x33, 0x4c, 0xf1, 0x12, 0x13, 0x94, 0x5d, 0x57, 0xe5, 0xac,
                0x7d, 0x05, 0x5d, 0x04, 0x2b, 0x7e,
            ],
            [
                0x0c, 0xe5, 0xd5, 0x27, 0x72, 0x7d, 0x6e, 0x11, 0x8c, 0xc9, 0xcd, 0xc6, 0xda, 0x2e,
                0x35, 0x1a, 0xad, 0xfd, 0x9b, 0xaa, 0x8c, 0xbd, 0xd3, 0xa7, 0x6d, 0x42, 0x9a, 0x69,
                0x51, 0x60, 0xd1, 0x2c, 0x92, 0x3a, 0xc9, 0xcc, 0x3b, 0xac, 0xa2, 0x89, 0xe1, 0x93,
                0x54, 0x86, 0x08, 0xb8, 0x28, 0x01,
            ],
            [
                0x06, 0x06, 0xc4, 0xa0, 0x2e, 0xa7, 0x34, 0xcc, 0x32, 0xac, 0xd2, 0xb0, 0x2b, 0xc2,
                0x8b, 0x99, 0xcb, 0x3e, 0x28, 0x7e, 0x85, 0xa7, 0x63, 0xaf, 0x26, 0x74, 0x92, 0xab,
                0x57, 0x2e, 0x99, 0xab, 0x3f, 0x37, 0x0d, 0x27, 0x5c, 0xec, 0x1d, 0xa1, 0xaa, 0xa9,
                0x07, 0x5f, 0xf0, 0x5f, 0x79, 0xbe,
            ],
        ];
        let mut g2_le = [0u8; 192];
        for (chunk_idx, be) in g2_be.iter().enumerate() {
            for i in 0..48 {
                g2_le[chunk_idx * 48 + i] = be[47 - i];
            }
        }
        assert!(WireBlsSignature(g2_le).validate_wire_encoding().is_ok());
        let mut bad_g2 = g2_le;
        bad_g2[0] ^= 1;
        assert!(WireBlsSignature(bad_g2).validate_wire_encoding().is_err());
    }

    #[test]
    fn em_and_ed_wire_keys_and_signatures_round_trip() {
        let em_pk = WirePublicKey::Em([0x02; 33]);
        let em_bytes = em_pk.to_fc_bytes().expect("encode em pk");
        assert_eq!(em_bytes.len(), em_pk.fc_encoded_len());
        assert_eq!(em_bytes[0], 3);
        assert_eq!(em_pk.key_type_tag(), 3);
        assert_eq!(em_pk.key_type_name(), "EM");
        assert_eq!(
            WirePublicKey::from_fc_bytes_exact(&em_bytes, "em_pk").expect("decode"),
            em_pk
        );

        let ed_pk = WirePublicKey::Ed([0x77; 32]);
        let ed_bytes = ed_pk.to_fc_bytes().expect("encode ed pk");
        assert_eq!(ed_bytes.len(), ed_pk.fc_encoded_len());
        assert_eq!(ed_bytes[0], 4);
        assert_eq!(ed_pk.key_type_tag(), 4);
        assert_eq!(ed_pk.key_type_name(), "ED");
        assert_eq!(
            WirePublicKey::from_fc_bytes_exact(&ed_bytes, "ed_pk").expect("decode"),
            ed_pk
        );

        let em_sig = WireSignature::Em([0x1b; 65]);
        let em_sig_bytes = em_sig.to_fc_bytes().expect("encode em sig");
        assert_eq!(em_sig_bytes.len(), em_sig.fc_encoded_len());
        assert_eq!(em_sig_bytes[0], 3);
        assert_eq!(em_sig.key_type_tag(), 3);
        assert_eq!(em_sig.key_type_name(), "EM");
        assert_eq!(
            WireSignature::from_fc_bytes_exact(&em_sig_bytes, "em_sig").expect("decode"),
            em_sig
        );

        let ed_sig = WireSignature::Ed([0x99; 96]);
        let ed_sig_bytes = ed_sig.to_fc_bytes().expect("encode ed sig");
        assert_eq!(ed_sig_bytes.len(), ed_sig.fc_encoded_len());
        assert_eq!(ed_sig_bytes[0], 4);
        assert_eq!(ed_sig.key_type_tag(), 4);
        assert_eq!(ed_sig.key_type_name(), "ED");
        assert_eq!(
            WireSignature::from_fc_bytes_exact(&ed_sig_bytes, "ed_sig").expect("decode"),
            ed_sig
        );
    }

    #[test]
    fn webauthn_non_utf8_rpid_round_trips_and_empty_rejected() {
        let non_utf8_wa = WirePublicKey::WebAuthn(WireWebAuthnPublicKey {
            key_data: [0x02; 33],
            user_verification_type: 1,
            rpid: vec![0xff, 0xfe, b'x', 0x80],
        });
        let encoded = non_utf8_wa.to_fc_bytes().expect("encode non-utf8 wa");
        assert_eq!(encoded.len(), non_utf8_wa.fc_encoded_len());
        let decoded = WirePublicKey::from_fc_bytes_exact(&encoded, "wa").expect("decode");
        assert_eq!(decoded, non_utf8_wa);

        let empty_wa = WirePublicKey::WebAuthn(WireWebAuthnPublicKey {
            key_data: [0x02; 33],
            user_verification_type: 0,
            rpid: Vec::new(),
        });
        let empty_encoded = empty_wa.to_fc_bytes().expect("encode empty rpid");
        assert!(WirePublicKey::from_fc_bytes_exact(&empty_encoded, "empty_wa").is_err());
    }

    #[test]
    fn pq_wire_keys_signatures_finalizer_keys_and_dedup_qc_round_trip() {
        // ML-DSA-87 (tag 5) and LMS (tag 6) wire keys strictly preserve existing 0..=4 tags.
        let mldsa_pk = WirePublicKey::MlDsa(Box::new([0x5a; WIRE_MLDSA87_PUBLIC_KEY_LEN]));
        let mldsa_pk_bytes = mldsa_pk.to_fc_bytes().expect("encode mldsa pk");
        assert_eq!(mldsa_pk_bytes[0], 5);
        assert_eq!(mldsa_pk_bytes.len(), mldsa_pk.fc_encoded_len());
        assert_eq!(mldsa_pk.key_type_tag(), 5);
        assert_eq!(mldsa_pk.key_type_name(), "MLDSA");
        assert_eq!(
            WirePublicKey::from_fc_bytes_exact(&mldsa_pk_bytes, "mldsa_pk").expect("decode"),
            mldsa_pk
        );

        let lms_pk = WirePublicKey::Lms(Box::new([0x6b; WIRE_LMS_PUBLIC_KEY_LEN]));
        let lms_pk_bytes = lms_pk.to_fc_bytes().expect("encode lms pk");
        assert_eq!(lms_pk_bytes[0], 6);
        assert_eq!(lms_pk_bytes.len(), lms_pk.fc_encoded_len());
        assert_eq!(lms_pk.key_type_tag(), 6);
        assert_eq!(lms_pk.key_type_name(), "LMS");
        assert_eq!(
            WirePublicKey::from_fc_bytes_exact(&lms_pk_bytes, "lms_pk").expect("decode"),
            lms_pk
        );

        // ML-DSA-87 (tag 5) and LMS (tag 6) wire signatures + streaming SHA-256 parity.
        let mldsa_sig = WireSignature::MlDsa {
            key_hint: [0x11; 32],
            sig: Box::new([0x22; WIRE_MLDSA87_SIGNATURE_LEN]),
        };
        let mldsa_sig_bytes = mldsa_sig.to_fc_bytes().expect("encode mldsa sig");
        assert_eq!(mldsa_sig_bytes[0], 5);
        assert_eq!(mldsa_sig_bytes.len(), mldsa_sig.fc_encoded_len());
        let mut h = FcSha256Writer::new();
        mldsa_sig.write_to_sha256(&mut h).expect("hash mldsa sig");
        assert_eq!(
            h.finalize().as_bytes(),
            Sha256::digest(&mldsa_sig_bytes).as_slice()
        );
        assert_eq!(
            WireSignature::from_fc_bytes_exact(&mldsa_sig_bytes, "mldsa_sig").expect("decode"),
            mldsa_sig
        );

        let lms_sig = WireSignature::Lms {
            key_hint: [0x33; 32],
            sig: vec![0x44; 1932],
        };
        let lms_sig_bytes = lms_sig.to_fc_bytes().expect("encode lms sig");
        assert_eq!(lms_sig_bytes[0], 6);
        assert_eq!(lms_sig_bytes.len(), lms_sig.fc_encoded_len());
        let mut h2 = FcSha256Writer::new();
        lms_sig.write_to_sha256(&mut h2).expect("hash lms sig");
        assert_eq!(
            h2.finalize().as_bytes(),
            Sha256::digest(&lms_sig_bytes).as_slice()
        );
        assert_eq!(
            WireSignature::from_fc_bytes_exact(&lms_sig_bytes, "lms_sig").expect("decode"),
            lms_sig
        );

        // Empty and oversized LMS signatures must be rejected.
        let empty_lms_sig = WireSignature::Lms {
            key_hint: [0; 32],
            sig: Vec::new(),
        };
        assert!(empty_lms_sig.to_fc_bytes().is_err());
        let huge_lms_sig = WireSignature::Lms {
            key_hint: [0; 32],
            sig: vec![0xab; MAX_WIRE_LMS_SIGNATURE_LEN + 1],
        };
        assert!(huge_lms_sig.to_fc_bytes().is_err());

        // WireFinalizerPublicKey variants (0=Bls, 1=MlDsa87, 2=LmsHss).
        let fin_keys = [
            WireFinalizerPublicKey::Bls([0x00; 96]),
            WireFinalizerPublicKey::MlDsa87(Box::new([0x77; WIRE_MLDSA87_PUBLIC_KEY_LEN])),
            WireFinalizerPublicKey::LmsHss(vec![0x88; 60]),
        ];
        for (expected_tag, fk) in fin_keys.iter().enumerate() {
            assert_eq!(fk.key_type_tag(), expected_tag as u32);
            let encoded = fk.to_fc_bytes().expect("encode fin key");
            assert_eq!(encoded[0], expected_tag as u8);
            assert_eq!(
                WireFinalizerPublicKey::from_fc_bytes_exact(&encoded, "fin_key").expect("decode"),
                *fk
            );
        }

        // Dual-policy PqQc with shared voter signature deduplication (ID 4).
        let mut active_bits = DynamicBitset::new(21);
        let mut pending_bits = DynamicBitset::new(21);
        for i in 0..3 {
            active_bits.set(i, true);
        }
        for i in 1..4 {
            pending_bits.set(i, true);
        }
        // Voters 1 & 2 overlap across both policies -> 4 unique signatures instead of 6!
        let entries: Vec<PqQcSignatureEntry> = (0u8..4)
            .map(|i| PqQcSignatureEntry {
                key_hint: [i + 1; 32],
                signature: PqQcVoteSignature::MlDsa87(Box::new(
                    [i + 0x10; WIRE_MLDSA87_SIGNATURE_LEN],
                )),
            })
            .collect();
        let pq_qc = PqQc {
            block_num: 42,
            active_policy_sig: PqQcPolicySig {
                strong_votes: Some(active_bits),
                weak_votes: None,
                bls_aggregate_sig: None,
                signature_indices: vec![0, 1, 2],
            },
            pending_policy_sig: Some(PqQcPolicySig {
                strong_votes: Some(pending_bits),
                weak_votes: None,
                bls_aggregate_sig: None,
                signature_indices: vec![1, 2, 3],
            }),
            signatures: entries,
        };
        assert!(pq_qc.is_strong());
        assert_eq!(pq_qc.unique_signature_count(), 4);
        assert_eq!(
            pq_qc.to_qc_claim(),
            QcClaim {
                block_num: 42,
                is_strong_qc: true
            }
        );

        let ext = BlockExtension::PqQuorumCertificate(Box::new(PqQuorumCertificateExtension {
            qc: pq_qc.clone(),
        }))
        .to_extension()
        .expect("encode pq qc ext");
        assert_eq!(ext.kind, PqQuorumCertificateExtension::EXTENSION_ID);
        assert_eq!(ext.kind, 4);
        let decoded = BlockExtension::from_extension(&ext).expect("decode pq qc ext");
        assert_eq!(decoded.extension_id(), 4);
        assert_eq!(
            decoded,
            BlockExtension::PqQuorumCertificate(Box::new(PqQuorumCertificateExtension {
                qc: pq_qc.clone(),
            }))
        );

        // Adversarial: duplicate key_hint, out-of-bounds index, unreferenced entry must fail.
        let mut bad_dup = pq_qc.clone();
        bad_dup.signatures[1].key_hint = bad_dup.signatures[0].key_hint;
        assert!(bad_dup.validate_structure().is_err());

        let mut bad_oob = pq_qc.clone();
        bad_oob.active_policy_sig.signature_indices.push(99);
        assert!(bad_oob.validate_structure().is_err());

        let mut bad_unref = pq_qc;
        bad_unref.signatures.push(PqQcSignatureEntry {
            key_hint: [0xee; 32],
            signature: PqQcVoteSignature::LmsHss(vec![0xaa; 64]),
        });
        assert!(bad_unref.validate_structure().is_err());
    }
}
