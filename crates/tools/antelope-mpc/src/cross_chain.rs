//! Cross-chain address derivation and real transaction builders/verifiers for foreign chains:
//! - **Ethereum / EVM (Domain 0, secp256k1):** EIP-55 checksum addresses (`Keccak-256`) and
//!   EIP-1559 (Type-2) RLP-encoded unsigned/signed transactions with local `ecrecover` verification.
//! - **Solana (Domain 1, FROST Ed25519):** Base58 public-key encoding and native
//!   `SystemProgram::Transfer` wire transactions verified strictly with `ed25519-dalek`.
//! - **Bitcoin Taproot (Domain 3, BIP-340 FROST secp256k1):** Pure-Rust BIP-350 Bech32m encoding
//!   (`bc1p...` mainnet, `tb1p...` testnet/signet, `bcrt1p...` regtest) and SegWit v1 `scriptPubKey`.

use k256::elliptic_curve::sec1::ToSec1Point;
use sha3::{Digest, Keccak256};

use crate::curve::{MpcCurve, Secp256k1};
use crate::ecdsa_threshold::EcdsaSignature;
use crate::error::{MpcError, MpcResult};
use crate::frost_ed25519::FrostEd25519Signature;

// ===============================================================================================
// Ethereum / EVM (EIP-55 & EIP-1559 Type-2)
// ===============================================================================================

/// Derives the 20-byte Ethereum address `Keccak256(uncompressed_pubkey[1..65])[12..32]` from a
/// 33-byte compressed SEC1 secp256k1 public key.
pub fn secp256k1_to_eth_address(pubkey_sec1: &[u8; 33]) -> MpcResult<[u8; 20]> {
    let pt = Secp256k1::point_from_bytes(pubkey_sec1)?;
    let aff = k256::AffinePoint::from(pt);
    let uncompressed = aff.to_sec1_point(false);
    let bytes = uncompressed.as_bytes();
    if bytes.len() != 65 || bytes[0] != 0x04 {
        return Err(MpcError::Encoding(
            "expected 65-byte uncompressed secp256k1 point".into(),
        ));
    }
    let hash: [u8; 32] = Keccak256::digest(&bytes[1..65]).into();
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&hash[12..32]);
    Ok(addr)
}

/// Formats a 20-byte Ethereum address using EIP-55 mixed-case checksum encoding (`0x...`).
#[must_use]
pub fn eth_address_eip55(addr: &[u8; 20]) -> String {
    let lower = hex::encode(addr);
    let hash = Keccak256::digest(lower.as_bytes());
    let mut out = String::with_capacity(42);
    out.push_str("0x");
    for (i, ch) in lower.chars().enumerate() {
        let nibble = if i % 2 == 0 {
            hash[i / 2] >> 4
        } else {
            hash[i / 2] & 0x0f
        };
        if ch.is_ascii_alphabetic() && nibble >= 8 {
            out.push(ch.to_ascii_uppercase());
        } else {
            out.push(ch);
        }
    }
    out
}

/// Parses a `0x`-prefixed (or bare) 40-hex-character Ethereum address.
pub fn parse_eth_address(s: &str) -> MpcResult<[u8; 20]> {
    let clean = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    let bytes = hex::decode(clean)
        .map_err(|e| MpcError::Encoding(format!("invalid Ethereum address hex: {e}")))?;
    bytes
        .try_into()
        .map_err(|_| MpcError::Encoding("Ethereum address must be 20 bytes".into()))
}

/// Minimal EIP-1559 (Type-2) Ethereum transaction for real Sepolia/mainnet cross-chain signing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Eip1559Tx {
    /// EVM chain ID (e.g., `11155111` for Ethereum Sepolia, `1` for mainnet).
    pub chain_id: u64,
    /// Sender nonce.
    pub nonce: u64,
    /// Priority fee per gas in wei.
    pub max_priority_fee_per_gas: u128,
    /// Max fee per gas in wei.
    pub max_fee_per_gas: u128,
    /// Gas limit (e.g., `21_000` for plain ETH transfer).
    pub gas_limit: u64,
    /// Recipient address (`None` for contract deployment).
    pub to: Option<[u8; 20]>,
    /// Transfer value in wei.
    pub value: u128,
    /// Optional calldata.
    pub data: Vec<u8>,
}

impl Eip1559Tx {
    /// Computes the exact EIP-1559 signing digest:
    /// `Keccak256(0x02 || rlp([chain_id, nonce, max_priority_fee_per_gas, max_fee_per_gas, gas_limit, to, value, data, []]))`.
    #[must_use]
    pub fn signing_hash(&self) -> [u8; 32] {
        let mut payload = Vec::new();
        payload.push(0x02);
        let mut fields = self.unsigned_rlp_fields();
        fields.push(rlp_encode_list(&[])); // empty access_list
        payload.extend_from_slice(&rlp_encode_list(&fields));
        Keccak256::digest(&payload).into()
    }

    /// Encodes the signed EIP-1559 raw transaction (`0x02 || rlp([...unsigned, [], y_parity, r, s])`)
    /// ready for `eth_sendRawTransaction`, returning `(raw_tx_bytes, tx_hash)`.
    pub fn encode_signed(&self, sig: &EcdsaSignature) -> MpcResult<(Vec<u8>, [u8; 32])> {
        if sig.recovery_id > 1 {
            return Err(MpcError::Encoding(format!(
                "EIP-1559 y_parity must be 0 or 1, got {}",
                sig.recovery_id
            )));
        }
        let mut fields = self.unsigned_rlp_fields();
        fields.push(rlp_encode_list(&[])); // empty access_list
        fields.push(rlp_encode_u64(u64::from(sig.recovery_id)));
        fields.push(rlp_encode_be_uint(&sig.r));
        fields.push(rlp_encode_be_uint(&sig.s));

        let mut raw = Vec::new();
        raw.push(0x02);
        raw.extend_from_slice(&rlp_encode_list(&fields));
        let tx_hash: [u8; 32] = Keccak256::digest(&raw).into();
        Ok((raw, tx_hash))
    }

    /// Verifies that `sig` over `self.signing_hash()` recovers `expected_sender` via `k256`
    /// (`ecrecover` equivalence).
    pub fn verify_signed_sender(
        &self,
        sig: &EcdsaSignature,
        expected_sender: &[u8; 20],
    ) -> MpcResult<()> {
        let digest = self.signing_hash();
        let (ksig, recid) = sig.to_k256()?;
        let vk = k256::ecdsa::VerifyingKey::recover_from_prehash(&digest, &ksig, recid)
            .map_err(|e| MpcError::Verification(format!("EIP-1559 ecrecover failed: {e}")))?;
        let sec1: [u8; 33] = vk
            .to_sec1_point(true)
            .as_bytes()
            .try_into()
            .map_err(|_| MpcError::Verification("recovered sec1 length mismatch".into()))?;
        let recovered = secp256k1_to_eth_address(&sec1)?;
        if &recovered != expected_sender {
            return Err(MpcError::Verification(format!(
                "EIP-1559 recovered sender {} != expected {}",
                eth_address_eip55(&recovered),
                eth_address_eip55(expected_sender)
            )));
        }
        Ok(())
    }

    fn unsigned_rlp_fields(&self) -> Vec<Vec<u8>> {
        vec![
            rlp_encode_u64(self.chain_id),
            rlp_encode_u64(self.nonce),
            rlp_encode_u128(self.max_priority_fee_per_gas),
            rlp_encode_u128(self.max_fee_per_gas),
            rlp_encode_u64(self.gas_limit),
            match &self.to {
                Some(addr) => rlp_encode_bytes(addr),
                None => rlp_encode_bytes(&[]),
            },
            rlp_encode_u128(self.value),
            rlp_encode_bytes(&self.data),
        ]
    }
}

fn rlp_encode_bytes(data: &[u8]) -> Vec<u8> {
    if data.len() == 1 && data[0] < 0x80 {
        return vec![data[0]];
    }
    let mut out = Vec::new();
    if data.len() <= 55 {
        out.push(0x80 + data.len() as u8);
    } else {
        let raw_len = data.len().to_be_bytes();
        let len_be = trim_leading_zeros(&raw_len);
        out.push(0xb7 + len_be.len() as u8);
        out.extend_from_slice(len_be);
    }
    out.extend_from_slice(data);
    out
}

fn rlp_encode_list(items: &[Vec<u8>]) -> Vec<u8> {
    let payload_len: usize = items.iter().map(Vec::len).sum();
    let mut out = Vec::with_capacity(payload_len + 9);
    if payload_len <= 55 {
        out.push(0xc0 + payload_len as u8);
    } else {
        let raw_len = payload_len.to_be_bytes();
        let len_be = trim_leading_zeros(&raw_len);
        out.push(0xf7 + len_be.len() as u8);
        out.extend_from_slice(len_be);
    }
    for item in items {
        out.extend_from_slice(item);
    }
    out
}

fn rlp_encode_be_uint(be: &[u8]) -> Vec<u8> {
    rlp_encode_bytes(trim_leading_zeros(be))
}

fn rlp_encode_u64(v: u64) -> Vec<u8> {
    if v == 0 {
        rlp_encode_bytes(&[])
    } else {
        rlp_encode_be_uint(&v.to_be_bytes())
    }
}

fn rlp_encode_u128(v: u128) -> Vec<u8> {
    if v == 0 {
        rlp_encode_bytes(&[])
    } else {
        rlp_encode_be_uint(&v.to_be_bytes())
    }
}

fn trim_leading_zeros(bytes: &[u8]) -> &[u8] {
    let first_nz = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    &bytes[first_nz..]
}

// ===============================================================================================
// Solana (Base58 + SystemProgram::Transfer wire transaction)
// ===============================================================================================

const BASE58_ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// Standard Bitcoin/Solana Base58 encoder (zero external dependencies).
#[must_use]
pub fn base58_encode(input: &[u8]) -> String {
    let leading_zeros = input.iter().take_while(|&&b| b == 0).count();
    let mut digits: Vec<u8> = Vec::new();
    for &byte in input {
        let mut carry = u32::from(byte);
        for d in &mut digits {
            carry += u32::from(*d) << 8;
            *d = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let mut out = String::with_capacity(leading_zeros + digits.len());
    for _ in 0..leading_zeros {
        out.push('1');
    }
    for &d in digits.iter().rev() {
        out.push(BASE58_ALPHABET[usize::from(d)] as char);
    }
    out
}

/// Standard Bitcoin/Solana Base58 decoder (rejects invalid characters).
pub fn base58_decode(input: &str) -> MpcResult<Vec<u8>> {
    if input.is_empty() {
        return Ok(Vec::new());
    }
    let leading_ones = input.bytes().take_while(|&b| b == b'1').count();
    let mut bytes: Vec<u8> = Vec::new();
    for ch in input.bytes() {
        let val = BASE58_ALPHABET
            .iter()
            .position(|&c| c == ch)
            .ok_or_else(|| {
                MpcError::Encoding(format!("invalid base58 character '{}'", ch as char))
            })?;
        let mut carry = val as u32;
        for b in &mut bytes {
            carry += u32::from(*b) * 58;
            *b = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            bytes.push((carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let mut out = vec![0u8; leading_ones];
    out.extend(bytes.iter().rev());
    Ok(out)
}

/// Formats a 32-byte Ed25519 public key as a Solana Base58 address.
#[must_use]
pub fn ed25519_to_solana_address(pk: &[u8; 32]) -> String {
    base58_encode(pk)
}

/// Parses a Solana Base58 32-byte public key or recent blockhash.
pub fn parse_solana_32(s: &str) -> MpcResult<[u8; 32]> {
    let raw = base58_decode(s)?;
    raw.try_into()
        .map_err(|_| MpcError::Encoding("Solana base58 value must decode to 32 bytes".into()))
}

/// Native Solana `SystemProgram::Transfer` legacy transaction ready for Solana Devnet/Mainnet
/// `sendTransaction` (Base64 wire format).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SolanaTransferTx {
    /// Fee-payer & source Ed25519 public key (32 bytes).
    pub from: [u8; 32],
    /// Destination Ed25519 public key (32 bytes; may equal `from` for a self-transfer proof).
    pub to: [u8; 32],
    /// Amount in lamports (`1 SOL = 1_000_000_000 lamports`).
    pub lamports: u64,
    /// Recent finalized Solana blockhash (32 bytes).
    pub recent_blockhash: [u8; 32],
}

impl SolanaTransferTx {
    /// Serializes the exact Solana legacy `Message` bytes that Ed25519 / FROST signs directly.
    #[must_use]
    pub fn message_bytes(&self) -> Vec<u8> {
        let system_program = [0u8; 32];
        let self_transfer = self.from == self.to;
        let mut out = Vec::with_capacity(160);
        // Message header: 1 required signature, 0 readonly signed, 1 readonly unsigned (SystemProgram).
        out.push(1);
        out.push(0);
        out.push(1);
        // Account keys list (compact-u16 length).
        if self_transfer {
            out.push(2);
            out.extend_from_slice(&self.from);
            out.extend_from_slice(&system_program);
        } else {
            out.push(3);
            out.extend_from_slice(&self.from);
            out.extend_from_slice(&self.to);
            out.extend_from_slice(&system_program);
        }
        // Recent blockhash.
        out.extend_from_slice(&self.recent_blockhash);
        // 1 compiled instruction: SystemProgram::Transfer (opcode 2u32 LE + lamports u64 LE).
        out.push(1);
        let program_idx = if self_transfer { 1u8 } else { 2u8 };
        let to_idx = if self_transfer { 0u8 } else { 1u8 };
        out.push(program_idx);
        out.push(2); // 2 account indices
        out.push(0); // from
        out.push(to_idx); // to
        out.push(12); // instruction data len
        out.extend_from_slice(&2u32.to_le_bytes());
        out.extend_from_slice(&self.lamports.to_le_bytes());
        out
    }

    /// SHA-256 commitment of [`Self::message_bytes`] for passing as `payload_hash` to on-chain
    /// `mpc.signer::sign` (32 bytes on Antelope; MPC nodes verify `SHA256(msg) == payload_hash`
    /// and FROST-sign the raw `message_bytes`).
    #[must_use]
    pub fn commitment_sha256(&self) -> [u8; 32] {
        use sha2::Sha256;
        Sha256::digest(self.message_bytes()).into()
    }

    /// Verifies `sig` strictly against `(self.from, self.message_bytes())` and returns the
    /// complete wire-serialized Solana transaction bytes plus its Base58 transaction signature.
    pub fn encode_signed(&self, sig: &FrostEd25519Signature) -> MpcResult<(Vec<u8>, String)> {
        let msg = self.message_bytes();
        sig.verify_against(&self.from, &msg)?;
        let sig_arr = sig.to_array()?;
        let mut tx = Vec::with_capacity(1 + 64 + msg.len());
        tx.push(1); // compact-u16 signature count = 1
        tx.extend_from_slice(&sig_arr);
        tx.extend_from_slice(&msg);
        let tx_sig_b58 = base58_encode(&sig_arr);
        Ok((tx, tx_sig_b58))
    }
}

// ===============================================================================================
// Bitcoin Taproot (BIP-350 Bech32m `bc1p...` / `tb1p...` + BIP-341 SegWit v1 scriptPubKey)
// ===============================================================================================

const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32M_CONST: u32 = 0x2bc8_30a3;
const BECH32_GEN: [u32; 5] = [
    0x3b6a_57b2,
    0x2650_8e6d,
    0x1ea1_19fa,
    0x3d42_33dd,
    0x2a14_62b3,
];

fn bech32_polymod(values: &[u8]) -> u32 {
    let mut chk: u32 = 1;
    for &v in values {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ u32::from(v);
        for (i, &g) in BECH32_GEN.iter().enumerate() {
            if ((top >> i) & 1) != 0 {
                chk ^= g;
            }
        }
    }
    chk
}

fn bech32_hrp_expand(hrp: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(hrp.len() * 2 + 1);
    for b in hrp.bytes() {
        out.push(b >> 5);
    }
    out.push(0);
    for b in hrp.bytes() {
        out.push(b & 0x1f);
    }
    out
}

/// Converts a byte slice between `from_bits`-bit and `to_bits`-bit unsigned groups per BIP-173 /
/// BIP-350 (`pad = true` for encoding 8->5 bits; `pad = false` for strict decoding 5->8 bits).
pub fn convert_bits(data: &[u8], from_bits: u32, to_bits: u32, pad: bool) -> MpcResult<Vec<u8>> {
    if from_bits == 0 || to_bits == 0 || from_bits > 8 || to_bits > 8 {
        return Err(MpcError::Encoding("invalid bit-group width".into()));
    }
    let max_v: u32 = (1u32 << to_bits) - 1;
    let max_acc: u32 = (1u32 << (from_bits + to_bits - 1)) - 1;
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut out = Vec::with_capacity((data.len() * from_bits as usize).div_ceil(to_bits as usize));

    for &value in data {
        let v = u32::from(value);
        if (v >> from_bits) != 0 {
            return Err(MpcError::Encoding(format!(
                "value {v} exceeds {from_bits}-bit range"
            )));
        }
        acc = ((acc << from_bits) | v) & max_acc;
        bits += from_bits;
        while bits >= to_bits {
            bits -= to_bits;
            out.push(((acc >> bits) & max_v) as u8);
        }
    }

    if pad {
        if bits > 0 {
            out.push(((acc << (to_bits - bits)) & max_v) as u8);
        }
    } else if bits >= from_bits || ((acc << (to_bits - bits)) & max_v) != 0 {
        return Err(MpcError::Encoding(
            "invalid non-zero or excessive Bech32m padding bits".into(),
        ));
    }
    Ok(out)
}

/// Encodes `(hrp, data_5bit)` as a lowercase BIP-350 Bech32m string.
pub fn bech32m_encode(hrp: &str, data_5bit: &[u8]) -> MpcResult<String> {
    if hrp.is_empty() || hrp.len() > 83 {
        return Err(MpcError::Encoding(
            "Bech32m HRP must be 1..=83 bytes".into(),
        ));
    }
    if hrp.bytes().any(|b| !(33..=126).contains(&b)) {
        return Err(MpcError::Encoding(
            "Bech32m HRP contains non-ASCII-printable character".into(),
        ));
    }
    let hrp_lower = hrp.to_ascii_lowercase();
    if hrp_lower.len() + 1 + data_5bit.len() + 6 > 90 {
        return Err(MpcError::Encoding(
            "Bech32m string exceeds 90-character BIP-350 limit".into(),
        ));
    }
    for &d in data_5bit {
        if d >= 32 {
            return Err(MpcError::Encoding(format!(
                "Bech32m data element {d} out of 5-bit range"
            )));
        }
    }

    let mut values = bech32_hrp_expand(&hrp_lower);
    values.extend_from_slice(data_5bit);
    values.extend_from_slice(&[0u8; 6]);
    let polymod = bech32_polymod(&values) ^ BECH32M_CONST;

    let mut out = String::with_capacity(hrp_lower.len() + 1 + data_5bit.len() + 6);
    out.push_str(&hrp_lower);
    out.push('1');
    for &d in data_5bit {
        out.push(BECH32_CHARSET[usize::from(d)] as char);
    }
    for i in 0..6 {
        let c = ((polymod >> (5 * (5 - i))) & 0x1f) as usize;
        out.push(BECH32_CHARSET[c] as char);
    }
    Ok(out)
}

/// Decodes and strictly verifies a BIP-350 Bech32m string (rejects mixed case, invalid length,
/// invalid characters, and non-Bech32m / BIP-173 checksums), returning `(lowercase_hrp, data_5bit)`.
pub fn bech32m_decode(input: &str) -> MpcResult<(String, Vec<u8>)> {
    if input.len() < 8 || input.len() > 90 {
        return Err(MpcError::Encoding(format!(
            "invalid Bech32m length {} (expected 8..=90)",
            input.len()
        )));
    }
    let mut has_lower = false;
    let mut has_upper = false;
    for b in input.bytes() {
        if !(33..=126).contains(&b) {
            return Err(MpcError::Encoding(
                "Bech32m contains out-of-range character".into(),
            ));
        }
        if b.is_ascii_lowercase() {
            has_lower = true;
        } else if b.is_ascii_uppercase() {
            has_upper = true;
        }
    }
    if has_lower && has_upper {
        return Err(MpcError::Encoding(
            "Bech32m string must not mix uppercase and lowercase".into(),
        ));
    }
    let lower = input.to_ascii_lowercase();
    let sep = lower
        .rfind('1')
        .ok_or_else(|| MpcError::Encoding("Bech32m missing separator '1'".into()))?;
    if sep == 0 || sep + 7 > lower.len() {
        return Err(MpcError::Encoding(
            "Bech32m HRP empty or data/checksum too short".into(),
        ));
    }
    let hrp = &lower[..sep];
    let data_part = &lower[sep + 1..];
    let mut data_all = Vec::with_capacity(data_part.len());
    for b in data_part.bytes() {
        let pos = BECH32_CHARSET.iter().position(|&c| c == b).ok_or_else(|| {
            MpcError::Encoding(format!("invalid Bech32m data character '{}'", b as char))
        })?;
        data_all.push(pos as u8);
    }
    let mut check_vals = bech32_hrp_expand(hrp);
    check_vals.extend_from_slice(&data_all);
    if bech32_polymod(&check_vals) != BECH32M_CONST {
        return Err(MpcError::Encoding(
            "Bech32m checksum verification failed".into(),
        ));
    }
    data_all.truncate(data_all.len() - 6);
    Ok((hrp.to_owned(), data_all))
}

/// Encodes a 32-byte Taproot x-only output key as a SegWit v1 BIP-350 Bech32m address
/// (`hrp = "bc"` -> `bc1p...`, `"tb"` -> `tb1p...`, `"bcrt"` -> `bcrt1p...`).
pub fn taproot_address(hrp: &str, output_xonly_32: &[u8; 32]) -> MpcResult<String> {
    let mut data_5bit = Vec::with_capacity(53);
    data_5bit.push(1u8); // SegWit witness version 1 (Taproot)
    data_5bit.extend_from_slice(&convert_bits(output_xonly_32, 8, 5, true)?);
    bech32m_encode(hrp, &data_5bit)
}

/// Encodes a 32-byte Taproot x-only output key as a Bitcoin Mainnet `bc1p...` Bech32m address.
#[must_use]
pub fn taproot_mainnet_address(output_xonly_32: &[u8; 32]) -> String {
    taproot_address("bc", output_xonly_32).expect("static mainnet HRP and 32-byte key are valid")
}

/// Encodes a 32-byte Taproot x-only output key as a Bitcoin Testnet/Signet `tb1p...` Bech32m address.
#[must_use]
pub fn taproot_testnet_address(output_xonly_32: &[u8; 32]) -> String {
    taproot_address("tb", output_xonly_32).expect("static testnet HRP and 32-byte key are valid")
}

/// Decodes and validates a SegWit v1 Taproot Bech32m address, returning `(hrp, output_xonly_32)`.
pub fn decode_taproot_address(addr: &str) -> MpcResult<(String, [u8; 32])> {
    let (hrp, data_5bit) = bech32m_decode(addr)?;
    let Some((&witver, prog_5bit)) = data_5bit.split_first() else {
        return Err(MpcError::Encoding("empty SegWit Bech32m payload".into()));
    };
    if witver != 1 {
        return Err(MpcError::Encoding(format!(
            "expected Taproot witness version 1, got {witver}"
        )));
    }
    let prog = convert_bits(prog_5bit, 5, 8, false)?;
    let xonly: [u8; 32] = prog.try_into().map_err(|v: Vec<u8>| {
        MpcError::Encoding(format!(
            "Taproot witness program must be 32 bytes, got {}",
            v.len()
        ))
    })?;
    Ok((hrp, xonly))
}

/// Constructs the exact BIP-341 Taproot SegWit v1 `scriptPubKey`: `OP_1 (0x51) || PUSH32 (0x20) || q_x`.
#[must_use]
pub fn taproot_script_pubkey(output_xonly_32: &[u8; 32]) -> [u8; 34] {
    let mut spk = [0u8; 34];
    spk[0] = 0x51;
    spk[1] = 0x20;
    spk[2..34].copy_from_slice(output_xonly_32);
    spk
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eip55_matches_canonical_ethereum_test_vector() {
        // Official EIP-55 test vector: 0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed
        let addr = parse_eth_address("0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed").unwrap();
        assert_eq!(
            eth_address_eip55(&addr),
            "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"
        );
    }

    #[test]
    fn base58_roundtrips_solana_system_program_and_random_keys() {
        let sys = [0u8; 32];
        let enc = base58_encode(&sys);
        assert_eq!(enc, "11111111111111111111111111111111");
        assert_eq!(parse_solana_32(&enc).unwrap(), sys);

        let mut sample = [0u8; 32];
        for (i, b) in sample.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(17).wrapping_add(3);
        }
        let s = base58_encode(&sample);
        assert_eq!(parse_solana_32(&s).unwrap(), sample);
    }

    #[test]
    fn bech32m_matches_official_bip350_vectors_and_rejects_invalid() {
        // Official BIP-350 SegWit v1 (Taproot) valid test vectors:
        // 1. Mainnet Taproot encoding secp256k1 generator G x-coordinate
        let g_x: [u8; 32] =
            hex::decode("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
                .unwrap()
                .try_into()
                .unwrap();
        let addr_mainnet = taproot_mainnet_address(&g_x);
        assert_eq!(
            addr_mainnet,
            "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"
        );
        assert_eq!(
            decode_taproot_address(&addr_mainnet).unwrap(),
            ("bc".to_owned(), g_x)
        );
        // Uppercase is valid per BIP-350 and decodes to lowercase HRP.
        assert_eq!(
            decode_taproot_address(&addr_mainnet.to_ascii_uppercase()).unwrap(),
            ("bc".to_owned(), g_x)
        );

        // 2. Testnet Taproot official BIP-350 test vector
        let tb_prog: [u8; 32] =
            hex::decode("000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433")
                .unwrap()
                .try_into()
                .unwrap();
        let addr_testnet = taproot_testnet_address(&tb_prog);
        assert_eq!(
            addr_testnet,
            "tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c"
        );
        assert_eq!(
            decode_taproot_address(&addr_testnet).unwrap(),
            ("tb".to_owned(), tb_prog)
        );

        // 3. Official BIP-350 raw Bech32m strings (including SegWit v1 40-byte program)
        assert!(bech32m_decode("A1LQFN3A").is_ok());
        assert!(bech32m_decode("a1lqfn3a").is_ok());
        assert!(
            bech32m_decode(
                "bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y"
            )
            .is_ok()
        );

        // 4. Reject BIP-173 (old Bech32 checksum constant = 1) for Taproot witness v1!
        assert!(
            decode_taproot_address(
                "bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7k7grplx"
            )
            .is_err()
        );
        // Reject mixed case, flipped checksum char, and witness v0 (not Taproot).
        assert!(
            decode_taproot_address(
                "Bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"
            )
            .is_err()
        );
        assert!(
            decode_taproot_address(
                "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj1"
            )
            .is_err()
        );
        let spk = taproot_script_pubkey(&g_x);
        assert_eq!(spk[0], 0x51);
        assert_eq!(spk[1], 0x20);
        assert_eq!(&spk[2..34], &g_x);
    }
}
