//! Transaction traces, `eosio::onblock` builder, NET billing math, and
//! Savanna/Legacy transaction & action-receipt Merkle validation.

use std::collections::BTreeMap;

use antelope_crypto::{LegacyMerkle, MerkleTree, SavannaMerkle};
use antelope_finality::{FinalityCore, FinalizerPolicy};
use antelope_primitives::{
    Action, ActionReceipt, BlockHeader, BlockSigningAuthority, BlockSlot, Checksum256, CodecError,
    FcDecode, FcEncode, FcReader, Name, PackedTransaction, PermissionLevel,
    ProducerAuthoritySchedule, ProposerPolicy, SavannaValidState, SignedBlock, SignedBlockHeader,
    Transaction, TransactionHeader, TransactionReceiptHeader, VarUint32, WireSignature,
};
use serde::{Deserialize, Serialize};

use crate::authority::well_known_name;
use crate::controller::ChainError;

/// Constant `config::transaction_id_net_usage` (`libraries/chain/include/eosio/chain/config.hpp:67`).
pub const TRANSACTION_ID_NET_USAGE: u64 = 32;

/// Executed action/notification trace (`eosio::chain::action_trace`, `trace.hpp:22-92`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionTrace {
    /// 1-based execution ordinal inside the enclosing transaction.
    pub action_ordinal: u32,
    /// 1-based ordinal of the action that scheduled this action/notification (`0` for top-level).
    pub creator_action_ordinal: u32,
    /// Closest unnotified ancestor ordinal (`0` for top-level).
    pub closest_unnotified_ancestor_action_ordinal: u32,
    /// Consensus action receipt populated once execution succeeds.
    pub receipt: Option<ActionReceipt>,
    /// Receiver account whose contract executed.
    pub receiver: Name,
    /// Executed action payload.
    pub act: Action,
    /// `true` iff executed as a context-free action.
    pub context_free: bool,
    /// Console output captured from `prints*` intrinsics.
    pub console: String,
    /// Enclosing transaction ID.
    pub trx_id: Checksum256,
    /// Block number in which this action ran.
    pub block_num: u32,
    /// Block timestamp slot.
    pub block_time: BlockSlot,
    /// Per-account net RAM deltas accumulated during this action.
    pub account_ram_deltas: BTreeMap<Name, i64>,
    /// Action return value set via `set_action_return_value`.
    pub return_value: Vec<u8>,
    /// Wall-clock execution time for this action invocation in microseconds (non-consensus telemetry).
    #[serde(default)]
    pub elapsed_us: u64,
    /// `true` iff a WebAssembly contract module ran for this action invocation.
    #[serde(default)]
    pub executed_wasm: bool,
}

impl ActionTrace {
    /// Computes the Savanna action-receipt leaf digest (`action_trace::digest_savanna`).
    pub fn digest_savanna(&self) -> Result<Checksum256, ChainError> {
        let receipt = self
            .receipt
            .as_ref()
            .ok_or_else(|| ChainError::ValidationFailed {
                block_num: self.block_num,
                reason: "cannot compute digest_savanna without populated receipt".into(),
            })?;
        receipt
            .digest_savanna(self.act.account, self.act.name)
            .map_err(|e| ChainError::ValidationFailed {
                block_num: self.block_num,
                reason: format!("action_receipt Savanna digest failed: {e}"),
            })
    }

    /// Computes the Legacy DPoS action-receipt leaf digest (`action_trace::digest_legacy`).
    pub fn digest_legacy(&self) -> Result<Checksum256, ChainError> {
        let receipt = self
            .receipt
            .as_ref()
            .ok_or_else(|| ChainError::ValidationFailed {
                block_num: self.block_num,
                reason: "cannot compute digest_legacy without populated receipt".into(),
            })?;
        receipt
            .digest_legacy()
            .map_err(|e| ChainError::ValidationFailed {
                block_num: self.block_num,
                reason: format!("action_receipt legacy digest failed: {e}"),
            })
    }
}

/// Executed transaction trace (`eosio::chain::transaction_trace`, `trace.hpp:94-110`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransactionTrace {
    /// Canonical transaction ID.
    pub id: Checksum256,
    /// Block number in which this transaction executed.
    pub block_num: u32,
    /// Block timestamp slot.
    pub block_time: BlockSlot,
    /// Billed transaction receipt header (`status`, `cpu_usage_us`, `net_usage_words`).
    pub receipt: Option<TransactionReceiptHeader>,
    /// Net usage in bytes (rounded up to 8-byte words on finalize).
    pub net_usage: u64,
    /// `true` for deferred/scheduled transactions.
    pub scheduled: bool,
    /// Ordered action/notification traces produced during execution.
    pub action_traces: Vec<ActionTrace>,
}

/// Chain configuration subset required for exact Spring NET usage billing
/// (`transaction_context.cpp:293-312`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetBillingConfig {
    /// `chain_config::base_per_transaction_net_usage` (default `12`).
    pub base_per_transaction_net_usage: u32,
    /// `chain_config::context_free_discount_net_usage_num` (default `20`).
    pub context_free_discount_net_usage_num: u32,
    /// `chain_config::context_free_discount_net_usage_den` (default `100`).
    pub context_free_discount_net_usage_den: u32,
}

impl Default for NetBillingConfig {
    fn default() -> Self {
        Self {
            base_per_transaction_net_usage: 12,
            context_free_discount_net_usage_num: 20,
            context_free_discount_net_usage_den: 100,
        }
    }
}

/// Computes exact Spring `initial_net_usage` in bytes for an input `packed_transaction`
/// (`transaction_context.cpp:293-312`).
pub fn calculate_initial_net_usage(
    packed: &PackedTransaction,
    trx: &Transaction,
    cfg: &NetBillingConfig,
    block_num: u32,
) -> Result<u64, ChainError> {
    let unprunable =
        u64::from(
            packed
                .unprunable_size()
                .map_err(|e| ChainError::ValidationFailed {
                    block_num,
                    reason: format!("unprunable size overflow: {e}"),
                })?,
        );
    let mut discounted_prunable =
        u64::from(
            packed
                .prunable_size()
                .map_err(|e| ChainError::ValidationFailed {
                    block_num,
                    reason: format!("prunable size overflow: {e}"),
                })?,
        );

    let num = u64::from(cfg.context_free_discount_net_usage_num);
    let den = u64::from(cfg.context_free_discount_net_usage_den);
    if den > 0 && num < den {
        discounted_prunable = discounted_prunable
            .checked_mul(num)
            .and_then(|v| v.checked_add(den - 1))
            .map(|v| v / den)
            .ok_or_else(|| ChainError::ValidationFailed {
                block_num,
                reason: "discounted prunable size overflow".into(),
            })?;
    }

    let mut total = u64::from(cfg.base_per_transaction_net_usage)
        .checked_add(unprunable)
        .and_then(|v| v.checked_add(discounted_prunable))
        .ok_or_else(|| ChainError::ValidationFailed {
            block_num,
            reason: "initial_net_usage overflow".into(),
        })?;

    if trx.header.delay_sec.0 > 0 {
        total = total
            .checked_add(u64::from(cfg.base_per_transaction_net_usage))
            .and_then(|v| v.checked_add(TRANSACTION_ID_NET_USAGE))
            .ok_or_else(|| ChainError::ValidationFailed {
                block_num,
                reason: "delayed initial_net_usage overflow".into(),
            })?;
    }

    Ok(total)
}

/// Converts billed byte count to Spring `net_usage_words` (`((bytes + 7) / 8)`,
/// `transaction_context.cpp:427, 456`).
#[must_use]
pub fn bytes_to_net_usage_words(net_bytes: u64) -> VarUint32 {
    let words = net_bytes.div_ceil(8);
    VarUint32(u32::try_from(words).unwrap_or(u32::MAX))
}

/// Builds the exact implicit `eosio::onblock` transaction executed at the start of every block
/// (`controller.cpp:1277-1287, 4884-4897`).
///
/// The action payload is `fc::raw::pack(prev_header)` — the **prior** block's [`BlockHeader`].
pub fn build_onblock_transaction(
    prev_header: &BlockHeader,
    no_duplicate_deferred_id_active: bool,
    pending_block_time_us: i64,
    prev_block_id: &Checksum256,
) -> Result<Transaction, ChainError> {
    let eosio = well_known_name("eosio");
    let onblock = well_known_name("onblock");
    let active = well_known_name("active");

    let packed_header = prev_header
        .to_fc_bytes()
        .map_err(|e| ChainError::ValidationFailed {
            block_num: prev_header.block_num().saturating_add(1),
            reason: format!("failed encoding previous header for eosio::onblock: {e}"),
        })?;

    let mut header = TransactionHeader::default();
    if !no_duplicate_deferred_id_active {
        let exp_sec = (pending_block_time_us.saturating_add(999_999)) / 1_000_000;
        header.expiration = u32::try_from(exp_sec.max(0)).unwrap_or(u32::MAX);
        header.set_reference_block(prev_block_id);
    }

    Ok(Transaction {
        header,
        context_free_actions: Vec::new(),
        actions: vec![Action {
            account: eosio,
            name: onblock,
            authorization: vec![PermissionLevel {
                actor: eosio,
                permission: active,
            }],
            data: packed_header,
        }],
        transaction_extensions: Vec::new(),
    })
}

/// Verifies `block.signed_header.header.transaction_mroot == block.compute_transaction_mroot()`
/// (`controller.cpp:4289-4292`).
pub fn verify_block_transaction_mroot(block: &SignedBlock) -> Result<Checksum256, ChainError> {
    let block_num = block.block_num();
    let computed = block
        .compute_transaction_mroot()
        .map_err(|e| ChainError::ValidationFailed {
            block_num,
            reason: format!("failed computing transaction_mroot: {e}"),
        })?;
    let expected = block.signed_header.header.transaction_mroot;
    if computed != expected {
        return Err(ChainError::ValidationFailed {
            block_num,
            reason: format!("invalid transaction_mroot: header={expected} != computed={computed}"),
        });
    }
    Ok(computed)
}

/// Computes the per-block action-receipt Merkle root (`SavannaMerkle` vs `LegacyMerkle`).
#[must_use]
pub fn compute_block_action_mroot(receipt_digests: &[Checksum256], savanna: bool) -> Checksum256 {
    if savanna {
        SavannaMerkle.root(receipt_digests)
    } else {
        LegacyMerkle.root(receipt_digests)
    }
}

/// Verifies a Proper Savanna Block's `header.action_mroot` (`finality_mroot_claim`) against
/// the parent's `SavannaValidState` (`controller.cpp:3918-3930, 4155-4161`).
pub fn verify_savanna_finality_mroot_claim(
    block: &SignedBlock,
    valid_state: &SavannaValidState,
    lib: u32,
    claim_is_genesis: bool,
    claimed_block_num: u32,
) -> Result<Checksum256, ChainError> {
    let block_num = block.block_num();
    let computed_claim = if claim_is_genesis {
        Checksum256::ZERO
    } else {
        valid_state
            .get_validation_mroot(lib, claimed_block_num)
            .ok_or_else(|| ChainError::ValidationFailed {
                block_num,
                reason: format!(
                    "claimed QC block {claimed_block_num} missing from validation_mroots (lib={lib}, len={})",
                    valid_state.validation_mroots.len()
                ),
            })?
    };

    let header_claim = block.signed_header.header.action_mroot;
    if computed_claim != header_claim {
        return Err(ChainError::ValidationFailed {
            block_num,
            reason: format!(
                "Savanna finality_mroot_claim mismatch: header.action_mroot={header_claim} != computed={computed_claim}"
            ),
        });
    }
    Ok(computed_claim)
}

/// Decodes the trailing `valid: std::optional<valid_t>` ([`SavannaValidState`]) from a raw
/// Spring v8 snapshot `eosio::chain::block_state` section (`snapshot_detail.hpp:141-222`).
pub fn decode_snapshot_v8_valid_state(
    bytes: &[u8],
) -> Result<Option<SavannaValidState>, ChainError> {
    let mut reader = FcReader::new(bytes);
    let map_err = |e: CodecError| ChainError::ValidationFailed {
        block_num: 0,
        reason: format!("failed decoding snapshot v8 block_state valid_t: {e}"),
    };

    if bool::fc_decode(&mut reader).map_err(map_err)? {
        // Skip `snapshot_block_header_state_legacy_v3`.
        let _ = u32::fc_decode(&mut reader).map_err(map_err)?;
        let _ = u32::fc_decode(&mut reader).map_err(map_err)?;
        let _ = u32::fc_decode(&mut reader).map_err(map_err)?;
        let _ = ProducerAuthoritySchedule::fc_decode(&mut reader).map_err(map_err)?;
        let _ = Vec::<Checksum256>::fc_decode(&mut reader).map_err(map_err)?;
        let _ = u64::fc_decode(&mut reader).map_err(map_err)?;
        let _ = Vec::<(Name, u32)>::fc_decode(&mut reader).map_err(map_err)?;
        let _ = Vec::<(Name, u32)>::fc_decode(&mut reader).map_err(map_err)?;
        let _ = BlockSigningAuthority::fc_decode(&mut reader).map_err(map_err)?;
        let _ = Vec::<u8>::fc_decode(&mut reader).map_err(map_err)?;
        let _ = Checksum256::fc_decode(&mut reader).map_err(map_err)?;
        let _ = SignedBlockHeader::fc_decode(&mut reader).map_err(map_err)?;
        let _ = u32::fc_decode(&mut reader).map_err(map_err)?;
        let _ = Checksum256::fc_decode(&mut reader).map_err(map_err)?;
        let _ = ProducerAuthoritySchedule::fc_decode(&mut reader).map_err(map_err)?;
        let _ = Option::<Vec<Checksum256>>::fc_decode(&mut reader).map_err(map_err)?;
        let _ = Vec::<WireSignature>::fc_decode(&mut reader).map_err(map_err)?;
    }

    if !bool::fc_decode(&mut reader).map_err(map_err)? {
        return Ok(None);
    }

    let _block_id = Checksum256::fc_decode(&mut reader).map_err(map_err)?;
    let _header = BlockHeader::fc_decode(&mut reader).map_err(map_err)?;
    let _activated = Option::<Vec<Checksum256>>::fc_decode(&mut reader).map_err(map_err)?;
    let _core = FinalityCore::fc_decode(&mut reader).map_err(map_err)?;
    let _active_fin = Option::<FinalizerPolicy>::fc_decode(&mut reader).map_err(map_err)?;
    let _active_prop = Option::<ProposerPolicy>::fc_decode(&mut reader).map_err(map_err)?;
    let _latest_prop_prop = Option::<ProposerPolicy>::fc_decode(&mut reader).map_err(map_err)?;
    let _latest_pend_prop = Option::<ProposerPolicy>::fc_decode(&mut reader).map_err(map_err)?;
    let _proposed_fin =
        Vec::<(u32, Option<FinalizerPolicy>)>::fc_decode(&mut reader).map_err(map_err)?;
    let _pending_fin =
        Option::<(u32, Option<FinalizerPolicy>)>::fc_decode(&mut reader).map_err(map_err)?;
    let _latest_qc_fin = Option::<FinalizerPolicy>::fc_decode(&mut reader).map_err(map_err)?;
    let _fin_gen = u32::fc_decode(&mut reader).map_err(map_err)?;
    let _last_pend_digest = Checksum256::fc_decode(&mut reader).map_err(map_err)?;
    let _last_pend_ts = BlockSlot::fc_decode(&mut reader).map_err(map_err)?;

    let valid = Option::<SavannaValidState>::fc_decode(&mut reader).map_err(map_err)?;
    if reader.remaining() != 0 {
        return Err(ChainError::ValidationFailed {
            block_num: 0,
            reason: format!(
                "trailing {} bytes after snapshot v8 block_state valid_t",
                reader.remaining()
            ),
        });
    }
    Ok(valid)
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use antelope_finality::{SavannaBlockHeaderState, SavannaBootstrapState};
    use antelope_primitives::{
        CompressionType, Extension, FinalityLeafNode, TimingSpec, TransactionReceipt,
        TransactionReceiptTrx, TransactionStatus,
    };

    use super::*;

    fn decode_b58_k1_sig(sig_str: &str) -> WireSignature {
        const ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
        let payload = sig_str.strip_prefix("SIG_K1_").expect("SIG_K1_ prefix");
        let mut num = vec![0u8];
        for &c in payload.as_bytes() {
            let mut carry = ALPHABET.iter().position(|&a| a == c).expect("base58 char") as u32;
            for byte in num.iter_mut().rev() {
                carry += u32::from(*byte) * 58;
                *byte = (carry & 0xff) as u8;
                carry >>= 8;
            }
            while carry > 0 {
                num.insert(0, (carry & 0xff) as u8);
                carry >>= 8;
            }
        }
        let leading_zeros = payload.bytes().take_while(|&b| b == b'1').count();
        let first_nz = num.iter().position(|&b| b != 0).unwrap_or(num.len());
        let mut raw = vec![0u8; leading_zeros];
        raw.extend_from_slice(&num[first_nz..]);
        assert_eq!(raw.len(), 69, "K1 sig base58 decoded length");
        let mut arr = [0u8; 65];
        arr.copy_from_slice(&raw[..65]);
        WireSignature::K1(arr)
    }

    #[test]
    fn real_telos_testnet_block_458494129_claimrewards_trx_decode_id_and_tx_mroot() {
        // Verbatim public `packed_trx` + signature from Telos Testnet block 458,494,129 (`eosio::claimrewards` by `bp.alcor`).
        let packed_trx_hex = "84210f6bad10dc2efe0500000000010000000000ea305580d3355c5de94c440100000097a268403d0000c0e91aae6e3d0800000097a268403d00";
        let packed_trx_bytes = hex::decode(packed_trx_hex).expect("hex");
        let trx = Transaction::from_fc_bytes_exact(&packed_trx_bytes, "Transaction")
            .expect("decode real Telos Testnet transaction");

        // Verify exact official transaction ID from Telos Testnet block 458,494,129!
        let expected_id: Checksum256 =
            "ae8b0b281994819fd05eca5fa0da8d4964be56c8d88d746987de431d26e3b551"
                .parse()
                .expect("expected id");
        assert_eq!(trx.id().expect("trx id"), expected_id);
        assert_eq!(trx.header.ref_block_num, 4269);
        assert_eq!(trx.header.ref_block_prefix, 100_544_220);
        assert_eq!(trx.actions.len(), 1);
        assert_eq!(trx.actions[0].account, Name::from_str("eosio").expect("n"));
        assert_eq!(
            trx.actions[0].name,
            Name::from_str("claimrewards").expect("n")
        );
        assert_eq!(
            trx.actions[0].authorization[0].actor,
            Name::from_str("bp.alcor").expect("n")
        );
        assert_eq!(
            trx.actions[0].authorization[0].permission,
            Name::from_str("bprewards").expect("n")
        );

        let real_sig = decode_b58_k1_sig(
            "SIG_K1_Jwcv1KCQ9UevfXLCEgd2tgELSwUJCtZRqwZpyDeyS4x9tV1PsrB3KDdCdGXD6AR5kV5UgcmykFWcxkK9ntvMtA3DUGCP1o",
        );

        // Verify exact Spring NET usage billing: 13 words (`104` bytes) matching live block receipt!
        let packed = PackedTransaction {
            signatures: vec![real_sig],
            compression: CompressionType::None,
            packed_context_free_data: Vec::new(),
            packed_trx: packed_trx_bytes,
        };
        let net_bytes =
            calculate_initial_net_usage(&packed, &trx, &NetBillingConfig::default(), 458_494_129)
                .expect("net bytes");
        assert_eq!(net_bytes, 100);
        assert_eq!(bytes_to_net_usage_words(net_bytes), VarUint32(13));

        // Verify exact official on-chain `transaction_mroot` of Telos Testnet block 458,494,129!
        let receipt = TransactionReceipt {
            header: TransactionReceiptHeader {
                status: TransactionStatus::Executed,
                cpu_usage_us: 629,
                net_usage_words: VarUint32(13),
            },
            trx: TransactionReceiptTrx::Packed(Box::new(packed)),
        };
        let expected_tx_mroot: Checksum256 =
            "709b86d71da3e8258235da8962a8e06ee3fad90cbe71565238adb2369d1e202b"
                .parse()
                .expect("tx mroot");
        let computed_tx_mroot = SavannaMerkle.root(&[receipt.digest().expect("receipt digest")]);
        assert_eq!(computed_tx_mroot, expected_tx_mroot);
    }

    #[test]
    fn real_telos_testnet_block_458493548_onblock_matches_block_458493549_finality_mroot_claim() {
        // Load our existing offline sanitized Telos Testnet Savanna v8 fixture (snapshot #458,493,547 + blocks 548..563).
        let fixture_str =
            include_str!("../../antelope-finality/tests/fixtures/telos_testnet_savanna_v8.json");
        let v: serde_json::Value = serde_json::from_str(fixture_str).expect("json");
        let sec_hex = v["snapshot_block_state_v8_hex"].as_str().expect("sec hex");
        let sec_bytes = hex::decode(sec_hex).expect("hex");

        let valid_547 = decode_snapshot_v8_valid_state(&sec_bytes)
            .expect("decode valid_t")
            .expect("snapshot has valid_t");
        let bootstrap =
            SavannaBootstrapState::from_snapshot_v8_section_bytes(&sec_bytes).expect("bootstrap");
        let s547 = SavannaBlockHeaderState::from_bootstrap(bootstrap).expect("s547");

        // Apply real block 458,493,548 header + BLS QC.
        let b548_json = &v["blocks"][0];
        let sbh548 = SignedBlockHeader::from_fc_bytes_exact(
            &hex::decode(b548_json["signed_block_header_hex"].as_str().unwrap()).unwrap(),
            "SignedBlockHeader",
        )
        .expect("sbh548");
        let bext548 = Vec::<Extension>::from_fc_bytes_exact(
            &hex::decode(b548_json["block_extensions_hex"].as_str().unwrap()).unwrap(),
            "Vec<Extension>",
        )
        .expect("bext548");
        let applied548 = s547
            .apply_block_header(&sbh548, &bext548, &TimingSpec::ANTELOPE_500MS)
            .expect("apply 548");

        // Build exact implicit `eosio::onblock` receipt for block 458,493,548 (`global=684046730`, `recv=460931294`, `auth=462332950`, `code_seq=44`, `abi_seq=21`).
        let onblock_trx =
            build_onblock_transaction(s547.header(), true, 0, &s547.block_id()).expect("onblock");
        let act = &onblock_trx.actions[0];
        let act_digest = act.digest(&[]).expect("act_digest");
        let mut auth_sequence = BTreeMap::new();
        auth_sequence.insert(Name::from_str("eosio").unwrap(), 462_332_950);
        let receipt = ActionReceipt {
            receiver: Name::from_str("eosio").unwrap(),
            act_digest,
            global_sequence: 684_046_730,
            recv_sequence: 460_931_294,
            auth_sequence,
            code_sequence: VarUint32(44),
            abi_sequence: VarUint32(21),
        };
        let leaf_digest = receipt
            .digest_savanna(act.account, act.name)
            .expect("digest_savanna");
        let action_mroot_548 = compute_block_action_mroot(&[leaf_digest], true);

        // Advance `valid_t` with block 458,493,548's `FinalityLeafNode`!
        let leaf_node_548 = FinalityLeafNode::new(
            applied548.block_num,
            applied548.state.timestamp(),
            s547.timestamp(),
            applied548.strong_digest,
            action_mroot_548,
        );
        let valid_548 = valid_547
            .advance(applied548.previous_lib, applied548.new_lib, &leaf_node_548)
            .expect("advance valid_t");

        // Block 458,493,549's on-chain signed `header.action_mroot` commits directly to `valid_548.get_validation_mroot(lib, 458_493_548)`!
        let b549_json = &v["blocks"][1];
        let sbh549 = SignedBlockHeader::from_fc_bytes_exact(
            &hex::decode(b549_json["signed_block_header_hex"].as_str().unwrap()).unwrap(),
            "SignedBlockHeader",
        )
        .expect("sbh549");
        let block549 = SignedBlock {
            signed_header: sbh549,
            transactions: Vec::new(),
            block_extensions: Vec::new(),
        };
        let verified_claim = verify_savanna_finality_mroot_claim(
            &block549,
            &valid_548,
            applied548.new_lib,
            false,
            458_493_548,
        )
        .expect("BIT-EXACT MATCH WITH REAL NODEOS BLOCK 458,493,549 header.action_mroot!");

        let expected_549_action_mroot: Checksum256 =
            "5cd693e828cf500007dc8a090d59949cacf263c691b159955275f4a8ef3fa5c2"
                .parse()
                .expect("expected 549 action_mroot");
        assert_eq!(verified_claim, expected_549_action_mroot);
    }

    #[test]
    fn onblock_transaction_packs_prior_block_header() {
        let prev = BlockHeader {
            timestamp: BlockSlot::new(12345),
            producer: Name::from_str("telosunlimit").expect("prod"),
            confirmed: 0,
            previous: Checksum256([0x11u8; 32]),
            transaction_mroot: Checksum256::ZERO,
            action_mroot: Checksum256([0x22u8; 32]),
            schedule_version: BlockHeader::PROPER_SVNN_SCHEDULE_VERSION,
            new_producers: None,
            header_extensions: Vec::new(),
        };
        let trx = build_onblock_transaction(&prev, true, 0, &Checksum256::ZERO).expect("onblock");
        assert_eq!(trx.header.expiration, 0);
        assert_eq!(trx.actions.len(), 1);
        assert_eq!(trx.actions[0].account, Name::from_str("eosio").expect("n"));
        assert_eq!(trx.actions[0].name, Name::from_str("onblock").expect("n"));
        assert_eq!(trx.actions[0].data, prev.to_fc_bytes().expect("hdr bytes"));
    }
}
