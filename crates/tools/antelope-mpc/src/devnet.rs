//! Deterministic in-process Savanna BFT chain generator with real BLS12-381 Quorum Certificates,
//! action-receipt Merkle trees, and two-step [`SavannaActionProof`] construction.
//!
//! Powers both E2E verification tests and the `antelope-mpc sign-demo` CLI without needing a
//! running full node.

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

use antelope_crypto::{MerkleTree, PrivateKey, SavannaMerkle, bls_aggregate_signatures, bls_sign};
use antelope_finality::{
    BlsSecretKey, FinalizerAuthority, FinalizerPolicy, LIGHT_HEADER_PROTOCOL_VERSION_MAJOR,
    LIGHT_HEADER_PROTOCOL_VERSION_MINOR, NextHeaderBuildInput, QcClaim, SavannaActionProof,
    SavannaBlockHeaderState,
};
use antelope_primitives::{
    Action, ActionReceipt, BlockExtension, BlockHeader, BlockSigningAuthority,
    BlockSigningAuthorityV0, BlockSlot, Checksum256, DynamicBitset, FcEncode, FinalityExtension,
    FinalityLeafNode, HeaderExtension, IncrementalMerkleTree, KeyWeight, Name, PermissionLevel,
    ProducerAuthority, ProducerAuthoritySchedule, Qc, QcSig, QuorumCertificateExtension,
    SavannaValidState, SignedBlock, SignedBlockHeader, TimingSpec, VarUint32, WireBlsSignature,
    WirePublicKey,
};

use crate::error::{MpcError, MpcResult};
use crate::observer::{
    DEFAULT_MPC_CONTRACT, DEFAULT_SIGN_ACTION, SignActionPayload, SignRequestProofEnvelope,
};

/// A produced block in [`SavannaDevnet`] along with its raw `fc::raw` `SignedBlock` bytes and
/// proof construction metadata.
#[derive(Debug, Clone)]
pub struct DevnetBlock {
    /// Block height.
    pub block_num: u32,
    /// Raw `fc::raw`-encoded [`SignedBlock`] accepted by `CoreSavannaLightClient`.
    pub raw_signed_block: Vec<u8>,
    /// Cumulative `validation_tree` frontier immediately BEFORE appending this block's leaf.
    pub pre_validation_tree: IncrementalMerkleTree,
    /// Finality leaf committed for this block.
    pub finality_leaf: FinalityLeafNode,
    /// Executed `(Action, return_value, ActionReceipt, receipt_digest)` tuples in order.
    pub actions: Vec<(Action, Vec<u8>, ActionReceipt, Checksum256)>,
}

/// Deterministic in-process Savanna chain producing real BLS12-381 Strong QCs and
/// [`SavannaActionProof`] envelopes.
pub struct SavannaDevnet {
    /// Pinned chain ID.
    pub chain_id: Checksum256,
    /// Chain timing (`ANTELOPE_500MS`).
    pub timing: TimingSpec,
    /// Initial bootstrap JSON envelope matching `/v1/chain/get_light_bootstrap`.
    pub genesis_bootstrap_json: String,
    head_state: SavannaBlockHeaderState,
    valid_state: SavannaValidState,
    fin_sks: Vec<BlsSecretKey>,
    prod_sks: BTreeMap<Name, PrivateKey>,
    next_slot: u32,
    next_global_seq: u64,
    recv_seqs: BTreeMap<Name, u64>,
    blocks: BTreeMap<u32, DevnetBlock>,
}

impl SavannaDevnet {
    /// Creates a new Savanna devnet starting at genesis block `#100` with 3 BLS12-381 finalizers
    /// (`threshold = 2`) and 2 K1 block producers (`proda`, `prodb`).
    pub fn new(chain_id: Checksum256) -> MpcResult<Self> {
        let timing = TimingSpec::ANTELOPE_500MS;
        let sk_a = PrivateKey::from_k1_bytes([0x31u8; 32])
            .map_err(|e| MpcError::Protocol(format!("producer key A: {e}")))?;
        let sk_b = PrivateKey::from_k1_bytes([0x32u8; 32])
            .map_err(|e| MpcError::Protocol(format!("producer key B: {e}")))?;
        let prod_a = Name::from_str("proda").expect("valid static name");
        let prod_b = Name::from_str("prodb").expect("valid static name");

        let fin_sks: Vec<BlsSecretKey> = (1u8..=3)
            .map(|i| {
                BlsSecretKey::from_seed(&[i.wrapping_mul(29); 32])
                    .map_err(|e| MpcError::Protocol(format!("finalizer key {i}: {e}")))
            })
            .collect::<MpcResult<Vec<_>>>()?;

        let fin_pol = FinalizerPolicy {
            generation: 1,
            threshold: 2,
            finalizers: fin_sks
                .iter()
                .enumerate()
                .map(|(i, sk)| FinalizerAuthority {
                    description: format!("devnet-fin-{i}"),
                    weight: 1,
                    public_key: sk.public_key(),
                })
                .collect(),
        };

        let mk_prod = |name: Name, pk: WirePublicKey| ProducerAuthority {
            producer_name: name,
            authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                threshold: 1,
                keys: vec![KeyWeight { key: pk, weight: 1 }],
            }),
        };
        let schedule = ProducerAuthoritySchedule {
            version: 1,
            producers: vec![
                mk_prod(prod_a, sk_a.public_key()),
                mk_prod(prod_b, sk_b.public_key()),
            ],
        };

        let mut prev_id = [0u8; 32];
        prev_id[0..4].copy_from_slice(&99u32.to_be_bytes());
        let gen_fin_ext = FinalityExtension {
            qc_claim: antelope_primitives::QcClaim {
                block_num: 100,
                is_strong_qc: false,
            },
            new_finalizer_policy_diff: Some(
                FinalizerPolicy::default()
                    .create_diff(&fin_pol)
                    .map_err(|e| MpcError::Protocol(e.to_string()))?,
            ),
            new_proposer_policy_diff: None,
        };
        let gen_header = BlockHeader {
            timestamp: BlockSlot(100),
            producer: prod_a,
            confirmed: 0,
            previous: Checksum256(prev_id),
            transaction_mroot: Checksum256::ZERO,
            action_mroot: Checksum256::ZERO,
            schedule_version: 1,
            new_producers: None,
            header_extensions: vec![
                HeaderExtension::Finality(gen_fin_ext)
                    .to_extension()
                    .map_err(|e| MpcError::Protocol(e.to_string()))?,
            ],
        };

        let head_state =
            SavannaBlockHeaderState::from_savanna_genesis(gen_header, BTreeSet::new(), schedule)
                .map_err(|e| MpcError::Protocol(e.to_string()))?;
        let gen_leaf = FinalityLeafNode {
            major_version: LIGHT_HEADER_PROTOCOL_VERSION_MAJOR,
            minor_version: LIGHT_HEADER_PROTOCOL_VERSION_MINOR,
            block_num: 100,
            timestamp: BlockSlot(100),
            parent_timestamp: BlockSlot(0),
            finality_digest: head_state.strong_digest(),
            action_mroot: Checksum256::ZERO,
        };
        let mut tree = IncrementalMerkleTree::default();
        tree.append(
            gen_leaf
                .digest()
                .map_err(|e| MpcError::Protocol(e.to_string()))?,
        );
        let valid_state = SavannaValidState {
            validation_mroots: vec![tree.root()],
            validation_tree: tree,
        };

        let bootstrap_envelope = serde_json::json!({
            "chain_id": chain_id.to_string(),
            "block_num": head_state.block_num(),
            "block_id": head_state.block_id().to_string(),
            "last_irreversible_block_num": head_state.last_final_block_num(),
            "timing_spec": timing,
            "bootstrap": head_state.to_bootstrap(),
        });
        let genesis_bootstrap_json = serde_json::to_string(&bootstrap_envelope)
            .map_err(|e| MpcError::Encoding(e.to_string()))?;

        let mut prod_sks = BTreeMap::new();
        prod_sks.insert(prod_a, sk_a);
        prod_sks.insert(prod_b, sk_b);

        Ok(Self {
            chain_id,
            timing,
            genesis_bootstrap_json,
            head_state,
            valid_state,
            fin_sks,
            prod_sks,
            next_slot: 101,
            next_global_seq: 1,
            recv_seqs: BTreeMap::new(),
            blocks: BTreeMap::new(),
        })
    }

    /// Current head block number.
    #[must_use]
    pub fn head_block_num(&self) -> u32 {
        self.head_state.block_num()
    }

    /// Current last irreversible block number.
    #[must_use]
    pub fn lib(&self) -> u32 {
        self.head_state.last_final_block_num()
    }

    /// Helper creating a canonical `mpc.signer::sign` [`Action`].
    pub fn build_sign_action(payload: &SignActionPayload) -> MpcResult<Action> {
        let contract = Name::from_str(DEFAULT_MPC_CONTRACT).expect("valid static name");
        let action_name = Name::from_str(DEFAULT_SIGN_ACTION).expect("valid static name");
        Ok(Action {
            account: contract,
            name: action_name,
            authorization: vec![PermissionLevel {
                actor: payload.caller,
                permission: Name::from_str("active").expect("valid static name"),
            }],
            data: payload.to_fc_bytes()?,
        })
    }

    /// Produces the next Savanna block containing `actions`.
    ///
    /// When `attach_strong_qc_on_parent` is `true` (and parent is beyond genesis), attaches a real
    /// 2-of-3 BLS12-381 Strong QC certifying `parent` so Savanna 2-chain finality advances LIB!
    pub fn produce_block(
        &mut self,
        actions: Vec<(Action, Vec<u8>)>,
        attach_strong_qc_on_parent: bool,
    ) -> MpcResult<DevnetBlock> {
        let slot = BlockSlot(self.next_slot);
        self.next_slot += 1;

        let producer = self
            .head_state
            .producer_for_block_at(slot, &self.timing)
            .map_err(|e| MpcError::Protocol(e.to_string()))?
            .producer_name;
        let prod_sk = self
            .prod_sks
            .get(&producer)
            .ok_or_else(|| MpcError::Protocol(format!("missing devnet key for {producer}")))?;

        let qc_opt = if attach_strong_qc_on_parent && self.head_state.block_num() > 100 {
            Some(self.make_strong_qc(
                self.head_state.block_num(),
                &self.head_state.strong_digest(),
            )?)
        } else {
            None
        };
        let qc_claim = qc_opt
            .as_ref()
            .map(|q| QcClaim::from(q.to_qc_claim()))
            .unwrap_or_else(|| self.head_state.latest_qc_claim());
        let f_mroot = self
            .head_state
            .finality_mroot_claim_for(&self.valid_state, qc_claim)
            .map_err(|e| MpcError::Protocol(e.to_string()))?;

        let applied = self
            .head_state
            .build_next_header_state(
                NextHeaderBuildInput {
                    timestamp: slot,
                    producer,
                    transaction_mroot: Checksum256::ZERO,
                    qc_claim,
                    finality_mroot_claim: f_mroot,
                    new_protocol_feature_activations: Vec::new(),
                    new_proposer_policy: None,
                    new_finalizer_policy: None,
                },
                &self.timing,
            )
            .map_err(|e| MpcError::Protocol(e.to_string()))?;

        let prod_sig = prod_sk
            .sign_digest(&applied.block_id)
            .map_err(|e| MpcError::Protocol(e.to_string()))?;

        let mut block_extensions = Vec::new();
        if let Some(qc) = qc_opt {
            block_extensions.push(
                BlockExtension::QuorumCertificate(Box::new(QuorumCertificateExtension { qc }))
                    .to_extension()
                    .map_err(|e| MpcError::Protocol(e.to_string()))?,
            );
        }
        let sb = SignedBlock {
            signed_header: SignedBlockHeader {
                header: applied.state.header().clone(),
                producer_signature: prod_sig,
            },
            transactions: Vec::new(),
            block_extensions,
        };
        let raw_signed_block = sb
            .to_fc_bytes()
            .map_err(|e| MpcError::Encoding(e.to_string()))?;

        // Build canonical ActionReceipts + Savanna action_mroot for this block.
        let mut recorded = Vec::with_capacity(actions.len());
        let mut receipt_digests = Vec::with_capacity(actions.len());
        for (act, ret_val) in actions {
            let act_digest = act
                .digest(&ret_val)
                .map_err(|e| MpcError::Encoding(e.to_string()))?;
            let gseq = self.next_global_seq;
            self.next_global_seq += 1;
            let rseq_entry = self.recv_seqs.entry(act.account).or_insert(0);
            *rseq_entry += 1;
            let rseq = *rseq_entry;
            let mut auth_sequence = BTreeMap::new();
            for perm in &act.authorization {
                auth_sequence.insert(perm.actor, gseq);
            }
            let receipt = ActionReceipt {
                receiver: act.account,
                act_digest,
                global_sequence: gseq,
                recv_sequence: rseq,
                auth_sequence,
                code_sequence: VarUint32(1),
                abi_sequence: VarUint32(1),
            };
            let digest = receipt
                .digest_savanna(act.account, act.name)
                .map_err(|e| MpcError::Encoding(e.to_string()))?;
            receipt_digests.push(digest);
            recorded.push((act, ret_val, receipt, digest));
        }

        let action_mroot = if receipt_digests.is_empty() {
            Checksum256::ZERO
        } else {
            SavannaMerkle.root(&receipt_digests)
        };
        let pre_validation_tree = self.valid_state.validation_tree.clone();
        let finality_leaf = FinalityLeafNode::new(
            applied.block_num,
            slot,
            self.head_state.timestamp(),
            applied.strong_digest,
            action_mroot,
        );
        let next_valid = self
            .valid_state
            .advance(
                self.head_state.last_final_block_num(),
                applied.new_lib,
                &finality_leaf,
            )
            .map_err(|e| MpcError::Protocol(e.to_string()))?;

        self.head_state = applied.state;
        self.valid_state = next_valid;

        let block = DevnetBlock {
            block_num: applied.block_num,
            raw_signed_block,
            pre_validation_tree,
            finality_leaf,
            actions: recorded,
        };
        self.blocks.insert(block.block_num, block.clone());
        Ok(block)
    }

    /// Builds a complete [`SignRequestProofEnvelope`] for `action_index` inside `block_num`.
    pub fn build_sign_proof_envelope(
        &self,
        block_num: u32,
        action_index: usize,
    ) -> MpcResult<SignRequestProofEnvelope> {
        let block = self
            .blocks
            .get(&block_num)
            .ok_or_else(|| MpcError::Protocol(format!("unknown devnet block #{block_num}")))?;
        let digests: Vec<Checksum256> = block.actions.iter().map(|(_, _, _, d)| *d).collect();
        let action_proof = SavannaMerkle::generate_inclusion_proof(&digests, action_index)
            .ok_or_else(|| {
                MpcError::Protocol(format!(
                    "action_index {action_index} out of range for block #{block_num}"
                ))
            })?;
        let (action, return_value, receipt, receipt_digest) = &block.actions[action_index];
        Ok(SignRequestProofEnvelope {
            chain_id: self.chain_id,
            action: action.clone(),
            return_value: return_value.clone(),
            receipt: receipt.clone(),
            proof: SavannaActionProof {
                finality_leaf: block.finality_leaf,
                pre_validation_tree: block.pre_validation_tree.clone(),
                receipt_digest: *receipt_digest,
                action_proof,
            },
        })
    }

    fn make_strong_qc(&self, block_num: u32, digest: &Checksum256) -> MpcResult<Qc> {
        let mut bits = DynamicBitset::new(3);
        bits.set(0, true);
        bits.set(1, true);
        let s0 = bls_sign(self.fin_sks[0].as_bytes(), digest.as_bytes())
            .map_err(|e| MpcError::Protocol(e.to_string()))?;
        let s1 = bls_sign(self.fin_sks[1].as_bytes(), digest.as_bytes())
            .map_err(|e| MpcError::Protocol(e.to_string()))?;
        let agg =
            bls_aggregate_signatures(&[s0, s1]).map_err(|e| MpcError::Protocol(e.to_string()))?;
        Ok(Qc {
            block_num,
            active_policy_sig: QcSig {
                strong_votes: Some(bits),
                weak_votes: None,
                sig: WireBlsSignature::from(agg),
            },
            pending_policy_sig: None,
        })
    }
}
