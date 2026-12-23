//! Adversarial security & bit-exact consensus parity tests for off-thread transaction
//! ECDSA signature pre-recovery (`PreRecoveredTx`, `PreRecoveredBlock`, `PreRecoveryPool`).
//!
//! Verifies:
//! 1. Bit-exact `action_mroot`, `TransactionTrace`, `ShipBlockDeltas`, and `BlockWriteSet`
//!    parity between `apply_block_detailed` and `apply_block_detailed_with_hints` across
//!    single-tx (uncompressed, zlib-compressed, context-free data) and 50-tx parallel-pool blocks.
//! 2. Fail-closed cryptographic binding against:
//!    - wrong `chain_id` (including cross-chain replay attack where forged tx carries a valid
//!      signature under the wrong chain ID),
//!    - tampered signature bytes after pre-recovery,
//!    - tampered `packed_trx` payload / `packed_context_free_data` after pre-recovery,
//!    - cryptographically valid but non-canonical K1 secp256k1 signature (high-S malleation),
//!    - mismatched `allow_wallet_keys` / `ChainSpec.extensions.key_types` flag (`EM`, `ED`, `TR`),
//!    - empty, partial, and reordered `PreRecoveredBlock` hints.
//! 3. `produce_block_with_pre_recovered` and `push_transaction_speculative_pre_recovered` parity
//!    and fail-closed tamper rejection.
//! 4. Mixed classical (`K1`) + post-quantum (`ML-DSA-87`) block fallback: pool pre-recovers K1
//!    entries while PQ entries cleanly fall back to live state `resolve_transaction_keys_for_spec`.

use std::collections::BTreeSet;
use std::str::FromStr;
use std::sync::Arc;

use antelope_chain::{
    ACCOUNT_FLAG_PRIVILEGED, Authority, ChainController, ChainError, ChainPermissionRow,
    EOSIO_ACCOUNT, ExecutionTier, PreRecoveredBlock, PreRecoveredTx, PreRecoveryPool,
    ProduceBlockRequest, ProtocolFeature, SavannaChainController, TransactionTrace,
    packed_transaction_sha256, put_chain_permission, well_known_name,
};
use antelope_crypto::{
    CanonicalCheckMode, LocalKeyStore, MlDsaSecretKey, PrivateKey, ed25519_public_key_from_seed,
    is_canonical_k1, mldsa_key_hint, mldsa_sign, recover_em, recover_k1, sign_ed_wire,
    sign_em_compact, sign_k1_compact,
};
use antelope_finality::{
    AggregatingQc, BlsSecretKey, FinalityCore, FinalizerAuthority, FinalizerPolicy,
    SavannaBootstrapState, VerifiedQcProof, VoteIngestOutcome, VoteMessage, bls_sign_vote,
    verify_qc_returning_proof,
};
use antelope_primitives::{
    Action, BlockHeader, BlockSigningAuthority, BlockSigningAuthorityV0, BlockSlot, ChainSpec,
    Checksum256, CompressionType, FcDecode, FcEncode, FcWriter, FinalityExtension,
    FinalityLeafNode, ForkExtensions, HeaderExtension, IdentitySpec, IncrementalMerkleTree,
    KeyWeight, Name, NetworkSpec, PackedTransaction, PermissionLevel, ProducerAuthority,
    ProducerAuthoritySchedule, ProposerPolicy, Qc, QcClaim, SignedBlock, SignedTransaction,
    TimingSpec, Transaction, TransactionHeader, TransactionReceiptTrx, VarUint32, WireBlsPublicKey,
    WirePublicKey, WireSignature,
};
use antelope_state::backend::FinalizedBackend;
use antelope_state::types::{
    AccountMetadataRow, AccountRow, ActivatedProtocolFeature, BlockSummaryRow, ChainConfig,
    DynamicGlobalPropertyRow, ElasticLimitParameters, GlobalPropertyRow, ProtocolStateRow, Ratio,
    ResourceLimitsConfigRow, ResourceLimitsRow, ResourceLimitsStateRow, ResourceUsageRow,
    UsageAccumulator, WasmConfig as StateWasmConfig,
};
use antelope_state::{ChainState, MemBackend, ReversibleLimits, SINGLETON_KEY, StorageSlot};

const PROPER_SVNN_SCHEDULE_VERSION: u32 = 1u32 << 31;
const FINALIZER_COUNT: usize = 5;
const FINALIZER_THRESHOLD: u64 = 4;

fn n(s: &str) -> Name {
    Name::from_str(s).expect("valid Antelope name")
}

/// Minimal valid MVP WASM contract whose `apply(receiver, code, action)` returns immediately.
fn build_noop_wasm() -> Vec<u8> {
    let mut wasm = vec![0x00, b'a', b's', b'm', 0x01, 0x00, 0x00, 0x00];
    // Type section: 1 type (i64, i64, i64) -> ()
    wasm.extend_from_slice(&[1, 7, 1, 0x60, 3, 0x7E, 0x7E, 0x7E, 0]);
    // Function section: 1 func of type 0
    wasm.extend_from_slice(&[3, 2, 1, 0]);
    // Memory section: 1 memory min=1 max=1
    wasm.extend_from_slice(&[5, 4, 1, 1, 1, 1]);
    // Export section: memory + apply (18 bytes)
    wasm.extend_from_slice(&[
        7, 18, 2, 6, b'm', b'e', b'm', b'o', b'r', b'y', 2, 0, 5, b'a', b'p', b'p', b'l', b'y', 0,
        0,
    ]);
    // Code section: empty body
    wasm.extend_from_slice(&[10, 4, 1, 2, 0, 0x0B]);
    wasm
}

struct TestKeys {
    prod_sk: PrivateKey,
    prod_pk: WirePublicKey,
    user_k1_sk_bytes: [u8; 32],
    user_k1_sk: PrivateKey,
    user_k1_pk: WirePublicKey,
    user_r1_sk: PrivateKey,
    user_r1_pk: WirePublicKey,
    user_em_sk_bytes: [u8; 32],
    user_em_pk: WirePublicKey,
    user_ed_seed: [u8; 32],
    user_ed_pk: WirePublicKey,
    user_mldsa_sk: MlDsaSecretKey,
    user_mldsa_pk: WirePublicKey,
    finalizer_keys: Vec<BlsSecretKey>,
}

impl TestKeys {
    fn new() -> Self {
        let prod_sk = PrivateKey::from_k1_bytes([0x11u8; 32]).expect("prod sk");
        let prod_pk = prod_sk.public_key();
        let user_k1_sk_bytes = [0x22u8; 32];
        let user_k1_sk = PrivateKey::from_k1_bytes(user_k1_sk_bytes).expect("user k1 sk");
        let user_k1_pk = user_k1_sk.public_key();
        let user_r1_sk = PrivateKey::from_r1_bytes([0x33u8; 32]).expect("user r1 sk");
        let user_r1_pk = user_r1_sk.public_key();

        let user_em_sk_bytes = [0x44u8; 32];
        let probe = Checksum256([0x55u8; 32]);
        let em_sig = sign_em_compact(&user_em_sk_bytes, &probe).expect("sign em");
        let em_pk_bytes = recover_em(&probe, &em_sig).expect("recover em");
        let user_em_pk = WirePublicKey::Em(em_pk_bytes);

        let user_ed_seed = [0x66u8; 32];
        let user_ed_pk = WirePublicKey::Ed(ed25519_public_key_from_seed(&user_ed_seed));

        let user_mldsa_sk = MlDsaSecretKey::generate_from_seed(&[0x77u8; 32]);
        let user_mldsa_pk = WirePublicKey::MlDsa(Box::new(*user_mldsa_sk.public_key().as_bytes()));

        let finalizer_keys = (0..FINALIZER_COUNT)
            .map(|i| {
                let seed = format!("antelope-prerecover-fin-seed-{i:04}-pad-000000000000");
                BlsSecretKey::from_seed(seed.as_bytes()).expect("bls sk")
            })
            .collect();

        Self {
            prod_sk,
            prod_pk,
            user_k1_sk_bytes,
            user_k1_sk,
            user_k1_pk,
            user_r1_sk,
            user_r1_pk,
            user_em_sk_bytes,
            user_em_pk,
            user_ed_seed,
            user_ed_pk,
            user_mldsa_sk,
            user_mldsa_pk,
            finalizer_keys,
        }
    }

    fn block_signer(&self) -> LocalKeyStore {
        let mut ks = LocalKeyStore::new();
        ks.insert_block_key(self.prod_sk.clone());
        ks
    }

    fn finalizer_policy(&self) -> FinalizerPolicy {
        FinalizerPolicy {
            generation: 1,
            threshold: FINALIZER_THRESHOLD,
            finalizers: self
                .finalizer_keys
                .iter()
                .enumerate()
                .map(|(i, sk)| FinalizerAuthority {
                    description: format!("fin-{i}"),
                    weight: 1,
                    public_key: sk.public_key(),
                })
                .collect(),
        }
    }
}

fn make_spec(chain_id: Checksum256, key_types: Vec<String>) -> ChainSpec {
    ChainSpec {
        network: NetworkSpec {
            name: "prerecover-test".into(),
            chain_id,
        },
        timing: TimingSpec {
            block_interval_ms: 200,
            epoch_ms: 1_735_689_600_000,
            blocks_per_round: 30,
        },
        identity: IdentitySpec {
            system_account: EOSIO_ACCOUNT,
            system_account_prefix: "eosio.".into(),
            default_key_prefix: "EOS".into(),
        },
        extensions: ForkExtensions {
            key_types,
            ..ForkExtensions::default()
        },
    }
}

fn single_key_auth(pk: WirePublicKey) -> Authority {
    Authority {
        threshold: 1,
        keys: vec![KeyWeight { key: pk, weight: 1 }],
        accounts: vec![],
        waits: vec![],
    }
}

fn seed_account<B: FinalizedBackend>(
    state: &mut ChainState<B>,
    name: Name,
    pk: &WirePublicKey,
    privileged: bool,
) {
    state
        .put_account(&AccountRow {
            name: name.as_u64(),
            creation_date: 1000,
            abi: vec![],
        })
        .expect("put account");
    state
        .put_account_metadata(&AccountMetadataRow {
            name: name.as_u64(),
            recv_sequence: 0,
            auth_sequence: 0,
            code_sequence: 0,
            abi_sequence: 0,
            code_hash: [0u8; 32],
            last_code_update: 0,
            flags: if privileged {
                ACCOUNT_FLAG_PRIVILEGED
            } else {
                0
            },
            vm_type: 0,
            vm_version: 0,
        })
        .expect("put account metadata");
    put_chain_permission(
        state,
        &ChainPermissionRow {
            owner: name.as_u64(),
            name: well_known_name("owner").as_u64(),
            parent: 0,
            last_updated: 0,
            last_used: 0,
            auth: single_key_auth(pk.clone()),
        },
    )
    .expect("put owner permission");
    state
        .put_permission_usage(name.as_u64(), well_known_name("owner").as_u64(), 0)
        .expect("put owner usage");
    put_chain_permission(
        state,
        &ChainPermissionRow {
            owner: name.as_u64(),
            name: well_known_name("active").as_u64(),
            parent: well_known_name("owner").as_u64(),
            last_updated: 0,
            last_used: 0,
            auth: single_key_auth(pk.clone()),
        },
    )
    .expect("put active permission");
    state
        .put_permission_usage(name.as_u64(), well_known_name("active").as_u64(), 0)
        .expect("put active usage");
    state
        .put_resource_limits(&ResourceLimitsRow {
            owner: name.as_u64(),
            net_weight: -1,
            cpu_weight: -1,
            ram_bytes: -1,
        })
        .expect("put resource limits");
    state
        .put_resource_usage(&ResourceUsageRow {
            owner: name.as_u64(),
            net_usage: UsageAccumulator {
                last_ordinal: 0,
                value_ex: 0,
                consumed: 0,
            },
            cpu_usage: UsageAccumulator {
                last_ordinal: 0,
                value_ex: 0,
                consumed: 0,
            },
            ram_usage: 0,
        })
        .expect("put resource usage");
}

fn encode_v8_savanna_state_bytes(
    bootstrap: &SavannaBootstrapState,
    genesis_block_num: u32,
) -> Vec<u8> {
    let mut bs = FcWriter::new();
    bs.write_u8(0); // bs_l: None
    bs.write_u8(1); // bs: Some
    bootstrap.block_id.fc_encode(&mut bs).expect("encode");
    bootstrap.header.fc_encode(&mut bs).expect("encode");
    bs.write_u8(1); // activated_protocol_features
    bs.write_varuint32(bootstrap.activated_protocol_features.len() as u32);
    for d in &bootstrap.activated_protocol_features {
        d.fc_encode(&mut bs).expect("encode");
    }
    let links = bootstrap.core.links().to_vec();
    bs.write_varuint32(links.len() as u32);
    for l in &links {
        bs.write_raw(&l.source_block_num.to_le_bytes());
        bs.write_raw(&l.target_block_num.to_le_bytes());
        bs.write_u8(u8::from(l.is_strong));
    }
    let refs = bootstrap.core.refs().to_vec();
    bs.write_varuint32(refs.len() as u32);
    for r in &refs {
        r.block_id.fc_encode(&mut bs).expect("encode");
        r.timestamp.fc_encode(&mut bs).expect("encode");
        r.finality_digest.fc_encode(&mut bs).expect("encode");
        bs.write_raw(&r.active_policy_generation.to_le_bytes());
        bs.write_raw(&r.pending_policy_generation.to_le_bytes());
    }
    bootstrap
        .core
        .genesis_timestamp()
        .fc_encode(&mut bs)
        .expect("encode");

    bs.write_u8(1); // active_finalizer_policy
    bs.write_raw(&bootstrap.active_finalizer_policy.generation.to_le_bytes());
    bs.write_raw(&bootstrap.active_finalizer_policy.threshold.to_le_bytes());
    bs.write_varuint32(bootstrap.active_finalizer_policy.finalizers.len() as u32);
    for f in &bootstrap.active_finalizer_policy.finalizers {
        bs.write_str(&f.description).expect("encode");
        bs.write_raw(&f.weight.to_le_bytes());
        WireBlsPublicKey(*f.public_key.as_bytes())
            .fc_encode(&mut bs)
            .expect("encode");
    }
    bs.write_u8(1); // active_proposer_policy
    bootstrap
        .active_proposer_policy
        .fc_encode(&mut bs)
        .expect("encode");
    bs.write_u8(0); // latest_proposed_proposer_policy
    bs.write_u8(0); // latest_pending_proposer_policy
    bs.write_varuint32(0); // proposed_finalizer_policies
    bs.write_u8(0); // pending_finalizer_policy
    bs.write_u8(0); // latest_qc_claim_block_active_finalizer_policy
    bs.write_raw(&bootstrap.finalizer_policy_generation.to_le_bytes());
    bootstrap
        .last_pending_finalizer_policy_digest
        .fc_encode(&mut bs)
        .expect("encode");
    bootstrap
        .last_pending_finalizer_policy_start_timestamp
        .fc_encode(&mut bs)
        .expect("encode");

    let mut tree = IncrementalMerkleTree::default();
    let genesis_leaf = FinalityLeafNode::new(
        genesis_block_num,
        bootstrap.header.timestamp,
        BlockSlot::new(0),
        Checksum256::ZERO,
        Checksum256::ZERO,
    );
    tree.append(genesis_leaf.digest().expect("leaf digest"));
    let root = tree.root();
    bs.write_u8(1); // valid: Some
    tree.fc_encode(&mut bs).expect("encode");
    bs.write_varuint32(1);
    root.fc_encode(&mut bs).expect("encode");
    bs.into_bytes()
}

fn build_controller(
    spec: &ChainSpec,
    keys: &TestKeys,
    extra_accounts: &[(Name, WirePublicKey)],
) -> SavannaChainController<MemBackend> {
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    let genesis_block_num = 100u32;
    let genesis_slot = BlockSlot::new(10_000);
    let chain_id = spec.network.chain_id;
    let fin_policy = keys.finalizer_policy();
    let fin_policy_digest = fin_policy.digest().expect("policy digest");
    let prod_auth = ProducerAuthority {
        producer_name: n("prod.a"),
        authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
            threshold: 1,
            keys: vec![KeyWeight {
                key: keys.prod_pk.clone(),
                weight: 1,
            }],
        }),
    };
    let active_proposer_policy = ProposerPolicy {
        proposal_time: genesis_slot,
        proposer_schedule: ProducerAuthoritySchedule {
            version: 1,
            producers: vec![prod_auth],
        },
    };
    let mut prev_99 = [0u8; 32];
    prev_99[0..4].copy_from_slice(&99u32.to_be_bytes());
    let genesis_header = BlockHeader {
        timestamp: genesis_slot,
        producer: n("prod.a"),
        confirmed: 0,
        previous: Checksum256::from_bytes(prev_99),
        transaction_mroot: Checksum256::ZERO,
        action_mroot: Checksum256::ZERO,
        schedule_version: PROPER_SVNN_SCHEDULE_VERSION,
        new_producers: None,
        header_extensions: vec![
            HeaderExtension::Finality(FinalityExtension {
                qc_claim: QcClaim {
                    block_num: genesis_block_num,
                    is_strong_qc: false,
                },
                new_finalizer_policy_diff: None,
                new_proposer_policy_diff: None,
            })
            .to_extension()
            .expect("finality ext"),
        ],
    };
    let genesis_id = genesis_header.block_id().expect("genesis id");
    let core = FinalityCore::create_for_genesis_block(genesis_id, genesis_slot);
    let activated_features = [
        ProtocolFeature::PreactivateFeature,
        ProtocolFeature::OnlyBillFirstAuthorizer,
        ProtocolFeature::ForwardSetcode,
        ProtocolFeature::WtmsigBlockSignatures,
        ProtocolFeature::ActionReturnValue,
        ProtocolFeature::ConfigurableWasmLimits,
        ProtocolFeature::Savanna,
    ];
    let activated_set: BTreeSet<Checksum256> = activated_features
        .iter()
        .map(|f| f.default_digest())
        .collect();
    let bootstrap = SavannaBootstrapState {
        block_id: genesis_id,
        header: genesis_header,
        activated_protocol_features: activated_set,
        core,
        active_finalizer_policy: fin_policy.clone(),
        active_proposer_policy,
        latest_proposed_proposer_policy: None,
        latest_pending_proposer_policy: None,
        proposed_finalizer_policies: vec![],
        pending_finalizer_policy: None,
        latest_qc_claim_block_active_finalizer_policy: None,
        finalizer_policy_generation: fin_policy.generation,
        last_pending_finalizer_policy_digest: fin_policy_digest,
        last_pending_finalizer_policy_start_timestamp: genesis_slot,
    };

    let raw_bs = encode_v8_savanna_state_bytes(&bootstrap, genesis_block_num);
    state
        .put_slot(StorageSlot::BlockState, SINGLETON_KEY.to_vec(), raw_bs)
        .expect("put block_state");
    state
        .put_global_property(&GlobalPropertyRow {
            proposed_schedule_block_num: None,
            proposed_schedule: antelope_state::types::ProducerAuthoritySchedule {
                version: 1,
                producers: vec![],
            },
            configuration: ChainConfig {
                max_block_net_usage: 2_097_152,
                target_block_net_usage_pct: 1_000,
                max_transaction_net_usage: 524_288,
                base_per_transaction_net_usage: 12,
                net_usage_leeway: 500,
                context_free_discount_net_usage_num: 20,
                context_free_discount_net_usage_den: 100,
                max_block_cpu_usage: 200_000,
                target_block_cpu_usage_pct: 1_000,
                max_transaction_cpu_usage: 150_000,
                min_transaction_cpu_usage: 100,
                max_transaction_lifetime: 3_600,
                deferred_trx_expiration_window: 600,
                max_transaction_delay: 3_888_000,
                max_inline_action_size: 524_288,
                max_inline_action_depth: 6,
                max_authority_depth: 6,
                max_action_return_value_size: 256,
            },
            chain_id: *chain_id.as_bytes(),
            wasm_configuration: StateWasmConfig {
                max_mutable_global_bytes: 1024,
                max_table_elements: 1024,
                max_section_elements: 8192,
                max_linear_memory_init: 65_536,
                max_func_local_bytes: 8192,
                max_nested_structures: 1024,
                max_symbol_bytes: 8192,
                max_module_bytes: 20 * 1024 * 1024,
                max_code_bytes: 20 * 1024 * 1024,
                max_pages: 528,
                max_call_depth: 251,
            },
        })
        .expect("put gp");
    state
        .put_protocol_state(&ProtocolStateRow {
            activated_protocol_features: activated_features
                .iter()
                .map(|f| ActivatedProtocolFeature {
                    feature_digest: *f.default_digest().as_bytes(),
                    activation_block_num: genesis_block_num,
                })
                .collect(),
            preactivated_protocol_features: vec![],
            whitelisted_intrinsics: vec![],
            num_supported_key_types: 7,
        })
        .expect("put ps");
    state
        .put_dynamic_global_property(&DynamicGlobalPropertyRow {
            global_action_sequence: 1,
        })
        .expect("put dgp");
    state
        .put_resource_limits_config(&ResourceLimitsConfigRow {
            cpu_limit_parameters: ElasticLimitParameters {
                target: 20_000 * 172_800,
                max: 200_000 * 172_800,
                periods: 172_800,
                max_multiplier: 1000,
                contract_rate: Ratio {
                    numerator: 99,
                    denominator: 100,
                },
                expand_rate: Ratio {
                    numerator: 1000,
                    denominator: 999,
                },
            },
            net_limit_parameters: ElasticLimitParameters {
                target: 104_857 * 172_800,
                max: 4_194_304 * 172_800,
                periods: 172_800,
                max_multiplier: 1000,
                contract_rate: Ratio {
                    numerator: 99,
                    denominator: 100,
                },
                expand_rate: Ratio {
                    numerator: 1000,
                    denominator: 999,
                },
            },
            account_cpu_usage_average_window: 172_800,
            account_net_usage_average_window: 172_800,
        })
        .expect("put rl cfg");
    state
        .put_resource_limits_state(&ResourceLimitsStateRow {
            average_block_net_usage: UsageAccumulator {
                last_ordinal: genesis_block_num,
                value_ex: 0,
                consumed: 0,
            },
            average_block_cpu_usage: UsageAccumulator {
                last_ordinal: genesis_block_num,
                value_ex: 0,
                consumed: 0,
            },
            pending_net_usage: 0,
            pending_cpu_usage: 0,
            total_net_weight: 1_000_000,
            total_cpu_weight: 1_000_000,
            total_ram_bytes: 64 * 1024 * 1024,
            virtual_net_limit: 4_194_304 * 172_800,
            virtual_cpu_limit: 200_000 * 172_800,
        })
        .expect("put rl state");
    state
        .put_block_summary(
            genesis_block_num as u16,
            &BlockSummaryRow {
                block_id: *genesis_id.as_bytes(),
            },
        )
        .expect("put block_summary");

    seed_account(&mut state, EOSIO_ACCOUNT, &keys.prod_pk, true);
    seed_account(&mut state, n("eosio.prods"), &keys.prod_pk, false);
    seed_account(&mut state, n("prod.a"), &keys.prod_pk, false);
    seed_account(&mut state, n("alice"), &keys.user_k1_pk, false);
    seed_account(&mut state, n("bob"), &keys.user_r1_pk, false);
    seed_account(&mut state, n("noop.ctr"), &keys.user_k1_pk, false);
    for (acct, pk) in extra_accounts {
        seed_account(&mut state, *acct, pk, false);
    }

    let mut ctrl = SavannaChainController::from_chain_state_with_tier(
        spec.clone(),
        state,
        ExecutionTier::Wasmi,
    )
    .expect("bootstrap controller");
    // The default wall-clock limit for one transaction is 30 ms. A debug build on a busy CI
    // runner can exceed that for an ordinary transaction, which then fails or is left out of the
    // block (issue #164). Tests here that are about deadlines set their own in the request; for
    // the rest, only the chain's own `max_transaction_cpu_usage` should apply.
    ctrl.set_max_transaction_time_us(30_000_000);
    ctrl
}

fn mk_setcode_action(account: Name, wasm: &[u8]) -> Action {
    let mut w = antelope_primitives::FcWriter::new();
    account.fc_encode(&mut w).unwrap();
    0u8.fc_encode(&mut w).unwrap();
    0u8.fc_encode(&mut w).unwrap();
    w.write_bytes(wasm).unwrap();
    Action {
        account: EOSIO_ACCOUNT,
        name: well_known_name("setcode"),
        authorization: vec![PermissionLevel {
            actor: account,
            permission: well_known_name("active"),
        }],
        data: w.into_bytes(),
    }
}

fn build_trx(
    ctrl: &SavannaChainController<MemBackend>,
    spec: &ChainSpec,
    actions: Vec<Action>,
) -> Transaction {
    let head_id = ctrl.header_state().block_id();
    let head_slot = ctrl.header_state().timestamp();
    let head_sec = spec.timing.slot_to_timestamp_ms(head_slot).expect("ms") / 1000;
    let exp = u32::try_from((head_sec + 600).max(0)).expect("exp");
    let mut header = TransactionHeader {
        expiration: exp,
        ref_block_num: 0,
        ref_block_prefix: 0,
        max_net_usage_words: VarUint32(0),
        max_cpu_usage_ms: 0,
        delay_sec: VarUint32(0),
    };
    header.set_reference_block(&head_id);
    Transaction {
        header,
        context_free_actions: vec![],
        actions,
        transaction_extensions: vec![],
    }
}

fn sign_and_pack(
    trx: Transaction,
    chain_id: &Checksum256,
    signers: &[&PrivateKey],
    cfd: Vec<Vec<u8>>,
    compression: CompressionType,
) -> PackedTransaction {
    let digest = trx.sig_digest(chain_id, &cfd).expect("sig digest");
    let signatures = signers
        .iter()
        .map(|sk| sk.sign_digest(&digest).expect("sign"))
        .collect();
    PackedTransaction::from_signed_transaction(
        &SignedTransaction {
            transaction: trx,
            signatures,
            context_free_data: cfd,
        },
        compression,
    )
    .expect("pack")
}

fn build_strong_qc_with_proof(
    ctrl: &SavannaChainController<MemBackend>,
    keys: &TestKeys,
) -> (Qc, VerifiedQcProof) {
    let hs = ctrl.header_state();
    let block_num = hs.block_num();
    let block_id = hs.block_id();
    let policies = hs.get_finalizer_policies(block_num).expect("policies");
    let mut agg = AggregatingQc::new(
        policies.finality_digest,
        Arc::clone(&policies.active_policy),
        policies.pending_policy.clone(),
    )
    .expect("agg");
    for sk in keys
        .finalizer_keys
        .iter()
        .take(FINALIZER_THRESHOLD as usize)
    {
        let sig = bls_sign_vote(sk, &policies.finality_digest, true).expect("bls sign");
        let vm = VoteMessage {
            block_id,
            strong: true,
            finalizer_key: sk.public_key(),
            sig,
        };
        assert!(matches!(
            agg.ingest_vote(&vm).expect("ingest"),
            VoteIngestOutcome::Accepted { .. }
        ));
    }
    let qc = agg.get_best_qc(block_num).expect("best").expect("quorum");
    let proof = verify_qc_returning_proof(&qc, &policies).expect("qc proof");
    (qc, proof)
}

fn strip_wall_clock_elapsed(traces: &[TransactionTrace]) -> Vec<TransactionTrace> {
    traces
        .iter()
        .cloned()
        .map(|mut tt| {
            for at in &mut tt.action_traces {
                at.elapsed_us = 0;
            }
            tt
        })
        .collect()
}

/// Negates scalar `s` modulo secp256k1 order `n` and flips recovery-id parity, producing a
/// cryptographically valid ECDSA signature that fails Spring's `is_canonical_k1` check!
fn malleate_k1_to_non_canonical(canonical_sig: &[u8; 65]) -> [u8; 65] {
    // secp256k1 order n = FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    const SECP256K1_N: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36,
        0x41, 0x41,
    ];
    let mut out = *canonical_sig;
    // Flip recovery-id parity bit inside `nV = 31 + recid` (`recid in 0..4`).
    let recid = out[0].checked_sub(31).expect("compressed K1 nV >= 31");
    out[0] = 31 + (recid ^ 1);
    // Compute s' = n - s (big-endian subtraction).
    let mut borrow: u16 = 0;
    for i in (0..32).rev() {
        let n_byte = u16::from(SECP256K1_N[i]);
        let s_byte = u16::from(canonical_sig[33 + i]) + borrow;
        if n_byte >= s_byte {
            out[33 + i] = (n_byte - s_byte) as u8;
            borrow = 0;
        } else {
            out[33 + i] = (256 + n_byte - s_byte) as u8;
            borrow = 1;
        }
    }
    assert_eq!(borrow, 0);
    out
}

/// Recomputes `transaction_mroot` and re-signs `block` with `prod_sk` so the block header is
/// cryptographically valid even after mutating a transaction inside `block.transactions`.
fn resign_mutated_block(block: &mut SignedBlock, prod_sk: &PrivateKey) -> Vec<u8> {
    let tx_mroot = block.compute_transaction_mroot().expect("tx_mroot");
    block.signed_header.header.transaction_mroot = tx_mroot;
    let block_id = block.signed_header.header.block_id().expect("block_id");
    block.signed_header.producer_signature = prod_sk.sign_digest(&block_id).expect("sign block");
    block.to_fc_bytes().expect("encode mutated block")
}

fn deploy_noop_contract(
    producer: &mut SavannaChainController<MemBackend>,
    peers: &mut [&mut SavannaChainController<MemBackend>],
    spec: &ChainSpec,
    keys: &TestKeys,
) {
    let signer = keys.block_signer();
    let setcode_trx = build_trx(
        producer,
        spec,
        vec![mk_setcode_action(n("noop.ctr"), &build_noop_wasm())],
    );
    let setcode_pt = sign_and_pack(
        setcode_trx,
        &spec.network.chain_id,
        &[&keys.user_k1_sk],
        vec![],
        CompressionType::None,
    );
    let b = producer
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(producer.header_state().timestamp().as_u32() + 1),
                expected_producer: Some(n("prod.a")),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![setcode_pt],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &signer,
            None,
        )
        .expect("deploy noop.ctr");
    assert_eq!(
        b.detailed.outcome.transactions_applied, 1,
        "setcode rejected: {:?}",
        b.rejected_transactions
    );
    for peer in peers {
        let out = peer
            .apply_block_detailed(&b.raw_signed_block)
            .expect("peer deploy");
        assert_eq!(out.outcome.action_mroot, b.detailed.outcome.action_mroot);
    }
}

#[test]
fn single_tx_and_50tx_parallel_pool_bit_exact_action_mroot_and_trace_parity() {
    let chain_id = Checksum256([0xA1u8; 32]);
    let spec = make_spec(chain_id, vec![]);
    let keys = TestKeys::new();
    let signer = keys.block_signer();
    let pool = PreRecoveryPool::with_default_workers();

    let mut producer = build_controller(&spec, &keys, &[]);
    let mut ctrl_sync = build_controller(&spec, &keys, &[]);
    let mut ctrl_hint = build_controller(&spec, &keys, &[]);
    deploy_noop_contract(
        &mut producer,
        &mut [&mut ctrl_sync, &mut ctrl_hint],
        &spec,
        &keys,
    );

    // 1. Single-tx block with zlib compression + non-empty context-free data.
    let single_trx = build_trx(
        &producer,
        &spec,
        vec![Action {
            account: n("noop.ctr"),
            name: n("ping"),
            authorization: vec![PermissionLevel {
                actor: n("alice"),
                permission: well_known_name("active"),
            }],
            data: b"single-zlib-cfd".to_vec(),
        }],
    );
    let single_pt = sign_and_pack(
        single_trx,
        &chain_id,
        &[&keys.user_k1_sk],
        vec![b"cfd-blob-1".to_vec(), b"cfd-blob-2".to_vec()],
        CompressionType::Zlib,
    );
    let b1 = producer
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(producer.header_state().timestamp().as_u32() + 1),
                expected_producer: Some(n("prod.a")),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![single_pt],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &signer,
            None,
        )
        .expect("produce single-tx block");
    assert_eq!(b1.detailed.outcome.transactions_applied, 1);

    let pre1 = pool
        .pre_recover_block_raw(chain_id, &spec, &b1.raw_signed_block)
        .expect("pre_recover single-tx block");
    assert_eq!(pre1.total_transactions(), 1);
    assert_eq!(pre1.recovered_count(), 1);
    assert_eq!(pre1.block_num(), b1.detailed.outcome.block_num);
    assert_eq!(pre1.block_id(), Some(b1.detailed.outcome.block_id));

    let out_sync1 = ctrl_sync
        .apply_block_detailed(&b1.raw_signed_block)
        .expect("sync single");
    let out_hint1 = ctrl_hint
        .apply_block_detailed_with_hints(&b1.raw_signed_block, None, Some(&pre1))
        .expect("hint single");
    assert_eq!(out_sync1.outcome, out_hint1.outcome);
    assert_eq!(out_sync1.strong_digest, out_hint1.strong_digest);
    assert_eq!(out_sync1.validation_mroot, out_hint1.validation_mroot);
    assert_eq!(
        out_sync1.action_receipt_digests,
        out_hint1.action_receipt_digests
    );
    assert_eq!(
        strip_wall_clock_elapsed(&out_sync1.transaction_traces),
        strip_wall_clock_elapsed(&out_hint1.transaction_traces)
    );
    assert_eq!(out_sync1.ship_deltas, out_hint1.ship_deltas);
    assert_eq!(out_sync1.write_set, out_hint1.write_set);

    // 2. 50-tx block (mixed K1 + R1, mixed uncompressed + zlib) + 4/5 BLS12-381 QC + VerifiedQcProof!
    let (qc, qc_proof) = build_strong_qc_with_proof(&producer, &keys);
    let mut txs_50 = Vec::with_capacity(50);
    for i in 0..50u64 {
        let (actor, sk) = if i % 3 == 0 {
            (n("bob"), &keys.user_r1_sk)
        } else {
            (n("alice"), &keys.user_k1_sk)
        };
        let comp = if i % 2 == 0 {
            CompressionType::None
        } else {
            CompressionType::Zlib
        };
        let trx = build_trx(
            &producer,
            &spec,
            vec![Action {
                account: n("noop.ctr"),
                name: n("batch"),
                authorization: vec![PermissionLevel {
                    actor,
                    permission: well_known_name("active"),
                }],
                data: i.to_le_bytes().to_vec(),
            }],
        );
        txs_50.push(sign_and_pack(trx, &chain_id, &[sk], vec![], comp));
    }
    let b2 = producer
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(producer.header_state().timestamp().as_u32() + 1),
                expected_producer: Some(n("prod.a")),
                qc: Some(qc),
                qc_proof: Some(qc_proof.clone()),
                candidate_transactions: txs_50,
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &signer,
            None,
        )
        .expect("produce 50-tx block");
    assert_eq!(b2.detailed.outcome.transactions_applied, 50);

    let pre2 = pool
        .pre_recover_block_raw(chain_id, &spec, &b2.raw_signed_block)
        .expect("pre_recover 50-tx block");
    assert_eq!(pre2.total_transactions(), 50);
    assert_eq!(pre2.recovered_count(), 50);

    let out_sync2 = ctrl_sync
        .apply_block_detailed(&b2.raw_signed_block)
        .expect("sync 50-tx");
    let out_hint2 = ctrl_hint
        .apply_block_detailed_with_hints(&b2.raw_signed_block, Some(&qc_proof), Some(&pre2))
        .expect("hint 50-tx");
    assert_eq!(out_sync2.outcome, out_hint2.outcome);
    assert_eq!(out_sync2.strong_digest, out_hint2.strong_digest);
    assert_eq!(out_sync2.validation_mroot, out_hint2.validation_mroot);
    assert_eq!(
        out_sync2.action_receipt_digests,
        out_hint2.action_receipt_digests
    );
    assert_eq!(
        strip_wall_clock_elapsed(&out_sync2.transaction_traces),
        strip_wall_clock_elapsed(&out_hint2.transaction_traces)
    );
    assert_eq!(out_sync2.ship_deltas, out_hint2.ship_deltas);
    assert_eq!(out_sync2.write_set, out_hint2.write_set);
}

#[test]
fn adversarial_wrong_chain_id_fails_closed_on_cross_chain_replay_and_falls_back_on_valid_block() {
    let real_chain_id = Checksum256([0xB1u8; 32]);
    let wrong_chain_id = Checksum256([0xB2u8; 32]);
    let spec_real = make_spec(real_chain_id, vec![]);
    let spec_wrong = make_spec(wrong_chain_id, vec![]);
    let keys = TestKeys::new();
    let signer = keys.block_signer();
    let pool = PreRecoveryPool::new(4);

    let mut producer = build_controller(&spec_real, &keys, &[]);
    let mut ctrl_victim = build_controller(&spec_real, &keys, &[]);
    let mut ctrl_sync = build_controller(&spec_real, &keys, &[]);
    deploy_noop_contract(
        &mut producer,
        &mut [&mut ctrl_victim, &mut ctrl_sync],
        &spec_real,
        &keys,
    );

    // 1. Produce a valid block on `real_chain_id`.
    let trx = build_trx(
        &producer,
        &spec_real,
        vec![Action {
            account: n("noop.ctr"),
            name: n("go"),
            authorization: vec![PermissionLevel {
                actor: n("alice"),
                permission: well_known_name("active"),
            }],
            data: vec![1, 2, 3],
        }],
    );
    let valid_pt = sign_and_pack(
        trx.clone(),
        &real_chain_id,
        &[&keys.user_k1_sk],
        vec![],
        CompressionType::None,
    );
    let b_valid = producer
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(producer.header_state().timestamp().as_u32() + 1),
                expected_producer: Some(n("prod.a")),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![valid_pt],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &signer,
            None,
        )
        .expect("produce valid block");

    // 2. Cross-chain replay attack: sign the same transaction for `wrong_chain_id` (so
    //    `PreRecoveredTx` under `wrong_chain_id` genuinely recovers `alice`'s authorized key!),
    //    splice it into the block, re-sign the block header, and feed that `wrong_chain_id`
    //    `PreRecoveredBlock` to `ctrl_victim` (running on `real_chain_id`).
    let forged_pt = sign_and_pack(
        trx,
        &wrong_chain_id,
        &[&keys.user_k1_sk],
        vec![],
        CompressionType::None,
    );
    let mut forged_block = SignedBlock::from_fc_bytes(&b_valid.raw_signed_block).expect("decode");
    forged_block.transactions[0].trx = TransactionReceiptTrx::Packed(Box::new(forged_pt.clone()));
    let forged_raw = resign_mutated_block(&mut forged_block, &keys.prod_sk);

    let wrong_chain_pre = pool
        .pre_recover_block_raw(wrong_chain_id, &spec_wrong, &forged_raw)
        .expect("pre_recover under wrong_chain_id");
    assert_eq!(wrong_chain_pre.recovered_count(), 1);
    assert!(
        wrong_chain_pre
            .get(0)
            .unwrap()
            .recovered_keys()
            .contains(&keys.user_k1_pk),
        "under wrong_chain_id, pre-recovery recovered alice's real authorized key"
    );
    assert!(
        !wrong_chain_pre
            .get(0)
            .unwrap()
            .matches(&real_chain_id, &spec_real, &forged_pt),
        "matches() MUST fail closed on chain_id mismatch"
    );

    let err = ctrl_victim
        .apply_block_detailed_with_hints(&forged_raw, None, Some(&wrong_chain_pre))
        .expect_err("cross-chain pre-recovered hint MUST NOT authorize forged block");
    assert!(
        matches!(err, ChainError::ValidationFailed { .. }),
        "expected ValidationFailed, got {err:?}"
    );
    // Victim head must remain cleanly rolled back at block 101 (deploy block).
    assert_eq!(ctrl_victim.head().block_num, 101);

    // 3. Passing a wrong-chain-id PreRecoveredBlock for a genuinely valid block must safely fall
    //    back to synchronous recovery and match `apply_block_detailed` bit-for-bit!
    let wrong_pre_for_valid = pool
        .pre_recover_block_raw(wrong_chain_id, &spec_wrong, &b_valid.raw_signed_block)
        .expect("pre_recover valid block under wrong chain_id");
    let out_sync = ctrl_sync
        .apply_block_detailed(&b_valid.raw_signed_block)
        .expect("sync valid");
    let out_fallback = ctrl_victim
        .apply_block_detailed_with_hints(
            &b_valid.raw_signed_block,
            None,
            Some(&wrong_pre_for_valid),
        )
        .expect("fallback valid");
    assert_eq!(out_sync.outcome, out_fallback.outcome);
}

#[test]
fn adversarial_tampered_signature_payload_and_cfd_after_prerecovery_fail_closed() {
    let chain_id = Checksum256([0xC1u8; 32]);
    let spec = make_spec(chain_id, vec![]);
    let keys = TestKeys::new();
    let signer = keys.block_signer();
    let pool = PreRecoveryPool::new(2);

    let mut producer = build_controller(&spec, &keys, &[]);
    let mut ctrl_victim = build_controller(&spec, &keys, &[]);
    deploy_noop_contract(&mut producer, &mut [&mut ctrl_victim], &spec, &keys);

    let trx = build_trx(
        &producer,
        &spec,
        vec![Action {
            account: n("noop.ctr"),
            name: n("pay"),
            authorization: vec![PermissionLevel {
                actor: n("alice"),
                permission: well_known_name("active"),
            }],
            data: vec![0x10, 0x20, 0x30, 0x40],
        }],
    );
    let pt = sign_and_pack(
        trx,
        &chain_id,
        &[&keys.user_k1_sk],
        vec![b"original-cfd".to_vec()],
        CompressionType::None,
    );
    let b = producer
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(producer.header_state().timestamp().as_u32() + 1),
                expected_producer: Some(n("prod.a")),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![pt],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &signer,
            None,
        )
        .expect("produce");

    // Legitimate pre-recovery BEFORE tampering.
    let valid_pre = pool
        .pre_recover_block_raw(chain_id, &spec, &b.raw_signed_block)
        .expect("pre_recover");
    assert_eq!(valid_pre.recovered_count(), 1);

    // Attack A: Tamper with a signature byte inside the wire block after pre-recovery.
    {
        let mut tampered_block = SignedBlock::from_fc_bytes(&b.raw_signed_block).expect("decode");
        if let TransactionReceiptTrx::Packed(ref mut packed) = tampered_block.transactions[0].trx
            && let WireSignature::K1(ref mut sig_bytes) = packed.signatures[0]
        {
            sig_bytes[15] ^= 0xFF;
        }
        let raw_tampered = resign_mutated_block(&mut tampered_block, &keys.prod_sk);
        let err = ctrl_victim
            .apply_block_detailed_with_hints(&raw_tampered, None, Some(&valid_pre))
            .expect_err("tampered signature MUST fail closed");
        assert!(matches!(err, ChainError::ValidationFailed { .. }));
        assert_eq!(ctrl_victim.head().block_num, 101);
    }

    // Attack B: Tamper with `packed_trx` payload bytes (changing action data while reusing old sig).
    {
        let mut tampered_block = SignedBlock::from_fc_bytes(&b.raw_signed_block).expect("decode");
        if let TransactionReceiptTrx::Packed(ref mut packed) = tampered_block.transactions[0].trx {
            // Flip the last byte of action data inside packed_trx.
            let len = packed.packed_trx.len();
            packed.packed_trx[len - 2] ^= 0x01;
        }
        let raw_tampered = resign_mutated_block(&mut tampered_block, &keys.prod_sk);
        let err = ctrl_victim
            .apply_block_detailed_with_hints(&raw_tampered, None, Some(&valid_pre))
            .expect_err("tampered packed_trx MUST fail closed");
        assert!(matches!(err, ChainError::ValidationFailed { .. }));
        assert_eq!(ctrl_victim.head().block_num, 101);
    }

    // Attack C: Tamper with `packed_context_free_data` bytes (changing CFD digest).
    {
        let mut tampered_block = SignedBlock::from_fc_bytes(&b.raw_signed_block).expect("decode");
        if let TransactionReceiptTrx::Packed(ref mut packed) = tampered_block.transactions[0].trx {
            *packed
                .packed_context_free_data
                .last_mut()
                .expect("non-empty cfd") ^= 0x01;
        }
        let raw_tampered = resign_mutated_block(&mut tampered_block, &keys.prod_sk);
        let err = ctrl_victim
            .apply_block_detailed_with_hints(&raw_tampered, None, Some(&valid_pre))
            .expect_err("tampered context_free_data MUST fail closed");
        assert!(matches!(err, ChainError::ValidationFailed { .. }));
        assert_eq!(ctrl_victim.head().block_num, 101);
    }

    // Untampered block still applies cleanly with `valid_pre`.
    let ok = ctrl_victim
        .apply_block_detailed_with_hints(&b.raw_signed_block, None, Some(&valid_pre))
        .expect("untampered block applies cleanly");
    assert_eq!(ok.outcome.action_mroot, b.detailed.outcome.action_mroot);
}

#[test]
fn adversarial_non_canonical_k1_signature_rejected_fail_closed() {
    let chain_id = Checksum256([0xD1u8; 32]);
    let spec = make_spec(chain_id, vec![]);
    let keys = TestKeys::new();
    let signer = keys.block_signer();
    let pool = PreRecoveryPool::new(2);

    let mut producer = build_controller(&spec, &keys, &[]);
    let mut ctrl_victim = build_controller(&spec, &keys, &[]);
    deploy_noop_contract(&mut producer, &mut [&mut ctrl_victim], &spec, &keys);

    let trx0 = build_trx(
        &producer,
        &spec,
        vec![Action {
            account: n("noop.ctr"),
            name: n("malleated"),
            authorization: vec![PermissionLevel {
                actor: n("alice"),
                permission: well_known_name("active"),
            }],
            data: vec![1],
        }],
    );
    let digest0 = trx0.sig_digest(&chain_id, &[]).expect("digest0");
    let canonical_sig = sign_k1_compact(&keys.user_k1_sk_bytes, &digest0).expect("sign k1");
    assert!(is_canonical_k1(&canonical_sig));

    let non_canonical_sig = malleate_k1_to_non_canonical(&canonical_sig);
    assert!(
        !is_canonical_k1(&non_canonical_sig),
        "malleated signature MUST be non-canonical"
    );
    // Confirm the malleated signature is genuinely valid ECDSA under AllowNonCanonicalK1!
    let recovered_non_canon = recover_k1(
        &digest0,
        &non_canonical_sig,
        CanonicalCheckMode::AllowNonCanonicalK1,
    )
    .expect("malleated sig must still be valid ECDSA");
    assert_eq!(WirePublicKey::K1(recovered_non_canon), keys.user_k1_pk);

    let non_canon_pt = PackedTransaction::from_signed_transaction(
        &SignedTransaction {
            transaction: trx0.clone(),
            signatures: vec![WireSignature::K1(non_canonical_sig)],
            context_free_data: vec![],
        },
        CompressionType::None,
    )
    .expect("pack non-canon");

    // 1. Direct `PreRecoveredTx::recover` MUST reject non-canonical K1!
    assert!(
        PreRecoveredTx::recover(chain_id, &spec, &non_canon_pt).is_err(),
        "PreRecoveredTx::recover MUST enforce CanonicalCheckMode::EnforceCanonical"
    );

    // 2. Build a 2-tx block (tx 0 = valid, tx 1 = valid), then splice non-canonical sig into tx 0.
    let valid_pt0 = sign_and_pack(
        trx0,
        &chain_id,
        &[&keys.user_k1_sk],
        vec![],
        CompressionType::None,
    );
    let trx1 = build_trx(
        &producer,
        &spec,
        vec![Action {
            account: n("noop.ctr"),
            name: n("clean"),
            authorization: vec![PermissionLevel {
                actor: n("alice"),
                permission: well_known_name("active"),
            }],
            data: vec![2],
        }],
    );
    let valid_pt1 = sign_and_pack(
        trx1,
        &chain_id,
        &[&keys.user_k1_sk],
        vec![],
        CompressionType::None,
    );
    let b = producer
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(producer.header_state().timestamp().as_u32() + 1),
                expected_producer: Some(n("prod.a")),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![valid_pt0, valid_pt1],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &signer,
            None,
        )
        .expect("produce");

    let mut mutated_block = SignedBlock::from_fc_bytes(&b.raw_signed_block).expect("decode");
    mutated_block.transactions[0].trx = TransactionReceiptTrx::Packed(Box::new(non_canon_pt));
    let raw_non_canon = resign_mutated_block(&mut mutated_block, &keys.prod_sk);

    // `PreRecoveryPool` rejects slot 0 (`None`) while still pre-recovering valid slot 1!
    let pre = pool
        .pre_recover_block_raw(chain_id, &spec, &raw_non_canon)
        .expect("decode succeeds");
    assert_eq!(pre.total_transactions(), 2);
    assert!(pre.get(0).is_none(), "non-canonical slot 0 MUST be None");
    assert!(pre.get(1).is_some(), "valid slot 1 pre-recovers normally");

    // Controller falls back fail-closed on slot 0 and rejects the block!
    let err = ctrl_victim
        .apply_block_detailed_with_hints(&raw_non_canon, None, Some(&pre))
        .expect_err("non-canonical K1 block MUST be rejected");
    assert!(matches!(err, ChainError::ValidationFailed { .. }));
    assert_eq!(ctrl_victim.head().block_num, 101);
}

#[test]
fn adversarial_wrong_allow_em_ed_keys_spec_flag_fails_closed() {
    let chain_id = Checksum256([0xE1u8; 32]);
    let spec_em_ed = make_spec(
        chain_id,
        vec![
            "K1".into(),
            "R1".into(),
            "WA".into(),
            "BLS".into(),
            "EM".into(),
            "ED".into(),
        ],
    );
    let spec_no_em_ed = make_spec(chain_id, vec![]);
    let keys = TestKeys::new();
    let signer = keys.block_signer();
    let pool = PreRecoveryPool::new(4);

    let extra_accts = [
        (n("emuser"), keys.user_em_pk.clone()),
        (n("eduser"), keys.user_ed_pk.clone()),
    ];
    let mut producer_em = build_controller(&spec_em_ed, &keys, &extra_accts);
    let mut ctrl_em_sync = build_controller(&spec_em_ed, &keys, &extra_accts);
    let mut ctrl_em_hint = build_controller(&spec_em_ed, &keys, &extra_accts);
    let mut ctrl_strict = build_controller(&spec_no_em_ed, &keys, &extra_accts);

    deploy_noop_contract(
        &mut producer_em,
        &mut [&mut ctrl_em_sync, &mut ctrl_em_hint, &mut ctrl_strict],
        &spec_em_ed,
        &keys,
    );

    // Build real EM-signed and ED-signed transactions.
    let em_trx = build_trx(
        &producer_em,
        &spec_em_ed,
        vec![Action {
            account: n("noop.ctr"),
            name: n("fromem"),
            authorization: vec![PermissionLevel {
                actor: n("emuser"),
                permission: well_known_name("active"),
            }],
            data: vec![0xAA],
        }],
    );
    let em_digest = em_trx.sig_digest(&chain_id, &[]).expect("em digest");
    let em_sig =
        WireSignature::Em(sign_em_compact(&keys.user_em_sk_bytes, &em_digest).expect("sign em"));
    let em_pt = PackedTransaction::from_signed_transaction(
        &SignedTransaction {
            transaction: em_trx,
            signatures: vec![em_sig],
            context_free_data: vec![],
        },
        CompressionType::None,
    )
    .expect("pack em");

    let ed_trx = build_trx(
        &producer_em,
        &spec_em_ed,
        vec![Action {
            account: n("noop.ctr"),
            name: n("fromed"),
            authorization: vec![PermissionLevel {
                actor: n("eduser"),
                permission: well_known_name("active"),
            }],
            data: vec![0xBB],
        }],
    );
    let ed_digest = ed_trx.sig_digest(&chain_id, &[]).expect("ed digest");
    let ed_sig = WireSignature::Ed(sign_ed_wire(&keys.user_ed_seed, &ed_digest));
    let ed_pt = PackedTransaction::from_signed_transaction(
        &SignedTransaction {
            transaction: ed_trx,
            signatures: vec![ed_sig],
            context_free_data: vec![],
        },
        CompressionType::None,
    )
    .expect("pack ed");

    let b_em_ed = producer_em
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(producer_em.header_state().timestamp().as_u32() + 1),
                expected_producer: Some(n("prod.a")),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![em_pt.clone(), ed_pt.clone()],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &signer,
            None,
        )
        .expect("produce EM+ED block");
    assert_eq!(b_em_ed.detailed.outcome.transactions_applied, 2);

    // Pre-recover under `spec_em_ed`: succeeds for both EM & ED!
    let pre_em_ed = pool
        .pre_recover_block_raw(chain_id, &spec_em_ed, &b_em_ed.raw_signed_block)
        .expect("pre_recover em/ed");
    assert!(pre_em_ed.allow_wallet_keys());
    assert_eq!(pre_em_ed.recovered_count(), 2);

    // 1. On `spec_em_ed`, sync and hints produce bit-exact parity!
    let out_sync = ctrl_em_sync
        .apply_block_detailed(&b_em_ed.raw_signed_block)
        .expect("sync em/ed");
    let out_hint = ctrl_em_hint
        .apply_block_detailed_with_hints(&b_em_ed.raw_signed_block, None, Some(&pre_em_ed))
        .expect("hint em/ed");
    assert_eq!(out_sync.outcome, out_hint.outcome);

    // 2. Attack: feed the `spec_em_ed` `PreRecoveredBlock` (same chain_id & exact packed_trx_sha256!)
    //    into `ctrl_strict` which does NOT enable EM/ED keys!
    assert!(
        !pre_em_ed
            .get(0)
            .unwrap()
            .matches(&chain_id, &spec_no_em_ed, &em_pt),
        "matches() MUST fail closed on allow_wallet_keys mismatch"
    );
    let err = ctrl_strict
        .apply_block_detailed_with_hints(&b_em_ed.raw_signed_block, None, Some(&pre_em_ed))
        .expect_err(
            "strict spec MUST reject EM/ED even when given valid spec_em_ed PreRecoveredBlock",
        );
    assert!(matches!(err, ChainError::ValidationFailed { .. }));
    assert_eq!(ctrl_strict.head().block_num, 101);
}

#[test]
fn empty_partial_and_reordered_prerecovered_block_fallback_cleanly() {
    let chain_id = Checksum256([0xF1u8; 32]);
    let spec = make_spec(chain_id, vec![]);
    let keys = TestKeys::new();
    let signer = keys.block_signer();
    let pool = PreRecoveryPool::new(4);

    let mut producer = build_controller(&spec, &keys, &[]);
    let mut ctrl_sync = build_controller(&spec, &keys, &[]);
    let mut ctrl_empty = build_controller(&spec, &keys, &[]);
    let mut ctrl_partial = build_controller(&spec, &keys, &[]);
    let mut ctrl_reordered = build_controller(&spec, &keys, &[]);
    deploy_noop_contract(
        &mut producer,
        &mut [
            &mut ctrl_sync,
            &mut ctrl_empty,
            &mut ctrl_partial,
            &mut ctrl_reordered,
        ],
        &spec,
        &keys,
    );

    let txs: Vec<PackedTransaction> = (0..12u64)
        .map(|i| {
            let trx = build_trx(
                &producer,
                &spec,
                vec![Action {
                    account: n("noop.ctr"),
                    name: n("step"),
                    authorization: vec![PermissionLevel {
                        actor: n("alice"),
                        permission: well_known_name("active"),
                    }],
                    data: i.to_le_bytes().to_vec(),
                }],
            );
            sign_and_pack(
                trx,
                &chain_id,
                &[&keys.user_k1_sk],
                vec![],
                CompressionType::None,
            )
        })
        .collect();

    let b = producer
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(producer.header_state().timestamp().as_u32() + 1),
                expected_producer: Some(n("prod.a")),
                qc: None,
                qc_proof: None,
                candidate_transactions: txs.clone(),
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &signer,
            None,
        )
        .expect("produce 12-tx block");

    let empty_pre = PreRecoveredBlock::empty(chain_id, &spec);
    assert!(empty_pre.is_empty());

    let recovered_all: Vec<PreRecoveredTx> = pool
        .pre_recover_transactions(chain_id, &spec, &txs)
        .into_iter()
        .map(|r| r.expect("recover"))
        .collect();

    // Partial: keep only even indices, drop odd indices to `None`.
    let partial_entries: Vec<Option<PreRecoveredTx>> = recovered_all
        .iter()
        .enumerate()
        .map(|(i, tx)| if i % 2 == 0 { Some(tx.clone()) } else { None })
        .collect();
    let partial_pre = PreRecoveredBlock::from_entries(chain_id, &spec, partial_entries);
    assert_eq!(partial_pre.recovered_count(), 6);
    assert_eq!(partial_pre.total_transactions(), 12);

    // Reordered: reverse the slice so tx_index mismatches every entry, testing digest lookup.
    let reordered_entries: Vec<Option<PreRecoveredTx>> =
        recovered_all.into_iter().rev().map(Some).collect();
    let reordered_pre = PreRecoveredBlock::from_entries(chain_id, &spec, reordered_entries);

    let out_sync = ctrl_sync
        .apply_block_detailed(&b.raw_signed_block)
        .expect("sync");
    let out_empty = ctrl_empty
        .apply_block_detailed_with_hints(&b.raw_signed_block, None, Some(&empty_pre))
        .expect("empty fallback");
    let out_partial = ctrl_partial
        .apply_block_detailed_with_hints(&b.raw_signed_block, None, Some(&partial_pre))
        .expect("partial fallback");
    let out_reordered = ctrl_reordered
        .apply_block_detailed_with_hints(&b.raw_signed_block, None, Some(&reordered_pre))
        .expect("reordered lookup");

    assert_eq!(out_sync.outcome, out_empty.outcome);
    assert_eq!(out_sync.outcome, out_partial.outcome);
    assert_eq!(out_sync.outcome, out_reordered.outcome);
    assert_eq!(
        strip_wall_clock_elapsed(&out_sync.transaction_traces),
        strip_wall_clock_elapsed(&out_partial.transaction_traces)
    );
}

#[test]
fn produce_block_with_pre_recovered_and_speculative_pre_recovered_parity_and_fail_closed() {
    let chain_id = Checksum256([0x5Au8; 32]);
    let spec = make_spec(chain_id, vec![]);
    let keys = TestKeys::new();
    let signer = keys.block_signer();
    let pool = PreRecoveryPool::new(4);

    let mut producer_pre = build_controller(&spec, &keys, &[]);
    let mut peer_sync = build_controller(&spec, &keys, &[]);
    deploy_noop_contract(&mut producer_pre, &mut [&mut peer_sync], &spec, &keys);

    let valid_txs: Vec<PackedTransaction> = (0..10u64)
        .map(|i| {
            let trx = build_trx(
                &producer_pre,
                &spec,
                vec![Action {
                    account: n("noop.ctr"),
                    name: n("run"),
                    authorization: vec![PermissionLevel {
                        actor: n("alice"),
                        permission: well_known_name("active"),
                    }],
                    data: i.to_le_bytes().to_vec(),
                }],
            );
            sign_and_pack(
                trx,
                &chain_id,
                &[&keys.user_k1_sk],
                vec![],
                CompressionType::None,
            )
        })
        .collect();

    // Pre-recover all 10 valid txs in parallel.
    let pre_txs: Vec<PreRecoveredTx> = pool
        .pre_recover_transactions(chain_id, &spec, &valid_txs)
        .into_iter()
        .map(|r| r.expect("pre-recover"))
        .collect();

    // Speculative RPC parity & fail-closed tamper test:
    let mut spec_sync = peer_sync
        .push_transaction_speculative(&valid_txs[0], false)
        .expect("speculative sync");
    let mut spec_hint = peer_sync
        .push_transaction_speculative_pre_recovered(&valid_txs[0], Some(&pre_txs[0]), false)
        .expect("speculative pre_recovered");
    // PRR-012: signed speculative runs now bill real measured wall-clock CPU (>= min_cpu_us),
    // which naturally varies between sync ECDSA recovery and pre-recovered execution.
    assert!(spec_sync.receipt.unwrap().cpu_usage_us >= 100);
    assert!(spec_hint.receipt.unwrap().cpu_usage_us >= 100);
    spec_sync.receipt.as_mut().unwrap().cpu_usage_us = 0;
    spec_hint.receipt.as_mut().unwrap().cpu_usage_us = 0;
    assert_eq!(
        strip_wall_clock_elapsed(&[spec_sync]),
        strip_wall_clock_elapsed(&[spec_hint])
    );

    // Tamper signature on valid_txs[0] and pass untampered pre_txs[0]: MUST reject fail-closed!
    let mut tampered_tx = valid_txs[0].clone();
    if let WireSignature::K1(ref mut sig) = tampered_tx.signatures[0] {
        sig[20] ^= 0x80;
    }
    assert_ne!(
        packed_transaction_sha256(&tampered_tx).unwrap(),
        pre_txs[0].packed_trx_sha256()
    );
    assert!(
        peer_sync
            .push_transaction_speculative_pre_recovered(&tampered_tx, Some(&pre_txs[0]), false)
            .is_err(),
        "speculative push MUST fail closed when tx is tampered after pre-recovery"
    );

    // Produce block with 10 valid txs + 1 tampered tx (while passing untampered `pre_txs`):
    // valid 10 must commit, tampered 1 must be permanently rejected!
    let mut candidates = valid_txs;
    candidates.push(tampered_tx);
    let produced = producer_pre
        .produce_block_with_pre_recovered(
            ProduceBlockRequest {
                slot: BlockSlot::new(producer_pre.header_state().timestamp().as_u32() + 1),
                expected_producer: Some(n("prod.a")),
                qc: None,
                qc_proof: None,
                candidate_transactions: candidates,
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &pre_txs,
            &signer,
            None,
        )
        .expect("produce with pre_recovered");
    assert_eq!(produced.detailed.outcome.transactions_applied, 10);
    assert_eq!(produced.rejected_transactions.len(), 1);
    assert!(produced.rejected_transactions[0].permanent);

    // Peer applying synchronously must agree bit-for-bit on action_mroot!
    let peer_out = peer_sync
        .apply_block_detailed(&produced.raw_signed_block)
        .expect("peer sync apply");
    assert_eq!(
        peer_out.outcome.action_mroot,
        produced.detailed.outcome.action_mroot
    );
}

#[test]
fn mixed_classical_k1_and_pq_mldsa_block_pre_recovers_k1_and_falls_back_cleanly_for_pq() {
    let chain_id = Checksum256([0x7Cu8; 32]);
    let spec_pq = make_spec(
        chain_id,
        vec![
            "K1".into(),
            "R1".into(),
            "WA".into(),
            "BLS".into(),
            "MLDSA".into(),
        ],
    );
    let keys = TestKeys::new();
    let signer = keys.block_signer();
    let pool = PreRecoveryPool::new(4);

    let extra = [(n("pquser"), keys.user_mldsa_pk.clone())];
    let mut producer = build_controller(&spec_pq, &keys, &extra);
    let mut ctrl_sync = build_controller(&spec_pq, &keys, &extra);
    let mut ctrl_hint = build_controller(&spec_pq, &keys, &extra);
    deploy_noop_contract(
        &mut producer,
        &mut [&mut ctrl_sync, &mut ctrl_hint],
        &spec_pq,
        &keys,
    );

    // Tx 0: classical K1.
    let k1_trx = build_trx(
        &producer,
        &spec_pq,
        vec![Action {
            account: n("noop.ctr"),
            name: n("k1act"),
            authorization: vec![PermissionLevel {
                actor: n("alice"),
                permission: well_known_name("active"),
            }],
            data: vec![1],
        }],
    );
    let k1_pt = sign_and_pack(
        k1_trx,
        &chain_id,
        &[&keys.user_k1_sk],
        vec![],
        CompressionType::None,
    );

    // Tx 1: non-recoverable PQ ML-DSA-87 (requires live ChainState PermissionLookup).
    let pq_trx = build_trx(
        &producer,
        &spec_pq,
        vec![Action {
            account: n("noop.ctr"),
            name: n("pqact"),
            authorization: vec![PermissionLevel {
                actor: n("pquser"),
                permission: well_known_name("active"),
            }],
            data: vec![2],
        }],
    );
    let pq_digest = pq_trx.sig_digest(&chain_id, &[]).expect("pq digest");
    let pq_sig = mldsa_sign(&keys.user_mldsa_sk, pq_digest.as_bytes()).expect("mldsa sign");
    let pq_wire_sig = WireSignature::MlDsa {
        key_hint: mldsa_key_hint(keys.user_mldsa_sk.public_key().as_bytes()),
        sig: Box::new(*pq_sig.as_bytes()),
    };
    let pq_pt = PackedTransaction::from_signed_transaction(
        &SignedTransaction {
            transaction: pq_trx,
            signatures: vec![pq_wire_sig],
            context_free_data: vec![],
        },
        CompressionType::None,
    )
    .expect("pack pq");

    let b = producer
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot::new(producer.header_state().timestamp().as_u32() + 1),
                expected_producer: Some(n("prod.a")),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![k1_pt, pq_pt],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: Some(150_000),
                production_deadline: None,
            },
            &signer,
            None,
        )
        .expect("produce mixed K1+PQ block");
    assert_eq!(b.detailed.outcome.transactions_applied, 2);

    let pre = pool
        .pre_recover_block_raw(chain_id, &spec_pq, &b.raw_signed_block)
        .expect("pre_recover mixed block");
    assert_eq!(pre.total_transactions(), 2);
    assert!(pre.get(0).is_some(), "classical K1 slot 0 pre-recovers");
    assert!(
        pre.get(1).is_none(),
        "non-recoverable PQ ML-DSA slot 1 cleanly falls back to live state lookup"
    );

    let out_sync = ctrl_sync
        .apply_block_detailed(&b.raw_signed_block)
        .expect("sync mixed");
    let out_hint = ctrl_hint
        .apply_block_detailed_with_hints(&b.raw_signed_block, None, Some(&pre))
        .expect("hint mixed");
    assert_eq!(out_sync.outcome, out_hint.outcome);
}
