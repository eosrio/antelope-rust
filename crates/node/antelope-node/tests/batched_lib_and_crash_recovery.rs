//! End-to-end tests for batched MDBX LIB commits, reversible depth capping, snapshot LIB flushing,
//! and crash-safe startup recovery from `BlockLog` + `fork_db.dat` after an ungraceful mid-batch
//! kill.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use antelope_chain::{
    ACCOUNT_FLAG_PRIVILEGED, Authority, ChainController, ChainPermissionRow, EOSIO_ACCOUNT,
    ExecutionTier, ProduceBlockRequest, ProtocolFeature, SavannaChainController,
    put_chain_permission, well_known_name,
};
use antelope_crypto::{LocalKeyStore, PrivateKey};
use antelope_finality::{
    AggregatingQc, BlsSecretKey, FinalityCore, FinalizerAuthority, FinalizerPolicy,
    SavannaBootstrapState, VoteIngestOutcome, VoteMessage, bls_sign_vote, verify_qc,
};
use antelope_node::block_log::{
    BlockLog, BlockLogConfig, BlockLogFormat, ForkDbEntry, ForkDbStore,
};
use antelope_node::node_runtime::{BootMode, NodeRuntime, NodeRuntimeConfig, NodeStorageConfig};
use antelope_node::p2p::DEFAULT_MAX_FRAME_BYTES;
use antelope_node::replay::ReplayBackendKind;
use antelope_node::ship_server::ShipWriterFault;
use antelope_primitives::codec::{FcEncode, FcWriter};
use antelope_primitives::{
    Action, BlockHeader, BlockSigningAuthority, BlockSigningAuthorityV0, BlockSlot, ChainSpec,
    Checksum256, CompressionType, FinalityExtension, FinalityLeafNode, ForkExtensions,
    HeaderExtension, IdentitySpec, IncrementalMerkleTree, KeyWeight, Name, NetworkSpec,
    PackedTransaction, PermissionLevel, ProducerAuthority, ProducerAuthoritySchedule,
    ProposerPolicy, Qc, QcClaim, SignedTransaction, TimingSpec, Transaction, TransactionHeader,
    VarUint32, WireBlsPublicKey, WirePublicKey, WireSignature,
};
use antelope_state::types::{
    AccountMetadataRow, AccountRow, ActivatedProtocolFeature, BlockSummaryRow, ChainConfig,
    DynamicGlobalPropertyRow, ElasticLimitParameters, GlobalPropertyRow, ProtocolStateRow, Ratio,
    ResourceLimitsConfigRow, ResourceLimitsRow, ResourceLimitsStateRow, ResourceUsageRow,
    UsageAccumulator, WasmConfig as StateWasmConfig,
};
use antelope_state::{
    ChainState, DurabilityMode, FinalizedBackend, KeyValuePair, MemBackend, ReversibleLimits,
    SINGLETON_KEY, SlotVisitor, SnapshotInput, StateError, StorageSlot, StorageWriteOp,
};
use tempfile::TempDir;

const PROPER_SVNN_SCHEDULE_VERSION: u32 = 1u32 << 31;

// =============================================================================
// Counting Backend Wrapper (records exact `apply_batch` calls, ops, & syncs)
// =============================================================================

struct CountingBackend {
    inner: MemBackend,
    batches: Mutex<Vec<(usize, Option<DurabilityMode>)>>,
    syncs: AtomicUsize,
}

impl CountingBackend {
    fn new() -> Self {
        Self {
            inner: MemBackend::new(),
            batches: Mutex::new(Vec::new()),
            syncs: AtomicUsize::new(0),
        }
    }

    fn reset_metrics(&self) {
        self.batches.lock().unwrap().clear();
        self.syncs.store(0, Ordering::Relaxed);
    }

    fn batches(&self) -> Vec<(usize, Option<DurabilityMode>)> {
        self.batches.lock().unwrap().clone()
    }

    fn sync_count(&self) -> usize {
        self.syncs.load(Ordering::Relaxed)
    }
}

impl FinalizedBackend for CountingBackend {
    fn get(&self, slot: StorageSlot, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        self.inner.get(slot, key)
    }
    fn lower_bound(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        self.inner.lower_bound(slot, target)
    }
    fn upper_bound(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        self.inner.upper_bound(slot, target)
    }
    fn prev_before(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        self.inner.prev_before(slot, target)
    }
    fn prev_le(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        self.inner.prev_le(slot, target)
    }
    fn slot_len(&self, slot: StorageSlot) -> Result<u64, StateError> {
        self.inner.slot_len(slot)
    }
    fn for_each_in_slot(&self, slot: StorageSlot, f: SlotVisitor<'_>) -> Result<(), StateError> {
        self.inner.for_each_in_slot(slot, f)
    }
    fn apply_batch(
        &self,
        ops: &[StorageWriteOp],
        durability_override: Option<DurabilityMode>,
    ) -> Result<(), StateError> {
        self.batches
            .lock()
            .unwrap()
            .push((ops.len(), durability_override));
        self.inner.apply_batch(ops, durability_override)
    }
    fn clear_all(&self) -> Result<(), StateError> {
        self.inner.clear_all()
    }
    fn sync(&self) -> Result<(), StateError> {
        self.syncs.fetch_add(1, Ordering::Relaxed);
        self.inner.sync()
    }
    fn disk_bytes(&self) -> u64 {
        self.inner.disk_bytes()
    }
    fn read_persisted_identity(
        &self,
    ) -> Result<Option<antelope_state::PersistedIdentity>, StateError> {
        self.inner.read_persisted_identity()
    }
    fn write_persisted_identity(
        &self,
        identity: &antelope_state::PersistedIdentity,
    ) -> Result<(), StateError> {
        self.inner.write_persisted_identity(identity)
    }
    fn is_empty_finalized(&self) -> Result<bool, StateError> {
        self.inner.is_empty_finalized()
    }
    fn has_non_empty_reserved_wire_slots(&self) -> Result<bool, StateError> {
        self.inner.has_non_empty_reserved_wire_slots()
    }
    fn read_persisted_slot_map(&self) -> Result<Option<antelope_state::SlotMap>, StateError> {
        self.inner.read_persisted_slot_map()
    }
    fn write_persisted_identity_and_slot_map(
        &self,
        identity: &antelope_state::PersistedIdentity,
        slot_map: &antelope_state::SlotMap,
    ) -> Result<(), StateError> {
        self.inner
            .write_persisted_identity_and_slot_map(identity, slot_map)
    }
}

// =============================================================================
// Deterministic Savanna Genesis & Block Sequence Helpers
// =============================================================================

fn n(s: &str) -> Name {
    Name::from_str(s).expect("valid antelope name")
}

/// Deterministic valid Antelope account name (only `a-z` / `1-5`) for a block height `>= 100`.
fn acct_for_block(prefix: &str, bn: u32) -> Name {
    let idx = bn.saturating_sub(100);
    let hi = (b'a' + ((idx / 26) % 26) as u8) as char;
    let lo = (b'a' + (idx % 26) as u8) as char;
    n(&format!("{prefix}{hi}{lo}"))
}

fn deterministic_scalar(tag: u8) -> [u8; 32] {
    let mut s = [0u8; 32];
    for (i, b) in s.iter_mut().enumerate() {
        *b = tag
            .wrapping_mul(19)
            .wrapping_add((i as u8).wrapping_mul(37))
            .wrapping_add(3);
    }
    s[0] &= 0x3F;
    s[31] |= 1;
    s
}

fn deterministic_bls(tag: &str) -> BlsSecretKey {
    let seed = format!("antelope-rust-perf-storage-bls-{tag:0<32}");
    BlsSecretKey::from_seed(seed.as_bytes()).expect("valid deterministic BLS secret key")
}

fn make_spec(chain_tag: u8) -> ChainSpec {
    ChainSpec {
        network: NetworkSpec {
            name: "perf-storage-test".to_string(),
            chain_id: Checksum256::from_bytes([chain_tag; 32]),
        },
        timing: TimingSpec {
            block_interval_ms: 500,
            epoch_ms: 946_684_800_000,
            blocks_per_round: 12,
        },
        identity: IdentitySpec {
            system_account: EOSIO_ACCOUNT,
            system_account_prefix: "eosio.".to_string(),
            default_key_prefix: "EOS".to_string(),
        },
        extensions: ForkExtensions::default(),
    }
}

fn default_chain_config() -> ChainConfig {
    ChainConfig {
        max_block_net_usage: 1_048_576,
        target_block_net_usage_pct: 1000,
        max_transaction_net_usage: 524_288,
        base_per_transaction_net_usage: 12,
        net_usage_leeway: 500,
        context_free_discount_net_usage_num: 20,
        context_free_discount_net_usage_den: 100,
        max_block_cpu_usage: 200_000,
        target_block_cpu_usage_pct: 1000,
        max_transaction_cpu_usage: 150_000,
        min_transaction_cpu_usage: 100,
        max_transaction_lifetime: 3600,
        deferred_trx_expiration_window: 600,
        max_transaction_delay: 45 * 86_400,
        max_inline_action_size: 524_288,
        max_inline_action_depth: 6,
        max_authority_depth: 6,
        max_action_return_value_size: 256,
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
        .unwrap();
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
        .unwrap();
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
    .unwrap();
    state
        .put_permission_usage(name.as_u64(), well_known_name("owner").as_u64(), 0)
        .unwrap();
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
    .unwrap();
    state
        .put_permission_usage(name.as_u64(), well_known_name("active").as_u64(), 0)
        .unwrap();
    state
        .put_resource_limits(&ResourceLimitsRow {
            owner: name.as_u64(),
            net_weight: -1,
            cpu_weight: -1,
            ram_bytes: -1,
        })
        .unwrap();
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
        .unwrap();
}

fn encode_v8_savanna_state_bytes(
    bootstrap: &SavannaBootstrapState,
    genesis_block_num: u32,
) -> Vec<u8> {
    let mut bs = FcWriter::new();
    bs.write_u8(0); // bs_l: None
    bs.write_u8(1); // bs: Some
    bootstrap.block_id.fc_encode(&mut bs).unwrap();
    bootstrap.header.fc_encode(&mut bs).unwrap();
    bs.write_u8(1); // activated_protocol_features
    bs.write_varuint32(u32::try_from(bootstrap.activated_protocol_features.len()).unwrap());
    for d in &bootstrap.activated_protocol_features {
        d.fc_encode(&mut bs).unwrap();
    }
    let links = bootstrap.core.links().to_vec();
    bs.write_varuint32(u32::try_from(links.len()).unwrap());
    for l in &links {
        bs.write_raw(&l.source_block_num.to_le_bytes());
        bs.write_raw(&l.target_block_num.to_le_bytes());
        bs.write_u8(u8::from(l.is_strong));
    }
    let refs = bootstrap.core.refs().to_vec();
    bs.write_varuint32(u32::try_from(refs.len()).unwrap());
    for r in &refs {
        r.block_id.fc_encode(&mut bs).unwrap();
        r.timestamp.fc_encode(&mut bs).unwrap();
        r.finality_digest.fc_encode(&mut bs).unwrap();
        bs.write_raw(&r.active_policy_generation.to_le_bytes());
        bs.write_raw(&r.pending_policy_generation.to_le_bytes());
    }
    bootstrap
        .core
        .genesis_timestamp()
        .fc_encode(&mut bs)
        .unwrap();

    bs.write_u8(1); // active_finalizer_policy
    bs.write_raw(&bootstrap.active_finalizer_policy.generation.to_le_bytes());
    bs.write_raw(&bootstrap.active_finalizer_policy.threshold.to_le_bytes());
    bs.write_varuint32(u32::try_from(bootstrap.active_finalizer_policy.finalizers.len()).unwrap());
    for f in &bootstrap.active_finalizer_policy.finalizers {
        bs.write_str(&f.description).unwrap();
        bs.write_raw(&f.weight.to_le_bytes());
        WireBlsPublicKey(*f.public_key.as_bytes())
            .fc_encode(&mut bs)
            .unwrap();
    }
    bs.write_u8(1); // active_proposer_policy
    bootstrap.active_proposer_policy.fc_encode(&mut bs).unwrap();
    bs.write_u8(0); // latest_proposed_proposer_policy
    bs.write_u8(0); // latest_pending_proposer_policy
    bs.write_varuint32(0); // proposed_finalizer_policies
    bs.write_u8(0); // pending_finalizer_policy
    bs.write_u8(0); // latest_qc_claim_block_active_finalizer_policy
    bs.write_raw(&bootstrap.finalizer_policy_generation.to_le_bytes());
    bootstrap
        .last_pending_finalizer_policy_digest
        .fc_encode(&mut bs)
        .unwrap();
    bootstrap
        .last_pending_finalizer_policy_start_timestamp
        .fc_encode(&mut bs)
        .unwrap();

    let mut tree = IncrementalMerkleTree::default();
    let genesis_leaf = FinalityLeafNode::new(
        genesis_block_num,
        bootstrap.header.timestamp,
        BlockSlot::new(0),
        Checksum256::ZERO,
        Checksum256::ZERO,
    );
    tree.append(genesis_leaf.digest().unwrap());
    let root = tree.root();
    bs.write_u8(1); // valid: Some
    tree.fc_encode(&mut bs).unwrap();
    bs.write_varuint32(1);
    root.fc_encode(&mut bs).unwrap();
    bs.into_bytes()
}

fn mk_newaccount_tx(
    spec: &ChainSpec,
    ref_block_id: Checksum256,
    ref_slot: BlockSlot,
    creator: Name,
    new_account: Name,
    new_pk: WirePublicKey,
    signer: &PrivateKey,
) -> PackedTransaction {
    let head_sec =
        u32::try_from(spec.timing.slot_to_timestamp_ms(ref_slot).unwrap() / 1000).unwrap();
    let mut header = TransactionHeader {
        expiration: head_sec + 300,
        ref_block_num: 0,
        ref_block_prefix: 0,
        max_net_usage_words: VarUint32(0),
        max_cpu_usage_ms: 0,
        delay_sec: VarUint32(0),
    };
    header.set_reference_block(&ref_block_id);
    let mut w = FcWriter::new();
    creator.fc_encode(&mut w).unwrap();
    new_account.fc_encode(&mut w).unwrap();
    single_key_auth(new_pk.clone()).fc_encode(&mut w).unwrap();
    single_key_auth(new_pk).fc_encode(&mut w).unwrap();
    let trx = Transaction {
        header,
        context_free_actions: vec![],
        actions: vec![Action {
            account: EOSIO_ACCOUNT,
            name: well_known_name("newaccount"),
            authorization: vec![PermissionLevel {
                actor: creator,
                permission: well_known_name("active"),
            }],
            data: w.into_bytes(),
        }],
        transaction_extensions: vec![],
    };
    let digest = trx.sig_digest(&spec.network.chain_id, &[]).unwrap();
    let sig: WireSignature = signer.sign_digest(&digest).expect("sign tx");
    PackedTransaction::from_signed_transaction(
        &SignedTransaction {
            transaction: trx,
            signatures: vec![sig],
            context_free_data: vec![],
        },
        CompressionType::None,
    )
    .expect("pack signed tx")
}

struct GeneratedBlock {
    block_num: u32,
    block_id: Checksum256,
    previous_id: Checksum256,
    lib_num: u32,
    raw_bytes: Vec<u8>,
}

struct TestChainFixture {
    spec: ChainSpec,
    snapshot_path: PathBuf,
    eosio_sk: PrivateKey,
    prod_sk: PrivateKey,
    fin_sk: BlsSecretKey,
    genesis_slot: BlockSlot,
}

impl TestChainFixture {
    fn create(tmp_dir: &Path, chain_tag: u8) -> Self {
        let spec = make_spec(chain_tag);
        let eosio_sk = PrivateKey::from_k1_bytes(deterministic_scalar(0x11)).unwrap();
        let prod_sk = PrivateKey::from_k1_bytes(deterministic_scalar(0x12)).unwrap();
        let fin_sk = deterministic_bls("single-fin");
        let genesis_block_num = 100u32;
        let genesis_slot = BlockSlot::new(1_000_000);

        let producers = vec![ProducerAuthority {
            producer_name: n("proda"),
            authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                threshold: 1,
                keys: vec![KeyWeight {
                    key: prod_sk.public_key(),
                    weight: 1,
                }],
            }),
        }];
        let active_finalizer_policy = FinalizerPolicy {
            generation: 1,
            threshold: 1,
            finalizers: vec![FinalizerAuthority {
                description: "fin-1".to_string(),
                weight: 1,
                public_key: fin_sk.public_key(),
            }],
        };
        let fin_policy_digest = active_finalizer_policy.digest().unwrap();
        let active_proposer_policy = ProposerPolicy {
            proposal_time: genesis_slot,
            proposer_schedule: ProducerAuthoritySchedule {
                version: 1,
                producers,
            },
        };
        let mut prev_99 = [0u8; 32];
        prev_99[0..4].copy_from_slice(&99u32.to_be_bytes());
        let genesis_header = BlockHeader {
            timestamp: genesis_slot,
            producer: n("proda"),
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
                .unwrap(),
            ],
        };
        let genesis_id = genesis_header.block_id().unwrap();
        let core = FinalityCore::create_for_genesis_block(genesis_id, genesis_slot);
        let activated_set: BTreeSet<Checksum256> = ProtocolFeature::ALL
            .iter()
            .map(|f| f.default_digest())
            .collect();
        let bootstrap = SavannaBootstrapState {
            block_id: genesis_id,
            header: genesis_header,
            activated_protocol_features: activated_set,
            core,
            active_finalizer_policy,
            active_proposer_policy,
            latest_proposed_proposer_policy: None,
            latest_pending_proposer_policy: None,
            proposed_finalizer_policies: vec![],
            pending_finalizer_policy: None,
            latest_qc_claim_block_active_finalizer_policy: None,
            finalizer_policy_generation: 1,
            last_pending_finalizer_policy_digest: fin_policy_digest,
            last_pending_finalizer_policy_start_timestamp: genesis_slot,
        };

        let mut state = ChainState::new_in_memory(ReversibleLimits::default());
        let raw_bs = encode_v8_savanna_state_bytes(&bootstrap, genesis_block_num);
        state
            .put_slot(StorageSlot::BlockState, SINGLETON_KEY.to_vec(), raw_bs)
            .unwrap();
        state
            .put_global_property(&GlobalPropertyRow {
                proposed_schedule_block_num: None,
                proposed_schedule: antelope_state::types::ProducerAuthoritySchedule {
                    version: 1,
                    producers: vec![],
                },
                configuration: default_chain_config(),
                chain_id: *spec.network.chain_id.as_bytes(),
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
            .unwrap();
        state
            .put_protocol_state(&ProtocolStateRow {
                activated_protocol_features: ProtocolFeature::ALL
                    .iter()
                    .map(|f| ActivatedProtocolFeature {
                        feature_digest: *f.default_digest().as_bytes(),
                        activation_block_num: genesis_block_num,
                    })
                    .collect(),
                preactivated_protocol_features: vec![],
                whitelisted_intrinsics: vec![],
                num_supported_key_types: 3,
            })
            .unwrap();
        state
            .put_dynamic_global_property(&DynamicGlobalPropertyRow {
                global_action_sequence: 1,
            })
            .unwrap();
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
                    max: 1_048_576 * 172_800,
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
            .unwrap();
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
                virtual_net_limit: 1_048_576 * 172_800,
                virtual_cpu_limit: 200_000 * 172_800,
            })
            .unwrap();
        state
            .put_block_summary(
                genesis_block_num as u16,
                &BlockSummaryRow {
                    block_id: *genesis_id.as_bytes(),
                },
            )
            .unwrap();
        seed_account(&mut state, EOSIO_ACCOUNT, &eosio_sk.public_key(), true);
        seed_account(&mut state, n("proda"), &prod_sk.public_key(), false);

        let mut ctrl =
            SavannaChainController::from_chain_state(spec.clone(), state).expect("init ctrl");
        let bs = ctrl
            .encode_v8_block_state_bytes()
            .expect("encode block_state");
        ctrl.state_mut()
            .set_block_state_raw(bs)
            .expect("set block_state");

        let snapshot_path = tmp_dir.join("savanna-genesis-v8.bin");
        ctrl.state()
            .export_to_v8_snapshot_file(&snapshot_path)
            .expect("export genesis snapshot");

        Self {
            spec,
            snapshot_path,
            eosio_sk,
            prod_sk,
            fin_sk,
            genesis_slot,
        }
    }

    fn build_counting_controller(&self) -> SavannaChainController<CountingBackend> {
        let mut state =
            ChainState::with_backend(CountingBackend::new(), ReversibleLimits::default());
        state
            .load_from_v8_snapshot(SnapshotInput::Path(&self.snapshot_path))
            .expect("load genesis snapshot into CountingBackend");
        state.backend().reset_metrics();
        SavannaChainController::from_chain_state(self.spec.clone(), state)
            .expect("init counting controller")
    }

    fn make_strong_qc(&self, ctrl: &SavannaChainController<MemBackend>) -> Qc {
        let hs = ctrl.header_state();
        let bn = hs.block_num();
        let bid = hs.block_id();
        let policies = hs.get_finalizer_policies(bn).unwrap();
        let mut agg = AggregatingQc::new(
            policies.finality_digest,
            Arc::clone(&policies.active_policy),
            policies.pending_policy.clone(),
        )
        .unwrap();
        let sig = bls_sign_vote(&self.fin_sk, &policies.finality_digest, true).unwrap();
        let out = agg
            .ingest_vote(&VoteMessage {
                block_id: bid,
                strong: true,
                finalizer_key: self.fin_sk.public_key(),
                sig,
            })
            .unwrap();
        assert!(matches!(out, VoteIngestOutcome::Accepted { .. }));
        let qc = agg.get_best_qc(bn).unwrap().expect("QC quorum met");
        verify_qc(&qc, &policies).unwrap();
        qc
    }

    /// Produces `count` consecutive valid Savanna blocks (`101..=100+count`).
    ///
    /// `attach_qc_fn(block_num)` decides whether to attach a Strong QC on the prior block,
    /// and `new_account_fn(block_num)` optionally injects a real signed `eosio::newaccount`
    /// transaction into that block.
    fn produce_blocks(
        &self,
        count: u32,
        attach_qc_fn: impl Fn(u32) -> bool,
        new_account_fn: impl Fn(u32) -> Option<Name>,
    ) -> Vec<GeneratedBlock> {
        let mut state = ChainState::new_in_memory(ReversibleLimits::default());
        state
            .load_from_v8_snapshot(SnapshotInput::Path(&self.snapshot_path))
            .unwrap();
        let mut ctrl = SavannaChainController::from_chain_state(self.spec.clone(), state).unwrap();
        let mut key_store = LocalKeyStore::new();
        key_store.insert_block_key(self.prod_sk.clone());

        let mut blocks = Vec::with_capacity(count as usize);
        let mut pending_qc: Option<Qc> = None;

        for idx in 1..=count {
            let target_bn = 100 + idx;
            let target_slot = BlockSlot::new(self.genesis_slot.as_u32() + idx);
            let prev_head = ctrl.head();

            let mut txs = Vec::new();
            if let Some(acct_name) = new_account_fn(target_bn) {
                txs.push(mk_newaccount_tx(
                    &self.spec,
                    prev_head.block_id,
                    prev_head.slot,
                    EOSIO_ACCOUNT,
                    acct_name,
                    self.eosio_sk.public_key(),
                    &self.eosio_sk,
                ));
            }

            let qc_for_block = if attach_qc_fn(target_bn) {
                pending_qc.take()
            } else {
                None
            };

            let produced = ctrl
                .produce_block(
                    ProduceBlockRequest {
                        slot: target_slot,
                        expected_producer: Some(n("proda")),
                        qc: qc_for_block,
                        qc_proof: None,
                        candidate_transactions: txs,
                        additional_protocol_feature_activations: vec![],
                        max_block_cpu_budget_us: None,
                        max_transaction_time_us: None,
                        production_deadline: None,
                    },
                    &key_store,
                    None,
                )
                .unwrap_or_else(|e| panic!("produce block #{target_bn} failed: {e}"));

            let out = &produced.detailed.outcome;
            assert_eq!(out.block_num, target_bn);

            if attach_qc_fn(target_bn + 1) {
                pending_qc = Some(self.make_strong_qc(&ctrl));
            }

            blocks.push(GeneratedBlock {
                block_num: out.block_num,
                block_id: out.block_id,
                previous_id: prev_head.block_id,
                lib_num: out.last_irreversible_block_num,
                raw_bytes: produced.raw_signed_block,
            });
        }

        blocks
    }

    fn mdbx_runtime_config(
        &self,
        data_dir: PathBuf,
        snapshot: Option<String>,
        snapshot_dir: Option<PathBuf>,
        snapshot_interval_blocks: Option<u64>,
    ) -> NodeRuntimeConfig {
        NodeRuntimeConfig {
            spec: self.spec.clone(),
            chain_id: self.spec.network.chain_id,
            allow_chain_id_override: false,
            snapshot,
            genesis_json: None,
            genesis_finalizer_keys: Vec::new(),
            reset_from_snapshot: false,
            snapshot_sha256: None,
            allow_insecure_http: false,
            backend: ReplayBackendKind::Mdbx,
            data_dir,
            redb_path: None,
            mdbx_path: None,
            engine: ExecutionTier::Wasmi,
            p2p_listen: None,
            p2p_peers: Vec::new(),
            p2p_suppress_tx_gossip: false,
            p2p_tx_isolated_peers: Vec::new(),
            http_listen: None,
            ship_listen: None,
            ship_dir: None,
            monitor_listen: None,
            deep_api: None,
            wormdb: None,
            state_commitment_hook: false,
            finality_data_history: false,
            ship_retain_blocks: 64,
            snapshot_dir,
            snapshot_interval_blocks,
            enable_admin_snapshot_api: false,
            io_timeout: Duration::from_secs(10),
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            sync_batch_size: 32,
            contracts_console: false,
            p2p_keepalive_interval: antelope_node::p2p_server::DEFAULT_KEEPALIVE_INTERVAL,
            p2p_max_messages_per_sec_per_peer:
                antelope_node::p2p_server::DEFAULT_MAX_MESSAGES_PER_SEC_PER_PEER,
            p2p_inbound_admission: antelope_node::p2p_admission::InboundAdmissionConfig::default(),
            vote_threads: usize::from(antelope_node::config::DEFAULT_VOTE_THREADS),
        }
    }
}

// =============================================================================
// 1. Batched LIB Commit Coalescing, Interval=1 Parity & Reversible Depth Cap (<64)
// =============================================================================

#[test]
fn batched_lib_commit_coalesces_apply_batch_and_caps_reversible_block_count() {
    let tmp = TempDir::new().unwrap();
    let fixture = TestChainFixture::create(tmp.path(), 0x71);

    // Produce 30 real Savanna blocks (#101..=#130) with Strong QCs advancing LIB every block
    // (after the 2-chain Savanna ramp-up: #103 finalizes #101 .. #130 finalizes #128).
    let blocks_30 = fixture.produce_blocks(
        30,
        |bn| bn >= 102,
        |bn| matches!(bn, 102 | 108 | 115 | 124 | 129).then(|| acct_for_block("acct", bn)),
    );
    assert_eq!(blocks_30.last().unwrap().block_num, 130);
    assert_eq!(blocks_30.last().unwrap().lib_num, 128);

    // Part A: `lib_sync_interval == 1` (default) MUST commit on EVERY block where LIB advances.
    let mut ctrl_immediate = fixture.build_counting_controller();
    assert_eq!(ctrl_immediate.state().lib_sync_interval(), 1);
    let mut prev_lib = ctrl_immediate.state().committed_lib_block_num();
    let mut expected_immediate_commits = 0usize;
    for blk in &blocks_30 {
        let out = ctrl_immediate
            .apply_block_detailed(&blk.raw_bytes)
            .expect("apply immediate");
        if out.outcome.last_irreversible_block_num > prev_lib {
            expected_immediate_commits += 1;
            prev_lib = out.outcome.last_irreversible_block_num;
            assert_eq!(
                ctrl_immediate.state().committed_lib_block_num(),
                out.outcome.last_irreversible_block_num,
                "lib_sync_interval=1 must commit every LIB advance immediately"
            );
        }
    }
    let immediate_batches = ctrl_immediate.state().backend().batches();
    assert_eq!(expected_immediate_commits, 28);
    assert_eq!(
        immediate_batches.len(),
        28,
        "lib_sync_interval=1 must perform 28 separate apply_batch commits"
    );
    assert!(
        immediate_batches
            .iter()
            .all(|(_, dur)| *dur == Some(DurabilityMode::Durable)),
        "lib_sync_interval=1 must request Durable on every commit"
    );
    let immediate_total_ops: usize = immediate_batches.iter().map(|(ops, _)| *ops).sum();

    // Part B: `lib_sync_interval == 25` MUST coalesce blocks 101..=125 into ONE batched txn!
    let mut ctrl_batched = fixture.build_counting_controller();
    ctrl_batched.set_lib_sync_interval(25);

    for blk in &blocks_30 {
        let out = ctrl_batched
            .apply_block_detailed(&blk.raw_bytes)
            .expect("apply batched");
        let calls = ctrl_batched.state().backend().batches().len();
        if out.outcome.last_irreversible_block_num < 125 {
            assert_eq!(
                calls, 0,
                "LIB #{} (< 125) must stay deferred mid-batch",
                out.outcome.last_irreversible_block_num
            );
            assert_eq!(ctrl_batched.state().committed_lib_block_num(), 100);
        } else {
            assert_eq!(
                calls, 1,
                "LIB #125..=#128 must have fired exactly ONE batched apply_batch call"
            );
            assert_eq!(ctrl_batched.state().committed_lib_block_num(), 125);
        }
    }

    let batched_before_flush = ctrl_batched.state().backend().batches();
    assert_eq!(batched_before_flush.len(), 1);
    assert_eq!(
        batched_before_flush[0].1,
        Some(DurabilityMode::Durable),
        "25-block batch must trigger Durable barrier in the single commit"
    );
    // Deduplication MUST strictly reduce total backend write ops vs 25 separate commits!
    let immediate_first_25_ops: usize = immediate_batches[..25].iter().map(|(ops, _)| *ops).sum();
    assert!(
        batched_before_flush[0].0 < immediate_first_25_ops,
        "batched deduplication must write fewer ops ({}) than 25 individual commits ({immediate_first_25_ops})",
        batched_before_flush[0].0
    );

    // `flush_irreversible()` MUST flush deferred blocks #126..=#128 and call backend.sync()!
    ctrl_batched
        .flush_irreversible()
        .expect("flush_irreversible");
    assert_eq!(ctrl_batched.state().committed_lib_block_num(), 128);
    assert_eq!(ctrl_batched.state().backend().batches().len(), 2);
    assert_eq!(ctrl_batched.state().backend().sync_count(), 1);
    assert!(
        ctrl_batched
            .state()
            .backend()
            .batches()
            .iter()
            .map(|(n, _)| *n)
            .sum::<usize>()
            < immediate_total_ops
    );

    // Export v8 snapshots from BOTH controllers and assert bit-exact state parity!
    let snap_a = tmp.path().join("snap_immediate.bin");
    let snap_b = tmp.path().join("snap_batched.bin");
    let sum_a = ctrl_immediate
        .state()
        .export_to_v8_snapshot_file(&snap_a)
        .expect("export immediate snapshot");
    let sum_b = ctrl_batched
        .state()
        .export_to_v8_snapshot_file(&snap_b)
        .expect("export batched snapshot");
    assert_eq!(
        sum_a.uncompressed_sha256, sum_b.uncompressed_sha256,
        "batched LIB commits must produce bit-exact identical v8 state snapshot"
    );
    assert_eq!(sum_a.total_rows_written, sum_b.total_rows_written);

    // Part C: `reversible_block_count() >= 64` MUST force a batched LIB commit even when
    // `pending_finalized < lib_sync_interval` (capping reversible depth < 64).
    // Finalize only #101..=#103 (`pending_finalized == 3 < 25`), then stall finality through #164:
    // blocks #101..=#163 stay deferred (`reversible_block_count == 63`, 0 commits), and block #164
    // hits `reversible_block_count == 64` with `pending_finalized == 3 > 0`, forcing immediate
    // commit of #101..=#103 and dropping `reversible_block_count` back to 61 (< 64)!
    let finalize_then_stall = fixture.produce_blocks(64, |bn| (102..=105).contains(&bn), |_| None);
    let mut ctrl_cap = fixture.build_counting_controller();
    ctrl_cap.set_lib_sync_interval(25);

    for blk in &finalize_then_stall {
        let out = ctrl_cap
            .apply_block_detailed(&blk.raw_bytes)
            .expect("apply finalize/stall block");
        if blk.block_num < 164 {
            assert_eq!(
                ctrl_cap.state().backend().batches().len(),
                0,
                "block #{} (rev_count={}, pending_finalized={}) must remain deferred before 64-block cap",
                blk.block_num,
                ctrl_cap.state().reversible_block_count(),
                out.outcome
                    .last_irreversible_block_num
                    .saturating_sub(ctrl_cap.state().committed_lib_block_num())
            );
            assert_eq!(ctrl_cap.state().committed_lib_block_num(), 100);
        } else {
            assert_eq!(blk.block_num, 164);
            assert_eq!(out.outcome.last_irreversible_block_num, 103);
            assert_eq!(
                ctrl_cap.state().backend().batches().len(),
                1,
                "hitting reversible_block_count == 64 with pending_finalized == 3 must trigger batched commit"
            );
            assert_eq!(
                ctrl_cap.state().backend().batches()[0].1,
                None,
                "3-block cap flush (< 25) must use NoMetaSync (None override)"
            );
            assert_eq!(ctrl_cap.state().committed_lib_block_num(), 103);
            assert_eq!(
                ctrl_cap.state().reversible_block_count(),
                61,
                "reversible_block_count must drop from 64 to 61 (< 64) after flushing #101..=#103"
            );
        }
    }
}

// =============================================================================
// 2. Ungraceful Kill Mid-Batch Crash Simulation & Startup Recovery Parity
// =============================================================================

#[tokio::test]
async fn ungraceful_crash_mid_batch_resumes_from_block_log_and_fork_db_with_exact_parity() {
    let tmp = TempDir::new().unwrap();
    let fixture = TestChainFixture::create(tmp.path(), 0x72);

    // Produce 20 real Savanna blocks (#101..=#120) with real state-mutating `newaccount` txs
    // spread across both finalized-in-BlockLog (#102, #105, #110) and reversible-in-fork_db
    // (#114, #115) and post-resume (#118) heights!
    let blocks_20 = fixture.produce_blocks(
        20,
        |bn| bn >= 102,
        |bn| matches!(bn, 102 | 105 | 110 | 114 | 115 | 118).then(|| acct_for_block("usr", bn)),
    );
    assert_eq!(blocks_20[14].block_num, 115);
    assert_eq!(blocks_20[14].lib_num, 113);
    assert_eq!(blocks_20[19].block_num, 120);
    assert_eq!(blocks_20[19].lib_num, 118);

    // Ground-truth uninterrupted reference node through #101..=#120.
    let ref_dir = tmp.path().join("ref-node");
    let ref_cfg = fixture.mdbx_runtime_config(
        ref_dir,
        Some(fixture.snapshot_path.to_string_lossy().into_owned()),
        None,
        None,
    );
    let ref_handle = NodeRuntime::start(ref_cfg)
        .await
        .expect("start reference node");
    for blk in &blocks_20 {
        ref_handle
            .apply_raw_block(blk.raw_bytes.clone())
            .await
            .expect("apply ref block");
    }
    let ref_head = ref_handle.head_state().await.expect("ref head");
    assert_eq!(ref_head.block_num, 120);
    assert_eq!(ref_head.last_irreversible_block_num, 118);
    let ref_snap_path = tmp.path().join("ref-120.bin");
    let ref_snap = ref_handle
        .export_snapshot_now(Some(ref_snap_path))
        .await
        .expect("export ref snapshot");
    ref_handle
        .wait_stopped()
        .await
        .expect("stop reference node");

    // Helper: create a crashed data_dir where MDBX is durably committed ONLY at L0 = #100
    // (closed cleanly so MDBX file lock is free), while `BlockLog` holds finalized blocks
    // `101..=block_log_end` and `fork_db.dat` holds `fork_db_start..=115`.
    let prepare_crash_dir = |name: &str, block_log_end: usize, fork_db_start: usize| -> PathBuf {
        let dir = tmp.path().join(name);
        std::fs::create_dir_all(&dir).unwrap();
        // 1. Seed MDBX strictly at L0 = #100 (exact pre-batch checkpoint).
        {
            let mut st = ChainState::open_mdbx(
                dir.join("state-mdbx"),
                DurabilityMode::NoMetaSync,
                ReversibleLimits::default(),
            )
            .expect("open crash mdbx");
            st.load_from_v8_snapshot(SnapshotInput::Path(&fixture.snapshot_path))
                .expect("load genesis into crash mdbx");
            st.sync_backend().expect("sync genesis mdbx");
        }
        // 2. Write finalized blocks #101..=block_log_end into BlockLog.
        {
            let mut log = BlockLog::open(dir.join("blocks")).expect("open crash BlockLog");
            for blk in &blocks_20[..block_log_end] {
                log.append_raw(blk.block_num, blk.block_id, &blk.raw_bytes)
                    .expect("append to crash BlockLog");
            }
        }
        // 3. Write fork_db.dat entries from fork_db_start..=115.
        {
            let mut fdb = ForkDbStore::open(dir.join("fork_db.dat")).expect("open crash fork_db");
            for blk in &blocks_20[fork_db_start..15] {
                fdb.insert(ForkDbEntry {
                    block_num: blk.block_num,
                    block_id: blk.block_id,
                    previous_id: blk.previous_id,
                    raw_signed_block: blk.raw_bytes.clone(),
                })
                .expect("insert crash fork_db entry");
            }
            fdb.persist().expect("persist crash fork_db");
        }
        dir
    };

    // Scenario A: MDBX at #100, BlockLog holds #101..=#113, fork_db.dat holds #101..=#115
    // (overlapping BlockLog + fork_db.dat mid-batch crash).
    let crash_dir_a = prepare_crash_dir("crash-overlap", 13, 0);
    let resume_cfg_a = fixture.mdbx_runtime_config(crash_dir_a, None, None, None);
    let resumed_a = NodeRuntime::start(resume_cfg_a)
        .await
        .expect("resume from mid-batch crash (overlapping)");
    assert_eq!(
        resumed_a.boot_mode(),
        &BootMode::Resumed {
            backend: "mdbx",
            checkpoint_block_num: 100,
            replayed_fork_db_blocks: 15,
        }
    );
    let head_a = resumed_a.head_state().await.expect("resumed_a head");
    assert_eq!(head_a.block_num, 115);
    assert_eq!(head_a.block_id, blocks_20[14].block_id);
    assert_eq!(head_a.last_irreversible_block_num, 113);

    for blk in &blocks_20[15..] {
        resumed_a
            .apply_raw_block(blk.raw_bytes.clone())
            .await
            .expect("apply post-resume block A");
    }
    let final_head_a = resumed_a.head_state().await.expect("final head A");
    assert_eq!(final_head_a.block_num, ref_head.block_num);
    assert_eq!(final_head_a.block_id, ref_head.block_id);
    assert_eq!(
        final_head_a.last_irreversible_block_num,
        ref_head.last_irreversible_block_num
    );
    let snap_a_path = tmp.path().join("resumed-a-120.bin");
    let snap_a = resumed_a
        .export_snapshot_now(Some(snap_a_path.clone()))
        .await
        .expect("export resumed_a snapshot");
    assert_eq!(
        snap_a.uncompressed_sha256, ref_snap.uncompressed_sha256,
        "resumed node (overlapping BlockLog + fork_db) must achieve bit-exact state parity"
    );
    assert_eq!(snap_a.total_rows, ref_snap.total_rows);
    resumed_a.wait_stopped().await.expect("stop resumed_a");

    // Verify all 6 created accounts (finalized + reversible + post-resume) exist in reloaded state!
    let mut check_state = ChainState::new_in_memory(ReversibleLimits::default());
    check_state
        .load_from_v8_snapshot(SnapshotInput::Path(&snap_a_path))
        .expect("reload resumed_a snapshot");
    for bn in [102u32, 105, 110, 114, 115, 118] {
        let acct = acct_for_block("usr", bn);
        assert!(
            check_state.get_account(acct.as_u64()).unwrap().is_some(),
            "account {acct} created at block #{bn} must survive mid-batch crash recovery"
        );
    }

    // Scenario B: MDBX at #100, BlockLog holds #101..=#113, fork_db.dat holds ONLY reversible tip
    // #114..=#115 — proves startup MUST replay contiguous BlockLog (#101..=#113) FIRST so #114
    // links cleanly into `fork_tree`!
    let crash_dir_b = prepare_crash_dir("crash-disjoint", 13, 13);
    let resume_cfg_b = fixture.mdbx_runtime_config(crash_dir_b, None, None, None);
    let resumed_b = NodeRuntime::start(resume_cfg_b)
        .await
        .expect("resume from mid-batch crash (disjoint BlockLog + fork_db)");
    assert_eq!(
        resumed_b.boot_mode(),
        &BootMode::Resumed {
            backend: "mdbx",
            checkpoint_block_num: 100,
            replayed_fork_db_blocks: 15,
        }
    );
    let head_b = resumed_b.head_state().await.expect("resumed_b head");
    assert_eq!(head_b.block_num, 115);
    assert_eq!(head_b.block_id, blocks_20[14].block_id);
    assert_eq!(head_b.last_irreversible_block_num, 113);

    for blk in &blocks_20[15..] {
        resumed_b
            .apply_raw_block(blk.raw_bytes.clone())
            .await
            .expect("apply post-resume block B");
    }
    let snap_b_path = tmp.path().join("resumed-b-120.bin");
    let snap_b = resumed_b
        .export_snapshot_now(Some(snap_b_path))
        .await
        .expect("export resumed_b snapshot");
    assert_eq!(
        snap_b.uncompressed_sha256, ref_snap.uncompressed_sha256,
        "resumed node (disjoint BlockLog -> fork_db) must achieve bit-exact state parity"
    );
    assert_eq!(snap_b.total_rows, ref_snap.total_rows);
    resumed_b.wait_stopped().await.expect("stop resumed_b");

    // Scenario C: MDBX at #100, BlockLog holds #101..=#113, and `fork_db.dat` is completely absent
    // (simulating `kill -9` before the first durable checkpoint ever persisted `fork_db.dat`).
    // Startup MUST recover all 13 finalized blocks directly from `BlockLog` and resume cleanly.
    let crash_dir_c = tmp.path().join("crash-blocklog-only");
    std::fs::create_dir_all(&crash_dir_c).unwrap();
    {
        let mut st = ChainState::open_mdbx(
            crash_dir_c.join("state-mdbx"),
            DurabilityMode::NoMetaSync,
            ReversibleLimits::default(),
        )
        .expect("open crash mdbx C");
        st.load_from_v8_snapshot(SnapshotInput::Path(&fixture.snapshot_path))
            .expect("load genesis into crash mdbx C");
        st.sync_backend().expect("sync genesis mdbx C");
    }
    {
        let mut log = BlockLog::open(crash_dir_c.join("blocks")).expect("open crash BlockLog C");
        for blk in &blocks_20[..13] {
            log.append_raw(blk.block_num, blk.block_id, &blk.raw_bytes)
                .expect("append to crash BlockLog C");
        }
    }
    assert!(!crash_dir_c.join("fork_db.dat").exists());
    let resume_cfg_c = fixture.mdbx_runtime_config(crash_dir_c, None, None, None);
    let resumed_c = NodeRuntime::start(resume_cfg_c)
        .await
        .expect("resume from mid-batch crash (BlockLog only)");
    assert_eq!(
        resumed_c.boot_mode(),
        &BootMode::Resumed {
            backend: "mdbx",
            checkpoint_block_num: 100,
            replayed_fork_db_blocks: 13,
        }
    );
    let head_c = resumed_c.head_state().await.expect("resumed_c head");
    assert_eq!(head_c.block_num, 113);
    assert_eq!(head_c.block_id, blocks_20[12].block_id);
    assert_eq!(head_c.last_irreversible_block_num, 111);
    for blk in &blocks_20[13..] {
        resumed_c
            .apply_raw_block(blk.raw_bytes.clone())
            .await
            .expect("apply post-resume block C");
    }
    let snap_c_path = tmp.path().join("resumed-c-120.bin");
    let snap_c = resumed_c
        .export_snapshot_now(Some(snap_c_path))
        .await
        .expect("export resumed_c snapshot");
    assert_eq!(
        snap_c.uncompressed_sha256, ref_snap.uncompressed_sha256,
        "resumed node (BlockLog-only crash) must achieve bit-exact state parity"
    );
    assert_eq!(snap_c.total_rows, ref_snap.total_rows);
    resumed_c.wait_stopped().await.expect("stop resumed_c");
}

// =============================================================================
// 3. Live Runtime `fork_db` Pruning Bound & Snapshot Export LIB Flush
// =============================================================================

#[tokio::test]
async fn runtime_fork_db_pruning_respects_committed_lib_and_snapshot_export_flushes_lib() {
    let tmp = TempDir::new().unwrap();
    let fixture = TestChainFixture::create(tmp.path(), 0x73);

    // Produce 27 blocks (#101..=#127) so LIB reaches #125 (crossing the 25-block batch boundary).
    let blocks_27 = fixture.produce_blocks(
        27,
        |bn| bn >= 102,
        |bn| matches!(bn, 105 | 112 | 125 | 127).then(|| acct_for_block("live", bn)),
    );
    assert_eq!(blocks_27.last().unwrap().block_num, 127);
    assert_eq!(blocks_27.last().unwrap().lib_num, 125);

    // Part A: Live batch boundary persistence & fork_db pruning invariants (no periodic snapshots).
    let live_dir = tmp.path().join("live-batch-node");
    let live_cfg = fixture.mdbx_runtime_config(
        live_dir.clone(),
        Some(fixture.snapshot_path.to_string_lossy().into_owned()),
        None,
        None,
    );
    let handle = NodeRuntime::start(live_cfg)
        .await
        .expect("start live mdbx node");

    // Apply #101..=#115 (15 blocks, LIB = #113 < 125 -> mid-batch).
    for blk in &blocks_27[..15] {
        handle
            .apply_raw_block(blk.raw_bytes.clone())
            .await
            .expect("apply block <= 115");
    }
    let head_115 = handle.head_state().await.expect("head at 115");
    assert_eq!(head_115.block_num, 115);
    assert_eq!(head_115.last_irreversible_block_num, 113);

    // Apply #116..=#127 -> LIB hits #125 (pending_finalized == 25) -> batched MDBX commit fires,
    // `fork_db` prunes strictly up to `committed_lib == 125` and persists to disk immediately!
    for blk in &blocks_27[15..] {
        handle
            .apply_raw_block(blk.raw_bytes.clone())
            .await
            .expect("apply block 116..=127");
    }
    let head_127 = handle.head_state().await.expect("head at 127");
    assert_eq!(head_127.block_num, 127);
    assert_eq!(head_127.last_irreversible_block_num, 125);

    // Inspect persisted `fork_db.dat` on disk BEFORE stopping the node!
    let disk_fork_db =
        ForkDbStore::open(live_dir.join("fork_db.dat")).expect("read persisted fork_db.dat");
    let mut disk_nums: Vec<u32> = disk_fork_db.entries().map(|e| e.block_num).collect();
    disk_nums.sort_unstable();
    assert_eq!(
        disk_nums,
        vec![126, 127],
        "after 25-block batch commit to LIB #125, fork_db.dat must be persisted with strictly blocks > 125"
    );

    handle.wait_stopped().await.expect("stop live batch node");

    // Reopen MDBX directly and confirm persisted checkpoint reached #125!
    {
        let mdbx_state = ChainState::open_mdbx(
            live_dir.join("state-mdbx"),
            DurabilityMode::NoMetaSync,
            ReversibleLimits::default(),
        )
        .expect("reopen mdbx");
        let ckpt = mdbx_state
            .get_finalized_checkpoint()
            .expect("read ckpt")
            .expect("ckpt present");
        assert_eq!(ckpt.block_num, 125);
        assert_eq!(ckpt.block_id, *blocks_27[24].block_id.as_bytes());
    }

    // Part B: Verify BOTH on-demand (`perform_snapshot_export`) and periodic snapshot exports
    // call `flush_irreversible()` BEFORE `export_snapshot_v8_atomic` even mid-batch (< 25 blocks)!
    // First test on-demand `perform_snapshot_export` in isolation (`snapshot_interval_blocks: None`):
    // apply #101..=#109 (LIB=#107 < 25), call `export_snapshot_now` (flushes committed_lib -> #107),
    // then apply #110 (LIB=#108, pending_finalized=1 < 25) -> `fork_db` prunes #101..=#107 and
    // persists `[108, 109, 110]` on disk, proving `perform_snapshot_export` flushed MDBX to #107!
    let manual_node_dir = tmp.path().join("manual-snap-flush-node");
    let manual_snap_dir = tmp.path().join("manual-snap-exports");
    let manual_cfg = fixture.mdbx_runtime_config(
        manual_node_dir.clone(),
        Some(fixture.snapshot_path.to_string_lossy().into_owned()),
        Some(manual_snap_dir.clone()),
        None,
    );
    let manual_handle = NodeRuntime::start(manual_cfg)
        .await
        .expect("start manual snapshot flush node");
    for blk in &blocks_27[..9] {
        manual_handle
            .apply_raw_block(blk.raw_bytes.clone())
            .await
            .expect("apply block <= 109 (manual)");
    }
    // `NodeRuntime::start` stamps an empty v2 `fork_db.dat` at creation to pin
    // persisted identity; mid-batch before snapshot flush it must still hold
    // zero entries (not prematurely pruned/persisted with mid-batch blocks).
    let pre_manual_fdb = ForkDbStore::open(manual_node_dir.join("fork_db.dat"))
        .expect("read creation-stamped fork_db.dat before manual snapshot flush");
    assert!(
        pre_manual_fdb.persisted_identity().is_some(),
        "creation-stamped fork_db.dat must carry v2 persisted identity"
    );
    assert!(
        pre_manual_fdb.is_empty(),
        "mid-batch before snapshot flush, fork_db.dat must not be prematurely pruned/persisted"
    );
    let manual_snap_path = manual_snap_dir.join("manual-h109.bin");
    let manual_sum = manual_handle
        .export_snapshot_now(Some(manual_snap_path.clone()))
        .await
        .expect("manual snapshot export mid-batch");
    assert_eq!(manual_sum.block_num, 109);
    assert!(manual_snap_path.exists());

    // Reload exported mid-batch snapshot to verify valid v8 state at #109.
    let mut reload_109 = ChainState::new_in_memory(ReversibleLimits::default());
    let loaded_109 = reload_109
        .load_from_v8_snapshot(SnapshotInput::Path(&manual_snap_path))
        .expect("reload manual mid-batch snapshot");
    assert_eq!(loaded_109.head_block_num, Some(109));
    assert!(
        reload_109
            .get_account(acct_for_block("live", 105).as_u64())
            .unwrap()
            .is_some()
    );

    // Apply #110 (still < 25 blocks total): because `perform_snapshot_export` flushed MDBX
    // `committed_lib` to #107, `fork_db` prunes #101..=#107 and persists `[108, 109, 110]`!
    manual_handle
        .apply_raw_block(blocks_27[9].raw_bytes.clone())
        .await
        .expect("apply block #110 after manual snapshot");
    let post_manual_fdb = ForkDbStore::open(manual_node_dir.join("fork_db.dat"))
        .expect("read fork_db.dat after manual snapshot flush");
    let mut post_manual_nums: Vec<u32> = post_manual_fdb.entries().map(|e| e.block_num).collect();
    post_manual_nums.sort_unstable();
    assert_eq!(
        post_manual_nums,
        vec![108, 109, 110],
        "perform_snapshot_export must flush committed_lib to #107 so subsequent pruning keeps #108..=#110"
    );
    manual_handle
        .wait_stopped()
        .await
        .expect("stop manual snapshot node");

    // Now test periodic snapshot export (`snapshot_interval_blocks: Some(10)`) mid-batch!
    let snap_node_dir = tmp.path().join("periodic-snap-flush-node");
    let snap_out_dir = tmp.path().join("periodic-snap-exports");
    let snap_cfg = fixture.mdbx_runtime_config(
        snap_node_dir.clone(),
        Some(fixture.snapshot_path.to_string_lossy().into_owned()),
        Some(snap_out_dir.clone()),
        Some(10),
    );
    let snap_handle = NodeRuntime::start(snap_cfg)
        .await
        .expect("start periodic snapshot flush node");

    // Apply #101..=#110 (block #110 triggers periodic snapshot export at `applied_since_boot == 10`)!
    for blk in &blocks_27[..10] {
        snap_handle
            .apply_raw_block(blk.raw_bytes.clone())
            .await
            .expect("apply block <= 110 (periodic)");
    }

    // Verify periodic snapshot at #110 exists and reloads cleanly, AND `fork_db.dat` was pruned
    // and persisted at flushed LIB #108 (`[109, 110]`).
    let periodic_snaps: Vec<PathBuf> = std::fs::read_dir(&snap_out_dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|d| d.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|s| s.starts_with("snapshot-h110-"))
        })
        .collect();
    assert_eq!(
        periodic_snaps.len(),
        1,
        "periodic snapshot at #110 must be written"
    );
    let mut reload_110 = ChainState::new_in_memory(ReversibleLimits::default());
    let loaded_110 = reload_110
        .load_from_v8_snapshot(SnapshotInput::Path(&periodic_snaps[0]))
        .expect("reload periodic snapshot at #110");
    assert_eq!(loaded_110.head_block_num, Some(110));

    let post_periodic_fdb = ForkDbStore::open(snap_node_dir.join("fork_db.dat"))
        .expect("read fork_db.dat after periodic snapshot flush");
    let mut post_periodic_nums: Vec<u32> =
        post_periodic_fdb.entries().map(|e| e.block_num).collect();
    post_periodic_nums.sort_unstable();
    assert_eq!(
        post_periodic_nums,
        vec![109, 110],
        "periodic snapshot flush_irreversible must advance committed_lib to #108 and persist fork_db with #109..=#110"
    );

    snap_handle
        .wait_stopped()
        .await
        .expect("stop snapshot node");
}

// =============================================================================
// 4. Multi-Format BlockLog (`NativeV2`, `Spring`, `Hybrid`) Crash Recovery Parity
// =============================================================================

#[tokio::test]
async fn crash_recovery_auto_detects_native_v2_spring_and_hybrid_block_logs_with_exact_parity() {
    let tmp = TempDir::new().unwrap();
    let fixture = TestChainFixture::create(tmp.path(), 0x74);

    let blocks_20 = fixture.produce_blocks(
        20,
        |bn| bn >= 102,
        |bn| matches!(bn, 102 | 106 | 111 | 116 | 119).then(|| acct_for_block("fmt", bn)),
    );
    assert_eq!(blocks_20[12].block_num, 113);
    assert_eq!(blocks_20[19].block_num, 120);

    // Uninterrupted ground-truth reference snapshot at #120.
    let ref_dir = tmp.path().join("ref-multi-fmt");
    let ref_handle = NodeRuntime::start(fixture.mdbx_runtime_config(
        ref_dir,
        Some(fixture.snapshot_path.to_string_lossy().into_owned()),
        None,
        None,
    ))
    .await
    .expect("start ref node");
    for blk in &blocks_20 {
        ref_handle
            .apply_raw_block(blk.raw_bytes.clone())
            .await
            .expect("apply ref block");
    }
    let ref_snap = ref_handle
        .export_snapshot_now(Some(tmp.path().join("ref-multi-120.bin")))
        .await
        .expect("export ref snap");
    ref_handle.wait_stopped().await.expect("stop ref node");

    let seed_mdbx_at_100 = |dir: &Path| {
        std::fs::create_dir_all(dir).unwrap();
        let mut st = ChainState::open_mdbx(
            dir.join("state-mdbx"),
            DurabilityMode::NoMetaSync,
            ReversibleLimits::default(),
        )
        .expect("open mdbx");
        st.load_from_v8_snapshot(SnapshotInput::Path(&fixture.snapshot_path))
            .expect("load genesis");
        st.sync_backend().expect("sync genesis");
    };

    // Prepare 3 crashed node directories (MDBX at #100, BlockLog at #101..=#113, no fork_db.dat):
    // 1. NativeV2 (`ANTBLKZ2`, frame_blocks=4, stride=8)
    let dir_v2 = tmp.path().join("crash-native-v2");
    seed_mdbx_at_100(&dir_v2);
    {
        let mut log = BlockLog::open_with_config(
            dir_v2.join("blocks"),
            BlockLogConfig::native_v2()
                .with_frame_blocks(4)
                .with_stride(8),
        )
        .expect("open NativeV2 crash log");
        for blk in &blocks_20[..13] {
            log.append_raw(blk.block_num, blk.block_id, &blk.raw_bytes)
                .unwrap();
        }
    }

    // 2. Spring v3 (`blocks.log`, stride=8)
    let dir_spring = tmp.path().join("crash-spring");
    seed_mdbx_at_100(&dir_spring);
    {
        let mut log = BlockLog::open_with_config(
            dir_spring.join("blocks"),
            BlockLogConfig::spring()
                .with_chain_id(fixture.spec.network.chain_id)
                .with_stride(8),
        )
        .expect("open Spring crash log");
        for blk in &blocks_20[..13] {
            log.append_raw(blk.block_num, blk.block_id, &blk.raw_bytes)
                .unwrap();
        }
    }

    // 3. Hybrid (RO Spring #101..=#107 + `hybrid_cutoff.toml` + RW NativeV2 #108..=#113)
    let spring_ro_src = tmp.path().join("hybrid-spring-ro-src");
    {
        let mut sp = BlockLog::open_with_config(
            &spring_ro_src,
            BlockLogConfig::spring().with_chain_id(fixture.spec.network.chain_id),
        )
        .expect("seed RO Spring source");
        for blk in &blocks_20[..7] {
            sp.append_raw(blk.block_num, blk.block_id, &blk.raw_bytes)
                .unwrap();
        }
    }
    let dir_hybrid = tmp.path().join("crash-hybrid");
    seed_mdbx_at_100(&dir_hybrid);
    {
        let mut log = BlockLog::open_with_config(
            dir_hybrid.join("blocks"),
            BlockLogConfig::hybrid(&spring_ro_src)
                .with_chain_id(fixture.spec.network.chain_id)
                .with_frame_blocks(4)
                .with_stride(8),
        )
        .expect("open Hybrid crash log");
        for blk in &blocks_20[7..13] {
            log.append_raw(blk.block_num, blk.block_id, &blk.raw_bytes)
                .unwrap();
        }
    }

    for (label, node_dir, expected_fmt) in [
        ("native_v2", dir_v2, BlockLogFormat::NativeV2),
        ("spring", dir_spring, BlockLogFormat::Spring),
        ("hybrid", dir_hybrid, BlockLogFormat::Hybrid),
    ] {
        // Confirm `BlockLog::open` auto-detects the expected format before runtime boot.
        {
            let probe = BlockLog::open(node_dir.join("blocks")).expect("probe format");
            assert_eq!(probe.format(), expected_fmt, "format mismatch for {label}");
            assert_eq!(probe.first_block_num(), Some(101));
            assert_eq!(probe.last_block_num(), Some(113));
        }

        let resumed =
            NodeRuntime::start(fixture.mdbx_runtime_config(node_dir.clone(), None, None, None))
                .await
                .unwrap_or_else(|e| panic!("resume {label} node failed: {e}"));
        assert_eq!(
            resumed.boot_mode(),
            &BootMode::Resumed {
                backend: "mdbx",
                checkpoint_block_num: 100,
                replayed_fork_db_blocks: 13,
            },
            "unexpected boot_mode for {label}"
        );
        for blk in &blocks_20[13..] {
            resumed
                .apply_raw_block(blk.raw_bytes.clone())
                .await
                .unwrap_or_else(|e| panic!("apply post-resume block on {label}: {e}"));
        }
        let snap = resumed
            .export_snapshot_now(Some(tmp.path().join(format!("resumed-{label}-120.bin"))))
            .await
            .expect("export resumed snapshot");
        assert_eq!(
            snap.uncompressed_sha256, ref_snap.uncompressed_sha256,
            "resumed {label} node must match reference snapshot SHA-256 bit-for-bit"
        );
        assert_eq!(snap.total_rows, ref_snap.total_rows);
        resumed.wait_stopped().await.expect("stop resumed node");
    }
}

// =============================================================================
// 5. PRR-054: Block Log Gaps Fail-Stop, Startup Repair from fork_db, Snapshot Boot Placement
// =============================================================================

fn read_checkpoint_block_num(node_dir: &Path) -> u32 {
    let st = ChainState::open_mdbx(
        node_dir.join("state-mdbx"),
        DurabilityMode::NoMetaSync,
        ReversibleLimits::default(),
    )
    .expect("reopen mdbx");
    st.get_finalized_checkpoint()
        .expect("read ckpt")
        .expect("ckpt present")
        .block_num
}

fn write_block_log(dir: &Path, blocks: &[GeneratedBlock]) {
    if dir.exists() {
        std::fs::remove_dir_all(dir).expect("remove old block log");
    }
    let mut log = BlockLog::open(dir).expect("open block log");
    for blk in blocks {
        log.append_raw(blk.block_num, blk.block_id, &blk.raw_bytes)
            .expect("append block");
    }
}

fn write_fork_db(path: &Path, blocks: &[GeneratedBlock]) {
    if path.exists() {
        std::fs::remove_file(path).expect("remove old fork_db.dat");
    }
    let mut fdb = ForkDbStore::open(path).expect("open fork_db");
    for blk in blocks {
        fdb.insert(ForkDbEntry {
            block_num: blk.block_num,
            block_id: blk.block_id,
            previous_id: blk.previous_id,
            raw_signed_block: blk.raw_bytes.clone(),
        })
        .expect("insert fork_db entry");
    }
    fdb.persist().expect("persist fork_db");
}

fn assert_block_log_matches(dir: &Path, first: u32, last: u32, blocks: &[GeneratedBlock]) {
    let log = BlockLog::open(dir).expect("reopen block log");
    assert_eq!(log.first_block_num(), Some(first), "block log first block");
    assert_eq!(log.last_block_num(), Some(last), "block log last block");
    for blk in blocks
        .iter()
        .filter(|b| (first..=last).contains(&b.block_num))
    {
        assert_eq!(
            log.get_block_id_by_num(blk.block_num).unwrap(),
            Some(blk.block_id),
            "block log block #{}",
            blk.block_num
        );
    }
}

fn copy_dir_recursive(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("create copy target dir");
    for entry in std::fs::read_dir(from).expect("read dir to copy") {
        let entry = entry.expect("dir entry");
        let target = to.join(entry.file_name());
        if entry.file_type().expect("file type").is_dir() {
            copy_dir_recursive(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).expect("copy file");
        }
    }
}

/// PRR-054 strict ordering, crash simulation: the controller defers every finalized-state
/// commit until the node has appended and fsynced the finalized blocks to the block log. A
/// block log append failure on the block that completes a 25-block LIB batch must therefore
/// stop the node with the committed state still at or below the block log tip, so the next
/// startup needs no gap repair at all (it replays the block log above the committed state).
#[tokio::test]
async fn prr054_block_log_append_failure_stops_node_before_state_passes_block_log() {
    let tmp = TempDir::new().unwrap();
    let fixture = TestChainFixture::create(tmp.path(), 0x75);
    let blocks = fixture.produce_blocks(30, |bn| bn >= 102, |_| None);
    assert_eq!(blocks[25].lib_num, 124);
    assert_eq!(blocks[26].block_num, 127);
    assert_eq!(blocks[26].lib_num, 125);
    assert_eq!(blocks[29].lib_num, 128);

    let node_dir = tmp.path().join("fail-stop-node");
    let snapshot = Some(fixture.snapshot_path.to_string_lossy().into_owned());
    let handle =
        NodeRuntime::start(fixture.mdbx_runtime_config(node_dir.clone(), snapshot, None, None))
            .await
            .expect("start node");
    for blk in &blocks[..26] {
        handle
            .apply_raw_block(blk.raw_bytes.clone())
            .await
            .expect("apply block <= 126");
    }
    assert_eq!(handle.block_log_last_block_num(), 124);
    assert_eq!(
        handle.committed_lib_block_num(),
        100,
        "24 pending finalized blocks stay inside the deferred commit batch"
    );

    // Block #127 finalizes #125 and completes the 25-block batch, but the block log append of
    // #125 fails (disk error). With strict ordering the state commit never runs: the node stops
    // with the committed state still at #100.
    handle.inject_block_log_append_failures_for_test(1);
    let err = handle
        .apply_raw_block(blocks[26].raw_bytes.clone())
        .await
        .expect_err("block log append failure must fail the block");
    assert!(
        format!("{err:#}").contains("injected block log append failure"),
        "{err:#}"
    );
    let drained = tokio::time::timeout(Duration::from_secs(30), handle.wait_for_drain_exit())
        .await
        .expect("fail-stop must resolve promptly");
    let drain_err = drained.expect_err("a block log failure is never a graceful drain");
    assert!(
        format!("{drain_err:#}").contains("injected block log append failure"),
        "{drain_err:#}"
    );
    let failure = handle
        .critical_failure()
        .expect("critical failure recorded");
    assert_eq!(failure.thread, "antelope-chain-writer");
    assert_eq!(
        handle.committed_lib_block_num(),
        100,
        "state must not be committed after a failed block log append"
    );
    assert!(handle.committed_lib_block_num() <= handle.block_log_durable_tip());
    assert!(
        handle
            .apply_raw_block(blocks[27].raw_bytes.clone())
            .await
            .is_err(),
        "a halted writer must not apply further blocks"
    );
    let stop_err = handle
        .wait_stopped()
        .await
        .expect_err("wait_stopped must report the block log failure");
    assert!(format!("{stop_err:#}").contains("injected block log append failure"));

    // On disk: the committed state (#100) is at or below the block log tip (#124), and
    // fork_db.dat keeps every block above the committed state.
    let checkpoint = read_checkpoint_block_num(&node_dir);
    assert_eq!(checkpoint, 100);
    assert_block_log_matches(&node_dir.join("blocks"), 101, 124, &blocks);
    assert!(
        checkpoint <= 124,
        "committed state must never pass the block log tip"
    );
    let fdb = ForkDbStore::open(node_dir.join("fork_db.dat")).expect("read fork_db.dat");
    let fdb_nums: BTreeSet<u32> = fdb.entries().map(|e| e.block_num).collect();
    assert!(
        (101..=127).all(|bn| fdb_nums.contains(&bn)),
        "fork_db.dat must keep every block above the committed state: {fdb_nums:?}"
    );

    // (a) No gap repair needed: even WITHOUT fork_db.dat the node restarts from the block log
    //     alone (a gap would make startup fail with "fork_db.dat cannot fill the gap").
    let no_fdb_dir = tmp.path().join("fail-stop-node-no-fork-db");
    copy_dir_recursive(&node_dir, &no_fdb_dir);
    std::fs::remove_file(no_fdb_dir.join("fork_db.dat")).expect("drop fork_db.dat");
    let from_log =
        NodeRuntime::start(fixture.mdbx_runtime_config(no_fdb_dir.clone(), None, None, None))
            .await
            .expect("restart needs no gap repair: the block log covers the committed state");
    assert_eq!(
        from_log.boot_mode(),
        &BootMode::Resumed {
            backend: "mdbx",
            checkpoint_block_num: 100,
            replayed_fork_db_blocks: 24,
        }
    );
    let head = from_log.head_state().await.expect("head");
    assert_eq!(head.block_num, 124);
    assert_eq!(head.block_id, blocks[23].block_id);
    assert_eq!(from_log.block_log_last_block_num(), 124);
    for blk in &blocks[24..] {
        from_log
            .apply_raw_block(blk.raw_bytes.clone())
            .await
            .expect("apply block after block-log-only restart");
    }
    assert_eq!(from_log.block_log_last_block_num(), 128);
    from_log.wait_stopped().await.expect("clean stop");
    assert_block_log_matches(&no_fdb_dir.join("blocks"), 101, 128, &blocks);
    assert_eq!(read_checkpoint_block_num(&no_fdb_dir), 128);

    // (b) With fork_db.dat the restart also replays the reversible tip back to #127, and the
    //     block log keeps growing contiguously.
    let resumed =
        NodeRuntime::start(fixture.mdbx_runtime_config(node_dir.clone(), None, None, None))
            .await
            .expect("restart replays the block log and fork_db.dat");
    assert_eq!(
        resumed.boot_mode(),
        &BootMode::Resumed {
            backend: "mdbx",
            checkpoint_block_num: 100,
            replayed_fork_db_blocks: 27,
        }
    );
    assert_eq!(resumed.block_log_last_block_num(), 125);
    assert_eq!(resumed.committed_lib_block_num(), 125);
    let head = resumed.head_state().await.expect("head");
    assert_eq!(head.block_num, 127);
    assert_eq!(head.block_id, blocks[26].block_id);
    for blk in &blocks[27..] {
        resumed
            .apply_raw_block(blk.raw_bytes.clone())
            .await
            .expect("apply block after restart");
    }
    assert_eq!(resumed.block_log_last_block_num(), 128);
    resumed.wait_stopped().await.expect("clean stop");
    assert_block_log_matches(&node_dir.join("blocks"), 101, 128, &blocks);
    assert_eq!(read_checkpoint_block_num(&node_dir), 128);
}

/// PRR-054 strict ordering, normal path: the committed state LIB trails the consensus LIB
/// inside the batch window, catches up only once the block log holds (durably) every block it
/// covers, and a graceful shutdown commits everything up to the consensus LIB.
#[tokio::test]
async fn prr054_committed_lib_catches_up_after_block_log_append_and_shutdown_flushes_all() {
    let tmp = TempDir::new().unwrap();
    let fixture = TestChainFixture::create(tmp.path(), 0x78);
    let blocks = fixture.produce_blocks(30, |bn| bn >= 102, |_| None);
    assert_eq!(blocks[26].lib_num, 125);
    assert_eq!(blocks[29].lib_num, 128);

    let node_dir = tmp.path().join("ordered-node");
    let handle = NodeRuntime::start(fixture.mdbx_runtime_config(
        node_dir.clone(),
        Some(fixture.snapshot_path.to_string_lossy().into_owned()),
        None,
        None,
    ))
    .await
    .expect("start node");
    assert_eq!(handle.committed_lib_block_num(), 100);
    for blk in &blocks {
        let outcome = handle
            .apply_raw_block(blk.raw_bytes.clone())
            .await
            .expect("apply block");
        let committed = handle.committed_lib_block_num();
        assert!(
            committed <= handle.block_log_durable_tip(),
            "block #{}: committed state LIB #{committed} passed the durable block log tip #{}",
            blk.block_num,
            handle.block_log_durable_tip()
        );
        assert!(committed <= outcome.last_irreversible_block_num);
        let expected = if outcome.last_irreversible_block_num >= 125 {
            125
        } else {
            100
        };
        assert_eq!(
            committed, expected,
            "block #{}: committed LIB (consensus LIB #{})",
            blk.block_num, outcome.last_irreversible_block_num
        );
    }
    // The consensus LIB reported to clients is the header-state LIB, ahead of the committed one.
    let head = handle.head_state().await.expect("head");
    assert_eq!(head.block_num, 130);
    assert_eq!(head.last_irreversible_block_num, 128);
    assert_eq!(handle.committed_lib_block_num(), 125);
    assert_eq!(handle.block_log_last_block_num(), 128);
    // fork_db.dat was persisted at the #125 commit and keeps every block above it.
    let fdb = ForkDbStore::open(node_dir.join("fork_db.dat")).expect("read fork_db.dat");
    let fdb_nums: BTreeSet<u32> = fdb.entries().map(|e| e.block_num).collect();
    assert_eq!(fdb_nums, BTreeSet::from([126, 127]));

    handle.wait_stopped().await.expect("clean stop");
    assert_eq!(
        read_checkpoint_block_num(&node_dir),
        128,
        "graceful shutdown flushes the block log, then commits every deferred finalized block"
    );
    assert_block_log_matches(&node_dir.join("blocks"), 101, 128, &blocks);
}

#[tokio::test]
async fn prr054_startup_block_log_gap_fails_fast_unless_fork_db_covers_it() {
    let tmp = TempDir::new().unwrap();
    let fixture = TestChainFixture::create(tmp.path(), 0x76);
    let blocks = fixture.produce_blocks(27, |bn| bn >= 102, |_| None);
    assert_eq!(blocks[26].lib_num, 125);

    let node_dir = tmp.path().join("gap-node");
    let handle = NodeRuntime::start(fixture.mdbx_runtime_config(
        node_dir.clone(),
        Some(fixture.snapshot_path.to_string_lossy().into_owned()),
        None,
        None,
    ))
    .await
    .expect("start node");
    for blk in &blocks {
        handle
            .apply_raw_block(blk.raw_bytes.clone())
            .await
            .expect("apply block");
    }
    handle.wait_stopped().await.expect("clean stop");
    assert_eq!(read_checkpoint_block_num(&node_dir), 125);

    // Crash simulation: the block log lost its unsynced tail and ends at #120 while the state is
    // committed at #125; fork_db.dat only holds the reversible tip #126..=#127.
    let blocks_dir = node_dir.join("blocks");
    write_block_log(&blocks_dir, &blocks[..20]);
    write_fork_db(&node_dir.join("fork_db.dat"), &blocks[25..]);
    let err =
        match NodeRuntime::start(fixture.mdbx_runtime_config(node_dir.clone(), None, None, None))
            .await
        {
            Ok(_) => panic!("a block log gap not covered by fork_db.dat must fail startup"),
            Err(e) => e,
        };
    let text = format!("{err:#}");
    assert!(text.contains("ends at block #120"), "{text}");
    assert!(
        text.contains("committed chain state is at block #125"),
        "{text}"
    );
    assert!(text.contains("fork_db.dat cannot fill the gap"), "{text}");
    assert_block_log_matches(&blocks_dir, 101, 120, &blocks);

    // fork_db.dat holding every block above the durable block log tip (#121..=#127) repairs it.
    write_fork_db(&node_dir.join("fork_db.dat"), &blocks[20..]);
    let resumed =
        NodeRuntime::start(fixture.mdbx_runtime_config(node_dir.clone(), None, None, None))
            .await
            .expect("gap covered by fork_db.dat is repaired at startup");
    assert_eq!(
        resumed.boot_mode(),
        &BootMode::Resumed {
            backend: "mdbx",
            checkpoint_block_num: 125,
            replayed_fork_db_blocks: 2,
        }
    );
    assert_eq!(resumed.head_state().await.unwrap().block_num, 127);
    assert_eq!(resumed.block_log_last_block_num(), 125);
    resumed.wait_stopped().await.expect("clean stop");
    assert_block_log_matches(&blocks_dir, 101, 125, &blocks);
}

#[tokio::test]
async fn prr054_snapshot_boot_block_log_starts_after_snapshot_head() {
    let tmp = TempDir::new().unwrap();
    let fixture = TestChainFixture::create(tmp.path(), 0x77);
    let blocks = fixture.produce_blocks(30, |bn| bn >= 102, |_| None);
    let genesis_snapshot = Some(fixture.snapshot_path.to_string_lossy().into_owned());

    // (a) Snapshot boot at #100 with an empty block log: the block log starts at #101.
    let dir_a = tmp.path().join("snap-a");
    let node_a = NodeRuntime::start(fixture.mdbx_runtime_config(
        dir_a.clone(),
        genesis_snapshot.clone(),
        None,
        None,
    ))
    .await
    .expect("start node a");
    for blk in &blocks[..27] {
        node_a
            .apply_raw_block(blk.raw_bytes.clone())
            .await
            .expect("apply block a");
    }
    let snap_127_path = tmp.path().join("snap-127.bin");
    let snap_127 = node_a
        .export_snapshot_now(Some(snap_127_path.clone()))
        .await
        .expect("export snapshot at #127");
    assert_eq!(snap_127.block_num, 127);
    node_a.wait_stopped().await.expect("stop node a");
    assert_block_log_matches(&dir_a.join("blocks"), 101, 125, &blocks);
    let snap_127_arg = Some(snap_127_path.to_string_lossy().into_owned());

    // (b) Snapshot head #127 with a block log ending at #110 (contains neither #127 nor #128):
    //     Spring rejects this combination, and so must we.
    let dir_b = tmp.path().join("snap-b");
    write_block_log(&dir_b.join("blocks"), &blocks[..10]);
    let err = match NodeRuntime::start(fixture.mdbx_runtime_config(
        dir_b,
        snap_127_arg.clone(),
        None,
        None,
    ))
    .await
    {
        Ok(_) => panic!("inconsistent snapshot/block log must fail startup"),
        Err(e) => e,
    };
    let text = format!("{err:#}");
    assert!(
        text.contains("contains neither the snapshot head block #127"),
        "{text}"
    );

    // (c) Snapshot boot at #127 with an empty block log: the first block logged is #128.
    let dir_c = tmp.path().join("snap-c");
    let node_c =
        NodeRuntime::start(fixture.mdbx_runtime_config(dir_c.clone(), snap_127_arg, None, None))
            .await
            .expect("start node c from snapshot #127");
    for blk in &blocks[27..] {
        node_c
            .apply_raw_block(blk.raw_bytes.clone())
            .await
            .expect("apply block c");
    }
    assert_eq!(node_c.block_log_last_block_num(), 128);
    node_c.wait_stopped().await.expect("stop node c");
    assert_block_log_matches(&dir_c.join("blocks"), 128, 128, &blocks);

    // (d) Snapshot boot at #100 into a block log that already holds #101..=#125: the blocks above
    //     the snapshot head are replayed from the block log and appending continues at #126.
    let dir_d = tmp.path().join("snap-d");
    write_block_log(&dir_d.join("blocks"), &blocks[..25]);
    let node_d = NodeRuntime::start(fixture.mdbx_runtime_config(
        dir_d.clone(),
        genesis_snapshot,
        None,
        None,
    ))
    .await
    .expect("start node d");
    assert_eq!(node_d.boot_mode(), &BootMode::Snapshot { block_num: 100 });
    let head_d = node_d.head_state().await.unwrap();
    assert_eq!(head_d.block_num, 125);
    assert_eq!(head_d.block_id, blocks[24].block_id);
    for blk in &blocks[25..] {
        node_d
            .apply_raw_block(blk.raw_bytes.clone())
            .await
            .expect("apply block d");
    }
    assert_eq!(node_d.block_log_last_block_num(), 128);
    node_d.wait_stopped().await.expect("stop node d");
    assert_block_log_matches(&dir_d.join("blocks"), 101, 128, &blocks);
}

// =============================================================================
// PRR-058: an interrupted or failed snapshot import is never resumed as valid state
// =============================================================================

/// Reproduces the on-disk state of an import cut short after its first flush: the store holds
/// the snapshot `block_state` and finalized checkpoint but none of the remaining sections.
fn write_partial_import_mdbx(state_path: &Path, snapshot_path: &Path) {
    let mut full = ChainState::with_backend(MemBackend::new(), ReversibleLimits::default());
    full.load_from_v8_snapshot(SnapshotInput::Path(snapshot_path))
        .expect("load snapshot into scratch mem state");
    let mut ops = Vec::new();
    for slot in [StorageSlot::BlockState, StorageSlot::SnapshotMeta] {
        full.backend()
            .for_each_in_slot(slot, &mut |k, v| {
                ops.push(StorageWriteOp::Put {
                    slot,
                    key: k.to_vec(),
                    value: v.to_vec(),
                });
                Ok(())
            })
            .expect("scan scratch slot");
    }
    assert!(!ops.is_empty());
    let st = ChainState::open_mdbx(
        state_path,
        DurabilityMode::NoMetaSync,
        ReversibleLimits::default(),
    )
    .expect("open partial mdbx");
    st.backend().clear_all().expect("clear partial mdbx");
    st.backend()
        .apply_batch(&ops, Some(DurabilityMode::Durable))
        .expect("write partial import batch");
    st.sync_backend().expect("sync partial mdbx");
    assert!(
        st.get_finalized_checkpoint().unwrap().is_some(),
        "partial store must look resumable"
    );
}

#[tokio::test]
async fn prr058_interrupted_snapshot_import_is_not_resumed() {
    use antelope_node::snapshot_import_marker::{
        SnapshotImportMarker, snapshot_import_marker_path,
    };

    let tmp = TempDir::new().unwrap();
    let fixture = TestChainFixture::create(tmp.path(), 0x7a);
    let genesis_snapshot = Some(fixture.snapshot_path.to_string_lossy().into_owned());
    let data_dir = tmp.path().join("node");
    let state_path = data_dir.join("state-mdbx");
    let marker_path = snapshot_import_marker_path(&state_path);
    let resume_cfg = fixture.mdbx_runtime_config(data_dir.clone(), None, None, None);
    let assert_refused = |err: anyhow::Error, what: &str| {
        let msg = format!("{err:#}");
        assert!(msg.contains("did not complete"), "{what}: {msg}");
        assert!(msg.contains("--reset-from-snapshot"), "{what}: {msg}");
    };

    // 1. A successful import removes the marker, and a plain restart resumes the store.
    let node = NodeRuntime::start(fixture.mdbx_runtime_config(
        data_dir.clone(),
        genesis_snapshot.clone(),
        None,
        None,
    ))
    .await
    .expect("initial snapshot import");
    assert_eq!(node.boot_mode(), &BootMode::Snapshot { block_num: 100 });
    assert!(
        !marker_path.exists(),
        "successful import must remove the marker"
    );
    node.wait_stopped().await.expect("stop after import");

    let node = NodeRuntime::start(resume_cfg.clone())
        .await
        .expect("resume after successful import");
    assert_eq!(
        node.boot_mode(),
        &BootMode::Resumed {
            backend: "mdbx",
            checkpoint_block_num: 100,
            replayed_fork_db_blocks: 0,
        }
    );
    node.wait_stopped().await.expect("stop resumed node");

    // 2. Simulated interruption: the import began (marker durable), flushed its first batch with
    //    the checkpoint, then the process died. Startup must refuse, with or without a
    //    configured snapshot, unless the operator explicitly resets.
    let marker = SnapshotImportMarker::begin(&state_path).expect("begin marker");
    drop(marker);
    write_partial_import_mdbx(&state_path, &fixture.snapshot_path);
    let err = NodeRuntime::start(resume_cfg.clone())
        .await
        .err()
        .expect("interrupted import must not be resumed");
    assert_refused(err, "resume without snapshot");
    let err = NodeRuntime::start(fixture.mdbx_runtime_config(
        data_dir.clone(),
        genesis_snapshot.clone(),
        None,
        None,
    ))
    .await
    .err()
    .expect("interrupted import must not be resumed even with a snapshot configured");
    assert_refused(err, "resume with snapshot configured");
    assert!(marker_path.exists());

    // 3. A failed import (snapshot truncated part way through) leaves the marker behind.
    let truncated = tmp.path().join("truncated-v8.bin");
    let full_bytes = std::fs::read(&fixture.snapshot_path).unwrap();
    std::fs::write(&truncated, &full_bytes[..full_bytes.len() * 2 / 3]).unwrap();
    let mut bad_reset_cfg = fixture.mdbx_runtime_config(
        data_dir.clone(),
        Some(truncated.to_string_lossy().into_owned()),
        None,
        None,
    );
    bad_reset_cfg.reset_from_snapshot = true;
    let err = NodeRuntime::start(bad_reset_cfg)
        .await
        .err()
        .expect("truncated snapshot import must fail");
    let msg = format!("{err:#}");
    assert!(msg.contains("failed loading snapshot"), "{msg}");
    assert!(marker_path.exists(), "failed import must keep the marker");
    let err = NodeRuntime::start(resume_cfg.clone())
        .await
        .err()
        .expect("failed import must not be resumed");
    assert_refused(err, "resume after failed import");

    // 4. Explicit --reset-from-snapshot re-imports, clears the marker, and normal restarts work.
    let mut reset_cfg = fixture.mdbx_runtime_config(data_dir.clone(), genesis_snapshot, None, None);
    reset_cfg.reset_from_snapshot = true;
    let node = NodeRuntime::start(reset_cfg)
        .await
        .expect("reset re-imports over partial state");
    assert_eq!(node.boot_mode(), &BootMode::Snapshot { block_num: 100 });
    assert!(!marker_path.exists(), "re-import must remove the marker");
    node.wait_stopped().await.expect("stop reset node");

    let node = NodeRuntime::start(resume_cfg)
        .await
        .expect("resume after reset re-import");
    assert_eq!(
        node.boot_mode(),
        &BootMode::Resumed {
            backend: "mdbx",
            checkpoint_block_num: 100,
            replayed_fork_db_blocks: 0,
        }
    );
    node.wait_stopped().await.expect("stop final node");
}

// =============================================================================
// PRR-044: account query index memory under a finality stall
// =============================================================================

/// Polls the account query index stats until `done` holds (at most 60 s).
async fn wait_for_index(
    node: &antelope_node::node_runtime::NodeRuntimeHandle,
    what: &str,
    done: impl Fn(&antelope_node::account_query_index::AccountQueryIndexStats) -> bool,
) -> antelope_node::account_query_index::AccountQueryIndexStats {
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    loop {
        let stats = node.account_query_index_stats().expect("index enabled");
        if done(&stats) {
            return stats;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for {what}: {stats:?}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Accounts and permissions `get_accounts_by_authorizers` returns for the fixture's eosio key.
async fn accounts_authorized_by_eosio_key(
    node: &antelope_node::node_runtime::NodeRuntimeHandle,
    fixture: &TestChainFixture,
) -> BTreeSet<(String, String)> {
    let url = format!(
        "http://{}/v1/chain/get_accounts_by_authorizers",
        node.http_local_addr().expect("http bound")
    );
    let body = serde_json::json!({
        "keys": [antelope_crypto::format_public_key(&fixture.eosio_sk.public_key()).unwrap()],
        "limit": 1000,
    });
    let resp: serde_json::Value = reqwest::Client::new()
        .post(&url)
        .json(&body)
        .send()
        .await
        .expect("request")
        .json()
        .await
        .expect("json body");
    resp["accounts"]
        .as_array()
        .unwrap_or_else(|| panic!("accounts array in {resp}"))
        .iter()
        .map(|e| {
            (
                e["account_name"].as_str().unwrap().to_owned(),
                e["permission_name"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

fn assert_accounts_created(found: &BTreeSet<(String, String)>, created: &[u32]) {
    for &bn in created {
        let account = acct_for_block("aqi", bn).to_string();
        for perm in ["owner", "active"] {
            assert!(
                found.contains(&(account.clone(), perm.to_owned())),
                "{account}@{perm} missing from {found:?}"
            );
        }
    }
}

/// Starts an MDBX node with account queries enabled, HTTP on loopback and the given in-memory
/// reversible block cap.
async fn start_account_query_node(
    fixture: &TestChainFixture,
    tmp: &TempDir,
    reversible_max_in_memory_blocks: u32,
) -> antelope_node::node_runtime::NodeRuntimeHandle {
    use antelope_node::config::NodeStorageConfig;
    use antelope_node::producer::ProducerNodeConfig;

    let mut cfg = fixture.mdbx_runtime_config(
        tmp.path().join("node"),
        Some(fixture.snapshot_path.to_string_lossy().into_owned()),
        None,
        None,
    );
    cfg.http_listen = Some("127.0.0.1:0".parse().unwrap());
    let producer_cfg = ProducerNodeConfig {
        enable_account_queries: true,
        ..ProducerNodeConfig::default()
    };
    let storage_cfg = NodeStorageConfig {
        reversible_max_in_memory_blocks,
        ..NodeStorageConfig::legacy_default()
    };
    NodeRuntime::start_with_producer_and_storage(cfg, producer_cfg, storage_cfg)
        .await
        .expect("start node with account queries")
}

/// A small but valid `[node].reversible_max_in_memory_blocks` must not bound the write sets
/// held for the index below normal finality lag. Before the fix a cap of 1 made the writer drop
/// them on every block, so no finalized write set ever reached the index: it stayed ready at
/// its startup seed and never showed accounts created afterwards.
#[tokio::test]
async fn prr044_small_reversible_cap_keeps_the_account_query_index_current() {
    let tmp = TempDir::new().unwrap();
    let fixture = TestChainFixture::create(tmp.path(), 0x7b);
    let created = [110, 120];
    let blocks = fixture.produce_blocks(
        30,
        |bn| bn >= 102,
        |bn| created.contains(&bn).then(|| acct_for_block("aqi", bn)),
    );
    let final_lib = blocks.last().unwrap().lib_num;
    assert!(final_lib >= 125, "{final_lib}");

    let node = start_account_query_node(&fixture, &tmp, 1).await;
    wait_for_index(&node, "the initial seed", |s| s.ready).await;

    for blk in &blocks {
        node.apply_raw_block(blk.raw_bytes.clone())
            .await
            .expect("apply block");
    }
    // The accounts reach the index through the controller's hook: one seed, no drop.
    let stats = wait_for_index(&node, "the index to follow LIB", |s| {
        s.ready && s.block >= u64::from(final_lib)
    })
    .await;
    assert_eq!(stats.seeds_completed, 1, "{stats:?}");
    assert_eq!(stats.hook_buffer_drops, 0, "{stats:?}");
    let found = accounts_authorized_by_eosio_key(&node, &fixture).await;
    assert_accounts_created(&found, &created);
    node.wait_stopped().await.expect("stop node");
}

/// With account queries enabled and no state commitment hook, the controller keeps each
/// reversible block's write set for the authorizer index until LIB passes it. Before the fix a
/// finality stall made that buffer grow by one full write set per block with no limit; now the
/// writer drops it past [`MIN_ACCOUNT_QUERY_HOOK_BUFFER_BLOCKS`] (the floor applies over the
/// small in-memory reversible cap configured here), the index answers 503 from that moment, and
/// once LIB passes the dropped head it reseeds and serves the accounts created during the stall.
#[tokio::test]
async fn prr044_account_query_index_buffer_is_bounded_during_a_finality_stall() {
    use antelope_node::account_query_index::MIN_ACCOUNT_QUERY_HOOK_BUFFER_BLOCKS;

    const STALL_END: u32 = 480;
    let cap = u64::from(MIN_ACCOUNT_QUERY_HOOK_BUFFER_BLOCKS);
    let tmp = TempDir::new().unwrap();
    let fixture = TestChainFixture::create(tmp.path(), 0x7a);
    // Finality advances through #103, stalls for #106..=STALL_END (no QCs), then resumes.
    let created = [110, 300, 470, 490];
    let blocks = fixture.produce_blocks(
        400,
        |bn| bn >= 102 && !(106..=STALL_END).contains(&bn),
        |bn| created.contains(&bn).then(|| acct_for_block("aqi", bn)),
    );
    let stalled_lib = blocks
        .iter()
        .find(|b| b.block_num == STALL_END)
        .unwrap()
        .lib_num;
    let final_lib = blocks.last().unwrap().lib_num;
    assert!(stalled_lib <= 104, "{stalled_lib}");
    assert!(final_lib >= 495, "{final_lib}");

    let node = start_account_query_node(&fixture, &tmp, 8).await;
    wait_for_index(&node, "the initial seed", |s| s.ready).await;

    let mut max_buffered = 0;
    let mut first_drop_checked = false;
    for blk in &blocks {
        node.apply_raw_block(blk.raw_bytes.clone())
            .await
            .expect("apply block");
        let stats = node.account_query_index_stats().unwrap();
        max_buffered = max_buffered.max(stats.hook_buffered_blocks);
        if stats.hook_buffer_drops > 0 && !first_drop_checked {
            first_drop_checked = true;
            // Fails closed at once: the dropped blocks will never be delivered.
            assert!(!stats.ready, "ready right after the drop: {stats:?}");
            assert!(blk.block_num <= STALL_END, "{}", blk.block_num);
        }
        if blk.block_num <= STALL_END && first_drop_checked {
            assert!(
                !stats.ready,
                "ready during the stall after a drop: {stats:?}"
            );
        }
    }
    assert!(first_drop_checked, "no drop during the stall");
    assert!(
        max_buffered <= cap,
        "reversible write sets held for the index: {max_buffered} > {cap}"
    );

    // LIB resumed past the dropped head: the index reseeded and caught up with LIB.
    let stats = wait_for_index(&node, "the reseed", |s| {
        s.ready && s.block >= u64::from(final_lib)
    })
    .await;
    assert!(stats.seeds_completed >= 2, "{stats:?}");
    assert!(stats.hook_buffer_drops >= 1, "{stats:?}");

    let found = accounts_authorized_by_eosio_key(&node, &fixture).await;
    assert_accounts_created(&found, &created);
    node.wait_stopped().await.expect("stop node");
}

// =============================================================================
// PRR-062: SHiP persistence failures are fatal (Spring `state_history_plugin` quits)
// =============================================================================

/// Applies `blocks` until one fails, as the chain writer must once the SHiP writer failed.
/// Returns the block number of the first failed apply and its error.
async fn apply_until_failure(
    handle: &antelope_node::node_runtime::NodeRuntimeHandle,
    blocks: &[GeneratedBlock],
) -> (u32, anyhow::Error) {
    for blk in blocks {
        let res = tokio::time::timeout(
            Duration::from_secs(60),
            handle.apply_raw_block(blk.raw_bytes.clone()),
        )
        .await
        .expect("apply must not hang after a SHiP failure");
        if let Err(err) = res {
            return (blk.block_num, err);
        }
    }
    panic!("the node kept applying every block after the SHiP writer failed");
}

/// Plain HTTP/1.1 GET against the monitor listener; returns the raw response.
async fn monitor_get(addr: std::net::SocketAddr, path: &str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(addr)
        .await
        .expect("connect monitor");
    stream
        .write_all(format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes())
        .await
        .expect("write request");
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut buf))
        .await
        .expect("monitor response timeout")
        .expect("read response");
    String::from_utf8_lossy(&buf).into_owned()
}

/// Starts a node with an on-disk SHiP archive and a monitor listener, injects `fault` into the
/// SHiP writer, applies blocks until the node refuses one, and checks the fail-stop outcome
/// shared by every SHiP failure kind (PRR-062).
async fn ship_fault_stops_node(
    fixture: &TestChainFixture,
    blocks: &[GeneratedBlock],
    node_dir: &Path,
    fault: ShipWriterFault,
    expected_message: &str,
) {
    let mut cfg = fixture.mdbx_runtime_config(
        node_dir.to_path_buf(),
        Some(fixture.snapshot_path.to_string_lossy().into_owned()),
        None,
        None,
    );
    cfg.ship_dir = Some(node_dir.join("ship"));
    cfg.monitor_listen = Some("127.0.0.1:0".parse().unwrap());
    let handle = NodeRuntime::start(cfg).await.expect("start node");
    let monitor = handle.monitor_local_addr().expect("monitor bound");
    assert!(
        monitor_get(monitor, "/healthz")
            .await
            .starts_with("HTTP/1.1 200 OK")
    );
    handle
        .ship_archive()
        .expect("SHiP enabled")
        .inject_writer_fault_for_test(fault);

    let (failed_at, err) = apply_until_failure(&handle, blocks).await;
    assert!(
        failed_at > 110,
        "block #110 itself applies (its SHiP record is written asynchronously); #{failed_at} failed: {err:#}"
    );
    let drained = tokio::time::timeout(Duration::from_secs(30), handle.wait_for_drain_exit())
        .await
        .expect("fail-stop must resolve promptly");
    let drain_err = drained.expect_err("a SHiP failure is never a graceful drain");
    assert!(
        format!("{drain_err:#}").contains(expected_message),
        "{drain_err:#}"
    );
    let failure = handle
        .critical_failure()
        .expect("critical failure recorded");
    assert_eq!(failure.thread, "antelope-ship-writer");
    assert!(failure.message.contains("#110"), "{}", failure.message);
    assert!(
        handle.committed_lib_block_num() <= 109,
        "committed state #{} passed the last SHiP record #109",
        handle.committed_lib_block_num()
    );
    let later = handle
        .apply_raw_block(blocks.last().unwrap().raw_bytes.clone())
        .await
        .expect_err("a halted writer must not apply further blocks");
    assert!(
        format!("{later:#}").contains("chain writer"),
        "the refusal is a local writer failure, not a block validation error: {later:#}"
    );
    let archive = handle.ship_archive().expect("SHiP enabled");
    assert!(
        archive.get_block(109).is_some(),
        "#109 was recorded before the failure"
    );
    assert!(
        archive.get_block(110).is_none(),
        "no SHiP record (and never a partial one) may exist for the failed block #110"
    );
    assert!(archive.writer_progress().failed);

    // The monitor reports the failure before the process exits.
    let mut health = String::new();
    for _ in 0..100 {
        health = monitor_get(monitor, "/healthz").await;
        if health.starts_with("HTTP/1.1 503") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        health.starts_with("HTTP/1.1 503 Service Unavailable"),
        "{health}"
    );
    assert!(
        health.contains("\"thread\":\"antelope-ship-writer\""),
        "{health}"
    );
    let metrics = monitor_get(monitor, "/metrics").await;
    assert!(metrics.contains("antelope_critical_failure 1"), "{metrics}");
    assert!(
        metrics.contains("antelope_ship_write_failures_total 1"),
        "{metrics}"
    );

    let stop_err = handle
        .wait_stopped()
        .await
        .expect_err("wait_stopped must report the SHiP failure");
    assert!(
        format!("{stop_err:#}").contains(expected_message),
        "{stop_err:#}"
    );
    assert!(
        read_checkpoint_block_num(node_dir) <= 109,
        "on-disk committed state must stay at or below the SHiP tip"
    );
}

/// PRR-062: a SHiP disk append failure stops the node (Spring `state_history_plugin.cpp`
/// quits on a state-history write failure) before the committed state passes the SHiP tip,
/// and a plain restart without the fault resumes with no SHiP gap.
#[tokio::test]
async fn prr062_ship_append_failure_stops_node_and_restart_resumes_without_gap() {
    let tmp = TempDir::new().unwrap();
    let fixture = TestChainFixture::create(tmp.path(), 0x7A);
    let blocks = fixture.produce_blocks(30, |bn| bn >= 102, |_| None);
    let node_dir = tmp.path().join("ship-append-fail");
    ship_fault_stops_node(
        &fixture,
        &blocks,
        &node_dir,
        ShipWriterFault::AppendError { block_num: 110 },
        "injected SHiP append failure at block #110",
    )
    .await;

    // Restart on the same data dir: startup must succeed (the committed state is below the
    // SHiP tip), replay re-records the reversible blocks, and SHiP stays contiguous.
    let mut cfg = fixture.mdbx_runtime_config(node_dir.clone(), None, None, None);
    cfg.ship_dir = Some(node_dir.join("ship"));
    let resumed = NodeRuntime::start(cfg)
        .await
        .expect("restart after a SHiP failure must not need --reset-from-snapshot");
    let head = resumed.head_state().await.expect("head").block_num;
    for blk in blocks.iter().filter(|b| b.block_num > head) {
        resumed
            .apply_raw_block(blk.raw_bytes.clone())
            .await
            .expect("apply block after restart");
    }
    let archive = resumed.ship_archive().expect("SHiP enabled").clone();
    archive.flush();
    for blk in &blocks {
        let rec = archive
            .get_block(blk.block_num)
            .unwrap_or_else(|| panic!("SHiP record #{} missing after restart", blk.block_num));
        assert_eq!(rec.block_id, blk.block_id, "SHiP record #{}", blk.block_num);
    }
    assert!(resumed.critical_failure().is_none());
    resumed.wait_stopped().await.expect("clean stop");
}

/// PRR-062: a SHiP writer panic is caught by its supervisor, so it must still stop the node.
#[tokio::test]
async fn prr062_ship_writer_panic_is_fatal() {
    let tmp = TempDir::new().unwrap();
    let fixture = TestChainFixture::create(tmp.path(), 0x7B);
    let blocks = fixture.produce_blocks(30, |bn| bn >= 102, |_| None);
    ship_fault_stops_node(
        &fixture,
        &blocks,
        &tmp.path().join("ship-panic"),
        ShipWriterFault::Panic { block_num: 110 },
        "injected SHiP writer panic at block #110",
    )
    .await;
}

/// PRR-062: a SHiP serialization error stops the node; the store never holds a record with
/// a stream silently missing.
#[tokio::test]
async fn prr062_ship_serialization_error_is_fatal_not_missing_stream() {
    let tmp = TempDir::new().unwrap();
    let fixture = TestChainFixture::create(tmp.path(), 0x7C);
    let blocks = fixture.produce_blocks(30, |bn| bn >= 102, |_| None);
    ship_fault_stops_node(
        &fixture,
        &blocks,
        &tmp.path().join("ship-serialize"),
        ShipWriterFault::SerializeError { block_num: 110 },
        "injected serialization failure",
    )
    .await;
}

/// PRR-062: the periodic snapshot export commits finalized state up to LIB, so it must first
/// drain the SHiP writer and check its latch. The SHiP writer lags the chain writer here: the
/// record for #105 fails only once #110's job is queued, i.e. while #110's periodic snapshot
/// flush waits on the SHiP queue. Before the fix that flush committed state through LIB #108,
/// past the failed SHiP record, so a restart found the archive behind the committed state.
#[tokio::test]
async fn prr062_periodic_snapshot_flush_never_commits_past_a_failed_ship_record() {
    let tmp = TempDir::new().unwrap();
    let fixture = TestChainFixture::create(tmp.path(), 0x7D);
    let blocks = fixture.produce_blocks(15, |bn| bn >= 102, |_| None);
    let node_dir = tmp.path().join("ship-periodic-snapshot");
    let snap_dir = tmp.path().join("ship-periodic-snapshot-exports");
    let mut cfg = fixture.mdbx_runtime_config(
        node_dir.clone(),
        Some(fixture.snapshot_path.to_string_lossy().into_owned()),
        Some(snap_dir.clone()),
        Some(10),
    );
    cfg.ship_dir = Some(node_dir.join("ship"));
    let handle = NodeRuntime::start(cfg).await.expect("start node");
    let committed_at_start = handle.committed_lib_block_num();
    assert!(committed_at_start < 105, "#{committed_at_start}");
    handle
        .ship_archive()
        .expect("SHiP enabled")
        .inject_writer_fault_for_test(ShipWriterFault::DelayedAppendError {
            block_num: 105,
            after_queued: 5,
        });

    let (failed_at, err) = apply_until_failure(&handle, &blocks).await;
    assert_eq!(
        failed_at, 110,
        "the periodic snapshot at #110 must see the SHiP failure: {err:#}"
    );
    assert!(
        format!("{err:#}").contains("injected delayed append failure"),
        "{err:#}"
    );
    assert!(
        handle.committed_lib_block_num() < 105,
        "committed state #{} passed the failed SHiP record #105",
        handle.committed_lib_block_num()
    );
    let snapshots = std::fs::read_dir(&snap_dir).map_or(0, |dir| dir.count());
    assert_eq!(
        snapshots, 0,
        "no snapshot may be exported past a SHiP failure"
    );

    let stop_err = handle
        .wait_stopped()
        .await
        .expect_err("wait_stopped must report the SHiP failure");
    assert!(
        format!("{stop_err:#}").contains("injected delayed append failure"),
        "{stop_err:#}"
    );
    assert!(
        read_checkpoint_block_num(&node_dir) < 105,
        "on-disk committed state must stay below the failed SHiP record"
    );
}

// =============================================================================
// PRR-074: the committed state never passes the durable SHiP tip
// =============================================================================

/// Starts a node on `node_dir` (genesis snapshot `#100` when `snapshot` is `None`) with an
/// on-disk SHiP archive.
async fn start_ship_node(
    fixture: &TestChainFixture,
    node_dir: &Path,
    snapshot: Option<&Path>,
    reset_from_snapshot: bool,
    delete_state_history: bool,
) -> anyhow::Result<antelope_node::node_runtime::NodeRuntimeHandle> {
    let snapshot = snapshot.unwrap_or(&fixture.snapshot_path);
    let mut cfg = fixture.mdbx_runtime_config(
        node_dir.to_path_buf(),
        Some(snapshot.to_string_lossy().into_owned()),
        None,
        None,
    );
    cfg.ship_dir = Some(node_dir.join("ship"));
    cfg.reset_from_snapshot = reset_from_snapshot;
    NodeRuntime::start_with_storage_options(
        cfg,
        NodeStorageConfig {
            ship_delete_state_history: delete_state_history,
            ..NodeStorageConfig::legacy_default()
        },
    )
    .await
}

/// Restarts `node_dir` without faults, applies the rest of `blocks`, and checks that SHiP holds
/// every block with the block's id (no gap, no foreign record).
async fn restart_and_check_ship_contiguous(
    fixture: &TestChainFixture,
    node_dir: &Path,
    blocks: &[GeneratedBlock],
) {
    let mut cfg = fixture.mdbx_runtime_config(node_dir.to_path_buf(), None, None, None);
    cfg.ship_dir = Some(node_dir.join("ship"));
    let resumed = NodeRuntime::start(cfg)
        .await
        .expect("restart must not need --reset-from-snapshot or --delete-state-history");
    let head = resumed.head_state().await.expect("head").block_num;
    for blk in blocks.iter().filter(|b| b.block_num > head) {
        resumed
            .apply_raw_block(blk.raw_bytes.clone())
            .await
            .expect("apply block after restart");
    }
    let archive = resumed.ship_archive().expect("SHiP enabled").clone();
    archive.flush();
    for blk in blocks {
        let rec = archive
            .get_block(blk.block_num)
            .unwrap_or_else(|| panic!("SHiP record #{} missing after restart", blk.block_num));
        assert_eq!(rec.block_id, blk.block_id, "SHiP record #{}", blk.block_num);
    }
    assert!(resumed.critical_failure().is_none());
    drop(archive);
    resumed.wait_stopped().await.expect("clean stop");
}

/// PRR-074: a SHiP fsync failure before a checkpoint commit stops the node, and the finalized
/// state is never committed past the durable SHiP tip. Before the fix the checkpoint committed
/// the state first and then ignored the SHiP sync error, so the node kept running with
/// committed state ahead of what SHiP had made durable.
#[tokio::test]
async fn prr074_ship_sync_failure_stops_node_before_the_state_commit() {
    let tmp = TempDir::new().unwrap();
    let fixture = TestChainFixture::create(tmp.path(), 0x7E);
    let blocks = fixture.produce_blocks(40, |bn| bn >= 102, |_| None);
    let node_dir = tmp.path().join("ship-sync-fail");
    let handle = start_ship_node(&fixture, &node_dir, None, false, false)
        .await
        .expect("start node");
    let committed_at_start = handle.committed_lib_block_num();
    assert_eq!(committed_at_start, 100);
    let archive = handle.ship_archive().expect("SHiP enabled").clone();
    archive.inject_sync_failure_for_test();

    let (failed_at, err) = apply_until_failure(&handle, &blocks).await;
    assert!(
        format!("{err:#}").contains("injected SHiP sync failure"),
        "#{failed_at}: {err:#}"
    );
    assert!(
        format!("{err:#}").contains("chain writer"),
        "a local SHiP failure, not a block validation error: {err:#}"
    );
    assert_eq!(
        handle.committed_lib_block_num(),
        committed_at_start,
        "committed state passed the durable SHiP tip #{}",
        archive.writer_progress().durable_block_num
    );
    let failure = handle
        .critical_failure()
        .expect("critical failure recorded");
    assert_eq!(failure.thread, "antelope-chain-writer");

    let stop_err = handle
        .wait_stopped()
        .await
        .expect_err("wait_stopped must report the SHiP sync failure");
    assert!(
        format!("{stop_err:#}").contains("injected SHiP sync failure"),
        "{stop_err:#}"
    );
    assert_eq!(read_checkpoint_block_num(&node_dir), committed_at_start);
    // The archive clone keeps the block log open through its block lookup.
    drop(archive);

    restart_and_check_ship_contiguous(&fixture, &node_dir, &blocks).await;
}

/// PRR-074: graceful shutdown makes SHiP durable before it flushes the finalized state. With a
/// SHiP sync failure pending, `wait_stopped()` fails and the state stays at the last commit.
/// Before the fix shutdown flushed the state through LIB first and discarded the SHiP error.
#[tokio::test]
async fn prr074_shutdown_makes_ship_durable_before_flushing_state() {
    let tmp = TempDir::new().unwrap();
    let fixture = TestChainFixture::create(tmp.path(), 0x7F);
    let blocks = fixture.produce_blocks(20, |bn| bn >= 102, |_| None);
    let node_dir = tmp.path().join("ship-shutdown");
    let handle = start_ship_node(&fixture, &node_dir, None, false, false)
        .await
        .expect("start node");
    for blk in &blocks[..10] {
        handle
            .apply_raw_block(blk.raw_bytes.clone())
            .await
            .expect("apply block");
    }
    let head = handle.head_state().await.expect("head");
    assert!(
        head.last_irreversible_block_num > 100,
        "LIB #{} must be ahead of the committed state for the shutdown flush to matter",
        head.last_irreversible_block_num
    );
    assert_eq!(handle.committed_lib_block_num(), 100, "no checkpoint yet");
    handle
        .ship_archive()
        .expect("SHiP enabled")
        .inject_sync_failure_for_test();
    let stop_err = tokio::time::timeout(Duration::from_secs(60), handle.wait_stopped())
        .await
        .expect("shutdown must not hang")
        .expect_err("a SHiP sync failure on shutdown is reported");
    assert!(
        format!("{stop_err:#}").contains("injected SHiP sync failure"),
        "{stop_err:#}"
    );
    assert_eq!(
        read_checkpoint_block_num(&node_dir),
        100,
        "shutdown must not flush state past a SHiP tip that failed to sync"
    );

    restart_and_check_ship_contiguous(&fixture, &node_dir, &blocks).await;
}

/// PRR-074: `--reset-from-snapshot` keeps the SHiP history through the snapshot head (Spring
/// keeps its state history; only `--delete-state-history` removes it) after checking that the
/// stored block at the snapshot head has the snapshot's id. Before the fix the reset wiped all
/// SHiP history (`truncate_from(1)`).
#[tokio::test]
async fn prr074_reset_from_snapshot_keeps_ship_history_up_to_snapshot_head() {
    let tmp = TempDir::new().unwrap();
    let fixture = TestChainFixture::create(tmp.path(), 0x80);
    let blocks = fixture.produce_blocks(30, |bn| bn >= 102, |_| None);
    // Another branch of the same chain: identical up to #104, different from #105 on.
    let fork_blocks = fixture.produce_blocks(
        20,
        |bn| bn >= 102,
        |bn| (bn == 105).then(|| acct_for_block("forkacct", bn)),
    );
    assert_ne!(blocks[19].block_id, fork_blocks[19].block_id);

    // Node A: SHiP holds #101..=#130; snapshot at #120.
    let node_dir = tmp.path().join("ship-reset");
    let snap_a = tmp.path().join("snapshot-a-120.bin");
    let node = start_ship_node(&fixture, &node_dir, None, false, false)
        .await
        .expect("start node A");
    for blk in &blocks[..20] {
        node.apply_raw_block(blk.raw_bytes.clone())
            .await
            .expect("apply");
    }
    let summary = node
        .export_snapshot_now(Some(snap_a.clone()))
        .await
        .expect("export snapshot A");
    assert_eq!(summary.block_num, 120);
    for blk in &blocks[20..] {
        node.apply_raw_block(blk.raw_bytes.clone())
            .await
            .expect("apply");
    }
    node.wait_stopped().await.expect("stop node A");

    // Node B on the other branch: snapshot at #120 with a different id.
    let fork_dir = tmp.path().join("ship-reset-fork");
    let snap_b = tmp.path().join("snapshot-b-120.bin");
    let fork_node = start_ship_node(&fixture, &fork_dir, None, false, false)
        .await
        .expect("start node B");
    for blk in &fork_blocks {
        fork_node
            .apply_raw_block(blk.raw_bytes.clone())
            .await
            .expect("apply fork block");
    }
    fork_node
        .export_snapshot_now(Some(snap_b.clone()))
        .await
        .expect("export snapshot B");
    fork_node.wait_stopped().await.expect("stop node B");

    let ship_tip = |dir: &Path| {
        let store = antelope_node::ship_store::ShipDiskStore::open(dir.join("ship"))
            .expect("open SHiP store");
        (store.first_block_num(), store.last_block_num())
    };
    // PRR-061: the history starts with the initial full-state entry at the snapshot head #100.
    assert_eq!(ship_tip(&node_dir), (Some(100), Some(130)));

    // A snapshot whose #120 differs from SHiP's #120 refuses without touching the history.
    let err = match start_ship_node(&fixture, &node_dir, Some(&snap_b), true, false).await {
        Ok(_) => panic!("a foreign snapshot head must not reuse the SHiP history"),
        Err(err) => format!("{err:#}"),
    };
    assert!(err.contains("different fork or chain"), "{err}");
    assert!(err.contains("--delete-state-history"), "{err}");
    assert_eq!(ship_tip(&node_dir), (Some(100), Some(130)));

    // The matching snapshot keeps #101..=#120 and regenerates the rest.
    let node = start_ship_node(&fixture, &node_dir, Some(&snap_a), true, false)
        .await
        .expect("reset from the matching snapshot");
    assert_eq!(node.boot_mode(), &BootMode::Snapshot { block_num: 120 });
    let head = node.head_state().await.expect("head").block_num;
    for blk in blocks.iter().filter(|b| b.block_num > head) {
        node.apply_raw_block(blk.raw_bytes.clone())
            .await
            .expect("apply after reset");
    }
    let archive = node.ship_archive().expect("SHiP enabled").clone();
    archive.flush();
    for blk in &blocks {
        let rec = archive
            .get_block(blk.block_num)
            .unwrap_or_else(|| panic!("SHiP record #{} missing after reset", blk.block_num));
        assert_eq!(rec.block_id, blk.block_id, "SHiP record #{}", blk.block_num);
    }
    drop(archive);
    node.wait_stopped().await.expect("stop reset node");

    // `--delete-state-history` is the only full wipe.
    let node = start_ship_node(&fixture, &node_dir, Some(&snap_a), true, true)
        .await
        .expect("reset with --delete-state-history");
    let archive = node.ship_archive().expect("SHiP enabled").clone();
    archive.flush();
    assert!(archive.get_block(101).is_none(), "history must be deleted");
    // PRR-061: the rebuilt history starts with a new initial full-state entry at the snapshot
    // head, which carries no traces.
    let initial = archive
        .get_block(120)
        .expect("initial full-state entry at #120");
    assert_eq!(initial.block_id, blocks[19].block_id);
    assert!(initial.deltas.is_some());
    assert!(initial.traces.is_none());
    assert_eq!(archive.initial_state().map(|s| s.block_num), Some(120));
    drop(archive);
    node.wait_stopped().await.expect("stop deleted node");
    let (first, _) = ship_tip(&node_dir);
    assert_eq!(
        first,
        Some(120),
        "only blocks from the snapshot head on may be regenerated"
    );
}

// =============================================================================
// PRR-061: the initial full-state chain_state entry (Spring `store_chain_state` on startup)
// =============================================================================

async fn start_ship_node_with(
    fixture: &TestChainFixture,
    node_dir: &Path,
    snapshot: Option<&Path>,
    storage: NodeStorageConfig,
) -> anyhow::Result<antelope_node::node_runtime::NodeRuntimeHandle> {
    let mut cfg = fixture.mdbx_runtime_config(
        node_dir.to_path_buf(),
        snapshot.map(|p| p.to_string_lossy().into_owned()),
        None,
        None,
    );
    cfg.ship_dir = Some(node_dir.join("ship"));
    NodeRuntime::start_with_storage_options(cfg, storage).await
}

/// The full-state entry of the fixture's genesis snapshot state at #100, written by the core
/// writer over an independent in-memory load of the snapshot.
fn expected_initial_state(fixture: &TestChainFixture) -> Vec<u8> {
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    state
        .load_from_v8_snapshot(SnapshotInput::Path(&fixture.snapshot_path))
        .expect("load genesis snapshot");
    let mut out = Vec::new();
    antelope_chain::write_ship_full_state_deltas(&state, 100, &mut out, &mut |_, _| {})
        .expect("core full-state writer");
    out
}

/// `(lib_num, lib_id, previous)` of the snapshot head, derived the way Spring's controller
/// reports them for a node booted from that snapshot.
fn snapshot_head_lib_and_previous(fixture: &TestChainFixture) -> (u32, Checksum256, Checksum256) {
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    state
        .load_from_v8_snapshot(SnapshotInput::Path(&fixture.snapshot_path))
        .expect("load genesis snapshot");
    let ctrl =
        SavannaChainController::from_chain_state(fixture.spec.clone(), state).expect("init ctrl");
    let head = ctrl.head();
    let lib_num = head.last_irreversible_block_num;
    let lib_id = ctrl
        .header_state()
        .core()
        .get_block_reference(lib_num)
        .map_or(head.block_id, |r| r.block_id);
    (lib_num, lib_id, ctrl.header_state().header().previous)
}

fn read_varuint(bytes: &[u8], pos: &mut usize) -> u64 {
    let mut value = 0u64;
    let mut shift = 0;
    loop {
        let b = bytes[*pos];
        *pos += 1;
        value |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return value;
        }
        shift += 7;
    }
}

/// Decodes a SHiP `vector<table_delta>` into `(table, rows)`, checking every row is
/// `present = true` (a full-state entry deletes nothing).
fn decode_table_deltas(bytes: &[u8]) -> Vec<(String, usize)> {
    let mut pos = 0;
    let count = read_varuint(bytes, &mut pos);
    let mut tables = Vec::new();
    for _ in 0..count {
        assert_eq!(read_varuint(bytes, &mut pos), 0, "table_delta_v0");
        let name_len = usize::try_from(read_varuint(bytes, &mut pos)).unwrap();
        let name = String::from_utf8(bytes[pos..pos + name_len].to_vec()).unwrap();
        pos += name_len;
        let rows = usize::try_from(read_varuint(bytes, &mut pos)).unwrap();
        for _ in 0..rows {
            assert_eq!(bytes[pos], 1, "full-state rows are present");
            pos += 1;
            let len = usize::try_from(read_varuint(bytes, &mut pos)).unwrap();
            pos += len;
        }
        tables.push((name, rows));
    }
    assert_eq!(pos, bytes.len(), "no trailing bytes");
    tables
}

fn assert_full_state_entry(deltas: &[u8], expected: &[u8]) {
    assert_eq!(
        deltas, expected,
        "the entry is the core full-state encoding of the committed state"
    );
    let tables = decode_table_deltas(deltas);
    let order: Vec<&str> = antelope_chain::SHIP_TABLE_ORDER
        .iter()
        .filter_map(|t| t.ship_table_name())
        .collect();
    let positions: Vec<usize> = tables
        .iter()
        .map(|(name, _)| {
            order
                .iter()
                .position(|o| o == name)
                .unwrap_or_else(|| panic!("unknown SHiP table {name}"))
        })
        .collect();
    assert!(
        positions.windows(2).all(|w| w[0] < w[1]),
        "tables follow SHIP_TABLE_ORDER: {tables:?}"
    );
    assert!(tables.iter().all(|(_, rows)| *rows > 0), "{tables:?}");
    let rows = |name: &str| tables.iter().find(|(n, _)| n == name).map(|(_, r)| *r);
    assert_eq!(rows("account"), Some(2), "eosio and proda: {tables:?}");
    assert!(rows("permission").is_some_and(|r| r >= 4), "{tables:?}");
    assert_eq!(rows("global_property"), Some(1), "{tables:?}");
}

fn initial_state_file_names(ship_dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(ship_dir)
        .unwrap()
        .flatten()
        .filter_map(|e| e.file_name().to_str().map(str::to_owned))
        .filter(|n| n.starts_with("ship_initial_state"))
        .collect();
    names.sort();
    names
}

/// PRR-061: a node started from a snapshot on an empty SHiP directory stores every row of the
/// committed state at the snapshot head as the first chain_state entry, as Spring does, before
/// it records any block. Blocks above it get normal diffs, and a restart neither rewrites nor
/// loses the entry. Before the fix the history started at #101 with only that block's changes.
#[tokio::test]
async fn prr061_ship_initial_state_written_on_fresh_store_at_base_head() {
    let tmp = TempDir::new().unwrap();
    let fixture = TestChainFixture::create(tmp.path(), 0x61);
    let blocks = fixture.produce_blocks(
        6,
        |bn| bn >= 102,
        |bn| (bn == 103).then(|| acct_for_block("initacct", bn)),
    );
    let expected = expected_initial_state(&fixture);
    let node_dir = tmp.path().join("ship-initial-state");
    let ship_dir = node_dir.join("ship");

    let node = start_ship_node(&fixture, &node_dir, None, false, false)
        .await
        .expect("start node");
    let archive = node.ship_archive().expect("SHiP enabled").clone();
    let (lib_num, lib_id, previous) = snapshot_head_lib_and_previous(&fixture);
    assert!(lib_num > 0 && lib_num <= 100, "snapshot LIB #{lib_num}");
    let status = archive.status_v1().base;
    assert_eq!(status.head.block_num, 100);
    // The initial-state entry carries no LIB: get_status reports the controller LIB, as
    // Spring does, not the empty store's default position.
    assert_eq!(
        (
            status.last_irreversible.block_num,
            status.last_irreversible.block_id
        ),
        (lib_num, lib_id)
    );
    assert_eq!(
        (status.chain_state_begin_block, status.chain_state_end_block),
        (100, 101)
    );
    assert_eq!((status.trace_begin_block, status.trace_end_block), (0, 0));
    let initial = archive.get_block(100).expect("initial full-state entry");
    assert_full_state_entry(initial.deltas.as_deref().expect("deltas"), &expected);
    assert!(initial.traces.is_none(), "traces begin at the next block");
    assert_eq!(initial.prev_block_id, Some(previous));
    let state = archive.initial_state().expect("initial state");
    assert_eq!(state.block_num, 100);
    assert_eq!(state.uncompressed_len, expected.len() as u64);

    for blk in &blocks {
        node.apply_raw_block(blk.raw_bytes.clone())
            .await
            .expect("apply");
    }
    archive.flush();
    for blk in &blocks {
        let rec = archive.get_block(blk.block_num).expect("SHiP record");
        assert_eq!(rec.block_id, blk.block_id);
        assert!(rec.traces.is_some(), "#{}", blk.block_num);
        let deltas = rec.deltas.expect("per-block diff");
        assert!(
            deltas.len() < expected.len(),
            "#{} carries a diff, not a full state",
            blk.block_num
        );
    }
    let status = archive.status_v1().base;
    assert_eq!(
        (status.chain_state_begin_block, status.chain_state_end_block),
        (100, 107)
    );
    assert_eq!(
        (status.trace_begin_block, status.trace_end_block),
        (101, 107)
    );
    drop(archive);
    node.wait_stopped().await.expect("stop");
    let files = initial_state_file_names(&ship_dir);
    assert_eq!(files.len(), 2, "manifest and sidecar: {files:?}");

    // A restart keeps the entry and does not write another.
    let mut cfg = fixture.mdbx_runtime_config(node_dir.clone(), None, None, None);
    cfg.ship_dir = Some(ship_dir.clone());
    let resumed = NodeRuntime::start(cfg).await.expect("restart");
    let archive = resumed.ship_archive().expect("SHiP enabled").clone();
    assert_eq!(archive.initial_state(), Some(state));
    let initial = archive.get_block(100).expect("initial entry after restart");
    assert_eq!(initial.deltas.as_deref(), Some(expected.as_slice()));
    assert_eq!(archive.status_v1().base.chain_state_begin_block, 100);
    drop(archive);
    resumed.wait_stopped().await.expect("stop");
    assert_eq!(initial_state_file_names(&ship_dir), files);
}

/// PRR-061: in the Spring format the entry is the first `chain_state_history` log entry, as
/// Spring writes it, while the trace and finality logs start at the next block.
#[tokio::test]
async fn prr061_spring_format_initial_state_is_first_chain_state_entry() {
    let tmp = TempDir::new().unwrap();
    let fixture = TestChainFixture::create(tmp.path(), 0x62);
    let blocks = fixture.produce_blocks(3, |bn| bn >= 102, |_| None);
    let expected = expected_initial_state(&fixture);
    let node_dir = tmp.path().join("ship-initial-state-spring");
    let storage = NodeStorageConfig {
        ship_format: antelope_node::ship_store::ShipStorageFormat::Spring,
        ..NodeStorageConfig::default()
    };
    let (lib_num, lib_id, _) = snapshot_head_lib_and_previous(&fixture);
    assert!(lib_num > 0 && lib_num <= 100, "snapshot LIB #{lib_num}");
    let assert_lib_after_initial_state = |node: &antelope_node::node_runtime::NodeRuntimeHandle| {
        let status = node.ship_archive().expect("SHiP enabled").status_v1().base;
        assert_eq!(status.head.block_num, 100);
        assert_eq!(
            (
                status.last_irreversible.block_num,
                status.last_irreversible.block_id
            ),
            (lib_num, lib_id),
            "get_status reports the controller LIB, not the empty store's default"
        );
        assert_eq!(status.chain_state_begin_block, 100);
    };
    let node = start_ship_node_with(
        &fixture,
        &node_dir,
        Some(&fixture.snapshot_path),
        storage.clone(),
    )
    .await
    .expect("start node");
    assert_lib_after_initial_state(&node);
    node.wait_stopped().await.expect("stop");

    // A restart whose store holds only the initial-state entry (stopped before #101) still
    // reports the controller LIB.
    let node = start_ship_node_with(&fixture, &node_dir, None, storage)
        .await
        .expect("restart node");
    assert_lib_after_initial_state(&node);
    for blk in &blocks {
        node.apply_raw_block(blk.raw_bytes.clone())
            .await
            .expect("apply");
    }
    let archive = node.ship_archive().expect("SHiP enabled").clone();
    archive.flush();
    let status = archive.status_v1();
    assert_eq!(
        (
            status.base.chain_state_begin_block,
            status.base.chain_state_end_block
        ),
        (100, 104)
    );
    assert_eq!(
        (status.base.trace_begin_block, status.base.trace_end_block),
        (101, 104)
    );
    let initial = archive.get_block(100).expect("entry #100");
    assert_full_state_entry(initial.deltas.as_deref().expect("deltas"), &expected);
    assert!(initial.traces.is_none());
    drop(archive);
    node.wait_stopped().await.expect("stop");

    // Spring `log.hpp` entry 0: header, `tag == 1`, uncompressed size, then the zlib stream.
    let log = std::fs::read(node_dir.join("ship").join("chain_state_history.log")).unwrap();
    assert_eq!(
        u64::from_le_bytes(log[52..60].try_into().unwrap()),
        expected.len() as u64
    );
    let payload_size =
        usize::try_from(u64::from_le_bytes(log[40..48].try_into().unwrap())).unwrap();
    let (_, decoded) =
        antelope_node::ship_store_spring::decode_spring_payload(&log[48..48 + payload_size], 100)
            .unwrap();
    assert_eq!(decoded, expected);
}

/// PRR-061: a Spring directory whose trace and finality logs already end at the snapshot head
/// but hold another fork's block there is refused, instead of storing the full-state entry
/// next to the foreign block. Before the check the entry was written at #100 with the
/// committed id while the trace log kept the other id.
#[tokio::test]
async fn prr061_spring_initial_state_refuses_foreign_block_at_base_head() {
    use antelope_node::ship_server::ShipBlockRecord;
    use antelope_node::ship_store::{
        ShipDiskStore, ShipDiskStoreOptions, ShipStorageFormat, ShipStreamMask,
    };
    let tmp = TempDir::new().unwrap();
    let fixture = TestChainFixture::create(tmp.path(), 0x64);
    let node_dir = tmp.path().join("ship-initial-state-foreign");
    let ship_dir = node_dir.join("ship");
    let foreign_id = |num: u32| {
        let mut bytes = [0xA5u8; 32];
        bytes[0..4].copy_from_slice(&num.to_be_bytes());
        Checksum256::from_bytes(bytes)
    };
    {
        let mut store = ShipDiskStore::open_with_options(
            &ship_dir,
            ShipDiskStoreOptions {
                format: ShipStorageFormat::Spring,
                streams: ShipStreamMask {
                    raw_block: false,
                    traces: true,
                    deltas: false,
                    finality_data: true,
                },
                ..ShipDiskStoreOptions::default()
            },
        )
        .expect("create Spring store");
        store
            .append(&ShipBlockRecord {
                block_num: 100,
                block_id: foreign_id(100),
                prev_block_id: Some(foreign_id(99)),
                raw_block: None,
                traces: Some(vec![0]),
                deltas: None,
                finality_data: Some(vec![0; 8]),
            })
            .expect("append foreign #100");
    }
    let storage = NodeStorageConfig {
        ship_format: ShipStorageFormat::Spring,
        ..NodeStorageConfig::default()
    };
    let err = match start_ship_node_with(&fixture, &node_dir, Some(&fixture.snapshot_path), storage)
        .await
    {
        Ok(node) => {
            node.wait_stopped().await.ok();
            panic!("a foreign block at the snapshot head must refuse the initial-state write");
        }
        Err(err) => format!("{err:#}"),
    };
    assert!(err.contains("another fork"), "{err}");
    assert!(
        initial_state_file_names(&ship_dir).is_empty(),
        "no initial-state marker is written"
    );
    assert_eq!(
        std::fs::metadata(ship_dir.join("chain_state_history.log"))
            .map(|m| m.len())
            .unwrap_or(0),
        0,
        "no chain_state entry is written"
    );
}

/// PRR-061: `[ship] initial_state = "none"` keeps the previous behaviour: chain_state history
/// starts at the next block with only its changes.
#[tokio::test]
async fn prr061_initial_state_none_writes_no_entry() {
    let tmp = TempDir::new().unwrap();
    let fixture = TestChainFixture::create(tmp.path(), 0x63);
    let blocks = fixture.produce_blocks(1, |_| false, |_| None);
    let node_dir = tmp.path().join("ship-initial-state-none");
    let storage = NodeStorageConfig {
        ship_initial_state: antelope_node::config::ShipInitialStateMode::None,
        ..NodeStorageConfig::legacy_default()
    };
    let node = start_ship_node_with(&fixture, &node_dir, Some(&fixture.snapshot_path), storage)
        .await
        .expect("start node");
    let archive = node.ship_archive().expect("SHiP enabled").clone();
    assert!(archive.initial_state().is_none());
    assert_eq!(archive.status_v1().base.chain_state_begin_block, 0);
    node.apply_raw_block(blocks[0].raw_bytes.clone())
        .await
        .expect("apply");
    archive.flush();
    let status = archive.status_v1().base;
    assert_eq!(
        (status.chain_state_begin_block, status.chain_state_end_block),
        (101, 102)
    );
    assert!(archive.get_block(100).is_none());
    drop(archive);
    node.wait_stopped().await.expect("stop");
    assert!(initial_state_file_names(&node_dir.join("ship")).is_empty());
}
