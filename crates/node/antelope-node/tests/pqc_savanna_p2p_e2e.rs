//! Wave 3 Live Post-Quantum Savanna TCP P2P, `safety.dat` v2 Voter Pool, and CLI Keygen E2E Tests.
//!
//! Verifies:
//! 1. `antelope-node keygen --type mldsa65 | fndsa512 | fndsa1024` generates CSPRNG keypairs +
//!    valid Proof of Possession, redacts private keys when `--provider-out` is set, and loads
//!    cleanly into `LocalKeyStore`.
//! 2. Two real loopback TCP Antelope P2P nodes (`P2pServer` + `P2pClient`) running
//!    `specs/pq-devnet.toml` produce blocks, cast `SB-04`-persisted `FN-DSA-512` and `ML-DSA-65`
//!    votes via `PqFinalizerVoterPool<FileSafetyStore>` (`safety.dat` v2), gossip
//!    `NetMessage::PqVote` (variant `14`) over TCP, aggregate `PqQc` + `VerifiedPqQcProof` via
//!    `PqSavannaForkTracker`, attach `BlockExtension::PqQuorumCertificate` (ID `4`), accelerate
//!    remote verification with gossip-cache hits, and advance 2-chain Savanna LIB identically on
//!    both TCP peers.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::Command;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use antelope_chain::{
    ACCOUNT_FLAG_PRIVILEGED, Authority, ChainPermissionRow, EOSIO_ACCOUNT, ProduceBlockRequest,
    ProtocolFeature, SavannaChainController, put_chain_permission, well_known_name,
};
use antelope_crypto::{
    CanonicalCheckMode, FnDsa512SecretKey, LocalKeyStore, MlDsa65SecretKey, PrivateKey,
    bls_public_key_from_secret, bls_secret_key_from_seed, fndsa512_public_key_from_str,
    fndsa512_signature_from_str, fndsa512_verify_pop, fndsa1024_public_key_from_str,
    fndsa1024_signature_from_str, fndsa1024_verify_pop, mldsa65_public_key_from_str,
    mldsa65_signature_from_str, mldsa65_verify_pop, parse_signature_provider_lines, recover_k1,
    sha256, sign_k1_compact,
};
use antelope_finality::{
    BlockRef, FinalityCore, FinalizerAuthority, FinalizerPolicy, PqFinalizerAuthority,
    PqFinalizerPolicy, SavannaBootstrapState,
};
use antelope_node::p2p::{DEFAULT_MAX_FRAME_BYTES, NetMessage, P2pClient, WirePqVoteMessage};
use antelope_node::p2p_server::{
    ChainHeadInfo, InMemoryBlockProvider, InboundP2pEvent, P2pServer, P2pServerConfig,
};
use antelope_node::producer::{
    ForkVoteOutcome, PqFinalizerSigner, PqFinalizerVoterPool, PqSavannaForkTracker,
    extract_pq_qc_from_signed_block,
};
use antelope_primitives::codec::{FcDecode, FcEncode, FcWriter};
use antelope_primitives::{
    BlockHeader, BlockSigningAuthority, BlockSigningAuthorityV0, BlockSlot, ChainSpec, Checksum256,
    FinalityExtension, FinalityLeafNode, HeaderExtension, IncrementalMerkleTree, KeyWeight, Name,
    ProducerAuthority, ProducerAuthoritySchedule, ProposerPolicy, QcClaim, WireBlsPublicKey,
    WireFinalizerPublicKey, WirePublicKey, WireSignature,
};
use antelope_state::types::{
    AccountMetadataRow, AccountRow, ActivatedProtocolFeature, BlockSummaryRow, ChainConfig,
    DynamicGlobalPropertyRow, ElasticLimitParameters, GlobalPropertyRow, ProtocolStateRow, Ratio,
    ResourceLimitsConfigRow, ResourceLimitsRow, ResourceLimitsStateRow, ResourceUsageRow,
    UsageAccumulator, WasmConfig as StateWasmConfig,
};
use antelope_state::{ChainState, MemBackend, ReversibleLimits, SINGLETON_KEY, StorageSlot};

const PROPER_SVNN_SCHEDULE_VERSION: u32 = 1u32 << 31;
const PQ_DEVNET_TOML: &str = include_str!("../../../../specs/pq-devnet.toml");

fn deterministic_k1(label: &[u8]) -> ([u8; 32], WirePublicKey) {
    let mut sk = sha256(label).0;
    sk[0] &= 0x3F;
    sk[31] |= 1;
    let probe = Checksum256([0x33u8; 32]);
    let sig = sign_k1_compact(&sk, &probe).expect("sign probe");
    let pk = recover_k1(&probe, &sig, CanonicalCheckMode::EnforceCanonical).expect("recover");
    (sk, WirePublicKey::K1(pk))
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
        max_transaction_delay: 3_888_000,
        max_inline_action_size: 524_288,
        max_inline_action_depth: 6,
        max_authority_depth: 6,
        max_action_return_value_size: 256,
    }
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
    bs.write_u8(1);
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

    bs.write_u8(1);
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
    bs.write_u8(1);
    bootstrap.active_proposer_policy.fc_encode(&mut bs).unwrap();
    bs.write_u8(0);
    bs.write_u8(0);
    bs.write_varuint32(0);
    bs.write_u8(0);
    bs.write_u8(0);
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
    bs.write_u8(1);
    tree.fc_encode(&mut bs).unwrap();
    bs.write_varuint32(1);
    root.fc_encode(&mut bs).unwrap();
    bs.into_bytes()
}

fn build_pq_devnet_controller(
    spec: ChainSpec,
    k1_pk: WirePublicKey,
) -> (SavannaChainController<MemBackend>, BlockSlot) {
    let genesis_block_num = 100u32;
    let genesis_slot = BlockSlot::new(10_000);
    let chain_id = spec.network.chain_id;

    let bls_sk = bls_secret_key_from_seed(&sha256(b"PQC_TCP_E2E_BLS").0).unwrap();
    let bls_pk = bls_public_key_from_secret(&bls_sk).unwrap();
    let active_finalizer_policy = FinalizerPolicy {
        generation: 1,
        threshold: 1,
        finalizers: vec![FinalizerAuthority {
            description: "bootstrap-bls".into(),
            weight: 1,
            public_key: bls_pk,
        }],
    };
    let fin_policy_digest = active_finalizer_policy.digest().unwrap();
    let prod = ProducerAuthority {
        producer_name: EOSIO_ACCOUNT,
        authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
            threshold: 1,
            keys: vec![KeyWeight {
                key: k1_pk.clone(),
                weight: 1,
            }],
        }),
    };
    let active_proposer_policy = ProposerPolicy {
        proposal_time: genesis_slot,
        proposer_schedule: ProducerAuthoritySchedule {
            version: 1,
            producers: vec![prod],
        },
    };
    let mut prev_99 = [0u8; 32];
    prev_99[0..4].copy_from_slice(&99u32.to_be_bytes());
    let genesis_header = BlockHeader {
        timestamp: genesis_slot,
        producer: EOSIO_ACCOUNT,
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
    let mut activated_features: Vec<ProtocolFeature> = ProtocolFeature::ALL.to_vec();
    activated_features.push(ProtocolFeature::PqSignatures);
    activated_features.push(ProtocolFeature::PqSavannaFinality);
    let activated_set: BTreeSet<Checksum256> = activated_features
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
        .unwrap();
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
            num_supported_key_types: spec.extensions.key_types.len() as u32,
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

    let eosio_auth = Authority {
        threshold: 1,
        keys: vec![KeyWeight {
            key: k1_pk,
            weight: 1,
        }],
        accounts: vec![],
        waits: vec![],
    };
    state
        .put_account(&AccountRow {
            name: EOSIO_ACCOUNT.as_u64(),
            creation_date: 1000,
            abi: vec![],
        })
        .unwrap();
    state
        .put_account_metadata(&AccountMetadataRow {
            name: EOSIO_ACCOUNT.as_u64(),
            recv_sequence: 0,
            auth_sequence: 0,
            code_sequence: 0,
            abi_sequence: 0,
            code_hash: [0u8; 32],
            last_code_update: 0,
            flags: ACCOUNT_FLAG_PRIVILEGED,
            vm_type: 0,
            vm_version: 0,
        })
        .unwrap();
    put_chain_permission(
        &mut state,
        &ChainPermissionRow {
            owner: EOSIO_ACCOUNT.as_u64(),
            name: well_known_name("owner").as_u64(),
            parent: 0,
            last_updated: 0,
            last_used: 0,
            auth: eosio_auth.clone(),
        },
    )
    .unwrap();
    state
        .put_permission_usage(EOSIO_ACCOUNT.as_u64(), well_known_name("owner").as_u64(), 0)
        .unwrap();
    put_chain_permission(
        &mut state,
        &ChainPermissionRow {
            owner: EOSIO_ACCOUNT.as_u64(),
            name: well_known_name("active").as_u64(),
            parent: well_known_name("owner").as_u64(),
            last_updated: 0,
            last_used: 0,
            auth: eosio_auth,
        },
    )
    .unwrap();
    state
        .put_permission_usage(
            EOSIO_ACCOUNT.as_u64(),
            well_known_name("active").as_u64(),
            0,
        )
        .unwrap();
    state
        .put_resource_limits(&ResourceLimitsRow {
            owner: EOSIO_ACCOUNT.as_u64(),
            net_weight: -1,
            cpu_weight: -1,
            ram_bytes: -1,
        })
        .unwrap();
    state
        .put_resource_usage(&ResourceUsageRow {
            owner: EOSIO_ACCOUNT.as_u64(),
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

    let ctrl = SavannaChainController::from_chain_state(spec, state).expect("bootstrap controller");
    (ctrl, genesis_slot)
}

#[test]
fn cli_keygen_mldsa65_fndsa512_fndsa1024_roundtrip_and_redaction() {
    let bin = env!("CARGO_BIN_EXE_antelope-node");
    let tmp =
        std::env::temp_dir().join(format!("antelope-node-pq-keygen-w3-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let provider_file = tmp.join("providers.txt");

    for (kind, pub_prefix, sig_prefix, pvt_prefix) in [
        ("mldsa65", "PUB_MLDSA65_", "SIG_MLDSA65_", "PVT_MLDSA65_"),
        (
            "fndsa512",
            "PUB_FNDSA512_",
            "SIG_FNDSA512_",
            "PVT_FNDSA512_",
        ),
        (
            "fndsa1024",
            "PUB_FNDSA1024_",
            "SIG_FNDSA1024_",
            "PVT_FNDSA1024_",
        ),
    ] {
        let out = Command::new(bin)
            .args([
                "keygen",
                "--type",
                kind,
                "--provider-out",
                provider_file.to_str().unwrap(),
                "--json",
            ])
            .output()
            .unwrap_or_else(|e| panic!("run keygen --type {kind}: {e}"));
        assert!(
            out.status.success(),
            "keygen --type {kind} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8(out.stdout).expect("utf8 stdout");
        assert!(
            !stdout.contains(pvt_prefix) && !stdout.contains("private_key"),
            "stdout MUST redact {kind} private key when --provider-out is set: {stdout}"
        );
        let val: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
        assert_eq!(val["type"], kind);
        let pub_str = val["public_key"].as_str().expect("public_key");
        let pop_str = val["proof_of_possession"].as_str().expect("pop");
        assert!(pub_str.starts_with(pub_prefix), "{kind}: {pub_str}");
        assert!(pop_str.starts_with(sig_prefix), "{kind}: {pop_str}");

        match kind {
            "mldsa65" => {
                let pk = mldsa65_public_key_from_str(pub_str).expect("parse PUB_MLDSA65_");
                let pop = mldsa65_signature_from_str(pop_str).expect("parse SIG_MLDSA65_");
                assert!(mldsa65_verify_pop(&pk, &pop).expect("verify ML-DSA-65 PoP"));
            }
            "fndsa512" => {
                let pk = fndsa512_public_key_from_str(pub_str).expect("parse PUB_FNDSA512_");
                let pop = fndsa512_signature_from_str(pop_str).expect("parse SIG_FNDSA512_");
                assert!(fndsa512_verify_pop(&pk, &pop).expect("verify FN-DSA-512 PoP"));
            }
            "fndsa1024" => {
                let pk = fndsa1024_public_key_from_str(pub_str).expect("parse PUB_FNDSA1024_");
                let pop = fndsa1024_signature_from_str(pop_str).expect("parse SIG_FNDSA1024_");
                assert!(fndsa1024_verify_pop(&pk, &pop).expect("verify FN-DSA-1024 PoP"));
            }
            _ => unreachable!(),
        }
    }

    let contents = std::fs::read_to_string(&provider_file).expect("read providers.txt");
    let entries = parse_signature_provider_lines(&contents).expect("parse provider entries");
    assert_eq!(entries.len(), 3);

    let mut ks = LocalKeyStore::new();
    for entry in entries {
        ks.insert_provider_entry(entry);
    }
    assert_eq!(ks.block_key_count(), 3);

    let digest = sha256(b"wave3-cli-keygen-sign-check");
    let mut saw_mldsa65 = false;
    let mut saw_fndsa512 = false;
    let mut saw_fndsa1024 = false;
    for line in contents.lines() {
        let (pub_str, _) = line.split_once("=KEY:").expect("PUB=KEY:PVT");
        let wire_pk = if pub_str.starts_with("PUB_MLDSA65_") {
            mldsa65_public_key_from_str(pub_str).unwrap().to_wire()
        } else if pub_str.starts_with("PUB_FNDSA512_") {
            fndsa512_public_key_from_str(pub_str).unwrap().to_wire()
        } else {
            fndsa1024_public_key_from_str(pub_str).unwrap().to_wire()
        };
        let sk = ks.get_block_key(&wire_pk).expect("key loaded");
        let sig = sk.sign_digest(&digest).expect("sign digest");
        match sig {
            WireSignature::MlDsa65 { .. } => saw_mldsa65 = true,
            WireSignature::FnDsa512 { .. } => saw_fndsa512 = true,
            WireSignature::FnDsa1024 { .. } => saw_fndsa1024 = true,
            other => panic!("unexpected signature variant: {other:?}"),
        }
    }
    assert!(saw_mldsa65 && saw_fndsa512 && saw_fndsa1024);
    let _ = std::fs::remove_dir_all(&tmp);
}

async fn run_live_tcp_pq_savanna_scenario(
    label: &str,
    signers: Vec<PqFinalizerSigner>,
    pq_policy: PqFinalizerPolicy,
) {
    let spec = ChainSpec::from_toml_str(PQ_DEVNET_TOML).expect("pq-devnet spec");
    let chain_id = spec.network.chain_id;

    let (k1_sk_raw, k1_pk) = deterministic_k1(label.as_bytes());
    let k1_sk = PrivateKey::K1(k1_sk_raw);
    let mut ks = LocalKeyStore::new();
    ks.insert_block_key(k1_sk);

    let (mut node_a, genesis_slot) = build_pq_devnet_controller(spec.clone(), k1_pk.clone());
    let (mut node_b, _) = build_pq_devnet_controller(spec.clone(), k1_pk);

    node_a
        .install_pq_finality_policy(pq_policy.clone())
        .expect("install PQ policy on node A");
    node_b
        .install_pq_finality_policy(pq_policy.clone())
        .expect("install PQ policy on node B");

    let initial_lock = node_a.header_state().make_block_ref();

    // Split the 4-finalizer committee (threshold 3) across Node A (2 local signers) and Node B
    // (2 local signers) so NEITHER node can reach 3-of-4 quorum without genuine TCP P2P vote gossip!
    let mut signers_iter = signers.into_iter();
    let a_signers: Vec<PqFinalizerSigner> = signers_iter.by_ref().take(2).collect();
    let b_signers: Vec<PqFinalizerSigner> = signers_iter.collect();
    assert_eq!(a_signers.len(), 2);
    assert_eq!(b_signers.len(), 2);

    let tmp_dir = std::env::temp_dir().join(format!(
        "antelope-node-pq-tcp-{label}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let safety_a = tmp_dir.join("safety_a.dat");
    let safety_b = tmp_dir.join("safety_b.dat");

    let mut voter_a =
        PqFinalizerVoterPool::open_file_backed(&safety_a, true, initial_lock.clone(), a_signers)
            .expect("open safety_a.dat v2");
    let mut voter_b =
        PqFinalizerVoterPool::open_file_backed(&safety_b, true, initial_lock, b_signers)
            .expect("open safety_b.dat v2");

    let mut tracker_a = PqSavannaForkTracker::new();
    let mut tracker_b = PqSavannaForkTracker::new();

    // Stand up real loopback TCP P2pServer on Node A and P2pClient on Node B.
    let genesis_id = node_a.header_state().block_id();
    let provider = Arc::new(InMemoryBlockProvider::new(chain_id));
    provider.set_head_info(ChainHeadInfo {
        lib_block_num: 100,
        lib_block_id: genesis_id,
        head_block_num: 100,
        head_block_id: genesis_id,
    });
    let mut server_cfg = P2pServerConfig::for_chain(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        chain_id,
    );
    server_cfg.io_timeout = Duration::from_secs(5);
    let (server_handle, mut server_events) = P2pServer::bind(server_cfg, provider.clone())
        .await
        .expect("bind loopback P2P server");
    let listen_addr = server_handle.local_addr();

    let mut client_b = P2pClient::connect(
        &listen_addr.to_string(),
        chain_id,
        Duration::from_secs(5),
        DEFAULT_MAX_FRAME_BYTES,
    )
    .await
    .expect("node B connect to node A");
    let hs = client_b
        .handshake(
            chain_id,
            100,
            genesis_id,
            100,
            genesis_id,
            Duration::from_secs(5),
        )
        .await
        .expect("node B handshake");
    assert_eq!(hs.chain_id, chain_id);

    let mut last_lib_a = 100u32;
    let mut last_lib_b = 100u32;
    let mut total_cache_hits = 0usize;

    for step in 1u32..=4 {
        let slot = BlockSlot::new(genesis_slot.as_u32() + step);
        let parent_id = node_a.header_state().block_id();
        let min_qc_bn = node_a
            .pq_finality_state()
            .unwrap()
            .core()
            .latest_qc_claim()
            .block_num;
        let qc_with_proof = tracker_a
            .best_pq_qc_for_parent_with_proof(&parent_id, min_qc_bn, 16)
            .expect("best_pq_qc_for_parent_with_proof");
        let (qc_opt, proof_opt) = match qc_with_proof {
            Some((q, p)) => (Some(q), Some(p)),
            None => (None, None),
        };
        if step >= 2 {
            assert!(
                qc_opt.is_some(),
                "{label} step {step}: must attach aggregated PqQc from TCP P2P gossip!"
            );
        }

        // 1. Node A produces block attaching Extension ID 4 PqQc (for step >= 2).
        let produced = node_a
            .produce_block_with_pq_qc(
                ProduceBlockRequest {
                    slot,
                    expected_producer: Some(EOSIO_ACCOUNT),
                    qc: None,
                    qc_proof: None,
                    candidate_transactions: vec![],
                    additional_protocol_feature_activations: vec![],
                    max_block_cpu_budget_us: None,
                    max_transaction_time_us: None,
                    production_deadline: None,
                },
                qc_opt,
                proof_opt.as_ref(),
                &[],
                &ks,
                None,
            )
            .expect("node A produce PQ block");

        let blk_id = produced.detailed.outcome.block_id;
        let blk_num = produced.detailed.outcome.block_num;
        let prev_id = produced.signed_block.signed_header.header.previous;
        let strong_digest = produced.detailed.strong_digest;
        last_lib_a = produced.detailed.outcome.last_irreversible_block_num;

        // Register newly produced block on Node A's PQ fork tracker + cast Node A's 2 local votes.
        let active_pol = Arc::clone(node_a.pq_finality_state().unwrap().active_policy());
        tracker_a
            .register_block(
                blk_id,
                blk_num,
                prev_id,
                strong_digest,
                Arc::clone(&active_pol),
                None,
            )
            .expect("register block on tracker A");

        let cand_ref_a = BlockRef::new(blk_id, slot, strong_digest, active_pol.generation, 0);
        let votes_a = voter_a
            .on_block_accepted(
                &cand_ref_a,
                node_a.pq_finality_state().unwrap().core(),
                &active_pol,
                None,
            )
            .expect("node A cast PQ votes");
        assert_eq!(votes_a.len(), 2);
        for v in &votes_a {
            let outcome = tracker_a
                .ingest_pq_vote(v)
                .expect("tracker A ingest local vote");
            assert!(matches!(outcome, ForkVoteOutcome::Accepted { .. }));
        }

        // Broadcast block + Node A's PQ votes over real TCP to Node B!
        let sent_blk = server_handle.broadcast_raw_signed_block(produced.raw_signed_block.clone());
        assert_eq!(sent_blk, 1, "block must be queued to TCP peer B");
        for v in &votes_a {
            let wire_v = WirePqVoteMessage::from(v.clone());
            assert_eq!(server_handle.broadcast_pq_vote(&wire_v), 1);
        }

        // 2. Node B receives SignedBlock + Node A's 2 PQ votes over real TCP!
        let mut got_block: Option<Vec<u8>> = None;
        let mut received_pq_votes = Vec::new();
        while got_block.is_none() || received_pq_votes.len() < 2 {
            let msg = client_b
                .recv_message(Duration::from_secs(5))
                .await
                .expect("node B recv TCP frame");
            match msg {
                NetMessage::SignedBlock(sb) => {
                    let wire_sb = antelope_primitives::SignedBlock {
                        signed_header: sb.header,
                        transactions: sb.transactions.unwrap_or_default(),
                        block_extensions: sb.block_extensions,
                    };
                    let raw = wire_sb.to_fc_bytes().unwrap();
                    got_block = Some(raw);
                }
                NetMessage::PqVote(v) => {
                    received_pq_votes.push(antelope_finality::PqVoteMessage::from(*v));
                }
                _ => {}
            }
        }
        let raw_blk_b = got_block.unwrap();
        let decoded_b = antelope_primitives::SignedBlock::from_fc_bytes(&raw_blk_b).unwrap();

        // If block carries Extension ID 4 PqQc, verify it via Node B's gossip-vote cache first!
        let cached_proof = if let Some(pq_qc) = extract_pq_qc_from_signed_block(&decoded_b) {
            let target_id = if pq_qc.block_num == node_b.header_state().block_num() {
                node_b.header_state().block_id()
            } else {
                node_b
                    .pq_finality_state()
                    .unwrap()
                    .core()
                    .get_block_reference(pq_qc.block_num)
                    .unwrap()
                    .block_id
            };
            let (proof, hits, uncached) = tracker_b
                .verify_incoming_pq_qc_using_cache(&target_id, &pq_qc)
                .expect("cache verify")
                .expect("target block tracked on B");
            assert!(
                hits >= 2,
                "{label} step {step}: Node B must hit its gossip cache (hits={hits}, uncached={uncached})"
            );
            total_cache_hits += hits;
            tracker_b
                .record_received_pq_qc_with_proof(&target_id, pq_qc, proof.clone())
                .unwrap();
            Some(proof)
        } else {
            None
        };

        let applied_b = node_b
            .apply_block_detailed_with_pq_qc(&raw_blk_b, cached_proof.as_ref(), None)
            .expect("node B apply PQ block");
        assert_eq!(applied_b.outcome.block_id, blk_id);
        assert_eq!(applied_b.outcome.last_irreversible_block_num, last_lib_a);
        last_lib_b = applied_b.outcome.last_irreversible_block_num;

        // Register block on Node B's PQ fork tracker + ingest Node A's votes + cast Node B's votes.
        tracker_b
            .register_block(
                blk_id,
                blk_num,
                prev_id,
                applied_b.strong_digest,
                Arc::clone(&active_pol),
                None,
            )
            .expect("register block on tracker B");
        for v in &received_pq_votes {
            let outcome = tracker_b
                .ingest_pq_vote(v)
                .expect("tracker B ingest A vote");
            assert!(matches!(outcome, ForkVoteOutcome::Accepted { .. }));
        }
        let cand_ref_b = BlockRef::new(
            blk_id,
            slot,
            applied_b.strong_digest,
            active_pol.generation,
            0,
        );
        let votes_b = voter_b
            .on_block_accepted(
                &cand_ref_b,
                node_b.pq_finality_state().unwrap().core(),
                &active_pol,
                None,
            )
            .expect("node B cast PQ votes");
        assert_eq!(votes_b.len(), 2);
        for v in &votes_b {
            let outcome = tracker_b
                .ingest_pq_vote(v)
                .expect("tracker B ingest local vote");
            assert!(matches!(outcome, ForkVoteOutcome::Accepted { .. }));
            // Send Node B's PQ vote over real TCP back to Node A (`NetMessage::PqVote`, tag 14)!
            client_b
                .send_pq_vote(&WirePqVoteMessage::from(v.clone()), Duration::from_secs(5))
                .await
                .expect("node B send PqVote over TCP");
        }

        // 3. Node A receives Node B's 2 PQ votes over TCP -> reaches 4-of-4 strong quorum!
        let mut got_b_votes = 0usize;
        while got_b_votes < 2 {
            let ev = tokio::time::timeout(Duration::from_secs(5), server_events.recv())
                .await
                .expect("timeout awaiting InboundP2pEvent::PqVote")
                .expect("server event channel open");
            if let InboundP2pEvent::PqVote { vote, .. } = ev {
                let pq_v = antelope_finality::PqVoteMessage::from(*vote);
                let outcome = tracker_a
                    .ingest_pq_vote(&pq_v)
                    .expect("tracker A ingest TCP peer PQ vote");
                assert!(matches!(outcome, ForkVoteOutcome::Accepted { .. }));
                got_b_votes += 1;
            }
        }
    }

    assert!(
        last_lib_a >= 102 && last_lib_b == last_lib_a,
        "{label}: 2-chain PQ Savanna LIB must advance to >= 102 across both TCP peers (A={last_lib_a}, B={last_lib_b})"
    );
    assert!(
        total_cache_hits >= 6,
        "{label}: expected >= 6 gossip-cache PQ signature hits across 3 QCs, got {total_cache_hits}"
    );

    // Verify safety.dat v2 persisted all PQ finalizer watermarks to disk (SB-04 durability)!
    assert!(safety_a.exists() && safety_b.exists());
    let reloaded_a = antelope_finality::FileSafetyStore::open_without_dir_sync_for_dev(&safety_a)
        .expect("reopen safety_a.dat v2");
    for fin in pq_policy.finalizers.iter().take(2) {
        let key_id = antelope_finality::PqFinalizerKeyId::from_wire_public_key(&fin.public_key);
        let rec = antelope_finality::PqSafetyStore::load_pq(&reloaded_a, &key_id)
            .expect("load_pq")
            .expect("persisted PQ safety record");
        assert!(
            rec.safety.last_vote.is_some(),
            "{label}: safety.dat v2 must durably record last_vote watermark"
        );
    }

    server_handle.wait_stopped().await;
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn live_loopback_tcp_p2p_pq_devnet_fndsa512_and_mldsa65_savanna_lib_advancement() {
    // 1. FN-DSA-512 (Falcon-512) 4-finalizer committee (W=4, T=3) over real loopback TCP P2P.
    let mut f512_signers = Vec::new();
    let mut f512_fins = Vec::new();
    for i in 0..4u8 {
        let seed = sha256(&[b"TCP_PQ_FNDSA512".as_slice(), &[i]].concat()).0;
        let sk = FnDsa512SecretKey::generate_from_seed(&seed);
        let pk = WireFinalizerPublicKey::FnDsa512(sk.public_key().into_boxed());
        f512_fins.push(PqFinalizerAuthority {
            description: format!("tcp-fndsa512-{i}"),
            weight: 1,
            public_key: pk,
        });
        f512_signers.push(PqFinalizerSigner::FnDsa512(Box::new(sk)));
    }
    let f512_policy = PqFinalizerPolicy {
        generation: 1,
        threshold: 3,
        finalizers: f512_fins,
    };
    run_live_tcp_pq_savanna_scenario("fndsa512", f512_signers, f512_policy).await;

    // 2. ML-DSA-65 (NIST Level 3 FIPS 204) 4-finalizer committee (W=4, T=3) over real loopback TCP P2P.
    let mut m65_signers = Vec::new();
    let mut m65_fins = Vec::new();
    for i in 0..4u8 {
        let seed = sha256(&[b"TCP_PQ_MLDSA65".as_slice(), &[i]].concat()).0;
        let sk = MlDsa65SecretKey::generate_from_seed(&seed);
        let pk = WireFinalizerPublicKey::MlDsa65(sk.public_key().into_boxed());
        m65_fins.push(PqFinalizerAuthority {
            description: format!("tcp-mldsa65-{i}"),
            weight: 1,
            public_key: pk,
        });
        m65_signers.push(PqFinalizerSigner::MlDsa65(Box::new(sk)));
    }
    let m65_policy = PqFinalizerPolicy {
        generation: 1,
        threshold: 3,
        finalizers: m65_fins,
    };
    run_live_tcp_pq_savanna_scenario("mldsa65", m65_signers, m65_policy).await;

    assert_eq!(Name::from_str("eosio").unwrap(), EOSIO_ACCOUNT);
}
