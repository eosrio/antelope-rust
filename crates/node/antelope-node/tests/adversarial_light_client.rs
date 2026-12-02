//! Independent Spring-derived adversarial tests for `antelope-node` light client,
//! snapshot bootstrap transport hardening, RPC bounds, and safety-file honesty:
//! 1. Competing fork block at an already-seen height is NOT dropped as a duplicate,
//!    and the winning branch overtakes the losing head cleanly (both via
//!    `ForkAwareLightClient` directly and end-to-end over a mock P2P peer).
//! 2. Invalid blocks (bad producer signature, bad QC signature, tampered
//!    `transaction_mroot`) are rejected AND increment the non-zero `errors` counter.
//! 3. Tampered `transaction_mroot` (altered header root, altered receipt payload,
//!    or non-zero root with empty transactions) is rejected even under a valid
//!    producer signature.
//! 4. Plain `http://` `--snapshot-url` is rejected without explicit
//!    `allow_insecure_http` opt-in; `--snapshot-sha256` mismatch is rejected;
//!    correct SHA-256 + explicit opt-in succeeds cleanly.
//! 5. Missing or corrupt `--safety-file` fails honestly and NEVER reports
//!    `safety_file_verified: true`; omitted `--safety-file` reports `false`.
//! 6. Mismatched `chain_id` vs `ChainSpec` is rejected; oversized RPC bodies are
//!    rejected by the hard streaming response cap.
//!
//! Derived directly from MIT `AntelopeIO/spring` (`e6a99f68b`):
//! - `libraries/chain/block_state.cpp` (`verify_block_sig`, `block_id` signing)
//! - `libraries/chain/block_header_state.cpp` (`finality_extension`, `qc_claim`)
//! - `libraries/chain/include/eosio/chain/snapshot_detail.hpp` (`snapshot_block_state_data_v8`)
//! - `review/07-progress-review.md` (Safety and robustness: light client forks,
//!   errors counter, `transaction_mroot`, plain `http://`, `--safety-file`, RPC cap)

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::str::FromStr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use antelope_crypto::{
    BlsPublicKey, CanonicalCheckMode, bls_public_key_from_secret, bls_secret_key_from_seed,
    bls_sign, recover_k1, sign_k1_compact,
};
use antelope_finality::{
    FinalityCore, FinalizerAuthority as FinAuthority, FinalizerPolicy as FinPolicy,
    SavannaBlockHeaderState, SavannaBootstrapState,
};
use antelope_node::bootstrap::{
    BootstrapError, SnapshotBootstrapOptions, load_snapshot_bootstrap_from_url,
    load_snapshot_bootstrap_from_url_with_options,
};
use antelope_node::light_client::{
    BlockApplyOutcome, ForkAwareLightClient, LightClientConfig, LightClientRunOptions,
    run as run_light_client, run_with_options, verify_existing_safety_file,
};
use antelope_node::p2p::{
    DEFAULT_MAX_FRAME_BYTES, DEFAULT_SYNC_BATCH_SIZE, HandshakeMessage,
    LIGHT_CLIENT_NETWORK_VERSION, NetMessage, SignedBlock as P2pSignedBlock,
};
use antelope_node::rpc::RpcBlockClient;
use antelope_primitives::codec::{FcEncode, FcWriter};
use antelope_primitives::{
    BlockExtension, BlockHeader, BlockSigningAuthority, BlockSigningAuthorityV0, BlockSlot,
    ChainSpec, Checksum256, DynamicBitset, FinalityExtension, ForkExtensions, HeaderExtension,
    IdentitySpec, KeyWeight, Name, NetworkSpec, ProducerAuthority, ProducerAuthoritySchedule,
    ProposerPolicy, Qc, QcClaim, QcSig, QuorumCertificateExtension, SignedBlock as PrimSignedBlock,
    SignedBlockHeader, TimingSpec, TransactionReceipt, TransactionReceiptHeader,
    TransactionReceiptTrx, TransactionStatus, VarUint32, WireBlsPublicKey, WireBlsSignature,
    WirePublicKey, WireSignature,
};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const PROPER_SVNN_SCHEDULE_VERSION: u32 = 1u32 << 31;
const SPRING_SNAPSHOT_MAGIC: u32 = 0x3051_0550;
const SPRING_SNAPSHOT_FORMAT_VERSION: u32 = 1;
const SPRING_CHAIN_SNAPSHOT_V8: u32 = 8;

struct TestChainFixture {
    spec: ChainSpec,
    chain_id: Checksum256,
    producer_name: Name,
    producer_sk: [u8; 32],
    finalizer_sk: [u8; 32],
    bootstrap: SavannaBootstrapState,
    genesis_state: SavannaBlockHeaderState,
}

fn make_chain_fixture() -> TestChainFixture {
    let chain_id = Checksum256::from_bytes([0x42; 32]);
    let timing = TimingSpec {
        block_interval_ms: 500,
        epoch_ms: 946_684_800_000,
        blocks_per_round: 12,
    };
    let spec = ChainSpec {
        network: NetworkSpec {
            name: "adversarial-test".to_string(),
            chain_id,
        },
        timing,
        identity: IdentitySpec {
            system_account: Name::from_str("eosio").expect("valid name"),
            system_account_prefix: "eosio.".to_string(),
            default_key_prefix: "EOS".to_string(),
        },
        extensions: ForkExtensions::default(),
    };

    let producer_name = Name::from_str("proda").expect("valid name");
    let producer_sk = [0x17u8; 32];
    let probe_digest = Checksum256::from_bytes([0x01; 32]);
    let probe_sig = sign_k1_compact(&producer_sk, &probe_digest).expect("k1 sign");
    let producer_pk_bytes = recover_k1(
        &probe_digest,
        &probe_sig,
        CanonicalCheckMode::EnforceCanonical,
    )
    .expect("k1 recover");

    let producer_auth = ProducerAuthority {
        producer_name,
        authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
            threshold: 1,
            keys: vec![KeyWeight {
                key: WirePublicKey::K1(producer_pk_bytes),
                weight: 1,
            }],
        }),
    };

    let finalizer_sk =
        bls_secret_key_from_seed(b"adversarial-light-client-finalizer-seed-0001").expect("bls sk");
    let finalizer_pk: BlsPublicKey = bls_public_key_from_secret(&finalizer_sk).expect("bls pk");

    let active_finalizer_policy = FinPolicy {
        generation: 1,
        threshold: 1,
        finalizers: vec![FinAuthority {
            description: "fin1".to_string(),
            weight: 1,
            public_key: finalizer_pk,
        }],
    };
    let fin_policy_digest = active_finalizer_policy.digest().expect("policy digest");

    let genesis_slot = BlockSlot::new(1000);
    let active_proposer_policy = ProposerPolicy {
        proposal_time: genesis_slot,
        proposer_schedule: ProducerAuthoritySchedule {
            version: 1,
            producers: vec![producer_auth],
        },
    };

    // Build block 100 as Savanna genesis block.
    // Block ID has big-endian block_num in bytes 0..4; `previous` has block_num 99 in bytes 0..4.
    let mut prev_99 = [0u8; 32];
    prev_99[0..4].copy_from_slice(&99u32.to_be_bytes());
    let prev_99_id = Checksum256::from_bytes(prev_99);

    let genesis_header = BlockHeader {
        timestamp: genesis_slot,
        producer: producer_name,
        confirmed: 0,
        previous: prev_99_id,
        transaction_mroot: Checksum256::ZERO,
        action_mroot: Checksum256::ZERO,
        schedule_version: PROPER_SVNN_SCHEDULE_VERSION,
        new_producers: None,
        header_extensions: vec![
            HeaderExtension::Finality(FinalityExtension {
                qc_claim: QcClaim {
                    block_num: 100,
                    is_strong_qc: false,
                },
                new_finalizer_policy_diff: None,
                new_proposer_policy_diff: None,
            })
            .to_extension()
            .expect("finality ext"),
        ],
    };
    let genesis_id = genesis_header.block_id().expect("genesis block_id");
    assert_eq!(
        u32::from_be_bytes(genesis_id.as_bytes()[0..4].try_into().unwrap()),
        100
    );

    let core = FinalityCore::create_for_genesis_block(genesis_id, genesis_slot);
    let bootstrap = SavannaBootstrapState {
        block_id: genesis_id,
        header: genesis_header,
        activated_protocol_features: BTreeSet::new(),
        core,
        active_finalizer_policy,
        active_proposer_policy,
        latest_proposed_proposer_policy: None,
        latest_pending_proposer_policy: None,
        proposed_finalizer_policies: Vec::new(),
        pending_finalizer_policy: None,
        latest_qc_claim_block_active_finalizer_policy: None,
        finalizer_policy_generation: 1,
        last_pending_finalizer_policy_digest: fin_policy_digest,
        last_pending_finalizer_policy_start_timestamp: genesis_slot,
    };
    let genesis_state =
        SavannaBlockHeaderState::from_bootstrap(bootstrap.clone()).expect("bootstrap valid");

    TestChainFixture {
        spec,
        chain_id,
        producer_name,
        producer_sk,
        finalizer_sk,
        bootstrap,
        genesis_state,
    }
}

/// Produce a valid signed Savanna child block extending `parent_state`.
/// If `attach_strong_qc_for_parent` is true, attaches a real BLS12-381 strong QC
/// certifying `parent_state` (setting `qc_claim` to `(parent_num, true)`).
fn build_signed_block(
    fx: &TestChainFixture,
    parent_state: &SavannaBlockHeaderState,
    slot: BlockSlot,
    transactions: Vec<TransactionReceipt>,
    attach_strong_qc_for_parent: bool,
    override_tx_mroot: Option<Checksum256>,
) -> PrimSignedBlock {
    let parent_num = parent_state.block_num();
    let (qc_claim, block_extensions) = if attach_strong_qc_for_parent {
        let strong_digest = parent_state.strong_digest();
        let bls_sig = bls_sign(&fx.finalizer_sk, strong_digest.as_bytes()).expect("bls sign");
        let mut strong_bits = DynamicBitset::new(1);
        strong_bits.set(0, true);
        let qc = Qc {
            block_num: parent_num,
            active_policy_sig: QcSig {
                strong_votes: Some(strong_bits),
                weak_votes: None,
                sig: WireBlsSignature(*bls_sig.as_bytes()),
            },
            pending_policy_sig: None,
        };
        let ext = BlockExtension::QuorumCertificate(Box::new(QuorumCertificateExtension { qc }))
            .to_extension()
            .expect("qc ext");
        (
            QcClaim {
                block_num: parent_num,
                is_strong_qc: true,
            },
            vec![ext],
        )
    } else {
        (
            QcClaim {
                block_num: parent_state.latest_qc_claim().block_num,
                is_strong_qc: parent_state.latest_qc_claim().is_strong,
            },
            Vec::new(),
        )
    };

    // Spring rule (`block_header_state.cpp:524-535`):
    // `action_mroot` is empty iff `core.is_genesis_block_num(next_core_metadata.latest_qc_claim_block_num)`.
    let next_meta = parent_state
        .core()
        .next_metadata(antelope_finality::QcClaim {
            block_num: qc_claim.block_num,
            is_strong: qc_claim.is_strong_qc,
        })
        .expect("next_metadata");
    let action_mroot = if parent_state
        .core()
        .is_genesis_block_num(next_meta.latest_qc_claim_block_num)
    {
        Checksum256::ZERO
    } else {
        let mut b = [0u8; 32];
        b[0..4].copy_from_slice(&(parent_num + 1).to_be_bytes());
        b[4..8].copy_from_slice(&slot.as_u32().to_be_bytes());
        Checksum256::from_bytes(b)
    };

    // Compute Spring Savanna transaction_mroot from the receipts unless overridden.
    let temp_block = PrimSignedBlock {
        signed_header: SignedBlockHeader {
            header: BlockHeader {
                timestamp: slot,
                producer: fx.producer_name,
                confirmed: 0,
                previous: parent_state.block_id(),
                transaction_mroot: Checksum256::ZERO,
                action_mroot,
                schedule_version: PROPER_SVNN_SCHEDULE_VERSION,
                new_producers: None,
                header_extensions: vec![
                    HeaderExtension::Finality(FinalityExtension {
                        qc_claim,
                        new_finalizer_policy_diff: None,
                        new_proposer_policy_diff: None,
                    })
                    .to_extension()
                    .expect("finality ext"),
                ],
            },
            producer_signature: WireSignature::K1([0u8; 65]),
        },
        transactions: transactions.clone(),
        block_extensions: block_extensions.clone(),
    };
    let tx_mroot = match override_tx_mroot {
        Some(m) => m,
        None => temp_block
            .compute_transaction_mroot()
            .expect("compute tx mroot"),
    };

    let mut header = temp_block.signed_header.header;
    header.transaction_mroot = tx_mroot;
    let block_id = header.block_id().expect("block_id");
    let sig_bytes = sign_k1_compact(&fx.producer_sk, &block_id).expect("sign block");

    PrimSignedBlock {
        signed_header: SignedBlockHeader {
            header,
            producer_signature: WireSignature::K1(sig_bytes),
        },
        transactions,
        block_extensions,
    }
}

/// Encode `SavannaBootstrapState` as a Spring v8 `eosio::chain::block_state`
/// (`snapshot_block_state_data_v8`, `snapshot_detail.hpp:99-157`) inside a
/// minimal valid Spring v8 portable snapshot stream.
fn encode_minimal_v8_snapshot(bootstrap: &SavannaBootstrapState) -> Vec<u8> {
    let mut bs = FcWriter::new();
    // bs_l: None
    bs.write_u8(0);
    // bs: Some(snapshot_block_state_v8)
    bs.write_u8(1);
    bootstrap.block_id.fc_encode(&mut bs).unwrap();
    bootstrap.header.fc_encode(&mut bs).unwrap();
    // activated_protocol_features (shared_ptr -> bool + vector<digest_type>)
    bs.write_u8(1);
    bs.write_varuint32(u32::try_from(bootstrap.activated_protocol_features.len()).unwrap());
    for d in &bootstrap.activated_protocol_features {
        d.fc_encode(&mut bs).unwrap();
    }
    // finality_core (links, refs, genesis_timestamp)
    let links = bootstrap.core.links().to_vec();
    bs.write_varuint32(u32::try_from(links.len()).unwrap());
    for link in &links {
        bs.write_raw(&link.source_block_num.to_le_bytes());
        bs.write_raw(&link.target_block_num.to_le_bytes());
        bs.write_u8(u8::from(link.is_strong));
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

    // active_finalizer_policy (shared_ptr)
    let encode_fin_policy = |w: &mut FcWriter, p: &FinPolicy| {
        w.write_raw(&p.generation.to_le_bytes());
        w.write_raw(&p.threshold.to_le_bytes());
        w.write_varuint32(u32::try_from(p.finalizers.len()).unwrap());
        for f in &p.finalizers {
            w.write_str(&f.description).unwrap();
            w.write_raw(&f.weight.to_le_bytes());
            WireBlsPublicKey(*f.public_key.as_bytes())
                .fc_encode(w)
                .unwrap();
        }
    };
    bs.write_u8(1);
    encode_fin_policy(&mut bs, &bootstrap.active_finalizer_policy);

    // active_proposer_policy (shared_ptr)
    bs.write_u8(1);
    bootstrap.active_proposer_policy.fc_encode(&mut bs).unwrap();

    // latest_proposed_proposer_policy (shared_ptr -> None)
    bs.write_u8(0);
    // latest_pending_proposer_policy (shared_ptr -> None)
    bs.write_u8(0);
    // proposed_finalizer_policies (empty vec)
    bs.write_varuint32(0);
    // pending_finalizer_policy (optional -> None)
    bs.write_u8(0);
    // latest_qc_claim_block_active_finalizer_policy (shared_ptr -> None)
    bs.write_u8(0);
    // finalizer_policy_generation
    bs.write_raw(&bootstrap.finalizer_policy_generation.to_le_bytes());
    // last_pending_finalizer_policy_digest
    bootstrap
        .last_pending_finalizer_policy_digest
        .fc_encode(&mut bs)
        .unwrap();
    // last_pending_finalizer_policy_start_timestamp
    bootstrap
        .last_pending_finalizer_policy_start_timestamp
        .fc_encode(&mut bs)
        .unwrap();
    // valid: None
    bs.write_u8(0);

    let bs_payload = bs.into_bytes();

    // Frame into Spring portable snapshot v8 binary (`snapshot.cpp:138-201`).
    let mut snap = Vec::new();
    snap.extend_from_slice(&SPRING_SNAPSHOT_MAGIC.to_le_bytes());
    snap.extend_from_slice(&SPRING_SNAPSHOT_FORMAT_VERSION.to_le_bytes());

    let push_sec = |out: &mut Vec<u8>, name: &str, rows: u64, payload: &[u8]| {
        let section_size = 8u64 + (name.len() as u64) + 1 + (payload.len() as u64);
        out.extend_from_slice(&section_size.to_le_bytes());
        out.extend_from_slice(&rows.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.push(0u8);
        out.extend_from_slice(payload);
    };

    push_sec(
        &mut snap,
        "eosio::chain::chain_snapshot_header",
        1,
        &SPRING_CHAIN_SNAPSHOT_V8.to_le_bytes(),
    );
    push_sec(&mut snap, "eosio::chain::block_state", 1, &bs_payload);
    snap.extend_from_slice(&u64::MAX.to_le_bytes()); // EOF marker
    snap
}

fn unique_temp_path(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let pid = std::process::id();
    std::env::temp_dir().join(format!("antelope-adv-node-{label}-{pid}-{nanos}"))
}

async fn write_p2p_frame(stream: &mut tokio::net::TcpStream, msg: &NetMessage) {
    let payload = msg.encode_payload().expect("encode net message");
    let len = u32::try_from(payload.len()).expect("frame len fits u32");
    stream
        .write_all(&len.to_le_bytes())
        .await
        .expect("write len");
    stream.write_all(&payload).await.expect("write payload");
}

async fn write_p2p_signed_block(stream: &mut tokio::net::TcpStream, block: &PrimSignedBlock) {
    // Spring `net_message` variant index 7 = `signed_block`.
    let mut payload = vec![7u8];
    payload.extend_from_slice(&block.to_fc_bytes().expect("encode signed_block"));
    let len = u32::try_from(payload.len()).expect("frame len fits u32");
    stream
        .write_all(&len.to_le_bytes())
        .await
        .expect("write len");
    stream.write_all(&payload).await.expect("write payload");
}

async fn read_p2p_frame(stream: &mut tokio::net::TcpStream) -> NetMessage {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await.expect("read len");
    let len = u32::from_le_bytes(len_buf) as usize;
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).await.expect("read payload");
    NetMessage::decode_payload(&payload).expect("decode net message")
}

// ============================================================================
// 1. Competing fork block at already-seen height is NOT dropped; winning branch succeeds
// ============================================================================

#[test]
fn competing_fork_at_seen_height_is_retained_and_winning_branch_overtakes_head() {
    let fx = make_chain_fixture();
    let mut client =
        ForkAwareLightClient::new(fx.genesis_state.clone(), fx.chain_id, fx.spec.clone())
            .expect("init fork-aware client");

    // Branch A: block 101 at slot 1002 (higher timestamp than Branch B's 101).
    let a101 = build_signed_block(
        &fx,
        &fx.genesis_state,
        BlockSlot::new(1002),
        vec![],
        false,
        None,
    );
    let a101_id = a101.block_id().unwrap();
    let out_a101 = client
        .apply_primitives_block(&a101)
        .expect("branch A block 101 must apply");
    assert!(
        matches!(out_a101, BlockApplyOutcome::ExtendedHead { block_num: 101, block_id, .. } if block_id == a101_id),
        "expected ExtendedHead for A101, got {out_a101:?}"
    );
    assert_eq!(client.head_block_num(), 101);
    assert_eq!(client.head_block_id(), a101_id);

    // Competing Branch B at ALREADY-SEEN height 101 (slot 1001, earlier timestamp so A101 still leads).
    let b101 = build_signed_block(
        &fx,
        &fx.genesis_state,
        BlockSlot::new(1001),
        vec![],
        false,
        None,
    );
    let b101_id = b101.block_id().unwrap();
    assert_ne!(
        a101_id, b101_id,
        "competing blocks at height 101 must have distinct IDs"
    );

    let out_b101 = client
        .apply_primitives_block(&b101)
        .expect("competing fork block B101 at already-seen height 101 MUST NOT fail");
    assert!(
        matches!(
            out_b101,
            BlockApplyOutcome::AddedForkBranch {
                block_num: 101,
                block_id,
                best_head_id,
                ..
            } if block_id == b101_id && best_head_id == a101_id
        ),
        "competing fork block B101 MUST be retained as AddedForkBranch (not dropped as Duplicate): got {out_b101:?}"
    );
    assert!(
        client.contains_block(&b101_id),
        "competing fork block B101 MUST be retained in branch table"
    );
    assert!(
        client.branch_count() >= 2,
        "client must track both reversible branches"
    );

    // Now Branch B produces block 102 (extending B101) with a real strong QC certifying B101!
    // Its `latest_qc_block_timestamp` (1001) beats Branch A's (1000), so Branch B MUST overtake!
    let b101_state = client
        .get_branch_state(&b101_id)
        .expect("B101 state retained")
        .clone();
    let b102 = build_signed_block(&fx, &b101_state, BlockSlot::new(1003), vec![], true, None);
    let b102_id = b102.block_id().unwrap();

    let out_b102 = client
        .apply_primitives_block(&b102)
        .expect("winning branch block B102 extending B101 MUST succeed cleanly");
    assert!(
        matches!(
            out_b102,
            BlockApplyOutcome::SwitchedFork {
                previous_head_id,
                new_head_num: 102,
                new_head_id,
                qc_verified: true,
                ..
            } if previous_head_id == a101_id && new_head_id == b102_id
        ),
        "expected SwitchedFork from A101 to B102, got {out_b102:?}"
    );
    assert_eq!(client.head_block_num(), 102);
    assert_eq!(client.head_block_id(), b102_id);
    assert_eq!(client.fork_switches(), 1);
    assert_eq!(client.errors(), 0);

    // Exact duplicate of already-applied B102 IS recognized as Duplicate (by block_id, NOT height).
    let dup = client
        .apply_primitives_block(&b102)
        .expect("exact same block_id returns Duplicate");
    assert!(matches!(
        dup,
        BlockApplyOutcome::Duplicate { block_num: 102, .. }
    ));
}

#[tokio::test]
async fn end_to_end_p2p_light_client_follows_competing_fork_and_reports_no_fake_safety_file() {
    let fx = make_chain_fixture();
    let snap_bytes = encode_minimal_v8_snapshot(&fx.bootstrap);
    let snap_path = unique_temp_path("fork-snap.bin");
    std::fs::write(&snap_path, &snap_bytes).expect("write temp snapshot");

    // Pre-build competing fork sequence: A101 (slot 1002) -> B101 (slot 1001) -> B102 (strong QC on B101).
    let a101 = build_signed_block(
        &fx,
        &fx.genesis_state,
        BlockSlot::new(1002),
        vec![],
        false,
        None,
    );
    let b101 = build_signed_block(
        &fx,
        &fx.genesis_state,
        BlockSlot::new(1001),
        vec![],
        false,
        None,
    );
    let b101_applied = fx
        .genesis_state
        .apply_block_header(&b101.signed_header, &b101.block_extensions, &fx.spec.timing)
        .expect("apply b101");
    let b102 = build_signed_block(
        &fx,
        &b101_applied.state,
        BlockSlot::new(1003),
        vec![],
        true,
        None,
    );
    let b102_id = b102.block_id().unwrap();

    let blocks_to_serve = vec![a101, b101, b102];

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock peer");
    let peer_addr: SocketAddr = listener.local_addr().expect("local addr");
    let chain_id = fx.chain_id;
    let genesis_id = fx.genesis_state.block_id();

    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept client");
        let client_hs = read_p2p_frame(&mut stream).await;
        assert!(matches!(client_hs, NetMessage::Handshake(_)));

        // Send peer handshake advertising head=102, lib=100.
        let mut peer_hs = HandshakeMessage::new_light_client(
            chain_id,
            Checksum256::from_bytes([0x99; 32]),
            100,
            genesis_id,
            102,
            b102_id,
            1,
        );
        peer_hs.network_version = LIGHT_CLIENT_NETWORK_VERSION;
        peer_hs.agent = "mock-spring-fork-peer".to_string();
        write_p2p_frame(&mut stream, &NetMessage::Handshake(Box::new(peer_hs))).await;

        // Wait for client's SyncRequest, then stream A101, competing B101, winning B102.
        let req = read_p2p_frame(&mut stream).await;
        assert!(matches!(req, NetMessage::SyncRequest(_)));
        for blk in &blocks_to_serve {
            write_p2p_signed_block(&mut stream, blk).await;
        }
        // Keep socket alive briefly so client reads cleanly.
        tokio::time::sleep(Duration::from_millis(200)).await;
    });

    let cfg = LightClientConfig {
        spec: fx.spec.clone(),
        chain_id: fx.chain_id,
        snapshot_path: Some(snap_path.clone()),
        snapshot_url: None,
        peer: Some(peer_addr.to_string()),
        rpc_url: None,
        max_blocks: Some(3),
        safety_file: None,
        json_report: None,
        timeout: Duration::from_secs(5),
        max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
        sync_batch_size: DEFAULT_SYNC_BATCH_SIZE,
    };

    let report = run_with_options(cfg, LightClientRunOptions::default())
        .await
        .expect("P2P light client MUST follow competing fork cleanly");

    server.await.expect("mock peer task");
    let _ = std::fs::remove_file(&snap_path);

    assert_eq!(report.blocks_verified, 3);
    assert_eq!(report.fork_switches, 1);
    assert_eq!(report.last_verified_block, 102);
    assert_eq!(
        report.last_verified_block_id,
        hex::encode(b102_id.as_bytes())
    );
    assert_eq!(report.errors, 0);
    assert!(
        !report.safety_file_verified,
        "when --safety-file is omitted, safety_file_verified MUST be false"
    );
}

// ============================================================================
// 2. Invalid block increments non-zero `errors` counter
// ============================================================================

#[test]
fn invalid_blocks_rejected_and_increment_errors_counter() {
    let fx = make_chain_fixture();
    let mut client =
        ForkAwareLightClient::new(fx.genesis_state.clone(), fx.chain_id, fx.spec.clone())
            .expect("init client");
    assert_eq!(client.errors(), 0);

    // Invalid block #1: corrupted producer signature (signed with wrong key).
    let mut bad_sig_block = build_signed_block(
        &fx,
        &fx.genesis_state,
        BlockSlot::new(1001),
        vec![],
        false,
        None,
    );
    let wrong_sk = [0x99u8; 32];
    let blk_id = bad_sig_block.block_id().unwrap();
    bad_sig_block.signed_header.producer_signature =
        WireSignature::K1(sign_k1_compact(&wrong_sk, &blk_id).unwrap());

    assert!(
        client.apply_primitives_block(&bad_sig_block).is_err(),
        "block signed by unauthorized key MUST be rejected"
    );
    assert_eq!(
        client.errors(),
        1,
        "errors counter MUST increment to 1 after first invalid block"
    );

    // Invalid block #2: unknown parent block ID.
    let mut orphan = build_signed_block(
        &fx,
        &fx.genesis_state,
        BlockSlot::new(1002),
        vec![],
        false,
        None,
    );
    orphan.signed_header.header.previous = Checksum256::from_bytes([0xEE; 32]);
    assert!(
        client.apply_primitives_block(&orphan).is_err(),
        "orphan block with unknown parent MUST be rejected"
    );
    assert_eq!(
        client.errors(),
        2,
        "errors counter MUST increment to 2 after second invalid block"
    );
    assert_eq!(client.blocks_verified(), 0);
}

// ============================================================================
// 3. Tampered `transaction_mroot` rejected (even under valid producer sig)
// ============================================================================

#[test]
fn tampered_transaction_mroot_rejected_and_increments_errors() {
    let fx = make_chain_fixture();
    let mut client =
        ForkAwareLightClient::new(fx.genesis_state.clone(), fx.chain_id, fx.spec.clone())
            .expect("init client");

    let receipt1 = TransactionReceipt {
        header: TransactionReceiptHeader {
            status: TransactionStatus::Executed,
            cpu_usage_us: 150,
            net_usage_words: VarUint32(16),
        },
        trx: TransactionReceiptTrx::Id(Checksum256::from_bytes([0x11; 32])),
    };
    let receipt2 = TransactionReceipt {
        header: TransactionReceiptHeader {
            status: TransactionStatus::Executed,
            cpu_usage_us: 250,
            net_usage_words: VarUint32(24),
        },
        trx: TransactionReceiptTrx::Id(Checksum256::from_bytes([0x22; 32])),
    };

    // Case A: Non-empty receipts with a tampered `transaction_mroot` (valid producer signature!).
    let bogus_mroot = Checksum256::from_bytes([0xDE; 32]);
    let tampered_header_block = build_signed_block(
        &fx,
        &fx.genesis_state,
        BlockSlot::new(1001),
        vec![receipt1.clone(), receipt2.clone()],
        false,
        Some(bogus_mroot),
    );
    let p2p_tampered = P2pSignedBlock::from_primitives(tampered_header_block.clone());
    assert!(
        p2p_tampered.verify_transaction_mroot().is_err(),
        "P2P SignedBlock::verify_transaction_mroot MUST reject tampered header mroot"
    );
    assert!(
        client
            .apply_primitives_block(&tampered_header_block)
            .is_err(),
        "ForkAwareLightClient MUST reject block with tampered transaction_mroot"
    );
    assert_eq!(client.errors(), 1);

    // Case B: Empty transactions list paired with a non-zero `transaction_mroot` (valid producer sig).
    let fake_nonempty_root = build_signed_block(
        &fx,
        &fx.genesis_state,
        BlockSlot::new(1002),
        vec![],
        false,
        Some(Checksum256::from_bytes([0xAB; 32])),
    );
    assert!(
        client.apply_primitives_block(&fake_nonempty_root).is_err(),
        "empty transactions with non-zero transaction_mroot MUST be rejected"
    );
    assert_eq!(client.errors(), 2);

    // Case C: Valid block whose receipt payload is mutated AFTER signing (header root untouched).
    let mut mutated_body = build_signed_block(
        &fx,
        &fx.genesis_state,
        BlockSlot::new(1003),
        vec![receipt1.clone(), receipt2.clone()],
        false,
        None,
    );
    mutated_body.transactions[1].header.cpu_usage_us = 999;
    assert!(
        client.apply_primitives_block(&mutated_body).is_err(),
        "mutated transaction receipt body after signing MUST fail transaction_mroot check"
    );
    assert_eq!(client.errors(), 3);

    // Control: genuinely valid block with authentic `transaction_mroot` SUCCEEDS.
    let authentic = build_signed_block(
        &fx,
        &fx.genesis_state,
        BlockSlot::new(1004),
        vec![receipt1, receipt2],
        false,
        None,
    );
    let p2p_authentic = P2pSignedBlock::from_primitives(authentic.clone());
    p2p_authentic
        .verify_transaction_mroot()
        .expect("authentic transaction_mroot must verify");
    client
        .apply_primitives_block(&authentic)
        .expect("authentic block with valid transaction_mroot must be accepted");
    assert_eq!(client.blocks_verified(), 1);
    assert_eq!(client.errors(), 3);
}

// ============================================================================
// 4. Plain `http://` `--snapshot-url` rejected without opt-in + SHA-256 pinning
// ============================================================================

#[tokio::test]
async fn plain_http_snapshot_url_rejected_by_default_and_sha256_pinning_enforced() {
    let fx = make_chain_fixture();
    let snap_bytes = encode_minimal_v8_snapshot(&fx.bootstrap);
    let actual_sha: [u8; 32] = Sha256::digest(&snap_bytes).into();
    let actual_digest = Checksum256::from_bytes(actual_sha);
    let wrong_digest = Checksum256::from_bytes([0xFF; 32]);

    // 4a. Default `load_snapshot_bootstrap_from_url` MUST reject plain http:// immediately.
    let err =
        load_snapshot_bootstrap_from_url("http://127.0.0.1:1/snapshot.bin", Duration::from_secs(2))
            .await
            .expect_err("plain http:// snapshot URL MUST be rejected without explicit opt-in");
    assert!(
        matches!(err, BootstrapError::InsecureUrl(_)),
        "expected BootstrapError::InsecureUrl, got {err:?}"
    );

    // 4b. Spin up a real local HTTP server serving the snapshot to test opt-in + SHA-256 pinning.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind http");
    let addr = listener.local_addr().expect("http addr");
    let url = format!("http://{addr}/snapshot.bin");

    let serve_bytes = snap_bytes.clone();
    let server = tokio::spawn(async move {
        // Serve two sequential requests (wrong SHA-256, then matching SHA-256).
        for _ in 0..2 {
            let (mut sock, _) = listener.accept().await.expect("accept http");
            let mut req_buf = [0u8; 1024];
            let _ = sock.read(&mut req_buf).await;
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                serve_bytes.len()
            );
            sock.write_all(header.as_bytes()).await.expect("write hdr");
            sock.write_all(&serve_bytes).await.expect("write body");
            let _ = sock.shutdown().await;
        }
    });

    // Default `SnapshotBootstrapOptions` still rejects plain http:// before connecting.
    let default_err = load_snapshot_bootstrap_from_url_with_options(
        &url,
        Duration::from_secs(2),
        &SnapshotBootstrapOptions::default(),
    )
    .await
    .expect_err("default options MUST reject plain http://");
    assert!(matches!(default_err, BootstrapError::InsecureUrl(_)));

    // Explicit opt-in + WRONG SHA-256 -> MUST fail with Sha256Mismatch.
    let bad_sha_err = load_snapshot_bootstrap_from_url_with_options(
        &url,
        Duration::from_secs(5),
        &SnapshotBootstrapOptions {
            allow_insecure_http: true,
            expected_sha256: Some(wrong_digest),
            expected_chain_id: None,
        },
    )
    .await
    .expect_err("mismatched --snapshot-sha256 MUST fail");
    assert!(
        matches!(
            bad_sha_err,
            BootstrapError::Sha256Mismatch { expected, actual }
                if expected == wrong_digest && actual == actual_digest
        ),
        "expected Sha256Mismatch, got {bad_sha_err:?}"
    );

    // Explicit opt-in + CORRECT SHA-256 -> MUST succeed!
    let loaded = load_snapshot_bootstrap_from_url_with_options(
        &url,
        Duration::from_secs(5),
        &SnapshotBootstrapOptions {
            allow_insecure_http: true,
            expected_sha256: Some(actual_digest),
            expected_chain_id: None,
        },
    )
    .await
    .expect("explicit opt-in + valid SHA-256 MUST succeed");
    assert_eq!(loaded.state.block_num(), 100);
    assert_eq!(loaded.snapshot_sha256, Some(actual_digest));

    server.await.expect("http server task");
}

// ============================================================================
// 5. Missing / corrupt `--safety-file` fails honestly (never `safety_file_verified: true`)
// ============================================================================

#[tokio::test]
async fn missing_or_corrupt_safety_file_fails_honestly() {
    let fx = make_chain_fixture();

    // 5a. Direct check on nonexistent file.
    let missing_path = unique_temp_path("does-not-exist-safety.dat");
    assert!(!missing_path.exists());
    assert!(
        verify_existing_safety_file(&missing_path).is_err(),
        "missing safety file MUST return Err"
    );

    // 5b. Direct check on corrupt file.
    let corrupt_path = unique_temp_path("corrupt-safety.dat");
    std::fs::write(&corrupt_path, b"NOT_A_VALID_SAFETY_FILE").expect("write corrupt");
    assert!(
        verify_existing_safety_file(&corrupt_path).is_err(),
        "corrupt safety file MUST return Err"
    );
    let _ = std::fs::remove_file(&corrupt_path);

    // 5c. Full `light_client::run` with a missing `--safety-file` MUST return Err
    //     (never silently creating an empty store or reporting `safety_file_verified: true`).
    let snap_bytes = encode_minimal_v8_snapshot(&fx.bootstrap);
    let snap_path = unique_temp_path("missing-safety-snap.bin");
    std::fs::write(&snap_path, &snap_bytes).expect("write temp snap");

    let cfg = LightClientConfig {
        spec: fx.spec.clone(),
        chain_id: fx.chain_id,
        snapshot_path: Some(snap_path.clone()),
        snapshot_url: None,
        peer: Some("127.0.0.1:1".to_string()),
        rpc_url: None,
        max_blocks: Some(1),
        safety_file: Some(missing_path.clone()),
        json_report: None,
        timeout: Duration::from_secs(2),
        max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
        sync_batch_size: DEFAULT_SYNC_BATCH_SIZE,
    };
    let err = run_light_client(cfg)
        .await
        .expect_err("light client with missing --safety-file MUST fail honestly");
    assert!(
        !missing_path.exists(),
        "missing --safety-file MUST NOT be silently fabricated on disk"
    );
    let msg = format!("{err:#}");
    assert!(
        msg.to_lowercase().contains("safety")
            || msg.to_lowercase().contains("exist")
            || msg.to_lowercase().contains("found"),
        "expected safety-file error message, got: {msg}"
    );
    let _ = std::fs::remove_file(&snap_path);
}

// ============================================================================
// 6. Chain ID enforcement & bounded streaming RPC response cap
// ============================================================================

#[tokio::test]
async fn mismatched_chain_id_and_oversized_rpc_response_rejected() {
    let fx = make_chain_fixture();

    // 6a. ForkAwareLightClient::new MUST reject mismatched chain_id != spec.network.chain_id.
    let wrong_chain_id = Checksum256::from_bytes([0xAA; 32]);
    assert!(
        ForkAwareLightClient::new(fx.genesis_state.clone(), wrong_chain_id, fx.spec.clone())
            .is_err(),
        "ForkAwareLightClient::new MUST reject chain_id != spec.network.chain_id"
    );

    // 6b. RpcBlockClient enforces hard streaming byte cap on responses.
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock rpc");
    let addr = listener.local_addr().expect("rpc addr");

    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.expect("accept rpc");
        let mut req_buf = [0u8; 1024];
        let _ = sock.read(&mut req_buf).await;
        // Send a 4 KiB JSON response against a 256-byte client cap.
        let body = format!("{{\"padding\":\"{}\"}}", "A".repeat(4096));
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = sock.write_all(resp.as_bytes()).await;
        let _ = sock.shutdown().await;
    });

    let rpc = RpcBlockClient::with_max_response_bytes(
        &format!("http://{addr}"),
        Duration::from_secs(5),
        256,
    )
    .expect("construct capped rpc client");
    let err = rpc
        .get_info()
        .await
        .expect_err("RPC response exceeding max_response_bytes cap MUST be rejected");
    let err_str = format!("{err:#}");
    assert!(
        err_str.to_lowercase().contains("limit")
            || err_str.to_lowercase().contains("exceed")
            || err_str.to_lowercase().contains("large")
            || err_str.to_lowercase().contains("byte"),
        "expected size-cap rejection error, got: {err_str}"
    );

    server.await.expect("mock rpc task");
}
