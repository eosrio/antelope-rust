//! Step 3 PR 1b integration tests for `antelope-node`:
//! 1. `ForkDbStore` (`ANTFRKDB` v2): creation-time stamping, populated round-trip, exact
//!    trailing-byte rejection (v1 & v2), pre-allocation bounds (`identity_len`, `count`),
//!    fail-closed non-quarantine of all 6 `PersistedIdentity` mismatches, future version (`> 2`),
//!    and valid-CRC corrupt embedded identity, atomic in-dir v1 -> v2 Spring migration, non-Spring
//!    v1 refusal, and torn/zero-filled/CRC-corrupt recovery through preflight and
//!    `open_or_recover_with_identity`.
//! 2. `BlockLog` (`block_identity.bin`) across ALL 4 backends (`NativeV1`, `NativeV2`, `Spring`,
//!    `Hybrid`): creation-time stamping before first append, writable-only placement (never in
//!    Hybrid RO `spring_dir` or `retained_dir`), matching reopen, all 6 field mismatches, corrupt
//!    sidecar fail-closed refusal (both `expected_identity: Some` and legacy `None`), unstamped
//!    `beta.2` Spring-only migration, and read-only non-stamping invariants.
//! 3. Retained-segment binding: foreign-chain segments placed in `retained_dir` are refused at
//!    open and preflight for both `NativeV2` (cross-segment hash-chain continuity) and `Spring`
//!    (per-segment preamble `chain_id` + cross-segment hash-chain continuity).
//! 4. Tooling invariants: `repack_blocks` preserves `block_identity.bin` and fails closed on
//!    corrupt sidecars/chain mismatch; `repair_block_log` verifies identity BEFORE backup or
//!    truncation and never stamps; `replay` (`--blocks-file`) and `backfill_ship` verify
//!    `block_identity.bin` strictly read-only without ever stamping.
//! 5. Co-located read-only preflight (`verify_colocated_stores_read_only` and
//!    `NodeRuntime::start_with_storage_options`): refuses mismatched/corrupt `BlockLog`,
//!    mismatched/future `fork_db.dat`, bidirectional `BlockLog` <-> `ShipDiskStore` overlap
//!    conflicts, unstamped native `BlockLog` vs State DB finalized block mismatch, and unstamped
//!    v1 `fork_db.dat` root-vs-state/block-log mismatch (naming BOTH block IDs) BEFORE stamping
//!    ANY store; `--reset-from-snapshot` verifies identity before deleting `fork_db.dat`; crash
//!    recovery between stamping `block_identity.bin` and stamping `fork_db.dat` completes cleanly.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

use antelope_chain::ExecutionTier;
use antelope_crypto::{PrivateKey, bls_public_key_to_str, format_ecdsa_public_key};
use antelope_finality::{BlsSecretKey, crc32_ieee};
use antelope_node::block_log::{
    BLOCK_IDENTITY_FILENAME, BlockLog, BlockLogConfig, BlockLogError, BlockLogFormat,
    BlockLogIdentityCheckOutcome, BlockLogRepairOptions, FORK_DB_MAGIC, FORK_DB_VERSION,
    FORK_DB_VERSION_V1, ForkDbEntry, ForkDbIdentityCheckOutcome, ForkDbStore,
    HYBRID_CUTOFF_FILENAME, repair_block_log,
};
use antelope_node::config::NodeStorageConfig;
use antelope_node::disk_guard::DiskGuardConfig;
use antelope_node::genesis::{parse_and_resolve_genesis_str, write_genesis_v8_snapshot_atomic};
use antelope_node::node_runtime::{NodeRuntime, NodeRuntimeConfig};
use antelope_node::p2p::DEFAULT_MAX_FRAME_BYTES;
use antelope_node::repack::{RepackBlocksOptions, RepackFormat, RepackVerifyMode, repack_blocks};
use antelope_node::replay::{ReplayBackendKind, ReplayConfig, ReplaySource, run_replay};
use antelope_node::ship_server::ShipBlockRecord;
use antelope_node::ship_store::{
    SHIP_IDENTITY_FILENAME, ShipDiskStore, ShipDiskStoreOptions, ShipStorageFormat, ShipStreamMask,
};
use antelope_node::store_identity::{ColocatedStoreCheck, verify_colocated_stores_read_only};
use antelope_primitives::{
    BlockHeader, BlockSlot, ChainSpec, Checksum256, FcEncode, FcWriter,
    MAX_PERSISTED_IDENTITY_ENCODED_BYTES, Name, PROFILE_INTERFACE_VERSION, PersistedIdentity,
    SPRING_MODULE_NAME, SPRING_MODULE_VERSION, SPRING_STORAGE_SCHEMA_VERSION, SignedBlock,
    SignedBlockHeader, WireSignature,
};
use antelope_state::{ChainState, DurabilityMode, ReversibleLimits, SnapshotInput};
use serde_json::json;
use tempfile::TempDir;

const CHAIN_A: Checksum256 = Checksum256([0x11; 32]);
const CHAIN_B: Checksum256 = Checksum256([0x22; 32]);

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

fn load_spring_spec(chain_id: Checksum256) -> ChainSpec {
    let mut spec = ChainSpec::from_toml_file(workspace_root().join("specs/vaulta.toml"))
        .expect("load vaulta spec");
    spec.network.chain_id = chain_id;
    spec
}

fn fake_block_id(block_num: u32, salt: u8) -> Checksum256 {
    let mut bytes = [salt; 32];
    bytes[..4].copy_from_slice(&block_num.to_be_bytes());
    Checksum256::from_bytes(bytes)
}

fn make_signed_block(block_num: u32, prev: Checksum256, salt: u8) -> (Checksum256, Vec<u8>) {
    let block = SignedBlock {
        signed_header: SignedBlockHeader {
            header: BlockHeader {
                timestamp: BlockSlot(1_000_000 + block_num),
                producer: Name::from_raw(1),
                confirmed: 0,
                previous: prev,
                transaction_mroot: Checksum256([salt; 32]),
                action_mroot: Checksum256([salt.wrapping_add(1); 32]),
                schedule_version: 1,
                new_producers: None,
                header_extensions: Vec::new(),
            },
            producer_signature: WireSignature::K1([0x1F; 65]),
        },
        transactions: Vec::new(),
        block_extensions: Vec::new(),
    };
    let bid = block.signed_header.header.block_id().expect("block_id");
    assert_eq!(BlockHeader::num_from_id(&bid), block_num);
    let mut w = FcWriter::new();
    block.fc_encode(&mut w).expect("encode signed block");
    (bid, w.into_bytes())
}

fn make_signed_chain(
    start_block_num: u32,
    count: u32,
    initial_prev: Checksum256,
    salt_base: u8,
) -> Vec<(u32, Checksum256, Checksum256, Vec<u8>)> {
    let mut out = Vec::with_capacity(count as usize);
    let mut prev = initial_prev;
    for i in 0..count {
        let bn = start_block_num + i;
        let (bid, raw) = make_signed_block(bn, prev, salt_base.wrapping_add(i as u8));
        out.push((bn, bid, prev, raw));
        prev = bid;
    }
    out
}

fn six_mismatched_variants(base: &PersistedIdentity) -> Vec<(&'static str, PersistedIdentity)> {
    let mut wrong_chain = base.clone();
    wrong_chain.chain_id = CHAIN_B;

    let mut wrong_profile = base.clone();
    wrong_profile.profile_id = "wire_sysio_v1".to_owned();

    let mut wrong_module = base.clone();
    wrong_module.module_name = "wire_sysio".to_owned();

    let mut wrong_module_ver = base.clone();
    wrong_module_ver.module_version = "2".to_owned();

    let mut wrong_iface = base.clone();
    wrong_iface.interface_version = PROFILE_INTERFACE_VERSION + 1;

    let mut wrong_schema = base.clone();
    wrong_schema.storage_schema_version = SPRING_STORAGE_SCHEMA_VERSION + 1;

    vec![
        ("chain_id", wrong_chain),
        ("profile_id", wrong_profile),
        ("module_name", wrong_module),
        ("module_version", wrong_module_ver),
        ("interface_version", wrong_iface),
        ("storage_schema_version", wrong_schema),
    ]
}

fn non_spring_identity(chain_id: Checksum256) -> PersistedIdentity {
    PersistedIdentity {
        profile_id: "wire_sysio_v1".to_owned(),
        module_name: SPRING_MODULE_NAME.to_owned(),
        module_version: SPRING_MODULE_VERSION.to_owned(),
        interface_version: PROFILE_INTERFACE_VERSION,
        storage_schema_version: SPRING_STORAGE_SCHEMA_VERSION,
        chain_id,
    }
}

fn assert_no_stray_tmp_files(dir: &Path, prefix: &str) {
    let stray: Vec<String> = fs::read_dir(dir)
        .expect("read_dir")
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|name| name.starts_with(prefix))
        .collect();
    assert!(
        stray.is_empty(),
        "atomic persistence left stray temp file(s) matching '{prefix}' in {}: {stray:?}",
        dir.display()
    );
}

fn snapshot_dir_tree(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    for entry in fs::read_dir(dir).expect("read_dir").flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if path.is_file() {
            out.insert(name, fs::read(&path).expect("read file"));
        }
    }
    out
}

fn build_raw_fork_db(version: u32, payload_after_version: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + payload_after_version.len() + 4);
    out.extend_from_slice(&FORK_DB_MAGIC);
    out.extend_from_slice(&version.to_le_bytes());
    out.extend_from_slice(payload_after_version);
    let crc = crc32_ieee(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

fn build_savanna_genesis_snapshot(dir: &Path, tag: u8) -> (Checksum256, PathBuf) {
    let mut scalar = [0u8; 32];
    for (i, b) in scalar.iter_mut().enumerate() {
        *b = tag
            .wrapping_mul(37)
            .wrapping_add((i as u8).wrapping_mul(53))
            .wrapping_add(11);
    }
    scalar[0] &= 0x1F;
    scalar[31] &= 0x1F;
    scalar[1] |= 1;

    let prod_sk = PrivateKey::from_k1_bytes(scalar).expect("k1 key");
    let prod_pub = format_ecdsa_public_key(&prod_sk.public_key()).expect("k1 pub");
    let mut fin_scalar = scalar;
    fin_scalar[2] ^= 0x5A;
    let fin_sk = BlsSecretKey::from_bytes(fin_scalar).expect("bls key");
    let fin_pub = bls_public_key_to_str(&fin_sk.public_key());

    let doc = json!({
        "initial_timestamp": format!("2026-01-{:02}T00:00:00.000", 1 + (tag % 20)),
        "initial_key": prod_pub,
        "initial_configuration": {
            "max_block_net_usage": 1048576,
            "target_block_net_usage_pct": 1000,
            "max_transaction_net_usage": 524288,
            "base_per_transaction_net_usage": 12,
            "net_usage_leeway": 500,
            "context_free_discount_net_usage_num": 20,
            "context_free_discount_net_usage_den": 100,
            "max_block_cpu_usage": 200000,
            "target_block_cpu_usage_pct": 1000,
            "max_transaction_cpu_usage": 150000,
            "min_transaction_cpu_usage": 100,
            "max_transaction_lifetime": 3600,
            "deferred_trx_expiration_window": 600,
            "max_transaction_delay": 3888000,
            "max_inline_action_size": 524288,
            "max_inline_action_depth": 4,
            "max_authority_depth": 6
        },
        "savanna": {
            "initial_finalizers": [
                {
                    "description": "genesis-fin-0",
                    "weight": 1,
                    "public_key": fin_pub
                }
            ]
        }
    });
    let spec = ChainSpec::from_toml_file(workspace_root().join("specs/vaulta.toml"))
        .expect("load vaulta spec");
    let resolved = parse_and_resolve_genesis_str(&doc.to_string(), &spec, &[])
        .expect("resolve savanna genesis");
    let snap_path = dir.join(format!("genesis_{tag}.bin"));
    let summary =
        write_genesis_v8_snapshot_atomic(&resolved, &snap_path).expect("write genesis snapshot");
    let cid = Checksum256::from_str(&summary.chain_id).expect("parse chain_id");
    (cid, snap_path)
}

fn make_runtime_cfg(
    chain_id: Checksum256,
    data_dir: PathBuf,
    backend: ReplayBackendKind,
    snapshot: Option<String>,
    ship_dir: Option<PathBuf>,
    reset_from_snapshot: bool,
) -> NodeRuntimeConfig {
    NodeRuntimeConfig {
        spec: load_spring_spec(chain_id),
        chain_id,
        allow_chain_id_override: false,
        snapshot,
        genesis_json: None,
        genesis_finalizer_keys: Vec::new(),
        reset_from_snapshot,
        snapshot_sha256: None,
        allow_insecure_http: false,
        backend,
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
        ship_dir,
        monitor_listen: None,
        deep_api: None,
        wormdb: None,
        state_commitment_hook: false,
        finality_data_history: false,
        ship_retain_blocks: 64,
        snapshot_dir: None,
        snapshot_interval_blocks: None,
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

fn test_storage_cfg() -> NodeStorageConfig {
    NodeStorageConfig {
        mdbx_max_size_gb: 1,
        mdbx_growth_step_mb: 1,
        ship_format: ShipStorageFormat::NativeV2,
        ..NodeStorageConfig::default()
    }
}

fn make_repack_blocks_opts(
    src_dir: &Path,
    dst_dir: &Path,
    dst_format: RepackFormat,
) -> RepackBlocksOptions {
    RepackBlocksOptions {
        src_dir: src_dir.to_path_buf(),
        dst_dir: dst_dir.to_path_buf(),
        src_format: RepackFormat::Auto,
        dst_format,
        from_block: None,
        to_block: None,
        stride: 100,
        max_retained_files: None,
        archive_dir: None,
        chain_id: None,
        zstd_level: 3,
        frame_blocks: 64,
        verify: RepackVerifyMode::Off,
        resume: false,
        disk_guard: DiskGuardConfig::disabled(),
    }
}

// =============================================================================
// 1. ForkDbStore v2 Round-Trip, Creation Stamping & Strict Framing Bounds
// =============================================================================

#[test]
fn fork_db_v2_roundtrip_creation_stamp_and_strict_framing_bounds() {
    let tmp = TempDir::new().unwrap();
    let id_a = PersistedIdentity::spring(CHAIN_A);
    let path = tmp.path().join("fork_db.dat");
    assert!(!path.exists());

    // 1. Creation stamps an empty v2 `fork_db.dat` immediately BEFORE first insert (Invariant #9).
    {
        let mut store = ForkDbStore::open_with_identity(&path, &id_a).expect("create stamped v2");
        assert!(
            path.is_file(),
            "fresh ForkDbStore must stamp v2 on creation"
        );
        assert_eq!(store.persisted_identity(), Some(&id_a));
        assert!(store.is_empty());
        assert_no_stray_tmp_files(tmp.path(), "fork_db.dat.tmp.");

        let raw_empty = fs::read(&path).unwrap();
        assert_eq!(&raw_empty[0..8], &FORK_DB_MAGIC);
        assert_eq!(
            u32::from_le_bytes(raw_empty[8..12].try_into().unwrap()),
            FORK_DB_VERSION
        );
        assert_eq!(
            ForkDbStore::read_persisted_identity(&path).unwrap(),
            Some(id_a.clone())
        );

        // Insert competing forks at #101 and #102, persist v2.
        let (bid101a, raw101a) = make_signed_block(101, fake_block_id(100, 0x01), 0x10);
        let (bid101b, raw101b) = make_signed_block(101, fake_block_id(100, 0x01), 0x20);
        let (bid102a, raw102a) = make_signed_block(102, bid101a, 0x30);
        store
            .insert(ForkDbEntry {
                block_num: 101,
                block_id: bid101a,
                previous_id: fake_block_id(100, 0x01),
                raw_signed_block: raw101a,
            })
            .unwrap();
        store
            .insert(ForkDbEntry {
                block_num: 101,
                block_id: bid101b,
                previous_id: fake_block_id(100, 0x01),
                raw_signed_block: raw101b,
            })
            .unwrap();
        store
            .insert(ForkDbEntry {
                block_num: 102,
                block_id: bid102a,
                previous_id: bid101a,
                raw_signed_block: raw102a,
            })
            .unwrap();
        store.persist().unwrap();
        assert_no_stray_tmp_files(tmp.path(), "fork_db.dat.tmp.");
    }

    // 2. Reopen via `open_with_identity` and legacy `open` preserves entries & v2 identity.
    {
        let reopened = ForkDbStore::open_with_identity(&path, &id_a).unwrap();
        assert_eq!(reopened.len(), 3);
        assert_eq!(reopened.get_by_num(101).len(), 2);
        assert_eq!(reopened.persisted_identity(), Some(&id_a));

        let legacy = ForkDbStore::open(&path).unwrap();
        assert_eq!(legacy.len(), 3);
        assert_eq!(legacy.persisted_identity(), Some(&id_a));
        legacy.persist().unwrap();
        assert_eq!(
            ForkDbStore::read_persisted_identity(&path).unwrap(),
            Some(id_a.clone())
        );
    }

    // 3. Trailing byte on v2 (even with recomputed valid outer CRC-32) must be rejected.
    {
        let orig = fs::read(&path).unwrap();
        let mut body = orig[..orig.len() - 4].to_vec();
        body.push(0xAA);
        let crc = crc32_ieee(&body);
        body.extend_from_slice(&crc.to_le_bytes());
        let trail_path = tmp.path().join("fork_db_v2_trailing.dat");
        fs::write(&trail_path, &body).unwrap();
        assert!(matches!(
            ForkDbStore::open_with_identity(&trail_path, &id_a),
            Err(BlockLogError::Corrupt(msg)) if msg.contains("trailing")
        ));
    }

    // 4. Trailing byte on v1 (with valid outer CRC-32) must also be rejected.
    {
        let v1_trail = build_raw_fork_db(FORK_DB_VERSION_V1, &[0, 0, 0, 0, 0xFF]);
        let v1_trail_path = tmp.path().join("fork_db_v1_trailing.dat");
        fs::write(&v1_trail_path, &v1_trail).unwrap();
        assert!(matches!(
            ForkDbStore::open_with_identity(&v1_trail_path, &id_a),
            Err(BlockLogError::Corrupt(msg)) if msg.contains("trailing")
        ));
    }

    // 5. Pre-allocation bounds (Invariant #5):
    // (a) Oversized `identity_len` (> MAX_PERSISTED_IDENTITY_ENCODED_BYTES / u32::MAX) with valid CRC.
    {
        let oversized_len = (MAX_PERSISTED_IDENTITY_ENCODED_BYTES as u32) + 1;
        let bad_id_len = build_raw_fork_db(FORK_DB_VERSION, &oversized_len.to_le_bytes());
        let p = tmp.path().join("fork_db_oversized_id_len.dat");
        fs::write(&p, &bad_id_len).unwrap();
        assert!(matches!(
            ForkDbStore::open_or_recover_with_identity(&p, &id_a),
            Err(BlockLogError::IdentityMismatch(_))
        ));
        assert!(
            !p.with_extension("dat.corrupt").exists(),
            "valid-CRC invalid identity length must fail closed, never quarantine"
        );
    }

    // (b) Huge declared entry `count = u32::MAX` with valid outer CRC (both v1 and v2) fails
    //     immediately before allocation.
    {
        let bad_v1_count = build_raw_fork_db(FORK_DB_VERSION_V1, &u32::MAX.to_le_bytes());
        let p1 = tmp.path().join("fork_db_v1_huge_count.dat");
        fs::write(&p1, &bad_v1_count).unwrap();
        assert!(matches!(
            ForkDbStore::open(&p1),
            Err(BlockLogError::Corrupt(msg)) if msg.contains("exceeds maximum")
        ));

        let id_bytes = id_a.encode().unwrap();
        let mut v2_payload = Vec::new();
        v2_payload.extend_from_slice(&(id_bytes.len() as u32).to_le_bytes());
        v2_payload.extend_from_slice(&id_bytes);
        v2_payload.extend_from_slice(&u32::MAX.to_le_bytes());
        let bad_v2_count = build_raw_fork_db(FORK_DB_VERSION, &v2_payload);
        let p2 = tmp.path().join("fork_db_v2_huge_count.dat");
        fs::write(&p2, &bad_v2_count).unwrap();
        assert!(matches!(
            ForkDbStore::open_with_identity(&p2, &id_a),
            Err(BlockLogError::Corrupt(msg)) if msg.contains("exceeds maximum")
        ));
    }

    // 6. `version == 0` with valid magic + outer CRC -> `Corrupt` (quarantined by open_or_recover).
    {
        let ver0 = build_raw_fork_db(0, &0u32.to_le_bytes());
        let p0 = tmp.path().join("fork_db_v0.dat");
        fs::write(&p0, &ver0).unwrap();
        assert!(matches!(
            ForkDbStore::verify_identity_read_only(&p0, &id_a).unwrap(),
            ForkDbIdentityCheckOutcome::CorruptTornRecoverable(_)
        ));
        let (recovered, reason) = ForkDbStore::open_or_recover_with_identity(&p0, &id_a).unwrap();
        assert!(reason.is_some());
        assert!(recovered.is_empty());
        assert!(p0.with_extension("dat.corrupt").exists());
        assert_eq!(
            ForkDbStore::read_persisted_identity(&p0).unwrap(),
            Some(id_a)
        );
    }
}

// =============================================================================
// 2. ForkDbStore v2 Fail-Closed (Never Quarantine Mismatches / Future Version / Bad Inner ID)
// =============================================================================

#[test]
fn fork_db_v2_fail_closed_never_quarantines_mismatches_future_version_or_bad_inner_identity() {
    let tmp = TempDir::new().unwrap();
    let id_a = PersistedIdentity::spring(CHAIN_A);
    let path = tmp.path().join("fork_db.dat");

    {
        let mut store = ForkDbStore::open_with_identity(&path, &id_a).unwrap();
        let (bid, raw) = make_signed_block(50, fake_block_id(49, 0x05), 0x55);
        store
            .insert(ForkDbEntry {
                block_num: 50,
                block_id: bid,
                previous_id: fake_block_id(49, 0x05),
                raw_signed_block: raw,
            })
            .unwrap();
        store.persist().unwrap();
    }
    let original_bytes = fs::read(&path).unwrap();

    // 1. All 6 PersistedIdentity field mismatches MUST refuse with IdentityMismatch and NEVER quarantine!
    for (field, wrong_id) in six_mismatched_variants(&id_a) {
        assert!(
            matches!(
                ForkDbStore::verify_identity_read_only(&path, &wrong_id),
                Err(BlockLogError::IdentityMismatch(_))
            ),
            "verify_identity_read_only must refuse mismatch on '{field}'"
        );
        assert!(
            matches!(
                ForkDbStore::open_with_identity(&path, &wrong_id),
                Err(BlockLogError::IdentityMismatch(_))
            ),
            "open_with_identity must refuse mismatch on '{field}'"
        );
        assert!(
            matches!(
                ForkDbStore::open_or_recover_with_identity(&path, &wrong_id),
                Err(BlockLogError::IdentityMismatch(_))
            ),
            "open_or_recover_with_identity must refuse mismatch on '{field}' and NEVER quarantine"
        );
        assert!(
            !path.with_extension("dat.corrupt").exists(),
            "mismatch on '{field}' must NOT create .corrupt quarantine file"
        );
        assert_eq!(
            fs::read(&path).unwrap(),
            original_bytes,
            "mismatch on '{field}' must leave fork_db.dat untouched"
        );
    }

    // 2. Future format version (`version = 3`, valid magic + valid outer CRC-32) MUST refuse, NEVER quarantine!
    {
        let future_path = tmp.path().join("fork_db_v3.dat");
        let future_bytes = build_raw_fork_db(FORK_DB_VERSION + 1, &[0x01, 0x02, 0x03, 0x04]);
        fs::write(&future_path, &future_bytes).unwrap();

        assert!(matches!(
            ForkDbStore::verify_identity_read_only(&future_path, &id_a),
            Err(BlockLogError::IdentityMismatch(msg)) if msg.contains("future fork_db version 3")
        ));
        assert!(matches!(
            ForkDbStore::open_or_recover_with_identity(&future_path, &id_a),
            Err(BlockLogError::IdentityMismatch(_))
        ));
        assert!(matches!(
            ForkDbStore::open_or_recover(&future_path),
            Err(BlockLogError::IdentityMismatch(_))
        ));
        assert!(
            !future_path.with_extension("dat.corrupt").exists(),
            "future version > 2 must NEVER be quarantined"
        );
        assert_eq!(fs::read(&future_path).unwrap(), future_bytes);
    }

    // 3. Valid outer CRC-32 + corrupted/invalid embedded `PersistedIdentity` MUST refuse, NEVER quarantine!
    {
        let mut bad_inner = id_a.encode().unwrap();
        bad_inner[12] ^= 0xFF; // breaks inner PersistedIdentity CRC-32
        let mut payload = Vec::new();
        payload.extend_from_slice(&(bad_inner.len() as u32).to_le_bytes());
        payload.extend_from_slice(&bad_inner);
        payload.extend_from_slice(&0u32.to_le_bytes());
        let file_bytes = build_raw_fork_db(FORK_DB_VERSION, &payload);

        let bad_inner_path = tmp.path().join("fork_db_bad_inner.dat");
        fs::write(&bad_inner_path, &file_bytes).unwrap();

        assert!(matches!(
            ForkDbStore::verify_identity_read_only(&bad_inner_path, &id_a),
            Err(BlockLogError::IdentityMismatch(_))
        ));
        assert!(matches!(
            ForkDbStore::open_or_recover_with_identity(&bad_inner_path, &id_a),
            Err(BlockLogError::IdentityMismatch(_))
        ));
        assert!(
            !bad_inner_path.with_extension("dat.corrupt").exists(),
            "valid outer CRC + invalid inner identity must NEVER be quarantined"
        );
        assert_eq!(fs::read(&bad_inner_path).unwrap(), file_bytes);
    }

    // 4. Invalid expected identity (zero chain_id) fails closed BEFORE cleaning temps or touching disk.
    {
        let zero_id = PersistedIdentity::spring(Checksum256::ZERO);
        let orphan_tmp = tmp.path().join("fork_db.dat.tmp.1234.0");
        fs::write(&orphan_tmp, b"keep-me").unwrap();
        assert!(matches!(
            ForkDbStore::open_or_recover_with_identity(&path, &zero_id),
            Err(BlockLogError::IdentityMismatch(_))
        ));
        assert!(orphan_tmp.exists());
        let _ = fs::remove_file(&orphan_tmp);
    }
}

// =============================================================================
// 3. ForkDbStore v1 Spring-Only Migration & Non-Spring Refusal
// =============================================================================

#[test]
fn fork_db_v1_spring_migration_atomic_and_non_spring_refusal() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("fork_db.dat");
    let (bid1, raw1) = make_signed_block(101, fake_block_id(100, 0x11), 0xA1);
    let (bid2, raw2) = make_signed_block(102, bid1, 0xA2);

    // Create a legacy `ANTFRKDB` v1 (`beta.2`) file via legacy no-identity `ForkDbStore::open`.
    {
        let mut legacy = ForkDbStore::open(&path).unwrap();
        legacy
            .insert(ForkDbEntry {
                block_num: 101,
                block_id: bid1,
                previous_id: fake_block_id(100, 0x11),
                raw_signed_block: raw1.clone(),
            })
            .unwrap();
        legacy
            .insert(ForkDbEntry {
                block_num: 102,
                block_id: bid2,
                previous_id: bid1,
                raw_signed_block: raw2.clone(),
            })
            .unwrap();
        legacy.persist().unwrap();
    }
    let v1_bytes = fs::read(&path).unwrap();
    assert_eq!(
        u32::from_le_bytes(v1_bytes[8..12].try_into().unwrap()),
        FORK_DB_VERSION_V1
    );
    assert_eq!(ForkDbStore::read_persisted_identity(&path).unwrap(), None);

    // 1. Non-Spring profile MUST refuse v1 without quarantining or mutating the v1 file.
    let non_spring = non_spring_identity(CHAIN_A);
    assert!(matches!(
        ForkDbStore::verify_identity_read_only(&path, &non_spring),
        Err(BlockLogError::IdentityMismatch(_))
    ));
    assert!(matches!(
        ForkDbStore::open_with_identity(&path, &non_spring),
        Err(BlockLogError::IdentityMismatch(_))
    ));
    assert!(matches!(
        ForkDbStore::open_or_recover_with_identity(&path, &non_spring),
        Err(BlockLogError::IdentityMismatch(_))
    ));
    assert!(!path.with_extension("dat.corrupt").exists());
    assert_eq!(fs::read(&path).unwrap(), v1_bytes);

    // 2. Read-only check under Spring reports `UnstampedV1SpringMigratable` and leaves v1 untouched.
    let spring_a = PersistedIdentity::spring(CHAIN_A);
    assert_eq!(
        ForkDbStore::verify_identity_read_only(&path, &spring_a).unwrap(),
        ForkDbIdentityCheckOutcome::UnstampedV1SpringMigratable
    );
    assert_eq!(fs::read(&path).unwrap(), v1_bytes);

    // 3. Writable open under Spring atomically upgrades v1 -> v2 preserving all reversible entries.
    let migrated = ForkDbStore::open_with_identity(&path, &spring_a).unwrap();
    assert_eq!(migrated.len(), 2);
    assert_eq!(migrated.get_by_id(&bid1).unwrap().raw_signed_block, raw1);
    assert_eq!(migrated.get_by_id(&bid2).unwrap().raw_signed_block, raw2);
    assert_eq!(migrated.persisted_identity(), Some(&spring_a));
    assert_no_stray_tmp_files(tmp.path(), "fork_db.dat.tmp.");

    let v2_bytes = fs::read(&path).unwrap();
    assert_eq!(
        u32::from_le_bytes(v2_bytes[8..12].try_into().unwrap()),
        FORK_DB_VERSION
    );
    assert_eq!(
        ForkDbStore::read_persisted_identity(&path).unwrap(),
        Some(spring_a.clone())
    );
    assert_eq!(
        ForkDbStore::verify_identity_read_only(&path, &spring_a).unwrap(),
        ForkDbIdentityCheckOutcome::Matched
    );
}

// =============================================================================
// 4. Torn / Zero-Filled fork_db.dat Recovery Through Preflight + NodeRuntime
// =============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fork_db_torn_or_zero_filled_recovers_cleanly_through_preflight_and_runtime() {
    let tmp = TempDir::new().unwrap();
    let (chain_a, snap_a) = build_savanna_genesis_snapshot(tmp.path(), 11);
    let id_a = PersistedIdentity::spring(chain_a);

    // Unit-level: zero-filled, truncated, bad magic, and broken outer CRC (even on version 3!)
    // MUST return `CorruptTornRecoverable` in read-only preflight and recover cleanly to empty v2.
    for (label, bytes) in [
        ("zero_filled", vec![0u8; 64]),
        ("truncated", b"ANTFRKDB\x02\x00".to_vec()),
        (
            "bad_magic",
            b"BADMAGIC\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00".to_vec(),
        ),
        ("bad_crc_v3", {
            let mut b = build_raw_fork_db(3, &[0x01, 0x02, 0x03, 0x04]);
            let last = b.len() - 1;
            b[last] ^= 0x01; // corrupt outer CRC-32 -> genuine torn write
            b
        }),
    ] {
        let case_dir = tmp.path().join(format!("torn_{label}"));
        fs::create_dir_all(&case_dir).unwrap();
        let fdb_path = case_dir.join("fork_db.dat");
        let orphan_tmp = case_dir.join("fork_db.dat.tmp.8888.0");
        fs::write(&fdb_path, &bytes).unwrap();
        fs::write(&orphan_tmp, b"partial").unwrap();

        assert!(
            matches!(
                ForkDbStore::verify_identity_read_only(&fdb_path, &id_a).unwrap(),
                ForkDbIdentityCheckOutcome::CorruptTornRecoverable(_)
            ),
            "case '{label}' must classify as CorruptTornRecoverable"
        );
        // Read-only verify must NEVER quarantine or remove orphan temp!
        assert!(orphan_tmp.exists());
        assert!(!fdb_path.with_extension("dat.corrupt").exists());

        verify_colocated_stores_read_only(&ColocatedStoreCheck {
            expected: &id_a,
            state_backend: ReplayBackendKind::Mem,
            state_path: None,
            blocks_dir: None,
            blocks_retained_dir: None,
            blocks_spring_dir: None,
            blocks_spring_retained_dir: None,
            fork_db_path: Some(&fdb_path),
            ship_dir: None,
            ship_retained_dir: None,
            ship_spring_dir: None,
            reset_from_snapshot: false,
            skip_ship_initial_state_manifest: false,
        })
        .unwrap_or_else(|e| panic!("preflight must allow torn '{label}' through: {e:#}"));

        let (recovered, reason) =
            ForkDbStore::open_or_recover_with_identity(&fdb_path, &id_a).unwrap();
        assert!(reason.is_some(), "case '{label}' must report quarantine");
        assert!(recovered.is_empty());
        assert!(!orphan_tmp.exists());
        assert!(fdb_path.with_extension("dat.corrupt").exists());
        assert_eq!(
            ForkDbStore::read_persisted_identity(&fdb_path).unwrap(),
            Some(id_a.clone()),
            "recovered fork_db.dat must immediately be stamped v2"
        );
    }

    // Full NodeRuntime end-to-end: zero-filled `fork_db.dat` next to valid persistent state boots
    // cleanly, quarantines `fork_db.dat.corrupt`, and stamps both `block_identity.bin` and v2 `fork_db.dat`.
    let node_dir = tmp.path().join("runtime_torn_fdb");
    fs::create_dir_all(&node_dir).unwrap();
    {
        let mut st = ChainState::open_redb(
            node_dir.join("state.redb"),
            DurabilityMode::Durable,
            ReversibleLimits::default(),
        )
        .unwrap();
        st.load_from_v8_snapshot(SnapshotInput::Path(&snap_a))
            .unwrap();
    }
    fs::write(node_dir.join("fork_db.dat"), vec![0u8; 128]).unwrap();

    let cfg = make_runtime_cfg(
        chain_a,
        node_dir.clone(),
        ReplayBackendKind::Redb,
        None,
        None,
        false,
    );
    let runtime = NodeRuntime::start_with_storage_options(cfg, test_storage_cfg())
        .await
        .expect("runtime must recover cleanly from zero-filled fork_db.dat");
    runtime.wait_stopped().await.unwrap();

    assert!(node_dir.join("fork_db.dat.corrupt").is_file());
    assert_eq!(
        ForkDbStore::read_persisted_identity(node_dir.join("fork_db.dat")).unwrap(),
        Some(id_a.clone())
    );
    assert_eq!(
        BlockLog::read_persisted_identity(node_dir.join("blocks")).unwrap(),
        Some(id_a)
    );
}

// =============================================================================
// 5. BlockLog `block_identity.bin` Across ALL 4 Backends
// =============================================================================

#[test]
fn block_log_identity_all_four_backends_fresh_reopen_mismatch_corrupt_and_spring_migration() {
    let tmp = TempDir::new().unwrap();
    let id_a = PersistedIdentity::spring(CHAIN_A);
    let non_spring = non_spring_identity(CHAIN_A);

    // Seed a read-only Spring source for Hybrid tests (blocks #101..=#106).
    let spring_ro_src = tmp.path().join("hybrid_spring_ro_src");
    let chain_prefix = make_signed_chain(101, 6, fake_block_id(100, 0x0A), 0x10);
    {
        let mut sp = BlockLog::open_with_config(
            &spring_ro_src,
            BlockLogConfig::spring().with_chain_id(CHAIN_A),
        )
        .unwrap();
        for (bn, bid, _, raw) in &chain_prefix {
            sp.append_raw(*bn, *bid, raw).unwrap();
        }
        sp.sync_all().unwrap();
    }
    let _ = fs::remove_file(spring_ro_src.join(".antelope.lock"));
    let spring_ro_before = snapshot_dir_tree(&spring_ro_src);

    let chain_post_cutoff = make_signed_chain(107, 4, chain_prefix.last().unwrap().1, 0x50);

    // --- Part A: Fresh creation stamping (before first append!), reopen, 6 mismatches, corrupt ---
    for fmt in [
        BlockLogFormat::NativeV1,
        BlockLogFormat::NativeV2,
        BlockLogFormat::Spring,
        BlockLogFormat::Hybrid,
    ] {
        let dir = tmp.path().join(format!("fresh_{fmt:?}"));
        let cfg = match fmt {
            BlockLogFormat::NativeV1 => {
                BlockLogConfig::native_v1().with_expected_identity(id_a.clone())
            }
            BlockLogFormat::NativeV2 => BlockLogConfig::native_v2()
                .with_frame_blocks(4)
                .with_stride(8)
                .with_expected_identity(id_a.clone()),
            BlockLogFormat::Spring => BlockLogConfig::spring().with_expected_identity(id_a.clone()),
            BlockLogFormat::Hybrid => BlockLogConfig::hybrid(&spring_ro_src)
                .with_frame_blocks(4)
                .with_stride(8)
                .with_expected_identity(id_a.clone()),
            BlockLogFormat::Auto => unreachable!(),
        };

        // 1. Fresh open MUST stamp `block_identity.bin` immediately BEFORE first append (Invariant #9)!
        {
            let mut log = BlockLog::open_with_config(&dir, cfg.clone()).unwrap();
            assert_eq!(log.format(), fmt);
            assert!(
                dir.join(BLOCK_IDENTITY_FILENAME).is_file(),
                "{fmt:?} must stamp block_identity.bin at creation before first append"
            );
            assert_eq!(log.persisted_identity(), Some(&id_a));
            assert_no_stray_tmp_files(&dir, ".tmp.block_identity.");

            if fmt == BlockLogFormat::Hybrid {
                // Invariant #6: NEVER write block_identity.bin into RO spring_dir!
                assert!(!spring_ro_src.join(BLOCK_IDENTITY_FILENAME).exists());
                assert_eq!(snapshot_dir_tree(&spring_ro_src), spring_ro_before);
                for (bn, bid, _, raw) in &chain_post_cutoff {
                    log.append_raw(*bn, *bid, raw).unwrap();
                }
            } else {
                for (bn, bid, _, raw) in &chain_prefix {
                    log.append_raw(*bn, *bid, raw).unwrap();
                }
            }
            log.sync_all().unwrap();
        }

        // 2. Matching reopen (writable + read-only) succeeds.
        assert_eq!(
            BlockLog::verify_identity_read_only(&dir, &id_a, None).unwrap(),
            BlockLogIdentityCheckOutcome::Matched
        );
        {
            let ro = BlockLog::open_with_config(
                &dir,
                BlockLogConfig::default()
                    .with_read_only(true)
                    .with_expected_identity(id_a.clone()),
            )
            .unwrap();
            assert_eq!(ro.format(), fmt);
            assert_eq!(ro.persisted_identity(), Some(&id_a));
        }

        // 3. All 6 PersistedIdentity mismatches MUST fail closed and leave sidecar untouched.
        let id_bytes_before = fs::read(dir.join(BLOCK_IDENTITY_FILENAME)).unwrap();
        for (field, wrong) in six_mismatched_variants(&id_a) {
            assert!(
                matches!(
                    BlockLog::verify_identity_read_only(&dir, &wrong, None),
                    Err(BlockLogError::IdentityMismatch(_))
                ),
                "{fmt:?}: verify_identity_read_only must refuse mismatch on '{field}'"
            );
            assert!(
                matches!(
                    BlockLog::open_with_config(
                        &dir,
                        BlockLogConfig::default().with_expected_identity(wrong)
                    ),
                    Err(BlockLogError::IdentityMismatch(_))
                ),
                "{fmt:?}: open_with_config must refuse mismatch on '{field}'"
            );
            assert_eq!(
                fs::read(dir.join(BLOCK_IDENTITY_FILENAME)).unwrap(),
                id_bytes_before
            );
        }

        // 4. Corrupt `block_identity.bin` MUST fail closed for ALL callers (never treated as missing!).
        let mut flipped = id_bytes_before.clone();
        flipped[14] ^= 0xFF;
        fs::write(dir.join(BLOCK_IDENTITY_FILENAME), &flipped).unwrap();

        assert!(BlockLog::read_persisted_identity(&dir).is_err());
        assert!(BlockLog::verify_identity_read_only(&dir, &id_a, None).is_err());
        assert!(
            BlockLog::open_with_config(
                &dir,
                BlockLogConfig::default().with_expected_identity(id_a.clone())
            )
            .is_err()
        );
        assert!(
            BlockLog::open(&dir).is_err(),
            "{fmt:?}: legacy BlockLog::open must ALSO fail closed on corrupt block_identity.bin"
        );
    }

    // --- Part B: Unstamped `beta.2` migration across ALL 4 backends (Spring-only!) ---
    for fmt in [
        BlockLogFormat::NativeV1,
        BlockLogFormat::NativeV2,
        BlockLogFormat::Spring,
        BlockLogFormat::Hybrid,
    ] {
        let dir = tmp.path().join(format!("unstamped_{fmt:?}"));
        {
            let cfg = match fmt {
                BlockLogFormat::NativeV1 => BlockLogConfig::native_v1(),
                BlockLogFormat::NativeV2 => BlockLogConfig::native_v2()
                    .with_frame_blocks(4)
                    .with_stride(8),
                BlockLogFormat::Spring => BlockLogConfig::spring().with_chain_id(CHAIN_A),
                BlockLogFormat::Hybrid => BlockLogConfig::hybrid(&spring_ro_src)
                    .with_chain_id(CHAIN_A)
                    .with_frame_blocks(4)
                    .with_stride(8),
                BlockLogFormat::Auto => unreachable!(),
            };
            let mut log = BlockLog::open_with_config(&dir, cfg).unwrap();
            let blocks = if fmt == BlockLogFormat::Hybrid {
                &chain_post_cutoff
            } else {
                &chain_prefix
            };
            for (bn, bid, _, raw) in blocks {
                log.append_raw(*bn, *bid, raw).unwrap();
            }
            log.sync_all().unwrap();
        }
        assert!(!dir.join(BLOCK_IDENTITY_FILENAME).exists());

        // Non-Spring profile MUST refuse and NEVER stamp!
        assert!(matches!(
            BlockLog::verify_identity_read_only(&dir, &non_spring, None),
            Err(BlockLogError::IdentityMismatch(_))
        ));
        assert!(matches!(
            BlockLog::open_with_config(
                &dir,
                BlockLogConfig::default().with_expected_identity(non_spring.clone())
            ),
            Err(BlockLogError::IdentityMismatch(_))
        ));
        assert!(!dir.join(BLOCK_IDENTITY_FILENAME).exists());

        // Wrong chain_id on Spring/Hybrid MUST refuse and NEVER stamp!
        if matches!(fmt, BlockLogFormat::Spring | BlockLogFormat::Hybrid) {
            let spring_b = PersistedIdentity::spring(CHAIN_B);
            assert!(matches!(
                BlockLog::verify_identity_read_only(&dir, &spring_b, None),
                Err(BlockLogError::IdentityMismatch(_))
            ));
            assert!(!dir.join(BLOCK_IDENTITY_FILENAME).exists());
        }

        // Read-only verify + read-only open under Spring MUST succeed and NEVER stamp!
        assert_eq!(
            BlockLog::verify_identity_read_only(&dir, &id_a, None).unwrap(),
            BlockLogIdentityCheckOutcome::UnstampedSpringMigratable
        );
        {
            let ro = BlockLog::open_with_config(
                &dir,
                BlockLogConfig::default()
                    .with_read_only(true)
                    .with_expected_identity(id_a.clone()),
            )
            .unwrap();
            assert_eq!(ro.format(), fmt);
        }
        assert!(
            !dir.join(BLOCK_IDENTITY_FILENAME).exists(),
            "{fmt:?}: read-only open must NEVER stamp block_identity.bin"
        );

        // Writable Spring open stamps `block_identity.bin` atomically once!
        {
            let rw = BlockLog::open_with_config(
                &dir,
                BlockLogConfig::default().with_expected_identity(id_a.clone()),
            )
            .unwrap();
            assert_eq!(rw.format(), fmt);
            assert_eq!(rw.persisted_identity(), Some(&id_a));
        }
        assert_eq!(
            BlockLog::read_persisted_identity(&dir).unwrap(),
            Some(id_a.clone())
        );
        assert_no_stray_tmp_files(&dir, ".tmp.block_identity.");
    }

    // Confirm Hybrid RO Spring source remained completely untouched throughout!
    assert!(!spring_ro_src.join(BLOCK_IDENTITY_FILENAME).exists());
    assert_eq!(snapshot_dir_tree(&spring_ro_src), spring_ro_before);
}

// =============================================================================
// 6. Foreign-Chain Segment in `retained_dir` Refused (`NativeV2` & `Spring`)
// =============================================================================

#[test]
fn block_log_retained_dir_foreign_segment_refused_for_native_v2_and_spring() {
    let tmp = TempDir::new().unwrap();
    let id_a = PersistedIdentity::spring(CHAIN_A);
    let id_b = PersistedIdentity::spring(CHAIN_B);

    let chain_a = make_signed_chain(1, 10, Checksum256::ZERO, 0x10);
    let chain_b = make_signed_chain(1, 4, Checksum256::ZERO, 0x90);

    // --- Case 1: NativeV2 with separate `retained_dir` ---
    {
        let dir_a = tmp.path().join("v2_chain_a");
        let ret_a = tmp.path().join("v2_retained_a");
        let dir_b = tmp.path().join("v2_chain_b");
        let ret_b = tmp.path().join("v2_retained_b");

        {
            let mut log_a = BlockLog::open_with_config(
                &dir_a,
                BlockLogConfig::native_v2()
                    .with_retained_dir(Some(ret_a.clone()))
                    .with_frame_blocks(4)
                    .with_stride(4)
                    .with_expected_identity(id_a.clone()),
            )
            .unwrap();
            for (bn, bid, _, raw) in &chain_a {
                log_a.append_raw(*bn, *bid, raw).unwrap();
            }
            log_a.sync_all().unwrap();
        }
        // Invariant #6: `block_identity.bin` ONLY in `blocks_dir`, NEVER in `retained_dir`!
        assert!(dir_a.join(BLOCK_IDENTITY_FILENAME).is_file());
        assert!(!ret_a.join(BLOCK_IDENTITY_FILENAME).exists());
        assert!(ret_a.join("blocks-1-4.zblk").is_file());
        assert!(ret_a.join("blocks-5-8.zblk").is_file());

        // Build foreign Chain B segment `blocks-1-4.zblk/.zidx`.
        {
            let mut log_b = BlockLog::open_with_config(
                &dir_b,
                BlockLogConfig::native_v2()
                    .with_retained_dir(Some(ret_b.clone()))
                    .with_frame_blocks(4)
                    .with_stride(4)
                    .with_expected_identity(id_b.clone()),
            )
            .unwrap();
            for (bn, bid, _, raw) in &chain_b {
                log_b.append_raw(*bn, *bid, raw).unwrap();
            }
            log_b.sync_all().unwrap();
        }
        assert!(ret_b.join("blocks-1-4.zblk").is_file());

        // Swap foreign Chain B segment into Chain A's `retained_dir`.
        fs::copy(ret_b.join("blocks-1-4.zblk"), ret_a.join("blocks-1-4.zblk")).unwrap();
        fs::copy(ret_b.join("blocks-1-4.zidx"), ret_a.join("blocks-1-4.zidx")).unwrap();

        // Read-only verify, writable open, AND co-located preflight MUST ALL refuse!
        let err_ro = BlockLog::verify_identity_read_only(&dir_a, &id_a, Some(&ret_a))
            .expect_err("foreign NativeV2 retained segment must fail verify_identity_read_only");
        assert!(
            matches!(err_ro, BlockLogError::IdentityMismatch(_)),
            "expected IdentityMismatch, got {err_ro:?}"
        );
        let msg = err_ro.to_string();
        assert!(
            msg.contains(&chain_b[3].1.to_string()) && msg.contains(&chain_a[3].1.to_string()),
            "error must name both block IDs at broken boundary #4 -> #5: {msg}"
        );

        let err_open = BlockLog::open_with_config(
            &dir_a,
            BlockLogConfig::native_v2()
                .with_retained_dir(Some(ret_a.clone()))
                .with_frame_blocks(4)
                .with_stride(4)
                .with_expected_identity(id_a.clone()),
        )
        .expect_err("foreign NativeV2 retained segment must fail BlockLog::open_with_config");
        assert!(matches!(err_open, BlockLogError::IdentityMismatch(_)));
    }

    // --- Case 2: Spring with separate `retained_dir` (both wrong chain_id AND same-chain fork) ---
    {
        let dir_a = tmp.path().join("spring_chain_a");
        let ret_a = tmp.path().join("spring_retained_a");
        let dir_b = tmp.path().join("spring_chain_b");
        let ret_b = tmp.path().join("spring_retained_b");
        let dir_fork = tmp.path().join("spring_chain_a_fork");
        let ret_fork = tmp.path().join("spring_retained_a_fork");

        let chain_a_2 = make_signed_chain(2, 8, fake_block_id(1, 0x01), 0x10);
        let chain_b_2 = make_signed_chain(2, 4, fake_block_id(1, 0x01), 0x90);

        {
            let mut log_a = BlockLog::open_with_config(
                &dir_a,
                BlockLogConfig::spring()
                    .with_retained_dir(Some(ret_a.clone()))
                    .with_stride(5)
                    .with_expected_identity(id_a.clone()),
            )
            .unwrap();
            for (bn, bid, _, raw) in &chain_a_2 {
                log_a.append_raw(*bn, *bid, raw).unwrap();
            }
            log_a.sync_all().unwrap();
        }
        assert!(dir_a.join(BLOCK_IDENTITY_FILENAME).is_file());
        assert!(!ret_a.join(BLOCK_IDENTITY_FILENAME).exists());
        assert!(ret_a.join("blocks-2-5.log").is_file());

        // 2a. Foreign Chain B Spring segment in `retained_dir`.
        {
            let mut log_b = BlockLog::open_with_config(
                &dir_b,
                BlockLogConfig::spring()
                    .with_retained_dir(Some(ret_b.clone()))
                    .with_stride(5)
                    .with_expected_identity(id_b),
            )
            .unwrap();
            for (bn, bid, _, raw) in &chain_b_2 {
                log_b.append_raw(*bn, *bid, raw).unwrap();
            }
            log_b.sync_all().unwrap();
        }
        fs::copy(ret_b.join("blocks-2-5.log"), ret_a.join("blocks-2-5.log")).unwrap();
        fs::copy(
            ret_b.join("blocks-2-5.index"),
            ret_a.join("blocks-2-5.index"),
        )
        .unwrap();
        assert!(
            BlockLog::verify_identity_read_only(&dir_a, &id_a, Some(&ret_a)).is_err(),
            "foreign-chain Spring retained segment must fail verify_identity_read_only"
        );
        assert!(
            BlockLog::open_with_config(
                &dir_a,
                BlockLogConfig::spring()
                    .with_retained_dir(Some(ret_a.clone()))
                    .with_stride(5)
                    .with_expected_identity(id_a.clone()),
            )
            .is_err(),
            "foreign-chain Spring retained segment must fail open"
        );

        // 2b. Same `chain_id` (CHAIN_A) but unlinked fork blocks in `retained_dir` -> caught by
        //     cross-segment hash-chain continuity!
        {
            let mut log_fork = BlockLog::open_with_config(
                &dir_fork,
                BlockLogConfig::spring()
                    .with_retained_dir(Some(ret_fork.clone()))
                    .with_stride(5)
                    .with_expected_identity(id_a.clone()),
            )
            .unwrap();
            for (bn, bid, _, raw) in &chain_b_2 {
                log_fork.append_raw(*bn, *bid, raw).unwrap();
            }
            log_fork.sync_all().unwrap();
        }
        fs::copy(
            ret_fork.join("blocks-2-5.log"),
            ret_a.join("blocks-2-5.log"),
        )
        .unwrap();
        fs::copy(
            ret_fork.join("blocks-2-5.index"),
            ret_a.join("blocks-2-5.index"),
        )
        .unwrap();
        let err = BlockLog::verify_identity_read_only(&dir_a, &id_a, Some(&ret_a))
            .expect_err("unlinked same-chain Spring retained segment must fail continuity check");
        assert!(matches!(err, BlockLogError::IdentityMismatch(_)));
    }
}

// =============================================================================
// 7. `repack_blocks` & `repair_block_log` Identity Invariants
// =============================================================================

#[test]
fn repack_blocks_and_repair_block_log_identity_invariants() {
    let tmp = TempDir::new().unwrap();
    let id_a = PersistedIdentity::spring(CHAIN_A);
    let id_b = PersistedIdentity::spring(CHAIN_B);
    let blocks = make_signed_chain(2, 12, fake_block_id(1, 0x01), 0x30);

    // 1. `repack_blocks`: stamped NativeV1 -> NativeV2 preserves `block_identity.bin` cleanly.
    let src_v1 = tmp.path().join("repack_src_v1");
    {
        let mut log = BlockLog::open_with_config(
            &src_v1,
            BlockLogConfig::native_v1().with_expected_identity(id_a.clone()),
        )
        .unwrap();
        for (bn, bid, _, raw) in &blocks {
            log.append_raw(*bn, *bid, raw).unwrap();
        }
        log.sync_all().unwrap();
    }

    let dst_v2 = tmp.path().join("repack_dst_v2");
    let mut opts = make_repack_blocks_opts(&src_v1, &dst_v2, RepackFormat::NativeV2);
    opts.verify = RepackVerifyMode::Full;
    let report = repack_blocks(&opts).expect("repack stamped NativeV1 -> NativeV2");
    assert_eq!(report.verified_blocks, 12);
    assert_eq!(
        BlockLog::read_persisted_identity(&dst_v2).unwrap(),
        Some(id_a.clone()),
        "repack_blocks must preserve source block_identity.bin in dst"
    );
    assert_no_stray_tmp_files(&dst_v2, ".tmp.block_identity.");

    // 2. `repack_blocks` refuses conflicting `--chain-id` BEFORE creating `dst_dir`.
    let dst_conflict = tmp.path().join("repack_dst_conflict");
    let mut bad_cid_opts = make_repack_blocks_opts(&src_v1, &dst_conflict, RepackFormat::Spring);
    bad_cid_opts.chain_id = Some(CHAIN_B);
    assert!(repack_blocks(&bad_cid_opts).is_err());
    assert!(!dst_conflict.exists());

    // 3. `repack_blocks` fails closed on corrupt source `block_identity.bin` before creating `dst_dir`.
    let src_corrupt = tmp.path().join("repack_src_corrupt");
    {
        let mut log = BlockLog::open_with_config(
            &src_corrupt,
            BlockLogConfig::native_v1().with_expected_identity(id_a.clone()),
        )
        .unwrap();
        for (bn, bid, _, raw) in &blocks[..4] {
            log.append_raw(*bn, *bid, raw).unwrap();
        }
    }
    fs::write(src_corrupt.join(BLOCK_IDENTITY_FILENAME), b"corrupt-id").unwrap();
    let dst_corrupt = tmp.path().join("repack_dst_corrupt");
    let corrupt_opts = make_repack_blocks_opts(&src_corrupt, &dst_corrupt, RepackFormat::NativeV2);
    assert!(repack_blocks(&corrupt_opts).is_err());
    assert!(!dst_corrupt.exists());

    // 4. `repack_blocks` on unstamped source NEVER stamps `--src` or fabricates identity in `--dst`.
    let src_unstamped = tmp.path().join("repack_src_unstamped");
    {
        let mut log = BlockLog::open(&src_unstamped).unwrap();
        for (bn, bid, _, raw) in &blocks[..4] {
            log.append_raw(*bn, *bid, raw).unwrap();
        }
    }
    let dst_unstamped = tmp.path().join("repack_dst_unstamped");
    let unstamped_opts =
        make_repack_blocks_opts(&src_unstamped, &dst_unstamped, RepackFormat::NativeV2);
    repack_blocks(&unstamped_opts).unwrap();
    assert!(!src_unstamped.join(BLOCK_IDENTITY_FILENAME).exists());
    assert!(!dst_unstamped.join(BLOCK_IDENTITY_FILENAME).exists());

    // 5. `repair_block_log` (Invariant #10 & #11):
    //    (a) Refuses mismatched `expected_identity` BEFORE creating backup or truncating!
    let repair_dir = tmp.path().join("repair_stamped");
    {
        let mut log = BlockLog::open_with_config(
            &repair_dir,
            BlockLogConfig::native_v1().with_expected_identity(id_a.clone()),
        )
        .unwrap();
        for (bn, bid, _, raw) in &blocks[..6] {
            log.append_raw(*bn, *bid, raw).unwrap();
        }
    }
    // Corrupt mid-file tail so repair actually has bytes to truncate.
    let log_path = repair_dir.join("blocks.log");
    {
        let mut raw = fs::read(&log_path).unwrap();
        raw.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03]);
        fs::write(&log_path, &raw).unwrap();
    }
    let damaged_bytes = fs::read(&log_path).unwrap();

    let mismatch_backup = tmp.path().join("repair_mismatch_backup");
    let mut mismatch_opts = BlockLogRepairOptions::new(&repair_dir).with_expected_identity(id_b);
    mismatch_opts.backup_dir = Some(mismatch_backup.clone());
    assert!(matches!(
        repair_block_log(&mismatch_opts),
        Err(BlockLogError::IdentityMismatch(_))
    ));
    assert!(
        !mismatch_backup.exists(),
        "mismatched repair_block_log must fail BEFORE creating backup_dir"
    );
    assert_eq!(
        fs::read(&log_path).unwrap(),
        damaged_bytes,
        "mismatched repair_block_log must NEVER truncate blocks.log"
    );

    //    (b) Corrupt `block_identity.bin` fails closed BEFORE creating backup or truncating!
    let good_id_bytes = fs::read(repair_dir.join(BLOCK_IDENTITY_FILENAME)).unwrap();
    fs::write(repair_dir.join(BLOCK_IDENTITY_FILENAME), b"broken").unwrap();
    let corrupt_backup = tmp.path().join("repair_corrupt_backup");
    let mut corrupt_repair_opts = BlockLogRepairOptions::new(&repair_dir);
    corrupt_repair_opts.backup_dir = Some(corrupt_backup.clone());
    assert!(repair_block_log(&corrupt_repair_opts).is_err());
    assert!(!corrupt_backup.exists());
    assert_eq!(fs::read(&log_path).unwrap(), damaged_bytes);

    //    (c) Restore valid `block_identity.bin`: matching repair succeeds, backs up and preserves it!
    fs::write(repair_dir.join(BLOCK_IDENTITY_FILENAME), &good_id_bytes).unwrap();
    let ok_backup = tmp.path().join("repair_ok_backup");
    let mut ok_opts = BlockLogRepairOptions::new(&repair_dir).with_expected_identity(id_a.clone());
    ok_opts.backup_dir = Some(ok_backup.clone());
    let rep = repair_block_log(&ok_opts).expect("matching repair_block_log must succeed");
    assert_eq!(rep.block_count, 6);
    assert!(ok_backup.join(BLOCK_IDENTITY_FILENAME).is_file());
    assert_eq!(
        BlockLog::read_persisted_identity(&repair_dir).unwrap(),
        Some(id_a)
    );

    //    (d) Unstamped repair stays unstamped (never stamps!).
    let unstamped_repair_dir = tmp.path().join("repair_unstamped");
    {
        let mut log = BlockLog::open(&unstamped_repair_dir).unwrap();
        for (bn, bid, _, raw) in &blocks[..3] {
            log.append_raw(*bn, *bid, raw).unwrap();
        }
    }
    let u_backup = tmp.path().join("repair_unstamped_backup");
    let mut u_opts = BlockLogRepairOptions::new(&unstamped_repair_dir);
    u_opts.backup_dir = Some(u_backup);
    repair_block_log(&u_opts).unwrap();
    assert!(!unstamped_repair_dir.join(BLOCK_IDENTITY_FILENAME).exists());
}

// =============================================================================
// 8. `replay` Read-Only Guard Refuses Wrong/Corrupt Stamped BlockLog & Never Stamps
// =============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replay_refuses_stamped_block_log_mismatch_and_never_stamps() {
    let tmp = TempDir::new().unwrap();
    let (chain_a, snap_a) = build_savanna_genesis_snapshot(tmp.path(), 15);
    let (chain_b, _snap_b) = build_savanna_genesis_snapshot(tmp.path(), 16);

    let stamped_b_dir = tmp.path().join("stamped_chain_b_blocks");
    {
        let _log = BlockLog::open_with_config(
            &stamped_b_dir,
            BlockLogConfig::native_v1().with_expected_identity(PersistedIdentity::spring(chain_b)),
        )
        .unwrap();
    }
    let blocks_file = stamped_b_dir.join("offline_blocks.json");
    fs::write(&blocks_file, "[]").unwrap();

    // Passing a file inside a Chain-B-stamped BlockLog directory to Chain-A `replay` MUST refuse!
    let mut cfg = ReplayConfig {
        spec: load_spring_spec(chain_a),
        chain_id: chain_a,
        allow_chain_id_override: false,
        snapshot: snap_a.to_string_lossy().into_owned(),
        snapshot_sha256: None,
        allow_insecure_http: false,
        backend: ReplayBackendKind::Mem,
        redb_path: None,
        mdbx_path: None,
        temp_dir: Some(tmp.path().join("replay_tmp")),
        snapshot_sort_memory_mb: None,
        engine: ExecutionTier::Wasmi,
        source: Some(ReplaySource::BlocksFile(blocks_file.clone())),
        max_blocks: Some(0),
        end_block: None,
        export_snapshot: None,
        compare_snapshot: None,
        strict_code_meta: false,
        verify_ship_deltas: None,
        deltas_out: None,
        tx_access_log: None,
        json_report: None,
        timeout: Duration::from_secs(5),
        max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
        sync_batch_size: 100,
        max_rpc_response_bytes: None,
        contracts_console: false,
        disk_guard: DiskGuardConfig::disabled(),
    };
    let err = run_replay(cfg.clone())
        .await
        .expect_err("replay must refuse blocks source inside a wrong-chain stamped BlockLog dir");
    assert!(
        format!("{err:#}").contains("conflicting persisted identity"),
        "unexpected replay error: {err:#}"
    );

    // Passing the stamped directory itself directly also fails closed.
    cfg.source = Some(ReplaySource::BlocksFile(stamped_b_dir.clone()));
    assert!(run_replay(cfg.clone()).await.is_err());

    // Passing a blocks file in an unstamped directory succeeds and NEVER writes `block_identity.bin`.
    let unstamped_dir = tmp.path().join("unstamped_replay_blocks");
    fs::create_dir_all(&unstamped_dir).unwrap();
    let ok_blocks_file = unstamped_dir.join("empty.json");
    fs::write(&ok_blocks_file, "[]").unwrap();
    cfg.source = Some(ReplaySource::BlocksFile(ok_blocks_file));
    run_replay(cfg).await.expect("unstamped replay succeeds");
    assert!(!unstamped_dir.join(BLOCK_IDENTITY_FILENAME).exists());
}

// =============================================================================
// 9. Co-Located Read-Only Preflight + State/BlockLog/v1-ForkDb Linkage + --reset Guard
// =============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn colocated_preflight_enforces_blocklog_forkdb_linkage_and_reset_guard() {
    let tmp = TempDir::new().unwrap();
    let (chain_a, snap_a) = build_savanna_genesis_snapshot(tmp.path(), 21);
    let (chain_b, _snap_b) = build_savanna_genesis_snapshot(tmp.path(), 22);
    let id_a = PersistedIdentity::spring(chain_a);
    let id_b = PersistedIdentity::spring(chain_b);

    // Inspect the snapshot's finalized checkpoint `(state_bn, state_id)` so we can craft exact
    // linked and unlinked BlockLog / v1 fork_db.dat cases!
    let (state_bn, state_id) = {
        let mut mem = ChainState::new_in_memory(ReversibleLimits::default());
        mem.load_from_v8_snapshot(SnapshotInput::Path(&snap_a))
            .unwrap();
        let ckpt = mem.get_finalized_checkpoint().unwrap().expect("ckpt");
        (ckpt.block_num, Checksum256::from_bytes(ckpt.block_id))
    };

    // --- Case 1: Wrong-chain `block_identity.bin` refuses BEFORE stamping State DB or SHiP ---
    {
        let data_dir = tmp.path().join("preflight_bad_block_id");
        let blocks_dir = data_dir.join("blocks");
        let ship_dir = data_dir.join("ship");
        fs::create_dir_all(&data_dir).unwrap();
        {
            let mut st = ChainState::open_redb(
                data_dir.join("state.redb"),
                DurabilityMode::Durable,
                ReversibleLimits::default(),
            )
            .unwrap();
            st.load_from_v8_snapshot(SnapshotInput::Path(&snap_a))
                .unwrap();
        }
        {
            let _log = BlockLog::open_with_config(
                &blocks_dir,
                BlockLogConfig::native_v2().with_expected_identity(id_b.clone()),
            )
            .unwrap();
        }
        let cfg = make_runtime_cfg(
            chain_a,
            data_dir.clone(),
            ReplayBackendKind::Redb,
            None,
            Some(ship_dir.clone()),
            false,
        );
        assert!(
            NodeRuntime::start_with_storage_options(cfg, test_storage_cfg())
                .await
                .is_err()
        );
        let ro = ChainState::open_redb_read_only(
            data_dir.join("state.redb"),
            ReversibleLimits::default(),
        )
        .unwrap();
        assert_eq!(ro.persisted_identity().unwrap(), None);
        assert!(!ship_dir.join(SHIP_IDENTITY_FILENAME).exists());
        assert!(!data_dir.join("fork_db.dat").exists());
    }

    // --- Case 2: Wrong-chain v2 `fork_db.dat` refuses BEFORE stamping ANY store & NEVER quarantines ---
    {
        let data_dir = tmp.path().join("preflight_bad_fdb");
        fs::create_dir_all(&data_dir).unwrap();
        {
            let mut st = ChainState::open_redb(
                data_dir.join("state.redb"),
                DurabilityMode::Durable,
                ReversibleLimits::default(),
            )
            .unwrap();
            st.load_from_v8_snapshot(SnapshotInput::Path(&snap_a))
                .unwrap();
        }
        let fdb_path = data_dir.join("fork_db.dat");
        {
            let _fdb = ForkDbStore::open_with_identity(&fdb_path, &id_b).unwrap();
        }
        let orig_fdb = fs::read(&fdb_path).unwrap();

        let cfg = make_runtime_cfg(
            chain_a,
            data_dir.clone(),
            ReplayBackendKind::Redb,
            None,
            None,
            false,
        );
        assert!(
            NodeRuntime::start_with_storage_options(cfg, test_storage_cfg())
                .await
                .is_err()
        );
        assert!(!data_dir.join("fork_db.dat.corrupt").exists());
        assert_eq!(fs::read(&fdb_path).unwrap(), orig_fdb);
        assert!(
            !data_dir
                .join("blocks")
                .join(BLOCK_IDENTITY_FILENAME)
                .exists()
        );
        let ro = ChainState::open_redb_read_only(
            data_dir.join("state.redb"),
            ReversibleLimits::default(),
        )
        .unwrap();
        assert_eq!(ro.persisted_identity().unwrap(), None);

        // Invariant #10: `--reset-from-snapshot` MUST ALSO refuse and NEVER delete wrong-chain fork_db.dat!
        let reset_cfg = make_runtime_cfg(
            chain_a,
            data_dir.clone(),
            ReplayBackendKind::Redb,
            Some(snap_a.to_string_lossy().into_owned()),
            None,
            true,
        );
        assert!(
            NodeRuntime::start_with_storage_options(reset_cfg, test_storage_cfg())
                .await
                .is_err(),
            "--reset-from-snapshot must refuse wrong-chain fork_db.dat"
        );
        assert!(
            fdb_path.is_file(),
            "wrong-chain fork_db.dat must NOT be deleted"
        );
        assert_eq!(fs::read(&fdb_path).unwrap(), orig_fdb);
    }

    // --- Case 3: Bidirectional BlockLog <-> ShipDiskStore overlap (unstamped BlockLog vs stamped SHiP) ---
    {
        let data_dir = tmp.path().join("preflight_bidir_overlap");
        let blocks_dir = data_dir.join("blocks");
        let ship_dir = data_dir.join("ship");
        fs::create_dir_all(&data_dir).unwrap();

        let (bid_a, raw_a) =
            make_signed_block(state_bn + 10, fake_block_id(state_bn + 9, 0xA1), 0xA1);
        let bid_other = fake_block_id(state_bn + 10, 0xB2);
        assert_ne!(bid_a, bid_other);

        // Stamped Chain A SHiP holding block `state_bn + 10 = bid_a`, co-located with UNSTAMPED
        // NativeV2 BlockLog holding `state_bn + 10 = bid_other`!
        {
            let ship_opts = ShipDiskStoreOptions {
                format: ShipStorageFormat::NativeV2,
                sync_on_append: false,
                streams: ShipStreamMask::ALL,
                ..ShipDiskStoreOptions::default()
            }
            .with_expected_identity(id_a.clone());
            let mut ship = ShipDiskStore::open_with_options(&ship_dir, ship_opts).unwrap();
            ship.append(&ShipBlockRecord {
                block_num: state_bn + 10,
                block_id: bid_a,
                prev_block_id: None,
                raw_block: Some(raw_a),
                traces: Some(vec![0x00]),
                deltas: Some(vec![0x00]),
                finality_data: Some(vec![0x01]),
            })
            .unwrap();
            ship.sync_all().unwrap();
        }
        {
            let (_, raw_other) =
                make_signed_block(state_bn + 10, fake_block_id(state_bn + 9, 0xB2), 0xB2);
            let mut blog =
                BlockLog::open_with_config(&blocks_dir, BlockLogConfig::native_v2()).unwrap();
            blog.append_raw(state_bn + 10, bid_other, &raw_other)
                .unwrap();
            blog.sync_all().unwrap();
        }

        let err = verify_colocated_stores_read_only(&ColocatedStoreCheck {
            expected: &id_a,
            state_backend: ReplayBackendKind::Mem,
            state_path: None,
            blocks_dir: Some(&blocks_dir),
            blocks_retained_dir: None,
            blocks_spring_dir: None,
            blocks_spring_retained_dir: None,
            fork_db_path: None,
            ship_dir: Some(&ship_dir),
            ship_retained_dir: None,
            ship_spring_dir: None,
            reset_from_snapshot: false,
            skip_ship_initial_state_manifest: false,
        })
        .expect_err("unstamped BlockLog conflicting with stamped SHiP must fail preflight");
        assert!(
            format!("{err:#}").contains("conflicts with co-located SHiP store"),
            "{err:#}"
        );
        assert!(!blocks_dir.join(BLOCK_IDENTITY_FILENAME).exists());
    }

    // --- Case 4: Invariant #7 — Unstamped native BlockLog vs State DB finalized block mismatch ---
    {
        let data_dir = tmp.path().join("preflight_unstamped_log_vs_state");
        let blocks_dir = data_dir.join("blocks");
        let state_path = data_dir.join("state.redb");
        fs::create_dir_all(&data_dir).unwrap();
        {
            let mut st = ChainState::open_redb(
                &state_path,
                DurabilityMode::Durable,
                ReversibleLimits::default(),
            )
            .unwrap();
            st.load_from_v8_snapshot(SnapshotInput::Path(&snap_a))
                .unwrap();
        }
        // Unstamped NativeV2 BlockLog starting at `state_bn + 1` with WRONG `header.previous`!
        let foreign_prev = fake_block_id(state_bn, 0xEE);
        assert_ne!(foreign_prev, state_id);
        let (bad_next_id, bad_next_raw) = make_signed_block(state_bn + 1, foreign_prev, 0xEE);
        {
            let mut blog =
                BlockLog::open_with_config(&blocks_dir, BlockLogConfig::native_v2()).unwrap();
            blog.append_raw(state_bn + 1, bad_next_id, &bad_next_raw)
                .unwrap();
            blog.sync_all().unwrap();
        }

        let err = verify_colocated_stores_read_only(&ColocatedStoreCheck {
            expected: &id_a,
            state_backend: ReplayBackendKind::Redb,
            state_path: Some(&state_path),
            blocks_dir: Some(&blocks_dir),
            blocks_retained_dir: None,
            blocks_spring_dir: None,
            blocks_spring_retained_dir: None,
            fork_db_path: None,
            ship_dir: None,
            ship_retained_dir: None,
            ship_spring_dir: None,
            reset_from_snapshot: false,
            skip_ship_initial_state_manifest: false,
        })
        .expect_err("unstamped native BlockLog with wrong parent must fail closed against state");
        let msg = format!("{err:#}");
        assert!(
            msg.contains(&foreign_prev.to_string()) && msg.contains(&state_id.to_string()),
            "error must name both block IDs: {msg}"
        );
        assert!(!blocks_dir.join(BLOCK_IDENTITY_FILENAME).exists());

        // Also test direct overlap at `state_bn` with mismatched `block_id`!
        let direct_blocks_dir = data_dir.join("blocks_direct_mismatch");
        let (bad_same_id, bad_same_raw) =
            make_signed_block(state_bn, fake_block_id(state_bn - 1, 0xCC), 0xCC);
        assert_ne!(bad_same_id, state_id);
        {
            let mut blog =
                BlockLog::open_with_config(&direct_blocks_dir, BlockLogConfig::native_v2())
                    .unwrap();
            blog.append_raw(state_bn, bad_same_id, &bad_same_raw)
                .unwrap();
            blog.sync_all().unwrap();
        }
        let err_direct = verify_colocated_stores_read_only(&ColocatedStoreCheck {
            expected: &id_a,
            state_backend: ReplayBackendKind::Redb,
            state_path: Some(&state_path),
            blocks_dir: Some(&direct_blocks_dir),
            blocks_retained_dir: None,
            blocks_spring_dir: None,
            blocks_spring_retained_dir: None,
            fork_db_path: None,
            ship_dir: None,
            ship_retained_dir: None,
            ship_spring_dir: None,
            reset_from_snapshot: false,
            skip_ship_initial_state_manifest: false,
        })
        .expect_err("unstamped native BlockLog with wrong block_id at state_bn must fail closed");
        let msg_direct = format!("{err_direct:#}");
        assert!(
            msg_direct.contains(&bad_same_id.to_string())
                && msg_direct.contains(&state_id.to_string()),
            "direct overlap error must name both block IDs: {msg_direct}"
        );
        assert!(!direct_blocks_dir.join(BLOCK_IDENTITY_FILENAME).exists());
    }

    // --- Case 5: Invariant #4 — Unstamped v1 `fork_db.dat` root-vs-state mismatch names BOTH IDs ---
    {
        let data_dir = tmp.path().join("preflight_v1_fdb_unlinked");
        let state_path = data_dir.join("state.redb");
        let fdb_path = data_dir.join("fork_db.dat");
        fs::create_dir_all(&data_dir).unwrap();
        {
            let mut st = ChainState::open_redb(
                &state_path,
                DurabilityMode::Durable,
                ReversibleLimits::default(),
            )
            .unwrap();
            st.load_from_v8_snapshot(SnapshotInput::Path(&snap_a))
                .unwrap();
        }
        let foreign_parent = fake_block_id(state_bn, 0xDD);
        assert_ne!(foreign_parent, state_id);
        let (foreign_root_id, foreign_root_raw) =
            make_signed_block(state_bn + 1, foreign_parent, 0xDD);
        {
            let mut v1 = ForkDbStore::open(&fdb_path).unwrap();
            v1.insert(ForkDbEntry {
                block_num: state_bn + 1,
                block_id: foreign_root_id,
                previous_id: foreign_parent,
                raw_signed_block: foreign_root_raw,
            })
            .unwrap();
            v1.persist().unwrap();
        }
        let v1_bytes = fs::read(&fdb_path).unwrap();

        let err = verify_colocated_stores_read_only(&ColocatedStoreCheck {
            expected: &id_a,
            state_backend: ReplayBackendKind::Redb,
            state_path: Some(&state_path),
            blocks_dir: None,
            blocks_retained_dir: None,
            blocks_spring_dir: None,
            blocks_spring_retained_dir: None,
            fork_db_path: Some(&fdb_path),
            ship_dir: None,
            ship_retained_dir: None,
            ship_spring_dir: None,
            reset_from_snapshot: false,
            skip_ship_initial_state_manifest: false,
        })
        .expect_err("unlinked v1 fork_db.dat must fail preflight BEFORE stamping");
        let msg = format!("{err:#}");
        assert!(
            msg.contains(&state_id.to_string())
                && msg.contains(&foreign_parent.to_string())
                && msg.contains(&foreign_root_id.to_string()),
            "v1 fork_db mismatch error must contain BOTH state and fork_db block IDs: {msg}"
        );
        // Must remain untouched v1 and state must remain unstamped!
        assert_eq!(fs::read(&fdb_path).unwrap(), v1_bytes);
        let ro = ChainState::open_redb_read_only(&state_path, ReversibleLimits::default()).unwrap();
        assert_eq!(ro.persisted_identity().unwrap(), None);

        // Case 5b: v1 fork_db.dat spanning `state_bn` with wrong block_id at `state_bn`.
        let span_path = data_dir.join("fork_db_span_mismatch.dat");
        let (bad_span_id, bad_span_raw) =
            make_signed_block(state_bn, fake_block_id(state_bn - 1, 0x77), 0x77);
        {
            let mut v1 = ForkDbStore::open(&span_path).unwrap();
            v1.insert(ForkDbEntry {
                block_num: state_bn,
                block_id: bad_span_id,
                previous_id: fake_block_id(state_bn - 1, 0x77),
                raw_signed_block: bad_span_raw,
            })
            .unwrap();
            v1.persist().unwrap();
        }
        let err_span = verify_colocated_stores_read_only(&ColocatedStoreCheck {
            expected: &id_a,
            state_backend: ReplayBackendKind::Redb,
            state_path: Some(&state_path),
            blocks_dir: None,
            blocks_retained_dir: None,
            blocks_spring_dir: None,
            blocks_spring_retained_dir: None,
            fork_db_path: Some(&span_path),
            ship_dir: None,
            ship_retained_dir: None,
            ship_spring_dir: None,
            reset_from_snapshot: false,
            skip_ship_initial_state_manifest: false,
        })
        .expect_err("spanning v1 fork_db.dat with mismatched state_bn block_id must fail");
        let msg_span = format!("{err_span:#}");
        assert!(
            msg_span.contains(&state_id.to_string()) && msg_span.contains(&bad_span_id.to_string()),
            "spanning v1 error must name both block IDs: {msg_span}"
        );

        // Case 5c: v1 fork_db.dat starting far above `state_bn + 1` with no bridging BlockLog.
        let gap_path = data_dir.join("fork_db_unbridged.dat");
        let gap_prev = fake_block_id(state_bn + 49, 0x66);
        let (gap_id, gap_raw) = make_signed_block(state_bn + 50, gap_prev, 0x66);
        {
            let mut v1 = ForkDbStore::open(&gap_path).unwrap();
            v1.insert(ForkDbEntry {
                block_num: state_bn + 50,
                block_id: gap_id,
                previous_id: gap_prev,
                raw_signed_block: gap_raw,
            })
            .unwrap();
            v1.persist().unwrap();
        }
        let err_gap = verify_colocated_stores_read_only(&ColocatedStoreCheck {
            expected: &id_a,
            state_backend: ReplayBackendKind::Redb,
            state_path: Some(&state_path),
            blocks_dir: None,
            blocks_retained_dir: None,
            blocks_spring_dir: None,
            blocks_spring_retained_dir: None,
            fork_db_path: Some(&gap_path),
            ship_dir: None,
            ship_retained_dir: None,
            ship_spring_dir: None,
            reset_from_snapshot: false,
            skip_ship_initial_state_manifest: false,
        })
        .expect_err("unbridged high v1 fork_db.dat must fail");
        let msg_gap = format!("{err_gap:#}");
        assert!(
            msg_gap.contains(&state_id.to_string()) && msg_gap.contains(&gap_id.to_string()),
            "unbridged v1 error must name both block IDs: {msg_gap}"
        );

        // Now write a properly linked v1 fork_db.dat (`previous_id == state_id`) -> preflight passes
        // and leaves v1 untouched (read-only)!
        let (linked_id, linked_raw) = make_signed_block(state_bn + 1, state_id, 0xAA);
        {
            fs::remove_file(&fdb_path).unwrap();
            let mut v1 = ForkDbStore::open(&fdb_path).unwrap();
            v1.insert(ForkDbEntry {
                block_num: state_bn + 1,
                block_id: linked_id,
                previous_id: state_id,
                raw_signed_block: linked_raw,
            })
            .unwrap();
            v1.persist().unwrap();
        }
        let linked_v1_bytes = fs::read(&fdb_path).unwrap();
        verify_colocated_stores_read_only(&ColocatedStoreCheck {
            expected: &id_a,
            state_backend: ReplayBackendKind::Redb,
            state_path: Some(&state_path),
            blocks_dir: None,
            blocks_retained_dir: None,
            blocks_spring_dir: None,
            blocks_spring_retained_dir: None,
            fork_db_path: Some(&fdb_path),
            ship_dir: None,
            ship_retained_dir: None,
            ship_spring_dir: None,
            reset_from_snapshot: false,
            skip_ship_initial_state_manifest: false,
        })
        .expect("linked v1 fork_db.dat must pass read-only preflight");
        assert_eq!(
            fs::read(&fdb_path).unwrap(),
            linked_v1_bytes,
            "read-only preflight must NOT upgrade v1 fork_db.dat"
        );
    }
}

// =============================================================================
// 10. Crash Between Stamping `block_identity.bin` and Stamping `fork_db.dat` (Invariant #12)
// =============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn crash_recovery_between_block_identity_stamp_and_fork_db_stamp() {
    let tmp = TempDir::new().unwrap();
    let (chain_a, snap_a) = build_savanna_genesis_snapshot(tmp.path(), 31);
    let id_a = PersistedIdentity::spring(chain_a);

    let (state_bn, state_id) = {
        let mut mem = ChainState::new_in_memory(ReversibleLimits::default());
        mem.load_from_v8_snapshot(SnapshotInput::Path(&snap_a))
            .unwrap();
        let ckpt = mem.get_finalized_checkpoint().unwrap().expect("ckpt");
        (ckpt.block_num, Checksum256::from_bytes(ckpt.block_id))
    };

    // 1. Positive crash window: State DB AND `blocks/block_identity.bin` were ALREADY stamped,
    //    then process crashed BEFORE `fork_db.dat` (empty legacy v1) was upgraded to v2.
    //    Re-starting the node MUST cleanly finish stamping `fork_db.dat` to v2!
    {
        let data_dir = tmp.path().join("crash_between_block_and_fdb");
        let blocks_dir = data_dir.join("blocks");
        let state_path = data_dir.join("state.redb");
        let fdb_path = data_dir.join("fork_db.dat");
        fs::create_dir_all(&data_dir).unwrap();

        {
            let mut st = ChainState::open_redb(
                &state_path,
                DurabilityMode::Durable,
                ReversibleLimits::default(),
            )
            .unwrap();
            st.load_from_v8_snapshot(SnapshotInput::Path(&snap_a))
                .unwrap();
            st.verify_or_stamp_identity(&id_a).unwrap();
        }
        {
            let _log = BlockLog::open_with_config(
                &blocks_dir,
                BlockLogConfig::native_v2().with_expected_identity(id_a.clone()),
            )
            .unwrap();
        }
        // Unstamped v1 `fork_db.dat` left behind by the crash before fork_db upgrade.
        {
            let v1 = ForkDbStore::open(&fdb_path).unwrap();
            v1.persist().unwrap();
        }
        let raw_before = fs::read(&fdb_path).unwrap();
        assert_eq!(
            u32::from_le_bytes(raw_before[8..12].try_into().unwrap()),
            FORK_DB_VERSION_V1
        );

        let cfg = make_runtime_cfg(
            chain_a,
            data_dir.clone(),
            ReplayBackendKind::Redb,
            None,
            None,
            false,
        );
        let runtime = NodeRuntime::start_with_storage_options(cfg, test_storage_cfg())
            .await
            .expect("node must cleanly finish stamping fork_db.dat after crash between stores");
        runtime.wait_stopped().await.unwrap();

        assert_eq!(
            ForkDbStore::read_persisted_identity(&fdb_path).unwrap(),
            Some(id_a.clone()),
            "fork_db.dat must now be upgraded to v2 stamped with id_a"
        );
        assert_eq!(
            BlockLog::read_persisted_identity(&blocks_dir).unwrap(),
            Some(id_a.clone())
        );
    }

    // 2. Negative crash mirror: already-stamped State DB + stamped `block_identity.bin` MUST NOT
    //    blindly stamp an unlinked foreign-chain v1 `fork_db.dat`!
    {
        let data_dir = tmp.path().join("crash_between_foreign_fdb");
        let blocks_dir = data_dir.join("blocks");
        let state_path = data_dir.join("state.redb");
        let fdb_path = data_dir.join("fork_db.dat");
        fs::create_dir_all(&data_dir).unwrap();

        {
            let mut st = ChainState::open_redb(
                &state_path,
                DurabilityMode::Durable,
                ReversibleLimits::default(),
            )
            .unwrap();
            st.load_from_v8_snapshot(SnapshotInput::Path(&snap_a))
                .unwrap();
            st.verify_or_stamp_identity(&id_a).unwrap();
        }
        {
            let _log = BlockLog::open_with_config(
                &blocks_dir,
                BlockLogConfig::native_v2().with_expected_identity(id_a.clone()),
            )
            .unwrap();
        }
        let foreign_prev = fake_block_id(state_bn, 0xCC);
        assert_ne!(foreign_prev, state_id);
        let (foreign_id, foreign_raw) = make_signed_block(state_bn + 1, foreign_prev, 0xCC);
        {
            let mut v1 = ForkDbStore::open(&fdb_path).unwrap();
            v1.insert(ForkDbEntry {
                block_num: state_bn + 1,
                block_id: foreign_id,
                previous_id: foreign_prev,
                raw_signed_block: foreign_raw,
            })
            .unwrap();
            v1.persist().unwrap();
        }
        let orig_v1 = fs::read(&fdb_path).unwrap();

        let cfg = make_runtime_cfg(
            chain_a,
            data_dir.clone(),
            ReplayBackendKind::Redb,
            None,
            None,
            false,
        );
        let err = NodeRuntime::start_with_storage_options(cfg, test_storage_cfg())
            .await
            .err()
            .expect("already-stamped state/blocks must still refuse unlinked v1 fork_db.dat");
        let err_msg = format!("{err:#}");
        assert!(
            err_msg.contains(&state_id.to_string())
                && err_msg.contains(&foreign_prev.to_string())
                && err_msg.contains("reversible blocks above LIB")
                && err_msg.contains("moved aside"),
            "unexpected error: {err_msg}"
        );
        assert!(!data_dir.join("fork_db.dat.corrupt").exists());
        assert_eq!(fs::read(&fdb_path).unwrap(), orig_v1);
    }

    // Sanity check Hybrid manifest constant is accessible as expected.
    assert_eq!(HYBRID_CUTOFF_FILENAME, "hybrid_cutoff.toml");
}

// =============================================================================
// 11. Unstamped Corrupt / Mismatched Header Fails Closed With `Corrupt` (Never Stamps)
// =============================================================================

#[test]
fn unstamped_corrupt_or_mismatched_header_fails_with_corrupt_without_stamping() {
    let tmp = TempDir::new().unwrap();
    let (chain_a, snap_a) = build_savanna_genesis_snapshot(tmp.path(), 33);
    let id_a = PersistedIdentity::spring(chain_a);

    // 1. Segment boundary with undecodable header bytes in an unstamped NativeV2 log MUST fail
    //    closed with `BlockLogError::Corrupt` (NOT `IdentityMismatch`, NOT silently stamped).
    {
        let dir = tmp.path().join("boundary_undecodable");
        let chain = make_signed_chain(2, 6, fake_block_id(1, 0x01), 0x10);
        {
            let mut log =
                BlockLog::open_with_config(&dir, BlockLogConfig::native_v2().with_stride(4))
                    .unwrap();
            for (bn, bid, _prev, raw) in &chain {
                if *bn == 5 {
                    // Boundary block #5 (first block after segment 2..=4) gets truncated non-FC bytes.
                    log.append_raw(*bn, *bid, b"not-a-block-header").unwrap();
                } else {
                    log.append_raw(*bn, *bid, raw).unwrap();
                }
            }
        }
        assert!(!dir.join(BLOCK_IDENTITY_FILENAME).exists());

        let ro_err = BlockLog::verify_identity_read_only(&dir, &id_a, None)
            .expect_err("unstamped undecodable boundary header must fail read-only verify");
        assert!(
            matches!(ro_err, BlockLogError::Corrupt(_)),
            "expected Corrupt (not IdentityMismatch), got: {ro_err:?}"
        );
        assert!(!dir.join(BLOCK_IDENTITY_FILENAME).exists());

        let rw_err = BlockLog::open_with_config(
            &dir,
            BlockLogConfig::native_v2()
                .with_stride(4)
                .with_expected_identity(id_a.clone()),
        )
        .expect_err(
            "unstamped undecodable boundary header must fail writable open before stamping",
        );
        assert!(
            matches!(rw_err, BlockLogError::Corrupt(_)),
            "expected Corrupt (not IdentityMismatch), got: {rw_err:?}"
        );
        assert!(
            !dir.join(BLOCK_IDENTITY_FILENAME).exists(),
            "failed corrupt boundary check must never write block_identity.bin"
        );
    }

    // 2. Segment boundary where `BlockHeader` decodes cleanly but `header.block_id() != indexed_id`
    //    in an unstamped NativeV2 log MUST also fail closed with `BlockLogError::Corrupt`.
    {
        let dir = tmp.path().join("boundary_id_mismatch");
        let chain = make_signed_chain(2, 6, fake_block_id(1, 0x02), 0x20);
        let (_other_id, other_raw) = make_signed_block(5, fake_block_id(4, 0x99), 0x99);
        {
            let mut log =
                BlockLog::open_with_config(&dir, BlockLogConfig::native_v2().with_stride(4))
                    .unwrap();
            for (bn, bid, _prev, raw) in &chain {
                if *bn == 5 {
                    // Index records `bid` (chain's #5), but raw bytes are a different valid SignedBlock.
                    log.append_raw(*bn, *bid, &other_raw).unwrap();
                } else {
                    log.append_raw(*bn, *bid, raw).unwrap();
                }
            }
        }
        let rw_err = BlockLog::open_with_config(
            &dir,
            BlockLogConfig::native_v2()
                .with_stride(4)
                .with_expected_identity(id_a.clone()),
        )
        .expect_err("indexed-id vs decoded-header mismatch must fail before stamping");
        assert!(
            matches!(rw_err, BlockLogError::Corrupt(_)),
            "expected Corrupt, got: {rw_err:?}"
        );
        assert!(!dir.join(BLOCK_IDENTITY_FILENAME).exists());
    }

    // 3. Unstamped log whose block at state-anchor height (`anchor.block_num` or `anchor.block_num + 1`)
    //    has undecodable or indexed-ID-mismatching header bytes MUST fail closed in co-located
    //    preflight (never silently passing or stamping).
    let (state_bn, state_id) = {
        let mut mem = ChainState::new_in_memory(ReversibleLimits::default());
        mem.load_from_v8_snapshot(SnapshotInput::Path(&snap_a))
            .unwrap();
        let ckpt = mem.get_finalized_checkpoint().unwrap().expect("ckpt");
        (ckpt.block_num, Checksum256::from_bytes(ckpt.block_id))
    };
    for (label, use_next_height, corrupt_raw_instead_of_mismatch) in [
        ("anchor_same_undecodable", false, true),
        ("anchor_same_id_mismatch", false, false),
        ("anchor_next_undecodable", true, true),
        ("anchor_next_id_mismatch", true, false),
    ] {
        let dir = tmp.path().join(label);
        let blocks_dir = dir.join("blocks");
        let state_path = dir.join("state.redb");
        fs::create_dir_all(&dir).unwrap();
        {
            let mut st = ChainState::open_redb(
                &state_path,
                DurabilityMode::Durable,
                ReversibleLimits::default(),
            )
            .unwrap();
            st.load_from_v8_snapshot(SnapshotInput::Path(&snap_a))
                .unwrap();
        }
        {
            let mut log =
                BlockLog::open_with_config(&blocks_dir, BlockLogConfig::native_v2()).unwrap();
            let target_bn = if use_next_height {
                state_bn + 1
            } else {
                state_bn
            };
            let indexed_id = if use_next_height {
                make_signed_block(target_bn, state_id, 0x33).0
            } else {
                state_id
            };
            let payload = if corrupt_raw_instead_of_mismatch {
                b"corrupt-non-fc-bytes".to_vec()
            } else {
                make_signed_block(target_bn, fake_block_id(target_bn - 1, 0xFE), 0xFE).1
            };
            log.append_raw(target_bn, indexed_id, &payload).unwrap();
        }
        let err = verify_colocated_stores_read_only(&ColocatedStoreCheck {
            expected: &id_a,
            state_backend: ReplayBackendKind::Redb,
            state_path: Some(&state_path),
            blocks_dir: Some(&blocks_dir),
            blocks_retained_dir: None,
            blocks_spring_dir: None,
            blocks_spring_retained_dir: None,
            fork_db_path: None,
            ship_dir: None,
            ship_retained_dir: None,
            ship_spring_dir: None,
            reset_from_snapshot: false,
            skip_ship_initial_state_manifest: false,
        })
        .expect_err("corrupt/mismatched header at state anchor height must fail closed");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("corrupt"),
            "case {label}: expected Corrupt error, got: {msg}"
        );
        assert!(
            !blocks_dir.join(BLOCK_IDENTITY_FILENAME).exists(),
            "case {label}: read-only preflight must never stamp"
        );
    }
}

// =============================================================================
// 12. Open-Time Latency Check on a 200-Segment NativeV2 Log
// =============================================================================

#[test]
fn native_v2_200_segment_boundary_open_completes_quickly() {
    let tmp = TempDir::new().unwrap();
    let chain_a = Checksum256([0xF1; 32]);
    let id_a = PersistedIdentity::spring(chain_a);
    let dir = tmp.path().join("native_v2_200_segs");

    // 200 sealed segments (`frame_blocks = 2`, `stride = 2` => 402 blocks = 200 rotated `.zblk`
    // segments + 2 blocks in active segment/tip).
    let chain = make_signed_chain(1, 402, fake_block_id(0, 0x01), 0x05);
    {
        let mut log = BlockLog::open_with_config(
            &dir,
            BlockLogConfig::native_v2()
                .with_frame_blocks(2)
                .with_stride(2)
                .with_expected_identity(id_a.clone()),
        )
        .unwrap();
        for (bn, bid, _prev, raw) in &chain {
            log.append_raw_with_sync(*bn, *bid, raw, false).unwrap();
        }
    }
    let sealed_zblk_count = fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| n.starts_with("blocks-") && n.ends_with(".zblk"))
        })
        .count();
    assert!(
        sealed_zblk_count >= 200,
        "expected >= 200 sealed .zblk segments, got {sealed_zblk_count}"
    );

    let t_open1 = std::time::Instant::now();
    let reopened = BlockLog::open_with_config(
        &dir,
        BlockLogConfig::native_v2()
            .with_frame_blocks(2)
            .with_stride(2)
            .with_expected_identity(id_a.clone()),
    )
    .expect("reopen 200-segment NativeV2 log");
    let open1_ms = t_open1.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(reopened.block_count(), 402);
    drop(reopened);

    let t_preflight = std::time::Instant::now();
    verify_colocated_stores_read_only(&ColocatedStoreCheck {
        expected: &id_a,
        state_backend: ReplayBackendKind::Redb,
        state_path: None,
        blocks_dir: Some(&dir),
        blocks_retained_dir: None,
        blocks_spring_dir: None,
        blocks_spring_retained_dir: None,
        fork_db_path: None,
        ship_dir: None,
        ship_retained_dir: None,
        ship_spring_dir: None,
        reset_from_snapshot: false,
        skip_ship_initial_state_manifest: false,
    })
    .expect("preflight 200-segment NativeV2 log");
    let preflight_ms = t_preflight.elapsed().as_secs_f64() * 1000.0;

    let t_open2 = std::time::Instant::now();
    let reopened2 = BlockLog::open_with_config(
        &dir,
        BlockLogConfig::native_v2()
            .with_frame_blocks(2)
            .with_stride(2)
            .with_expected_identity(id_a.clone()),
    )
    .expect("warm reopen 200-segment NativeV2 log");
    let open2_ms = t_open2.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(reopened2.block_count(), 402);

    eprintln!(
        "200-segment NativeV2 (sealed={sealed_zblk_count}): open1={open1_ms:.2}ms, preflight_ro={preflight_ms:.2}ms, open2_warm={open2_ms:.2}ms"
    );
}
