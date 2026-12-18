//! Step 3 PR 1a integration tests for `antelope-node`:
//! 1. `ShipDiskStore` persisted identity (`ship_identity.bin`) across `NativeV1`, `NativeV2`,
//!    `Spring`, and `Hybrid` formats (fresh atomic stamp, reopen, all 6 field mismatches,
//!    corruption fail-closed for both `expected_identity: Some(...)` and legacy `None` callers).
//! 2. Unstamped `beta.2` SHiP migration across all formats + Spring-only migration rule +
//!    `Hybrid` `hybrid_cutoff.toml` `chain_id` enforcement.
//! 3. Read-only verification tools (`verify_identity_read_only`, `read_persisted_identity`,
//!    `inspect_existing_chain_id`, `repack_ship`, `repair_ship_store`) verify without stamping
//!    and fail closed on corrupt `ship_identity.bin`.
//! 4. Co-located cross-store preflight (`NodeRuntime::start_with_storage_options` and
//!    `verify_colocated_stores_read_only`) refuses conflicting `BlockLog` or `ShipDiskStore`
//!    BEFORE stamping an unstamped Redb or MDBX state DB.
//! 5. Independent store migration after a crash between state DB stamp and SHiP stamp:
//!    already-stamped state DB next to unstamped SHiP store independently validates & stamps
//!    valid Spring SHiP, and refuses conflicting/non-Spring SHiP without trusting the state DB.
//! 6. `replay` / `shadow` persistent state DB guard fails closed against wrong-chain Redb/MDBX
//!    databases without modifying them.

use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

use antelope_chain::ExecutionTier;
use antelope_crypto::{PrivateKey, bls_public_key_to_str, format_ecdsa_public_key};
use antelope_finality::BlsSecretKey;
use antelope_node::block_log::{BlockLog, BlockLogConfig, BlockLogFormat};
use antelope_node::block_log_spring::{SpringBlockLog, SpringBlockLogConfig};
use antelope_node::config::NodeStorageConfig;
use antelope_node::disk_guard::DiskGuardConfig;
use antelope_node::genesis::{parse_and_resolve_genesis_str, write_genesis_v8_snapshot_atomic};
use antelope_node::node_runtime::{NodeRuntime, NodeRuntimeConfig};
use antelope_node::p2p::DEFAULT_MAX_FRAME_BYTES;
use antelope_node::repack::{RepackFormat, RepackShipOptions, RepackVerifyMode, repack_ship};
use antelope_node::replay::ReplayBackendKind;
use antelope_node::ship_server::ShipBlockRecord;
use antelope_node::ship_store::{
    HYBRID_CUTOFF_FILENAME as SHIP_HYBRID_CUTOFF_FILENAME,
    HybridCutoffManifest as ShipHybridCutoffManifest, SHIP_IDENTITY_FILENAME, ShipDiskStore,
    ShipDiskStoreOptions, ShipIdentityCheckOutcome, ShipRepairOptions, ShipStorageFormat,
    ShipStreamMask, repair_ship_store,
};
use antelope_node::store_identity::{
    ColocatedStoreCheck, verify_colocated_stores_read_only, verify_existing_state_db_read_only,
    verify_state_identity_read_only,
};
use antelope_primitives::{
    ChainSpec, Checksum256, FcEncode, FcWriter, Name, PROFILE_INTERFACE_VERSION, PersistedIdentity,
    SPRING_MODULE_NAME, SPRING_MODULE_VERSION, SPRING_STORAGE_SCHEMA_VERSION, SignedBlock,
    SignedBlockHeader,
};
use antelope_state::{
    ChainState, DurabilityMode, FinalizedBackend, IdentityVerificationOutcome, MdbxOptions,
    RESERVED_WIRE_KV_LIMITS_META_KEY, ReversibleLimits, SnapshotInput, StorageSlot, StorageWriteOp,
};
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

fn block_id(block_num: u32, salt: u8) -> Checksum256 {
    let mut bytes = [salt; 32];
    bytes[..4].copy_from_slice(&block_num.to_be_bytes());
    Checksum256::from_bytes(bytes)
}

fn sample_ship_record(block_num: u32, salt: u8) -> ShipBlockRecord {
    ShipBlockRecord {
        block_num,
        block_id: block_id(block_num, salt),
        prev_block_id: (block_num > 1).then(|| block_id(block_num - 1, salt)),
        raw_block: Some(vec![0xA0, (block_num & 0xFF) as u8, salt]),
        traces: Some(vec![0x00]),
        deltas: Some(vec![0x00]),
        finality_data: Some(vec![0x01, 0x02, 0x03]),
    }
}

fn sample_signed_block_raw(block_num: u32, prev: Checksum256, salt: u8) -> (Checksum256, Vec<u8>) {
    let block = SignedBlock {
        signed_header: SignedBlockHeader {
            header: antelope_primitives::BlockHeader {
                timestamp: antelope_primitives::BlockSlot(1_000_000 + block_num),
                producer: Name::from_raw(1),
                confirmed: 0,
                previous: prev,
                transaction_mroot: Checksum256([salt; 32]),
                action_mroot: Checksum256([salt.wrapping_add(1); 32]),
                schedule_version: 1,
                new_producers: None,
                header_extensions: Vec::new(),
            },
            producer_signature: antelope_primitives::WireSignature::K1([0x1F; 65]),
        },
        transactions: Vec::new(),
        block_extensions: Vec::new(),
    };
    let bid = block.signed_header.header.block_id().expect("block_id");
    let mut w = FcWriter::new();
    block.fc_encode(&mut w).expect("encode signed block");
    (bid, w.into_bytes())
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

fn assert_no_stray_identity_tmp_files(dir: &Path) {
    let stray: Vec<String> = fs::read_dir(dir)
        .expect("read_dir")
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|name| name.starts_with(".tmp.ship_identity."))
        .collect();
    assert!(
        stray.is_empty(),
        "atomic ship_identity.bin persistence left stray temp file(s): {stray:?}"
    );
}

fn create_spring_ship_dir(dir: &Path, start: u32, count: u32, salt: u8) {
    let opts = ShipDiskStoreOptions {
        format: ShipStorageFormat::Spring,
        streams: ShipStreamMask::SHIP_DEFAULT,
        sync_on_append: false,
        ..ShipDiskStoreOptions::default()
    };
    let mut store = ShipDiskStore::open_with_options(dir, opts).expect("create spring ship");
    for bn in start..(start + count) {
        let mut rec = sample_ship_record(bn, salt);
        rec.raw_block = None;
        store.append(&rec).expect("append spring ship record");
    }
    store.sync_all().expect("sync spring ship");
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

fn test_mdbx_options() -> MdbxOptions {
    MdbxOptions {
        min_size_bytes: 256 * 1024,
        max_size_bytes: 32 * 1024 * 1024,
        growth_step_bytes: 256 * 1024,
        max_readers: 64,
        max_tables: 64,
        ..MdbxOptions::default()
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

fn make_runtime_cfg(
    chain_id: Checksum256,
    data_dir: PathBuf,
    backend: ReplayBackendKind,
    ship_dir: Option<PathBuf>,
) -> NodeRuntimeConfig {
    let spec = load_spring_spec(chain_id);
    NodeRuntimeConfig {
        spec,
        chain_id,
        allow_chain_id_override: false,
        snapshot: None,
        genesis_json: None,
        genesis_finalizer_keys: Vec::new(),
        reset_from_snapshot: false,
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

#[test]
fn ship_store_fresh_stamp_reopen_and_field_mismatch_all_formats() {
    let expected = PersistedIdentity::spring(CHAIN_A);
    let variants = six_mismatched_variants(&expected);
    let tmp = TempDir::new().unwrap();

    // Create a shared read-only Spring source for Hybrid testing.
    let spring_src = tmp.path().join("spring_src");
    create_spring_ship_dir(&spring_src, 1, 4, 0x0A);

    for (label, format) in [
        ("native_v1", ShipStorageFormat::NativeV1),
        ("native_v2", ShipStorageFormat::NativeV2),
        ("spring", ShipStorageFormat::Spring),
        ("hybrid", ShipStorageFormat::Hybrid),
    ] {
        let dir = tmp.path().join(format!("fresh_{label}"));
        let make_opts = |id: PersistedIdentity| {
            let mut opts = ShipDiskStoreOptions::default().with_expected_identity(id);
            opts.chain_id = Some(CHAIN_A);
            opts.format = format;
            opts.sync_on_append = false;
            if format == ShipStorageFormat::Spring {
                opts.streams = ShipStreamMask::SHIP_DEFAULT;
            }
            if format == ShipStorageFormat::Hybrid {
                opts.spring_dir = Some(spring_src.clone());
                opts.hybrid_cutoff_block = Some(4);
            }
            opts
        };

        {
            let mut store = ShipDiskStore::open_with_options(&dir, make_opts(expected.clone()))
                .unwrap_or_else(|e| panic!("{label}: fresh open failed: {e}"));
            assert_eq!(store.persisted_identity(), Some(&expected));
            assert_no_stray_identity_tmp_files(&dir);
            let start_bn = if format == ShipStorageFormat::Hybrid {
                5
            } else {
                1
            };
            let mut rec = sample_ship_record(start_bn, 0x0A);
            if format == ShipStorageFormat::Spring {
                rec.raw_block = None;
            }
            store.append(&rec).unwrap();
            store.sync_all().unwrap();
        }

        let original_bytes = fs::read(dir.join(SHIP_IDENTITY_FILENAME)).unwrap();
        assert_eq!(
            ShipDiskStore::read_persisted_identity(&dir).unwrap(),
            Some(expected.clone())
        );

        // Reopen with matching identity succeeds cleanly.
        {
            let reopened =
                ShipDiskStore::open_with_options(&dir, make_opts(expected.clone())).unwrap();
            assert_eq!(reopened.persisted_identity(), Some(&expected));
        }

        // Altering ANY of the 6 fields is refused and leaves ship_identity.bin untouched.
        for (field, wrong) in &variants {
            let mut opts = make_opts(wrong.clone());
            opts.chain_id = Some(wrong.chain_id);
            let err = ShipDiskStore::open_with_options(&dir, opts)
                .expect_err("mismatched SHiP identity must fail closed");
            assert!(
                err.to_string().contains(field),
                "{label}/{field}: error should name mismatched field: {err}"
            );
            assert_eq!(
                fs::read(dir.join(SHIP_IDENTITY_FILENAME)).unwrap(),
                original_bytes,
                "{label}/{field}: ship_identity.bin must not be modified on refusal"
            );
        }
    }
}

#[test]
fn ship_store_corrupt_identity_fails_closed_for_all_openers_and_tools() {
    let expected = PersistedIdentity::spring(CHAIN_A);
    let valid_bytes = expected.encode().unwrap();

    let mut flipped_crc = valid_bytes.clone();
    let last = flipped_crc.len() - 1;
    flipped_crc[last] ^= 0x01;

    let mut wrong_magic = valid_bytes.clone();
    wrong_magic[0] = b'Z';

    let mut trailing = valid_bytes.clone();
    trailing.push(0x42);

    let truncated = valid_bytes[..valid_bytes.len() - 3].to_vec();

    let tmp = TempDir::new().unwrap();
    for (label, raw) in [
        ("empty", Vec::new()),
        ("truncated", truncated),
        ("wrong_magic", wrong_magic),
        ("flipped_crc", flipped_crc),
        ("trailing_byte", trailing),
    ] {
        let dir = tmp.path().join(format!("corrupt_ship_{label}"));
        {
            let mut opts = ShipDiskStoreOptions::default().with_expected_identity(expected.clone());
            opts.format = ShipStorageFormat::NativeV2;
            opts.sync_on_append = false;
            let mut store = ShipDiskStore::open_with_options(&dir, opts).unwrap();
            store.append(&sample_ship_record(1, 0x01)).unwrap();
            store.sync_all().unwrap();
        }
        fs::write(dir.join(SHIP_IDENTITY_FILENAME), &raw).unwrap();

        assert!(
            ShipDiskStore::read_persisted_identity(&dir).is_err(),
            "{label}: read_persisted_identity must fail closed"
        );
        assert!(
            ShipDiskStore::verify_identity_read_only(&dir, &expected, None).is_err(),
            "{label}: verify_identity_read_only must fail closed"
        );
        assert!(
            ShipDiskStore::open(&dir).is_err(),
            "{label}: legacy ShipDiskStore::open (expected_identity: None) must fail closed"
        );
        let opts = ShipDiskStoreOptions::default().with_expected_identity(expected.clone());
        assert!(
            ShipDiskStore::open_with_options(&dir, opts).is_err(),
            "{label}: open_with_options(Some(expected)) must fail closed"
        );

        let backup_dir = tmp.path().join(format!("repair_backup_{label}"));
        assert!(
            repair_ship_store(&ShipRepairOptions {
                dir: dir.clone(),
                format: ShipStorageFormat::Auto,
                retained_dir: None,
                stride: 1_000_000,
                backup_dir: Some(backup_dir.clone()),
            })
            .is_err(),
            "{label}: repair_ship_store must fail closed on corrupt ship_identity.bin"
        );
        assert!(
            !backup_dir.exists(),
            "{label}: repair_ship_store must fail closed BEFORE creating backup_dir"
        );

        let repack_dst = tmp.path().join(format!("repack_dst_{label}"));
        assert!(
            repack_ship(&RepackShipOptions {
                src_dir: dir.clone(),
                dst_dir: repack_dst,
                src_format: RepackFormat::Auto,
                dst_format: RepackFormat::NativeV2,
                from_block: None,
                to_block: None,
                stride: 0,
                max_retained_files: None,
                archive_dir: None,
                zlib_level: 1,
                include_raw_block: true,
                zstd_level: 3,
                frame_blocks: 64,
                verify: RepackVerifyMode::Off,
                resume: false,
                disk_guard: DiskGuardConfig::disabled(),
            })
            .is_err(),
            "{label}: repack_ship must fail closed on corrupt ship_identity.bin"
        );
    }
}

#[test]
fn ship_store_unstamped_beta2_migration_all_formats_and_spring_only_rule() {
    let expected = PersistedIdentity::spring(CHAIN_A);
    let non_spring = PersistedIdentity {
        profile_id: "wire_sysio_v1".to_owned(),
        module_name: SPRING_MODULE_NAME.to_owned(),
        module_version: SPRING_MODULE_VERSION.to_owned(),
        interface_version: PROFILE_INTERFACE_VERSION,
        storage_schema_version: SPRING_STORAGE_SCHEMA_VERSION,
        chain_id: CHAIN_A,
    };
    let tmp = TempDir::new().unwrap();

    // Create shared unstamped Spring source for Hybrid tests.
    let spring_src = tmp.path().join("spring_src");
    create_spring_ship_dir(&spring_src, 1, 3, 0x05);

    for (label, format) in [
        ("native_v1", ShipStorageFormat::NativeV1),
        ("native_v2", ShipStorageFormat::NativeV2),
        ("spring", ShipStorageFormat::Spring),
        ("hybrid", ShipStorageFormat::Hybrid),
    ] {
        let dir = tmp.path().join(format!("beta2_{label}"));
        // Step 1: Create an unstamped `beta.2` SHiP directory (expected_identity: None).
        {
            let mut opts = ShipDiskStoreOptions {
                format,
                sync_on_append: false,
                ..ShipDiskStoreOptions::default()
            };
            if format == ShipStorageFormat::Spring {
                opts.streams = ShipStreamMask::SHIP_DEFAULT;
            }
            if format == ShipStorageFormat::Hybrid {
                opts.spring_dir = Some(spring_src.clone());
                opts.hybrid_cutoff_block = Some(3);
                opts.chain_id = Some(CHAIN_A);
            }
            let mut store = ShipDiskStore::open_with_options(&dir, opts).unwrap();
            let bn = if format == ShipStorageFormat::Hybrid {
                4
            } else {
                1
            };
            let mut rec = sample_ship_record(bn, 0x05);
            if format == ShipStorageFormat::Spring {
                rec.raw_block = None;
            }
            store.append(&rec).unwrap();
            store.sync_all().unwrap();
        }
        assert!(
            !dir.join(SHIP_IDENTITY_FILENAME).exists(),
            "{label}: setup must be unstamped"
        );

        // Step 2: Non-Spring migration MUST be refused and leave the directory unstamped.
        {
            let mut opts =
                ShipDiskStoreOptions::default().with_expected_identity(non_spring.clone());
            opts.format = ShipStorageFormat::Auto;
            if format == ShipStorageFormat::Spring {
                opts.streams = ShipStreamMask::SHIP_DEFAULT;
            }
            let err = ShipDiskStore::open_with_options(&dir, opts)
                .expect_err("non-Spring migration of unstamped SHiP must be refused");
            assert!(
                err.to_string().contains("non-Spring"),
                "{label}: unexpected err: {err}"
            );
            assert!(
                !dir.join(SHIP_IDENTITY_FILENAME).exists(),
                "{label}: refused non-Spring open must NOT write ship_identity.bin"
            );
        }

        // Step 3: For Hybrid, mismatched chain_id in hybrid_cutoff.toml MUST be refused.
        if format == ShipStorageFormat::Hybrid {
            let wrong_chain_opts = ShipDiskStoreOptions::default()
                .with_expected_identity(PersistedIdentity::spring(CHAIN_B));
            assert!(
                ShipDiskStore::open_with_options(&dir, wrong_chain_opts).is_err(),
                "Hybrid SHiP with Chain A cutoff manifest must refuse Chain B"
            );
            assert!(!dir.join(SHIP_IDENTITY_FILENAME).exists());
        }

        // Step 4: Spring migration succeeds and stamps ship_identity.bin once.
        {
            let mut opts = ShipDiskStoreOptions::default().with_expected_identity(expected.clone());
            opts.format = ShipStorageFormat::Auto;
            if format == ShipStorageFormat::Spring {
                opts.streams = ShipStreamMask::SHIP_DEFAULT;
            }
            let store = ShipDiskStore::open_with_options(&dir, opts).unwrap();
            assert_eq!(store.persisted_identity(), Some(&expected));
            assert!(dir.join(SHIP_IDENTITY_FILENAME).is_file());
            assert_no_stray_identity_tmp_files(&dir);
        }

        // Step 5: Once stamped, wrong chain_id is refused.
        {
            let mut opts = ShipDiskStoreOptions::default()
                .with_expected_identity(PersistedIdentity::spring(CHAIN_B));
            opts.format = ShipStorageFormat::Auto;
            if format == ShipStorageFormat::Spring {
                opts.streams = ShipStreamMask::SHIP_DEFAULT;
            }
            assert!(ShipDiskStore::open_with_options(&dir, opts).is_err());
        }
    }

    // Unstamped Hybrid with empty/zero chain_id in hybrid_cutoff.toml MUST be refused.
    let hybrid_zero = tmp.path().join("hybrid_zero_chain");
    fs::create_dir_all(&hybrid_zero).unwrap();
    let manifest = ShipHybridCutoffManifest {
        version: 1,
        chain_id: String::new(),
        cutoff_block: 3,
        cutoff_block_id: block_id(3, 0x05).to_string(),
        spring_dir: spring_src.clone(),
        spring_retained_dir: None,
    };
    fs::write(
        hybrid_zero.join(SHIP_HYBRID_CUTOFF_FILENAME),
        toml::to_string_pretty(&manifest).unwrap(),
    )
    .unwrap();
    let opts = ShipDiskStoreOptions::default().with_expected_identity(expected);
    assert!(
        ShipDiskStore::open_with_options(&hybrid_zero, opts).is_err(),
        "unstamped Hybrid SHiP with empty chain_id in hybrid_cutoff.toml must be refused"
    );
    assert!(!hybrid_zero.join(SHIP_IDENTITY_FILENAME).exists());
}

#[test]
fn ship_store_read_only_tools_verify_but_never_stamp() {
    let expected = PersistedIdentity::spring(CHAIN_A);
    let tmp = TempDir::new().unwrap();
    let src_dir = tmp.path().join("unstamped_src");
    {
        let opts = ShipDiskStoreOptions {
            format: ShipStorageFormat::NativeV2,
            sync_on_append: false,
            ..ShipDiskStoreOptions::default()
        };
        let mut store = ShipDiskStore::open_with_options(&src_dir, opts).unwrap();
        store.append(&sample_ship_record(1, 0x07)).unwrap();
        store.append(&sample_ship_record(2, 0x07)).unwrap();
        store.sync_all().unwrap();
    }
    assert!(!src_dir.join(SHIP_IDENTITY_FILENAME).exists());

    // Read-only verification methods return UnstampedSpringMigratable without writing ship_identity.bin.
    assert_eq!(
        ShipDiskStore::verify_identity_read_only(&src_dir, &expected, None).unwrap(),
        ShipIdentityCheckOutcome::UnstampedSpringMigratable
    );
    assert_eq!(
        ShipDiskStore::read_persisted_identity(&src_dir).unwrap(),
        None
    );
    assert_eq!(
        ShipDiskStore::inspect_existing_chain_id(&src_dir).unwrap(),
        None
    );
    assert!(!src_dir.join(SHIP_IDENTITY_FILENAME).exists());

    // Offline repack_ship reads source strictly read-only and NEVER stamps source.
    let dst_unstamped = tmp.path().join("repack_unstamped_dst");
    let report = repack_ship(&RepackShipOptions {
        src_dir: src_dir.clone(),
        dst_dir: dst_unstamped.clone(),
        src_format: RepackFormat::Auto,
        dst_format: RepackFormat::NativeV2,
        from_block: None,
        to_block: None,
        stride: 0,
        max_retained_files: None,
        archive_dir: None,
        zlib_level: 1,
        include_raw_block: true,
        zstd_level: 3,
        frame_blocks: 64,
        verify: RepackVerifyMode::Full,
        resume: false,
        disk_guard: DiskGuardConfig::disabled(),
    })
    .unwrap();
    assert_eq!(report.blocks_processed, 2);
    assert!(!src_dir.join(SHIP_IDENTITY_FILENAME).exists());
    assert!(!dst_unstamped.join(SHIP_IDENTITY_FILENAME).exists());

    // Once source IS stamped (via normal RW open), repack_ship preserves ship_identity.bin into dst_dir.
    {
        let opts = ShipDiskStoreOptions::default().with_expected_identity(expected.clone());
        let _ = ShipDiskStore::open_with_options(&src_dir, opts).unwrap();
    }
    let dst_stamped = tmp.path().join("repack_stamped_dst");
    repack_ship(&RepackShipOptions {
        src_dir: src_dir.clone(),
        dst_dir: dst_stamped.clone(),
        src_format: RepackFormat::Auto,
        dst_format: RepackFormat::NativeV2,
        from_block: None,
        to_block: None,
        stride: 0,
        max_retained_files: None,
        archive_dir: None,
        zlib_level: 1,
        include_raw_block: true,
        zstd_level: 3,
        frame_blocks: 64,
        verify: RepackVerifyMode::Full,
        resume: false,
        disk_guard: DiskGuardConfig::disabled(),
    })
    .unwrap();
    assert_eq!(
        ShipDiskStore::read_persisted_identity(&dst_stamped).unwrap(),
        Some(expected)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn colocated_node_startup_refuses_conflicting_block_log_or_ship_before_stamping_anything() {
    let tmp = TempDir::new().unwrap();
    let (chain_a, snap_a) = build_savanna_genesis_snapshot(tmp.path(), 1);
    let (chain_b, _snap_b) = build_savanna_genesis_snapshot(tmp.path(), 2);
    assert_ne!(chain_a, chain_b);

    for backend in [ReplayBackendKind::Redb, ReplayBackendKind::Mdbx] {
        // Case A: Unstamped valid Spring state DB (Chain A) co-located with Spring BlockLog (Chain B).
        {
            let data_dir = tmp.path().join(format!("coloc_blocks_{backend:?}"));
            let blocks_dir = data_dir.join("blocks");
            let ship_dir = data_dir.join("ship");
            fs::create_dir_all(&data_dir).unwrap();

            // Create unstamped Spring state DB for Chain A.
            match backend {
                ReplayBackendKind::Redb => {
                    let mut st = ChainState::open_redb(
                        data_dir.join("state.redb"),
                        DurabilityMode::Durable,
                        ReversibleLimits::default(),
                    )
                    .unwrap();
                    st.load_from_v8_snapshot(SnapshotInput::Path(&snap_a))
                        .unwrap();
                }
                ReplayBackendKind::Mdbx => {
                    let mut st = ChainState::open_mdbx_with_options(
                        data_dir.join("state-mdbx"),
                        DurabilityMode::NoMetaSync,
                        test_mdbx_options(),
                        ReversibleLimits::default(),
                    )
                    .unwrap();
                    st.load_from_v8_snapshot(SnapshotInput::Path(&snap_a))
                        .unwrap();
                }
                ReplayBackendKind::Mem => unreachable!(),
            }

            // Create co-located Spring v3 BlockLog (first_block_num >= 2) carrying Chain B!
            {
                let cfg = SpringBlockLogConfig::new(&blocks_dir).with_chain_id(chain_b);
                let mut log = SpringBlockLog::open_rw(cfg).unwrap();
                let (bid, raw) = sample_signed_block_raw(2, block_id(1, 0xBB), 0xBB);
                log.append_raw(2, bid, &raw).unwrap();
            }

            let cfg = make_runtime_cfg(chain_a, data_dir.clone(), backend, Some(ship_dir.clone()));
            let err = NodeRuntime::start_with_storage_options(cfg, test_storage_cfg())
                .await
                .err()
                .expect("conflicting co-located BlockLog must refuse startup");
            assert!(
                format!("{err:#}").contains("co-located block log"),
                "{backend:?}: unexpected error: {err:#}"
            );

            // CRITICAL INVARIANT: state DB MUST STILL BE UNSTAMPED, and ship_identity.bin NOT created!
            match backend {
                ReplayBackendKind::Redb => {
                    let ro = ChainState::open_redb_read_only(
                        data_dir.join("state.redb"),
                        ReversibleLimits::default(),
                    )
                    .unwrap();
                    assert_eq!(ro.persisted_identity().unwrap(), None);
                }
                ReplayBackendKind::Mdbx => {
                    let ro = ChainState::open_mdbx_read_only(
                        data_dir.join("state-mdbx"),
                        ReversibleLimits::default(),
                    )
                    .unwrap();
                    assert_eq!(ro.persisted_identity().unwrap(), None);
                }
                ReplayBackendKind::Mem => unreachable!(),
            }
            assert!(!ship_dir.join(SHIP_IDENTITY_FILENAME).exists());
        }

        // Case B: Unstamped valid Spring state DB (Chain A) co-located with ShipDiskStore (Chain B).
        {
            let data_dir = tmp.path().join(format!("coloc_ship_{backend:?}"));
            let ship_dir = data_dir.join("ship");
            fs::create_dir_all(&data_dir).unwrap();

            match backend {
                ReplayBackendKind::Redb => {
                    let mut st = ChainState::open_redb(
                        data_dir.join("state.redb"),
                        DurabilityMode::Durable,
                        ReversibleLimits::default(),
                    )
                    .unwrap();
                    st.load_from_v8_snapshot(SnapshotInput::Path(&snap_a))
                        .unwrap();
                }
                ReplayBackendKind::Mdbx => {
                    let mut st = ChainState::open_mdbx_with_options(
                        data_dir.join("state-mdbx"),
                        DurabilityMode::NoMetaSync,
                        test_mdbx_options(),
                        ReversibleLimits::default(),
                    )
                    .unwrap();
                    st.load_from_v8_snapshot(SnapshotInput::Path(&snap_a))
                        .unwrap();
                }
                ReplayBackendKind::Mem => unreachable!(),
            }

            // Create co-located ShipDiskStore stamped for Chain B.
            {
                let mut opts = ShipDiskStoreOptions::default()
                    .with_expected_identity(PersistedIdentity::spring(chain_b));
                opts.format = ShipStorageFormat::NativeV2;
                opts.sync_on_append = false;
                let mut store = ShipDiskStore::open_with_options(&ship_dir, opts).unwrap();
                store.append(&sample_ship_record(1, 0xCC)).unwrap();
                store.sync_all().unwrap();
            }

            let cfg = make_runtime_cfg(chain_a, data_dir.clone(), backend, Some(ship_dir.clone()));
            let err = NodeRuntime::start_with_storage_options(cfg, test_storage_cfg())
                .await
                .err()
                .expect("conflicting co-located SHiP store must refuse startup");
            assert!(
                format!("{err:#}").contains("co-located SHiP store"),
                "{backend:?}: unexpected error: {err:#}"
            );

            // CRITICAL INVARIANT: state DB MUST STILL BE UNSTAMPED, and SHiP still has Chain B!
            match backend {
                ReplayBackendKind::Redb => {
                    let ro = ChainState::open_redb_read_only(
                        data_dir.join("state.redb"),
                        ReversibleLimits::default(),
                    )
                    .unwrap();
                    assert_eq!(ro.persisted_identity().unwrap(), None);
                }
                ReplayBackendKind::Mdbx => {
                    let ro = ChainState::open_mdbx_read_only(
                        data_dir.join("state-mdbx"),
                        ReversibleLimits::default(),
                    )
                    .unwrap();
                    assert_eq!(ro.persisted_identity().unwrap(), None);
                }
                ReplayBackendKind::Mem => unreachable!(),
            }
            assert_eq!(
                ShipDiskStore::read_persisted_identity(&ship_dir).unwrap(),
                Some(PersistedIdentity::spring(chain_b))
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn independent_store_migration_after_crash_between_state_and_ship_stamps() {
    let tmp = TempDir::new().unwrap();
    let (chain_a, snap_a) = build_savanna_genesis_snapshot(tmp.path(), 3);
    let (chain_b, _snap_b) = build_savanna_genesis_snapshot(tmp.path(), 4);
    let expected_a = PersistedIdentity::spring(chain_a);

    // 1. Simulate crash right after State DB was stamped (Chain A), while SHiP store is still
    //    unstamped valid Spring `beta.2` NativeV2: startup MUST succeed AND independently stamp SHiP!
    {
        let data_dir = tmp.path().join("crash_recovery_ok");
        let ship_dir = data_dir.join("ship");
        fs::create_dir_all(&data_dir).unwrap();

        let head_block_id = {
            let mut st = ChainState::open_redb(
                data_dir.join("state.redb"),
                DurabilityMode::Durable,
                ReversibleLimits::default(),
            )
            .unwrap();
            st.load_from_v8_snapshot(SnapshotInput::Path(&snap_a))
                .unwrap();
            assert_eq!(
                st.verify_or_stamp_identity(&expected_a).unwrap(),
                IdentityVerificationOutcome::MigratedUnstampedSpring
            );
            Checksum256::from_bytes(
                st.get_block_state()
                    .unwrap()
                    .expect("block_state")
                    .savanna
                    .expect("savanna block_state")
                    .block_id,
            )
        };
        {
            let opts = ShipDiskStoreOptions {
                format: ShipStorageFormat::NativeV2,
                sync_on_append: false,
                ..ShipDiskStoreOptions::default()
            };
            let mut store = ShipDiskStore::open_with_options(&ship_dir, opts).unwrap();
            let mut rec = sample_ship_record(1, 0x09);
            rec.block_id = head_block_id;
            store.append(&rec).unwrap();
            store.sync_all().unwrap();
        }
        assert!(!ship_dir.join(SHIP_IDENTITY_FILENAME).exists());

        let cfg = make_runtime_cfg(
            chain_a,
            data_dir.clone(),
            ReplayBackendKind::Redb,
            Some(ship_dir.clone()),
        );
        let handle = NodeRuntime::start_with_storage_options(cfg, test_storage_cfg())
            .await
            .expect("stamped state DB + valid unstamped Spring SHiP must start and stamp SHiP");
        handle.shutdown();

        assert_eq!(
            ShipDiskStore::read_persisted_identity(&ship_dir).unwrap(),
            Some(expected_a.clone())
        );
        assert_no_stray_identity_tmp_files(&ship_dir);
    }

    // 2. Simulate stamped State DB (Chain A) next to unstamped Hybrid SHiP store whose
    //    `hybrid_cutoff.toml` belongs to Chain B: startup MUST FAIL CLOSED and NOT stamp SHiP!
    {
        let data_dir = tmp.path().join("crash_recovery_mismatch");
        let ship_dir = data_dir.join("ship");
        let spring_src = tmp.path().join("crash_recovery_spring_src");
        fs::create_dir_all(&data_dir).unwrap();
        create_spring_ship_dir(&spring_src, 1, 2, 0x0D);

        {
            let mut st = ChainState::open_redb(
                data_dir.join("state.redb"),
                DurabilityMode::Durable,
                ReversibleLimits::default(),
            )
            .unwrap();
            st.load_from_v8_snapshot(SnapshotInput::Path(&snap_a))
                .unwrap();
            st.verify_or_stamp_identity(&expected_a).unwrap();
        }
        {
            let opts = ShipDiskStoreOptions {
                format: ShipStorageFormat::Hybrid,
                spring_dir: Some(spring_src),
                hybrid_cutoff_block: Some(2),
                chain_id: Some(chain_b),
                sync_on_append: false,
                ..ShipDiskStoreOptions::default()
            };
            let _store = ShipDiskStore::open_with_options(&ship_dir, opts).unwrap();
        }
        assert!(!ship_dir.join(SHIP_IDENTITY_FILENAME).exists());

        let cfg = make_runtime_cfg(
            chain_a,
            data_dir.clone(),
            ReplayBackendKind::Redb,
            Some(ship_dir.clone()),
        );
        assert!(
            NodeRuntime::start_with_storage_options(cfg, test_storage_cfg())
                .await
                .is_err(),
            "stamped state DB must NOT override SHiP's own mismatch check"
        );
        assert!(!ship_dir.join(SHIP_IDENTITY_FILENAME).exists());
    }

    // 3. Stamped State DB (non-Spring profile) next to unstamped SHiP store MUST still refuse
    //    unstamped SHiP migration under `verify_colocated_stores_read_only` (independent checks!).
    {
        let non_spring = PersistedIdentity {
            profile_id: "wire_sysio_v1".to_owned(),
            module_name: "wire_sysio".to_owned(),
            module_version: "1".to_owned(),
            interface_version: PROFILE_INTERFACE_VERSION,
            storage_schema_version: 1,
            chain_id: chain_a,
        };
        let data_dir = tmp.path().join("crash_recovery_non_spring");
        let state_path = data_dir.join("state.redb");
        let ship_dir = data_dir.join("ship");
        fs::create_dir_all(&data_dir).unwrap();

        // Empty fresh state DB stamped directly with non_spring (simulating a stamped non-Spring DB).
        {
            let st = ChainState::open_redb(
                &state_path,
                DurabilityMode::Durable,
                ReversibleLimits::default(),
            )
            .unwrap();
            assert_eq!(
                st.verify_or_stamp_identity(&non_spring).unwrap(),
                IdentityVerificationOutcome::StampedNew
            );
        }
        // Unstamped non-empty SHiP store co-located next to it.
        {
            let opts = ShipDiskStoreOptions {
                format: ShipStorageFormat::NativeV2,
                sync_on_append: false,
                ..ShipDiskStoreOptions::default()
            };
            let mut store = ShipDiskStore::open_with_options(&ship_dir, opts).unwrap();
            store.append(&sample_ship_record(1, 0x0E)).unwrap();
            store.sync_all().unwrap();
        }
        let err = verify_colocated_stores_read_only(&ColocatedStoreCheck {
            expected: &non_spring,
            state_backend: ReplayBackendKind::Redb,
            state_path: Some(&state_path),
            blocks_dir: None,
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
        .expect_err("non-Spring co-located check must refuse unstamped non-empty SHiP even when state DB is already stamped");
        assert!(
            format!("{err:#}").contains("non-Spring"),
            "unexpected err: {err:#}"
        );
        assert!(!ship_dir.join(SHIP_IDENTITY_FILENAME).exists());
    }
}

#[test]
fn replay_and_shadow_preflight_refuses_wrong_chain_state_db_without_clobbering() {
    let tmp = TempDir::new().unwrap();
    let (chain_a, snap_a) = build_savanna_genesis_snapshot(tmp.path(), 5);
    let (chain_b, _snap_b) = build_savanna_genesis_snapshot(tmp.path(), 6);
    let id_a = PersistedIdentity::spring(chain_a);
    let id_b = PersistedIdentity::spring(chain_b);

    // 1. Stamped Redb DB for Chain A fails read-only preflight for Chain B without modifying DB.
    let redb_path = tmp.path().join("replay_guard.redb");
    {
        let mut st = ChainState::open_redb(
            &redb_path,
            DurabilityMode::Durable,
            ReversibleLimits::default(),
        )
        .unwrap();
        st.load_from_v8_snapshot(SnapshotInput::Path(&snap_a))
            .unwrap();
        st.verify_or_stamp_identity(&id_a).unwrap();
    }
    assert!(
        verify_existing_state_db_read_only(ReplayBackendKind::Redb, &redb_path, &id_b, false)
            .is_err()
    );
    assert!(
        verify_existing_state_db_read_only(ReplayBackendKind::Redb, &redb_path, &id_b, true)
            .is_err(),
        "even reset_from_snapshot=true must refuse a complete wrong-chain DB"
    );
    let ro_redb = ChainState::open_redb_read_only(&redb_path, ReversibleLimits::default()).unwrap();
    assert_eq!(ro_redb.persisted_identity().unwrap(), Some(id_a.clone()));

    // 2. Unstamped MDBX DB for Chain A fails read-only preflight for Chain B and stays unstamped.
    let mdbx_dir = tmp.path().join("shadow_guard_mdbx");
    {
        let mut st = ChainState::open_mdbx_with_options(
            &mdbx_dir,
            DurabilityMode::NoMetaSync,
            test_mdbx_options(),
            ReversibleLimits::default(),
        )
        .unwrap();
        st.load_from_v8_snapshot(SnapshotInput::Path(&snap_a))
            .unwrap();
    }
    assert!(
        verify_existing_state_db_read_only(ReplayBackendKind::Mdbx, &mdbx_dir, &id_b, false)
            .is_err()
    );
    assert!(
        verify_existing_state_db_read_only(ReplayBackendKind::Mdbx, &mdbx_dir, &id_a, false)
            .is_ok()
    );
    let ro_mdbx = ChainState::open_mdbx_read_only(&mdbx_dir, ReversibleLimits::default()).unwrap();
    assert_eq!(
        ro_mdbx.persisted_identity().unwrap(),
        None,
        "read-only preflight must never stamp an unstamped MDBX DB"
    );
}

#[test]
fn incomplete_snapshot_recovery_still_refuses_non_spring_and_wire_meta_key() {
    let tmp = TempDir::new().unwrap();
    let (chain_a, snap_a) = build_savanna_genesis_snapshot(tmp.path(), 7);
    let non_spring = PersistedIdentity {
        profile_id: "wire_sysio_v1".to_owned(),
        module_name: SPRING_MODULE_NAME.to_owned(),
        module_version: SPRING_MODULE_VERSION.to_owned(),
        interface_version: PROFILE_INTERFACE_VERSION,
        storage_schema_version: SPRING_STORAGE_SCHEMA_VERSION,
        chain_id: chain_a,
    };

    // 1. Unstamped non-empty DB with `allow_incomplete_snapshot_recovery = true` MUST still
    //    refuse a non-Spring identity (cannot bypass Spring-only migration via --reset-from-snapshot).
    let mut mem = ChainState::new_in_memory(ReversibleLimits::default());
    mem.load_from_v8_snapshot(SnapshotInput::Path(&snap_a))
        .unwrap();
    let err = verify_state_identity_read_only(&mem, &non_spring, true, "test-mem").expect_err(
        "incomplete snapshot recovery must refuse non-Spring on unstamped non-empty DB",
    );
    assert!(
        format!("{err:#}").contains("non-Spring"),
        "unexpected error: {err:#}"
    );
    assert_eq!(mem.persisted_identity().unwrap(), None);

    // 2. Unstamped DB carrying `wire_kv_limits:v1` MUST also be refused even under
    //    `allow_incomplete_snapshot_recovery = true` for Spring.
    mem.backend()
        .apply_batch(
            &[StorageWriteOp::Put {
                slot: StorageSlot::SnapshotMeta,
                key: RESERVED_WIRE_KV_LIMITS_META_KEY.to_vec(),
                value: vec![0u8; 12],
            }],
            None,
        )
        .unwrap();
    let err = verify_state_identity_read_only(
        &mem,
        &PersistedIdentity::spring(chain_a),
        true,
        "test-mem",
    )
    .expect_err("incomplete snapshot recovery must refuse pre-#116 wire_kv_limits:v1 marker");
    assert!(
        format!("{err:#}").contains("wire_kv_limits:v1"),
        "unexpected error: {err:#}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn colocated_native_block_log_and_unstamped_ship_overlap_mismatch_fails_closed_before_stamping()
 {
    let tmp = TempDir::new().unwrap();
    let (chain_a, snap_a) = build_savanna_genesis_snapshot(tmp.path(), 8);

    // Case 1: NativeV2 BlockLog (no chain_id recorded) with block #10 = id_a co-located with
    // unstamped NativeV2 ShipDiskStore (no manifest chain_id) with block #10 = id_b != id_a
    // MUST fail closed BEFORE stamping either the state DB or ship_identity.bin!
    {
        let data_dir = tmp.path().join("native_overlap_mismatch");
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
        let (bid_a, raw_a) = sample_signed_block_raw(10, block_id(9, 0xA1), 0xA1);
        {
            let blk_opts = BlockLogConfig {
                format: BlockLogFormat::NativeV2,
                ..BlockLogConfig::default()
            };
            let mut blog = BlockLog::open_with_config(&blocks_dir, blk_opts).unwrap();
            blog.append_raw(10, bid_a, &raw_a).unwrap();
            blog.sync_all().unwrap();
        }
        {
            let ship_opts = ShipDiskStoreOptions {
                format: ShipStorageFormat::NativeV2,
                sync_on_append: false,
                ..ShipDiskStoreOptions::default()
            };
            let mut ship = ShipDiskStore::open_with_options(&ship_dir, ship_opts).unwrap();
            let mut rec = sample_ship_record(10, 0xB2); // Different block_id than bid_a!
            assert_ne!(rec.block_id, bid_a);
            rec.prev_block_id = None;
            ship.append(&rec).unwrap();
            ship.sync_all().unwrap();
        }

        let cfg = make_runtime_cfg(
            chain_a,
            data_dir.clone(),
            ReplayBackendKind::Redb,
            Some(ship_dir.clone()),
        );
        let err = NodeRuntime::start_with_storage_options(cfg, test_storage_cfg())
            .await
            .err()
            .expect("overlapping NativeV2 BlockLog vs unstamped SHiP block_id mismatch must fail closed");
        assert!(
            format!("{err:#}").contains("conflicts with unstamped SHiP store"),
            "unexpected error: {err:#}"
        );

        // Neither store was stamped!
        let ro_state = ChainState::open_redb_read_only(
            data_dir.join("state.redb"),
            ReversibleLimits::default(),
        )
        .unwrap();
        assert_eq!(ro_state.persisted_identity().unwrap(), None);
        assert!(!ship_dir.join(SHIP_IDENTITY_FILENAME).exists());
    }

    // Case 2: Matching overlapping block #10 (`bid_a == bid_a`) passes read-only preflight cleanly!
    {
        let data_dir = tmp.path().join("native_overlap_match");
        let blocks_dir = data_dir.join("blocks");
        let ship_dir = data_dir.join("ship");
        fs::create_dir_all(&data_dir).unwrap();

        let state_path = data_dir.join("state.redb");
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
        let (bid_a, raw_a) = sample_signed_block_raw(10, block_id(9, 0xA1), 0xA1);
        {
            let blk_opts = BlockLogConfig {
                format: BlockLogFormat::NativeV2,
                ..BlockLogConfig::default()
            };
            let mut blog = BlockLog::open_with_config(&blocks_dir, blk_opts).unwrap();
            blog.append_raw(10, bid_a, &raw_a).unwrap();
            blog.sync_all().unwrap();
        }
        {
            let ship_opts = ShipDiskStoreOptions {
                format: ShipStorageFormat::NativeV2,
                sync_on_append: false,
                ..ShipDiskStoreOptions::default()
            };
            let mut ship = ShipDiskStore::open_with_options(&ship_dir, ship_opts).unwrap();
            let mut rec = sample_ship_record(10, 0xA1);
            rec.block_id = bid_a;
            rec.prev_block_id = None;
            ship.append(&rec).unwrap();
            ship.sync_all().unwrap();
        }

        verify_colocated_stores_read_only(&ColocatedStoreCheck {
            expected: &PersistedIdentity::spring(chain_a),
            state_backend: ReplayBackendKind::Redb,
            state_path: Some(&state_path),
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
        .expect("matching NativeV2 BlockLog and unstamped SHiP overlap must pass preflight");

        // Strictly read-only preflight must NOT stamp either store!
        let ro_state =
            ChainState::open_redb_read_only(&state_path, ReversibleLimits::default()).unwrap();
        assert_eq!(ro_state.persisted_identity().unwrap(), None);
        assert!(!ship_dir.join(SHIP_IDENTITY_FILENAME).exists());
    }
}
