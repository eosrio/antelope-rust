//! Comprehensive Step 3 PR 2 integration tests verifying all 17 profile registry constraints,
//! `antelope_node::run(cli, modules)`, strict fail-closed refusal before touching disk/network,
//! read-only validation hooks, PR 1a/1b cross-store persisted identity isolation between `spring`
//! and `test_v0`, and startup logging visibility.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use antelope_chain::{
    CustomFeaturePolicy, ExecutionTier, FeatureRegistryError, ProtocolFeatureRegistryBuilder,
    SavannaChainController,
};
use antelope_node::block_log::{
    BLOCK_IDENTITY_FILENAME, BlockLog, BlockLogConfig, BlockLogError, ForkDbEntry, ForkDbStore,
};
use antelope_node::config::{NodeConfigFile, NodeStorageConfig};
use antelope_node::node_runtime::{NodeRuntime, NodeRuntimeConfig};
use antelope_node::p2p::DEFAULT_MAX_FRAME_BYTES;
use antelope_node::replay::ReplayBackendKind;
use antelope_node::ship_server::ShipBlockRecord;
use antelope_node::ship_store::{
    SHIP_IDENTITY_FILENAME, ShipDiskStore, ShipDiskStoreOptions, ShipStorageFormat, ShipStreamMask,
};
use antelope_node::store_identity::{
    ColocatedStoreCheck, verify_colocated_stores_read_only, verify_existing_state_db_read_only,
};
use antelope_node::{
    Cli, NodeProfileConfigView, ProfileModule, ProfileModuleDescriptor, ProfileRegistry,
    ProfileRegistryError, ProfileStorageSchema, ProfileValidationError, SPRING_MODULE_DESCRIPTOR,
    reject_unclaimed_extension_keys, run,
};
use antelope_primitives::{
    BlockHeader, BlockSlot, ChainSpec, Checksum256, FcDecode, FcEncode, FcReader, FcWriter,
    MAX_PROFILE_ID_LEN, Name, PROFILE_INTERFACE_VERSION, PersistedIdentity, ProfileIdError,
    ProtocolProfile, SignedBlock, SignedBlockHeader, SpecError, WireSignature,
};
use antelope_profile_test_v0::{
    TEST_V0_DESCRIPTOR, TEST_V0_MODULE, TEST_V0_MODULE_NAME, TEST_V0_MODULE_VERSION,
    TEST_V0_PROFILE_ID, TEST_V0_STORAGE_SCHEMA_VERSION,
};
use antelope_state::{ChainState, DurabilityMode, ReversibleLimits, SnapshotInput};
use clap::Parser;
use sha2::{Digest, Sha256};

const CHAIN_A: Checksum256 = Checksum256([0x11; 32]);

// Exact pre-PR-2 wire bytes & SHA-256 captured directly from unmodified base `06494482`.
const PRE_PR2_FIXED_0X11_HEX: &str = "414e544944454e5401000600737072696e670600737072696e67010031010000000100000011111111111111111111111111111111111111111111111111111111111111115b8c4e52";
const PRE_PR2_FIXED_0X11_SHA256: &str =
    "c26dee6b794f141a7a3a06533a2b39e99305ecb9048a767d952620f9bc6d2398";
const PRE_PR2_VAULTA_HEX: &str = "414e544944454e5401000600737072696e670600737072696e670100310100000001000000aca376f206b8fc25a6ed44dbdc66547c36c6c33e3a119ffbeaef943642f0e906d386ea50";
const PRE_PR2_VAULTA_SHA256: &str =
    "9a136e88097f3ff400cfbe9771cd38f433ccafb10745a3b610aa23a76f6d6a5b";
const PRE_PR2_TELOS_HEX: &str = "414e544944454e5401000600737072696e670600737072696e6701003101000000010000004667b205c6838ef70ff7988f6e8257e8be0e1284a2f59699054a018f743b1d1179a36de3";
const PRE_PR2_TELOS_SHA256: &str =
    "2b85bff9dc266c9cb8c9de059da46c4ca05511158e4ed8c1e42ac22e31eab0e4";

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

fn specs_dir() -> PathBuf {
    workspace_root().join("specs")
}

fn write_spec_toml(dir: &Path, filename: &str, profile: &str, extra_extensions: &str) -> PathBuf {
    let base = fs::read_to_string(specs_dir().join("vaulta.toml")).expect("read vaulta.toml");
    let mut header = format!("[extensions]\nprofile = \"{profile}\"");
    if !extra_extensions.is_empty() {
        header.push('\n');
        header.push_str(extra_extensions);
    }
    let patched = base.replacen("[extensions]", &header, 1);
    let path = dir.join(filename);
    fs::write(&path, patched).expect("write spec");
    path
}

fn alcor_block_one() -> Vec<u8> {
    const BLOCKS: &[u8] = include_bytes!(
        "../../../core/antelope-chain/tests/fixtures/alcor_legacy_blocks_1_to_33.fc"
    );
    let block = SignedBlock::fc_decode(&mut FcReader::new(BLOCKS)).expect("decode alcor block #1");
    let mut writer = FcWriter::new();
    block.fc_encode(&mut writer).expect("encode block #1");
    writer.into_bytes()
}

/// Captures a recursive directory snapshot `(relative_path -> exact_bytes)` so tests can prove
/// ZERO files/dirs were created, removed, or modified during a refused command.
fn snapshot_dir_tree(root: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
    let mut out = BTreeMap::new();
    fn visit(base: &Path, cur: &Path, out: &mut BTreeMap<PathBuf, Option<Vec<u8>>>) {
        for entry in fs::read_dir(cur).expect("read_dir") {
            let entry = entry.expect("dir entry");
            let path = entry.path();
            let rel = path.strip_prefix(base).expect("strip prefix").to_path_buf();
            if path.is_dir() {
                out.insert(rel, None);
                visit(base, &path, out);
            } else {
                out.insert(rel, Some(fs::read(&path).expect("read file")));
            }
        }
    }
    if root.exists() {
        visit(root, root, &mut out);
    }
    out
}

fn sample_signed_block(block_num: u32, prev: Checksum256, salt: u8) -> (Checksum256, Vec<u8>) {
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
    let mut w = FcWriter::new();
    block.fc_encode(&mut w).expect("encode signed block");
    (bid, w.into_bytes())
}

fn sample_ship_record(block_num: u32, salt: u8) -> ShipBlockRecord {
    let mut bid_bytes = [salt; 32];
    bid_bytes[..4].copy_from_slice(&block_num.to_be_bytes());
    let mut prev_bytes = [salt; 32];
    prev_bytes[..4].copy_from_slice(&block_num.saturating_sub(1).to_be_bytes());
    ShipBlockRecord {
        block_num,
        block_id: Checksum256::from_bytes(bid_bytes),
        prev_block_id: (block_num > 1).then(|| Checksum256::from_bytes(prev_bytes)),
        raw_block: Some(vec![0xA0, (block_num & 0xFF) as u8, salt]),
        traces: Some(vec![0x00]),
        deltas: Some(vec![0x00]),
        finality_data: Some(vec![0x01, 0x02, 0x03]),
    }
}

struct DummyModule(ProfileModuleDescriptor);

impl ProfileModule for DummyModule {
    fn descriptor(&self) -> ProfileModuleDescriptor {
        self.0
    }

    fn storage_schema(&self) -> ProfileStorageSchema {
        ProfileStorageSchema::SPRING
    }

    fn snapshot_schema(&self) -> antelope_node::ProfileSnapshotSchema {
        antelope_node::ProfileSnapshotSchema::SPRING
    }

    fn validate_spec(&self, spec: &ChainSpec) -> Result<(), ProfileValidationError> {
        reject_unclaimed_extension_keys(self.0.profile_id, spec, &[])
    }

    fn register_protocol_features(
        &self,
        _registry: &mut ProtocolFeatureRegistryBuilder,
    ) -> Result<(), FeatureRegistryError> {
        Ok(())
    }

    fn custom_feature_policy(&self) -> CustomFeaturePolicy {
        CustomFeaturePolicy::InheritDeclared
    }

    fn ship_tables(&self) -> antelope_node::ProfileShipTables {
        antelope_node::ProfileShipTables::NONE
    }

    fn native_action_overrides(&self) -> antelope_node::ProfileNativeActionOverrides {
        antelope_node::ProfileNativeActionOverrides::NONE
    }

    fn action_hooks(&self) -> antelope_node::ProfileActionHooks {
        antelope_node::ProfileActionHooks::NONE
    }
}

#[test]
fn constraints_1_3_4_immutable_registry_and_strict_registration_validation() {
    // Stock built-in Spring-only registry has only index 0 = spring.
    let stock = ProfileRegistry::new(&[]).expect("stock registry");
    assert_eq!(stock.descriptors(), vec![SPRING_MODULE_DESCRIPTOR]);
    assert_eq!(stock.available_modules_summary(), "spring (spring v1)");

    // Registry with dev-only `test_v0` registers spring at index 0 and test_v0 at index 1.
    let with_test = ProfileRegistry::new(&[&TEST_V0_MODULE]).expect("registry with test_v0");
    assert_eq!(
        with_test.descriptors(),
        vec![SPRING_MODULE_DESCRIPTOR, TEST_V0_DESCRIPTOR]
    );
    assert_eq!(
        with_test.available_modules_summary(),
        "spring (spring v1), test_v0 (antelope-profile-test-v0 v0.1.0)"
    );

    // Constraint #3: claiming reserved `"spring"` is a startup error.
    let spring_claim = DummyModule(ProfileModuleDescriptor {
        profile_id: "spring",
        module_name: "conflict-spring",
        module_version: "0.1.0",
        interface_version: PROFILE_INTERFACE_VERSION,
        storage_schema_version: 1,
    });
    assert!(matches!(
        ProfileRegistry::new(&[&spring_claim]),
        Err(ProfileRegistryError::ReservedProfileId { ref profile_id, .. }) if profile_id == "spring"
    ));

    // Constraint #3: duplicate registration of `"test_v0"` is a startup error.
    assert!(matches!(
        ProfileRegistry::new(&[&TEST_V0_MODULE, &TEST_V0_MODULE]),
        Err(ProfileRegistryError::DuplicateProfileId { ref profile_id, .. }) if profile_id == TEST_V0_PROFILE_ID
    ));

    // Constraint #3: incompatible interface_version or storage_schema_version == 0 fails closed.
    let wrong_iface = DummyModule(ProfileModuleDescriptor {
        profile_id: "sample_v0",
        module_name: "sample",
        module_version: "0.1.0",
        interface_version: PROFILE_INTERFACE_VERSION + 1,
        storage_schema_version: 1,
    });
    assert!(matches!(
        ProfileRegistry::new(&[&wrong_iface]),
        Err(ProfileRegistryError::IncompatibleInterfaceVersion { .. })
    ));

    let zero_schema = DummyModule(ProfileModuleDescriptor {
        profile_id: "sample_v0",
        module_name: "sample",
        module_version: "0.1.0",
        interface_version: PROFILE_INTERFACE_VERSION,
        storage_schema_version: 0,
    });
    assert!(matches!(
        ProfileRegistry::new(&[&zero_schema]),
        Err(ProfileRegistryError::InvalidStorageSchemaVersion { found: 0, .. })
    ));

    let empty_name = DummyModule(ProfileModuleDescriptor {
        profile_id: "sample_v0",
        module_name: "",
        module_version: "0.1.0",
        interface_version: PROFILE_INTERFACE_VERSION,
        storage_schema_version: 1,
    });
    assert!(matches!(
        ProfileRegistry::new(&[&empty_name]),
        Err(ProfileRegistryError::InvalidDescriptor { .. })
    ));

    // Constraint #4: strict exact-byte grammar `^[a-z][a-z0-9_]*$`, 1..=64 bytes, on registration.
    let over_max: &'static str = Box::leak("a".repeat(MAX_PROFILE_ID_LEN + 1).into_boxed_str());
    for bad_id in [
        "", " Spring", "spring ", "SPRING", "1abc", "a-b", "_x", over_max,
    ] {
        let bad_mod = DummyModule(ProfileModuleDescriptor {
            profile_id: bad_id,
            module_name: "bad",
            module_version: "0.1.0",
            interface_version: PROFILE_INTERFACE_VERSION,
            storage_schema_version: 1,
        });
        assert!(
            matches!(
                ProfileRegistry::new(&[&bad_mod]),
                Err(ProfileRegistryError::InvalidProfileId { .. })
            ),
            "expected InvalidProfileId on registration for {bad_id:?}"
        );
        assert!(
            ProtocolProfile::parse(bad_id).is_err(),
            "expected ProfileIdError on parse for {bad_id:?}"
        );
    }
    assert_eq!(
        ProtocolProfile::parse(&"a".repeat(MAX_PROFILE_ID_LEN + 1)),
        Err(ProfileIdError::TooLong {
            len: MAX_PROFILE_ID_LEN + 1
        })
    );
}

#[test]
fn constraint_2_profile_selected_only_by_chain_spec_not_cli_or_config() {
    // CLI MUST NOT accept any `--profile` flag.
    assert!(Cli::try_parse_from(["antelope-node", "--profile", "test_v0"]).is_err());
    assert!(
        Cli::try_parse_from([
            "antelope-node",
            "run",
            "--spec",
            "specs/vaulta.toml",
            "--profile",
            "test_v0",
        ])
        .is_err()
    );

    // Node TOML config MUST NOT accept `[chain].profile` or `[node].profile`.
    assert!(
        NodeConfigFile::from_toml_str(
            "[chain]\nspec = \"specs/vaulta.toml\"\nprofile = \"test_v0\"\n"
        )
        .is_err()
    );
    assert!(NodeConfigFile::from_toml_str("[node]\nprofile = \"test_v0\"\n").is_err());
}

#[test]
fn constraints_5_7_8_9_10_resolved_handles_pre_pr2_identity_bytes_and_clear_refusal() {
    let stock = ProfileRegistry::new(&[]).expect("stock registry");
    let with_test = ProfileRegistry::new(&[&TEST_V0_MODULE]).expect("test_v0 registry");

    // Constraint #8: every shipped specs/*.toml resolves cleanly to built-in Spring in BOTH lanes.
    let mut count = 0usize;
    for entry in fs::read_dir(specs_dir()).expect("read specs dir") {
        let path = entry.expect("entry").path();
        if path.extension().and_then(|e| e.to_str()) != Some("toml") {
            continue;
        }
        count += 1;
        let (spec_stock, handle_stock) = stock
            .load_and_resolve_spec(&path)
            .unwrap_or_else(|e| panic!("stock resolve {}: {e}", path.display()));
        let (spec_test, handle_test) = with_test
            .load_and_resolve_spec(&path)
            .unwrap_or_else(|e| panic!("test_v0-lane resolve {}: {e}", path.display()));
        assert_eq!(spec_stock, spec_test);
        assert_eq!(handle_stock, handle_test);
        assert!(handle_stock.is_spring());
        assert_eq!(handle_stock.profile_index(), 0);
        assert!(spec_stock.extensions.profile_extensions.is_empty());
    }
    assert!(count >= 8, "expected all shipped specs/*.toml, got {count}");

    // Constraint #5 & #9: PersistedIdentity constructed from resolved handle matches pre-PR-2 bytes.
    let spring_handle = with_test.builtin_spring();
    let fixed_bytes = spring_handle
        .persisted_identity(CHAIN_A)
        .encode()
        .expect("encode fixed");
    assert_eq!(hex::encode(&fixed_bytes), PRE_PR2_FIXED_0X11_HEX);
    assert_eq!(
        hex::encode(Sha256::digest(&fixed_bytes)),
        PRE_PR2_FIXED_0X11_SHA256
    );

    let (vaulta_spec, vaulta_handle) = with_test
        .load_and_resolve_spec(&specs_dir().join("vaulta.toml"))
        .expect("vaulta");
    let vaulta_bytes = vaulta_handle
        .persisted_identity(vaulta_spec.network.chain_id)
        .encode()
        .expect("encode vaulta");
    assert_eq!(hex::encode(&vaulta_bytes), PRE_PR2_VAULTA_HEX);
    assert_eq!(
        hex::encode(Sha256::digest(&vaulta_bytes)),
        PRE_PR2_VAULTA_SHA256
    );

    let (telos_spec, telos_handle) = with_test
        .load_and_resolve_spec(&specs_dir().join("telos.toml"))
        .expect("telos");
    let telos_bytes = telos_handle
        .persisted_identity(telos_spec.network.chain_id)
        .encode()
        .expect("encode telos");
    assert_eq!(hex::encode(&telos_bytes), PRE_PR2_TELOS_HEX);
    assert_eq!(
        hex::encode(Sha256::digest(&telos_bytes)),
        PRE_PR2_TELOS_SHA256
    );

    // Resolve `test_v0` through `with_test` -> compact handle index 1, exact descriptor metadata.
    let tmp = tempfile::tempdir().expect("tempdir");
    let test_v0_path = write_spec_toml(tmp.path(), "test_v0.toml", TEST_V0_PROFILE_ID, "");
    let (_, test_v0_handle) = with_test
        .load_and_resolve_spec(&test_v0_path)
        .expect("resolve test_v0");
    assert!(!test_v0_handle.is_spring());
    assert_eq!(test_v0_handle.profile_index(), 1);
    let test_v0_id = test_v0_handle.persisted_identity(CHAIN_A);
    assert_eq!(test_v0_id.profile_id, TEST_V0_PROFILE_ID);
    assert_eq!(test_v0_id.module_name, TEST_V0_MODULE_NAME);
    assert_eq!(test_v0_id.module_version, TEST_V0_MODULE_VERSION);
    assert_eq!(test_v0_id.interface_version, PROFILE_INTERFACE_VERSION);
    assert_eq!(
        test_v0_id.storage_schema_version,
        TEST_V0_STORAGE_SCHEMA_VERSION
    );
    assert_eq!(test_v0_id.chain_id, CHAIN_A);

    // Constraint #7: UnknownProfile names requested profile AND lists compiled-in modules + versions.
    let err_stock = stock
        .load_and_resolve_spec(&test_v0_path)
        .expect_err("stock must refuse test_v0");
    assert!(matches!(
        err_stock,
        ProfileRegistryError::UnknownProfile {
            ref requested,
            ref available
        } if requested == "test_v0" && available == "spring (spring v1)"
    ));
    let msg_stock = err_stock.to_string();
    assert!(msg_stock.contains("test_v0"), "{msg_stock}");
    assert!(msg_stock.contains("spring (spring v1)"), "{msg_stock}");

    let unknown_path = write_spec_toml(tmp.path(), "unknown.toml", "unknown_profile_v1", "");
    let err_with_test = with_test
        .load_and_resolve_spec(&unknown_path)
        .expect_err("with_test must refuse unknown_profile_v1");
    let msg_with_test = err_with_test.to_string();
    assert!(
        msg_with_test.contains("unknown_profile_v1"),
        "{msg_with_test}"
    );
    assert!(
        msg_with_test.contains("spring (spring v1)"),
        "{msg_with_test}"
    );
    assert!(
        msg_with_test.contains("test_v0 (antelope-profile-test-v0 v0.1.0)"),
        "{msg_with_test}"
    );
}

#[tokio::test]
async fn constraints_11_12_hooks_run_after_core_validation_and_reject_unclaimed_keys() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let with_test = ProfileRegistry::new(&[&TEST_V0_MODULE]).expect("registry");

    // Constraint #12: Spring refuses any extra `[extensions]` key.
    let bad_spring_path = write_spec_toml(
        tmp.path(),
        "spring_extra.toml",
        "spring",
        "unexpected_flag = true",
    );
    let err = ChainSpec::from_toml_file(&bad_spring_path).expect_err("spring unclaimed key");
    assert!(matches!(
        err,
        SpecError::UnclaimedExtensions { ref profile, ref keys }
        if profile == "spring" && keys == &vec!["unexpected_flag".to_owned()]
    ));

    // Constraint #12: `test_v0` claims `test_v0_tag` + `test_v0_require_non_mem_backend` and
    // refuses any unclaimed key.
    let ok_test_v0_path = write_spec_toml(
        tmp.path(),
        "test_v0_ok.toml",
        TEST_V0_PROFILE_ID,
        "test_v0_tag = \"nightly\"\ntest_v0_require_non_mem_backend = true",
    );
    let (spec_ok, handle_ok) = with_test
        .load_and_resolve_spec(&ok_test_v0_path)
        .expect("claimed keys accepted");
    assert!(!handle_ok.is_spring());

    let unclaimed_test_v0_path = write_spec_toml(
        tmp.path(),
        "test_v0_unclaimed.toml",
        TEST_V0_PROFILE_ID,
        "test_v0_tag = \"nightly\"\nbogus_extra_key = 42",
    );
    let unclaimed_err = with_test
        .load_and_resolve_spec(&unclaimed_test_v0_path)
        .expect_err("unclaimed key must be rejected by test_v0 hook");
    assert!(matches!(
        unclaimed_err,
        ProfileRegistryError::SpecValidationFailed {
            profile_id: "test_v0",
            source: ProfileValidationError::UnclaimedExtensionKeys { ref keys, .. },
            ..
        } if keys == &vec!["bogus_extra_key".to_owned()]
    ));

    // Constraint #11: Core validation runs strictly BEFORE profile spec hook.
    // A spec with zero chain_id AND an invalid `test_v0_tag = ""` fails with core `ZeroChainId`.
    let mut bad_core_and_hook = spec_ok.clone();
    bad_core_and_hook.network.chain_id = Checksum256::ZERO;
    bad_core_and_hook
        .extensions
        .profile_extensions
        .insert("test_v0_tag".to_owned(), toml::Value::String(String::new()));
    let core_err = with_test
        .resolve_spec(&bad_core_and_hook)
        .expect_err("core validation must run before profile hook");
    assert!(
        matches!(
            core_err,
            ProfileRegistryError::InvalidSpec(ref err) if matches!(**err, SpecError::ZeroChainId)
        ),
        "expected core ZeroChainId before hook error, got: {core_err:?}"
    );

    // Constraint #11: `validate_node_config` rejects `backend = mem` when
    // `test_v0_require_non_mem_backend = true`, AFTER core config validation and BEFORE creating
    // `data_dir` or `log_file`.
    let untouched_dir = tmp.path().join("hook-rejected-data-dir");
    let untouched_log = tmp.path().join("hook-rejected-logs").join("node.log");
    let cli_mem = Cli::try_parse_from([
        "antelope-node",
        "run",
        "--spec",
        ok_test_v0_path.to_str().unwrap(),
        "--snapshot",
        "missing.bin",
        "--backend",
        "mem",
        "--data-dir",
        untouched_dir.to_str().unwrap(),
        "--log-file",
        untouched_log.to_str().unwrap(),
    ])
    .expect("parse run CLI");
    let hook_err = run(cli_mem, &[&TEST_V0_MODULE])
        .await
        .expect_err("test_v0 validate_node_config must refuse backend=mem");
    assert!(
        format!("{hook_err:#}").contains("forbids backend='mem'"),
        "unexpected hook error: {hook_err:#}"
    );
    assert!(!untouched_dir.exists(), "data_dir must not be created");
    assert!(!untouched_log.exists(), "log_file must not be created");

    // Verify `validate_node_config` takes a strictly read-only shared view (`NodeProfileConfigView`).
    let opts = antelope_node::config::resolve_run_options(
        None,
        antelope_node::config::RunCliOverrides {
            spec: Some(ok_test_v0_path.clone()),
            backend: Some(antelope_node::config::ConfigBackend::Redb),
            ..Default::default()
        },
    )
    .expect("resolve valid redb run options");
    let view = NodeProfileConfigView::new(&opts);
    with_test
        .validate_node_config(handle_ok, &spec_ok, &view)
        .expect("redb backend accepted by test_v0 config hook");
}

#[tokio::test]
async fn constraints_6_13_16_every_subcommand_refuses_unknown_profile_without_touching_disk() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let test_v0_spec = write_spec_toml(tmp.path(), "test_v0.toml", TEST_V0_PROFILE_ID, "");
    let unknown_spec = write_spec_toml(tmp.path(), "unknown.toml", "unknown_profile_v1", "");
    let block_file = tmp.path().join("block1.fc");
    fs::write(&block_file, alcor_block_one()).expect("write block1");

    // Non-existent output paths AND a pre-populated data dir that MUST stay byte-identical.
    let missing_dir = tmp.path().join("must-not-be-created");
    let missing_log = tmp.path().join("must-not-exist-logs").join("node.log");
    let populated_dir = tmp.path().join("pre-populated-data");
    fs::create_dir_all(populated_dir.join("blocks")).expect("create populated blocks");
    fs::write(populated_dir.join("sentinel.dat"), b"do-not-modify").expect("write sentinel");
    fs::write(populated_dir.join("blocks").join("keep.bin"), b"keep-bytes").expect("write keep");
    let populated_before = snapshot_dir_tree(&populated_dir);

    let cases: Vec<(&str, Vec<String>)> = vec![
        (
            "scaffold",
            vec![
                "antelope-node".into(),
                "--chain-spec".into(),
                test_v0_spec.to_string_lossy().into(),
                "--data-dir".into(),
                missing_dir.to_string_lossy().into(),
                "--validate-only".into(),
            ],
        ),
        (
            "run_missing_dir",
            vec![
                "antelope-node".into(),
                "run".into(),
                "--spec".into(),
                test_v0_spec.to_string_lossy().into(),
                "--snapshot".into(),
                "missing.bin".into(),
                "--data-dir".into(),
                missing_dir.to_string_lossy().into(),
                "--log-file".into(),
                missing_log.to_string_lossy().into(),
                "--p2p-listen".into(),
                "127.0.0.1:0".into(),
                "--http-listen".into(),
                "127.0.0.1:0".into(),
            ],
        ),
        (
            "run_populated_dir",
            vec![
                "antelope-node".into(),
                "run".into(),
                "--spec".into(),
                test_v0_spec.to_string_lossy().into(),
                "--data-dir".into(),
                populated_dir.to_string_lossy().into(),
            ],
        ),
        (
            "replay",
            vec![
                "antelope-node".into(),
                "replay".into(),
                "--spec".into(),
                test_v0_spec.to_string_lossy().into(),
                "--snapshot".into(),
                "missing.bin".into(),
                "--backend".into(),
                "redb".into(),
                "--redb-path".into(),
                missing_dir.join("state.redb").to_string_lossy().into(),
            ],
        ),
        (
            "shadow",
            vec![
                "antelope-node".into(),
                "shadow".into(),
                "--spec".into(),
                test_v0_spec.to_string_lossy().into(),
                "--snapshot".into(),
                "missing.bin".into(),
                "--p2p-peer".into(),
                "127.0.0.1:1".into(),
                "--reference-rpc".into(),
                "http://127.0.0.1:1".into(),
                "--backend".into(),
                "redb".into(),
                "--redb-path".into(),
                missing_dir.join("shadow.redb").to_string_lossy().into(),
            ],
        ),
        (
            "light_client",
            vec![
                "antelope-node".into(),
                "light-client".into(),
                "--chain-spec".into(),
                test_v0_spec.to_string_lossy().into(),
                "--snapshot".into(),
                "missing.bin".into(),
                "--safety-file".into(),
                missing_dir.join("safety.dat").to_string_lossy().into(),
            ],
        ),
        (
            "init_genesis",
            vec![
                "antelope-node".into(),
                "init-genesis".into(),
                "--spec".into(),
                test_v0_spec.to_string_lossy().into(),
                "--genesis-json".into(),
                "missing-genesis.json".into(),
                "--out".into(),
                missing_dir.join("genesis.bin").to_string_lossy().into(),
            ],
        ),
        (
            "blocks_inspect",
            vec![
                "antelope-node".into(),
                "blocks".into(),
                "inspect".into(),
                "--chain-spec".into(),
                test_v0_spec.to_string_lossy().into(),
                block_file.to_string_lossy().into(),
            ],
        ),
        (
            "blocks_repair",
            vec![
                "antelope-node".into(),
                "blocks".into(),
                "repair".into(),
                "--data-dir".into(),
                populated_dir.to_string_lossy().into(),
                "--backup-dir".into(),
                missing_dir.join("backup").to_string_lossy().into(),
                "--spec".into(),
                test_v0_spec.to_string_lossy().into(),
            ],
        ),
        (
            "ship_backfill",
            vec![
                "antelope-node".into(),
                "ship".into(),
                "backfill".into(),
                "--chain-spec".into(),
                test_v0_spec.to_string_lossy().into(),
                "--genesis-json".into(),
                "missing.json".into(),
                "--blocks-dir".into(),
                populated_dir.join("blocks").to_string_lossy().into(),
                "--stop-block".into(),
                "1".into(),
                "--ship-dir".into(),
                missing_dir.join("ship").to_string_lossy().into(),
            ],
        ),
    ];

    // Stock `antelope_node::run(cli, &[])` MUST refuse every subcommand on `test_v0` without
    // creating or modifying a single byte on disk.
    for (label, argv) in &cases {
        let cli =
            Cli::try_parse_from(argv).unwrap_or_else(|e| panic!("parse CLI for {label}: {e}"));
        let err = run(cli, &[])
            .await
            .expect_err(&format!("stock run must refuse test_v0 on {label}"));
        let msg = format!("{err:#}");
        assert!(msg.contains("test_v0"), "{label}: {msg}");
        assert!(msg.contains("spring (spring v1)"), "{label}: {msg}");
    }
    assert!(!missing_dir.exists(), "missing_dir must never be created");
    assert!(!missing_log.exists(), "missing_log must never be created");
    assert_eq!(
        snapshot_dir_tree(&populated_dir),
        populated_before,
        "pre-populated data_dir must remain byte-identical after refused subcommands"
    );

    // Even when `test_v0` IS compiled in, an unknown profile ID is refused identically across
    // commands and lists BOTH `spring` and `test_v0`.
    let unknown_cli = Cli::try_parse_from([
        "antelope-node",
        "run",
        "--spec",
        unknown_spec.to_str().unwrap(),
        "--data-dir",
        missing_dir.to_str().unwrap(),
        "--log-file",
        missing_log.to_str().unwrap(),
    ])
    .expect("parse unknown run CLI");
    let unknown_err = run(unknown_cli, &[&TEST_V0_MODULE])
        .await
        .expect_err("unknown profile must fail even with test_v0 compiled in");
    let unknown_msg = format!("{unknown_err:#}");
    assert!(unknown_msg.contains("unknown_profile_v1"), "{unknown_msg}");
    assert!(unknown_msg.contains("spring (spring v1)"), "{unknown_msg}");
    assert!(
        unknown_msg.contains("test_v0 (antelope-profile-test-v0 v0.1.0)"),
        "{unknown_msg}"
    );
    assert!(!missing_dir.exists());
    assert!(!missing_log.exists());

    // Conversely, passing `&[&TEST_V0_MODULE]` to `antelope_node::run` ACCEPTS `test_v0` specs.
    let ok_scaffold = Cli::try_parse_from([
        "antelope-node",
        "--chain-spec",
        test_v0_spec.to_str().unwrap(),
        "--validate-only",
    ])
    .expect("parse scaffold");
    run(ok_scaffold, &[&TEST_V0_MODULE])
        .await
        .expect("test_v0 scaffold --validate-only must succeed when module is compiled in");

    let ok_inspect = Cli::try_parse_from([
        "antelope-node",
        "blocks",
        "inspect",
        "--chain-spec",
        test_v0_spec.to_str().unwrap(),
        block_file.to_str().unwrap(),
    ])
    .expect("parse blocks inspect");
    run(ok_inspect, &[&TEST_V0_MODULE])
        .await
        .expect("test_v0 blocks inspect must succeed when module is compiled in");
}

/// Stamps all four persistent stores (Redb/MDBX state DB, BlockLog, ForkDbStore v2, ShipDiskStore)
/// under `identity` and returns the root directory + snapshot of every file byte on disk.
fn stamp_all_four_stores(
    dir: &Path,
    backend: ReplayBackendKind,
    identity: &PersistedIdentity,
) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
    fs::create_dir_all(dir).expect("create store root");

    // 1. State DB (Redb or MDBX)
    match backend {
        ReplayBackendKind::Redb => {
            let state = ChainState::open_redb(
                dir.join("state.redb"),
                DurabilityMode::Durable,
                ReversibleLimits::default(),
            )
            .expect("open redb");
            state
                .verify_or_stamp_identity(identity)
                .expect("stamp redb identity");
        }
        ReplayBackendKind::Mdbx => {
            let state = ChainState::open_mdbx(
                dir.join("state-mdbx"),
                DurabilityMode::Durable,
                ReversibleLimits::default(),
            )
            .expect("open mdbx");
            state
                .verify_or_stamp_identity(identity)
                .expect("stamp mdbx identity");
        }
        ReplayBackendKind::Mem => unreachable!("test only uses persistent backends"),
    }

    // 2. BlockLog (`block_identity.bin` + NativeV2 segment)
    let blocks_dir = dir.join("blocks");
    let (bid1, raw1) = sample_signed_block(1, Checksum256::ZERO, 0x31);
    {
        let mut log = BlockLog::open_with_config(
            &blocks_dir,
            BlockLogConfig::native_v2().with_expected_identity(identity.clone()),
        )
        .expect("open stamped BlockLog");
        log.append_raw(1, bid1, &raw1).expect("append block 1");
    }
    assert!(blocks_dir.join(BLOCK_IDENTITY_FILENAME).is_file());

    // 3. ForkDbStore (`fork_db.dat` v2)
    let fork_db_path = dir.join("fork_db.dat");
    {
        let mut fork_db = ForkDbStore::open_with_identity(&fork_db_path, identity)
            .expect("open stamped ForkDbStore");
        let (bid2, raw2) = sample_signed_block(2, bid1, 0x32);
        fork_db
            .insert(ForkDbEntry {
                block_num: 2,
                block_id: bid2,
                previous_id: bid1,
                raw_signed_block: raw2,
            })
            .expect("insert fork db entry");
        fork_db.persist().expect("persist v2 fork_db.dat");
    }
    assert!(fork_db_path.is_file());

    // 4. ShipDiskStore (`ship_identity.bin` + NativeV2 segment)
    let ship_dir = dir.join("ship");
    {
        let mut ship = ShipDiskStore::open_with_options(
            &ship_dir,
            ShipDiskStoreOptions {
                format: ShipStorageFormat::NativeV2,
                chain_id: Some(identity.chain_id),
                streams: ShipStreamMask::ALL,
                expected_identity: Some(identity.clone()),
                ..ShipDiskStoreOptions::default()
            },
        )
        .expect("open stamped ShipDiskStore");
        let rec = sample_ship_record(1, 0x41);
        ship.replace_or_append_with_lib(
            &rec,
            antelope_node::ship_server::BlockPosition {
                block_num: 1,
                block_id: rec.block_id,
            },
        )
        .expect("append ship block 1");
        ship.sync_all().expect("sync ship");
    }
    assert!(ship_dir.join(SHIP_IDENTITY_FILENAME).is_file());

    snapshot_dir_tree(dir)
}

fn minimal_runtime_config(
    data_dir: PathBuf,
    backend: ReplayBackendKind,
    spec: ChainSpec,
) -> NodeRuntimeConfig {
    NodeRuntimeConfig {
        chain_id: spec.network.chain_id,
        spec,
        allow_chain_id_override: false,
        snapshot: Some("missing-snapshot.bin".to_owned()),
        genesis_json: None,
        genesis_finalizer_keys: Vec::new(),
        reset_from_snapshot: false,
        snapshot_sha256: None,
        allow_insecure_http: false,
        backend,
        data_dir: data_dir.clone(),
        redb_path: None,
        mdbx_path: None,
        engine: ExecutionTier::Wasmi,
        p2p_listen: None,
        p2p_peers: Vec::new(),
        p2p_suppress_tx_gossip: false,
        p2p_tx_isolated_peers: Vec::new(),
        http_listen: None,
        ship_listen: None,
        ship_dir: Some(data_dir.join("ship")),
        monitor_listen: None,
        deep_api: None,
        wormdb: None,
        state_commitment_hook: false,
        finality_data_history: true,
        ship_retain_blocks: 0,
        snapshot_dir: None,
        snapshot_interval_blocks: None,
        enable_admin_snapshot_api: false,
        io_timeout: Duration::from_secs(5),
        max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
        sync_batch_size: 16,
        contracts_console: false,
        p2p_keepalive_interval: Duration::from_secs(30),
        p2p_max_messages_per_sec_per_peer:
            antelope_node::p2p_server::DEFAULT_MAX_MESSAGES_PER_SEC_PER_PEER,
        p2p_inbound_admission: Default::default(),
        vote_threads: 0,
    }
}

#[tokio::test]
async fn constraint_14_pr1_cross_check_spring_and_test_v0_stores_refuse_each_other() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let stock_registry = ProfileRegistry::new(&[]).expect("stock registry");
    let dual_registry = ProfileRegistry::new(&[&TEST_V0_MODULE]).expect("dual registry");

    let spring_spec_path = write_spec_toml(tmp.path(), "spring.toml", "spring", "");
    let test_v0_spec_path = write_spec_toml(tmp.path(), "test_v0.toml", TEST_V0_PROFILE_ID, "");

    let (mut spring_spec, spring_handle_dual) = dual_registry
        .load_and_resolve_spec(&spring_spec_path)
        .expect("resolve spring");
    let (_, spring_handle_stock) = stock_registry
        .load_and_resolve_spec(&spring_spec_path)
        .expect("resolve spring stock");
    let (mut test_v0_spec, test_v0_handle) = dual_registry
        .load_and_resolve_spec(&test_v0_spec_path)
        .expect("resolve test_v0");

    // Use the exact same chain_id so ONLY profile/module identity distinguishes the two stores!
    spring_spec.network.chain_id = CHAIN_A;
    test_v0_spec.network.chain_id = CHAIN_A;

    let spring_id_stock = spring_handle_stock.persisted_identity(CHAIN_A);
    let spring_id_dual = spring_handle_dual.persisted_identity(CHAIN_A);
    assert_eq!(spring_id_stock, spring_id_dual);
    let test_v0_id = test_v0_handle.persisted_identity(CHAIN_A);
    assert_ne!(spring_id_dual, test_v0_id);

    for (backend_name, backend) in [
        ("redb", ReplayBackendKind::Redb),
        ("mdbx", ReplayBackendKind::Mdbx),
    ] {
        // === Part (a): Stores stamped under `test_v0` ===
        let test_v0_dir = tmp.path().join(format!("stamped-test-v0-{backend_name}"));
        let test_v0_snapshot = stamp_all_four_stores(&test_v0_dir, backend, &test_v0_id);
        let state_path = match backend {
            ReplayBackendKind::Redb => test_v0_dir.join("state.redb"),
            ReplayBackendKind::Mdbx => test_v0_dir.join("state-mdbx"),
            ReplayBackendKind::Mem => unreachable!(),
        };
        let blocks_dir = test_v0_dir.join("blocks");
        let fork_db_path = test_v0_dir.join("fork_db.dat");
        let ship_dir = test_v0_dir.join("ship");

        // (a1) Stock build without `test_v0` refuses `test_v0` spec before touching any store.
        let stock_cli = Cli::try_parse_from([
            "antelope-node",
            "run",
            "--spec",
            test_v0_spec_path.to_str().unwrap(),
            "--data-dir",
            test_v0_dir.to_str().unwrap(),
        ])
        .expect("parse stock CLI");
        let stock_refusal = run(stock_cli, &[])
            .await
            .expect_err("stock build must refuse test_v0 spec");
        assert!(format!("{stock_refusal:#}").contains("test_v0"));

        // (a2) Individual stores AND co-located preflight AND NodeRuntime under a Spring spec
        // (both stock and dual-compiled) MUST refuse the `test_v0`-stamped stores!
        verify_existing_state_db_read_only(backend, &state_path, &spring_id_stock, false)
            .expect_err("Spring must refuse test_v0 state DB");
        BlockLog::verify_identity_read_only(&blocks_dir, &spring_id_stock, None)
            .expect_err("Spring must refuse test_v0 BlockLog");
        let fork_err = ForkDbStore::open_or_recover_with_identity(&fork_db_path, &spring_id_stock)
            .expect_err("Spring must refuse test_v0 fork_db.dat without quarantining");
        assert!(
            matches!(fork_err, BlockLogError::IdentityMismatch(_)),
            "expected IdentityMismatch (never quarantine), got: {fork_err:?}"
        );
        ShipDiskStore::verify_identity_read_only(&ship_dir, &spring_id_stock, None)
            .expect_err("Spring must refuse test_v0 ShipDiskStore");

        verify_colocated_stores_read_only(&ColocatedStoreCheck {
            expected: &spring_id_dual,
            state_backend: backend,
            state_path: Some(&state_path),
            blocks_dir: Some(&blocks_dir),
            blocks_retained_dir: None,
            blocks_spring_dir: None,
            blocks_spring_retained_dir: None,
            fork_db_path: Some(&fork_db_path),
            ship_dir: Some(&ship_dir),
            ship_retained_dir: None,
            ship_spring_dir: None,
            reset_from_snapshot: false,
            skip_ship_initial_state_manifest: false,
        })
        .expect_err("co-located preflight must refuse test_v0 stores under Spring");

        let runtime_err = match NodeRuntime::start_with_profile_and_storage(
            minimal_runtime_config(test_v0_dir.clone(), backend, spring_spec.clone()),
            Default::default(),
            NodeStorageConfig::default(),
            spring_handle_dual,
        )
        .await
        {
            Ok(_) => panic!("NodeRuntime under Spring must refuse test_v0 stores"),
            Err(err) => err,
        };
        let runtime_msg = format!("{runtime_err:#}");
        assert!(
            runtime_msg.contains("profile_id") || runtime_msg.contains("test_v0"),
            "unexpected Spring-on-test_v0 error ({backend_name}): {runtime_msg}"
        );

        // Every file (including fork_db.dat, which must NEVER be quarantined) stays untouched.
        if backend == ReplayBackendKind::Redb {
            assert_eq!(
                snapshot_dir_tree(&test_v0_dir),
                test_v0_snapshot,
                "refused Spring open must leave all test_v0 files byte-identical"
            );
        } else {
            // MDBX read-only open may create a lock file (`mdbx.lck`); check all data/identity files.
            assert_eq!(
                fs::read(&fork_db_path).expect("read fork_db.dat"),
                test_v0_snapshot
                    .get(Path::new("fork_db.dat"))
                    .unwrap()
                    .clone()
                    .unwrap()
            );
            assert_eq!(
                fs::read(blocks_dir.join(BLOCK_IDENTITY_FILENAME)).expect("block_identity.bin"),
                test_v0_snapshot
                    .get(Path::new("blocks").join(BLOCK_IDENTITY_FILENAME).as_path())
                    .unwrap()
                    .clone()
                    .unwrap()
            );
            assert_eq!(
                fs::read(ship_dir.join(SHIP_IDENTITY_FILENAME)).expect("ship_identity.bin"),
                test_v0_snapshot
                    .get(Path::new("ship").join(SHIP_IDENTITY_FILENAME).as_path())
                    .unwrap()
                    .clone()
                    .unwrap()
            );
        }

        // === Part (b): Stores stamped under `spring` ===
        let spring_dir = tmp.path().join(format!("stamped-spring-{backend_name}"));
        let spring_snapshot = stamp_all_four_stores(&spring_dir, backend, &spring_id_stock);
        let spring_state_path = match backend {
            ReplayBackendKind::Redb => spring_dir.join("state.redb"),
            ReplayBackendKind::Mdbx => spring_dir.join("state-mdbx"),
            ReplayBackendKind::Mem => unreachable!(),
        };
        let spring_blocks_dir = spring_dir.join("blocks");
        let spring_fork_db_path = spring_dir.join("fork_db.dat");
        let spring_ship_dir = spring_dir.join("ship");

        // Even with `test_v0` compiled in, opening Spring stores under `test_v0` MUST fail closed!
        verify_existing_state_db_read_only(backend, &spring_state_path, &test_v0_id, false)
            .expect_err("test_v0 must refuse Spring state DB");
        BlockLog::verify_identity_read_only(&spring_blocks_dir, &test_v0_id, None)
            .expect_err("test_v0 must refuse Spring BlockLog");
        let fork_err =
            ForkDbStore::open_or_recover_with_identity(&spring_fork_db_path, &test_v0_id)
                .expect_err("test_v0 must refuse Spring fork_db.dat without quarantining");
        assert!(
            matches!(fork_err, BlockLogError::IdentityMismatch(_)),
            "expected IdentityMismatch (never quarantine), got: {fork_err:?}"
        );
        ShipDiskStore::verify_identity_read_only(&spring_ship_dir, &test_v0_id, None)
            .expect_err("test_v0 must refuse Spring ShipDiskStore");

        let runtime_err = match NodeRuntime::start_with_profile_and_storage(
            minimal_runtime_config(spring_dir.clone(), backend, test_v0_spec.clone()),
            Default::default(),
            NodeStorageConfig::default(),
            test_v0_handle,
        )
        .await
        {
            Ok(_) => panic!("NodeRuntime under test_v0 must refuse Spring stores"),
            Err(err) => err,
        };
        let runtime_msg = format!("{runtime_err:#}");
        assert!(
            runtime_msg.contains("profile_id") || runtime_msg.contains("spring"),
            "unexpected test_v0-on-Spring error ({backend_name}): {runtime_msg}"
        );

        if backend == ReplayBackendKind::Redb {
            assert_eq!(
                snapshot_dir_tree(&spring_dir),
                spring_snapshot,
                "refused test_v0 open must leave all Spring files byte-identical"
            );
        } else {
            assert_eq!(
                fs::read(&spring_fork_db_path).expect("read fork_db.dat"),
                spring_snapshot
                    .get(Path::new("fork_db.dat"))
                    .unwrap()
                    .clone()
                    .unwrap()
            );
            assert_eq!(
                fs::read(spring_blocks_dir.join(BLOCK_IDENTITY_FILENAME))
                    .expect("block_identity.bin"),
                spring_snapshot
                    .get(Path::new("blocks").join(BLOCK_IDENTITY_FILENAME).as_path())
                    .unwrap()
                    .clone()
                    .unwrap()
            );
            assert_eq!(
                fs::read(spring_ship_dir.join(SHIP_IDENTITY_FILENAME)).expect("ship_identity.bin"),
                spring_snapshot
                    .get(Path::new("ship").join(SHIP_IDENTITY_FILENAME).as_path())
                    .unwrap()
                    .clone()
                    .unwrap()
            );
        }
    }
}

#[derive(Clone, Default)]
struct CaptureSink(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for CaptureSink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn constraint_17_startup_banner_logs_active_profile_and_all_compiled_in_modules_once() {
    let sink = CaptureSink::default();
    let writer = sink.clone();
    let subscriber = antelope_node::logging::build_single_writer_subscriber(
        antelope_node::logging::LogFormat::Compact,
        tracing_subscriber::EnvFilter::new("info"),
        move || writer.clone(),
        false,
    );

    let tmp = tempfile::tempdir().expect("tempdir");
    let test_v0_path = write_spec_toml(tmp.path(), "test_v0.toml", TEST_V0_PROFILE_ID, "");
    let registry = ProfileRegistry::new(&[&TEST_V0_MODULE]).expect("registry");
    let (_, resolved) = registry
        .load_and_resolve_spec(&test_v0_path)
        .expect("resolve test_v0");

    tracing::subscriber::with_default(subscriber, || {
        registry.log_startup_banner(resolved);
    });

    let logged = String::from_utf8(sink.0.lock().unwrap().clone()).expect("utf8 log");
    let profile_lines: Vec<&str> = logged.lines().filter(|l| l.contains("PROFILE")).collect();
    assert_eq!(
        profile_lines.len(),
        1,
        "startup banner must be emitted exactly once: {logged}"
    );
    let line = profile_lines[0];
    assert!(line.contains("active=test_v0"), "{line}");
    assert!(line.contains("spring (spring v1)"), "{line}");
    assert!(
        line.contains("test_v0 (antelope-profile-test-v0 v0.1.0)"),
        "{line}"
    );
}

#[test]
fn test_v0_spec_enables_declared_custom_features_in_savanna_controller() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let registry = ProfileRegistry::new(&[&TEST_V0_MODULE]).expect("registry with test_v0");

    let telos_toml =
        fs::read_to_string(specs_dir().join("telos-testnet.toml")).expect("read telos-testnet");
    let patched = telos_toml
        .replacen("[extensions]", "[extensions]\nprofile = \"test_v0\"", 1)
        .replacen(
            "custom_features = []",
            "custom_features = [\"test_v0_custom_feature\"]",
            1,
        );
    let spec_path = tmp.path().join("test_v0_custom_features.toml");
    fs::write(&spec_path, patched).expect("write test_v0 custom_features spec");

    let (spec, resolved) = registry
        .load_and_resolve_spec(&spec_path)
        .expect("resolve test_v0 spec");
    assert!(!resolved.is_spring());
    assert_eq!(resolved.profile_id(), TEST_V0_PROFILE_ID);

    let snap_gz = workspace_root()
        .join("crates/core/antelope-chain/tests/fixtures/telos_testnet_458494128_minimal.bin.gz");
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    state
        .load_from_v8_snapshot(SnapshotInput::Path(&snap_gz))
        .expect("load telos minimal v8 snapshot");

    let feature_registry = registry
        .build_feature_registry(resolved, &spec)
        .expect("build test_v0 feature registry");
    let ctrl = SavannaChainController::from_chain_state_with_feature_registry(
        spec,
        state,
        antelope_chain::ExecutionTier::default(),
        None,
        feature_registry,
    )
    .expect("construct SavannaChainController for test_v0");
    assert!(
        ctrl.features().has_custom_feature("test_v0_custom_feature"),
        "non-Spring module without a custom feature hook must inherit spec.extensions.custom_features"
    );
    assert!(
        !ctrl.features().has_custom_feature("undeclared_feature"),
        "undeclared custom features must remain disabled"
    );
}
