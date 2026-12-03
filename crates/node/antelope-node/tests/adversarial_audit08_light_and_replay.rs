//! Independent Audit #08 adversarial suite for `antelope-node`:
//!
//! 1. **Safety #2 (Bounded `ForkAwareLightClient` Reversible Branch Map Under Stalled LIB):**
//!    - Feeds `> 4,096` (`MAX_REVERSIBLE_BRANCH_STATES`) valid consecutive signed
//!      Savanna blocks with a **stalled LIB** (all blocks carry `qc_claim` pinned
//!      to genesis so LIB never advances!) into `ForkAwareLightClient`.
//!    - Verifies the client accepts blocks cleanly up to the exact capacity bound
//!      and returns `LightClientError::ReversibleBranchLimitExceeded` (inspectable
//!      via `err.downcast_ref::<LightClientError>()`) without mutating `branches`
//!      or `head_id` when the bound is exceeded!
//!    - Verifies both the full default `MAX_REVERSIBLE_BRANCH_STATES == 4_096`
//!      cap (fast linear run!) AND a custom small cap via
//!      `with_max_reversible_branches(N)`.
//! 2. **Replay CLI `--strict-code-meta` Flag & `ReplayReport` Transparency:**
//!    - Runs `antelope-node replay` on the offline Telos Testnet golden fixture
//!      WITHOUT `--strict-code-meta` -> asserts `strict_code_meta == false` in
//!      `ReplayReport` JSON!
//!    - Runs `antelope-node replay` WITH `--strict-code-meta` -> asserts
//!      `strict_code_meta == true` in `ReplayReport` JSON, exit 0 on matching
//!      snapshot, AND non-zero exit (`snapshot_diffs >= 1`) when ONLY a
//!      `code_object.first_block_used` metadata field is tampered (which passes
//!      with `snapshot_diffs == 0` under default `strict_code_meta == false` and
//!      FAILS under `--strict-code-meta`!).

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use antelope_crypto::{
    BlsPublicKey, CanonicalCheckMode, bls_public_key_from_secret, bls_secret_key_from_seed,
    recover_k1, sign_k1_compact,
};
use antelope_finality::{
    FinalityCore, FinalizerAuthority as FinAuthority, FinalizerPolicy as FinPolicy,
    SavannaBlockHeaderState, SavannaBootstrapState,
};
use antelope_node::light_client::{
    ForkAwareLightClient, LightClientError, MAX_REVERSIBLE_BRANCH_STATES,
};
use antelope_primitives::codec::FcReader;
use antelope_primitives::{
    BlockHeader, BlockSigningAuthority, BlockSigningAuthorityV0, BlockSlot, ChainSpec, Checksum256,
    FinalityExtension, ForkExtensions, HeaderExtension, IdentitySpec, KeyWeight, Name, NetworkSpec,
    ProducerAuthority, ProducerAuthoritySchedule, ProposerPolicy, QcClaim, SignedBlock,
    SignedBlockHeader, TimingSpec, WirePublicKey, WireSignature,
};
use serde_json::Value;

const PROPER_SVNN_SCHEDULE_VERSION: u32 = 1u32 << 31;

static NEXT_TMP_ID: AtomicU64 = AtomicU64::new(1);

struct TempWorkspace {
    dir: PathBuf,
}

impl TempWorkspace {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let seq = NEXT_TMP_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "antelope_audit08_node_{prefix}_{}_{}_{}",
            std::process::id(),
            nanos,
            seq
        ));
        fs::create_dir_all(&dir).expect("create temp workspace");
        Self { dir }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/node")
        .parent()
        .expect("crates")
        .parent()
        .expect("repo root")
        .to_path_buf()
}

fn node_bin() -> &'static str {
    env!("CARGO_BIN_EXE_antelope-node")
}

fn read_json_file(path: &Path) -> Value {
    let text = fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("failed reading JSON {}: {e}", path.display()));
    serde_json::from_str(&text)
        .unwrap_or_else(|e| panic!("invalid JSON in {}: {e}", path.display()))
}

fn make_k1_keypair(seed_byte: u8) -> ([u8; 32], WirePublicKey) {
    let sk = [seed_byte; 32];
    let probe = Checksum256::from_bytes([0x01; 32]);
    let sig = sign_k1_compact(&sk, &probe).expect("sign probe");
    let pk = recover_k1(&probe, &sig, CanonicalCheckMode::EnforceCanonical).expect("recover probe");
    (sk, WirePublicKey::K1(pk))
}

fn make_bootstrap_client() -> (ForkAwareLightClient, [u8; 32], Name, Checksum256, BlockSlot) {
    let (prod_sk, prod_pk) = make_k1_keypair(0x31);
    let prod = Name::from_str("prod1").unwrap();
    let prod_auth = ProducerAuthority {
        producer_name: prod,
        authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
            threshold: 1,
            keys: vec![KeyWeight {
                key: prod_pk,
                weight: 1,
            }],
        }),
    };
    let fin_sk = bls_secret_key_from_seed(b"audit08-light-client-stalled-lib-seed").unwrap();
    let fin_pk: BlsPublicKey = bls_public_key_from_secret(&fin_sk).unwrap();
    let active_fin_policy = FinPolicy {
        generation: 1,
        threshold: 1,
        finalizers: vec![FinAuthority {
            description: "fin1".to_string(),
            weight: 1,
            public_key: fin_pk,
        }],
    };
    let fin_digest = active_fin_policy.digest().unwrap();

    let genesis_slot = BlockSlot::new(1000);
    let mut prev_99 = [0u8; 32];
    prev_99[0..4].copy_from_slice(&99u32.to_be_bytes());
    let genesis_header = BlockHeader {
        timestamp: genesis_slot,
        producer: prod,
        confirmed: 0,
        previous: Checksum256::from_bytes(prev_99),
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
            .unwrap(),
        ],
    };
    let genesis_id = genesis_header.block_id().unwrap();
    let bootstrap = SavannaBootstrapState {
        block_id: genesis_id,
        header: genesis_header,
        activated_protocol_features: BTreeSet::new(),
        core: FinalityCore::create_for_genesis_block(genesis_id, genesis_slot),
        active_finalizer_policy: active_fin_policy,
        active_proposer_policy: ProposerPolicy {
            proposal_time: genesis_slot,
            proposer_schedule: ProducerAuthoritySchedule {
                version: 1,
                producers: vec![prod_auth],
            },
        },
        latest_proposed_proposer_policy: None,
        latest_pending_proposer_policy: None,
        proposed_finalizer_policies: vec![],
        pending_finalizer_policy: None,
        latest_qc_claim_block_active_finalizer_policy: None,
        finalizer_policy_generation: 1,
        last_pending_finalizer_policy_digest: fin_digest,
        last_pending_finalizer_policy_start_timestamp: genesis_slot,
    };
    let header_state = SavannaBlockHeaderState::from_bootstrap(bootstrap).expect("bootstrap");
    let chain_id = Checksum256::from_bytes([0x44; 32]);
    let spec = ChainSpec {
        network: NetworkSpec {
            name: "audit08-lc-test".to_string(),
            chain_id,
        },
        timing: TimingSpec::ANTELOPE_500MS,
        identity: IdentitySpec {
            system_account: Name::from_str("eosio").unwrap(),
            system_account_prefix: "eosio.".to_string(),
            default_key_prefix: "EOS".to_string(),
        },
        extensions: ForkExtensions::default(),
    };
    let client = ForkAwareLightClient::new(header_state, chain_id, spec).expect("init client");
    (client, prod_sk, prod, genesis_id, genesis_slot)
}

fn build_stalled_lib_block(
    prod_sk: &[u8; 32],
    producer: Name,
    previous: Checksum256,
    slot: BlockSlot,
) -> SignedBlock {
    let mut blk = SignedBlock {
        signed_header: SignedBlockHeader {
            header: BlockHeader {
                timestamp: slot,
                producer,
                confirmed: 0,
                previous,
                transaction_mroot: Checksum256::ZERO,
                action_mroot: Checksum256::ZERO,
                schedule_version: PROPER_SVNN_SCHEDULE_VERSION,
                new_producers: None,
                header_extensions: vec![
                    HeaderExtension::Finality(FinalityExtension {
                        // Keep qc_claim pinned to genesis (100) so LIB stalls forever!
                        qc_claim: QcClaim {
                            block_num: 100,
                            is_strong_qc: false,
                        },
                        new_finalizer_policy_diff: None,
                        new_proposer_policy_diff: None,
                    })
                    .to_extension()
                    .unwrap(),
                ],
            },
            producer_signature: WireSignature::K1([0u8; 65]),
        },
        transactions: vec![],
        block_extensions: vec![],
    };
    let id = blk.block_id().unwrap();
    blk.signed_header.producer_signature =
        WireSignature::K1(sign_k1_compact(prod_sk, &id).unwrap());
    blk
}

// =============================================================================
// Test 1: Safety #2 — `ForkAwareLightClient` Hard Cap Under Stalled LIB (>4,096)
// =============================================================================

#[test]
fn audit08_safety2_light_client_enforces_hard_branch_limit_under_stalled_lib() {
    assert_eq!(MAX_REVERSIBLE_BRANCH_STATES, 4_096);

    // 1A. Full default 4,096-block linear stalled-LIB stress test!
    let (mut client, prod_sk, prod, mut prev_id, genesis_slot) = make_bootstrap_client();
    assert_eq!(
        client.max_reversible_branches(),
        MAX_REVERSIBLE_BRANCH_STATES
    );

    // Client starts with 1 branch entry (genesis #100), so 4,095 more linear blocks
    // fill the exact 4,096 cap; the 4,096th new block (#4,196) MUST fail with
    // `LightClientError::ReversibleBranchLimitExceeded`!
    let mut accepted = 0usize;
    let mut limit_err = None;
    for i in 1..=(MAX_REVERSIBLE_BRANCH_STATES + 5) {
        let slot = BlockSlot::new(genesis_slot.as_u32() + i as u32);
        let blk = build_stalled_lib_block(&prod_sk, prod, prev_id, slot);
        let blk_id = blk.block_id().unwrap();
        let head_before = client.head_block_id();
        let count_before = client.branch_count();
        match client.apply_primitives_block(&blk) {
            Ok(_) => {
                accepted += 1;
                prev_id = blk_id;
                assert!(client.branch_count() <= MAX_REVERSIBLE_BRANCH_STATES);
            }
            Err(err) => {
                // Verify failed call did NOT mutate head or branch_count!
                assert_eq!(client.head_block_id(), head_before);
                assert_eq!(client.branch_count(), count_before);
                limit_err = Some(err);
                break;
            }
        }
    }

    assert_eq!(
        accepted,
        MAX_REVERSIBLE_BRANCH_STATES - 1,
        "expected exactly 4,095 linear blocks accepted after genesis before hitting 4,096 cap"
    );
    let err = limit_err.expect("exceeding 4,096 stalled-LIB ancestors MUST return Err");
    let typed = err
        .downcast_ref::<LightClientError>()
        .unwrap_or_else(|| panic!("expected LightClientError, got {err:?}"));
    match typed {
        LightClientError::ReversibleBranchLimitExceeded {
            current,
            max,
            lib_block_num,
        } => {
            assert_eq!(*max, MAX_REVERSIBLE_BRANCH_STATES);
            assert_eq!(*current, MAX_REVERSIBLE_BRANCH_STATES);
            assert_eq!(*lib_block_num, 100);
        }
    }

    // 1B. Verify custom `with_max_reversible_branches(8)` enforces smaller caps identically!
    let (base_client, prod_sk2, prod2, mut prev2, slot2) = make_bootstrap_client();
    let mut small = base_client.with_max_reversible_branches(8);
    assert_eq!(small.max_reversible_branches(), 8);
    for i in 1..=7u32 {
        let blk =
            build_stalled_lib_block(&prod_sk2, prod2, prev2, BlockSlot::new(slot2.as_u32() + i));
        prev2 = blk.block_id().unwrap();
        small
            .apply_primitives_block(&blk)
            .unwrap_or_else(|e| panic!("block {i} under cap 8 must succeed: {e}"));
    }
    let blk_over =
        build_stalled_lib_block(&prod_sk2, prod2, prev2, BlockSlot::new(slot2.as_u32() + 8));
    let err_small = small
        .apply_primitives_block(&blk_over)
        .expect_err("9th branch entry under cap 8 MUST return ReversibleBranchLimitExceeded");
    assert!(matches!(
        err_small.downcast_ref::<LightClientError>(),
        Some(LightClientError::ReversibleBranchLimitExceeded {
            current: 8,
            max: 8,
            lib_block_num: 100,
        })
    ));
}

// =============================================================================
// Test 2: Replay CLI `--strict-code-meta` Flag & `ReplayReport` Field
// =============================================================================

#[test]
fn audit08_replay_cli_strict_code_meta_flag_and_json_report_transparency() {
    let ws = TempWorkspace::new("strict_meta");
    let root = repo_root();
    let spec_path = root.join("specs").join("telos-testnet.toml");
    let fixtures = root
        .join("crates")
        .join("core")
        .join("antelope-chain")
        .join("tests")
        .join("fixtures");
    let snap_path = fixtures.join("telos_testnet_458494128_minimal.bin.gz");
    let blocks_path = fixtures.join("telos_testnet_blocks_458494129_458494130.json");

    let exported_snap = ws.path("exported_130.bin");
    let report_default_path = ws.path("report_default.json");

    // 1. Default invocation (NO `--strict-code-meta`): MUST report `"strict_code_meta": false`.
    let out_default = Command::new(node_bin())
        .args([
            "replay",
            "--spec",
            spec_path.to_str().unwrap(),
            "--snapshot",
            snap_path.to_str().unwrap(),
            "--blocks-file",
            blocks_path.to_str().unwrap(),
            "--export-snapshot",
            exported_snap.to_str().unwrap(),
            "--json-report",
            report_default_path.to_str().unwrap(),
        ])
        .output()
        .expect("spawn replay default");
    assert!(
        out_default.status.success(),
        "default replay must exit 0: {}",
        String::from_utf8_lossy(&out_default.stderr)
    );
    let rep_default = read_json_file(&report_default_path);
    assert_eq!(
        rep_default["strict_code_meta"],
        Value::Bool(false),
        "default ReplayReport MUST explicitly report strict_code_meta == false"
    );

    // 2. Explicit `--strict-code-meta` against identical exported snapshot:
    //    MUST exit 0 AND report `"strict_code_meta": true`, `snapshot_diffs == 0`.
    let report_strict_ok_path = ws.path("report_strict_ok.json");
    let out_strict_ok = Command::new(node_bin())
        .args([
            "replay",
            "--spec",
            spec_path.to_str().unwrap(),
            "--snapshot",
            snap_path.to_str().unwrap(),
            "--blocks-file",
            blocks_path.to_str().unwrap(),
            "--compare-snapshot",
            exported_snap.to_str().unwrap(),
            "--strict-code-meta",
            "--json-report",
            report_strict_ok_path.to_str().unwrap(),
        ])
        .output()
        .expect("spawn replay --strict-code-meta");
    assert!(
        out_strict_ok.status.success(),
        "--strict-code-meta against identical snapshot must exit 0: {}",
        String::from_utf8_lossy(&out_strict_ok.stderr)
    );
    let rep_strict_ok = read_json_file(&report_strict_ok_path);
    assert_eq!(
        rep_strict_ok["strict_code_meta"],
        Value::Bool(true),
        "ReplayReport with --strict-code-meta MUST report strict_code_meta == true"
    );
    assert_eq!(rep_strict_ok["snapshot_diffs"], 0);

    // 3. Tamper ONLY `code_object.first_block_used` inside the `eosio::chain::code_object`
    //    section of `exported_snap`:
    //    - Under DEFAULT (`strict_code_meta = false`): MUST still exit 0 (`snapshot_diffs == 0`)!
    //    - Under `--strict-code-meta` (`strict_code_meta = true`): MUST exit NON-ZERO (`snapshot_diffs >= 1`)!
    let mut tampered = fs::read(&exported_snap).expect("read exported snapshot");
    // Locate section header `"eosio::chain::code_object\0"`:
    // Spring `snapshot.cpp:512-515` framing: `section_size(u64) | row_count(u64) | section_name\0 | row_0...`
    // Spring `code_object.hpp:40` reflection: `(code_hash:32)(code:bytes)(code_ref_count:u64)(first_block_used:u32)(vm_type:u8)(vm_version:u8)`
    let section_tag = b"eosio::chain::code_object\0";
    let tag_pos = tampered
        .windows(section_tag.len())
        .position(|w| w == section_tag)
        .expect("exported snapshot must contain eosio::chain::code_object section");
    let row0_start = tag_pos + section_tag.len();
    let mut reader = FcReader::new(&tampered[row0_start..]);
    let _code_hash = reader.read_exact(32).expect("code_hash");
    let code_len = reader.read_varuint32().expect("code_len") as usize;
    let _code_bytes = reader.read_exact(code_len).expect("code bytes");
    let _code_ref_count = reader.read_exact(8).expect("code_ref_count");
    let first_block_used_offset = row0_start + reader.position();
    tampered[first_block_used_offset] ^= 0x01; // Flip 1 bit in `first_block_used` ONLY!
    let meta_tampered_snap = ws.path("tampered_code_meta.bin");
    fs::write(&meta_tampered_snap, &tampered).expect("write code_meta tampered snapshot");

    // 3a. Default (`strict_code_meta = false`) ignores `first_block_used` -> exit 0!
    let report_lenient_path = ws.path("report_lenient_meta.json");
    let out_lenient = Command::new(node_bin())
        .args([
            "replay",
            "--spec",
            spec_path.to_str().unwrap(),
            "--snapshot",
            snap_path.to_str().unwrap(),
            "--blocks-file",
            blocks_path.to_str().unwrap(),
            "--compare-snapshot",
            meta_tampered_snap.to_str().unwrap(),
            "--json-report",
            report_lenient_path.to_str().unwrap(),
        ])
        .output()
        .expect("spawn lenient compare");
    assert!(
        out_lenient.status.success(),
        "default strict_code_meta=false should ignore first_block_used diff, stderr:\n{}",
        String::from_utf8_lossy(&out_lenient.stderr)
    );
    let rep_lenient = read_json_file(&report_lenient_path);
    assert_eq!(rep_lenient["strict_code_meta"], Value::Bool(false));
    assert_eq!(rep_lenient["snapshot_diffs"], 0);

    // 3b. `--strict-code-meta` catches `first_block_used` diff -> NON-ZERO exit & `snapshot_diffs >= 1`!
    let report_strict_fail_path = ws.path("report_strict_meta_fail.json");
    let out_strict_fail = Command::new(node_bin())
        .args([
            "replay",
            "--spec",
            spec_path.to_str().unwrap(),
            "--snapshot",
            snap_path.to_str().unwrap(),
            "--blocks-file",
            blocks_path.to_str().unwrap(),
            "--compare-snapshot",
            meta_tampered_snap.to_str().unwrap(),
            "--strict-code-meta",
            "--json-report",
            report_strict_fail_path.to_str().unwrap(),
        ])
        .output()
        .expect("spawn strict compare");
    assert!(
        !out_strict_fail.status.success(),
        "--strict-code-meta MUST exit non-zero when code_object.first_block_used differs!"
    );
    let rep_strict_fail = read_json_file(&report_strict_fail_path);
    assert_eq!(rep_strict_fail["strict_code_meta"], Value::Bool(true));
    assert!(
        rep_strict_fail["snapshot_diffs"].as_u64().unwrap_or(0) >= 1,
        "--strict-code-meta MUST report snapshot_diffs >= 1, got: {rep_strict_fail}"
    );
}
