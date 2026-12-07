//! Independent Phase 3 Stage 1 adversarial tests for `antelope-chain` (`MdbxBackend` +
//! `ExecutionTier::{Wasmi, Winch, Cranelift, Lockstep}`):
//!
//! 1. **Golden Real Blocks (`#458,494,129 -> #458,494,130`) Across All Execution Tiers & MDBX:**
//!    - Executes the real signed Telos Testnet Savanna blocks (`443 KiB` `eosio` system
//!      contract + `eosio.token`, 5 `ActionReceipt`s, BLS12-381 finality tree verification)
//!      across:
//!      - `MemBackend` + `ExecutionTier::Wasmi` (reference oracle),
//!      - `MdbxBackend` (`NoMetaSync`) + `ExecutionTier::Winch`,
//!      - `MdbxBackend` (`NoMetaSync`) + `ExecutionTier::Lockstep` (`wasmi == Winch`),
//!      - `MdbxBackend` (`NoMetaSync`) + `ExecutionTier::Cranelift`.
//!    - Verifies exact `action_mroot`, `validation_mroot`, all 5 `ActionReceipt` digests,
//!      `eosio.bpay`/`bp.alcor` TLOS balances, Block `#458,494,130` cryptographic
//!      `finality_mroot_claim`, byte-exact v8 snapshot export `SHA-256` equality across
//!      ALL 4 runs (`antelope_snapshot::compare_snapshots` == 0 diffs), and pooled MDBX
//!      RO transaction reuse (`ro_pool_stats().txns_renewed > 0`).
//! 2. **Failed Transaction Rollback & LIB Drop/Reopen Durability on `MdbxBackend` + `Winch`:**
//!    - Corrupts `bp.alcor@bprewards` so `eosio::onblock` runs and mutates state under
//!      Wasmtime Winch before `eosio::claimrewards` fails; proves 100% rollback on MDBX.
//!    - Restores permission, applies blocks `#458,494,129 -> #458,494,130`, commits
//!      Block `#458,494,129` irreversible WITHOUT manual `sync()`, drops and reopens
//!      `MdbxBackend` cold, and proves post-transfer TLOS balances persisted durably.
//! 3. **`ExecutionTier` String Parsing & Round-Trip Invariants:**
//!    - Verifies `ExecutionTier::as_str()` and `FromStr` for all 4 tiers plus invalid input rejection.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use antelope_chain::{ChainController, ExecutionTier, SavannaChainController, well_known_name};
use antelope_primitives::{ChainSpec, FcDecode, SignedBlock, VarUint32};
use antelope_snapshot::{CompareOptions, SnapshotSource, compare_snapshots};
use antelope_state::backend::{DurabilityMode, FinalizedBackend};
use antelope_state::{ChainState, ReversibleLimits, SnapshotInput, StateStore};

// =============================================================================
// Verified Live `nodeos` Ground-Truth Constants (Telos Testnet #458,494,129 -> #458,494,130)
// =============================================================================

const GOLDEN_BLOCK_129_NUM: u32 = 458_494_129;
const GOLDEN_BLOCK_130_NUM: u32 = 458_494_130;
const GOLDEN_TX_ID: &str = "ae8b0b281994819fd05eca5fa0da8d4964be56c8d88d746987de431d26e3b551";
const GOLDEN_TX_MROOT: &str = "709b86d71da3e8258235da8962a8e06ee3fad90cbe71565238adb2369d1e202b";
const GOLDEN_ACTION_MROOT_129: &str =
    "5c1c73e022ae81458615738c9ea9b4a75d138cfa028b424c42431c78642dd3cf";
const GOLDEN_VALIDATION_MROOT_129: &str =
    "bdaa542cd17afaadff708d53082025c693089e0d2781efeeaff4e6167831b07d";
const GOLDEN_ACTION_DIGESTS_129: [&str; 5] = [
    "68bc44de6fbde94ae33f9862d77faf87da2fec010fa41959c4c44801074c4a05",
    "368cc9001890a9e91c99f0416a278a97dd6626ba5e1272808b08e0639bb9f8c6",
    "693c89b3f74fd0e1d50a366826c4860f996c22fd1ca6f209eb18039d6ff6f11e",
    "75a6a5f4ba3cd17d477aba24179279899eef6bdfa092383cbe33b19c4d0accdf",
    "151b5f539d959ecf56c1750ec6dd9608f200d3e0a45a4ea5844b14425fe67f31",
];
const BPAY_BALANCE_BEFORE: i64 = 330_019_832_540;
const BPAY_BALANCE_AFTER: i64 = 330_019_756_532;
const ALCOR_BALANCE_BEFORE: i64 = 143_624_863;
const ALCOR_BALANCE_AFTER: i64 = 143_700_871;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "antelope_phase3_golden_{label}_{}_{}",
            std::process::id(),
            seq
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn telos_testnet_spec() -> ChainSpec {
    ChainSpec::from_toml_str(
        r#"
[network]
name = "telos-testnet"
chain_id = "1eaa0824707c8c16bd25145493bf062aecddfeb56c736f6ba6397f3195f33c9f"

[timing]
block_interval_ms = 500
epoch_ms = 946684800000
blocks_per_round = 12

[identity]
system_account = "eosio"
system_account_prefix = "eosio."
default_key_prefix = "EOS"

[extensions]
key_types = ["K1", "R1", "WA", "BLS"]
custom_intrinsics = []
custom_features = []
"#,
    )
    .expect("valid telos-testnet ChainSpec")
}

fn symbol_code_raw(sym: &str) -> u64 {
    let mut raw = 0u64;
    for (idx, b) in sym.bytes().enumerate() {
        raw |= u64::from(b) << (8 * idx);
    }
    raw
}

fn read_tlos_balance<B: FinalizedBackend>(state: &ChainState<B>, account: &str) -> Option<i64> {
    let code = well_known_name("eosio.token").as_u64();
    let scope = well_known_name(account).as_u64();
    let table = well_known_name("accounts").as_u64();
    let pk = symbol_code_raw("TLOS");
    let rec = state.kv_get(code, scope, table, pk).ok()??;
    if rec.value.len() < 8 {
        return None;
    }
    Some(i64::from_le_bytes(
        rec.value[0..8].try_into().expect("8 bytes"),
    ))
}

fn load_golden_fixtures() -> (PathBuf, Vec<u8>, Vec<u8>) {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures");
    let snap_gz = dir.join("telos_testnet_458494128_minimal.bin.gz");
    let blocks_json = dir.join("telos_testnet_blocks_458494129_458494130.json");
    let blocks_v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&blocks_json).expect("read blocks json"))
            .expect("parse blocks json");
    let raw_129 = hex::decode(blocks_v["block_458494129_hex"].as_str().unwrap()).unwrap();
    let raw_130 = hex::decode(blocks_v["block_458494130_hex"].as_str().unwrap()).unwrap();
    (snap_gz, raw_129, raw_130)
}

fn verify_golden_blocks<B: FinalizedBackend + Send>(
    ctrl: &mut SavannaChainController<B>,
    raw_129: &[u8],
    raw_130: &[u8],
    label: &str,
) -> Vec<u8> {
    assert_eq!(ctrl.head().block_num, 458_494_128, "{label}: initial head");
    assert_eq!(
        read_tlos_balance(ctrl.state(), "eosio.bpay"),
        Some(BPAY_BALANCE_BEFORE),
        "{label}: pre-block eosio.bpay balance"
    );
    assert_eq!(
        read_tlos_balance(ctrl.state(), "bp.alcor"),
        Some(ALCOR_BALANCE_BEFORE),
        "{label}: pre-block bp.alcor balance"
    );

    let res129 = ctrl
        .apply_block_detailed(raw_129)
        .unwrap_or_else(|e| panic!("{label}: block 458494129 failed: {e:?}"));
    assert_eq!(res129.outcome.block_num, GOLDEN_BLOCK_129_NUM);
    assert_eq!(res129.outcome.transactions_applied, 1);
    assert_eq!(res129.outcome.actions_executed, 5);
    assert!(res129.qc_verified);
    assert_eq!(
        res129.outcome.action_mroot.to_string(),
        GOLDEN_ACTION_MROOT_129,
        "{label}: action_mroot mismatch"
    );
    assert_eq!(
        res129.validation_mroot.to_string(),
        GOLDEN_VALIDATION_MROOT_129,
        "{label}: validation_mroot mismatch"
    );

    let blk129 = SignedBlock::from_fc_bytes(raw_129).unwrap();
    assert_eq!(
        blk129.signed_header.header.transaction_mroot.to_string(),
        GOLDEN_TX_MROOT
    );
    assert_eq!(res129.transaction_traces.len(), 1);
    assert_eq!(res129.transaction_traces[0].id.to_string(), GOLDEN_TX_ID);
    assert_eq!(
        res129.transaction_traces[0]
            .receipt
            .unwrap()
            .net_usage_words,
        VarUint32(13)
    );
    assert_eq!(res129.action_receipt_digests.len(), 5);
    for (idx, expected) in GOLDEN_ACTION_DIGESTS_129.iter().enumerate() {
        assert_eq!(
            res129.action_receipt_digests[idx].to_string(),
            *expected,
            "{label}: ActionReceipt digest #{idx} mismatch"
        );
    }

    assert_eq!(
        read_tlos_balance(ctrl.state(), "eosio.bpay"),
        Some(BPAY_BALANCE_AFTER),
        "{label}: post-block eosio.bpay balance"
    );
    assert_eq!(
        read_tlos_balance(ctrl.state(), "bp.alcor"),
        Some(ALCOR_BALANCE_AFTER),
        "{label}: post-block bp.alcor balance"
    );

    let res130 = ctrl
        .apply_block_detailed(raw_130)
        .unwrap_or_else(|e| panic!("{label}: block 458494130 failed: {e:?}"));
    assert_eq!(res130.outcome.block_num, GOLDEN_BLOCK_130_NUM);
    assert!(res130.qc_verified);
    assert_eq!(res130.outcome.last_irreversible_block_num, 458_494_128);
    assert_eq!(
        res130
            .outcome
            .finality_mroot_claim
            .expect("Savanna finality_mroot_claim")
            .to_string(),
        GOLDEN_VALIDATION_MROOT_129,
        "{label}: block 458494130 finality_mroot_claim mismatch"
    );
    assert_eq!(ctrl.head().block_num, GOLDEN_BLOCK_130_NUM);

    // Export complete post-block-#458,494,130 v8 snapshot bytes for cross-tier bit-exact comparison!
    let mut snap_buf = Vec::new();
    ctrl.state()
        .export_to_v8_snapshot_writer(&mut snap_buf)
        .expect("export post-block snapshot");
    snap_buf
}

// =============================================================================
// 1. Golden Real Blocks Across Mem(Wasmi) == Mdbx(Winch) == Mdbx(Lockstep) == Mdbx(Cranelift)
// =============================================================================

#[test]
fn golden_real_blocks_458494129_458494130_mdbx_winch_lockstep_and_cranelift_parity() {
    let (snap_gz, raw_129, raw_130) = load_golden_fixtures();

    // Baseline: MemBackend + Wasmi reference interpreter
    let mut mem_state = ChainState::new_in_memory(ReversibleLimits::default());
    mem_state
        .load_from_v8_snapshot(SnapshotInput::Path(&snap_gz))
        .unwrap();
    let mut mem_ctrl = SavannaChainController::from_chain_state_with_tier(
        telos_testnet_spec(),
        mem_state,
        ExecutionTier::Wasmi,
    )
    .unwrap();
    assert_eq!(mem_ctrl.execution_tier(), ExecutionTier::Wasmi);
    let mem_wasmi_snap = verify_golden_blocks(&mut mem_ctrl, &raw_129, &raw_130, "Mem+Wasmi");

    // Verify ALL 4 compiled / lockstep tiers on persistent MdbxBackend (`NoMetaSync`)!
    for tier in [
        ExecutionTier::Winch,
        ExecutionTier::Lockstep,
        ExecutionTier::Cranelift,
        ExecutionTier::Tiered,
    ] {
        let dir = TempDirGuard::new(tier.as_str());
        let cache_dir = dir.path().join("cranelift-cache");
        let mut mdbx_state = ChainState::open_mdbx(
            dir.path(),
            DurabilityMode::NoMetaSync,
            ReversibleLimits::default(),
        )
        .expect("open MdbxBackend");
        mdbx_state
            .load_from_v8_snapshot(SnapshotInput::Path(&snap_gz))
            .expect("load Telos v8 snapshot into MdbxBackend");

        let mut ctrl = SavannaChainController::from_chain_state_with_tier(
            telos_testnet_spec(),
            mdbx_state,
            tier,
        )
        .unwrap_or_else(|e| panic!("construct controller for Mdbx+{tier:?}: {e:?}"));
        if matches!(tier, ExecutionTier::Cranelift | ExecutionTier::Tiered) {
            ctrl.set_cranelift_cache_dir(cache_dir.clone())
                .expect("set cranelift cache dir");
            assert_eq!(ctrl.cranelift_cache_dir(), Some(cache_dir.as_path()));
        }
        assert_eq!(ctrl.execution_tier(), tier);

        let label = format!("Mdbx+{}", tier.as_str());
        let tier_snap = verify_golden_blocks(&mut ctrl, &raw_129, &raw_130, &label);

        // Byte-exact AND semantic v8 snapshot equivalence against Mem+Wasmi oracle!
        assert_eq!(
            tier_snap, mem_wasmi_snap,
            "{label}: post-block-#458494130 v8 snapshot MUST match Mem+Wasmi byte-for-byte!"
        );
        let diff = compare_snapshots(
            SnapshotSource::Bytes(&mem_wasmi_snap),
            SnapshotSource::Bytes(&tier_snap),
            CompareOptions::default(),
        )
        .unwrap();
        assert!(
            diff.is_equivalent(),
            "{label}: compare_snapshots reported diffs vs Mem+Wasmi: {diff:#?}"
        );

        let stats = ctrl.state().backend().ro_pool_stats();
        assert!(
            stats.txns_renewed > 0,
            "{label}: MdbxBackend must reuse pooled RO txns during real block execution: {stats:?}"
        );
    }
}

// =============================================================================
// 2. Failed Transaction Rollback & LIB Drop/Reopen Durability on MdbxBackend + Winch
// =============================================================================

#[test]
fn golden_real_block_mdbx_winch_rollback_and_lib_reopen_durability() {
    let (snap_gz, raw_129, raw_130) = load_golden_fixtures();
    let dir = TempDirGuard::new("winch_rollback_durability");

    {
        let mut state = ChainState::open_mdbx(
            dir.path(),
            DurabilityMode::NoMetaSync,
            ReversibleLimits::default(),
        )
        .unwrap();
        state
            .load_from_v8_snapshot(SnapshotInput::Path(&snap_gz))
            .unwrap();
        let mut ctrl = SavannaChainController::from_chain_state_with_tier(
            telos_testnet_spec(),
            state,
            ExecutionTier::Winch,
        )
        .unwrap();

        let pre_dgp = ctrl.state().get_dynamic_global_property().unwrap().unwrap();
        let pre_eosio_meta = ctrl
            .state()
            .get_account_metadata(well_known_name("eosio").as_u64())
            .unwrap()
            .unwrap();
        let pre_head = ctrl.head();

        // Corrupt `bp.alcor@bprewards` so `eosio::onblock` SUCCEEDS under Wasmtime Winch
        // (mutating `eosio` tables + `global_action_sequence`), then `eosio::claimrewards` FAILS!
        let alcor_u64 = well_known_name("bp.alcor").as_u64();
        let bprewards_u64 = well_known_name("bprewards").as_u64();
        let orig_perm = ctrl
            .state()
            .get_permission(alcor_u64, bprewards_u64)
            .unwrap()
            .unwrap();
        let mut broken_perm = orig_perm.clone();
        broken_perm.auth.threshold = 999;
        ctrl.state_mut().put_permission(&broken_perm).unwrap();

        assert!(
            ctrl.apply_block(&raw_129).is_err(),
            "unsatisfiable authority MUST fail block #458494129 under Winch + Mdbx"
        );
        assert_eq!(ctrl.head(), pre_head);
        assert_eq!(
            ctrl.state().get_dynamic_global_property().unwrap().unwrap(),
            pre_dgp,
            "eosio::onblock DGP mutations MUST roll back completely on Winch + Mdbx"
        );
        assert_eq!(
            ctrl.state()
                .get_account_metadata(well_known_name("eosio").as_u64())
                .unwrap()
                .unwrap(),
            pre_eosio_meta
        );
        assert_eq!(
            read_tlos_balance(ctrl.state(), "eosio.bpay"),
            Some(BPAY_BALANCE_BEFORE)
        );
        assert_eq!(
            read_tlos_balance(ctrl.state(), "bp.alcor"),
            Some(ALCOR_BALANCE_BEFORE)
        );

        // Restore valid permission, apply real blocks #458,494,129 -> #458,494,130 cleanly!
        ctrl.state_mut().put_permission(&orig_perm).unwrap();
        let _ = verify_golden_blocks(&mut ctrl, &raw_129, &raw_130, "Mdbx+Winch-retry");

        // Finalize block #458,494,129 WITHOUT manual `sync()` and drop immediately!
        ctrl.state_mut()
            .commit_irreversible(GOLDEN_BLOCK_129_NUM)
            .expect("commit block 458494129 irreversible in MdbxBackend");
    }

    // Reopen MdbxBackend cold and prove post-transfer TLOS balances from Block #458,494,129 survived!
    let reopened = ChainState::open_mdbx(
        dir.path(),
        DurabilityMode::NoMetaSync,
        ReversibleLimits::default(),
    )
    .expect("reopen MdbxBackend cold");
    assert_eq!(
        read_tlos_balance(&reopened, "eosio.bpay"),
        Some(BPAY_BALANCE_AFTER),
        "finalized Block #458494129 eosio.bpay balance MUST persist across cold MDBX reopen"
    );
    assert_eq!(
        read_tlos_balance(&reopened, "bp.alcor"),
        Some(ALCOR_BALANCE_AFTER),
        "finalized Block #458494129 bp.alcor balance MUST persist across cold MDBX reopen"
    );
}

// =============================================================================
// 3. `ExecutionTier` String Parsing & Round-Trip Invariants
// =============================================================================

#[test]
fn execution_tier_parsing_and_display_invariants() {
    for (name, expected) in [
        ("wasmi", ExecutionTier::Wasmi),
        ("winch", ExecutionTier::Winch),
        ("cranelift", ExecutionTier::Cranelift),
        ("tiered", ExecutionTier::Tiered),
        ("lockstep", ExecutionTier::Lockstep),
    ] {
        assert_eq!(expected.as_str(), name);
        assert_eq!(name.parse::<ExecutionTier>().unwrap(), expected);
    }
    assert!("invalid-tier".parse::<ExecutionTier>().is_err());
    assert!("".parse::<ExecutionTier>().is_err());
}
