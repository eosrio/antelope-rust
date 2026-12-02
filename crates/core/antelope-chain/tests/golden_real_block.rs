//! Golden Real Block end-to-end 5-layer consensus verification tests for `SavannaChainController`.
//!
//! Proves byte-exact parity with live `nodeos` (Spring `e6a99f68b`) on real signed
//! Telos Testnet Savanna blocks:
//! - Block `458,494,129`: executes real `eosio::onblock` (`443 KiB` `eosio` WASM) +
//!   real `eosio::claimrewards` (`bp.alcor@bprewards` linked permission) -> inline
//!   `eosio.token::transfer` (`7.6008 TLOS` `eosio.bpay -> bp.alcor`, `eosio@eosio.code`
//!   inline auth) + `eosio.bpay` & `bp.alcor` notifications (5 `ActionReceipt`s total).
//! - Block `458,494,130`: consecutive real signed Savanna block whose producer-signed &
//!   BLS12-381-finalized `header.action_mroot` (`bdaa542c...`) cryptographically commits
//!   to our computed `ActionReceipt` digests and `action_mroot` for block `458,494,129`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use antelope_chain::{ChainController, SavannaChainController, well_known_name};
use antelope_primitives::{ChainSpec, Checksum256, FcDecode, FcEncode, SignedBlock, VarUint32};
use antelope_state::backend::{DurabilityMode, FinalizedBackend, MemBackend, StorageWriteOp};
use antelope_state::keys::{SINGLETON_KEY, decode_primary_row_key, encode_table_key};
use antelope_state::store::{KeyValuePair, StateError};
use antelope_state::tables::StorageSlot;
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
    "68bc44de6fbde94ae33f9862d77faf87da2fec010fa41959c4c44801074c4a05", // eosio <= eosio::onblock
    "368cc9001890a9e91c99f0416a278a97dd6626ba5e1272808b08e0639bb9f8c6", // eosio <= eosio::claimrewards
    "693c89b3f74fd0e1d50a366826c4860f996c22fd1ca6f209eb18039d6ff6f11e", // eosio.token <= eosio.token::transfer
    "75a6a5f4ba3cd17d477aba24179279899eef6bdfa092383cbe33b19c4d0accdf", // eosio.bpay <= eosio.token::transfer
    "151b5f539d959ecf56c1750ec6dd9608f200d3e0a45a4ea5844b14425fe67f31", // bp.alcor <= eosio.token::transfer
];
const BPAY_BALANCE_BEFORE: i64 = 330_019_832_540; // 33,001,983.2540 TLOS
const BPAY_BALANCE_AFTER: i64 = 330_019_756_532; // 33,001,975.6532 TLOS (-7.6008 TLOS)
const ALCOR_BALANCE_BEFORE: i64 = 143_624_863; // 14,362.4863 TLOS
const ALCOR_BALANCE_AFTER: i64 = 143_700_871; // 14,370.0871 TLOS (+7.6008 TLOS)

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

/// Encodes an uppercase ASCII symbol code (`"TLOS"`) as its little-endian `u64` primary key.
fn symbol_code_raw(sym: &str) -> u64 {
    let mut raw = 0u64;
    for (idx, b) in sym.bytes().enumerate() {
        raw |= u64::from(b) << (8 * idx);
    }
    raw
}

/// Decodes an Antelope `asset` row (`int64_t amount` + `uint64_t symbol`) from `eosio.token::accounts`.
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

fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
}

fn verify_golden_blocks_on_controller<B: FinalizedBackend + Send>(
    ctrl: &mut SavannaChainController<B>,
    raw_129: &[u8],
    raw_130: &[u8],
) {
    assert_eq!(ctrl.head().block_num, 458_494_128);
    assert_eq!(
        read_tlos_balance(ctrl.state(), "eosio.bpay"),
        Some(BPAY_BALANCE_BEFORE)
    );
    assert_eq!(
        read_tlos_balance(ctrl.state(), "bp.alcor"),
        Some(ALCOR_BALANCE_BEFORE)
    );

    // Execute real signed Telos Testnet block #458,494,129 (`onblock` + `claimrewards` -> inline `transfer`).
    let res129 = ctrl
        .apply_block_detailed(raw_129)
        .expect("block 458494129 must verify cleanly");
    assert_eq!(res129.outcome.block_num, GOLDEN_BLOCK_129_NUM);
    assert_eq!(res129.outcome.transactions_applied, 1);
    assert_eq!(res129.outcome.actions_executed, 5);
    assert!(res129.qc_verified);
    assert_eq!(
        res129.outcome.action_mroot.to_string(),
        GOLDEN_ACTION_MROOT_129
    );
    assert_eq!(
        res129.validation_mroot.to_string(),
        GOLDEN_VALIDATION_MROOT_129
    );

    // Verify transaction ID, transaction_mroot, and all 5 ActionReceipt digests byte-for-byte!
    let blk129 = SignedBlock::from_fc_bytes(raw_129).expect("decode 458494129");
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
            "ActionReceipt digest #{idx} mismatch"
        );
    }

    // Verify exact post-block `eosio.token::accounts` balances (-7.6008 TLOS / +7.6008 TLOS).
    assert_eq!(
        read_tlos_balance(ctrl.state(), "eosio.bpay"),
        Some(BPAY_BALANCE_AFTER)
    );
    assert_eq!(
        read_tlos_balance(ctrl.state(), "bp.alcor"),
        Some(ALCOR_BALANCE_AFTER)
    );

    // Execute consecutive real signed block #458,494,130 whose producer-signed & BLS12-381-finalized
    // `header.action_mroot` commits cryptographically to block #458,494,129's `validation_mroot`!
    let res130 = ctrl
        .apply_block_detailed(raw_130)
        .expect("block 458494130 must verify block 458494129 finality_mroot_claim");
    assert_eq!(res130.outcome.block_num, GOLDEN_BLOCK_130_NUM);
    assert!(res130.qc_verified);
    assert_eq!(res130.outcome.last_irreversible_block_num, 458_494_128);
    assert_eq!(
        res130
            .outcome
            .finality_mroot_claim
            .expect("Savanna finality_mroot_claim")
            .to_string(),
        GOLDEN_VALIDATION_MROOT_129
    );
    assert_eq!(ctrl.head().block_num, GOLDEN_BLOCK_130_NUM);
}

#[test]
fn offline_ci_golden_real_block_458494129_five_layer_proof_mem_and_redb() {
    let dir = fixture_dir();
    let snap_gz = dir.join("telos_testnet_458494128_minimal.bin.gz");
    let blocks_json = dir.join("telos_testnet_blocks_458494129_458494130.json");

    // Enforce `< 500 KiB` CI fixture budget!
    let total_fixture_bytes = std::fs::metadata(&snap_gz).expect("minimal .bin.gz").len()
        + std::fs::metadata(&blocks_json).expect("blocks json").len();
    assert!(
        total_fixture_bytes < 500 * 1024,
        "offline CI fixture size {total_fixture_bytes} B exceeds 500 KiB limit"
    );

    let blocks_v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&blocks_json).expect("read blocks json"))
            .expect("parse blocks json");
    let raw_129 = hex::decode(blocks_v["block_458494129_hex"].as_str().unwrap()).unwrap();
    let raw_130 = hex::decode(blocks_v["block_458494130_hex"].as_str().unwrap()).unwrap();

    // 1. MemBackend end-to-end 5-layer Golden Real Block proof
    let mut mem_state = ChainState::new_in_memory(ReversibleLimits::default());
    let load_mem = mem_state
        .load_from_v8_snapshot(SnapshotInput::Path(&snap_gz))
        .expect("load minimal v8 snapshot into MemBackend");
    assert_eq!(load_mem.version, 8);
    assert_eq!(load_mem.head_block_num, Some(458_494_128));
    let mut mem_ctrl =
        SavannaChainController::from_chain_state(telos_testnet_spec(), mem_state).unwrap();
    verify_golden_blocks_on_controller(&mut mem_ctrl, &raw_129, &raw_130);

    // 2. Persistent RedbBackend (`redb 5.0`) end-to-end 5-layer Golden Real Block proof
    let tmp_db = std::env::temp_dir().join(format!(
        "antelope_golden_458494129_{}.redb",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&tmp_db);
    let mut redb_state = ChainState::open_redb(
        &tmp_db,
        DurabilityMode::Deferred,
        ReversibleLimits::default(),
    )
    .expect("open redb");
    redb_state
        .load_from_v8_snapshot(SnapshotInput::Path(&snap_gz))
        .expect("load minimal v8 snapshot into RedbBackend");
    let mut redb_ctrl =
        SavannaChainController::from_chain_state(telos_testnet_spec(), redb_state).unwrap();
    verify_golden_blocks_on_controller(&mut redb_ctrl, &raw_129, &raw_130);
    drop(redb_ctrl);
    let _ = std::fs::remove_file(&tmp_db);
}

#[test]
fn offline_ci_failed_transaction_rolls_back_all_state_cleanly() {
    let dir = fixture_dir();
    let snap_gz = dir.join("telos_testnet_458494128_minimal.bin.gz");
    let blocks_json = dir.join("telos_testnet_blocks_458494129_458494130.json");
    let blocks_v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&blocks_json).unwrap()).unwrap();
    let raw_129 = hex::decode(blocks_v["block_458494129_hex"].as_str().unwrap()).unwrap();

    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    state
        .load_from_v8_snapshot(SnapshotInput::Path(&snap_gz))
        .unwrap();
    let mut ctrl = SavannaChainController::from_chain_state(telos_testnet_spec(), state).unwrap();

    let pre_dgp = ctrl.state().get_dynamic_global_property().unwrap().unwrap();
    let pre_eosio_meta = ctrl
        .state()
        .get_account_metadata(well_known_name("eosio").as_u64())
        .unwrap()
        .unwrap();
    let pre_head = ctrl.head();

    // Tamper block #458,494,129's transaction receipt `net_usage_words` (from 13 -> 99) and
    // recompute `transaction_mroot`? No: keep header untouched first to prove tx-mroot rejection,
    // AND ALSO test a failing state-mutating tx after `eosio::onblock` has already mutated state!
    let mut bad_mroot_blk = SignedBlock::from_fc_bytes(&raw_129).unwrap();
    bad_mroot_blk.transactions[0].header.net_usage_words = VarUint32(99);
    let bad_mroot_bytes = bad_mroot_blk.to_fc_bytes().unwrap();
    assert!(ctrl.apply_block(&bad_mroot_bytes).is_err());

    // Tamper the block's `action_mroot` claim (Savanna finality_mroot_claim mismatch) -> rejected!
    let mut bad_claim_blk = SignedBlock::from_fc_bytes(&raw_129).unwrap();
    bad_claim_blk.signed_header.header.action_mroot = Checksum256([0xFFu8; 32]);
    let bad_claim_bytes = bad_claim_blk.to_fc_bytes().unwrap();
    assert!(ctrl.apply_block(&bad_claim_bytes).is_err());

    // Corrupt `bp.alcor`'s permission key in state so `eosio::onblock` SUCCEEDS and mutates
    // `global_action_sequence` + `eosio` contract tables, then `eosio::claimrewards` FAILS
    // signature/authority check -> Level 1 BlockSession + Level 2 Transaction RAII undo MUST
    // revert ALL of `eosio::onblock`'s mutations back to exact pre-block 458,494,128 state!
    let alcor_u64 = well_known_name("bp.alcor").as_u64();
    let bprewards_u64 = well_known_name("bprewards").as_u64();
    let orig_perm = ctrl
        .state()
        .get_permission(alcor_u64, bprewards_u64)
        .unwrap()
        .unwrap();
    let mut broken_perm = orig_perm.clone();
    broken_perm.auth.threshold = 999; // impossible threshold after onblock succeeds!
    ctrl.state_mut().put_permission(&broken_perm).unwrap();
    assert!(
        ctrl.apply_block(&raw_129).is_err(),
        "unsatisfiable authority must fail block after onblock runs"
    );

    // Prove EVERY state mutation from `eosio::onblock` rolled back byte-for-byte!
    assert_eq!(ctrl.head(), pre_head);
    assert_eq!(
        ctrl.state().get_dynamic_global_property().unwrap().unwrap(),
        pre_dgp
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

    // Restore `bp.alcor@bprewards` and confirm the exact same real block now succeeds
    // even when driven through the frozen `dyn ChainController` trait boundary!
    ctrl.state_mut().put_permission(&orig_perm).unwrap();
    let mut boxed: Box<dyn ChainController> = Box::new(ctrl);
    assert_eq!(
        boxed.snapshot_version(),
        antelope_snapshot::SnapshotVersion::V8
    );
    let ok = boxed
        .apply_block(&raw_129)
        .expect("restored block succeeds via dyn ChainController");
    assert_eq!(ok.block_num, GOLDEN_BLOCK_129_NUM);
    assert_eq!(ok.action_mroot.to_string(), GOLDEN_ACTION_MROOT_129);
    assert_eq!(ok.transactions_applied, 1);
    assert_eq!(ok.actions_executed, 5);
    assert_eq!(boxed.head().block_num, GOLDEN_BLOCK_129_NUM);
}

// =============================================================================
// Live Full-Snapshot 583-Block Replay + Minimal Offline Fixture Exporter
// =============================================================================

type TouchedMap = BTreeMap<(StorageSlot, Vec<u8>), Vec<u8>>;

struct TracingBackend {
    inner: MemBackend,
    recording: AtomicBool,
    touched: Mutex<TouchedMap>,
}

impl TracingBackend {
    fn new() -> Self {
        Self {
            inner: MemBackend::new(),
            recording: AtomicBool::new(false),
            touched: Mutex::new(BTreeMap::new()),
        }
    }

    fn set_recording(&self, enabled: bool) {
        self.recording.store(enabled, Ordering::SeqCst);
    }

    fn record(&self, slot: StorageSlot, key: &[u8], value: &[u8]) {
        if self.recording.load(Ordering::Relaxed) {
            self.touched
                .lock()
                .unwrap()
                .entry((slot, key.to_vec()))
                .or_insert_with(|| value.to_vec());
        }
    }

    fn snapshot_touched(&self) -> TouchedMap {
        self.touched.lock().unwrap().clone()
    }
}

impl FinalizedBackend for TracingBackend {
    fn get(&self, slot: StorageSlot, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        let res = self.inner.get(slot, key)?;
        if let Some(ref v) = res {
            self.record(slot, key, v);
        }
        Ok(res)
    }

    fn lower_bound(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        let res = self.inner.lower_bound(slot, target)?;
        if let Some(ref kv) = res {
            self.record(slot, &kv.0, &kv.1);
        }
        Ok(res)
    }

    fn upper_bound(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        let res = self.inner.upper_bound(slot, target)?;
        if let Some(ref kv) = res {
            self.record(slot, &kv.0, &kv.1);
        }
        Ok(res)
    }

    fn prev_before(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        let res = self.inner.prev_before(slot, target)?;
        if let Some(ref kv) = res {
            self.record(slot, &kv.0, &kv.1);
        }
        Ok(res)
    }

    fn prev_le(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        let res = self.inner.prev_le(slot, target)?;
        if let Some(ref kv) = res {
            self.record(slot, &kv.0, &kv.1);
        }
        Ok(res)
    }

    fn slot_len(&self, slot: StorageSlot) -> Result<u64, StateError> {
        self.inner.slot_len(slot)
    }

    fn disk_bytes(&self) -> u64 {
        self.inner.disk_bytes()
    }

    fn for_each_in_slot(
        &self,
        slot: StorageSlot,
        f: antelope_state::SlotVisitor<'_>,
    ) -> Result<(), StateError> {
        self.inner.for_each_in_slot(slot, f)
    }

    fn apply_batch(
        &self,
        ops: &[StorageWriteOp],
        durability_override: Option<DurabilityMode>,
    ) -> Result<(), StateError> {
        self.inner.apply_batch(ops, durability_override)
    }

    fn clear_all(&self) -> Result<(), StateError> {
        self.inner.clear_all()
    }

    fn sync(&self) -> Result<(), StateError> {
        self.inner.sync()
    }
}

fn find_local_snapshot(chain_substr: &str) -> Option<PathBuf> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("..")
        .join("data")
        .join("snapshots");
    let entries = std::fs::read_dir(&dir).ok()?;
    for entry in entries.flatten() {
        let p = entry.path();
        if let Some(name) = p.file_name().and_then(|n| n.to_str())
            && name.contains(chain_substr)
            && name.ends_with(".bin.zst")
        {
            return Some(p);
        }
    }
    None
}

#[test]
#[ignore = "requires local gitignored telos-testnet v8 snapshot and ANTELOPE_LIVE_BLOCKS_JSONL"]
fn live_telos_testnet_583_block_replay_through_real_token_transfer() {
    let snap_path =
        find_local_snapshot("telos-testnet").expect("missing local telos-testnet .bin.zst");
    let blocks_path = std::env::var("ANTELOPE_LIVE_BLOCKS_JSONL")
        .expect("set ANTELOPE_LIVE_BLOCKS_JSONL to consecutive blocks JSONL");
    let export_fixture = std::env::var("ANTELOPE_EXPORT_GOLDEN_FIXTURE").is_ok();

    let t0 = Instant::now();
    let mut state = ChainState::with_backend(TracingBackend::new(), ReversibleLimits::default());
    let summary = state
        .load_from_v8_snapshot(SnapshotInput::Path(&snap_path))
        .expect("load v8 snapshot");
    eprintln!(
        "[snapshot] loaded {} rows at head {:?} in {:.3}s",
        summary.total_rows_loaded,
        summary.head_block_num,
        t0.elapsed().as_secs_f64()
    );

    let mut ctrl =
        SavannaChainController::from_chain_state(telos_testnet_spec(), state).expect("bootstrap");

    let raw_lines = std::fs::read_to_string(&blocks_path).expect("read blocks jsonl");
    let mut blocks_applied = 0u32;
    let mut total_txs = 0u32;
    let mut total_actions = 0u32;
    let mut bs_128_bytes: Option<Vec<u8>> = None;
    let mut raw_129_saved = Vec::new();
    let mut raw_130_saved = Vec::new();
    let mut pre_129_singletons: Vec<(StorageSlot, Vec<u8>, Vec<u8>)> = Vec::new();
    let t_replay = Instant::now();

    for line in raw_lines.lines().filter(|l| !l.trim().is_empty()) {
        let v: serde_json::Value = serde_json::from_str(line).expect("parse jsonl line");
        let bn = v["block_num"].as_u64().expect("block_num") as u32;
        let hex_str = v["signed_block_hex"].as_str().expect("signed_block_hex");
        let raw_block = hex::decode(hex_str).expect("decode hex");

        if bn == GOLDEN_BLOCK_129_NUM {
            raw_129_saved = raw_block.clone();
            if export_fixture {
                // Flush all state through block #458,494,128 into finalized TracingBackend so
                // every read during blocks 458,494,129..=458,494,130 captures the exact
                // pre-block-458,494,129 state!
                ctrl.state_mut().commit_irreversible(458_494_128).unwrap();
                bs_128_bytes = Some(ctrl.encode_v8_block_state_bytes().unwrap());
                for slot in [
                    StorageSlot::GlobalProperty,
                    StorageSlot::ProtocolState,
                    StorageSlot::DynamicGlobalProperty,
                    StorageSlot::ResourceLimitsState,
                    StorageSlot::ResourceLimitsConfig,
                ] {
                    if let Some(val) = ctrl.state().backend().get(slot, &SINGLETON_KEY).unwrap() {
                        pre_129_singletons.push((slot, SINGLETON_KEY.to_vec(), val));
                    }
                }
                ctrl.state().backend().set_recording(true);
            }
        }
        if bn == GOLDEN_BLOCK_130_NUM {
            raw_130_saved = raw_block.clone();
        }

        let res = ctrl.apply_block_detailed(&raw_block).unwrap_or_else(|e| {
            panic!("block #{bn} failed after {blocks_applied} blocks: {e}");
        });
        blocks_applied += 1;
        total_txs += res.outcome.transactions_applied;
        total_actions += res.outcome.actions_executed;

        if bn == GOLDEN_BLOCK_129_NUM {
            assert_eq!(
                res.outcome.action_mroot.to_string(),
                GOLDEN_ACTION_MROOT_129
            );
            assert_eq!(
                res.validation_mroot.to_string(),
                GOLDEN_VALIDATION_MROOT_129
            );
            assert_eq!(
                read_tlos_balance(ctrl.state(), "eosio.bpay"),
                Some(BPAY_BALANCE_AFTER)
            );
            assert_eq!(
                read_tlos_balance(ctrl.state(), "bp.alcor"),
                Some(ALCOR_BALANCE_AFTER)
            );
        }
        if bn == GOLDEN_BLOCK_130_NUM && export_fixture {
            ctrl.state().backend().set_recording(false);
        }
    }

    eprintln!(
        "[DONE] Replayed {} real consecutive Telos Testnet Savanna blocks ({} txs, {} actions) in {:.3}s with ZERO mismatches!",
        blocks_applied,
        total_txs,
        total_actions,
        t_replay.elapsed().as_secs_f64()
    );
    assert_eq!(blocks_applied, 583);

    if export_fixture {
        let mut touched = ctrl.state().backend().snapshot_touched();
        // Ensure every single required singleton + exact block_state(458,494,128) is included.
        for (slot, k, v) in pre_129_singletons {
            touched.insert((slot, k), v);
        }
        touched.insert(
            (StorageSlot::BlockState, SINGLETON_KEY.to_vec()),
            bs_128_bytes.expect("bs_128_bytes"),
        );

        // Ensure every touched secondary-index lookup pulls in its primary row + TableId,
        // and every touched primary contract row pulls in its TableId!
        let mut extra: Vec<(StorageSlot, Vec<u8>, Vec<u8>)> = Vec::new();
        for (slot, key) in touched.keys() {
            match slot {
                StorageSlot::KeyValue
                | StorageSlot::Index64
                | StorageSlot::Index128
                | StorageSlot::Index256
                | StorageSlot::IndexDouble
                | StorageSlot::IndexLongDouble => {
                    if let Some((code, scope, table, _)) = decode_primary_row_key(key) {
                        let tk = encode_table_key(code, scope, table).to_vec();
                        if let Some(tv) = ctrl
                            .state()
                            .backend()
                            .inner
                            .get(StorageSlot::TableId, &tk)
                            .unwrap()
                        {
                            extra.push((StorageSlot::TableId, tk, tv));
                        }
                    }
                }
                StorageSlot::Index64BySecondary
                | StorageSlot::Index128BySecondary
                | StorageSlot::Index256BySecondary
                | StorageSlot::IndexDoubleBySecondary
                | StorageSlot::IndexLongDoubleBySecondary => {
                    // Secondary index keys have [code(8) | scope(8) | table(8) | sec(...) | pk(8)].
                    if key.len() >= 32 {
                        let code = u64::from_be_bytes(key[0..8].try_into().unwrap());
                        let scope = u64::from_be_bytes(key[8..16].try_into().unwrap());
                        let table = u64::from_be_bytes(key[16..24].try_into().unwrap());
                        let pk = u64::from_be_bytes(key[key.len() - 8..].try_into().unwrap());
                        let pslot = match slot {
                            StorageSlot::Index64BySecondary => StorageSlot::Index64,
                            StorageSlot::Index128BySecondary => StorageSlot::Index128,
                            StorageSlot::Index256BySecondary => StorageSlot::Index256,
                            StorageSlot::IndexDoubleBySecondary => StorageSlot::IndexDouble,
                            StorageSlot::IndexLongDoubleBySecondary => StorageSlot::IndexLongDouble,
                            _ => unreachable!(),
                        };
                        let pkey =
                            antelope_state::keys::encode_primary_row_key(code, scope, table, pk)
                                .to_vec();
                        if let Some(pv) = ctrl.state().backend().inner.get(pslot, &pkey).unwrap() {
                            extra.push((pslot, pkey, pv));
                        }
                        let tk = encode_table_key(code, scope, table).to_vec();
                        if let Some(tv) = ctrl
                            .state()
                            .backend()
                            .inner
                            .get(StorageSlot::TableId, &tk)
                            .unwrap()
                        {
                            extra.push((StorageSlot::TableId, tk, tv));
                        }
                    }
                }
                StorageSlot::Permission => {
                    if let Some(uv) = ctrl
                        .state()
                        .backend()
                        .inner
                        .get(StorageSlot::PermissionUsage, key)
                        .unwrap()
                    {
                        extra.push((StorageSlot::PermissionUsage, key.clone(), uv));
                    }
                }
                _ => {}
            }
        }
        // Skip Transaction rows during minimal export (458,494,129's tx is new; no old tx collides).
        for (slot, k, v) in extra {
            touched.entry((slot, k)).or_insert(v);
        }

        // Build clean minimal ChainState and export as a genuine Spring v8 `.bin.gz` snapshot!
        let mut ops = Vec::with_capacity(touched.len());
        for ((slot, key), value) in touched {
            if matches!(
                slot,
                StorageSlot::Transaction
                    | StorageSlot::TransactionByExpiration
                    | StorageSlot::Index64BySecondary
                    | StorageSlot::Index128BySecondary
                    | StorageSlot::Index256BySecondary
                    | StorageSlot::IndexDoubleBySecondary
                    | StorageSlot::IndexLongDoubleBySecondary
            ) {
                continue;
            }
            ops.push(StorageWriteOp::Put { slot, key, value });
        }
        let minimal = ChainState::new_in_memory(ReversibleLimits::default());
        minimal
            .backend()
            .apply_batch(&ops, Some(DurabilityMode::Deferred))
            .unwrap();

        let dir = fixture_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let snap_out = dir.join("telos_testnet_458494128_minimal.bin.gz");
        let exp = minimal.export_to_v8_snapshot_file(&snap_out).unwrap();
        let gz_size = std::fs::metadata(&snap_out).unwrap().len();

        let blocks_out = dir.join("telos_testnet_blocks_458494129_458494130.json");
        let payload = serde_json::json!({
            "chain": "telos-testnet",
            "chain_id": "1eaa0824707c8c16bd25145493bf062aecddfeb56c736f6ba6397f3195f33c9f",
            "pre_block_num": 458_494_128u32,
            "block_458494129_hex": hex::encode(&raw_129_saved),
            "block_458494130_hex": hex::encode(&raw_130_saved),
            "expected": {
                "tx_id": GOLDEN_TX_ID,
                "transaction_mroot": GOLDEN_TX_MROOT,
                "action_mroot_458494129": GOLDEN_ACTION_MROOT_129,
                "validation_mroot_458494129": GOLDEN_VALIDATION_MROOT_129,
                "action_digests_458494129": GOLDEN_ACTION_DIGESTS_129,
                "eosio_bpay_before": BPAY_BALANCE_BEFORE,
                "eosio_bpay_after": BPAY_BALANCE_AFTER,
                "bp_alcor_before": ALCOR_BALANCE_BEFORE,
                "bp_alcor_after": ALCOR_BALANCE_AFTER,
            }
        });
        std::fs::write(&blocks_out, serde_json::to_string_pretty(&payload).unwrap()).unwrap();
        let json_size = std::fs::metadata(&blocks_out).unwrap().len();

        eprintln!(
            "[EXPORTED] minimal v8 snapshot: {} rows, {} B uncompressed -> {} B gzipped; blocks JSON: {} B; TOTAL = {} B ({:.1} KiB)",
            exp.total_rows_written,
            exp.uncompressed_bytes,
            gz_size,
            json_size,
            gz_size + json_size,
            (gz_size + json_size) as f64 / 1024.0
        );
        // Verify the exported minimal snapshot immediately!
        assert!(
            gz_size + json_size < 500 * 1024,
            "exported fixture exceeds 500 KiB"
        );
    }
}
