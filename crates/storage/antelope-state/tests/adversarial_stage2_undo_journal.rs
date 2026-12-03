//! Independent Phase 2 Stage 2 adversarial stress suite for `antelope-state`'s
//! 3-level nested undo journal (`Block -> ScheduledTx -> Transaction`).
//!
//! Derived strictly from Antelope/Spring chainbase undo semantics (`Block`,
//! `ScheduledTx`, `Transaction` nesting, primary + 5 secondary contract table
//! indexes, IEEE-754 `-0.0 == +0.0` float key ordering with raw bit
//! preservation, and `MemBackend` vs `RedbBackend` commit parity).
//!
//! Exercises:
//! 1. 1,200+ nested `Block -> ScheduledTx -> Transaction` squashes, explicit
//!    `.undo()`s, RAII `Drop` rollbacks, `abort_block`, `pop_reversible_block`,
//!    and `commit_irreversible` verified lockstep against an independent
//!    clone-based `ShadowDb` oracle on BOTH `MemBackend` and `RedbBackend`
//!    (`0` diffs across all 34 `StorageSlot`s AND exported v8 snapshots).
//! 2. IEEE-754 `-0.0` vs `+0.0` float64 & float128 secondary-index mutations
//!    across 3-level nested squashes/rollbacks, proving raw sign-bit restoration
//!    and zero ghost auxiliary keys, plus NaN rejection without session corruption.
//! 3. Classic flat-reusable-journal hazards: repeated same-key mutate/delete/
//!    reinsert within one frame, inner-squash-then-outer-undo, outer-delete-
//!    inner-reinsert-squash-outer-undo, sibling transaction buffer reuse, empty
//!    nested sessions, and unclosed-inner-session commit guard.
//! 4. Tight-RAM WAL spillover + fork rollback (`pop_reversible_block`) across
//!    the hot/WAL boundary interleaved with nested undo/squash, matching
//!    `MemBackend` and disk-reopened `RedbBackend` with `0` diffs.

use std::collections::BTreeMap;

use antelope_primitives::Checksum256;
use antelope_snapshot::{CompareOptions, SnapshotSource, compare_snapshots};
use antelope_softfloat::i64_to_f128;
use antelope_state::backend::{DurabilityMode, FinalizedBackend};
use antelope_state::tables::{NUM_STORAGE_SLOTS, StorageSlot};
use antelope_state::types::{
    AccountRow, BlockHeader, BlockRef, BlockStateDataV8, BlockStateV8, ChainConfig,
    DynamicGlobalPropertyRow, ElasticLimitParameters, FinalityCore, FinalizerAuthority,
    FinalizerPolicy, GeneratedTransactionRow, GlobalPropertyRow, ProposerPolicy, ProtocolStateRow,
    QcLink, Ratio, ResourceLimitsConfigRow, ResourceLimitsStateRow, UsageAccumulator, WasmConfig,
};
use antelope_state::{
    ChainState, Float64Key, Float128Key, Key256, ReversibleLimits, StateError, StateStore,
    UndoLevel, UndoSession,
};
use tempfile::TempDir;

// =============================================================================
// Deterministic PRNG (xorshift64*) & Helpers
// =============================================================================

#[derive(Clone, Copy)]
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn range(&mut self, upper: usize) -> usize {
        (self.next_u64() as usize) % upper
    }

    fn chance(&mut self, num: u64, den: u64) -> bool {
        (self.next_u64() % den) < num
    }
}

fn block_id_for(num: u32, fork_tag: u8) -> Checksum256 {
    let mut raw = [0u8; 32];
    raw[..4].copy_from_slice(&num.to_be_bytes());
    raw[4] = fork_tag;
    raw[31] = (num & 0xff) as u8;
    Checksum256::from_bytes(raw)
}

fn f64_pos_zero() -> Float64Key {
    Float64Key::from_bits(0x0000_0000_0000_0000).expect("+0.0 f64")
}

fn f64_neg_zero() -> Float64Key {
    Float64Key::from_bits(0x8000_0000_0000_0000).expect("-0.0 f64")
}

fn f128_pos_zero() -> Float128Key {
    Float128Key::from_bytes([0u8; 16]).expect("+0.0 f128")
}

fn f128_neg_zero() -> Float128Key {
    let mut b = [0u8; 16];
    b[15] = 0x80;
    Float128Key::from_bytes(b).expect("-0.0 f128")
}

fn f128_from_i64(v: i64) -> Float128Key {
    Float128Key::from_f128_bits(i64_to_f128(v)).expect("finite f128")
}

fn seed_minimal_v8_singletons<B: FinalizedBackend>(state: &mut ChainState<B>, head_num: u32) {
    let block_id = *block_id_for(head_num, 0).as_bytes();
    let bs = BlockStateDataV8 {
        legacy: None,
        savanna: Some(BlockStateV8 {
            block_id,
            header: BlockHeader {
                timestamp: 1_500_000 + head_num,
                producer: 111,
                confirmed: 0,
                previous: [0x11u8; 32],
                transaction_mroot: [0x22u8; 32],
                action_mroot: [0x33u8; 32],
                schedule_version: 1,
                new_producers: None,
                header_extensions: vec![],
            },
            activated_protocol_features: Some(vec![[0xABu8; 32]]),
            core: FinalityCore {
                links: vec![QcLink {
                    source_block_num: head_num,
                    target_block_num: head_num.saturating_sub(1),
                    is_link_strong: true,
                }],
                refs: vec![BlockRef {
                    block_id,
                    timestamp: 1_500_000 + head_num,
                    finality_digest: [0x44u8; 32],
                    active_policy_generation: 1,
                    pending_policy_generation: 1,
                }],
                genesis_timestamp: 1_000_000,
            },
            active_finalizer_policy: Some(FinalizerPolicy {
                generation: 1,
                threshold: 1,
                finalizers: vec![FinalizerAuthority {
                    description: "fin1".to_owned(),
                    weight: 1,
                    public_key: [0x55u8; 96],
                }],
            }),
            active_proposer_policy: Some(ProposerPolicy::default()),
            latest_proposed_proposer_policy: None,
            latest_pending_proposer_policy: None,
            proposed_finalizer_policies: vec![],
            pending_finalizer_policy: None,
            latest_qc_claim_block_active_finalizer_policy: Some(FinalizerPolicy {
                generation: 1,
                threshold: 1,
                finalizers: vec![FinalizerAuthority {
                    description: "fin1".to_owned(),
                    weight: 1,
                    public_key: [0x55u8; 96],
                }],
            }),
            finalizer_policy_generation: 1,
            last_pending_finalizer_policy_digest: [0u8; 32],
            last_pending_finalizer_policy_start_timestamp: 0,
            valid: None,
        }),
    };
    state.put_block_state(&bs).unwrap();
    state
        .put_global_property(&GlobalPropertyRow {
            proposed_schedule_block_num: None,
            proposed_schedule: Default::default(),
            configuration: ChainConfig {
                max_block_net_usage: 1_048_576,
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
            chain_id: [0x33u8; 32],
            wasm_configuration: WasmConfig::default(),
        })
        .unwrap();
    state
        .put_dynamic_global_property(&DynamicGlobalPropertyRow {
            global_action_sequence: 0,
        })
        .unwrap();
    state
        .put_protocol_state(&ProtocolStateRow {
            activated_protocol_features: vec![],
            preactivated_protocol_features: vec![],
            whitelisted_intrinsics: vec![],
            num_supported_key_types: 3,
        })
        .unwrap();
    state
        .put_resource_limits_state(&ResourceLimitsStateRow {
            average_block_net_usage: UsageAccumulator {
                last_ordinal: 0,
                value_ex: 0,
                consumed: 0,
            },
            average_block_cpu_usage: UsageAccumulator {
                last_ordinal: 0,
                value_ex: 0,
                consumed: 0,
            },
            pending_net_usage: 0,
            pending_cpu_usage: 0,
            total_net_weight: 1_000,
            total_cpu_weight: 1_000,
            total_ram_bytes: 1_000_000,
            virtual_net_limit: 1_048_576,
            virtual_cpu_limit: 200_000,
        })
        .unwrap();
    state
        .put_resource_limits_config(&ResourceLimitsConfigRow {
            cpu_limit_parameters: ElasticLimitParameters {
                target: 20_000,
                max: 200_000,
                periods: 60,
                max_multiplier: 1_000,
                contract_rate: Ratio {
                    numerator: 99,
                    denominator: 100,
                },
                expand_rate: Ratio {
                    numerator: 1_000,
                    denominator: 999,
                },
            },
            net_limit_parameters: ElasticLimitParameters {
                target: 100_000,
                max: 1_048_576,
                periods: 60,
                max_multiplier: 1_000,
                contract_rate: Ratio {
                    numerator: 99,
                    denominator: 100,
                },
                expand_rate: Ratio {
                    numerator: 1_000,
                    denominator: 999,
                },
            },
            account_cpu_usage_average_window: 172_800,
            account_net_usage_average_window: 172_800,
        })
        .unwrap();
}

/// Dumps EVERY physical `StorageSlot` (`0..NUM_STORAGE_SLOTS`) from `ChainState`
/// and asserts `MemBackend` and `RedbBackend` are byte-for-byte identical.
fn assert_all_34_slots_identical<B1: FinalizedBackend, B2: FinalizedBackend>(
    a: &ChainState<B1>,
    b: &ChainState<B2>,
    label: &str,
) {
    for raw in 0..NUM_STORAGE_SLOTS {
        let slot = StorageSlot::from_u8(raw as u8).expect("valid StorageSlot");
        let mut rows_a = Vec::new();
        let mut rows_b = Vec::new();
        a.for_each_merged_in_slot(slot, |k, v| {
            rows_a.push((k.to_vec(), v.to_vec()));
            Ok(())
        })
        .unwrap();
        b.for_each_merged_in_slot(slot, |k, v| {
            rows_b.push((k.to_vec(), v.to_vec()));
            Ok(())
        })
        .unwrap();
        assert_eq!(
            rows_a,
            rows_b,
            "{label}: mismatch between backends in slot {slot:?} (a={} rows, b={} rows)",
            rows_a.len(),
            rows_b.len()
        );
    }
}

// =============================================================================
// Independent Clone-Based Shadow Oracle (`ShadowDb`)
// =============================================================================
//
// Intentionally trivial and obviously correct: each undo frame simply clones
// the entire state map, and rollback swaps the clone back. Any discrepancy
// between `ShadowDb` and `ChainState` exposes a real undo-journal bug!

type TableKey = (u64, u64, u64);
type RowKey = (u64, u64, u64, u64);
type KvMap = BTreeMap<RowKey, (u64, Vec<u8>)>;
type IdxMap<K> = BTreeMap<RowKey, (u64, K)>;
type AccountMap = BTreeMap<u64, (u32, Vec<u8>)>;
type GtoMap = BTreeMap<[u8; 32], (u64, u128, Vec<u8>)>;

#[derive(Clone, Default)]
struct ShadowState {
    kv: KvMap,
    idx64: IdxMap<u64>,
    idx128: IdxMap<u128>,
    idx256: IdxMap<Key256>,
    idx_double: IdxMap<Float64Key>,
    idx_long_double: IdxMap<Float128Key>,
    accounts: AccountMap,
    gtos: GtoMap,
    global_action_seq: u64,
}

impl ShadowState {
    fn table_row_count(&self, code: u64, scope: u64, table: u64) -> u32 {
        let count_map = |iter: Box<dyn Iterator<Item = &(u64, u64, u64, u64)> + '_>| -> usize {
            iter.filter(|&&(c, s, t, _)| c == code && s == scope && t == table)
                .count()
        };
        let total = count_map(Box::new(self.kv.keys()))
            + count_map(Box::new(self.idx64.keys()))
            + count_map(Box::new(self.idx128.keys()))
            + count_map(Box::new(self.idx256.keys()))
            + count_map(Box::new(self.idx_double.keys()))
            + count_map(Box::new(self.idx_long_double.keys()));
        total as u32
    }

    fn verify_against<B: FinalizedBackend>(
        &self,
        state: &ChainState<B>,
        tables: &[TableKey],
        pks: &[u64],
        accounts: &[u64],
        gto_ids: &[[u8; 32]],
        context: &str,
    ) {
        // 1. Dynamic global action sequence
        let actual_seq = state
            .get_dynamic_global_property()
            .unwrap()
            .map_or(0, |d| d.global_action_sequence);
        assert_eq!(
            actual_seq, self.global_action_seq,
            "{context}: global_action_sequence mismatch"
        );

        // 2. Accounts
        for &acct in accounts {
            let expected = self.accounts.get(&acct);
            let actual = state.get_account(acct).unwrap();
            match (expected, actual) {
                (None, None) => {}
                (Some((cd, abi)), Some(row)) => {
                    assert_eq!(row.creation_date, *cd, "{context}: account {acct} cd");
                    assert_eq!(&row.abi, abi, "{context}: account {acct} abi");
                }
                (e, a) => {
                    panic!("{context}: account {acct} presence mismatch: exp={e:?} act={a:?}")
                }
            }
        }

        // 3. Generated transactions + secondary `(sender, sender_id)` lookup
        for &tid in gto_ids {
            let expected = self.gtos.get(&tid);
            let actual = state.get_generated_transaction(&tid).unwrap();
            match (expected, actual) {
                (None, None) => {}
                (Some((sender, sender_id, payload)), Some(row)) => {
                    assert_eq!(row.sender, *sender, "{context}: gto sender");
                    assert_eq!(row.sender_id, *sender_id, "{context}: gto sender_id");
                    assert_eq!(&row.packed_trx, payload, "{context}: gto payload");
                    let by_sid = state
                        .get_generated_transaction_by_sender_id(*sender, *sender_id)
                        .unwrap()
                        .expect("gto must be indexed by (sender, sender_id)");
                    assert_eq!(by_sid.trx_id, tid, "{context}: gto by_sender_id trx_id");
                }
                (e, a) => panic!("{context}: gto {tid:?} mismatch: exp={e:?} act={a:?}"),
            }
        }

        // 4. All contract tables: table_id counts, primary KV, and all 5 secondary indexes
        //    (both point lookup AND full ordered secondary traversal to detect orphan keys!).
        for &(code, scope, table) in tables {
            let exp_count = self.table_row_count(code, scope, table);
            let tid_row = state.get_table_id(code, scope, table).unwrap();
            if exp_count == 0 {
                assert!(
                    tid_row.is_none(),
                    "{context}: table_id ({code},{scope},{table}) must be removed when count == 0, got {tid_row:?}"
                );
            } else {
                let row = tid_row.unwrap_or_else(|| {
                    panic!(
                        "{context}: table_id ({code},{scope},{table}) missing for count {exp_count}"
                    )
                });
                assert_eq!(
                    row.count, exp_count,
                    "{context}: table_id ({code},{scope},{table}) count mismatch"
                );
            }

            // Primary KV point check + ordered scan
            for &pk in pks {
                let exp = self.kv.get(&(code, scope, table, pk));
                let act = state.kv_get(code, scope, table, pk).unwrap();
                match (exp, act) {
                    (None, None) => {}
                    (Some((payer, val)), Some(rec)) => {
                        assert_eq!(rec.payer, *payer, "{context}: kv payer pk={pk}");
                        assert_eq!(&rec.value, val, "{context}: kv value pk={pk}");
                    }
                    (e, a) => {
                        panic!("{context}: kv ({code},{scope},{table},{pk}) exp={e:?} act={a:?}")
                    }
                }
            }

            // idx64: primary check + full forward secondary traversal
            let mut exp_i64_sorted: Vec<(u64, u64)> = self
                .idx64
                .iter()
                .filter(|&(&(c, s, t, _), _)| c == code && s == scope && t == table)
                .map(|(&(_, _, _, pk), &(_, sec))| (sec, pk))
                .collect();
            exp_i64_sorted.sort();
            let mut act_i64_sorted = Vec::new();
            let mut cur = state.idx64_lowerbound(code, scope, table, 0).unwrap();
            while let Some((pk, sec)) = cur {
                act_i64_sorted.push((sec, pk));
                let rec = state
                    .idx64_find_primary(code, scope, table, pk)
                    .unwrap()
                    .expect("idx64 primary must exist for secondary entry");
                assert_eq!(rec.secondary_key, sec);
                cur = state.idx64_next(code, scope, table, sec, pk).unwrap();
            }
            assert_eq!(
                act_i64_sorted, exp_i64_sorted,
                "{context}: idx64 secondary scan mismatch for ({code},{scope},{table})"
            );

            // idx128: full forward secondary traversal
            let mut exp_i128_sorted: Vec<(u128, u64)> = self
                .idx128
                .iter()
                .filter(|&(&(c, s, t, _), _)| c == code && s == scope && t == table)
                .map(|(&(_, _, _, pk), &(_, sec))| (sec, pk))
                .collect();
            exp_i128_sorted.sort();
            let mut act_i128_sorted = Vec::new();
            let mut cur = state.idx128_lowerbound(code, scope, table, 0).unwrap();
            while let Some((pk, sec)) = cur {
                act_i128_sorted.push((sec, pk));
                let rec = state
                    .idx128_find_primary(code, scope, table, pk)
                    .unwrap()
                    .expect("idx128 primary must exist");
                assert_eq!(rec.secondary_key, sec);
                cur = state.idx128_next(code, scope, table, sec, pk).unwrap();
            }
            assert_eq!(
                act_i128_sorted, exp_i128_sorted,
                "{context}: idx128 secondary scan mismatch for ({code},{scope},{table})"
            );

            // idx256: full forward secondary traversal
            let mut exp_i256_sorted: Vec<([u8; 32], u64)> = self
                .idx256
                .iter()
                .filter(|&(&(c, s, t, _), _)| c == code && s == scope && t == table)
                .map(|(&(_, _, _, pk), &(_, sec))| (sec.to_sortable_bytes(), pk))
                .collect();
            exp_i256_sorted.sort();
            let mut act_i256_sorted = Vec::new();
            let mut cur = state
                .idx256_lowerbound(code, scope, table, Key256([0, 0]))
                .unwrap();
            while let Some((pk, sec)) = cur {
                act_i256_sorted.push((sec.to_sortable_bytes(), pk));
                let rec = state
                    .idx256_find_primary(code, scope, table, pk)
                    .unwrap()
                    .expect("idx256 primary must exist");
                assert_eq!(rec.secondary_key, sec);
                cur = state.idx256_next(code, scope, table, sec, pk).unwrap();
            }
            assert_eq!(
                act_i256_sorted, exp_i256_sorted,
                "{context}: idx256 secondary scan mismatch for ({code},{scope},{table})"
            );

            // idx_double: full forward secondary traversal + raw IEEE-754 bit equality!
            let mut exp_dbl_sorted: Vec<([u8; 8], u64, u64)> = self
                .idx_double
                .iter()
                .filter(|&(&(c, s, t, _), _)| c == code && s == scope && t == table)
                .map(|(&(_, _, _, pk), &(_, sec))| (sec.to_sortable_bytes(), pk, sec.to_bits()))
                .collect();
            exp_dbl_sorted.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
            let mut act_dbl_sorted = Vec::new();
            let min_f64 = Float64Key::new(f64::NEG_INFINITY).unwrap();
            let mut cur = state
                .idx_double_lowerbound(code, scope, table, min_f64)
                .unwrap();
            while let Some((pk, sec)) = cur {
                act_dbl_sorted.push((sec.to_sortable_bytes(), pk, sec.to_bits()));
                let rec = state
                    .idx_double_find_primary(code, scope, table, pk)
                    .unwrap()
                    .expect("idx_double primary must exist");
                assert_eq!(
                    rec.secondary_key.to_bits(),
                    sec.to_bits(),
                    "{context}: idx_double raw bits mismatch between primary & secondary"
                );
                cur = state.idx_double_next(code, scope, table, sec, pk).unwrap();
            }
            assert_eq!(
                act_dbl_sorted, exp_dbl_sorted,
                "{context}: idx_double secondary scan mismatch for ({code},{scope},{table})"
            );

            // idx_long_double: full forward secondary traversal + raw 16-byte bit equality!
            let mut exp_ldbl_sorted: Vec<([u8; 16], u64, [u8; 16])> = self
                .idx_long_double
                .iter()
                .filter(|&(&(c, s, t, _), _)| c == code && s == scope && t == table)
                .map(|(&(_, _, _, pk), &(_, sec))| (sec.to_sortable_bytes(), pk, sec.to_bytes()))
                .collect();
            exp_ldbl_sorted.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
            let mut act_ldbl_sorted = Vec::new();
            let mut neg_inf_f128 = [0u8; 16];
            neg_inf_f128[14] = 0xff;
            neg_inf_f128[15] = 0xff;
            let min_f128 = Float128Key::from_bytes(neg_inf_f128).unwrap();
            let mut cur = state
                .idx_long_double_lowerbound(code, scope, table, min_f128)
                .unwrap();
            while let Some((pk, sec)) = cur {
                act_ldbl_sorted.push((sec.to_sortable_bytes(), pk, sec.to_bytes()));
                let rec = state
                    .idx_long_double_find_primary(code, scope, table, pk)
                    .unwrap()
                    .expect("idx_long_double primary must exist");
                assert_eq!(
                    rec.secondary_key.to_bytes(),
                    sec.to_bytes(),
                    "{context}: idx_long_double raw bits mismatch between primary & secondary"
                );
                cur = state
                    .idx_long_double_next(code, scope, table, sec, pk)
                    .unwrap();
            }
            assert_eq!(
                act_ldbl_sorted, exp_ldbl_sorted,
                "{context}: idx_long_double secondary scan mismatch for ({code},{scope},{table})"
            );
        }
    }
}

#[derive(Clone)]
enum MutationOp {
    KvUpsert {
        tbl: TableKey,
        pk: u64,
        payer: u64,
        val: Vec<u8>,
    },
    KvRemove {
        tbl: TableKey,
        pk: u64,
    },
    Idx64Upsert {
        tbl: TableKey,
        pk: u64,
        payer: u64,
        sec: u64,
    },
    Idx64Remove {
        tbl: TableKey,
        pk: u64,
    },
    Idx128Upsert {
        tbl: TableKey,
        pk: u64,
        payer: u64,
        sec: u128,
    },
    Idx128Remove {
        tbl: TableKey,
        pk: u64,
    },
    Idx256Upsert {
        tbl: TableKey,
        pk: u64,
        payer: u64,
        sec: Key256,
    },
    Idx256Remove {
        tbl: TableKey,
        pk: u64,
    },
    IdxDoubleUpsert {
        tbl: TableKey,
        pk: u64,
        payer: u64,
        sec: Float64Key,
    },
    IdxDoubleRemove {
        tbl: TableKey,
        pk: u64,
    },
    IdxLongDoubleUpsert {
        tbl: TableKey,
        pk: u64,
        payer: u64,
        sec: Float128Key,
    },
    IdxLongDoubleRemove {
        tbl: TableKey,
        pk: u64,
    },
    PutAccount {
        name: u64,
        creation_date: u32,
        abi: Vec<u8>,
    },
    PutGto {
        trx_id: [u8; 32],
        sender: u64,
        sender_id: u128,
        payload: Vec<u8>,
    },
    DeleteGto {
        trx_id: [u8; 32],
    },
    BumpActionSeq,
}

fn gen_random_op(
    rng: &mut Rng,
    tables: &[TableKey],
    pks: &[u64],
    accounts: &[u64],
    gto_ids: &[[u8; 32]],
) -> MutationOp {
    let tbl = tables[rng.range(tables.len())];
    let pk = pks[rng.range(pks.len())];
    let payer = accounts[rng.range(accounts.len())];
    let float64_pool = [
        f64_neg_zero(),
        f64_pos_zero(),
        Float64Key::new(-100.5).unwrap(),
        Float64Key::new(-0.25).unwrap(),
        Float64Key::new(0.25).unwrap(),
        Float64Key::new(42.0).unwrap(),
        Float64Key::new(1e12).unwrap(),
    ];
    let float128_pool = [
        f128_neg_zero(),
        f128_pos_zero(),
        f128_from_i64(-100),
        f128_from_i64(-1),
        f128_from_i64(1),
        f128_from_i64(42),
        f128_from_i64(999_999),
    ];

    match rng.range(16) {
        0 | 1 => {
            let len = (rng.next_u64() % 24) as usize + 1;
            let byte = (rng.next_u64() & 0xff) as u8;
            MutationOp::KvUpsert {
                tbl,
                pk,
                payer,
                val: vec![byte; len],
            }
        }
        2 => MutationOp::KvRemove { tbl, pk },
        3 => MutationOp::Idx64Upsert {
            tbl,
            pk,
            payer,
            sec: rng.next_u64() % 7,
        },
        4 => MutationOp::Idx64Remove { tbl, pk },
        5 => MutationOp::Idx128Upsert {
            tbl,
            pk,
            payer,
            sec: u128::from(rng.next_u64() % 9) << 64 | u128::from(rng.next_u64() % 5),
        },
        6 => MutationOp::Idx128Remove { tbl, pk },
        7 => MutationOp::Idx256Upsert {
            tbl,
            pk,
            payer,
            sec: Key256([
                u128::from(rng.next_u64() % 5),
                u128::from(rng.next_u64() % 7),
            ]),
        },
        8 => MutationOp::Idx256Remove { tbl, pk },
        9 => MutationOp::IdxDoubleUpsert {
            tbl,
            pk,
            payer,
            sec: float64_pool[rng.range(float64_pool.len())],
        },
        10 => MutationOp::IdxDoubleRemove { tbl, pk },
        11 => MutationOp::IdxLongDoubleUpsert {
            tbl,
            pk,
            payer,
            sec: float128_pool[rng.range(float128_pool.len())],
        },
        12 => MutationOp::IdxLongDoubleRemove { tbl, pk },
        13 => MutationOp::PutAccount {
            name: payer,
            creation_date: (rng.next_u64() % 100_000) as u32,
            abi: vec![(rng.next_u64() & 0xff) as u8; (rng.next_u64() % 8) as usize],
        },
        14 => {
            let idx = rng.range(gto_ids.len());
            if rng.chance(2, 3) {
                MutationOp::PutGto {
                    trx_id: gto_ids[idx],
                    sender: accounts[idx % accounts.len()],
                    sender_id: (idx as u128) + 1000,
                    payload: vec![idx as u8; 6],
                }
            } else {
                MutationOp::DeleteGto {
                    trx_id: gto_ids[idx],
                }
            }
        }
        _ => MutationOp::BumpActionSeq,
    }
}

fn apply_op_shadow(shadow: &mut ShadowState, op: &MutationOp) {
    match op {
        MutationOp::KvUpsert {
            tbl: (c, s, t),
            pk,
            payer,
            val,
        } => {
            shadow.kv.insert((*c, *s, *t, *pk), (*payer, val.clone()));
        }
        MutationOp::KvRemove { tbl: (c, s, t), pk } => {
            shadow.kv.remove(&(*c, *s, *t, *pk));
        }
        MutationOp::Idx64Upsert {
            tbl: (c, s, t),
            pk,
            payer,
            sec,
        } => {
            shadow.idx64.insert((*c, *s, *t, *pk), (*payer, *sec));
        }
        MutationOp::Idx64Remove { tbl: (c, s, t), pk } => {
            shadow.idx64.remove(&(*c, *s, *t, *pk));
        }
        MutationOp::Idx128Upsert {
            tbl: (c, s, t),
            pk,
            payer,
            sec,
        } => {
            shadow.idx128.insert((*c, *s, *t, *pk), (*payer, *sec));
        }
        MutationOp::Idx128Remove { tbl: (c, s, t), pk } => {
            shadow.idx128.remove(&(*c, *s, *t, *pk));
        }
        MutationOp::Idx256Upsert {
            tbl: (c, s, t),
            pk,
            payer,
            sec,
        } => {
            shadow.idx256.insert((*c, *s, *t, *pk), (*payer, *sec));
        }
        MutationOp::Idx256Remove { tbl: (c, s, t), pk } => {
            shadow.idx256.remove(&(*c, *s, *t, *pk));
        }
        MutationOp::IdxDoubleUpsert {
            tbl: (c, s, t),
            pk,
            payer,
            sec,
        } => {
            shadow.idx_double.insert((*c, *s, *t, *pk), (*payer, *sec));
        }
        MutationOp::IdxDoubleRemove { tbl: (c, s, t), pk } => {
            shadow.idx_double.remove(&(*c, *s, *t, *pk));
        }
        MutationOp::IdxLongDoubleUpsert {
            tbl: (c, s, t),
            pk,
            payer,
            sec,
        } => {
            shadow
                .idx_long_double
                .insert((*c, *s, *t, *pk), (*payer, *sec));
        }
        MutationOp::IdxLongDoubleRemove { tbl: (c, s, t), pk } => {
            shadow.idx_long_double.remove(&(*c, *s, *t, *pk));
        }
        MutationOp::PutAccount {
            name,
            creation_date,
            abi,
        } => {
            shadow.accounts.insert(*name, (*creation_date, abi.clone()));
        }
        MutationOp::PutGto {
            trx_id,
            sender,
            sender_id,
            payload,
        } => {
            shadow
                .gtos
                .insert(*trx_id, (*sender, *sender_id, payload.clone()));
        }
        MutationOp::DeleteGto { trx_id } => {
            shadow.gtos.remove(trx_id);
        }
        MutationOp::BumpActionSeq => {
            shadow.global_action_seq += 1;
        }
    }
}

fn apply_op_state<B: FinalizedBackend>(state: &mut ChainState<B>, op: &MutationOp) {
    match op {
        MutationOp::KvUpsert {
            tbl: (c, s, t),
            pk,
            payer,
            val,
        } => {
            if state.kv_get(*c, *s, *t, *pk).unwrap().is_some() {
                state.kv_update(*c, *s, *t, *pk, *payer, val).unwrap();
            } else {
                state.kv_store(*c, *s, *t, *payer, *pk, val).unwrap();
            }
        }
        MutationOp::KvRemove { tbl: (c, s, t), pk } => {
            if state.kv_get(*c, *s, *t, *pk).unwrap().is_some() {
                state.kv_remove(*c, *s, *t, *pk).unwrap();
            }
        }
        MutationOp::Idx64Upsert {
            tbl: (c, s, t),
            pk,
            payer,
            sec,
        } => {
            if state.idx64_find_primary(*c, *s, *t, *pk).unwrap().is_some() {
                state.idx64_update(*c, *s, *t, *pk, *payer, *sec).unwrap();
            } else {
                state.idx64_store(*c, *s, *t, *payer, *pk, *sec).unwrap();
            }
        }
        MutationOp::Idx64Remove { tbl: (c, s, t), pk } => {
            if state.idx64_find_primary(*c, *s, *t, *pk).unwrap().is_some() {
                state.idx64_remove(*c, *s, *t, *pk).unwrap();
            }
        }
        MutationOp::Idx128Upsert {
            tbl: (c, s, t),
            pk,
            payer,
            sec,
        } => {
            if state
                .idx128_find_primary(*c, *s, *t, *pk)
                .unwrap()
                .is_some()
            {
                state.idx128_update(*c, *s, *t, *pk, *payer, *sec).unwrap();
            } else {
                state.idx128_store(*c, *s, *t, *payer, *pk, *sec).unwrap();
            }
        }
        MutationOp::Idx128Remove { tbl: (c, s, t), pk } => {
            if state
                .idx128_find_primary(*c, *s, *t, *pk)
                .unwrap()
                .is_some()
            {
                state.idx128_remove(*c, *s, *t, *pk).unwrap();
            }
        }
        MutationOp::Idx256Upsert {
            tbl: (c, s, t),
            pk,
            payer,
            sec,
        } => {
            if state
                .idx256_find_primary(*c, *s, *t, *pk)
                .unwrap()
                .is_some()
            {
                state.idx256_update(*c, *s, *t, *pk, *payer, *sec).unwrap();
            } else {
                state.idx256_store(*c, *s, *t, *payer, *pk, *sec).unwrap();
            }
        }
        MutationOp::Idx256Remove { tbl: (c, s, t), pk } => {
            if state
                .idx256_find_primary(*c, *s, *t, *pk)
                .unwrap()
                .is_some()
            {
                state.idx256_remove(*c, *s, *t, *pk).unwrap();
            }
        }
        MutationOp::IdxDoubleUpsert {
            tbl: (c, s, t),
            pk,
            payer,
            sec,
        } => {
            if state
                .idx_double_find_primary(*c, *s, *t, *pk)
                .unwrap()
                .is_some()
            {
                state
                    .idx_double_update(*c, *s, *t, *pk, *payer, *sec)
                    .unwrap();
            } else {
                state
                    .idx_double_store(*c, *s, *t, *payer, *pk, *sec)
                    .unwrap();
            }
        }
        MutationOp::IdxDoubleRemove { tbl: (c, s, t), pk } => {
            if state
                .idx_double_find_primary(*c, *s, *t, *pk)
                .unwrap()
                .is_some()
            {
                state.idx_double_remove(*c, *s, *t, *pk).unwrap();
            }
        }
        MutationOp::IdxLongDoubleUpsert {
            tbl: (c, s, t),
            pk,
            payer,
            sec,
        } => {
            if state
                .idx_long_double_find_primary(*c, *s, *t, *pk)
                .unwrap()
                .is_some()
            {
                state
                    .idx_long_double_update(*c, *s, *t, *pk, *payer, *sec)
                    .unwrap();
            } else {
                state
                    .idx_long_double_store(*c, *s, *t, *payer, *pk, *sec)
                    .unwrap();
            }
        }
        MutationOp::IdxLongDoubleRemove { tbl: (c, s, t), pk } => {
            if state
                .idx_long_double_find_primary(*c, *s, *t, *pk)
                .unwrap()
                .is_some()
            {
                state.idx_long_double_remove(*c, *s, *t, *pk).unwrap();
            }
        }
        MutationOp::PutAccount {
            name,
            creation_date,
            abi,
        } => {
            state
                .put_account(&AccountRow {
                    name: *name,
                    creation_date: *creation_date,
                    abi: abi.clone(),
                })
                .unwrap();
        }
        MutationOp::PutGto {
            trx_id,
            sender,
            sender_id,
            payload,
        } => {
            state
                .put_generated_transaction(&GeneratedTransactionRow {
                    trx_id: *trx_id,
                    sender: *sender,
                    sender_id: *sender_id,
                    payer: *sender,
                    delay_until: 500,
                    expiration: 5_000,
                    published: 100,
                    packed_trx: payload.clone(),
                })
                .unwrap();
        }
        MutationOp::DeleteGto { trx_id } => {
            let _ = state.delete_generated_transaction(trx_id).unwrap();
        }
        MutationOp::BumpActionSeq => {
            let _ = state.next_global_action_sequence().unwrap();
        }
    }
}

#[derive(Clone, Copy)]
enum Resolution {
    Squash,
    ExplicitUndo,
    RaiiDrop,
}

#[derive(Clone)]
struct InnerTxPlan {
    ops: Vec<MutationOp>,
    resolution: Resolution,
}

#[derive(Clone)]
struct ScheduledPlan {
    pre_ops: Vec<MutationOp>,
    inner_txs: Vec<InnerTxPlan>,
    post_ops: Vec<MutationOp>,
    resolution: Resolution,
}

#[derive(Clone)]
enum BlockDisposition {
    Commit,
    AbortExplicit,
    AbortDrop,
}

#[derive(Clone)]
struct BlockPlan {
    pre_ops: Vec<MutationOp>,
    scheduled: Vec<ScheduledPlan>,
    direct_txs: Vec<InnerTxPlan>,
    disposition: BlockDisposition,
}

fn execute_block_plan_on_shadow(shadow: &mut ShadowState, plan: &BlockPlan) {
    let saved_block = shadow.clone();
    for op in &plan.pre_ops {
        apply_op_shadow(shadow, op);
    }
    for sched in &plan.scheduled {
        let saved_sched = shadow.clone();
        for op in &sched.pre_ops {
            apply_op_shadow(shadow, op);
        }
        for tx in &sched.inner_txs {
            let saved_tx = shadow.clone();
            for op in &tx.ops {
                apply_op_shadow(shadow, op);
            }
            if !matches!(tx.resolution, Resolution::Squash) {
                *shadow = saved_tx;
            }
        }
        for op in &sched.post_ops {
            apply_op_shadow(shadow, op);
        }
        if !matches!(sched.resolution, Resolution::Squash) {
            *shadow = saved_sched;
        }
    }
    for tx in &plan.direct_txs {
        let saved_tx = shadow.clone();
        for op in &tx.ops {
            apply_op_shadow(shadow, op);
        }
        if !matches!(tx.resolution, Resolution::Squash) {
            *shadow = saved_tx;
        }
    }
    if !matches!(plan.disposition, BlockDisposition::Commit) {
        *shadow = saved_block;
    }
}

fn execute_block_plan_on_state<B: FinalizedBackend>(
    state: &mut ChainState<B>,
    block_num: u32,
    fork_tag: u8,
    plan: &BlockPlan,
) -> usize {
    let mut sessions_opened = 1usize; // Block session
    let mut blk = state.open_block_session().unwrap();
    assert_eq!(blk.undo_depth(), 1);
    assert_eq!(blk.active_undo_level(), Some(UndoLevel::Block));

    for op in &plan.pre_ops {
        apply_op_state(&mut blk, op);
    }

    for sched_plan in &plan.scheduled {
        sessions_opened += 1;
        let mut sched = blk.begin_scheduled_tx().unwrap();
        assert_eq!(sched.level(), UndoLevel::ScheduledTx);
        assert_eq!(sched.depth(), 2);

        for op in &sched_plan.pre_ops {
            apply_op_state(&mut sched, op);
        }

        for tx_plan in &sched_plan.inner_txs {
            sessions_opened += 1;
            let mut tx = sched.begin_undo_session(UndoLevel::Transaction).unwrap();
            assert_eq!(tx.level(), UndoLevel::Transaction);
            assert_eq!(tx.depth(), 3);
            for op in &tx_plan.ops {
                apply_op_state(&mut tx, op);
            }
            match tx_plan.resolution {
                Resolution::Squash => tx.squash().unwrap(),
                Resolution::ExplicitUndo => tx.undo().unwrap(),
                Resolution::RaiiDrop => drop(tx),
            }
            assert_eq!(sched.undo_depth(), 2);
            assert_eq!(sched.active_undo_level(), Some(UndoLevel::ScheduledTx));
        }

        for op in &sched_plan.post_ops {
            apply_op_state(&mut sched, op);
        }

        match sched_plan.resolution {
            Resolution::Squash => sched.squash().unwrap(),
            Resolution::ExplicitUndo => sched.undo().unwrap(),
            Resolution::RaiiDrop => drop(sched),
        }
        assert_eq!(blk.undo_depth(), 1);
        assert_eq!(blk.active_undo_level(), Some(UndoLevel::Block));
    }

    for tx_plan in &plan.direct_txs {
        sessions_opened += 1;
        let mut tx = blk.begin_transaction().unwrap();
        assert_eq!(tx.level(), UndoLevel::Transaction);
        assert_eq!(tx.depth(), 2);
        for op in &tx_plan.ops {
            apply_op_state(&mut tx, op);
        }
        match tx_plan.resolution {
            Resolution::Squash => tx.squash().unwrap(),
            Resolution::ExplicitUndo => tx.undo().unwrap(),
            Resolution::RaiiDrop => drop(tx),
        }
        assert_eq!(blk.undo_depth(), 1);
    }

    match plan.disposition {
        BlockDisposition::Commit => {
            let ws = blk
                .commit_block(block_num, block_id_for(block_num, fork_tag))
                .unwrap();
            assert_eq!(ws.block_num, block_num);
        }
        BlockDisposition::AbortExplicit => {
            blk.abort_block().unwrap();
        }
        BlockDisposition::AbortDrop => {
            drop(blk);
        }
    }
    assert_eq!(state.undo_depth(), 0);
    assert_eq!(state.active_undo_level(), None);
    sessions_opened
}

// =============================================================================
// Test 1: 1,200+ Nested 3-Level Sessions vs. Independent Shadow Oracle + Redb Parity
// =============================================================================

#[test]
fn nested_three_level_undo_journal_over_1200_sessions_matches_shadow_oracle_mem_and_redb() {
    let tables: [TableKey; 3] = [(10, 10, 100), (10, 20, 100), (20, 20, 200)];
    let pks: [u64; 6] = [0, 1, 2, 3, 7, 42];
    let accounts: [u64; 4] = [1, 2, 3, 4];
    let gto_ids: [[u8; 32]; 4] = [[0x11u8; 32], [0x22u8; 32], [0x33u8; 32], [0x44u8; 32]];

    let tmp = TempDir::new().unwrap();
    let redb_path = tmp.path().join("undo_stress.redb");

    let mut mem = ChainState::new_in_memory(ReversibleLimits::default());
    let mut redb = ChainState::open_redb(
        &redb_path,
        DurabilityMode::Deferred,
        ReversibleLimits::default(),
    )
    .unwrap();
    let mut shadow = ShadowState::default();

    // Seed identical v8 singletons in block 1 and finalize into both backends.
    for state_seed in [0u8, 1u8] {
        if state_seed == 0 {
            let mut blk = mem.open_block_session().unwrap();
            seed_minimal_v8_singletons(&mut blk, 1);
            blk.commit_block(1, block_id_for(1, 0)).unwrap();
            mem.commit_irreversible(1).unwrap();
        } else {
            let mut blk = redb.open_block_session().unwrap();
            seed_minimal_v8_singletons(&mut blk, 1);
            blk.commit_block(1, block_id_for(1, 0)).unwrap();
            redb.commit_irreversible(1).unwrap();
        }
    }

    let mut rng = Rng::new(0x5EED_57A6_E200_0001);
    let mut total_sessions = 0usize;
    let mut next_block_num = 2u32;
    let mut committed_shadows: Vec<(u32, ShadowState)> = Vec::new();

    // Generate and execute 45 block plans (~30+ nested sessions per block => > 1,350 sessions!)
    for step in 0..45usize {
        let pick_res = |rng: &mut Rng| match rng.range(3) {
            0 => Resolution::Squash,
            1 => Resolution::ExplicitUndo,
            _ => Resolution::RaiiDrop,
        };

        let mut scheduled = Vec::new();
        for _ in 0..8 {
            let mut inner_txs = Vec::new();
            for inner_idx in 0..3 {
                // Deliberately include empty sessions (~15%) to stress 0-entry watermarks.
                let op_count = if inner_idx == 2 && rng.chance(1, 5) {
                    0
                } else {
                    1 + rng.range(5)
                };
                let ops = (0..op_count)
                    .map(|_| gen_random_op(&mut rng, &tables, &pks, &accounts, &gto_ids))
                    .collect();
                inner_txs.push(InnerTxPlan {
                    ops,
                    resolution: pick_res(&mut rng),
                });
            }
            let pre_ops = (0..rng.range(3))
                .map(|_| gen_random_op(&mut rng, &tables, &pks, &accounts, &gto_ids))
                .collect();
            let post_ops = (0..rng.range(3))
                .map(|_| gen_random_op(&mut rng, &tables, &pks, &accounts, &gto_ids))
                .collect();
            scheduled.push(ScheduledPlan {
                pre_ops,
                inner_txs,
                post_ops,
                resolution: pick_res(&mut rng),
            });
        }

        let direct_txs = (0..3)
            .map(|_| InnerTxPlan {
                ops: (0..1 + rng.range(4))
                    .map(|_| gen_random_op(&mut rng, &tables, &pks, &accounts, &gto_ids))
                    .collect(),
                resolution: pick_res(&mut rng),
            })
            .collect();

        let disposition = if step % 9 == 4 {
            BlockDisposition::AbortExplicit
        } else if step % 9 == 8 {
            BlockDisposition::AbortDrop
        } else {
            BlockDisposition::Commit
        };

        let plan = BlockPlan {
            pre_ops: (0..1 + rng.range(3))
                .map(|_| gen_random_op(&mut rng, &tables, &pks, &accounts, &gto_ids))
                .collect(),
            scheduled,
            direct_txs,
            disposition: disposition.clone(),
        };

        let bn = next_block_num;
        execute_block_plan_on_shadow(&mut shadow, &plan);
        let s_mem = execute_block_plan_on_state(&mut mem, bn, 0, &plan);
        let s_redb = execute_block_plan_on_state(&mut redb, bn, 0, &plan);
        assert_eq!(s_mem, s_redb);
        total_sessions += s_mem;

        if matches!(disposition, BlockDisposition::Commit) {
            committed_shadows.push((bn, shadow.clone()));
            next_block_num += 1;
        }

        let label = format!("step={step} head_bn={}", next_block_num - 1);
        shadow.verify_against(&mem, &tables, &pks, &accounts, &gto_ids, &label);
        shadow.verify_against(&redb, &tables, &pks, &accounts, &gto_ids, &label);
        assert_all_34_slots_identical(&mem, &redb, &label);

        // Periodically exercise fork rollback (`pop_reversible_block`) and finality (`commit_irreversible`).
        if step == 18 && committed_shadows.len() >= 4 {
            // Pop top 2 reversible blocks and verify exact rollback!
            for _ in 0..2 {
                let (popped_bn, _) = committed_shadows.pop().unwrap();
                let mem_pop = mem.pop_reversible_block().unwrap().unwrap();
                let redb_pop = redb.pop_reversible_block().unwrap().unwrap();
                assert_eq!(mem_pop.0, popped_bn);
                assert_eq!(redb_pop.0, popped_bn);
                next_block_num = popped_bn;
            }
            shadow = committed_shadows.last().unwrap().1.clone();
            shadow.verify_against(&mem, &tables, &pks, &accounts, &gto_ids, "post_fork_pop");
            shadow.verify_against(&redb, &tables, &pks, &accounts, &gto_ids, "post_fork_pop");
            assert_all_34_slots_identical(&mem, &redb, "post_fork_pop");
        }

        if step % 15 == 14 && committed_shadows.len() >= 2 {
            let lib = committed_shadows[committed_shadows.len() - 2].0;
            mem.commit_irreversible(lib).unwrap();
            redb.commit_irreversible(lib).unwrap();
            assert_eq!(mem.committed_lib_block_num(), lib);
            assert_eq!(redb.committed_lib_block_num(), lib);
            assert_all_34_slots_identical(&mem, &redb, &format!("after_lib_{lib}"));
        }
    }

    assert!(
        total_sessions >= 1_200,
        "must stress at least 1,200 nested sessions, ran {total_sessions}"
    );
    // Flat reusable undo journal MUST drain back to 0 entries after every closed block
    // while retaining bounded reusable capacity (NOT growing unboundedly across 1,200+ sessions).
    assert_eq!(mem.undo_journal_len(), 0);
    assert_eq!(redb.undo_journal_len(), 0);
    assert!(
        mem.undo_journal_capacity() > 0 && mem.undo_journal_capacity() < 4_096,
        "mem flat undo journal capacity should be reused and bounded, got {}",
        mem.undo_journal_capacity()
    );
    assert!(
        redb.undo_journal_capacity() > 0 && redb.undo_journal_capacity() < 4_096,
        "redb flat undo journal capacity should be reused and bounded, got {}",
        redb.undo_journal_capacity()
    );

    // Finalize all remaining reversible blocks into both backends, sync, close & reopen Redb!
    let final_head = next_block_num - 1;
    mem.commit_irreversible(final_head).unwrap();
    redb.commit_irreversible(final_head).unwrap();
    redb.backend().sync().unwrap();
    drop(redb);

    let reopened_redb = ChainState::open_redb(
        &redb_path,
        DurabilityMode::Durable,
        ReversibleLimits::default(),
    )
    .unwrap();
    shadow.verify_against(
        &reopened_redb,
        &tables,
        &pks,
        &accounts,
        &gto_ids,
        "reopened_redb",
    );
    assert_all_34_slots_identical(&mem, &reopened_redb, "final_mem_vs_reopened_redb");

    // Export both MemBackend & reopened RedbBackend to Spring v8 snapshots and prove 0 diffs!
    let mut mem_snap = Vec::new();
    let mut redb_snap = Vec::new();
    mem.export_to_v8_snapshot_writer(&mut mem_snap).unwrap();
    reopened_redb
        .export_to_v8_snapshot_writer(&mut redb_snap)
        .unwrap();
    let report = compare_snapshots(
        SnapshotSource::Bytes(&mem_snap),
        SnapshotSource::Bytes(&redb_snap),
        CompareOptions::default(),
    )
    .unwrap();
    assert!(
        report.is_equivalent(),
        "MemBackend vs reopened RedbBackend v8 snapshot must have 0 diffs, got: {report:#?}"
    );
}

// =============================================================================
// Test 2: IEEE-754 `-0.0` / `+0.0` Float64 & Float128 Secondary Index Undo/Squash
// =============================================================================

fn run_float_scenario<B: FinalizedBackend>(state: &mut ChainState<B>) {
    let (c, s, t) = (50u64, 50u64, 500u64);
    let payer = 1u64;

    // Block 1: seed pk=1 with -0.0, pk=2 with +0.0, pk=3 with -1.5, pk=4 with +1.5
    // in BOTH idx_double and idx_long_double, then finalize into backend.
    {
        let mut blk = state.open_block_session().unwrap();
        blk.idx_double_store(c, s, t, payer, 1, f64_neg_zero())
            .unwrap();
        blk.idx_double_store(c, s, t, payer, 2, f64_pos_zero())
            .unwrap();
        blk.idx_double_store(c, s, t, payer, 3, Float64Key::new(-1.5).unwrap())
            .unwrap();
        blk.idx_double_store(c, s, t, payer, 4, Float64Key::new(1.5).unwrap())
            .unwrap();

        blk.idx_long_double_store(c, s, t, payer, 1, f128_neg_zero())
            .unwrap();
        blk.idx_long_double_store(c, s, t, payer, 2, f128_pos_zero())
            .unwrap();
        blk.idx_long_double_store(c, s, t, payer, 3, f128_from_i64(-2))
            .unwrap();
        blk.idx_long_double_store(c, s, t, payer, 4, f128_from_i64(2))
            .unwrap();
        blk.commit_block(1, block_id_for(1, 0)).unwrap();
    }
    state.commit_irreversible(1).unwrap();

    // Confirm NaN keys are rejected before any mutation occurs.
    assert!(Float64Key::from_bits(0x7ff8_0000_0000_0000).is_err());
    assert!(Float64Key::from_bits(0x7ff0_0000_0000_0001).is_err());
    assert!(Float128Key::from_u128(0x7fff_8000_0000_0000_0000_0000_0000_0000).is_err());
    assert!(Float128Key::from_u128(0x7fff_0000_0000_0000_0000_0000_0000_0001).is_err());

    // Block 2: nested 3-level `-0.0 <-> +0.0` updates, deletes, reinserts, squashes & rollbacks.
    {
        let mut blk = state.open_block_session().unwrap();

        // 2a. ScheduledTx updates pk=1 (-0.0 -> +0.0) in-place (identical sortable key, different bits!).
        //     Inner tx updates pk=1 (+0.0 -> -0.5) & deletes pk=2 (+0.0) & inserts pk=5 (-0.0), then UNDOs.
        //     Outer ScheduledTx then RAII-DROPs -> pk=1 MUST revert all the way to -0.0 raw bits!
        {
            let mut sched = blk.begin_scheduled_tx().unwrap();
            sched
                .idx_double_update(c, s, t, 1, payer, f64_pos_zero())
                .unwrap();
            sched
                .idx_long_double_update(c, s, t, 1, payer, f128_pos_zero())
                .unwrap();
            assert_eq!(
                sched
                    .idx_double_find_primary(c, s, t, 1)
                    .unwrap()
                    .unwrap()
                    .secondary_key
                    .to_bits(),
                f64_pos_zero().to_bits()
            );

            {
                let mut tx = sched.begin_undo_session(UndoLevel::Transaction).unwrap();
                tx.idx_double_update(c, s, t, 1, payer, Float64Key::new(-0.5).unwrap())
                    .unwrap();
                tx.idx_double_remove(c, s, t, 2).unwrap();
                tx.idx_double_store(c, s, t, payer, 5, f64_neg_zero())
                    .unwrap();

                tx.idx_long_double_update(c, s, t, 1, payer, f128_from_i64(-1))
                    .unwrap();
                tx.idx_long_double_remove(c, s, t, 2).unwrap();
                tx.idx_long_double_store(c, s, t, payer, 5, f128_neg_zero())
                    .unwrap();

                tx.undo().unwrap();
            }

            // After inner tx undo, ScheduledTx MUST still see +0.0 for pk=1 and +0.0 for pk=2, no pk=5!
            assert_eq!(
                sched
                    .idx_double_find_primary(c, s, t, 1)
                    .unwrap()
                    .unwrap()
                    .secondary_key
                    .to_bits(),
                f64_pos_zero().to_bits()
            );
            assert_eq!(
                sched
                    .idx_double_find_primary(c, s, t, 2)
                    .unwrap()
                    .unwrap()
                    .secondary_key
                    .to_bits(),
                f64_pos_zero().to_bits()
            );
            assert!(sched.idx_double_find_primary(c, s, t, 5).unwrap().is_none());
            assert_eq!(
                sched
                    .idx_long_double_find_primary(c, s, t, 1)
                    .unwrap()
                    .unwrap()
                    .secondary_key
                    .to_bytes(),
                f128_pos_zero().to_bytes()
            );
            // Drop `sched` without squash -> RAII rollback!
        }

        // pk=1 MUST have exact `-0.0` bits restored (NOT `+0.0`)!
        assert_eq!(
            blk.idx_double_find_primary(c, s, t, 1)
                .unwrap()
                .unwrap()
                .secondary_key
                .to_bits(),
            f64_neg_zero().to_bits(),
            "f64 pk=1 must restore exact -0.0 bit pattern after outer rollback"
        );
        assert_eq!(
            blk.idx_long_double_find_primary(c, s, t, 1)
                .unwrap()
                .unwrap()
                .secondary_key
                .to_bytes(),
            f128_neg_zero().to_bytes(),
            "f128 pk=1 must restore exact -0.0 bit pattern after outer rollback"
        );

        // 2b. Inner tx flips pk=2 (+0.0 -> -0.0) and SQUASHES into ScheduledTx;
        //     then ScheduledTx explicitly UNDOs -> pk=2 MUST revert to +0.0!
        {
            let mut sched = blk.begin_scheduled_tx().unwrap();
            {
                let mut tx = sched.begin_undo_session(UndoLevel::Transaction).unwrap();
                tx.idx_double_update(c, s, t, 2, payer, f64_neg_zero())
                    .unwrap();
                tx.idx_long_double_update(c, s, t, 2, payer, f128_neg_zero())
                    .unwrap();
                tx.squash().unwrap();
            }
            assert_eq!(
                sched
                    .idx_double_find_primary(c, s, t, 2)
                    .unwrap()
                    .unwrap()
                    .secondary_key
                    .to_bits(),
                f64_neg_zero().to_bits()
            );
            sched.undo().unwrap();
        }

        assert_eq!(
            blk.idx_double_find_primary(c, s, t, 2)
                .unwrap()
                .unwrap()
                .secondary_key
                .to_bits(),
            f64_pos_zero().to_bits(),
            "f64 pk=2 must restore exact +0.0 bits after inner-squash + outer-undo"
        );
        assert_eq!(
            blk.idx_long_double_find_primary(c, s, t, 2)
                .unwrap()
                .unwrap()
                .secondary_key
                .to_bytes(),
            f128_pos_zero().to_bytes(),
            "f128 pk=2 must restore exact +0.0 bits after inner-squash + outer-undo"
        );

        // 2c. Commit one new `-0.0` at pk=0 (so it sorts before pk=1 (-0.0) and pk=2 (+0.0) by pk!).
        {
            let mut tx = blk.begin_transaction().unwrap();
            tx.idx_double_store(c, s, t, payer, 0, f64_neg_zero())
                .unwrap();
            tx.idx_long_double_store(c, s, t, payer, 0, f128_neg_zero())
                .unwrap();
            tx.squash().unwrap();
        }

        blk.commit_block(2, block_id_for(2, 0)).unwrap();
    }

    // Verify exact secondary traversal order and raw bits for both float64 & float128!
    // Expected order: pk=3 (-1.5/-2), pk=0 (-0.0), pk=1 (-0.0), pk=2 (+0.0), pk=4 (+1.5/+2)
    assert_eq!(
        state
            .idx_double_find_secondary(c, s, t, f64_pos_zero())
            .unwrap(),
        Some((0, f64_neg_zero())),
        "find_secondary(+0.0) MUST find pk=0 (-0.0) first and preserve its -0.0 raw bits"
    );
    assert_eq!(
        state
            .idx_double_find_secondary(c, s, t, f64_neg_zero())
            .unwrap(),
        Some((0, f64_neg_zero())),
    );
    let mut f64_order = Vec::new();
    let mut cur = state
        .idx_double_lowerbound(c, s, t, Float64Key::new(f64::NEG_INFINITY).unwrap())
        .unwrap();
    while let Some((pk, sec)) = cur {
        f64_order.push((pk, sec.to_bits()));
        cur = state.idx_double_next(c, s, t, sec, pk).unwrap();
    }
    assert_eq!(
        f64_order,
        vec![
            (3, (-1.5_f64).to_bits()),
            (0, f64_neg_zero().to_bits()),
            (1, f64_neg_zero().to_bits()),
            (2, f64_pos_zero().to_bits()),
            (4, 1.5_f64.to_bits()),
        ]
    );

    let mut f128_order = Vec::new();
    let mut cur = state
        .idx_long_double_lowerbound(c, s, t, f128_from_i64(-100))
        .unwrap();
    while let Some((pk, sec)) = cur {
        f128_order.push((pk, sec.to_bytes()));
        cur = state.idx_long_double_next(c, s, t, sec, pk).unwrap();
    }
    assert_eq!(
        f128_order,
        vec![
            (3, f128_from_i64(-2).to_bytes()),
            (0, f128_neg_zero().to_bytes()),
            (1, f128_neg_zero().to_bytes()),
            (2, f128_pos_zero().to_bytes()),
            (4, f128_from_i64(2).to_bytes()),
        ]
    );
}

#[test]
fn nested_undo_journal_preserves_negative_and_positive_zero_float64_and_float128_semantics() {
    let tmp = TempDir::new().unwrap();
    let redb_path = tmp.path().join("float_zero.redb");

    let mut mem = ChainState::new_in_memory(ReversibleLimits::default());
    let mut redb = ChainState::open_redb(
        &redb_path,
        DurabilityMode::Durable,
        ReversibleLimits::default(),
    )
    .unwrap();

    run_float_scenario(&mut mem);
    run_float_scenario(&mut redb);
    mem.commit_irreversible(2).unwrap();
    redb.commit_irreversible(2).unwrap();
    assert_all_34_slots_identical(&mem, &redb, "float_zero_mem_vs_redb");
}

// =============================================================================
// Test 3: Flat Reusable Undo Journal Edge Cases & Unclosed-Session Guard
// =============================================================================

#[test]
fn inner_squash_into_outer_rollback_and_multi_mutation_same_key_invariants() {
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    let (c, s, t, payer) = (77u64, 77u64, 777u64, 1u64);

    // Seed baseline key pk=1 -> "v0" and pk=2 -> "base2" finalized in block 1.
    {
        let mut blk = state.open_block_session().unwrap();
        blk.kv_store(c, s, t, payer, 1, b"v0").unwrap();
        blk.kv_store(c, s, t, payer, 2, b"base2").unwrap();
        blk.commit_block(1, block_id_for(1, 0)).unwrap();
    }
    state.commit_irreversible(1).unwrap();

    // Case A: Same key mutated 5 times in a single frame (insert -> update -> remove -> reinsert -> update),
    // then undone -> MUST revert to `None` with zero residual entries or table_id drift.
    {
        let mut blk = state.open_block_session().unwrap();
        {
            let mut tx = blk.begin_transaction().unwrap();
            tx.kv_store(c, s, t, payer, 99, b"m1").unwrap();
            tx.kv_update(c, s, t, 99, payer, b"m2").unwrap();
            tx.kv_remove(c, s, t, 99).unwrap();
            tx.kv_store(c, s, t, payer, 99, b"m3").unwrap();
            tx.kv_update(c, s, t, 99, payer, b"m4").unwrap();
            tx.undo().unwrap();
        }
        assert!(blk.kv_get(c, s, t, 99).unwrap().is_none());
        assert_eq!(blk.get_table_id(c, s, t).unwrap().unwrap().count, 2);

        // Case B: Outer mutates pk=1 (v0 -> v1), inner mutates pk=1 (v1 -> v2) and SQUASHES,
        // outer then UNDOs -> MUST restore v0 (NOT v1!).
        {
            let mut sched = blk.begin_scheduled_tx().unwrap();
            sched.kv_update(c, s, t, 1, payer, b"v1").unwrap();
            {
                let mut tx = sched.begin_undo_session(UndoLevel::Transaction).unwrap();
                tx.kv_update(c, s, t, 1, payer, b"v2").unwrap();
                tx.squash().unwrap();
            }
            assert_eq!(sched.kv_get(c, s, t, 1).unwrap().unwrap().value, b"v2");
            sched.undo().unwrap();
        }
        assert_eq!(
            blk.kv_get(c, s, t, 1).unwrap().unwrap().value,
            b"v0",
            "Case B: inner-squash + outer-undo MUST restore pre-outer v0"
        );

        // Case C: Outer mutates pk=1 (v0 -> v1), inner REMOVES pk=1 and UNDOs -> MUST restore v1!
        // Outer squashes -> Block sees v1.
        {
            let mut sched = blk.begin_scheduled_tx().unwrap();
            sched.kv_update(c, s, t, 1, payer, b"v1_kept").unwrap();
            {
                let mut tx = sched.begin_undo_session(UndoLevel::Transaction).unwrap();
                tx.kv_remove(c, s, t, 1).unwrap();
                assert!(tx.kv_get(c, s, t, 1).unwrap().is_none());
                tx.undo().unwrap();
            }
            assert_eq!(
                sched.kv_get(c, s, t, 1).unwrap().unwrap().value,
                b"v1_kept",
                "Case C: inner remove+undo MUST restore outer v1_kept"
            );
            sched.squash().unwrap();
        }
        assert_eq!(blk.kv_get(c, s, t, 1).unwrap().unwrap().value, b"v1_kept");

        // Case D: Outer REMOVES pk=2 (base2 -> None), inner RE-INSERTS pk=2 ("reborn") & SQUASHES,
        // outer UNDOs -> MUST restore original "base2"!
        {
            let mut sched = blk.begin_scheduled_tx().unwrap();
            sched.kv_remove(c, s, t, 2).unwrap();
            {
                let mut tx = sched.begin_undo_session(UndoLevel::Transaction).unwrap();
                tx.kv_store(c, s, t, payer, 2, b"reborn").unwrap();
                tx.squash().unwrap();
            }
            assert_eq!(sched.kv_get(c, s, t, 2).unwrap().unwrap().value, b"reborn");
            sched.undo().unwrap();
        }
        assert_eq!(
            blk.kv_get(c, s, t, 2).unwrap().unwrap().value,
            b"base2",
            "Case D: outer-delete + inner-reinsert-squash + outer-undo MUST restore base2"
        );

        // Case E: Outer INSERTS pk=50, inner DELETES pk=50 & SQUASHES, outer UNDOs -> pk=50 stays None.
        {
            let mut sched = blk.begin_scheduled_tx().unwrap();
            sched.kv_store(c, s, t, payer, 50, b"ephemeral").unwrap();
            {
                let mut tx = sched.begin_undo_session(UndoLevel::Transaction).unwrap();
                tx.kv_remove(c, s, t, 50).unwrap();
                tx.squash().unwrap();
            }
            assert!(sched.kv_get(c, s, t, 50).unwrap().is_none());
            sched.undo().unwrap();
        }
        assert!(blk.kv_get(c, s, t, 50).unwrap().is_none());

        // Case F: Heavy sibling reuse — Tx 1 writes 64 rows + secondary keys and rolls back;
        // Tx 2 writes 1 key and squashes -> ZERO leakage from Tx 1's reused buffers!
        {
            let mut tx1 = blk.begin_transaction().unwrap();
            for i in 100..164u64 {
                tx1.kv_store(c, s, t, payer, i, b"poison").unwrap();
                tx1.idx64_store(c, s, t, payer, i, i * 10).unwrap();
            }
            tx1.undo().unwrap();
        }
        {
            let mut tx2 = blk.begin_transaction().unwrap();
            tx2.kv_store(c, s, t, payer, 500, b"clean").unwrap();
            tx2.squash().unwrap();
        }
        for i in 100..164u64 {
            assert!(blk.kv_get(c, s, t, i).unwrap().is_none());
            assert!(blk.idx64_find_primary(c, s, t, i).unwrap().is_none());
        }
        assert_eq!(blk.kv_get(c, s, t, 500).unwrap().unwrap().value, b"clean");
        assert_eq!(blk.get_table_id(c, s, t).unwrap().unwrap().count, 3);

        blk.commit_block(2, block_id_for(2, 0)).unwrap();
    }

    // Case G: Low-level `start_session` / `commit_reversible_block` guard against unclosed inner sessions.
    assert_eq!(state.start_session(UndoLevel::Block), 1);
    assert_eq!(state.start_session(UndoLevel::Transaction), 2);
    state.kv_store(c, s, t, payer, 777, b"unclosed").unwrap();
    let err = state
        .commit_reversible_block(3, block_id_for(3, 0))
        .expect_err("committing with an open depth-2 session MUST return Err");
    assert!(
        matches!(err, StateError::InvalidOperation(_)),
        "expected InvalidOperation, got {err:?}"
    );
    // Undo depth-2 and depth-1 cleanly -> state remains completely untouched!
    state.undo_session().unwrap();
    state.undo_session().unwrap();
    assert_eq!(state.undo_depth(), 0);
    assert!(state.kv_get(c, s, t, 777).unwrap().is_none());
    assert_eq!(state.kv_get(c, s, t, 500).unwrap().unwrap().value, b"clean");
}

// =============================================================================
// Test 4: WAL Spillover + Fork Rollback Interleaved With 3-Level Nested Undo
// =============================================================================

fn apply_wal_fork_block<B: FinalizedBackend>(
    state: &mut ChainState<B>,
    c: u64,
    s: u64,
    t: u64,
    payer: u64,
    bn: u32,
    fork_tag: u8,
) {
    let mut blk = state.open_block_session().unwrap();
    // Rolled-back inner tx with large payload (must NOT leak into WAL or overlay!)
    {
        let mut sched = blk.begin_scheduled_tx().unwrap();
        {
            let mut tx = sched.begin_undo_session(UndoLevel::Transaction).unwrap();
            let junk = vec![0xEEu8; 512];
            tx.kv_store(c, s, t, payer, 10_000 + u64::from(bn), &junk)
                .unwrap();
            tx.idx64_store(c, s, t, payer, 10_000 + u64::from(bn), 999_999)
                .unwrap();
            // RAII Drop rollback
        }
        // Squashed outer payload (forces WAL spillover across 20 blocks)
        let payload = format!("f{fork_tag}_b{bn}_{}", "A".repeat(384));
        sched
            .kv_update(c, s, t, 1, payer, payload.as_bytes())
            .unwrap();
        sched
            .kv_store(c, s, t, payer, u64::from(bn), payload.as_bytes())
            .unwrap();
        sched
            .idx64_store(c, s, t, payer, u64::from(bn), u64::from(bn) * 10)
            .unwrap();
        sched.squash().unwrap();
    }
    blk.commit_block(bn, block_id_for(bn, fork_tag)).unwrap();
}

#[test]
fn wal_spillover_and_fork_pop_interleaved_with_heavy_nested_undo_mem_and_redb() {
    let tmp = TempDir::new().unwrap();
    let redb_path = tmp.path().join("wal_undo.redb");
    let wal_dir = tmp.path().join("wal");

    let tight_limits = ReversibleLimits {
        max_resident_bytes: 10 * 1024,
        max_in_memory_blocks: 3,
        wal_spill_dir: Some(wal_dir),
        shared_finality_refs: true,
    };

    let mut mem = ChainState::new_in_memory(ReversibleLimits::default());
    let mut redb = ChainState::open_redb(&redb_path, DurabilityMode::Deferred, tight_limits)
        .expect("open redb with WAL spillover");

    let (c, s, t, payer) = (9u64, 9u64, 90u64, 1u64);

    // Block 1 baseline finalized in both backends.
    for is_redb in [false, true] {
        if !is_redb {
            let mut blk = mem.open_block_session().unwrap();
            blk.kv_store(c, s, t, payer, 1, b"genesis").unwrap();
            blk.idx64_store(c, s, t, payer, 1, 100).unwrap();
            blk.commit_block(1, block_id_for(1, 0)).unwrap();
            mem.commit_irreversible(1).unwrap();
        } else {
            let mut blk = redb.open_block_session().unwrap();
            blk.kv_store(c, s, t, payer, 1, b"genesis").unwrap();
            blk.idx64_store(c, s, t, payer, 1, 100).unwrap();
            blk.commit_block(1, block_id_for(1, 0)).unwrap();
            redb.commit_irreversible(1).unwrap();
        }
    }

    // Push 20 reversible blocks (2..=21) on fork 1 -> forces WAL spillover in `redb`.
    for bn in 2..=21u32 {
        apply_wal_fork_block(&mut mem, c, s, t, payer, bn, 1);
        apply_wal_fork_block(&mut redb, c, s, t, payer, bn, 1);
    }
    let stats = redb.spillover_stats();
    assert!(
        stats.blocks_spilled_to_wal >= 15,
        "expected WAL spillover in redb, got {stats:?}"
    );
    assert_all_34_slots_identical(&mem, &redb, "after_20_blocks_with_wal");

    // Finalize up to block 10, then fork-pop blocks 21..=11 across hot RAM & WAL!
    mem.commit_irreversible(10).unwrap();
    redb.commit_irreversible(10).unwrap();
    for expected in (11..=21u32).rev() {
        assert_eq!(mem.pop_reversible_block().unwrap().unwrap().0, expected);
        assert_eq!(redb.pop_reversible_block().unwrap().unwrap().0, expected);
    }
    assert_all_34_slots_identical(&mem, &redb, "after_wal_fork_pop_to_10");

    // Re-apply competing fork 2 blocks 11..=18, finalize, sync, and reopen from disk!
    for bn in 11..=18u32 {
        apply_wal_fork_block(&mut mem, c, s, t, payer, bn, 2);
        apply_wal_fork_block(&mut redb, c, s, t, payer, bn, 2);
    }
    mem.commit_irreversible(18).unwrap();
    redb.commit_irreversible(18).unwrap();
    redb.backend().sync().unwrap();
    drop(redb);

    let reopened = ChainState::open_redb(
        &redb_path,
        DurabilityMode::Durable,
        ReversibleLimits::default(),
    )
    .unwrap();
    assert_all_34_slots_identical(&mem, &reopened, "after_fork2_finalize_and_reopen");
}
