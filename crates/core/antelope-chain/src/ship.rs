//! Layer 4 Spring State History Plugin (SHiP) exact 19-table `table_delta_v0`
//! serialization, `include_delta` filtering, and Savanna `finality_data_t` emission.
//!
//! Mirrors Spring (`e6a99f68b`):
//! - `libraries/state_history/create_deltas.cpp:7-188`
//! - `libraries/state_history/include/eosio/state_history/serialization.hpp:186-556`
//! - `libraries/chain/include/eosio/chain/block_state.hpp:52-69, 207`
//! - `libraries/chain/block_state.cpp:354-390`

use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::io::Write;

use antelope_crypto::{BlsPublicKey, bls_public_key_to_str};
use antelope_finality::FinalizerPolicy;
use antelope_primitives::{
    BlockSlot, Checksum256, CodecError, Extension, FcDecode, FcEncode, FcReader, FcWriter, Name,
    ProducerAuthoritySchedule, TransactionHeader,
};
use antelope_state::{
    ChainState, ChainbaseTable, FinalizedBackend, Key256, OrderedTableDiff, StateError,
    StorageSlot, decode_primary_row_key,
};
use serde::{Deserialize, Serialize};

use crate::authority::Authority;
use crate::controller::ChainError;
use crate::state_adapter::ACCOUNT_FLAG_PRIVILEGED;
use crate::trx::TransactionTrace;

/// Exact 19 chainbase tables emitted by Spring's `state_history::pack_deltas()`
/// in exact `create_deltas.cpp:160-185` order.
///
/// The remaining 6 Spring chainbase tables (`AccountRamCorrection`,
/// `DynamicGlobalProperty`, `BlockSummary`, `Transaction`, `DatabaseHeader`,
/// `PermissionUsage`) are intentionally omitted by SHiP.
pub const SHIP_TABLE_ORDER: [ChainbaseTable; 19] = [
    ChainbaseTable::Account,
    ChainbaseTable::AccountMetadata,
    ChainbaseTable::Code,
    ChainbaseTable::TableId,
    ChainbaseTable::KeyValue,
    ChainbaseTable::Index64,
    ChainbaseTable::Index128,
    ChainbaseTable::Index256,
    ChainbaseTable::IndexDouble,
    ChainbaseTable::IndexLongDouble,
    ChainbaseTable::GlobalProperty,
    ChainbaseTable::GeneratedTransaction,
    ChainbaseTable::ProtocolState,
    ChainbaseTable::Permission,
    ChainbaseTable::PermissionLink,
    ChainbaseTable::ResourceLimits,
    ChainbaseTable::ResourceUsage,
    ChainbaseTable::ResourceLimitsState,
    ChainbaseTable::ResourceLimitsConfig,
];

/// Single row entry in a SHiP `table_delta_v0` (`eosio::state_history::row_pair`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShipRowDelta {
    /// `true` for newly created or modified rows; `false` for deleted rows (carrying pre-delete data).
    pub present: bool,
    /// Exact Spring `state_history/serialization.hpp` `fc::raw`-encoded row bytes
    /// (including leading `struct_version` tag and `contract_index256` 16-byte half-reversal).
    pub data: Vec<u8>,
}

/// Single SHiP `table_delta_v0` (`eosio::state_history::table_delta`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShipTableDelta {
    /// Canonical SHiP table name matching `create_deltas.cpp:160-185`.
    pub name: String,
    /// Ordered row deltas (`modified -> removed -> created` matching `create_deltas.cpp:117-130`).
    pub rows: Vec<ShipRowDelta>,
}

/// Complete Layer 4 SHiP delta batch emitted for a single committed block.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ShipBlockDeltas {
    /// Block number that produced these deltas.
    pub block_num: u32,
    /// Canonical block ID of `block_num`.
    pub block_id: Checksum256,
    /// Non-empty table deltas in exact Spring `create_deltas.cpp:160-185` order.
    pub tables: Vec<ShipTableDelta>,
}

/// Non-consensus per-transaction SHiP trace metadata carried alongside [`TransactionTrace`]
/// inside [`crate::DetailedBlockOutcome`] without altering [`TransactionTrace`]'s serde schema
/// (`PRR-059`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ShipTraceExtras {
    /// Partial transaction header and extensions (populated for scheduled `Id` receipts and
    /// `eosio::onerror` traces where the block body carries only a transaction ID).
    pub partial_header: Option<(TransactionHeader, Vec<Extension>)>,
    /// Transaction-level RAM delta (e.g., `(gto.payer, -(billable_size + packed_len))` on GTO removal).
    pub account_ram_delta: Option<(Name, i64)>,
    /// Exception diagnostic text when execution failed (`None` on clean success or when uncollected).
    pub except: Option<String>,
    /// Numeric Antelope error code when execution failed (`None` on success or when uncollected).
    pub error_code: Option<u64>,
    /// Inner failed deferred transaction trace and extras attached to `eosio::onerror` (`SoftFail`/`HardFail`).
    pub failed_dtrx_trace: Option<Box<(TransactionTrace, ShipTraceExtras)>>,
    /// Per-action `(except, error_code)` aligned 1:1 with [`TransactionTrace::action_traces`].
    pub action_errors: Vec<(Option<String>, Option<u64>)>,
    /// Total wall-clock elapsed execution time in microseconds (`0` when uncollected).
    pub elapsed_us: i64,
    /// Per-action wall-clock elapsed execution times in microseconds aligned 1:1 with `action_traces`.
    pub action_elapsed_us: Vec<i64>,
}

/// Summary returned by [`write_ship_full_state_deltas`] after streaming a full-state SHiP
/// `table_delta_v0` snapshot entry (`PRR-061`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct ShipFullStateSummary {
    /// Non-empty emitted SHiP tables and exact row counts in [`SHIP_TABLE_ORDER`].
    pub tables: Vec<(&'static str, u64)>,
    /// Exact number of uncompressed wire bytes written to the output sink.
    pub uncompressed_bytes: u64,
}

impl ShipBlockDeltas {
    /// Total number of row deltas across all emitted SHiP tables.
    #[must_use]
    pub fn total_rows(&self) -> usize {
        self.tables.iter().map(|t| t.rows.len()).sum()
    }

    /// Returns the emitted [`ShipTableDelta`] for `table_name`, if any.
    #[must_use]
    pub fn table(&self, table_name: &str) -> Option<&ShipTableDelta> {
        self.tables.iter().find(|t| t.name == table_name)
    }

    /// Packs this block's SHiP table deltas into exact Spring `state_history::pack_deltas()`
    /// binary wire bytes (`create_deltas.cpp:112-158`).
    pub fn to_ship_bytes(&self) -> Result<Vec<u8>, CodecError> {
        let mut w = FcWriter::new();
        let table_count =
            u32::try_from(self.tables.len()).map_err(|_| CodecError::ArrayTooLarge {
                len: self.tables.len(),
            })?;
        w.write_varuint32(table_count);
        for table in &self.tables {
            // `table_delta = std::variant<table_delta_v0>` -> single tag `0` (`create_deltas.cpp:113`).
            w.write_varuint32(0);
            w.write_str(&table.name)?;
            let row_count =
                u32::try_from(table.rows.len()).map_err(|_| CodecError::ArrayTooLarge {
                    len: table.rows.len(),
                })?;
            w.write_varuint32(row_count);
            for row in &table.rows {
                row.present.fc_encode(&mut w)?;
                w.write_bytes(&row.data)?;
            }
        }
        Ok(w.into_bytes())
    }

    /// Decodes exact Spring `state_history::pack_deltas()` binary wire bytes into a
    /// [`ShipBlockDeltas`] (with `block_num = 0`, `block_id = Checksum256::ZERO`).
    pub fn from_ship_bytes(bytes: &[u8]) -> Result<Self, CodecError> {
        let mut r = FcReader::new(bytes);
        let table_count = r.read_varuint32()? as usize;
        let mut tables = Vec::with_capacity(table_count);
        for _ in 0..table_count {
            let tag = r.read_varuint32()?;
            if tag != 0 {
                return Err(CodecError::InvalidVariantTag {
                    kind: "ShipTableDelta",
                    tag,
                });
            }
            let name = r.read_string()?;
            let row_count = r.read_varuint32()? as usize;
            let mut rows = Vec::with_capacity(row_count);
            for _ in 0..row_count {
                let present = r.read_bool()?;
                let data = r.read_bytes()?.to_vec();
                rows.push(ShipRowDelta { present, data });
            }
            tables.push(ShipTableDelta { name, rows });
        }
        if r.remaining() != 0 {
            return Err(CodecError::TrailingBytes {
                kind: "ShipBlockDeltas",
                remaining: r.remaining(),
            });
        }
        Ok(Self {
            block_num: 0,
            block_id: Checksum256::ZERO,
            tables,
        })
    }
}

/// Complete per-block Savanna finality metadata matching Spring `eosio::chain::finality_data_t`
/// (`block_state.hpp:53-69`, `block_state.cpp:354-390`) plus cached strong/weak digests and
/// `finality_mroot_claim` for Layer 4 differential verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockFinalityData {
    /// Light-header protocol major version (`1`).
    pub major_version: u32,
    /// Light-header protocol minor version (`0`).
    pub minor_version: u32,
    /// Active finalizer policy generation at this block.
    pub active_finalizer_policy_generation: u32,
    /// Savanna per-block action-receipt Merkle root.
    pub action_mroot: Checksum256,
    /// Strong Savanna finality digest for this block (`compute_finality_digest()`).
    pub strong_digest: Checksum256,
    /// Weak Savanna finality digest (`strong_digest || b"WEAK"`).
    #[serde(with = "serde_bytes_36")]
    pub weak_digest: [u8; 36],
    /// Verified Savanna `finality_mroot_claim` carried in `header.action_mroot`.
    pub finality_mroot_claim: Checksum256,
    /// Savanna `reversible_blocks_mroot` computed over `finality_core.refs[1..]`.
    pub reversible_blocks_mroot: Checksum256,
    /// Block number of `finality_core.latest_qc_claim()`.
    pub latest_qc_claim_block_num: u32,
    /// Strong finality digest of `latest_qc_claim_block_num` (`ZERO` for genesis).
    pub latest_qc_claim_finality_digest: Checksum256,
    /// Block slot timestamp of `latest_qc_claim_block_num` (`BlockSlot::ZERO` for genesis).
    pub latest_qc_claim_timestamp: BlockSlot,
    /// Savanna `base_digest` (`block_header_state::compute_base_digest()`).
    pub base_digest: Checksum256,
    /// Finalizer policy promoted to pending in this exact block, if any.
    pub pending_finalizer_policy: Option<FinalizerPolicy>,
    /// Generation of `last_pending_finalizer_policy` (or `active_finalizer_policy` if none pending).
    pub last_pending_finalizer_policy_generation: u32,
}

impl BlockFinalityData {
    /// Serializes this finality metadata into exact Spring SHiP `fc::raw::pack(finality_data_t)`
    /// wire bytes (`block_state.hpp:207`, `state_history_plugin.cpp:213`).
    pub fn to_ship_finality_data_bytes(&self) -> Result<Vec<u8>, CodecError> {
        let mut w = FcWriter::new();
        self.major_version.fc_encode(&mut w)?;
        self.minor_version.fc_encode(&mut w)?;
        self.active_finalizer_policy_generation.fc_encode(&mut w)?;
        self.action_mroot.fc_encode(&mut w)?;
        self.reversible_blocks_mroot.fc_encode(&mut w)?;
        self.latest_qc_claim_block_num.fc_encode(&mut w)?;
        self.latest_qc_claim_finality_digest.fc_encode(&mut w)?;
        self.latest_qc_claim_timestamp.fc_encode(&mut w)?;
        self.base_digest.fc_encode(&mut w)?;
        match &self.pending_finalizer_policy {
            None => false.fc_encode(&mut w)?,
            Some(pol) => {
                true.fc_encode(&mut w)?;
                pol.generation.fc_encode(&mut w)?;
                pol.threshold.fc_encode(&mut w)?;
                let len =
                    u32::try_from(pol.finalizers.len()).map_err(|_| CodecError::ArrayTooLarge {
                        len: pol.finalizers.len(),
                    })?;
                w.write_varuint32(len);
                for fin in &pol.finalizers {
                    fin.description.fc_encode(&mut w)?;
                    fin.weight.fc_encode(&mut w)?;
                    let pk_str = bls_public_key_to_str(&BlsPublicKey(fin.public_key.0));
                    w.write_str(&pk_str)?;
                }
            }
        }
        self.last_pending_finalizer_policy_generation
            .fc_encode(&mut w)?;
        Ok(w.into_bytes())
    }
}

mod serde_bytes_36 {
    use serde::{Deserialize, Deserializer, Serializer, de};

    pub fn serialize<S: Serializer>(bytes: &[u8; 36], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(bytes)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 36], D::Error> {
        let v = Vec::<u8>::deserialize(d)?;
        if v.len() != 36 {
            return Err(de::Error::invalid_length(v.len(), &"36 bytes"));
        }
        let mut out = [0u8; 36];
        out.copy_from_slice(&v);
        Ok(out)
    }
}

/// One uncommitted state-table diff tuple `(table, key, pre_block_value, post_block_value)`
/// returned by `ChainState::uncommitted_table_diffs()`.
pub type UncommittedTableDiff = (ChainbaseTable, Vec<u8>, Option<Vec<u8>>, Option<Vec<u8>>);

/// Builds a complete, Spring-exact 19-table [`ShipBlockDeltas`] from chronologically sequenced
/// [`OrderedTableDiff`] entries (`ChainState::uncommitted_table_diffs_ordered()`).
///
/// Mirrors Spring (`e6a99f68b`) `libraries/state_history/create_deltas.cpp:7-188`,
/// `libraries/chaindb/include/chainbase/undo_index.hpp:560-563, 768, 852`, and
/// `libraries/state_history/include/eosio/state_history/serialization.hpp:186-556`:
/// - Skips all 6 SHiP-omitted chainbase tables.
/// - Applies all 6 `include_delta` update filters.
/// - Emits rows per table in exact Spring 3-phase order:
///   1. Modified (`present = true`) in **reverse first-modification order (LIFO)** (`_old_values.push_front`).
///   2. Removed (`present = false`, pre-delete bytes) in **reverse removal order (LIFO)** (`_removed_values.push_front`).
///   3. Created (`present = true`) in **ascending creation / object-ID order** (`by_id`).
/// - Reverses each 16-byte half of `contract_index256` keys (`Key256::to_ship_bytes`).
pub fn build_ship_block_deltas_ordered(
    block_num: u32,
    block_id: Checksum256,
    diffs: &[OrderedTableDiff],
) -> Result<ShipBlockDeltas, ChainError> {
    let mut by_table: BTreeMap<ChainbaseTable, Vec<&OrderedTableDiff>> = BTreeMap::new();
    for diff in diffs {
        if diff.table.ship_table_name().is_none() {
            continue;
        }
        by_table.entry(diff.table).or_default().push(diff);
    }

    let mut tables = Vec::new();
    for table in SHIP_TABLE_ORDER {
        let Some(entries) = by_table.get(&table) else {
            continue;
        };
        let table_name = table
            .ship_table_name()
            .expect("SHIP_TABLE_ORDER entries always have a SHiP table name");

        let mut modified: Vec<(Reverse<u64>, &[u8], ShipRowDelta)> = Vec::new();
        let mut removed: Vec<(Reverse<u64>, &[u8], ShipRowDelta)> = Vec::new();
        let mut created: Vec<(u64, &[u8], ShipRowDelta)> = Vec::new();

        for diff in entries {
            match (diff.pre_value.as_deref(), diff.post_value.as_deref()) {
                (Some(old_val), Some(new_val)) => {
                    if let Some(rm_seq) = diff.remove_seq {
                        // Spring `chainbase::undo_index` same-block remove+recreate (`PRR-060`):
                        // old object (`id < old_next_id`) stays in `removed_values` (`present=false`)
                        // and the recreated object gets a fresh id in `new_values` (`present=true`)!
                        let old_data = encode_ship_row(table, &diff.key, old_val, block_num)?;
                        removed.push((
                            Reverse(rm_seq),
                            diff.key.as_slice(),
                            ShipRowDelta {
                                present: false,
                                data: old_data,
                            },
                        ));
                        let new_data = encode_ship_row(table, &diff.key, new_val, block_num)?;
                        created.push((
                            diff.recreate_seq
                                .or(diff.first_modify_seq)
                                .unwrap_or(u64::MAX),
                            diff.key.as_slice(),
                            ShipRowDelta {
                                present: true,
                                data: new_data,
                            },
                        ));
                    } else if include_delta_for_table(table, old_val, new_val, block_num)? {
                        let data = encode_ship_row(table, &diff.key, new_val, block_num)?;
                        modified.push((
                            Reverse(diff.first_modify_seq.unwrap_or(0)),
                            diff.key.as_slice(),
                            ShipRowDelta {
                                present: true,
                                data,
                            },
                        ));
                    }
                }
                (Some(old_val), None) => {
                    let data = encode_ship_row(table, &diff.key, old_val, block_num)?;
                    removed.push((
                        Reverse(diff.remove_seq.unwrap_or(0)),
                        diff.key.as_slice(),
                        ShipRowDelta {
                            present: false,
                            data,
                        },
                    ));
                }
                (None, Some(new_val)) => {
                    let data = encode_ship_row(table, &diff.key, new_val, block_num)?;
                    created.push((
                        diff.recreate_seq
                            .or(diff.first_modify_seq)
                            .unwrap_or(u64::MAX),
                        diff.key.as_slice(),
                        ShipRowDelta {
                            present: true,
                            data,
                        },
                    ));
                }
                (None, None) => {}
            }
        }

        // Exact Spring LIFO modified, LIFO removed, ascending creation/ID created
        // (`create_deltas.cpp:117-130`, `undo_index.hpp:560-563, 768, 852`).
        modified.sort_by_key(|(seq, key, _)| (*seq, *key));
        removed.sort_by_key(|(seq, key, _)| (*seq, *key));
        created.sort_by_key(|(seq, key, _)| (*seq, *key));

        let total = modified.len() + removed.len() + created.len();
        if total > 0 {
            let mut rows = Vec::with_capacity(total);
            rows.extend(modified.into_iter().map(|(_, _, row)| row));
            rows.extend(removed.into_iter().map(|(_, _, row)| row));
            rows.extend(created.into_iter().map(|(_, _, row)| row));
            tables.push(ShipTableDelta {
                name: table_name.to_owned(),
                rows,
            });
        }
    }

    Ok(ShipBlockDeltas {
        block_num,
        block_id,
        tables,
    })
}

/// Builds a complete, Spring-exact 19-table [`ShipBlockDeltas`] from pre/post block state diffs.
///
/// Mirrors Spring (`e6a99f68b`) `libraries/state_history/create_deltas.cpp:7-188` and
/// `serialization.hpp:186-556`:
/// - Skips all 6 SHiP-omitted chainbase tables.
/// - Applies all 6 `include_delta` update filters (`account_metadata`, `code`, `contract_table`,
///   `protocol_state`, `resource_limits`, `resource_limits_state`).
/// - Emits deleted rows with `present = false` carrying their exact pre-deletion row encoding.
/// - Reverses each 16-byte half of `contract_index256` keys (`Key256::to_ship_bytes`).
pub fn build_ship_block_deltas(
    block_num: u32,
    block_id: Checksum256,
    diffs: &[UncommittedTableDiff],
) -> Result<ShipBlockDeltas, ChainError> {
    let mut by_table: BTreeMap<ChainbaseTable, Vec<&UncommittedTableDiff>> = BTreeMap::new();
    for diff in diffs {
        if diff.0.ship_table_name().is_none() {
            continue;
        }
        by_table.entry(diff.0).or_default().push(diff);
    }

    let mut tables = Vec::new();
    for table in SHIP_TABLE_ORDER {
        let Some(entries) = by_table.get(&table) else {
            continue;
        };
        let table_name = table
            .ship_table_name()
            .expect("SHIP_TABLE_ORDER entries always have a SHiP table name");

        let mut modified: Vec<(&[u8], ShipRowDelta)> = Vec::new();
        let mut removed: Vec<(&[u8], ShipRowDelta)> = Vec::new();
        let mut created: Vec<(&[u8], ShipRowDelta)> = Vec::new();

        for (_, key, pre, post) in entries {
            match (pre.as_deref(), post.as_deref()) {
                (Some(old_val), Some(new_val)) => {
                    if include_delta_for_table(table, old_val, new_val, block_num)? {
                        let data = encode_ship_row(table, key, new_val, block_num)?;
                        modified.push((
                            key.as_slice(),
                            ShipRowDelta {
                                present: true,
                                data,
                            },
                        ));
                    }
                }
                (Some(old_val), None) => {
                    let data = encode_ship_row(table, key, old_val, block_num)?;
                    removed.push((
                        key.as_slice(),
                        ShipRowDelta {
                            present: false,
                            data,
                        },
                    ));
                }
                (None, Some(new_val)) => {
                    let data = encode_ship_row(table, key, new_val, block_num)?;
                    created.push((
                        key.as_slice(),
                        ShipRowDelta {
                            present: true,
                            data,
                        },
                    ));
                }
                (None, None) => {}
            }
        }

        // Strict Spring 3-phase ordering (`create_deltas.cpp:117-130`):
        // (1) modified (`present = true`), (2) removed (`present = false`), (3) created (`present = true`),
        // deterministically ordered by canonical row key within each phase.
        modified.sort_by_key(|(a, _)| *a);
        removed.sort_by_key(|(a, _)| *a);
        created.sort_by_key(|(a, _)| *a);

        let total = modified.len() + removed.len() + created.len();
        if total > 0 {
            let mut rows = Vec::with_capacity(total);
            rows.extend(modified.into_iter().map(|(_, row)| row));
            rows.extend(removed.into_iter().map(|(_, row)| row));
            rows.extend(created.into_iter().map(|(_, row)| row));
            tables.push(ShipTableDelta {
                name: table_name.to_owned(),
                rows,
            });
        }
    }

    Ok(ShipBlockDeltas {
        block_num,
        block_id,
        tables,
    })
}

fn ship_err(block_num: u32, table: ChainbaseTable, detail: impl core::fmt::Display) -> ChainError {
    ChainError::ValidationFailed {
        block_num,
        reason: format!("SHiP delta encoding failed for {table:?}: {detail}"),
    }
}

/// Exact Spring `include_delta(old, curr)` filter (`create_deltas.cpp:7-58`).
fn include_delta_for_table(
    table: ChainbaseTable,
    old_val: &[u8],
    new_val: &[u8],
    block_num: u32,
) -> Result<bool, ChainError> {
    match table {
        ChainbaseTable::Code => {
            // `create_deltas.cpp:50-54`: `code_object` updates (only `code_ref_count`) are NEVER emitted.
            Ok(false)
        }
        ChainbaseTable::AccountMetadata => {
            let old = decode_account_metadata(old_val, block_num)?;
            let curr = decode_account_metadata(new_val, block_num)?;
            Ok(old.name != curr.name
                || old.is_privileged() != curr.is_privileged()
                || old.last_code_update != curr.last_code_update
                || old.vm_type != curr.vm_type
                || old.vm_version != curr.vm_version
                || old.code_hash != curr.code_hash)
        }
        ChainbaseTable::TableId => {
            let old = decode_table_id(old_val, block_num)?;
            let curr = decode_table_id(new_val, block_num)?;
            Ok(old.payer != curr.payer)
        }
        ChainbaseTable::ProtocolState => {
            let old = decode_protocol_state_features(old_val, block_num)?;
            let curr = decode_protocol_state_features(new_val, block_num)?;
            Ok(old != curr)
        }
        ChainbaseTable::ResourceLimits => {
            let old = decode_resource_limits(old_val, block_num)?;
            let curr = decode_resource_limits(new_val, block_num)?;
            Ok(old.net_weight != curr.net_weight
                || old.cpu_weight != curr.cpu_weight
                || old.ram_bytes != curr.ram_bytes)
        }
        ChainbaseTable::ResourceLimitsState => {
            let old = decode_resource_limits_state(old_val, block_num)?;
            let curr = decode_resource_limits_state(new_val, block_num)?;
            Ok(old.avg_net != curr.avg_net
                || old.avg_cpu != curr.avg_cpu
                || old.total_net_weight != curr.total_net_weight
                || old.total_cpu_weight != curr.total_cpu_weight
                || old.total_ram_bytes != curr.total_ram_bytes
                || old.virtual_net_limit != curr.virtual_net_limit
                || old.virtual_cpu_limit != curr.virtual_cpu_limit)
        }
        _ => Ok(true),
    }
}

/// Encodes a single chainbase row into exact Spring `state_history/serialization.hpp` wire bytes
/// (`struct_version` + domain fields, including `contract_index256` 16-byte half-reversal).
///
/// Shared by both per-block SHiP deltas ([`build_ship_block_deltas_ordered`]) and full-state
/// streaming SHiP snapshots ([`write_ship_full_state_deltas`], `PRR-061`).
pub fn encode_ship_row_bytes(
    table: ChainbaseTable,
    key: &[u8],
    value: &[u8],
    block_num: u32,
) -> Result<Vec<u8>, ChainError> {
    encode_ship_row(table, key, value, block_num)
}

/// Streams a complete full-state Spring SHiP `table_delta_v0` snapshot entry (`create_deltas.cpp`
/// `pack_deltas(..., full_snapshot = true)`, `PRR-061`) directly to `out` with `O(1)` extra RAM.
///
/// Guarantees:
/// - Fails closed unless `state.is_overlay_empty()` (all state must be finalized in the backend).
/// - Acquires one backend MVCC read scope (`begin_read_scope`) so table counts and row streams
///   observe the exact same finalized snapshot.
/// - Counts non-empty tables in `O(1)` via `ChainState::slot_entry_count` (no value reads in the
///   count pass), emits `varuint32(non_empty_tables)`, and streams each table in
///   [`SHIP_TABLE_ORDER`] with `varuint32(0)`, table name, `varuint32(rows)`, and per-row
///   `0x01 + fc_bytes(encode_ship_row_bytes(...))` without applying any `include_delta` filter.
/// - Invokes `progress(table_name, rows_written_for_table)` periodically (every 4,096 rows) and
///   once at the end of every non-empty table.
pub fn write_ship_full_state_deltas<B: FinalizedBackend, W: Write>(
    state: &ChainState<B>,
    block_num: u32,
    out: &mut W,
    progress: &mut dyn FnMut(&'static str, u64),
) -> Result<ShipFullStateSummary, ChainError> {
    if !state.is_overlay_empty() {
        return Err(ChainError::ValidationFailed {
            block_num,
            reason: "write_ship_full_state_deltas requires an empty uncommitted/reversible overlay"
                .into(),
        });
    }

    write_ship_state_deltas(state, block_num, out, progress)
}

/// Streams block #1's state, including seeded rows still in the genesis overlay.
pub fn write_ship_genesis_deltas<B: FinalizedBackend, W: Write>(
    state: &ChainState<B>,
    out: &mut W,
) -> Result<ShipFullStateSummary, ChainError> {
    write_ship_state_deltas(state, 1, out, &mut |_, _| {})
}

fn write_ship_state_deltas<B: FinalizedBackend, W: Write>(
    state: &ChainState<B>,
    block_num: u32,
    out: &mut W,
    progress: &mut dyn FnMut(&'static str, u64),
) -> Result<ShipFullStateSummary, ChainError> {
    let _read_scope = state.begin_read_scope()?;

    let mut non_empty: Vec<(ChainbaseTable, &'static str, u32)> = Vec::new();
    for table in SHIP_TABLE_ORDER {
        let count = state.slot_entry_count(StorageSlot::from_chainbase_table(table))?;
        if count == 0 {
            continue;
        }
        let count_u32 = u32::try_from(count).map_err(|_| ChainError::ValidationFailed {
            block_num,
            reason: format!(
                "SHiP full-state table '{:?}' row count {count} exceeds varuint32",
                table
            ),
        })?;
        let name = table
            .ship_table_name()
            .expect("SHIP_TABLE_ORDER entries always have a SHiP table name");
        non_empty.push((table, name, count_u32));
    }

    struct CountingWriter<'a, W: Write> {
        inner: &'a mut W,
        written: u64,
    }

    impl<W: Write> CountingWriter<'_, W> {
        fn write_all_tracked(&mut self, bytes: &[u8], block_num: u32) -> Result<(), ChainError> {
            self.inner
                .write_all(bytes)
                .map_err(|e| ChainError::ValidationFailed {
                    block_num,
                    reason: format!("SHiP full-state delta write failed: {e}"),
                })?;
            self.written = self.written.saturating_add(bytes.len() as u64);
            Ok(())
        }
    }

    let mut writer = CountingWriter {
        inner: out,
        written: 0,
    };
    let mut scratch = FcWriter::new();

    // Leading table count (`create_deltas.cpp:158`).
    scratch.write_varuint32(non_empty.len() as u32);
    writer.write_all_tracked(scratch.as_slice(), block_num)?;

    const PROGRESS_STRIDE: u64 = 4_096;
    let mut summary_tables: Vec<(&'static str, u64)> = Vec::with_capacity(non_empty.len());

    for (table, table_name, expected_count) in non_empty {
        let mut hdr = FcWriter::new();
        hdr.write_varuint32(0); // `table_delta = variant<table_delta_v0>`
        hdr.write_str(table_name)
            .map_err(|e| ship_err(block_num, table, e))?;
        hdr.write_varuint32(expected_count);
        writer.write_all_tracked(hdr.as_slice(), block_num)?;

        let mut emitted = 0u64;
        let mut stream_err: Option<ChainError> = None;
        let visit_res =
            state.for_each_merged_in_slot(StorageSlot::from_chainbase_table(table), |k, v| {
                let row_bytes = match encode_ship_row_bytes(table, k, v, block_num) {
                    Ok(b) => b,
                    Err(e) => {
                        stream_err = Some(e);
                        return Err(StateError::InvalidOperation(
                            "ship row encode aborted".into(),
                        ));
                    }
                };
                let mut row_hdr = FcWriter::new();
                let row_len = match u32::try_from(row_bytes.len()) {
                    Ok(n) => n,
                    Err(_) => {
                        stream_err = Some(ship_err(
                            block_num,
                            table,
                            CodecError::ArrayTooLarge {
                                len: row_bytes.len(),
                            },
                        ));
                        return Err(StateError::InvalidOperation(
                            "ship row length overflow".into(),
                        ));
                    }
                };
                row_hdr.write_raw(&[1u8]); // `present = true`
                row_hdr.write_varuint32(row_len);
                if let Err(e) = writer.write_all_tracked(row_hdr.as_slice(), block_num) {
                    stream_err = Some(e);
                    return Err(StateError::InvalidOperation("ship write aborted".into()));
                }
                if let Err(e) = writer.write_all_tracked(&row_bytes, block_num) {
                    stream_err = Some(e);
                    return Err(StateError::InvalidOperation("ship write aborted".into()));
                }
                emitted = emitted.saturating_add(1);
                if emitted.is_multiple_of(PROGRESS_STRIDE) {
                    progress(table_name, emitted);
                }
                Ok(())
            });

        if let Some(err) = stream_err {
            return Err(err);
        }
        visit_res?;
        if emitted != u64::from(expected_count) {
            return Err(ChainError::ValidationFailed {
                block_num,
                reason: format!(
                    "SHiP full-state table '{table_name}' count mismatch: counted {expected_count}, streamed {emitted}"
                ),
            });
        }
        if !emitted.is_multiple_of(PROGRESS_STRIDE) {
            progress(table_name, emitted);
        }
        summary_tables.push((table_name, emitted));
    }

    Ok(ShipFullStateSummary {
        tables: summary_tables,
        uncompressed_bytes: writer.written,
    })
}

/// Encodes one row into exact Spring `libraries/state_history/include/eosio/state_history/serialization.hpp`
/// wire format (`struct_version` + domain fields).
fn encode_ship_row(
    table: ChainbaseTable,
    key: &[u8],
    raw_val: &[u8],
    block_num: u32,
) -> Result<Vec<u8>, ChainError> {
    let mut w = FcWriter::new();
    let enc_err = |e: CodecError| ship_err(block_num, table, e);

    match table {
        ChainbaseTable::Account => {
            let mut r = FcReader::new(raw_val);
            let name = u64::fc_decode(&mut r).map_err(enc_err)?;
            let creation_date = u32::fc_decode(&mut r).map_err(enc_err)?;
            let abi = r.read_bytes().map_err(enc_err)?;
            w.write_varuint32(0);
            name.fc_encode(&mut w).map_err(enc_err)?;
            creation_date.fc_encode(&mut w).map_err(enc_err)?;
            w.write_bytes(abi).map_err(enc_err)?;
        }
        ChainbaseTable::AccountMetadata => {
            let row = decode_account_metadata(raw_val, block_num)?;
            w.write_varuint32(0);
            row.name.fc_encode(&mut w).map_err(enc_err)?;
            row.is_privileged().fc_encode(&mut w).map_err(enc_err)?;
            row.last_code_update.fc_encode(&mut w).map_err(enc_err)?;
            let has_code = row.code_hash != [0u8; 32];
            has_code.fc_encode(&mut w).map_err(enc_err)?;
            if has_code {
                row.vm_type.fc_encode(&mut w).map_err(enc_err)?;
                row.vm_version.fc_encode(&mut w).map_err(enc_err)?;
                w.write_raw(&row.code_hash);
            }
        }
        ChainbaseTable::Code => {
            let mut r = FcReader::new(raw_val);
            let code_hash = r.read_exact_array::<32>().map_err(enc_err)?;
            let code = r.read_bytes().map_err(enc_err)?;
            let _code_ref_count = u64::fc_decode(&mut r).map_err(enc_err)?;
            let _first_block_used = u32::fc_decode(&mut r).map_err(enc_err)?;
            let vm_type = u8::fc_decode(&mut r).map_err(enc_err)?;
            let vm_version = u8::fc_decode(&mut r).map_err(enc_err)?;
            w.write_varuint32(0);
            vm_type.fc_encode(&mut w).map_err(enc_err)?;
            vm_version.fc_encode(&mut w).map_err(enc_err)?;
            w.write_raw(&code_hash);
            w.write_bytes(code).map_err(enc_err)?;
        }
        ChainbaseTable::TableId => {
            let row = decode_table_id(raw_val, block_num)?;
            w.write_varuint32(0);
            row.code.fc_encode(&mut w).map_err(enc_err)?;
            row.scope.fc_encode(&mut w).map_err(enc_err)?;
            row.table.fc_encode(&mut w).map_err(enc_err)?;
            row.payer.fc_encode(&mut w).map_err(enc_err)?;
        }
        ChainbaseTable::KeyValue => {
            let (code, scope, tbl, pk) = decode_primary_row_key(key)
                .ok_or_else(|| ship_err(block_num, table, "corrupt key_value key length"))?;
            if raw_val.len() < 8 {
                return Err(ship_err(block_num, table, "corrupt key_value value (< 8B)"));
            }
            let payer = u64::from_le_bytes(raw_val[0..8].try_into().expect("8 bytes"));
            let val = &raw_val[8..];
            w.write_varuint32(0);
            code.fc_encode(&mut w).map_err(enc_err)?;
            scope.fc_encode(&mut w).map_err(enc_err)?;
            tbl.fc_encode(&mut w).map_err(enc_err)?;
            pk.fc_encode(&mut w).map_err(enc_err)?;
            payer.fc_encode(&mut w).map_err(enc_err)?;
            w.write_bytes(val).map_err(enc_err)?;
        }
        ChainbaseTable::Index64 | ChainbaseTable::IndexDouble => {
            let (code, scope, tbl, pk) = decode_primary_row_key(key)
                .ok_or_else(|| ship_err(block_num, table, "corrupt secondary key length"))?;
            if raw_val.len() != 16 {
                return Err(ship_err(
                    block_num,
                    table,
                    format!("expected 16B secondary row, got {}", raw_val.len()),
                ));
            }
            let payer = u64::from_le_bytes(raw_val[0..8].try_into().expect("8 bytes"));
            w.write_varuint32(0);
            code.fc_encode(&mut w).map_err(enc_err)?;
            scope.fc_encode(&mut w).map_err(enc_err)?;
            tbl.fc_encode(&mut w).map_err(enc_err)?;
            pk.fc_encode(&mut w).map_err(enc_err)?;
            payer.fc_encode(&mut w).map_err(enc_err)?;
            w.write_raw(&raw_val[8..16]);
        }
        ChainbaseTable::Index128 | ChainbaseTable::IndexLongDouble => {
            let (code, scope, tbl, pk) = decode_primary_row_key(key)
                .ok_or_else(|| ship_err(block_num, table, "corrupt secondary key length"))?;
            if raw_val.len() != 24 {
                return Err(ship_err(
                    block_num,
                    table,
                    format!("expected 24B secondary row, got {}", raw_val.len()),
                ));
            }
            let payer = u64::from_le_bytes(raw_val[0..8].try_into().expect("8 bytes"));
            w.write_varuint32(0);
            code.fc_encode(&mut w).map_err(enc_err)?;
            scope.fc_encode(&mut w).map_err(enc_err)?;
            tbl.fc_encode(&mut w).map_err(enc_err)?;
            pk.fc_encode(&mut w).map_err(enc_err)?;
            payer.fc_encode(&mut w).map_err(enc_err)?;
            w.write_raw(&raw_val[8..24]);
        }
        ChainbaseTable::Index256 => {
            let (code, scope, tbl, pk) = decode_primary_row_key(key)
                .ok_or_else(|| ship_err(block_num, table, "corrupt index256 key length"))?;
            if raw_val.len() != 40 {
                return Err(ship_err(
                    block_num,
                    table,
                    format!("expected 40B index256 row, got {}", raw_val.len()),
                ));
            }
            let payer = u64::from_le_bytes(raw_val[0..8].try_into().expect("8 bytes"));
            let le_sec: [u8; 32] = raw_val[8..40].try_into().expect("32 bytes");
            // Exact Spring `serialization.hpp:263-271`: reverse each 16-byte half independently!
            let ship_sec = Key256::from_le_bytes(le_sec).to_ship_bytes();
            w.write_varuint32(0);
            code.fc_encode(&mut w).map_err(enc_err)?;
            scope.fc_encode(&mut w).map_err(enc_err)?;
            tbl.fc_encode(&mut w).map_err(enc_err)?;
            pk.fc_encode(&mut w).map_err(enc_err)?;
            payer.fc_encode(&mut w).map_err(enc_err)?;
            w.write_raw(&ship_sec);
        }
        ChainbaseTable::GlobalProperty => {
            let mut r = FcReader::new(raw_val);
            let proposed_bn = Option::<u32>::fc_decode(&mut r).map_err(enc_err)?;
            let proposed_sched = ProducerAuthoritySchedule::fc_decode(&mut r).map_err(enc_err)?;
            // `chain_config` (18 fields, exact `GlobalPropertyRow` order)
            let max_block_net_usage = u64::fc_decode(&mut r).map_err(enc_err)?;
            let target_block_net_usage_pct = u32::fc_decode(&mut r).map_err(enc_err)?;
            let max_transaction_net_usage = u32::fc_decode(&mut r).map_err(enc_err)?;
            let base_per_transaction_net_usage = u32::fc_decode(&mut r).map_err(enc_err)?;
            let net_usage_leeway = u32::fc_decode(&mut r).map_err(enc_err)?;
            let context_free_discount_net_usage_num = u32::fc_decode(&mut r).map_err(enc_err)?;
            let context_free_discount_net_usage_den = u32::fc_decode(&mut r).map_err(enc_err)?;
            let max_block_cpu_usage = u32::fc_decode(&mut r).map_err(enc_err)?;
            let target_block_cpu_usage_pct = u32::fc_decode(&mut r).map_err(enc_err)?;
            let max_transaction_cpu_usage = u32::fc_decode(&mut r).map_err(enc_err)?;
            let min_transaction_cpu_usage = u32::fc_decode(&mut r).map_err(enc_err)?;
            let max_transaction_lifetime = u32::fc_decode(&mut r).map_err(enc_err)?;
            let deferred_trx_expiration_window = u32::fc_decode(&mut r).map_err(enc_err)?;
            let max_transaction_delay = u32::fc_decode(&mut r).map_err(enc_err)?;
            let max_inline_action_size = u32::fc_decode(&mut r).map_err(enc_err)?;
            let max_inline_action_depth = u16::fc_decode(&mut r).map_err(enc_err)?;
            let max_authority_depth = u16::fc_decode(&mut r).map_err(enc_err)?;
            let max_action_return_value_size = u32::fc_decode(&mut r).map_err(enc_err)?;
            let chain_id = r.read_exact_array::<32>().map_err(enc_err)?;
            // `wasm_config` (11 u32 fields)
            let mut wasm_cfg = [0u32; 11];
            for field in &mut wasm_cfg {
                *field = u32::fc_decode(&mut r).map_err(enc_err)?;
            }

            // `serialization.hpp:374-382`: `global_property_v1`
            w.write_varuint32(1);
            proposed_bn.fc_encode(&mut w).map_err(enc_err)?;
            proposed_sched.fc_encode(&mut w).map_err(enc_err)?;
            // `chain_config_v1` (`serialization.hpp:333-354`)
            w.write_varuint32(1);
            max_block_net_usage.fc_encode(&mut w).map_err(enc_err)?;
            target_block_net_usage_pct
                .fc_encode(&mut w)
                .map_err(enc_err)?;
            max_transaction_net_usage
                .fc_encode(&mut w)
                .map_err(enc_err)?;
            base_per_transaction_net_usage
                .fc_encode(&mut w)
                .map_err(enc_err)?;
            net_usage_leeway.fc_encode(&mut w).map_err(enc_err)?;
            context_free_discount_net_usage_num
                .fc_encode(&mut w)
                .map_err(enc_err)?;
            context_free_discount_net_usage_den
                .fc_encode(&mut w)
                .map_err(enc_err)?;
            max_block_cpu_usage.fc_encode(&mut w).map_err(enc_err)?;
            target_block_cpu_usage_pct
                .fc_encode(&mut w)
                .map_err(enc_err)?;
            max_transaction_cpu_usage
                .fc_encode(&mut w)
                .map_err(enc_err)?;
            min_transaction_cpu_usage
                .fc_encode(&mut w)
                .map_err(enc_err)?;
            max_transaction_lifetime
                .fc_encode(&mut w)
                .map_err(enc_err)?;
            deferred_trx_expiration_window
                .fc_encode(&mut w)
                .map_err(enc_err)?;
            max_transaction_delay.fc_encode(&mut w).map_err(enc_err)?;
            max_inline_action_size.fc_encode(&mut w).map_err(enc_err)?;
            max_inline_action_depth.fc_encode(&mut w).map_err(enc_err)?;
            max_authority_depth.fc_encode(&mut w).map_err(enc_err)?;
            max_action_return_value_size
                .fc_encode(&mut w)
                .map_err(enc_err)?;
            w.write_raw(&chain_id);
            // `wasm_config_v0` (`serialization.hpp:357-371`)
            w.write_varuint32(0);
            for field in wasm_cfg {
                field.fc_encode(&mut w).map_err(enc_err)?;
            }
        }
        ChainbaseTable::GeneratedTransaction => {
            let mut r = FcReader::new(raw_val);
            let trx_id = r.read_exact_array::<32>().map_err(enc_err)?;
            let sender = u64::fc_decode(&mut r).map_err(enc_err)?;
            let sender_id = u128::fc_decode(&mut r).map_err(enc_err)?;
            let payer = u64::fc_decode(&mut r).map_err(enc_err)?;
            let _delay_until = i64::fc_decode(&mut r).map_err(enc_err)?;
            let _expiration = i64::fc_decode(&mut r).map_err(enc_err)?;
            let _published = i64::fc_decode(&mut r).map_err(enc_err)?;
            let packed_trx = r.read_bytes().map_err(enc_err)?;

            // `serialization.hpp:385-393`
            w.write_varuint32(0);
            sender.fc_encode(&mut w).map_err(enc_err)?;
            sender_id.fc_encode(&mut w).map_err(enc_err)?;
            payer.fc_encode(&mut w).map_err(enc_err)?;
            w.write_raw(&trx_id);
            w.write_bytes(packed_trx).map_err(enc_err)?;
        }
        ChainbaseTable::ProtocolState => {
            let feats = decode_protocol_state_features(raw_val, block_num)?;
            w.write_varuint32(0);
            let len = u32::try_from(feats.len())
                .map_err(|_| CodecError::ArrayTooLarge { len: feats.len() })
                .map_err(enc_err)?;
            w.write_varuint32(len);
            for (digest, bn) in feats {
                w.write_varuint32(0);
                w.write_raw(&digest);
                bn.fc_encode(&mut w).map_err(enc_err)?;
            }
        }
        ChainbaseTable::Permission => {
            let mut r = FcReader::new(raw_val);
            let parent = u64::fc_decode(&mut r).map_err(enc_err)?;
            let owner = u64::fc_decode(&mut r).map_err(enc_err)?;
            let name = u64::fc_decode(&mut r).map_err(enc_err)?;
            let last_updated = i64::fc_decode(&mut r).map_err(enc_err)?;
            let _last_used = i64::fc_decode(&mut r).map_err(enc_err)?;
            let auth = Authority::fc_decode(&mut r).map_err(enc_err)?;

            // `serialization.hpp:448-470`
            w.write_varuint32(0);
            owner.fc_encode(&mut w).map_err(enc_err)?;
            name.fc_encode(&mut w).map_err(enc_err)?;
            parent.fc_encode(&mut w).map_err(enc_err)?;
            last_updated.fc_encode(&mut w).map_err(enc_err)?;
            auth.fc_encode(&mut w).map_err(enc_err)?;
        }
        ChainbaseTable::PermissionLink => {
            let mut r = FcReader::new(raw_val);
            let account = u64::fc_decode(&mut r).map_err(enc_err)?;
            let code = u64::fc_decode(&mut r).map_err(enc_err)?;
            let message_type = u64::fc_decode(&mut r).map_err(enc_err)?;
            let required_permission = u64::fc_decode(&mut r).map_err(enc_err)?;
            w.write_varuint32(0);
            account.fc_encode(&mut w).map_err(enc_err)?;
            code.fc_encode(&mut w).map_err(enc_err)?;
            message_type.fc_encode(&mut w).map_err(enc_err)?;
            required_permission.fc_encode(&mut w).map_err(enc_err)?;
        }
        ChainbaseTable::ResourceLimits => {
            let row = decode_resource_limits(raw_val, block_num)?;
            w.write_varuint32(0);
            row.owner.fc_encode(&mut w).map_err(enc_err)?;
            row.net_weight.fc_encode(&mut w).map_err(enc_err)?;
            row.cpu_weight.fc_encode(&mut w).map_err(enc_err)?;
            row.ram_bytes.fc_encode(&mut w).map_err(enc_err)?;
        }
        ChainbaseTable::ResourceUsage => {
            let mut r = FcReader::new(raw_val);
            let owner = u64::fc_decode(&mut r).map_err(enc_err)?;
            let net = RawUsageAcc::decode(&mut r).map_err(enc_err)?;
            let cpu = RawUsageAcc::decode(&mut r).map_err(enc_err)?;
            let ram_usage = u64::fc_decode(&mut r).map_err(enc_err)?;
            w.write_varuint32(0);
            owner.fc_encode(&mut w).map_err(enc_err)?;
            net.encode_ship(&mut w).map_err(enc_err)?;
            cpu.encode_ship(&mut w).map_err(enc_err)?;
            ram_usage.fc_encode(&mut w).map_err(enc_err)?;
        }
        ChainbaseTable::ResourceLimitsState => {
            let row = decode_resource_limits_state(raw_val, block_num)?;
            w.write_varuint32(0);
            row.avg_net.encode_ship(&mut w).map_err(enc_err)?;
            row.avg_cpu.encode_ship(&mut w).map_err(enc_err)?;
            row.total_net_weight.fc_encode(&mut w).map_err(enc_err)?;
            row.total_cpu_weight.fc_encode(&mut w).map_err(enc_err)?;
            row.total_ram_bytes.fc_encode(&mut w).map_err(enc_err)?;
            row.virtual_net_limit.fc_encode(&mut w).map_err(enc_err)?;
            row.virtual_cpu_limit.fc_encode(&mut w).map_err(enc_err)?;
        }
        ChainbaseTable::ResourceLimitsConfig => {
            let mut r = FcReader::new(raw_val);
            let cpu = RawElasticParams::decode(&mut r).map_err(enc_err)?;
            let net = RawElasticParams::decode(&mut r).map_err(enc_err)?;
            let acct_cpu_win = u32::fc_decode(&mut r).map_err(enc_err)?;
            let acct_net_win = u32::fc_decode(&mut r).map_err(enc_err)?;
            w.write_varuint32(0);
            cpu.encode_ship(&mut w).map_err(enc_err)?;
            net.encode_ship(&mut w).map_err(enc_err)?;
            acct_cpu_win.fc_encode(&mut w).map_err(enc_err)?;
            acct_net_win.fc_encode(&mut w).map_err(enc_err)?;
        }
        _ => {
            return Err(ship_err(
                block_num,
                table,
                "attempted to SHiP-encode omitted chainbase table",
            ));
        }
    }

    Ok(w.into_bytes())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RawAccountMeta {
    name: u64,
    code_hash: [u8; 32],
    last_code_update: i64,
    flags: u32,
    vm_type: u8,
    vm_version: u8,
}

impl RawAccountMeta {
    const fn is_privileged(self) -> bool {
        (self.flags & ACCOUNT_FLAG_PRIVILEGED) != 0
    }
}

fn decode_account_metadata(bytes: &[u8], block_num: u32) -> Result<RawAccountMeta, ChainError> {
    let err = |e: CodecError| ship_err(block_num, ChainbaseTable::AccountMetadata, e);
    let mut r = FcReader::new(bytes);
    let name = u64::fc_decode(&mut r).map_err(err)?;
    let _recv_seq = u64::fc_decode(&mut r).map_err(err)?;
    let _auth_seq = u64::fc_decode(&mut r).map_err(err)?;
    let _code_seq = u64::fc_decode(&mut r).map_err(err)?;
    let _abi_seq = u64::fc_decode(&mut r).map_err(err)?;
    let code_hash = r.read_exact_array::<32>().map_err(err)?;
    let last_code_update = i64::fc_decode(&mut r).map_err(err)?;
    let flags = u32::fc_decode(&mut r).map_err(err)?;
    let vm_type = u8::fc_decode(&mut r).map_err(err)?;
    let vm_version = u8::fc_decode(&mut r).map_err(err)?;
    Ok(RawAccountMeta {
        name,
        code_hash,
        last_code_update,
        flags,
        vm_type,
        vm_version,
    })
}

#[derive(Debug, Clone, Copy)]
struct RawTableId {
    code: u64,
    scope: u64,
    table: u64,
    payer: u64,
}

fn decode_table_id(bytes: &[u8], block_num: u32) -> Result<RawTableId, ChainError> {
    let err = |e: CodecError| ship_err(block_num, ChainbaseTable::TableId, e);
    let mut r = FcReader::new(bytes);
    let code = u64::fc_decode(&mut r).map_err(err)?;
    let scope = u64::fc_decode(&mut r).map_err(err)?;
    let table = u64::fc_decode(&mut r).map_err(err)?;
    let payer = u64::fc_decode(&mut r).map_err(err)?;
    let _count = u32::fc_decode(&mut r).map_err(err)?;
    Ok(RawTableId {
        code,
        scope,
        table,
        payer,
    })
}

fn decode_protocol_state_features(
    bytes: &[u8],
    block_num: u32,
) -> Result<Vec<([u8; 32], u32)>, ChainError> {
    let err = |e: CodecError| ship_err(block_num, ChainbaseTable::ProtocolState, e);
    let mut r = FcReader::new(bytes);
    let len = r.read_varuint32().map_err(err)? as usize;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        let digest = r.read_exact_array::<32>().map_err(err)?;
        let bn = u32::fc_decode(&mut r).map_err(err)?;
        out.push((digest, bn));
    }
    Ok(out)
}

#[derive(Debug, Clone, Copy)]
struct RawResourceLimits {
    owner: u64,
    net_weight: i64,
    cpu_weight: i64,
    ram_bytes: i64,
}

fn decode_resource_limits(bytes: &[u8], block_num: u32) -> Result<RawResourceLimits, ChainError> {
    let err = |e: CodecError| ship_err(block_num, ChainbaseTable::ResourceLimits, e);
    let mut r = FcReader::new(bytes);
    Ok(RawResourceLimits {
        owner: u64::fc_decode(&mut r).map_err(err)?,
        net_weight: i64::fc_decode(&mut r).map_err(err)?,
        cpu_weight: i64::fc_decode(&mut r).map_err(err)?,
        ram_bytes: i64::fc_decode(&mut r).map_err(err)?,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RawUsageAcc {
    last_ordinal: u32,
    value_ex: u64,
    consumed: u64,
}

impl RawUsageAcc {
    fn decode(r: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            last_ordinal: u32::fc_decode(r)?,
            value_ex: u64::fc_decode(r)?,
            consumed: u64::fc_decode(r)?,
        })
    }

    fn encode_ship(self, w: &mut FcWriter) -> Result<(), CodecError> {
        w.write_varuint32(0);
        self.last_ordinal.fc_encode(w)?;
        self.value_ex.fc_encode(w)?;
        self.consumed.fc_encode(w)
    }
}

#[derive(Debug, Clone, Copy)]
struct RawResourceLimitsState {
    avg_net: RawUsageAcc,
    avg_cpu: RawUsageAcc,
    total_net_weight: u64,
    total_cpu_weight: u64,
    total_ram_bytes: u64,
    virtual_net_limit: u64,
    virtual_cpu_limit: u64,
}

fn decode_resource_limits_state(
    bytes: &[u8],
    block_num: u32,
) -> Result<RawResourceLimitsState, ChainError> {
    let err = |e: CodecError| ship_err(block_num, ChainbaseTable::ResourceLimitsState, e);
    let mut r = FcReader::new(bytes);
    let avg_net = RawUsageAcc::decode(&mut r).map_err(err)?;
    let avg_cpu = RawUsageAcc::decode(&mut r).map_err(err)?;
    let _pending_net = u64::fc_decode(&mut r).map_err(err)?;
    let _pending_cpu = u64::fc_decode(&mut r).map_err(err)?;
    let total_net_weight = u64::fc_decode(&mut r).map_err(err)?;
    let total_cpu_weight = u64::fc_decode(&mut r).map_err(err)?;
    let total_ram_bytes = u64::fc_decode(&mut r).map_err(err)?;
    let virtual_net_limit = u64::fc_decode(&mut r).map_err(err)?;
    let virtual_cpu_limit = u64::fc_decode(&mut r).map_err(err)?;
    Ok(RawResourceLimitsState {
        avg_net,
        avg_cpu,
        total_net_weight,
        total_cpu_weight,
        total_ram_bytes,
        virtual_net_limit,
        virtual_cpu_limit,
    })
}

#[derive(Debug, Clone, Copy)]
struct RawElasticParams {
    target: u64,
    max: u64,
    periods: u32,
    max_multiplier: u32,
    contract_num: u64,
    contract_den: u64,
    expand_num: u64,
    expand_den: u64,
}

impl RawElasticParams {
    fn decode(r: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            target: u64::fc_decode(r)?,
            max: u64::fc_decode(r)?,
            periods: u32::fc_decode(r)?,
            max_multiplier: u32::fc_decode(r)?,
            contract_num: u64::fc_decode(r)?,
            contract_den: u64::fc_decode(r)?,
            expand_num: u64::fc_decode(r)?,
            expand_den: u64::fc_decode(r)?,
        })
    }

    fn encode_ship(self, w: &mut FcWriter) -> Result<(), CodecError> {
        w.write_varuint32(0);
        self.target.fc_encode(w)?;
        self.max.fc_encode(w)?;
        self.periods.fc_encode(w)?;
        self.max_multiplier.fc_encode(w)?;
        w.write_varuint32(0);
        self.contract_num.fc_encode(w)?;
        self.contract_den.fc_encode(w)?;
        w.write_varuint32(0);
        self.expand_num.fc_encode(w)?;
        self.expand_den.fc_encode(w)
    }
}

#[cfg(test)]
mod tests {
    use antelope_state::types::{
        AccountMetadataRow, AccountRow, ActivatedProtocolFeature, ChainConfig, CodeRow,
        DynamicGlobalPropertyRow, ElasticLimitParameters, GeneratedTransactionRow,
        GlobalPropertyRow, PermissionLinkRow, PermissionRow, ProducerAuthoritySchedule,
        ProtocolStateRow, Ratio, ResourceLimitsConfigRow, ResourceLimitsRow,
        ResourceLimitsStateRow, ResourceUsageRow, UsageAccumulator, WasmConfig,
    };
    use antelope_state::{ChainState, Float64Key, Float128Key, ReversibleLimits};

    use super::*;

    #[test]
    fn emits_all_19_ship_tables_with_index256_half_reversal_and_filters() {
        let mut state = ChainState::new_in_memory(ReversibleLimits::default());

        // Block 1: populate all 19 SHiP tables + 2 omitted tables.
        let mut blk1 = state.open_block_session().expect("blk1");
        blk1.put_account(&AccountRow {
            name: 100,
            creation_date: 55,
            abi: vec![1, 2, 3],
        })
        .unwrap();
        blk1.put_account_metadata(&AccountMetadataRow {
            name: 100,
            recv_sequence: 1,
            auth_sequence: 1,
            code_sequence: 1,
            abi_sequence: 0,
            code_hash: [0xaa; 32],
            last_code_update: 999,
            flags: 1,
            vm_type: 0,
            vm_version: 0,
        })
        .unwrap();
        blk1.put_code(&CodeRow {
            code_hash: [0xaa; 32],
            code: vec![0x00, 0x61, 0x73, 0x6d],
            code_ref_count: 1,
            first_block_used: 1,
            vm_type: 0,
            vm_version: 0,
        })
        .unwrap();
        blk1.kv_store(100, 100, 200, 100, 1, b"hello").unwrap();
        blk1.idx64_store(100, 100, 200, 100, 1, 777).unwrap();
        blk1.idx128_store(100, 100, 200, 100, 1, 888).unwrap();
        let k256 = Key256([
            0x0102_0304_0506_0708_090a_0b0c_0d0e_0f10,
            0x1112_1314_1516_1718_191a_1b1c_1d1e_1f20,
        ]);
        blk1.idx256_store(100, 100, 200, 100, 1, k256).unwrap();
        blk1.idx_double_store(100, 100, 200, 100, 1, Float64Key::new(3.5).unwrap())
            .unwrap();
        blk1.idx_long_double_store(
            100,
            100,
            200,
            100,
            1,
            Float128Key::from_bytes([0x42; 16]).unwrap(),
        )
        .unwrap();
        blk1.put_global_property(&GlobalPropertyRow {
            proposed_schedule_block_num: Some(12),
            proposed_schedule: ProducerAuthoritySchedule::default(),
            configuration: ChainConfig::default(),
            chain_id: [0x55; 32],
            wasm_configuration: WasmConfig::default(),
        })
        .unwrap();
        blk1.put_generated_transaction(&GeneratedTransactionRow {
            trx_id: [0x77; 32],
            sender: 100,
            sender_id: 9,
            payer: 100,
            delay_until: 1000,
            expiration: 2000,
            published: 500,
            packed_trx: vec![9, 8, 7],
        })
        .unwrap();
        blk1.put_protocol_state(&ProtocolStateRow {
            activated_protocol_features: vec![ActivatedProtocolFeature {
                feature_digest: [0x33; 32],
                activation_block_num: 1,
            }],
            preactivated_protocol_features: Vec::new(),
            whitelisted_intrinsics: Vec::new(),
            num_supported_key_types: 3,
        })
        .unwrap();
        blk1.put_permission(&PermissionRow {
            parent: 0,
            owner: 100,
            name: 1,
            last_updated: 123,
            last_used: 456,
            auth: antelope_state::types::Authority {
                threshold: 1,
                keys: Vec::new(),
                accounts: Vec::new(),
                waits: Vec::new(),
            },
        })
        .unwrap();
        blk1.put_permission_link(&PermissionLinkRow {
            account: 100,
            code: 200,
            message_type: 300,
            required_permission: 1,
        })
        .unwrap();
        blk1.put_resource_limits(&ResourceLimitsRow {
            owner: 100,
            net_weight: 10,
            cpu_weight: 20,
            ram_bytes: 4096,
        })
        .unwrap();
        blk1.put_resource_usage(&ResourceUsageRow {
            owner: 100,
            net_usage: UsageAccumulator::default(),
            cpu_usage: UsageAccumulator::default(),
            ram_usage: 512,
        })
        .unwrap();
        blk1.put_resource_limits_state(&ResourceLimitsStateRow {
            average_block_net_usage: UsageAccumulator::default(),
            average_block_cpu_usage: UsageAccumulator::default(),
            pending_net_usage: 0,
            pending_cpu_usage: 0,
            total_net_weight: 10,
            total_cpu_weight: 20,
            total_ram_bytes: 512,
            virtual_net_limit: 1000,
            virtual_cpu_limit: 2000,
        })
        .unwrap();
        blk1.put_resource_limits_config(&ResourceLimitsConfigRow {
            cpu_limit_parameters: ElasticLimitParameters {
                target: 1,
                max: 2,
                periods: 3,
                max_multiplier: 4,
                contract_rate: Ratio {
                    numerator: 99,
                    denominator: 100,
                },
                expand_rate: Ratio {
                    numerator: 101,
                    denominator: 100,
                },
            },
            net_limit_parameters: ElasticLimitParameters::default(),
            account_cpu_usage_average_window: 100,
            account_net_usage_average_window: 200,
        })
        .unwrap();
        // Omitted tables: MUST NOT appear in SHiP deltas!
        blk1.put_dynamic_global_property(&DynamicGlobalPropertyRow {
            global_action_sequence: 42,
        })
        .unwrap();
        blk1.record_block_summary(1, [0x11; 32]).unwrap();

        let diffs1 = blk1.uncommitted_table_diffs().expect("diffs1");
        let ship1 = build_ship_block_deltas(1, Checksum256([0x01; 32]), &diffs1).expect("ship1");
        blk1.commit_block(1, Checksum256([0x01; 32])).unwrap();

        // Exact 19 SHiP tables in Spring `create_deltas.cpp` order!
        let names: Vec<&str> = ship1.tables.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "account",
                "account_metadata",
                "code",
                "contract_table",
                "contract_row",
                "contract_index64",
                "contract_index128",
                "contract_index256",
                "contract_index_double",
                "contract_index_long_double",
                "global_property",
                "generated_transaction",
                "protocol_state",
                "permission",
                "permission_link",
                "resource_limits",
                "resource_usage",
                "resource_limits_state",
                "resource_limits_config",
            ]
        );

        // Verify exact `contract_index256` 16-byte half-reversal!
        let idx256_row = &ship1.table("contract_index256").unwrap().rows[0];
        assert!(idx256_row.present);
        // Header: varuint32(0) [1B] + 5 * u64 (code, scope, table, pk, payer) [40B] = 41B; trailing 32B = key256.
        assert_eq!(idx256_row.data.len(), 41 + 32);
        assert_eq!(&idx256_row.data[41..73], &k256.to_ship_bytes());

        // Verify wire round-trip of `to_ship_bytes` / `from_ship_bytes`.
        let wire = ship1.to_ship_bytes().expect("pack ship bytes");
        let decoded = ShipBlockDeltas::from_ship_bytes(&wire).expect("unpack ship bytes");
        assert_eq!(decoded.tables, ship1.tables);

        // Block 2: exercise ALL `include_delta` filters (changes that SHiP MUST suppress!) + delete (`present = false`).
        let mut blk2 = state.open_block_session().expect("blk2");
        // 1. AccountMetadata: bump only recv_sequence/auth_sequence -> suppressed!
        blk2.next_recv_sequence(100).unwrap();
        blk2.next_auth_sequence(100).unwrap();
        // 2. Code: bump only code_ref_count -> suppressed!
        let mut code_row = blk2.get_code(&[0xaa; 32], 0, 0).unwrap().unwrap();
        code_row.code_ref_count = 2;
        blk2.put_code(&code_row).unwrap();
        // 3. TableId: bump only count (by adding a second kv row) -> contract_table suppressed, contract_row emitted!
        blk2.kv_store(100, 100, 200, 100, 2, b"second").unwrap();
        // 4. ProtocolState: change only whitelisted_intrinsics -> suppressed!
        let mut ps = blk2.get_protocol_state().unwrap().unwrap();
        ps.whitelisted_intrinsics.push("foo".into());
        blk2.put_protocol_state(&ps).unwrap();
        // 5. ResourceLimitsState: change only pending_net_usage -> suppressed!
        let mut rls = blk2.get_resource_limits_state().unwrap().unwrap();
        rls.pending_net_usage = 9999;
        blk2.put_resource_limits_state(&rls).unwrap();
        // 6. Delete permission_link -> MUST emit `present = false` with pre-delete row bytes!
        blk2.delete_permission_link(100, 200, 300).unwrap();

        let diffs2 = blk2.uncommitted_table_diffs().expect("diffs2");
        let ship2 = build_ship_block_deltas(2, Checksum256([0x02; 32]), &diffs2).expect("ship2");
        blk2.commit_block(2, Checksum256([0x02; 32])).unwrap();

        assert!(ship2.table("account_metadata").is_none());
        assert!(ship2.table("code").is_none());
        assert!(ship2.table("contract_table").is_none());
        assert!(ship2.table("protocol_state").is_none());
        assert!(ship2.table("resource_limits_state").is_none());
        assert_eq!(ship2.table("contract_row").unwrap().rows.len(), 1);
        let pl_rows = &ship2.table("permission_link").unwrap().rows;
        assert_eq!(pl_rows.len(), 1);
        assert!(!pl_rows[0].present);
        assert_eq!(pl_rows[0].data.len(), 1 + 4 * 8);
    }

    #[test]
    fn ordered_ship_deltas_match_spring_lifo_modified_removed_and_ascending_created() {
        let mut state = ChainState::new_in_memory(ReversibleLimits::default());
        // Seed PKs 10, 20 (for modify) and 30, 40 (for remove) in block 1.
        let mut blk1 = state.open_block_session().expect("blk1");
        blk1.kv_store(100, 100, 200, 100, 10, b"m10_old").unwrap();
        blk1.kv_store(100, 100, 200, 100, 20, b"m20_old").unwrap();
        blk1.kv_store(100, 100, 200, 100, 30, b"r30_old").unwrap();
        blk1.kv_store(100, 100, 200, 100, 40, b"r40_old").unwrap();
        blk1.commit_block(1, Checksum256([0x01; 32])).unwrap();

        // Block 2: modify 10 then 20, remove 30 then 40, create 50 then 60.
        let mut blk2 = state.open_block_session().expect("blk2");
        blk2.kv_update(100, 100, 200, 10, 100, b"m10_new").unwrap();
        blk2.kv_update(100, 100, 200, 20, 100, b"m20_new").unwrap();
        // Repeat update on 10 must preserve its FIRST modification order (before 20).
        blk2.kv_update(100, 100, 200, 10, 100, b"m10_new2").unwrap();
        blk2.kv_remove(100, 100, 200, 30).unwrap();
        blk2.kv_remove(100, 100, 200, 40).unwrap();
        blk2.kv_store(100, 100, 200, 100, 50, b"c50").unwrap();
        blk2.kv_store(100, 100, 200, 100, 60, b"c60").unwrap();

        let diffs = blk2.uncommitted_table_diffs_ordered().expect("diffs");
        let ship = build_ship_block_deltas_ordered(2, Checksum256([0x02; 32]), &diffs)
            .expect("ship ordered");
        blk2.commit_block(2, Checksum256([0x02; 32])).unwrap();

        let rows = &ship.table("contract_row").expect("contract_row").rows;
        assert_eq!(rows.len(), 6);
        let extract = |row: &ShipRowDelta| -> (bool, u64) {
            let mut r = FcReader::new(&row.data);
            let _ver = r.read_varuint32().unwrap();
            let _code = u64::fc_decode(&mut r).unwrap();
            let _scope = u64::fc_decode(&mut r).unwrap();
            let _tbl = u64::fc_decode(&mut r).unwrap();
            let pk = u64::fc_decode(&mut r).unwrap();
            (row.present, pk)
        };
        let seq: Vec<(bool, u64)> = rows.iter().map(extract).collect();
        // Exact Spring LIFO modified (20, 10) -> LIFO removed (40, 30) -> ascending created (50, 60).
        assert_eq!(
            seq,
            vec![
                (true, 20),
                (true, 10),
                (false, 40),
                (false, 30),
                (true, 50),
                (true, 60),
            ]
        );
    }
}
