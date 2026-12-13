//! Streaming Spring v8 portable snapshot load & export directly wired to [`ChainState`].
//!
//! - **Load (`load_from_v8_snapshot`):** Supports raw `.bin`, `.bin.gz`, `.bin.zst`, and
//!   in-memory byte slices; explicitly rejects Spring `v7` (bug #694) and legacy `v0..=v6`/`v9+`;
//!   streams all 25 standard sections in bounded RAM directly into the finalized backend
//!   (populating all 25 tables, `block_state`, `permission_usage`, and all 7 auxiliary indexes)
//!   while preserving fork trailing extension bytes and unknown fork sections in `SnapshotMeta`.
//! - **Export (`export_to_v8_snapshot_file` / `export_to_v8_snapshot_writer`):** Streams all
//!   25 standard Spring v8 sections in canonical order across `(live_overlay ∪ finalized_backend)`
//!   plus preserved fork extensions, using `O(1)`-RAM seek-patching for `.bin` files and
//!   bounded-RAM streaming for `.bin.gz` / generic `Write` sinks.

use std::collections::{BTreeSet, HashMap};
use std::fs::File;
use std::io::{self, BufReader, BufWriter, Cursor, Read, Seek, SeekFrom, Write};
use std::path::Path;

use antelope_primitives::Checksum256;
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use hyperion_snapshot::types::{
    AccountMetadataRow, AccountRamCorrectionRow, AccountRow, BlockStateDataV8, BlockSummaryRow,
    ChainSnapshotHeader, CodeRow, DynamicGlobalPropertyRow, GeneratedTransactionRow,
    GlobalPropertyRow, PermissionLinkRow, ProtocolStateRow, ResourceLimitsConfigRow,
    ResourceLimitsRow, ResourceLimitsStateRow, ResourceUsageRow, TableIdRow, TransactionRow,
    UsageAccumulator,
};
use hyperion_snapshot::{
    BinReader, BinWriter, FILE_FORMAT_VERSION, MAGIC, MAX_SIZE_OF_BYTE_ARRAYS,
};
use ruzstd::decoding::StreamingDecoder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::backend::{DurabilityMode, FinalizedBackend, StorageWriteOp};
use crate::keys::{
    Float64Key, Float128Key, Key256, SINGLETON_KEY, decode_primary_row_key, decode_table_key,
    encode_block_summary_key, encode_code_key, encode_gen_tx_sender_key,
    encode_idx_double_secondary_key, encode_idx_long_double_secondary_key,
    encode_idx64_secondary_key, encode_idx128_secondary_key, encode_idx256_secondary_key,
    encode_permission_key, encode_permission_link_key, encode_primary_row_key, encode_table_key,
    encode_tx_expiration_key, encode_u64_key,
};
use crate::state::{
    ChainState, FinalizedCheckpoint, META_CHECKPOINT_KEY, META_SNAPSHOT_LOADING_KEY,
    decode_kv_value, encode_kv_value,
};
use crate::store::StateError;
use crate::tables::StorageSlot;

const IO_BUF_LEN: usize = 256 * 1024;
const INCREMENTAL_READ_CHUNK_LEN: usize = 64 * 1024;
const TABLE_ID_PREALLOC_CAP: usize = 4_096;
/// Rows per import commit. Larger commits rewrite each touched B+tree page once
/// instead of once per small batch.
const BULK_BATCH_OPS: usize = 1_048_576;
const EXPORT_CHUNK_MAX_ROWS: usize = 4_096;
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];
const GZIP_MAGIC: [u8; 2] = [0x1f, 0x8b];

const SEC_HEADER: &str = "eosio::chain::chain_snapshot_header";
const SEC_BLOCK_STATE: &str = "eosio::chain::block_state";
const SEC_ACCOUNT: &str = "eosio::chain::account_object";
const SEC_ACCOUNT_META: &str = "eosio::chain::account_metadata_object";
const SEC_ACCOUNT_RAM_CORR: &str = "eosio::chain::account_ram_correction_object";
const SEC_GLOBAL_PROP: &str = "eosio::chain::global_property_object";
const SEC_PROTOCOL_STATE: &str = "eosio::chain::protocol_state_object";
const SEC_DYN_GLOBAL_PROP: &str = "eosio::chain::dynamic_global_property_object";
const SEC_BLOCK_SUMMARY: &str = "eosio::chain::block_summary_object";
const SEC_TRANSACTION: &str = "eosio::chain::transaction_object";
const SEC_GEN_TRANSACTION: &str = "eosio::chain::generated_transaction_object";
const SEC_TABLE_ID: &str = "eosio::chain::table_id_object";
const SEC_CODE: &str = "eosio::chain::code_object";
const SEC_KEY_VALUE: &str = "eosio::chain::key_value_object";
const SEC_INDEX64: &str = "eosio::chain::index64_object";
const SEC_INDEX128: &str = "eosio::chain::index128_object";
const SEC_INDEX256: &str = "eosio::chain::index256_object";
const SEC_INDEX_DOUBLE: &str = "eosio::chain::index_double_object";
const SEC_INDEX_LONG_DOUBLE: &str = "eosio::chain::index_long_double_object";
// Spring permission ID 0 refers to the usage object created for the first real permission.
const META_FIRST_PERMISSION: &[u8] = b"spring_first_permission:v1";
const SEC_PERMISSION: &str = "eosio::chain::permission_object";
const SEC_PERMISSION_LINK: &str = "eosio::chain::permission_link_object";
const SEC_RESOURCE_LIMITS: &str = "eosio::chain::resource_limits::resource_limits_object";
const SEC_RESOURCE_USAGE: &str = "eosio::chain::resource_limits::resource_usage_object";
const SEC_RESOURCE_LIMITS_STATE: &str =
    "eosio::chain::resource_limits::resource_limits_state_object";
const SEC_RESOURCE_LIMITS_CONFIG: &str =
    "eosio::chain::resource_limits::resource_limits_config_object";

const META_TRAIL_PREFIX: &[u8] = b"trail:";
const META_UNKNOWN_PREFIX: &[u8] = b"unk:";

/// Input source for [`ChainState::load_from_v8_snapshot`].
#[derive(Debug, Clone, Copy)]
pub enum SnapshotInput<'a> {
    /// Path to a `.bin`, `.bin.gz`, or `.bin.zst` Spring v8 snapshot.
    Path(&'a Path),
    /// In-memory raw `.bin`, gzip, or zstd snapshot bytes (magic-sniffed).
    Bytes(&'a [u8]),
}

impl<'a> From<&'a Path> for SnapshotInput<'a> {
    fn from(path: &'a Path) -> Self {
        Self::Path(path)
    }
}

impl<'a> From<&'a std::path::PathBuf> for SnapshotInput<'a> {
    fn from(path: &'a std::path::PathBuf) -> Self {
        Self::Path(path.as_path())
    }
}

impl<'a> From<&'a [u8]> for SnapshotInput<'a> {
    fn from(bytes: &'a [u8]) -> Self {
        Self::Bytes(bytes)
    }
}

/// Summary returned by [`ChainState::load_from_v8_snapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotLoadSummary {
    /// Snapshot schema version loaded (`8`).
    pub version: u32,
    /// Snapshot head block number from `block_state`.
    pub head_block_num: Option<u32>,
    /// Number of standard Spring v8 sections loaded.
    pub standard_sections_loaded: usize,
    /// Number of fork-specific unknown sections preserved verbatim.
    pub unknown_sections_preserved: usize,
    /// Number of singletons carrying fork trailing extension bytes.
    pub trailing_extensions_preserved: usize,
    /// Total logical rows loaded across all standard sections.
    pub total_rows_loaded: u64,
}

/// Summary returned by [`ChainState::export_to_v8_snapshot_file`] /
/// [`ChainState::export_to_v8_snapshot_writer`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotExportSummary {
    /// Snapshot schema version written (`8`).
    pub version: u32,
    /// Snapshot head block number written in `block_state`.
    pub head_block_num: Option<u32>,
    /// Total uncompressed bytes written.
    pub uncompressed_bytes: u64,
    /// `SHA-256` digest of the complete uncompressed snapshot stream.
    pub uncompressed_sha256: Checksum256,
    /// Total framed sections written (including `chain_snapshot_header` & fork sections).
    pub sections_written: usize,
    /// Total logical rows written across all standard sections.
    pub total_rows_written: u64,
}

/// `(slot, key)` of a write, the order MDBX keeps rows in.
fn op_slot_key(op: &StorageWriteOp) -> (StorageSlot, &[u8]) {
    match op {
        StorageWriteOp::Put { slot, key, .. } | StorageWriteOp::Delete { slot, key } => {
            (*slot, key.as_slice())
        }
    }
}

impl<B: FinalizedBackend> ChainState<B> {
    /// Record the first real permission in chainbase insertion order. Spring aliases its
    /// usage object from reserved permission ID zero when loading snapshots.
    pub fn set_snapshot_first_permission(
        &mut self,
        owner: u64,
        name: u64,
    ) -> Result<(), StateError> {
        self.put_slot(
            StorageSlot::SnapshotMeta,
            META_FIRST_PERMISSION.to_vec(),
            encode_permission_key(owner, name).to_vec(),
        )
    }

    /// Loads a Spring v8 portable snapshot (`.bin`, `.bin.gz`, `.bin.zst`, or bytes) into
    /// this [`ChainState`], replacing all existing state cleanly.
    ///
    /// Explicitly rejects Spring `v7` (Spring 1.0.0 bug #694) and legacy `v0..=v6` / `v9+`.
    pub fn load_from_v8_snapshot<'a>(
        &mut self,
        source: impl Into<SnapshotInput<'a>>,
    ) -> Result<SnapshotLoadSummary, StateError> {
        let input = source.into();
        let mut reader = open_decompressed_reader(input)?;

        // Verify file magic & container version.
        let magic = read_u32_io(&mut reader, "snapshot magic")?;
        if magic != MAGIC {
            return Err(StateError::Snapshot(format!(
                "invalid snapshot magic 0x{magic:08x} (expected 0x{MAGIC:08x})"
            )));
        }
        let fmt_ver = read_u32_io(&mut reader, "file format version")?;
        if fmt_ver != FILE_FORMAT_VERSION {
            return Err(StateError::Snapshot(format!(
                "unsupported snapshot container format {fmt_ver} (expected {FILE_FORMAT_VERSION})"
            )));
        }

        // First section MUST be chain_snapshot_header with version == 8.
        let Some((first_name, first_rows, mut first_sec)) = read_next_section(&mut reader)? else {
            return Err(StateError::Snapshot(
                "unexpected EOF before chain_snapshot_header".to_owned(),
            ));
        };
        if first_name != SEC_HEADER {
            return Err(StateError::Snapshot(format!(
                "expected first section '{SEC_HEADER}', found '{first_name}'"
            )));
        }
        if first_rows != 1 {
            return Err(StateError::Snapshot(format!(
                "{SEC_HEADER}: expected 1 row, found {first_rows}"
            )));
        }
        let hdr_bytes = first_sec.read_all_bounded(64)?;
        let mut hdr_r = BinReader::new(&hdr_bytes);
        let hdr = ChainSnapshotHeader::decode(&mut hdr_r)
            .map_err(|e| StateError::Snapshot(format!("decode chain_snapshot_header: {e}")))?;
        if hdr.version != 8 {
            let reason = match hdr.version {
                7 => {
                    "Spring 1.0.0 snapshot v7 is rejected (missing latest_qc_claim_block_active_finalizer_policy & block_ref generations; controller.cpp:2398-2402)"
                }
                0..=6 => "pre-Savanna legacy snapshot format (v0-v6) is unsupported",
                _ => "unknown future snapshot version",
            };
            return Err(StateError::Snapshot(format!(
                "unsupported snapshot version {}: {reason}",
                hdr.version
            )));
        }
        if !hdr_r.is_empty() {
            return Err(StateError::Snapshot(
                "unexpected trailing bytes in chain_snapshot_header".to_owned(),
            ));
        }

        // Validated v8 header -> clear old state, durably persist the in-DB
        // `META_SNAPSHOT_LOADING_KEY` sentinel before writing any section rows, and defer
        // writing `META_CHECKPOINT_KEY` until the final atomic Sync batch (`PRR-058`).
        self.clear_all_state()?;
        self.backend.apply_batch(
            &[StorageWriteOp::Put {
                slot: StorageSlot::SnapshotMeta,
                key: META_SNAPSHOT_LOADING_KEY.to_vec(),
                value: b"in_progress".to_vec(),
            }],
            Some(DurabilityMode::Durable),
        )?;

        let mut batch: Vec<StorageWriteOp> = Vec::with_capacity(BULK_BATCH_OPS);
        let mut table_id_map: Vec<(u64, u64, u64)> = Vec::new();
        let mut seen_sections: BTreeSet<String> = BTreeSet::new();
        seen_sections.insert(SEC_HEADER.to_owned());
        let mut head_block_num: Option<u32> = None;
        let mut finalized_ckpt: Option<FinalizedCheckpoint> = None;
        let mut standard_sections_loaded = 1usize; // chain_snapshot_header
        let mut unknown_sections_preserved = 0usize;
        let mut trailing_extensions_preserved = 0usize;
        let mut total_rows_loaded = 1u64;

        let flush_batch =
            |backend: &B, batch: &mut Vec<StorageWriteOp>| -> Result<(), StateError> {
                if !batch.is_empty() {
                    // Snapshot rows arrive in chainbase id order, which is random in key
                    // order. Writing them in key order keeps each commit on neighbouring
                    // pages. The sort is stable, so repeated keys keep their write order.
                    batch.sort_by(|a, b| op_slot_key(a).cmp(&op_slot_key(b)));
                    backend.apply_batch(batch, Some(DurabilityMode::Deferred))?;
                    batch.clear();
                }
                Ok(())
            };

        while let Some((sec_name, sec_rows, mut sec)) = read_next_section(&mut reader)? {
            if !seen_sections.insert(sec_name.clone()) {
                return Err(StateError::Snapshot(format!(
                    "duplicate snapshot section '{sec_name}'"
                )));
            }
            match sec_name.as_str() {
                SEC_BLOCK_STATE => {
                    if sec_rows != 1 {
                        return Err(StateError::Snapshot(format!(
                            "{SEC_BLOCK_STATE}: expected 1 row, found {sec_rows}"
                        )));
                    }
                    let raw = sec.read_all_bounded(MAX_SIZE_OF_BYTE_ARRAYS)?;
                    let mut r = BinReader::new(&raw);
                    let bs = BlockStateDataV8::decode(&mut r).map_err(|e| {
                        StateError::Snapshot(format!("decode {SEC_BLOCK_STATE}: {e}"))
                    })?;
                    head_block_num = bs.block_num();
                    let encoded_len = raw.len() - r.remaining();
                    let trailing = &raw[encoded_len..];
                    batch.push(StorageWriteOp::Put {
                        slot: StorageSlot::BlockState,
                        key: SINGLETON_KEY.to_vec(),
                        value: raw[..encoded_len].to_vec(),
                    });
                    let head_id = bs
                        .savanna
                        .as_ref()
                        .map(|s| s.block_id)
                        .or_else(|| bs.legacy.as_ref().map(|l| l.id));
                    finalized_ckpt = head_block_num.zip(head_id).map(|(block_num, block_id)| {
                        FinalizedCheckpoint {
                            block_num,
                            block_id,
                        }
                    });
                    if !trailing.is_empty() {
                        trailing_extensions_preserved += 1;
                        batch.push(StorageWriteOp::Put {
                            slot: StorageSlot::SnapshotMeta,
                            key: trail_meta_key(SEC_BLOCK_STATE),
                            value: trailing.to_vec(),
                        });
                    }
                    standard_sections_loaded += 1;
                    total_rows_loaded += 1;
                }
                SEC_GLOBAL_PROP => {
                    if sec_rows != 1 {
                        return Err(StateError::Snapshot(format!(
                            "{SEC_GLOBAL_PROP}: expected 1 row, found {sec_rows}"
                        )));
                    }
                    let raw = sec.read_all_bounded(MAX_SIZE_OF_BYTE_ARRAYS)?;
                    let mut r = BinReader::new(&raw);
                    let _ = GlobalPropertyRow::decode(&mut r).map_err(|e| {
                        StateError::Snapshot(format!("decode {SEC_GLOBAL_PROP}: {e}"))
                    })?;
                    let encoded_len = raw.len() - r.remaining();
                    let trailing = &raw[encoded_len..];
                    batch.push(StorageWriteOp::Put {
                        slot: StorageSlot::GlobalProperty,
                        key: SINGLETON_KEY.to_vec(),
                        value: raw[..encoded_len].to_vec(),
                    });
                    if !trailing.is_empty() {
                        trailing_extensions_preserved += 1;
                        batch.push(StorageWriteOp::Put {
                            slot: StorageSlot::SnapshotMeta,
                            key: trail_meta_key(SEC_GLOBAL_PROP),
                            value: trailing.to_vec(),
                        });
                    }
                    standard_sections_loaded += 1;
                    total_rows_loaded += 1;
                }
                SEC_PROTOCOL_STATE => {
                    if sec_rows != 1 {
                        return Err(StateError::Snapshot(format!(
                            "{SEC_PROTOCOL_STATE}: expected 1 row, found {sec_rows}"
                        )));
                    }
                    let raw = sec.read_all_bounded(MAX_SIZE_OF_BYTE_ARRAYS)?;
                    let mut r = BinReader::new(&raw);
                    let _ = ProtocolStateRow::decode(&mut r).map_err(|e| {
                        StateError::Snapshot(format!("decode {SEC_PROTOCOL_STATE}: {e}"))
                    })?;
                    let encoded_len = raw.len() - r.remaining();
                    let trailing = &raw[encoded_len..];
                    batch.push(StorageWriteOp::Put {
                        slot: StorageSlot::ProtocolState,
                        key: SINGLETON_KEY.to_vec(),
                        value: raw[..encoded_len].to_vec(),
                    });
                    if !trailing.is_empty() {
                        trailing_extensions_preserved += 1;
                        batch.push(StorageWriteOp::Put {
                            slot: StorageSlot::SnapshotMeta,
                            key: trail_meta_key(SEC_PROTOCOL_STATE),
                            value: trailing.to_vec(),
                        });
                    }
                    standard_sections_loaded += 1;
                    total_rows_loaded += 1;
                }
                SEC_DYN_GLOBAL_PROP => {
                    if sec_rows != 1 {
                        return Err(StateError::Snapshot(format!(
                            "{SEC_DYN_GLOBAL_PROP}: expected 1 row, found {sec_rows}"
                        )));
                    }
                    let raw = sec.read_all_bounded(MAX_SIZE_OF_BYTE_ARRAYS)?;
                    let mut r = BinReader::new(&raw);
                    let _ = DynamicGlobalPropertyRow::decode(&mut r).map_err(|e| {
                        StateError::Snapshot(format!("decode {SEC_DYN_GLOBAL_PROP}: {e}"))
                    })?;
                    let encoded_len = raw.len() - r.remaining();
                    let trailing = &raw[encoded_len..];
                    batch.push(StorageWriteOp::Put {
                        slot: StorageSlot::DynamicGlobalProperty,
                        key: SINGLETON_KEY.to_vec(),
                        value: raw[..encoded_len].to_vec(),
                    });
                    if !trailing.is_empty() {
                        trailing_extensions_preserved += 1;
                        batch.push(StorageWriteOp::Put {
                            slot: StorageSlot::SnapshotMeta,
                            key: trail_meta_key(SEC_DYN_GLOBAL_PROP),
                            value: trailing.to_vec(),
                        });
                    }
                    standard_sections_loaded += 1;
                    total_rows_loaded += 1;
                }
                SEC_RESOURCE_LIMITS_STATE => {
                    if sec_rows != 1 {
                        return Err(StateError::Snapshot(format!(
                            "{SEC_RESOURCE_LIMITS_STATE}: expected 1 row, found {sec_rows}"
                        )));
                    }
                    let raw = sec.read_all_bounded(MAX_SIZE_OF_BYTE_ARRAYS)?;
                    let mut r = BinReader::new(&raw);
                    let _ = ResourceLimitsStateRow::decode(&mut r).map_err(|e| {
                        StateError::Snapshot(format!("decode {SEC_RESOURCE_LIMITS_STATE}: {e}"))
                    })?;
                    let encoded_len = raw.len() - r.remaining();
                    let trailing = &raw[encoded_len..];
                    batch.push(StorageWriteOp::Put {
                        slot: StorageSlot::ResourceLimitsState,
                        key: SINGLETON_KEY.to_vec(),
                        value: raw[..encoded_len].to_vec(),
                    });
                    if !trailing.is_empty() {
                        trailing_extensions_preserved += 1;
                        batch.push(StorageWriteOp::Put {
                            slot: StorageSlot::SnapshotMeta,
                            key: trail_meta_key(SEC_RESOURCE_LIMITS_STATE),
                            value: trailing.to_vec(),
                        });
                    }
                    standard_sections_loaded += 1;
                    total_rows_loaded += 1;
                }
                SEC_RESOURCE_LIMITS_CONFIG => {
                    if sec_rows != 1 {
                        return Err(StateError::Snapshot(format!(
                            "{SEC_RESOURCE_LIMITS_CONFIG}: expected 1 row, found {sec_rows}"
                        )));
                    }
                    let raw = sec.read_all_bounded(MAX_SIZE_OF_BYTE_ARRAYS)?;
                    let mut r = BinReader::new(&raw);
                    let _ = ResourceLimitsConfigRow::decode(&mut r).map_err(|e| {
                        StateError::Snapshot(format!("decode {SEC_RESOURCE_LIMITS_CONFIG}: {e}"))
                    })?;
                    let encoded_len = raw.len() - r.remaining();
                    let trailing = &raw[encoded_len..];
                    batch.push(StorageWriteOp::Put {
                        slot: StorageSlot::ResourceLimitsConfig,
                        key: SINGLETON_KEY.to_vec(),
                        value: raw[..encoded_len].to_vec(),
                    });
                    if !trailing.is_empty() {
                        trailing_extensions_preserved += 1;
                        batch.push(StorageWriteOp::Put {
                            slot: StorageSlot::SnapshotMeta,
                            key: trail_meta_key(SEC_RESOURCE_LIMITS_CONFIG),
                            value: trailing.to_vec(),
                        });
                    }
                    standard_sections_loaded += 1;
                    total_rows_loaded += 1;
                }
                SEC_ACCOUNT => {
                    for _ in 0..sec_rows {
                        let row = sec.read_account_row()?;
                        let mut w = BinWriter::new();
                        row.encode(&mut w);
                        batch.push(StorageWriteOp::Put {
                            slot: StorageSlot::Account,
                            key: encode_u64_key(row.name).to_vec(),
                            value: w.into_bytes(),
                        });
                        if batch.len() >= BULK_BATCH_OPS {
                            flush_batch(&self.backend, &mut batch)?;
                        }
                    }
                    sec.ensure_eof()?;
                    standard_sections_loaded += 1;
                    total_rows_loaded += sec_rows;
                }
                SEC_ACCOUNT_META => {
                    for _ in 0..sec_rows {
                        let row = sec.read_account_metadata_row()?;
                        let mut w = BinWriter::new();
                        row.encode(&mut w);
                        batch.push(StorageWriteOp::Put {
                            slot: StorageSlot::AccountMetadata,
                            key: encode_u64_key(row.name).to_vec(),
                            value: w.into_bytes(),
                        });
                        if batch.len() >= BULK_BATCH_OPS {
                            flush_batch(&self.backend, &mut batch)?;
                        }
                    }
                    sec.ensure_eof()?;
                    standard_sections_loaded += 1;
                    total_rows_loaded += sec_rows;
                }
                SEC_ACCOUNT_RAM_CORR => {
                    for _ in 0..sec_rows {
                        let row = sec.read_account_ram_correction_row()?;
                        let mut w = BinWriter::new();
                        row.encode(&mut w);
                        batch.push(StorageWriteOp::Put {
                            slot: StorageSlot::AccountRamCorrection,
                            key: encode_u64_key(row.name).to_vec(),
                            value: w.into_bytes(),
                        });
                        if batch.len() >= BULK_BATCH_OPS {
                            flush_batch(&self.backend, &mut batch)?;
                        }
                    }
                    sec.ensure_eof()?;
                    standard_sections_loaded += 1;
                    total_rows_loaded += sec_rows;
                }
                SEC_BLOCK_SUMMARY => {
                    if sec_rows > 65_536 {
                        return Err(StateError::Snapshot(format!(
                            "block_summary_object has {sec_rows} rows (max 65536)"
                        )));
                    }
                    for slot_idx in 0..sec_rows {
                        let row = sec.read_block_summary_row()?;
                        let mut w = BinWriter::new();
                        row.encode(&mut w);
                        batch.push(StorageWriteOp::Put {
                            slot: StorageSlot::BlockSummary,
                            key: encode_block_summary_key(slot_idx as u16).to_vec(),
                            value: w.into_bytes(),
                        });
                        if batch.len() >= BULK_BATCH_OPS {
                            flush_batch(&self.backend, &mut batch)?;
                        }
                    }
                    sec.ensure_eof()?;
                    standard_sections_loaded += 1;
                    total_rows_loaded += sec_rows;
                }
                SEC_TRANSACTION => {
                    for _ in 0..sec_rows {
                        let row = sec.read_transaction_row()?;
                        let mut w = BinWriter::new();
                        row.encode(&mut w);
                        batch.push(StorageWriteOp::Put {
                            slot: StorageSlot::Transaction,
                            key: row.trx_id.to_vec(),
                            value: w.into_bytes(),
                        });
                        batch.push(StorageWriteOp::Put {
                            slot: StorageSlot::TransactionByExpiration,
                            key: encode_tx_expiration_key(row.expiration, &row.trx_id).to_vec(),
                            value: Vec::new(),
                        });
                        if batch.len() >= BULK_BATCH_OPS {
                            flush_batch(&self.backend, &mut batch)?;
                        }
                    }
                    sec.ensure_eof()?;
                    standard_sections_loaded += 1;
                    total_rows_loaded += sec_rows;
                }
                SEC_GEN_TRANSACTION => {
                    for _ in 0..sec_rows {
                        let row = sec.read_generated_transaction_row()?;
                        let mut w = BinWriter::new();
                        row.encode(&mut w);
                        batch.push(StorageWriteOp::Put {
                            slot: StorageSlot::GeneratedTransaction,
                            key: row.trx_id.to_vec(),
                            value: w.into_bytes(),
                        });
                        batch.push(StorageWriteOp::Put {
                            slot: StorageSlot::GeneratedTransactionBySenderId,
                            key: encode_gen_tx_sender_key(row.sender, row.sender_id).to_vec(),
                            value: row.trx_id.to_vec(),
                        });
                        if batch.len() >= BULK_BATCH_OPS {
                            flush_batch(&self.backend, &mut batch)?;
                        }
                    }
                    sec.ensure_eof()?;
                    standard_sections_loaded += 1;
                    total_rows_loaded += sec_rows;
                }
                SEC_TABLE_ID => {
                    table_id_map.clear();
                    let max_possible = sec.remaining / 36;
                    if sec_rows > max_possible {
                        return Err(StateError::Snapshot(format!(
                            "{SEC_TABLE_ID}: declared {sec_rows} rows exceeds payload capacity ({max_possible} rows in {} bytes)",
                            sec.remaining
                        )));
                    }
                    let prealloc = usize::try_from(sec_rows)
                        .unwrap_or(0)
                        .min(TABLE_ID_PREALLOC_CAP);
                    table_id_map.reserve(prealloc);
                    for _ in 0..sec_rows {
                        let row = sec.read_table_id_row()?;
                        table_id_map.push((row.code, row.scope, row.table));
                        let mut w = BinWriter::new();
                        row.encode(&mut w);
                        batch.push(StorageWriteOp::Put {
                            slot: StorageSlot::TableId,
                            key: encode_table_key(row.code, row.scope, row.table).to_vec(),
                            value: w.into_bytes(),
                        });
                        if batch.len() >= BULK_BATCH_OPS {
                            flush_batch(&self.backend, &mut batch)?;
                        }
                    }
                    sec.ensure_eof()?;
                    standard_sections_loaded += 1;
                    total_rows_loaded += sec_rows;
                }
                SEC_CODE => {
                    for _ in 0..sec_rows {
                        let row = sec.read_code_row()?;
                        let mut w = BinWriter::new();
                        row.encode(&mut w);
                        batch.push(StorageWriteOp::Put {
                            slot: StorageSlot::Code,
                            key: encode_code_key(&row.code_hash, row.vm_type, row.vm_version)
                                .to_vec(),
                            value: w.into_bytes(),
                        });
                        if batch.len() >= BULK_BATCH_OPS {
                            flush_batch(&self.backend, &mut batch)?;
                        }
                    }
                    sec.ensure_eof()?;
                    standard_sections_loaded += 1;
                    total_rows_loaded += sec_rows;
                }
                SEC_KEY_VALUE => {
                    let mut count_rows = 0u64;
                    let mut declared_consumed = 0u64;
                    while sec.remaining > 0 {
                        let tid = sec.read_i64("kv.table_id")?;
                        let (code, scope, table) = resolve_tid(&table_id_map, tid, SEC_KEY_VALUE)?;
                        let chunk_len = sec.read_varuint32("kv.chunk_len")?;
                        if chunk_len == 0 {
                            return Err(StateError::Snapshot(format!(
                                "{SEC_KEY_VALUE}: empty contract chunk (chunk_len == 0) for table_id {tid}"
                            )));
                        }
                        declared_consumed = declared_consumed
                            .checked_add(2 + u64::from(chunk_len))
                            .ok_or_else(|| {
                                StateError::Snapshot(format!(
                                    "{SEC_KEY_VALUE}: declared row counter overflow"
                                ))
                            })?;
                        if declared_consumed > sec_rows {
                            return Err(StateError::Snapshot(format!(
                                "{SEC_KEY_VALUE}: chunk framing+rows ({declared_consumed}) exceeds declared section row_count ({sec_rows})"
                            )));
                        }
                        for _ in 0..chunk_len {
                            let pk = sec.read_u64("kv.primary_key")?;
                            let payer = sec.read_u64("kv.payer")?;
                            let value = sec.read_bytes("kv.value")?;
                            batch.push(StorageWriteOp::Put {
                                slot: StorageSlot::KeyValue,
                                key: encode_primary_row_key(code, scope, table, pk).to_vec(),
                                value: encode_kv_value(payer, &value),
                            });
                            count_rows += 1;
                            if batch.len() >= BULK_BATCH_OPS {
                                flush_batch(&self.backend, &mut batch)?;
                            }
                        }
                    }
                    if declared_consumed != sec_rows {
                        return Err(StateError::Snapshot(format!(
                            "{SEC_KEY_VALUE}: declared row_count {sec_rows} != actual chunk framing+rows {declared_consumed}"
                        )));
                    }
                    standard_sections_loaded += 1;
                    total_rows_loaded += count_rows;
                }
                SEC_INDEX64 => {
                    let mut count_rows = 0u64;
                    let mut declared_consumed = 0u64;
                    while sec.remaining > 0 {
                        let tid = sec.read_i64("idx64.table_id")?;
                        let (code, scope, table) = resolve_tid(&table_id_map, tid, SEC_INDEX64)?;
                        let chunk_len = sec.read_varuint32("idx64.chunk_len")?;
                        if chunk_len == 0 {
                            return Err(StateError::Snapshot(format!(
                                "{SEC_INDEX64}: empty contract chunk (chunk_len == 0) for table_id {tid}"
                            )));
                        }
                        declared_consumed = declared_consumed
                            .checked_add(2 + u64::from(chunk_len))
                            .ok_or_else(|| {
                                StateError::Snapshot(format!(
                                    "{SEC_INDEX64}: declared row counter overflow"
                                ))
                            })?;
                        if declared_consumed > sec_rows {
                            return Err(StateError::Snapshot(format!(
                                "{SEC_INDEX64}: chunk framing+rows ({declared_consumed}) exceeds declared section row_count ({sec_rows})"
                            )));
                        }
                        for _ in 0..chunk_len {
                            let pk = sec.read_u64("idx64.primary_key")?;
                            let payer = sec.read_u64("idx64.payer")?;
                            let secondary = sec.read_u64("idx64.secondary_key")?;
                            let mut val = [0u8; 16];
                            val[..8].copy_from_slice(&payer.to_le_bytes());
                            val[8..16].copy_from_slice(&secondary.to_le_bytes());
                            batch.push(StorageWriteOp::Put {
                                slot: StorageSlot::Index64,
                                key: encode_primary_row_key(code, scope, table, pk).to_vec(),
                                value: val.to_vec(),
                            });
                            batch.push(StorageWriteOp::Put {
                                slot: StorageSlot::Index64BySecondary,
                                key: encode_idx64_secondary_key(code, scope, table, secondary, pk)
                                    .to_vec(),
                                value: Vec::new(),
                            });
                            count_rows += 1;
                            if batch.len() >= BULK_BATCH_OPS {
                                flush_batch(&self.backend, &mut batch)?;
                            }
                        }
                    }
                    if declared_consumed != sec_rows {
                        return Err(StateError::Snapshot(format!(
                            "{SEC_INDEX64}: declared row_count {sec_rows} != actual chunk framing+rows {declared_consumed}"
                        )));
                    }
                    standard_sections_loaded += 1;
                    total_rows_loaded += count_rows;
                }
                SEC_INDEX128 => {
                    let mut count_rows = 0u64;
                    let mut declared_consumed = 0u64;
                    while sec.remaining > 0 {
                        let tid = sec.read_i64("idx128.table_id")?;
                        let (code, scope, table) = resolve_tid(&table_id_map, tid, SEC_INDEX128)?;
                        let chunk_len = sec.read_varuint32("idx128.chunk_len")?;
                        if chunk_len == 0 {
                            return Err(StateError::Snapshot(format!(
                                "{SEC_INDEX128}: empty contract chunk (chunk_len == 0) for table_id {tid}"
                            )));
                        }
                        declared_consumed = declared_consumed
                            .checked_add(2 + u64::from(chunk_len))
                            .ok_or_else(|| {
                                StateError::Snapshot(format!(
                                    "{SEC_INDEX128}: declared row counter overflow"
                                ))
                            })?;
                        if declared_consumed > sec_rows {
                            return Err(StateError::Snapshot(format!(
                                "{SEC_INDEX128}: chunk framing+rows ({declared_consumed}) exceeds declared section row_count ({sec_rows})"
                            )));
                        }
                        for _ in 0..chunk_len {
                            let pk = sec.read_u64("idx128.primary_key")?;
                            let payer = sec.read_u64("idx128.payer")?;
                            let secondary = sec.read_u128("idx128.secondary_key")?;
                            let mut val = [0u8; 24];
                            val[..8].copy_from_slice(&payer.to_le_bytes());
                            val[8..24].copy_from_slice(&secondary.to_le_bytes());
                            batch.push(StorageWriteOp::Put {
                                slot: StorageSlot::Index128,
                                key: encode_primary_row_key(code, scope, table, pk).to_vec(),
                                value: val.to_vec(),
                            });
                            batch.push(StorageWriteOp::Put {
                                slot: StorageSlot::Index128BySecondary,
                                key: encode_idx128_secondary_key(code, scope, table, secondary, pk)
                                    .to_vec(),
                                value: Vec::new(),
                            });
                            count_rows += 1;
                            if batch.len() >= BULK_BATCH_OPS {
                                flush_batch(&self.backend, &mut batch)?;
                            }
                        }
                    }
                    if declared_consumed != sec_rows {
                        return Err(StateError::Snapshot(format!(
                            "{SEC_INDEX128}: declared row_count {sec_rows} != actual chunk framing+rows {declared_consumed}"
                        )));
                    }
                    standard_sections_loaded += 1;
                    total_rows_loaded += count_rows;
                }
                SEC_INDEX256 => {
                    let mut count_rows = 0u64;
                    let mut declared_consumed = 0u64;
                    while sec.remaining > 0 {
                        let tid = sec.read_i64("idx256.table_id")?;
                        let (code, scope, table) = resolve_tid(&table_id_map, tid, SEC_INDEX256)?;
                        let chunk_len = sec.read_varuint32("idx256.chunk_len")?;
                        if chunk_len == 0 {
                            return Err(StateError::Snapshot(format!(
                                "{SEC_INDEX256}: empty contract chunk (chunk_len == 0) for table_id {tid}"
                            )));
                        }
                        declared_consumed = declared_consumed
                            .checked_add(2 + u64::from(chunk_len))
                            .ok_or_else(|| {
                                StateError::Snapshot(format!(
                                    "{SEC_INDEX256}: declared row counter overflow"
                                ))
                            })?;
                        if declared_consumed > sec_rows {
                            return Err(StateError::Snapshot(format!(
                                "{SEC_INDEX256}: chunk framing+rows ({declared_consumed}) exceeds declared section row_count ({sec_rows})"
                            )));
                        }
                        for _ in 0..chunk_len {
                            let pk = sec.read_u64("idx256.primary_key")?;
                            let payer = sec.read_u64("idx256.payer")?;
                            let lo = sec.read_u128("idx256.sec0")?;
                            let hi = sec.read_u128("idx256.sec1")?;
                            let secondary = Key256([lo, hi]);
                            let mut val = [0u8; 40];
                            val[..8].copy_from_slice(&payer.to_le_bytes());
                            val[8..40].copy_from_slice(&secondary.to_le_bytes());
                            batch.push(StorageWriteOp::Put {
                                slot: StorageSlot::Index256,
                                key: encode_primary_row_key(code, scope, table, pk).to_vec(),
                                value: val.to_vec(),
                            });
                            batch.push(StorageWriteOp::Put {
                                slot: StorageSlot::Index256BySecondary,
                                key: encode_idx256_secondary_key(code, scope, table, secondary, pk)
                                    .to_vec(),
                                value: Vec::new(),
                            });
                            count_rows += 1;
                            if batch.len() >= BULK_BATCH_OPS {
                                flush_batch(&self.backend, &mut batch)?;
                            }
                        }
                    }
                    if declared_consumed != sec_rows {
                        return Err(StateError::Snapshot(format!(
                            "{SEC_INDEX256}: declared row_count {sec_rows} != actual chunk framing+rows {declared_consumed}"
                        )));
                    }
                    standard_sections_loaded += 1;
                    total_rows_loaded += count_rows;
                }
                SEC_INDEX_DOUBLE => {
                    let mut count_rows = 0u64;
                    let mut declared_consumed = 0u64;
                    while sec.remaining > 0 {
                        let tid = sec.read_i64("idx_double.table_id")?;
                        let (code, scope, table) =
                            resolve_tid(&table_id_map, tid, SEC_INDEX_DOUBLE)?;
                        let chunk_len = sec.read_varuint32("idx_double.chunk_len")?;
                        if chunk_len == 0 {
                            return Err(StateError::Snapshot(format!(
                                "{SEC_INDEX_DOUBLE}: empty contract chunk (chunk_len == 0) for table_id {tid}"
                            )));
                        }
                        declared_consumed = declared_consumed
                            .checked_add(2 + u64::from(chunk_len))
                            .ok_or_else(|| {
                                StateError::Snapshot(format!(
                                    "{SEC_INDEX_DOUBLE}: declared row counter overflow"
                                ))
                            })?;
                        if declared_consumed > sec_rows {
                            return Err(StateError::Snapshot(format!(
                                "{SEC_INDEX_DOUBLE}: chunk framing+rows ({declared_consumed}) exceeds declared section row_count ({sec_rows})"
                            )));
                        }
                        for _ in 0..chunk_len {
                            let pk = sec.read_u64("idx_double.primary_key")?;
                            let payer = sec.read_u64("idx_double.payer")?;
                            let bits = sec.read_u64("idx_double.secondary_key")?;
                            let sec_key = Float64Key::from_bits(bits)?;
                            let mut val = [0u8; 16];
                            val[..8].copy_from_slice(&payer.to_le_bytes());
                            val[8..16].copy_from_slice(&bits.to_le_bytes());
                            batch.push(StorageWriteOp::Put {
                                slot: StorageSlot::IndexDouble,
                                key: encode_primary_row_key(code, scope, table, pk).to_vec(),
                                value: val.to_vec(),
                            });
                            batch.push(StorageWriteOp::Put {
                                slot: StorageSlot::IndexDoubleBySecondary,
                                key: encode_idx_double_secondary_key(
                                    code, scope, table, sec_key, pk,
                                )
                                .to_vec(),
                                value: bits.to_le_bytes().to_vec(),
                            });
                            count_rows += 1;
                            if batch.len() >= BULK_BATCH_OPS {
                                flush_batch(&self.backend, &mut batch)?;
                            }
                        }
                    }
                    if declared_consumed != sec_rows {
                        return Err(StateError::Snapshot(format!(
                            "{SEC_INDEX_DOUBLE}: declared row_count {sec_rows} != actual chunk framing+rows {declared_consumed}"
                        )));
                    }
                    standard_sections_loaded += 1;
                    total_rows_loaded += count_rows;
                }
                SEC_INDEX_LONG_DOUBLE => {
                    let mut count_rows = 0u64;
                    let mut declared_consumed = 0u64;
                    while sec.remaining > 0 {
                        let tid = sec.read_i64("idx_long_double.table_id")?;
                        let (code, scope, table) =
                            resolve_tid(&table_id_map, tid, SEC_INDEX_LONG_DOUBLE)?;
                        let chunk_len = sec.read_varuint32("idx_long_double.chunk_len")?;
                        if chunk_len == 0 {
                            return Err(StateError::Snapshot(format!(
                                "{SEC_INDEX_LONG_DOUBLE}: empty contract chunk (chunk_len == 0) for table_id {tid}"
                            )));
                        }
                        declared_consumed = declared_consumed
                            .checked_add(2 + u64::from(chunk_len))
                            .ok_or_else(|| {
                                StateError::Snapshot(format!(
                                    "{SEC_INDEX_LONG_DOUBLE}: declared row counter overflow"
                                ))
                            })?;
                        if declared_consumed > sec_rows {
                            return Err(StateError::Snapshot(format!(
                                "{SEC_INDEX_LONG_DOUBLE}: chunk framing+rows ({declared_consumed}) exceeds declared section row_count ({sec_rows})"
                            )));
                        }
                        for _ in 0..chunk_len {
                            let pk = sec.read_u64("idx_long_double.primary_key")?;
                            let payer = sec.read_u64("idx_long_double.payer")?;
                            let bits = sec.read_array::<16>("idx_long_double.secondary_key")?;
                            let sec_key = Float128Key::from_bytes(bits)?;
                            let mut val = [0u8; 24];
                            val[..8].copy_from_slice(&payer.to_le_bytes());
                            val[8..24].copy_from_slice(&bits);
                            batch.push(StorageWriteOp::Put {
                                slot: StorageSlot::IndexLongDouble,
                                key: encode_primary_row_key(code, scope, table, pk).to_vec(),
                                value: val.to_vec(),
                            });
                            batch.push(StorageWriteOp::Put {
                                slot: StorageSlot::IndexLongDoubleBySecondary,
                                key: encode_idx_long_double_secondary_key(
                                    code, scope, table, sec_key, pk,
                                )
                                .to_vec(),
                                value: bits.to_vec(),
                            });
                            count_rows += 1;
                            if batch.len() >= BULK_BATCH_OPS {
                                flush_batch(&self.backend, &mut batch)?;
                            }
                        }
                    }
                    if declared_consumed != sec_rows {
                        return Err(StateError::Snapshot(format!(
                            "{SEC_INDEX_LONG_DOUBLE}: declared row_count {sec_rows} != actual chunk framing+rows {declared_consumed}"
                        )));
                    }
                    standard_sections_loaded += 1;
                    total_rows_loaded += count_rows;
                }
                SEC_PERMISSION => {
                    let mut has_reserved = false;
                    for index in 0..sec_rows {
                        let (owner, name, last_used, raw_bytes) = sec.read_permission_row_raw()?;
                        let key = encode_permission_key(owner, name);
                        if index == 0 {
                            has_reserved = owner == 0 && name == 0;
                        } else if index == 1 && has_reserved {
                            batch.push(StorageWriteOp::Put {
                                slot: StorageSlot::SnapshotMeta,
                                key: META_FIRST_PERMISSION.to_vec(),
                                value: key.to_vec(),
                            });
                        }
                        batch.push(StorageWriteOp::Put {
                            slot: StorageSlot::Permission,
                            key: key.to_vec(),
                            value: raw_bytes,
                        });
                        batch.push(StorageWriteOp::Put {
                            slot: StorageSlot::PermissionUsage,
                            key: key.to_vec(),
                            value: last_used.to_le_bytes().to_vec(),
                        });
                        if batch.len() >= BULK_BATCH_OPS {
                            flush_batch(&self.backend, &mut batch)?;
                        }
                    }
                    sec.ensure_eof()?;
                    standard_sections_loaded += 1;
                    total_rows_loaded += sec_rows;
                }
                SEC_PERMISSION_LINK => {
                    for _ in 0..sec_rows {
                        let row = sec.read_permission_link_row()?;
                        let mut w = BinWriter::new();
                        row.encode(&mut w);
                        batch.push(StorageWriteOp::Put {
                            slot: StorageSlot::PermissionLink,
                            key: encode_permission_link_key(
                                row.account,
                                row.code,
                                row.message_type,
                            )
                            .to_vec(),
                            value: w.into_bytes(),
                        });
                        if batch.len() >= BULK_BATCH_OPS {
                            flush_batch(&self.backend, &mut batch)?;
                        }
                    }
                    sec.ensure_eof()?;
                    standard_sections_loaded += 1;
                    total_rows_loaded += sec_rows;
                }
                SEC_RESOURCE_LIMITS => {
                    for _ in 0..sec_rows {
                        let row = sec.read_resource_limits_row()?;
                        let mut w = BinWriter::new();
                        row.encode(&mut w);
                        batch.push(StorageWriteOp::Put {
                            slot: StorageSlot::ResourceLimits,
                            key: encode_u64_key(row.owner).to_vec(),
                            value: w.into_bytes(),
                        });
                        if batch.len() >= BULK_BATCH_OPS {
                            flush_batch(&self.backend, &mut batch)?;
                        }
                    }
                    sec.ensure_eof()?;
                    standard_sections_loaded += 1;
                    total_rows_loaded += sec_rows;
                }
                SEC_RESOURCE_USAGE => {
                    for _ in 0..sec_rows {
                        let row = sec.read_resource_usage_row()?;
                        let mut w = BinWriter::new();
                        row.encode(&mut w);
                        batch.push(StorageWriteOp::Put {
                            slot: StorageSlot::ResourceUsage,
                            key: encode_u64_key(row.owner).to_vec(),
                            value: w.into_bytes(),
                        });
                        if batch.len() >= BULK_BATCH_OPS {
                            flush_batch(&self.backend, &mut batch)?;
                        }
                    }
                    sec.ensure_eof()?;
                    standard_sections_loaded += 1;
                    total_rows_loaded += sec_rows;
                }
                _ => {
                    // Fork-specific unknown section (e.g. Ultra account_free_actions_object):
                    // preserve verbatim in SnapshotMeta for lossless v8 round-trip export.
                    let payload = sec.read_all_bounded(MAX_SIZE_OF_BYTE_ARRAYS)?;
                    let meta_key = unknown_meta_key(unknown_sections_preserved as u32);
                    let mut encoded = Vec::with_capacity(12 + sec_name.len() + payload.len());
                    encoded.extend_from_slice(&sec_rows.to_le_bytes());
                    encoded.extend_from_slice(&(sec_name.len() as u32).to_le_bytes());
                    encoded.extend_from_slice(sec_name.as_bytes());
                    encoded.extend_from_slice(&payload);
                    batch.push(StorageWriteOp::Put {
                        slot: StorageSlot::SnapshotMeta,
                        key: meta_key,
                        value: encoded,
                    });
                    unknown_sections_preserved += 1;
                    if batch.len() >= BULK_BATCH_OPS {
                        flush_batch(&self.backend, &mut batch)?;
                    }
                }
            }
        }

        // Commit all remaining rows, clear the in-DB loading sentinel, and publish
        // `META_CHECKPOINT_KEY` atomically in one final durable Sync transaction (`PRR-058`).
        batch.push(StorageWriteOp::Delete {
            slot: StorageSlot::SnapshotMeta,
            key: META_SNAPSHOT_LOADING_KEY.to_vec(),
        });
        if let Some(ckpt) = finalized_ckpt {
            batch.push(StorageWriteOp::Put {
                slot: StorageSlot::SnapshotMeta,
                key: META_CHECKPOINT_KEY.to_vec(),
                value: ckpt.encode().to_vec(),
            });
        }
        self.backend
            .apply_batch(&batch, Some(DurabilityMode::Durable))?;
        batch.clear();
        self.backend.sync()?;
        if let Some(bn) = head_block_num {
            self.committed_lib = bn;
        }

        Ok(SnapshotLoadSummary {
            version: hdr.version,
            head_block_num,
            standard_sections_loaded,
            unknown_sections_preserved,
            trailing_extensions_preserved,
            total_rows_loaded,
        })
    }

    /// Exports the current full state (`live_overlay ∪ finalized_backend`) as a valid
    /// 25-section Spring v8 portable snapshot file (raw `.bin` using single-pass seek-patching,
    /// or gzip `.bin.gz` if `path` ends with `.gz`).
    pub fn export_to_v8_snapshot_file(
        &self,
        path: impl AsRef<Path>,
    ) -> Result<SnapshotExportSummary, StateError> {
        let path = path.as_ref();
        let file = File::create(path).map_err(|e| {
            StateError::Snapshot(format!("create snapshot '{}': {e}", path.display()))
        })?;
        let is_gz = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("gz"));
        if is_gz {
            let gz = GzEncoder::new(
                BufWriter::with_capacity(IO_BUF_LEN, file),
                Compression::fast(),
            );
            let (summary, gz_inner) = self.export_to_v8_snapshot_writer_inner(gz)?;
            let mut buf_w = gz_inner
                .finish()
                .map_err(|e| StateError::Snapshot(format!("finish gzip snapshot: {e}")))?;
            buf_w
                .flush()
                .map_err(|e| StateError::Snapshot(format!("flush gzip snapshot: {e}")))?;
            Ok(summary)
        } else {
            let mut summary = self.export_to_v8_snapshot_seekable(file)?;
            summary.uncompressed_sha256 = Checksum256::from_bytes(hash_file_sha256(path)?);
            Ok(summary)
        }
    }

    /// Exports the current full state as a valid 25-section Spring v8 portable snapshot
    /// into any streaming [`Write`] sink (`Vec<u8>`, gzip encoder, pipe, etc.).
    pub fn export_to_v8_snapshot_writer<W: Write>(
        &self,
        writer: W,
    ) -> Result<SnapshotExportSummary, StateError> {
        let (summary, _) = self.export_to_v8_snapshot_writer_inner(writer)?;
        Ok(summary)
    }

    fn export_to_v8_snapshot_seekable<W: Write + Seek>(
        &self,
        writer: W,
    ) -> Result<SnapshotExportSummary, StateError> {
        let mut sink = SeekableV8Sink::new(writer)?;
        let (head_block_num, total_rows) = self.write_all_sections_seekable(&mut sink)?;
        let (bytes, sha, sections_written) = sink.finish()?;
        Ok(SnapshotExportSummary {
            version: 8,
            head_block_num,
            uncompressed_bytes: bytes,
            uncompressed_sha256: Checksum256::from_bytes(sha),
            sections_written,
            total_rows_written: total_rows,
        })
    }

    fn export_to_v8_snapshot_writer_inner<W: Write>(
        &self,
        writer: W,
    ) -> Result<(SnapshotExportSummary, W), StateError> {
        // Use a temporary seekable buffer? No: stream directly using two-pass count-then-write
        // per section so RAM stays strictly O(1) even for >1 GiB snapshots into .bin.gz!
        let mut sink = StreamingV8Sink::new(writer)?;
        let (head_block_num, total_rows) = self.write_all_sections_streaming(&mut sink)?;
        let (inner, bytes, sha, sections_written) = sink.finish()?;
        Ok((
            SnapshotExportSummary {
                version: 8,
                head_block_num,
                uncompressed_bytes: bytes,
                uncompressed_sha256: Checksum256::from_bytes(sha),
                sections_written,
                total_rows_written: total_rows,
            },
            inner,
        ))
    }

    fn collect_table_id_lookup(&self) -> Result<HashMap<(u64, u64, u64), i64>, StateError> {
        let mut map = HashMap::new();
        let mut idx = 0i64;
        self.for_each_merged_in_slot(StorageSlot::TableId, |k, _| {
            let triple = decode_table_key(k).ok_or_else(|| {
                StateError::Snapshot("corrupt table_id key during export".to_owned())
            })?;
            map.insert(triple, idx);
            idx += 1;
            Ok(())
        })?;
        Ok(map)
    }

    fn trailing_for(&self, section_name: &str) -> Result<Vec<u8>, StateError> {
        Ok(self
            .get_slot(StorageSlot::SnapshotMeta, &trail_meta_key(section_name))?
            .unwrap_or_default())
    }

    fn write_all_sections_seekable<W: Write + Seek>(
        &self,
        sink: &mut SeekableV8Sink<W>,
    ) -> Result<(Option<u32>, u64), StateError> {
        let mut total_rows = 1u64; // chain_snapshot_header written by SeekableV8Sink::new

        // 1. block_state
        let bs_bytes = self
            .get_slot(StorageSlot::BlockState, &SINGLETON_KEY)?
            .ok_or_else(|| StateError::Snapshot("missing block_state for export".to_owned()))?;
        let head_block_num = {
            let mut r = BinReader::new(&bs_bytes);
            BlockStateDataV8::decode(&mut r)
                .map_err(|e| StateError::Snapshot(format!("decode stored block_state: {e}")))?
                .block_num()
        };
        let bs_trail = self.trailing_for(SEC_BLOCK_STATE)?;
        sink.write_singleton(SEC_BLOCK_STATE, &bs_bytes, &bs_trail)?;
        total_rows += 1;

        // 2-4. account, account_metadata, account_ram_correction
        total_rows += self.write_flat_slot_seekable(sink, SEC_ACCOUNT, StorageSlot::Account)?;
        total_rows +=
            self.write_flat_slot_seekable(sink, SEC_ACCOUNT_META, StorageSlot::AccountMetadata)?;
        total_rows += self.write_flat_slot_seekable(
            sink,
            SEC_ACCOUNT_RAM_CORR,
            StorageSlot::AccountRamCorrection,
        )?;

        // 5-7. global_property, protocol_state, dynamic_global_property
        total_rows +=
            self.write_singleton_slot_seekable(sink, SEC_GLOBAL_PROP, StorageSlot::GlobalProperty)?;
        total_rows += self.write_singleton_slot_seekable(
            sink,
            SEC_PROTOCOL_STATE,
            StorageSlot::ProtocolState,
        )?;
        total_rows += self.write_singleton_slot_seekable(
            sink,
            SEC_DYN_GLOBAL_PROP,
            StorageSlot::DynamicGlobalProperty,
        )?;

        // 8. block_summary_object (always 65,536 slots in 0..65536 order)
        total_rows += self.write_block_summary_seekable(sink)?;

        // 9-12. transaction, generated_transaction, table_id, code
        total_rows +=
            self.write_flat_slot_seekable(sink, SEC_TRANSACTION, StorageSlot::Transaction)?;
        total_rows += self.write_flat_slot_seekable(
            sink,
            SEC_GEN_TRANSACTION,
            StorageSlot::GeneratedTransaction,
        )?;
        let tid_map = self.collect_table_id_lookup()?;
        total_rows += self.write_flat_slot_seekable(sink, SEC_TABLE_ID, StorageSlot::TableId)?;
        total_rows += self.write_flat_slot_seekable(sink, SEC_CODE, StorageSlot::Code)?;

        // 13-18. 6 chunked contract database sections
        total_rows += self.write_chunked_kv_seekable(sink, &tid_map)?;
        total_rows += self.write_chunked_fixed_sec_seekable(
            sink,
            SEC_INDEX64,
            StorageSlot::Index64,
            &tid_map,
            16,
        )?;
        total_rows += self.write_chunked_fixed_sec_seekable(
            sink,
            SEC_INDEX128,
            StorageSlot::Index128,
            &tid_map,
            24,
        )?;
        total_rows += self.write_chunked_fixed_sec_seekable(
            sink,
            SEC_INDEX256,
            StorageSlot::Index256,
            &tid_map,
            40,
        )?;
        total_rows += self.write_chunked_fixed_sec_seekable(
            sink,
            SEC_INDEX_DOUBLE,
            StorageSlot::IndexDouble,
            &tid_map,
            16,
        )?;
        total_rows += self.write_chunked_fixed_sec_seekable(
            sink,
            SEC_INDEX_LONG_DOUBLE,
            StorageSlot::IndexLongDouble,
            &tid_map,
            24,
        )?;

        // 19. permission_object (joining current permission_usage_object::last_used!)
        total_rows += self.write_permissions_seekable(sink)?;

        // 20-22. permission_link, resource_limits, resource_usage
        total_rows +=
            self.write_flat_slot_seekable(sink, SEC_PERMISSION_LINK, StorageSlot::PermissionLink)?;
        total_rows +=
            self.write_flat_slot_seekable(sink, SEC_RESOURCE_LIMITS, StorageSlot::ResourceLimits)?;
        total_rows +=
            self.write_flat_slot_seekable(sink, SEC_RESOURCE_USAGE, StorageSlot::ResourceUsage)?;

        // 23-24. resource_limits_state, resource_limits_config
        total_rows += self.write_singleton_slot_seekable(
            sink,
            SEC_RESOURCE_LIMITS_STATE,
            StorageSlot::ResourceLimitsState,
        )?;
        total_rows += self.write_singleton_slot_seekable(
            sink,
            SEC_RESOURCE_LIMITS_CONFIG,
            StorageSlot::ResourceLimitsConfig,
        )?;

        // 25+. Preserved unknown fork sections
        self.write_unknown_sections_seekable(sink)?;

        Ok((head_block_num, total_rows))
    }

    fn write_singleton_slot_seekable<W: Write + Seek>(
        &self,
        sink: &mut SeekableV8Sink<W>,
        sec_name: &str,
        slot: StorageSlot,
    ) -> Result<u64, StateError> {
        let Some(val) = self.get_slot(slot, &SINGLETON_KEY)? else {
            return Err(StateError::Snapshot(format!(
                "missing required singleton section '{sec_name}' for export"
            )));
        };
        let trail = self.trailing_for(sec_name)?;
        sink.write_singleton(sec_name, &val, &trail)?;
        Ok(1)
    }

    fn write_flat_slot_seekable<W: Write + Seek>(
        &self,
        sink: &mut SeekableV8Sink<W>,
        sec_name: &str,
        slot: StorageSlot,
    ) -> Result<u64, StateError> {
        let mut sec = sink.begin_section(sec_name)?;
        let mut rows = 0u64;
        self.for_each_merged_in_slot(slot, |_, v| {
            sec.write_bytes(v)?;
            rows += 1;
            Ok(())
        })?;
        sec.finish(rows)?;
        Ok(rows)
    }

    fn write_block_summary_seekable<W: Write + Seek>(
        &self,
        sink: &mut SeekableV8Sink<W>,
    ) -> Result<u64, StateError> {
        let mut sec = sink.begin_section(SEC_BLOCK_SUMMARY)?;
        let zero = [0u8; 32];
        let mut next_slot = 0u32;
        self.for_each_merged_in_slot(StorageSlot::BlockSummary, |k, v| {
            if k.len() != 2 || v.len() != 32 {
                return Err(StateError::Snapshot(
                    "corrupt block_summary_object entry".to_owned(),
                ));
            }
            let slot = u32::from(u16::from_be_bytes([k[0], k[1]]));
            while next_slot < slot {
                sec.write_bytes(&zero)?;
                next_slot += 1;
            }
            sec.write_bytes(v)?;
            next_slot += 1;
            Ok(())
        })?;
        while next_slot < 65_536 {
            sec.write_bytes(&zero)?;
            next_slot += 1;
        }
        sec.finish(65_536)?;
        Ok(65_536)
    }

    fn for_each_permission_topo<F>(&self, mut emit: F) -> Result<u64, StateError>
    where
        F: FnMut(&[u8]) -> Result<(), StateError>,
    {
        let first_key = self
            .get_slot(StorageSlot::SnapshotMeta, META_FIRST_PERMISSION)?
            .unwrap_or_else(|| {
                // Databases imported before this metadata was recorded used Spring's system owner.
                encode_permission_key(
                    antelope_primitives::Name::encode_unchecked("eosio"),
                    antelope_primitives::Name::encode_unchecked("owner"),
                )
                .to_vec()
            });
        // Spring assigns IDs in input order. Write zero and its aliased usage owner first,
        // then traverse the complete permission trees so their children remain topological.
        let first_identity = if let (Some(mut reserved), Some(mut first)) = (
            self.get_slot(StorageSlot::Permission, &[0; 16])?,
            self.get_slot(StorageSlot::Permission, &first_key)?,
        ) {
            if first_key == [0; 16]
                || reserved.len() < 40
                || first.len() < 40
                || first[..8] != [0; 8]
            {
                return Err(StateError::Snapshot(
                    "invalid reserved or first permission".into(),
                ));
            }
            let identity: [u8; 16] = first[8..24].try_into().expect("16 bytes");
            let owner = u64::from_le_bytes(identity[..8].try_into().expect("8 bytes"));
            let name = u64::from_le_bytes(identity[8..].try_into().expect("8 bytes"));
            if encode_permission_key(owner, name).as_slice() != first_key {
                return Err(StateError::Snapshot(
                    "first permission key/payload mismatch".into(),
                ));
            }
            if let Some(usage) = self.get_slot(StorageSlot::PermissionUsage, &first_key)? {
                if usage.len() != 8 {
                    return Err(StateError::Snapshot(
                        "invalid first permission usage".into(),
                    ));
                }
                first[32..40].copy_from_slice(&usage);
            }
            reserved[32..40].copy_from_slice(&first[32..40]);
            emit(&reserved)?;
            emit(&first)?;
            Some(identity)
        } else {
            None
        };
        let mut emit_remaining = |row: &[u8]| {
            if first_identity.is_some_and(|key| row[8..24] == key || row[8..24] == [0; 16]) {
                Ok(())
            } else {
                emit(row)
            }
        };
        let mut scratch = PermissionTopoScratch::default();
        let mut cur_owner: Option<u64> = None;
        let mut rows = 0u64;

        self.for_each_merged_in_slot(StorageSlot::Permission, |k, v| {
            if k.len() != 16 {
                return Err(StateError::Snapshot(format!(
                    "corrupt permission_object key length {} (expected 16)",
                    k.len()
                )));
            }
            if v.len() < 40 {
                return Err(StateError::Snapshot(
                    "stored permission_object payload shorter than 40-byte header".to_owned(),
                ));
            }
            let parent = u64::from_le_bytes(v[0..8].try_into().expect("8 bytes"));
            let owner = u64::from_le_bytes(v[8..16].try_into().expect("8 bytes"));
            let name = u64::from_le_bytes(v[16..24].try_into().expect("8 bytes"));
            let key_owner = u64::from_be_bytes(k[0..8].try_into().expect("8 bytes"));
            if key_owner != owner {
                return Err(StateError::Snapshot(
                    "corrupt permission_object key/payload owner mismatch".to_owned(),
                ));
            }

            if cur_owner != Some(owner) {
                rows += scratch.flush_owner(&mut emit_remaining)?;
                cur_owner = Some(owner);
            }

            let start = scratch.arena.len();
            scratch.arena.extend_from_slice(v);
            if let Some(usage_bytes) = self.get_slot(StorageSlot::PermissionUsage, k)?
                && usage_bytes.len() == 8
            {
                // Fixed-offset `permission_object.last_used` sits at bytes `32..40`
                // (`parent:8 | owner:8 | name:8 | last_updated:8 | last_used:8 | auth:...`),
                // preserving all core + fork (`EM`/`ED`) authority key types verbatim.
                scratch.arena[start + 32..start + 40].copy_from_slice(&usage_bytes);
            }
            let end = scratch.arena.len();
            scratch.rows.push(BufferedPermission {
                parent,
                name,
                start,
                end,
            });
            Ok(())
        })?;

        rows += scratch.flush_owner(&mut emit_remaining)?;
        Ok(rows)
    }

    fn write_permissions_seekable<W: Write + Seek>(
        &self,
        sink: &mut SeekableV8Sink<W>,
    ) -> Result<u64, StateError> {
        let mut sec = sink.begin_section(SEC_PERMISSION)?;
        let rows = self.for_each_permission_topo(|payload| sec.write_bytes(payload))?;
        sec.finish(rows)?;
        Ok(rows)
    }

    fn write_chunked_kv_seekable<W: Write + Seek>(
        &self,
        sink: &mut SeekableV8Sink<W>,
        tid_map: &HashMap<(u64, u64, u64), i64>,
    ) -> Result<u64, StateError> {
        let mut sec = sink.begin_section(SEC_KEY_VALUE)?;
        let mut logical_rows = 0u64;
        let mut declared_rows = 0u64;
        let mut cur_tid: Option<i64> = None;
        let mut chunk_count = 0u32;
        let mut chunk_buf = BinWriter::new();

        let flush_chunk = |sec: &mut SeekableV8Section<'_, W>,
                           cur_tid: &mut Option<i64>,
                           chunk_count: &mut u32,
                           chunk_buf: &mut BinWriter,
                           declared_rows: &mut u64|
         -> Result<(), StateError> {
            if let Some(tid) = cur_tid.take()
                && *chunk_count > 0
            {
                let mut hdr = BinWriter::new();
                hdr.write_i64(tid);
                hdr.write_varuint32(*chunk_count);
                sec.write_bytes(hdr.as_slice())?;
                sec.write_bytes(chunk_buf.as_slice())?;
                *declared_rows += 2 + u64::from(*chunk_count);
                *chunk_count = 0;
                *chunk_buf = BinWriter::new();
            }
            Ok(())
        };

        self.for_each_merged_in_slot(StorageSlot::KeyValue, |k, v| {
            let (code, scope, table, pk) = decode_primary_row_key(k)
                .ok_or_else(|| StateError::Snapshot("corrupt kv key during export".to_owned()))?;
            let tid = *tid_map.get(&(code, scope, table)).ok_or_else(|| {
                StateError::Snapshot(format!(
                    "kv row references missing table_id ({code}, {scope}, {table})"
                ))
            })?;
            if cur_tid != Some(tid) || chunk_count as usize >= EXPORT_CHUNK_MAX_ROWS {
                flush_chunk(
                    &mut sec,
                    &mut cur_tid,
                    &mut chunk_count,
                    &mut chunk_buf,
                    &mut declared_rows,
                )?;
                cur_tid = Some(tid);
            }
            let (payer, val_bytes) = decode_kv_value(v)?;
            chunk_buf.write_u64(pk);
            chunk_buf.write_u64(payer);
            chunk_buf.write_bytes(val_bytes);
            chunk_count += 1;
            logical_rows += 1;
            Ok(())
        })?;

        flush_chunk(
            &mut sec,
            &mut cur_tid,
            &mut chunk_count,
            &mut chunk_buf,
            &mut declared_rows,
        )?;
        sec.finish(declared_rows)?;
        Ok(logical_rows)
    }

    fn write_chunked_fixed_sec_seekable<W: Write + Seek>(
        &self,
        sink: &mut SeekableV8Sink<W>,
        sec_name: &str,
        slot: StorageSlot,
        tid_map: &HashMap<(u64, u64, u64), i64>,
        expected_val_len: usize,
    ) -> Result<u64, StateError> {
        let mut sec = sink.begin_section(sec_name)?;
        let mut logical_rows = 0u64;
        let mut declared_rows = 0u64;
        let mut cur_tid: Option<i64> = None;
        let mut chunk_count = 0u32;
        let mut chunk_buf: Vec<u8> = Vec::with_capacity(4096);

        let flush_chunk = |sec: &mut SeekableV8Section<'_, W>,
                           cur_tid: &mut Option<i64>,
                           chunk_count: &mut u32,
                           chunk_buf: &mut Vec<u8>,
                           declared_rows: &mut u64|
         -> Result<(), StateError> {
            if let Some(tid) = cur_tid.take()
                && *chunk_count > 0
            {
                let mut hdr = BinWriter::new();
                hdr.write_i64(tid);
                hdr.write_varuint32(*chunk_count);
                sec.write_bytes(hdr.as_slice())?;
                sec.write_bytes(chunk_buf.as_slice())?;
                *declared_rows += 2 + u64::from(*chunk_count);
                *chunk_count = 0;
                chunk_buf.clear();
            }
            Ok(())
        };

        self.for_each_merged_in_slot(slot, |k, v| {
            if v.len() != expected_val_len {
                return Err(StateError::Snapshot(format!(
                    "corrupt {sec_name} value len {} (expected {expected_val_len})",
                    v.len()
                )));
            }
            let (code, scope, table, pk) = decode_primary_row_key(k).ok_or_else(|| {
                StateError::Snapshot(format!("corrupt {sec_name} key during export"))
            })?;
            let tid = *tid_map.get(&(code, scope, table)).ok_or_else(|| {
                StateError::Snapshot(format!(
                    "{sec_name} row references missing table_id ({code}, {scope}, {table})"
                ))
            })?;
            if cur_tid != Some(tid) || chunk_count as usize >= EXPORT_CHUNK_MAX_ROWS {
                flush_chunk(
                    &mut sec,
                    &mut cur_tid,
                    &mut chunk_count,
                    &mut chunk_buf,
                    &mut declared_rows,
                )?;
                cur_tid = Some(tid);
            }
            // Primary value is already [payer: u64 LE][secondary_key_bytes LE] matching snapshot wire format!
            chunk_buf.extend_from_slice(&pk.to_le_bytes());
            chunk_buf.extend_from_slice(v);
            chunk_count += 1;
            logical_rows += 1;
            Ok(())
        })?;

        flush_chunk(
            &mut sec,
            &mut cur_tid,
            &mut chunk_count,
            &mut chunk_buf,
            &mut declared_rows,
        )?;
        sec.finish(declared_rows)?;
        Ok(logical_rows)
    }

    fn write_unknown_sections_seekable<W: Write + Seek>(
        &self,
        sink: &mut SeekableV8Sink<W>,
    ) -> Result<(), StateError> {
        self.for_each_merged_in_slot(StorageSlot::SnapshotMeta, |k, v| {
            if !k.starts_with(META_UNKNOWN_PREFIX) {
                return Ok(());
            }
            let (rows, name, payload) = decode_unknown_meta(v)?;
            let mut sec = sink.begin_section(name)?;
            sec.write_bytes(payload)?;
            sec.finish(rows)?;
            Ok(())
        })
    }

    // ---- Two-pass O(1)-RAM streaming export for non-seekable W: Write / .bin.gz ----

    fn write_all_sections_streaming<W: Write>(
        &self,
        sink: &mut StreamingV8Sink<W>,
    ) -> Result<(Option<u32>, u64), StateError> {
        let mut total_rows = 1u64;

        let bs_bytes = self
            .get_slot(StorageSlot::BlockState, &SINGLETON_KEY)?
            .ok_or_else(|| StateError::Snapshot("missing block_state for export".to_owned()))?;
        let head_block_num = {
            let mut r = BinReader::new(&bs_bytes);
            BlockStateDataV8::decode(&mut r)
                .map_err(|e| StateError::Snapshot(format!("decode stored block_state: {e}")))?
                .block_num()
        };
        let bs_trail = self.trailing_for(SEC_BLOCK_STATE)?;
        sink.write_singleton(SEC_BLOCK_STATE, &bs_bytes, &bs_trail)?;
        total_rows += 1;

        total_rows += self.write_flat_slot_streaming(sink, SEC_ACCOUNT, StorageSlot::Account)?;
        total_rows +=
            self.write_flat_slot_streaming(sink, SEC_ACCOUNT_META, StorageSlot::AccountMetadata)?;
        total_rows += self.write_flat_slot_streaming(
            sink,
            SEC_ACCOUNT_RAM_CORR,
            StorageSlot::AccountRamCorrection,
        )?;

        total_rows += self.write_singleton_slot_streaming(
            sink,
            SEC_GLOBAL_PROP,
            StorageSlot::GlobalProperty,
        )?;
        total_rows += self.write_singleton_slot_streaming(
            sink,
            SEC_PROTOCOL_STATE,
            StorageSlot::ProtocolState,
        )?;
        total_rows += self.write_singleton_slot_streaming(
            sink,
            SEC_DYN_GLOBAL_PROP,
            StorageSlot::DynamicGlobalProperty,
        )?;

        // block_summary_object (always 65,536 slots * 32 bytes in 0..65536 order)
        total_rows += self.write_block_summary_streaming(sink)?;

        total_rows +=
            self.write_flat_slot_streaming(sink, SEC_TRANSACTION, StorageSlot::Transaction)?;
        total_rows += self.write_flat_slot_streaming(
            sink,
            SEC_GEN_TRANSACTION,
            StorageSlot::GeneratedTransaction,
        )?;
        let tid_map = self.collect_table_id_lookup()?;
        total_rows += self.write_flat_slot_streaming(sink, SEC_TABLE_ID, StorageSlot::TableId)?;
        total_rows += self.write_flat_slot_streaming(sink, SEC_CODE, StorageSlot::Code)?;

        total_rows += self.write_chunked_kv_streaming(sink, &tid_map)?;
        total_rows += self.write_chunked_fixed_sec_streaming(
            sink,
            SEC_INDEX64,
            StorageSlot::Index64,
            &tid_map,
            16,
        )?;
        total_rows += self.write_chunked_fixed_sec_streaming(
            sink,
            SEC_INDEX128,
            StorageSlot::Index128,
            &tid_map,
            24,
        )?;
        total_rows += self.write_chunked_fixed_sec_streaming(
            sink,
            SEC_INDEX256,
            StorageSlot::Index256,
            &tid_map,
            40,
        )?;
        total_rows += self.write_chunked_fixed_sec_streaming(
            sink,
            SEC_INDEX_DOUBLE,
            StorageSlot::IndexDouble,
            &tid_map,
            16,
        )?;
        total_rows += self.write_chunked_fixed_sec_streaming(
            sink,
            SEC_INDEX_LONG_DOUBLE,
            StorageSlot::IndexLongDouble,
            &tid_map,
            24,
        )?;

        total_rows += self.write_permissions_streaming(sink)?;
        total_rows +=
            self.write_flat_slot_streaming(sink, SEC_PERMISSION_LINK, StorageSlot::PermissionLink)?;
        total_rows +=
            self.write_flat_slot_streaming(sink, SEC_RESOURCE_LIMITS, StorageSlot::ResourceLimits)?;
        total_rows +=
            self.write_flat_slot_streaming(sink, SEC_RESOURCE_USAGE, StorageSlot::ResourceUsage)?;

        total_rows += self.write_singleton_slot_streaming(
            sink,
            SEC_RESOURCE_LIMITS_STATE,
            StorageSlot::ResourceLimitsState,
        )?;
        total_rows += self.write_singleton_slot_streaming(
            sink,
            SEC_RESOURCE_LIMITS_CONFIG,
            StorageSlot::ResourceLimitsConfig,
        )?;

        self.for_each_merged_in_slot(StorageSlot::SnapshotMeta, |k, v| {
            if !k.starts_with(META_UNKNOWN_PREFIX) {
                return Ok(());
            }
            let (rows, name, payload) = decode_unknown_meta(v)?;
            sink.write_section_header(name, rows, payload.len() as u64)?;
            sink.write_payload(payload)
        })?;

        Ok((head_block_num, total_rows))
    }

    fn write_singleton_slot_streaming<W: Write>(
        &self,
        sink: &mut StreamingV8Sink<W>,
        sec_name: &str,
        slot: StorageSlot,
    ) -> Result<u64, StateError> {
        let Some(val) = self.get_slot(slot, &SINGLETON_KEY)? else {
            return Err(StateError::Snapshot(format!(
                "missing required singleton section '{sec_name}' for export"
            )));
        };
        let trail = self.trailing_for(sec_name)?;
        sink.write_singleton(sec_name, &val, &trail)?;
        Ok(1)
    }

    fn write_flat_slot_streaming<W: Write>(
        &self,
        sink: &mut StreamingV8Sink<W>,
        sec_name: &str,
        slot: StorageSlot,
    ) -> Result<u64, StateError> {
        let mut rows = 0u64;
        let mut payload_len = 0u64;
        self.for_each_merged_in_slot(slot, |_, v| {
            rows += 1;
            payload_len += v.len() as u64;
            Ok(())
        })?;
        sink.write_section_header(sec_name, rows, payload_len)?;
        self.for_each_merged_in_slot(slot, |_, v| sink.write_payload(v))?;
        Ok(rows)
    }

    fn write_block_summary_streaming<W: Write>(
        &self,
        sink: &mut StreamingV8Sink<W>,
    ) -> Result<u64, StateError> {
        // Validate every stored entry before emitting the fixed 65,536-slot header so a corrupt
        // row can never panic or produce a mismatched payload byte count.
        self.for_each_merged_in_slot(StorageSlot::BlockSummary, |k, v| {
            if k.len() != 2 || v.len() != 32 {
                return Err(StateError::Snapshot(
                    "corrupt block_summary_object entry".to_owned(),
                ));
            }
            Ok(())
        })?;
        sink.write_section_header(SEC_BLOCK_SUMMARY, 65_536, 65_536 * 32)?;
        let zero = [0u8; 32];
        let mut next_slot = 0u32;
        self.for_each_merged_in_slot(StorageSlot::BlockSummary, |k, v| {
            let slot = u32::from(u16::from_be_bytes([k[0], k[1]]));
            while next_slot < slot {
                sink.write_payload(&zero)?;
                next_slot += 1;
            }
            sink.write_payload(v)?;
            next_slot += 1;
            Ok(())
        })?;
        while next_slot < 65_536 {
            sink.write_payload(&zero)?;
            next_slot += 1;
        }
        Ok(65_536)
    }

    fn write_permissions_streaming<W: Write>(
        &self,
        sink: &mut StreamingV8Sink<W>,
    ) -> Result<u64, StateError> {
        // PermissionRow wire length is invariant with respect to per-owner topological reordering
        // and last_used patching (fixed 8 bytes at offset 32..40)!
        let mut rows = 0u64;
        let mut payload_len = 0u64;
        self.for_each_merged_in_slot(StorageSlot::Permission, |k, v| {
            if k.len() != 16 {
                return Err(StateError::Snapshot(format!(
                    "corrupt permission_object key length {} (expected 16)",
                    k.len()
                )));
            }
            if v.len() < 40 {
                return Err(StateError::Snapshot(
                    "stored permission_object payload shorter than 40-byte header".to_owned(),
                ));
            }
            rows += 1;
            payload_len += v.len() as u64;
            Ok(())
        })?;
        sink.write_section_header(SEC_PERMISSION, rows, payload_len)?;
        let emitted = self.for_each_permission_topo(|payload| sink.write_payload(payload))?;
        debug_assert_eq!(emitted, rows);
        Ok(emitted)
    }

    fn write_chunked_kv_streaming<W: Write>(
        &self,
        sink: &mut StreamingV8Sink<W>,
        tid_map: &HashMap<(u64, u64, u64), i64>,
    ) -> Result<u64, StateError> {
        // Pass 1: exact (declared_rows, payload_len) in O(1) RAM.
        let mut declared_rows = 0u64;
        let mut payload_len = 0u64;
        let mut cur_tid: Option<i64> = None;
        let mut chunk_count = 0u32;
        self.for_each_merged_in_slot(StorageSlot::KeyValue, |k, v| {
            let (code, scope, table, _) = decode_primary_row_key(k)
                .ok_or_else(|| StateError::Snapshot("corrupt kv key".to_owned()))?;
            let tid = *tid_map
                .get(&(code, scope, table))
                .ok_or_else(|| StateError::Snapshot("kv row missing table_id".to_owned()))?;
            if cur_tid != Some(tid) || chunk_count as usize >= EXPORT_CHUNK_MAX_ROWS {
                if chunk_count > 0 {
                    payload_len += 8 + varuint32_len(chunk_count);
                    declared_rows += 2 + u64::from(chunk_count);
                    chunk_count = 0;
                }
                cur_tid = Some(tid);
            }
            let (_, val_bytes) = decode_kv_value(v)?;
            payload_len += 16 + varuint32_len(val_bytes.len() as u32) + val_bytes.len() as u64;
            chunk_count += 1;
            Ok(())
        })?;
        if chunk_count > 0 {
            payload_len += 8 + varuint32_len(chunk_count);
            declared_rows += 2 + u64::from(chunk_count);
        }

        // Pass 2: stream exact chunks.
        sink.write_section_header(SEC_KEY_VALUE, declared_rows, payload_len)?;
        let mut logical_rows = 0u64;
        let mut cur_tid: Option<i64> = None;
        let mut chunk_count = 0u32;
        let mut chunk_buf = BinWriter::new();

        self.for_each_merged_in_slot(StorageSlot::KeyValue, |k, v| {
            let (code, scope, table, pk) = decode_primary_row_key(k)
                .ok_or_else(|| StateError::Snapshot("corrupt kv key".to_owned()))?;
            let tid = *tid_map
                .get(&(code, scope, table))
                .ok_or_else(|| StateError::Snapshot("kv row missing table_id".to_owned()))?;
            if cur_tid != Some(tid) || chunk_count as usize >= EXPORT_CHUNK_MAX_ROWS {
                if let Some(prev_tid) = cur_tid.take()
                    && chunk_count > 0
                {
                    let mut hdr = BinWriter::new();
                    hdr.write_i64(prev_tid);
                    hdr.write_varuint32(chunk_count);
                    sink.write_payload(hdr.as_slice())?;
                    sink.write_payload(chunk_buf.as_slice())?;
                    chunk_count = 0;
                    chunk_buf = BinWriter::new();
                }
                cur_tid = Some(tid);
            }
            let (payer, val_bytes) = decode_kv_value(v)?;
            chunk_buf.write_u64(pk);
            chunk_buf.write_u64(payer);
            chunk_buf.write_bytes(val_bytes);
            chunk_count += 1;
            logical_rows += 1;
            Ok(())
        })?;
        if let Some(prev_tid) = cur_tid.take()
            && chunk_count > 0
        {
            let mut hdr = BinWriter::new();
            hdr.write_i64(prev_tid);
            hdr.write_varuint32(chunk_count);
            sink.write_payload(hdr.as_slice())?;
            sink.write_payload(chunk_buf.as_slice())?;
        }
        Ok(logical_rows)
    }

    fn write_chunked_fixed_sec_streaming<W: Write>(
        &self,
        sink: &mut StreamingV8Sink<W>,
        sec_name: &str,
        slot: StorageSlot,
        tid_map: &HashMap<(u64, u64, u64), i64>,
        expected_val_len: usize,
    ) -> Result<u64, StateError> {
        let mut declared_rows = 0u64;
        let mut payload_len = 0u64;
        let mut cur_tid: Option<i64> = None;
        let mut chunk_count = 0u32;
        self.for_each_merged_in_slot(slot, |k, v| {
            if v.len() != expected_val_len {
                return Err(StateError::Snapshot(format!(
                    "corrupt {sec_name} value len {} (expected {expected_val_len})",
                    v.len()
                )));
            }
            let (code, scope, table, _) = decode_primary_row_key(k)
                .ok_or_else(|| StateError::Snapshot(format!("corrupt {sec_name} key")))?;
            let tid = *tid_map
                .get(&(code, scope, table))
                .ok_or_else(|| StateError::Snapshot(format!("{sec_name} row missing table_id")))?;
            if cur_tid != Some(tid) || chunk_count as usize >= EXPORT_CHUNK_MAX_ROWS {
                if chunk_count > 0 {
                    payload_len += 8 + varuint32_len(chunk_count);
                    declared_rows += 2 + u64::from(chunk_count);
                    chunk_count = 0;
                }
                cur_tid = Some(tid);
            }
            payload_len += 8 + expected_val_len as u64;
            chunk_count += 1;
            Ok(())
        })?;
        if chunk_count > 0 {
            payload_len += 8 + varuint32_len(chunk_count);
            declared_rows += 2 + u64::from(chunk_count);
        }

        sink.write_section_header(sec_name, declared_rows, payload_len)?;
        let mut logical_rows = 0u64;
        let mut cur_tid: Option<i64> = None;
        let mut chunk_count = 0u32;
        let mut chunk_buf: Vec<u8> = Vec::with_capacity(4096);

        self.for_each_merged_in_slot(slot, |k, v| {
            if v.len() != expected_val_len {
                return Err(StateError::Snapshot(format!(
                    "corrupt {sec_name} value len {} (expected {expected_val_len})",
                    v.len()
                )));
            }
            let (code, scope, table, pk) = decode_primary_row_key(k)
                .ok_or_else(|| StateError::Snapshot(format!("corrupt {sec_name} key")))?;
            let tid = *tid_map
                .get(&(code, scope, table))
                .ok_or_else(|| StateError::Snapshot(format!("{sec_name} row missing table_id")))?;
            if cur_tid != Some(tid) || chunk_count as usize >= EXPORT_CHUNK_MAX_ROWS {
                if let Some(prev_tid) = cur_tid.take()
                    && chunk_count > 0
                {
                    let mut hdr = BinWriter::new();
                    hdr.write_i64(prev_tid);
                    hdr.write_varuint32(chunk_count);
                    sink.write_payload(hdr.as_slice())?;
                    sink.write_payload(&chunk_buf)?;
                    chunk_count = 0;
                    chunk_buf.clear();
                }
                cur_tid = Some(tid);
            }
            chunk_buf.extend_from_slice(&pk.to_le_bytes());
            chunk_buf.extend_from_slice(v);
            chunk_count += 1;
            logical_rows += 1;
            Ok(())
        })?;
        if let Some(prev_tid) = cur_tid.take()
            && chunk_count > 0
        {
            let mut hdr = BinWriter::new();
            hdr.write_i64(prev_tid);
            hdr.write_varuint32(chunk_count);
            sink.write_payload(hdr.as_slice())?;
            sink.write_payload(&chunk_buf)?;
        }
        Ok(logical_rows)
    }
}

// ============================================================================
// Internal streaming reader & writer helpers
// ============================================================================

fn hash_file_sha256(path: &Path) -> Result<[u8; 32], StateError> {
    let mut f = File::open(path).map_err(|e| {
        StateError::Snapshot(format!(
            "reopen snapshot '{}' for sha256: {e}",
            path.display()
        ))
    })?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; IO_BUF_LEN];
    loop {
        let n = f.read(&mut buf).map_err(|e| {
            StateError::Snapshot(format!(
                "read snapshot '{}' for sha256: {e}",
                path.display()
            ))
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().into())
}

fn trail_meta_key(section_name: &str) -> Vec<u8> {
    let mut k = Vec::with_capacity(META_TRAIL_PREFIX.len() + section_name.len());
    k.extend_from_slice(META_TRAIL_PREFIX);
    k.extend_from_slice(section_name.as_bytes());
    k
}

fn unknown_meta_key(index: u32) -> Vec<u8> {
    let mut k = Vec::with_capacity(META_UNKNOWN_PREFIX.len() + 4);
    k.extend_from_slice(META_UNKNOWN_PREFIX);
    k.extend_from_slice(&index.to_be_bytes());
    k
}

fn decode_unknown_meta(v: &[u8]) -> Result<(u64, &str, &[u8]), StateError> {
    if v.len() < 12 {
        return Err(StateError::Snapshot(
            "corrupt SnapshotMeta unknown section entry".to_owned(),
        ));
    }
    let rows = u64::from_le_bytes(v[0..8].try_into().expect("8 bytes"));
    let name_len = u32::from_le_bytes(v[8..12].try_into().expect("4 bytes")) as usize;
    if v.len() < 12 + name_len {
        return Err(StateError::Snapshot(
            "truncated SnapshotMeta unknown section name".to_owned(),
        ));
    }
    let name = std::str::from_utf8(&v[12..12 + name_len])
        .map_err(|_| StateError::Snapshot("invalid UTF-8 in unknown section name".to_owned()))?;
    Ok((rows, name, &v[12 + name_len..]))
}

fn resolve_tid(
    map: &[(u64, u64, u64)],
    tid: i64,
    section: &str,
) -> Result<(u64, u64, u64), StateError> {
    let idx = usize::try_from(tid).map_err(|_| {
        StateError::Snapshot(format!("{section}: negative flattened table_id {tid}"))
    })?;
    map.get(idx).copied().ok_or_else(|| {
        StateError::Snapshot(format!(
            "{section}: flattened table_id {tid} out of bounds (table_id count = {})",
            map.len()
        ))
    })
}

const fn varuint32_len(mut v: u32) -> u64 {
    let mut len = 1u64;
    while v >= 0x80 {
        v >>= 7;
        len += 1;
    }
    len
}

fn open_decompressed_reader<'a>(
    input: SnapshotInput<'a>,
) -> Result<Box<dyn Read + 'a>, StateError> {
    match input {
        SnapshotInput::Path(path) => {
            let mut file = File::open(path).map_err(|e| {
                StateError::Snapshot(format!("open snapshot '{}': {e}", path.display()))
            })?;
            let mut magic = [0u8; 4];
            let n = read_prefix(&mut file, &mut magic).map_err(|e| {
                StateError::Snapshot(format!("peek snapshot '{}': {e}", path.display()))
            })?;
            let chained = Cursor::new(magic[..n].to_vec()).chain(file);
            let buffered = BufReader::with_capacity(IO_BUF_LEN, chained);
            wrap_decompressor(buffered, &magic[..n], Some(path))
        }
        SnapshotInput::Bytes(bytes) => {
            let prefix_len = bytes.len().min(4);
            wrap_decompressor(Cursor::new(bytes), &bytes[..prefix_len], None)
        }
    }
}

fn read_prefix<R: Read>(r: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        let n = r.read(&mut buf[filled..])?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(filled)
}

fn wrap_decompressor<'a, R: Read + 'a>(
    reader: R,
    prefix: &[u8],
    path: Option<&Path>,
) -> Result<Box<dyn Read + 'a>, StateError> {
    let is_zst = prefix.len() >= 4 && prefix[..4] == ZSTD_MAGIC
        || path.is_some_and(|p| {
            p.extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("zst"))
        });
    if is_zst {
        let dec = StreamingDecoder::new(reader)
            .map_err(|e| StateError::Snapshot(format!("init zstd decoder: {e}")))?;
        return Ok(Box::new(BufReader::with_capacity(IO_BUF_LEN, dec)));
    }
    let is_gz = prefix.len() >= 2 && prefix[..2] == GZIP_MAGIC
        || path.is_some_and(|p| {
            p.extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("gz"))
        });
    if is_gz {
        return Ok(Box::new(BufReader::with_capacity(
            IO_BUF_LEN,
            GzDecoder::new(reader),
        )));
    }
    Ok(Box::new(reader))
}

fn read_exact_io<R: Read>(r: &mut R, buf: &mut [u8], ctx: &'static str) -> Result<(), StateError> {
    r.read_exact(buf)
        .map_err(|e| StateError::Snapshot(format!("read {ctx}: {e}")))
}

fn read_u32_io<R: Read>(r: &mut R, ctx: &'static str) -> Result<u32, StateError> {
    let mut b = [0u8; 4];
    read_exact_io(r, &mut b, ctx)?;
    Ok(u32::from_le_bytes(b))
}

fn read_u64_io<R: Read>(r: &mut R, ctx: &'static str) -> Result<u64, StateError> {
    let mut b = [0u8; 8];
    read_exact_io(r, &mut b, ctx)?;
    Ok(u64::from_le_bytes(b))
}

fn read_next_section<'a, R: Read>(
    r: &'a mut R,
) -> Result<Option<(String, u64, BoundedSectionReader<'a, R>)>, StateError> {
    let section_size = read_u64_io(r, "section size")?;
    if section_size == u64::MAX {
        return Ok(None);
    }
    if section_size < 9 {
        return Err(StateError::Snapshot(format!(
            "invalid section size {section_size} (< 9)"
        )));
    }
    let row_count = read_u64_io(r, "section row_count")?;
    let mut name_bytes = Vec::with_capacity(64);
    let mut b = [0u8; 1];
    loop {
        read_exact_io(r, &mut b, "section name")?;
        if b[0] == 0 {
            break;
        }
        name_bytes.push(b[0]);
        if name_bytes.len() > 256 {
            return Err(StateError::Snapshot(
                "section name exceeded 256 bytes without NUL terminator".to_owned(),
            ));
        }
    }
    let header_consumed = 8u64 + name_bytes.len() as u64 + 1;
    if section_size < header_consumed {
        return Err(StateError::Snapshot(format!(
            "section size {section_size} smaller than header {header_consumed}"
        )));
    }
    let name = String::from_utf8(name_bytes)
        .map_err(|_| StateError::Snapshot("non-UTF-8 section name".to_owned()))?;
    let remaining = section_size - header_consumed;
    Ok(Some((
        name,
        row_count,
        BoundedSectionReader {
            reader: r,
            remaining,
        },
    )))
}

struct BoundedSectionReader<'a, R: Read> {
    reader: &'a mut R,
    remaining: u64,
}

impl<R: Read> BoundedSectionReader<'_, R> {
    fn read_exact(&mut self, buf: &mut [u8], ctx: &'static str) -> Result<(), StateError> {
        let need = buf.len() as u64;
        if need > self.remaining {
            return Err(StateError::Snapshot(format!(
                "section underflow reading {ctx}: need {need}, remaining {}",
                self.remaining
            )));
        }
        self.reader
            .read_exact(buf)
            .map_err(|e| StateError::Snapshot(format!("read {ctx}: {e}")))?;
        self.remaining -= need;
        Ok(())
    }

    fn ensure_eof(&self) -> Result<(), StateError> {
        if self.remaining != 0 {
            return Err(StateError::Snapshot(format!(
                "section has {} unparsed trailing bytes",
                self.remaining
            )));
        }
        Ok(())
    }

    fn read_exact_incremental(
        &mut self,
        len: usize,
        ctx: &'static str,
    ) -> Result<Vec<u8>, StateError> {
        let need = len as u64;
        if need > self.remaining {
            return Err(StateError::Snapshot(format!(
                "section underflow reading {ctx}: need {need}, remaining {}",
                self.remaining
            )));
        }
        let mut buf = Vec::with_capacity(len.min(INCREMENTAL_READ_CHUNK_LEN));
        let mut scratch = [0u8; INCREMENTAL_READ_CHUNK_LEN];
        let mut left = len;
        while left > 0 {
            let chunk = left.min(INCREMENTAL_READ_CHUNK_LEN);
            self.read_exact(&mut scratch[..chunk], ctx)?;
            buf.extend_from_slice(&scratch[..chunk]);
            left -= chunk;
        }
        Ok(buf)
    }

    fn read_all_bounded(&mut self, max_len: usize) -> Result<Vec<u8>, StateError> {
        let len = usize::try_from(self.remaining)
            .map_err(|_| StateError::Snapshot("section length overflows usize".to_owned()))?;
        if len > max_len {
            return Err(StateError::Snapshot(format!(
                "section length {len} exceeds bound {max_len}"
            )));
        }
        self.read_exact_incremental(len, "section payload")
    }

    fn read_array<const N: usize>(&mut self, ctx: &'static str) -> Result<[u8; N], StateError> {
        let mut arr = [0u8; N];
        self.read_exact(&mut arr, ctx)?;
        Ok(arr)
    }

    fn read_u8(&mut self, ctx: &'static str) -> Result<u8, StateError> {
        Ok(self.read_array::<1>(ctx)?[0])
    }

    fn read_u16(&mut self, ctx: &'static str) -> Result<u16, StateError> {
        Ok(u16::from_le_bytes(self.read_array::<2>(ctx)?))
    }

    fn read_u32(&mut self, ctx: &'static str) -> Result<u32, StateError> {
        Ok(u32::from_le_bytes(self.read_array::<4>(ctx)?))
    }

    fn read_u64(&mut self, ctx: &'static str) -> Result<u64, StateError> {
        Ok(u64::from_le_bytes(self.read_array::<8>(ctx)?))
    }

    fn read_i64(&mut self, ctx: &'static str) -> Result<i64, StateError> {
        Ok(i64::from_le_bytes(self.read_array::<8>(ctx)?))
    }

    fn read_u128(&mut self, ctx: &'static str) -> Result<u128, StateError> {
        Ok(u128::from_le_bytes(self.read_array::<16>(ctx)?))
    }

    fn read_varuint32(&mut self, ctx: &'static str) -> Result<u32, StateError> {
        let mut val = 0u32;
        let mut shift = 0u32;
        for _ in 0..5 {
            let b = self.read_u8(ctx)?;
            val |= u32::from(b & 0x7f) << shift;
            if (b & 0x80) == 0 {
                return Ok(val);
            }
            shift += 7;
        }
        Err(StateError::Snapshot(format!(
            "malformed varuint32 in {ctx}"
        )))
    }

    fn read_bytes(&mut self, ctx: &'static str) -> Result<Vec<u8>, StateError> {
        let len = self.read_varuint32(ctx)? as usize;
        if len > MAX_SIZE_OF_BYTE_ARRAYS {
            return Err(StateError::Snapshot(format!(
                "{ctx} length {len} exceeds MAX_SIZE_OF_BYTE_ARRAYS"
            )));
        }
        self.read_exact_incremental(len, ctx)
    }

    fn read_account_row(&mut self) -> Result<AccountRow, StateError> {
        Ok(AccountRow {
            name: self.read_u64("account.name")?,
            creation_date: self.read_u32("account.creation_date")?,
            abi: self.read_bytes("account.abi")?,
        })
    }

    fn read_account_metadata_row(&mut self) -> Result<AccountMetadataRow, StateError> {
        Ok(AccountMetadataRow {
            name: self.read_u64("account_metadata.name")?,
            recv_sequence: self.read_u64("account_metadata.recv_sequence")?,
            auth_sequence: self.read_u64("account_metadata.auth_sequence")?,
            code_sequence: self.read_u64("account_metadata.code_sequence")?,
            abi_sequence: self.read_u64("account_metadata.abi_sequence")?,
            code_hash: self.read_array::<32>("account_metadata.code_hash")?,
            last_code_update: self.read_i64("account_metadata.last_code_update")?,
            flags: self.read_u32("account_metadata.flags")?,
            vm_type: self.read_u8("account_metadata.vm_type")?,
            vm_version: self.read_u8("account_metadata.vm_version")?,
        })
    }

    fn read_account_ram_correction_row(&mut self) -> Result<AccountRamCorrectionRow, StateError> {
        Ok(AccountRamCorrectionRow {
            name: self.read_u64("account_ram_correction.name")?,
            ram_correction: self.read_u64("account_ram_correction.ram_correction")?,
        })
    }

    fn read_block_summary_row(&mut self) -> Result<BlockSummaryRow, StateError> {
        Ok(BlockSummaryRow {
            block_id: self.read_array::<32>("block_summary.block_id")?,
        })
    }

    fn read_transaction_row(&mut self) -> Result<TransactionRow, StateError> {
        Ok(TransactionRow {
            expiration: self.read_u32("transaction.expiration")?,
            trx_id: self.read_array::<32>("transaction.trx_id")?,
        })
    }

    fn read_generated_transaction_row(&mut self) -> Result<GeneratedTransactionRow, StateError> {
        Ok(GeneratedTransactionRow {
            trx_id: self.read_array::<32>("generated_transaction.trx_id")?,
            sender: self.read_u64("generated_transaction.sender")?,
            sender_id: self.read_u128("generated_transaction.sender_id")?,
            payer: self.read_u64("generated_transaction.payer")?,
            delay_until: self.read_i64("generated_transaction.delay_until")?,
            expiration: self.read_i64("generated_transaction.expiration")?,
            published: self.read_i64("generated_transaction.published")?,
            packed_trx: self.read_bytes("generated_transaction.packed_trx")?,
        })
    }

    fn read_table_id_row(&mut self) -> Result<TableIdRow, StateError> {
        Ok(TableIdRow {
            code: self.read_u64("table_id.code")?,
            scope: self.read_u64("table_id.scope")?,
            table: self.read_u64("table_id.table")?,
            payer: self.read_u64("table_id.payer")?,
            count: self.read_u32("table_id.count")?,
        })
    }

    fn read_code_row(&mut self) -> Result<CodeRow, StateError> {
        Ok(CodeRow {
            code_hash: self.read_array::<32>("code.code_hash")?,
            code: self.read_bytes("code.code")?,
            code_ref_count: self.read_u64("code.code_ref_count")?,
            first_block_used: self.read_u32("code.first_block_used")?,
            vm_type: self.read_u8("code.vm_type")?,
            vm_version: self.read_u8("code.vm_version")?,
        })
    }

    fn read_public_key_into(&mut self, w: &mut BinWriter) -> Result<(), StateError> {
        let variant = self.read_varuint32("public_key.variant")?;
        w.write_varuint32(variant);
        match variant {
            // 0 = K1 (33B compressed), 1 = R1 (33B compressed), 3 = Alcor EM (33B compressed secp256k1)
            0 | 1 | 3 => {
                let pt = self.read_array::<33>("public_key.point")?;
                w.write_raw(&pt);
                Ok(())
            }
            // 2 = WebAuthn (33B point + 1B user_presence + non-empty raw byte rpid;
            // Spring `elliptic_webauthn.hpp:55-63` & `elliptic_webauthn.cpp:276-278` do NOT require UTF-8)
            2 => {
                let pt = self.read_array::<33>("public_key.wa.point")?;
                let up = self.read_u8("public_key.wa.user_presence")?;
                let rpid = self.read_bytes("public_key.wa.rpid")?;
                if rpid.is_empty() {
                    return Err(StateError::Snapshot(
                        "webauthn pubkey must have non empty rpid".to_owned(),
                    ));
                }
                w.write_raw(&pt);
                w.write_u8(up);
                w.write_bytes(&rpid);
                Ok(())
            }
            // 4 = Alcor ED (32B Ed25519 Solana/Phantom public key)
            4 => {
                let pt = self.read_array::<32>("public_key.ed")?;
                w.write_raw(&pt);
                Ok(())
            }
            other => Err(StateError::Snapshot(format!(
                "unknown public_key variant {other}"
            ))),
        }
    }

    fn read_authority_into(&mut self, w: &mut BinWriter) -> Result<(), StateError> {
        let threshold = self.read_u32("authority.threshold")?;
        w.write_u32(threshold);
        let keys_len = self.read_varuint32("authority.keys.len")?;
        w.write_varuint32(keys_len);
        for _ in 0..keys_len {
            self.read_public_key_into(w)?;
            let weight = self.read_u16("key_weight.weight")?;
            w.write_u16(weight);
        }
        let accounts_len = self.read_varuint32("authority.accounts.len")?;
        w.write_varuint32(accounts_len);
        for _ in 0..accounts_len {
            let entry = self.read_array::<18>("permission_level_weight")?;
            w.write_raw(&entry);
        }
        let waits_len = self.read_varuint32("authority.waits.len")?;
        w.write_varuint32(waits_len);
        for _ in 0..waits_len {
            let entry = self.read_array::<6>("wait_weight")?;
            w.write_raw(&entry);
        }
        Ok(())
    }

    fn read_permission_row_raw(&mut self) -> Result<(u64, u64, i64, Vec<u8>), StateError> {
        let parent = self.read_u64("permission.parent")?;
        let owner = self.read_u64("permission.owner")?;
        let name = self.read_u64("permission.name")?;
        let last_updated = self.read_i64("permission.last_updated")?;
        let last_used = self.read_i64("permission.last_used")?;
        let mut w = BinWriter::new();
        w.write_u64(parent);
        w.write_u64(owner);
        w.write_u64(name);
        w.write_i64(last_updated);
        w.write_i64(last_used);
        self.read_authority_into(&mut w)?;
        Ok((owner, name, last_used, w.into_bytes()))
    }

    fn read_permission_link_row(&mut self) -> Result<PermissionLinkRow, StateError> {
        Ok(PermissionLinkRow {
            account: self.read_u64("permission_link.account")?,
            code: self.read_u64("permission_link.code")?,
            message_type: self.read_u64("permission_link.message_type")?,
            required_permission: self.read_u64("permission_link.required_permission")?,
        })
    }

    fn read_resource_limits_row(&mut self) -> Result<ResourceLimitsRow, StateError> {
        Ok(ResourceLimitsRow {
            owner: self.read_u64("resource_limits.owner")?,
            net_weight: self.read_i64("resource_limits.net_weight")?,
            cpu_weight: self.read_i64("resource_limits.cpu_weight")?,
            ram_bytes: self.read_i64("resource_limits.ram_bytes")?,
        })
    }

    fn read_usage_accumulator(&mut self) -> Result<UsageAccumulator, StateError> {
        Ok(UsageAccumulator {
            last_ordinal: self.read_u32("usage_accumulator.last_ordinal")?,
            value_ex: self.read_u64("usage_accumulator.value_ex")?,
            consumed: self.read_u64("usage_accumulator.consumed")?,
        })
    }

    fn read_resource_usage_row(&mut self) -> Result<ResourceUsageRow, StateError> {
        Ok(ResourceUsageRow {
            owner: self.read_u64("resource_usage.owner")?,
            net_usage: self.read_usage_accumulator()?,
            cpu_usage: self.read_usage_accumulator()?,
            ram_usage: self.read_u64("resource_usage.ram_usage")?,
        })
    }
}

// ---- Seekable single-pass v8 writer (O(1) RAM for .bin files) ----

struct SeekableV8Sink<W: Write + Seek> {
    writer: BufWriter<W>,
    sections_written: usize,
    total_bytes: u64,
}

impl<W: Write + Seek> SeekableV8Sink<W> {
    fn new(inner: W) -> Result<Self, StateError> {
        let mut this = Self {
            writer: BufWriter::with_capacity(IO_BUF_LEN, inner),
            sections_written: 0,
            total_bytes: 0,
        };
        this.write_raw(&MAGIC.to_le_bytes())?;
        this.write_raw(&FILE_FORMAT_VERSION.to_le_bytes())?;

        let mut hdr = BinWriter::new();
        ChainSnapshotHeader { version: 8 }.encode(&mut hdr);
        this.write_singleton(SEC_HEADER, hdr.as_slice(), &[])?;
        Ok(this)
    }

    fn write_raw(&mut self, buf: &[u8]) -> Result<(), StateError> {
        self.writer
            .write_all(buf)
            .map_err(|e| StateError::Snapshot(format!("write snapshot: {e}")))?;
        self.total_bytes += buf.len() as u64;
        Ok(())
    }

    fn write_singleton(
        &mut self,
        name: &str,
        encoded: &[u8],
        trailing: &[u8],
    ) -> Result<(), StateError> {
        let size = 8u64 + name.len() as u64 + 1 + encoded.len() as u64 + trailing.len() as u64;
        self.write_raw(&size.to_le_bytes())?;
        self.write_raw(&1u64.to_le_bytes())?;
        self.write_raw(name.as_bytes())?;
        self.write_raw(&[0u8])?;
        self.write_raw(encoded)?;
        if !trailing.is_empty() {
            self.write_raw(trailing)?;
        }
        self.sections_written += 1;
        Ok(())
    }

    fn begin_section<'a>(&'a mut self, name: &str) -> Result<SeekableV8Section<'a, W>, StateError> {
        self.writer
            .flush()
            .map_err(|e| StateError::Snapshot(format!("flush before section: {e}")))?;
        let header_pos = self
            .writer
            .stream_position()
            .map_err(|e| StateError::Snapshot(format!("stream_position: {e}")))?;
        self.write_raw(&[0u8; 16])?; // placeholder [size: u64, rows: u64]
        self.write_raw(name.as_bytes())?;
        self.write_raw(&[0u8])?;
        let header_fixed = 8u64 + name.len() as u64 + 1;
        self.sections_written += 1;
        Ok(SeekableV8Section {
            sink: self,
            header_pos,
            header_fixed,
            payload_bytes: 0,
        })
    }

    fn finish(mut self) -> Result<(u64, [u8; 32], usize), StateError> {
        self.write_raw(&u64::MAX.to_le_bytes())?;
        self.writer
            .flush()
            .map_err(|e| StateError::Snapshot(format!("flush final snapshot: {e}")))?;
        // Compute exact SHA-256 of the patched stream? No, read back from File if needed or hash
        // on finish: Wait — SeekableV8Sink only holds `Write + Seek` (not `Read`), so hash directly
        // is not possible after patching without `Read`. Instead, we keep `SeekableV8Sink` for
        // `File` by computing the SHA-256 over the completed file in `export_to_v8_snapshot_file`!
        let _ = self
            .writer
            .into_inner()
            .map_err(|e| StateError::Snapshot(format!("finalize snapshot writer: {e}")))?;
        Ok((self.total_bytes, [0u8; 32], self.sections_written))
    }
}

struct SeekableV8Section<'a, W: Write + Seek> {
    sink: &'a mut SeekableV8Sink<W>,
    header_pos: u64,
    header_fixed: u64,
    payload_bytes: u64,
}

impl<W: Write + Seek> SeekableV8Section<'_, W> {
    fn write_bytes(&mut self, buf: &[u8]) -> Result<(), StateError> {
        if !buf.is_empty() {
            self.sink.write_raw(buf)?;
            self.payload_bytes += buf.len() as u64;
        }
        Ok(())
    }

    fn finish(self, declared_rows: u64) -> Result<(), StateError> {
        self.sink
            .writer
            .flush()
            .map_err(|e| StateError::Snapshot(format!("flush section: {e}")))?;
        let end_pos = self
            .sink
            .writer
            .stream_position()
            .map_err(|e| StateError::Snapshot(format!("end stream_position: {e}")))?;
        let size = self.header_fixed + self.payload_bytes;
        self.sink
            .writer
            .seek(SeekFrom::Start(self.header_pos))
            .map_err(|e| StateError::Snapshot(format!("seek section header: {e}")))?;
        self.sink
            .writer
            .write_all(&size.to_le_bytes())
            .map_err(|e| StateError::Snapshot(format!("patch section size: {e}")))?;
        self.sink
            .writer
            .write_all(&declared_rows.to_le_bytes())
            .map_err(|e| StateError::Snapshot(format!("patch section rows: {e}")))?;
        self.sink
            .writer
            .flush()
            .map_err(|e| StateError::Snapshot(format!("flush patched header: {e}")))?;
        self.sink
            .writer
            .seek(SeekFrom::Start(end_pos))
            .map_err(|e| StateError::Snapshot(format!("seek back to end: {e}")))?;
        Ok(())
    }
}

// ---- Forward-only streaming v8 writer with live SHA-256 (O(1) RAM) ----

struct StreamingV8Sink<W: Write> {
    writer: BufWriter<W>,
    hasher: Sha256,
    total_bytes: u64,
    sections_written: usize,
}

impl<W: Write> StreamingV8Sink<W> {
    fn new(inner: W) -> Result<Self, StateError> {
        let mut this = Self {
            writer: BufWriter::with_capacity(IO_BUF_LEN, inner),
            hasher: Sha256::new(),
            total_bytes: 0,
            sections_written: 0,
        };
        this.write_raw(&MAGIC.to_le_bytes())?;
        this.write_raw(&FILE_FORMAT_VERSION.to_le_bytes())?;
        let mut hdr = BinWriter::new();
        ChainSnapshotHeader { version: 8 }.encode(&mut hdr);
        this.write_singleton(SEC_HEADER, hdr.as_slice(), &[])?;
        Ok(this)
    }

    fn write_raw(&mut self, buf: &[u8]) -> Result<(), StateError> {
        self.writer
            .write_all(buf)
            .map_err(|e| StateError::Snapshot(format!("write streaming snapshot: {e}")))?;
        self.hasher.update(buf);
        self.total_bytes += buf.len() as u64;
        Ok(())
    }

    fn write_singleton(
        &mut self,
        name: &str,
        encoded: &[u8],
        trailing: &[u8],
    ) -> Result<(), StateError> {
        let payload_len = encoded.len() as u64 + trailing.len() as u64;
        self.write_section_header(name, 1, payload_len)?;
        self.write_payload(encoded)?;
        if !trailing.is_empty() {
            self.write_payload(trailing)?;
        }
        Ok(())
    }

    fn write_section_header(
        &mut self,
        name: &str,
        rows: u64,
        payload_len: u64,
    ) -> Result<(), StateError> {
        let size = 8u64 + name.len() as u64 + 1 + payload_len;
        self.write_raw(&size.to_le_bytes())?;
        self.write_raw(&rows.to_le_bytes())?;
        self.write_raw(name.as_bytes())?;
        self.write_raw(&[0u8])?;
        self.sections_written += 1;
        Ok(())
    }

    fn write_payload(&mut self, buf: &[u8]) -> Result<(), StateError> {
        if !buf.is_empty() {
            self.write_raw(buf)?;
        }
        Ok(())
    }

    fn finish(mut self) -> Result<(W, u64, [u8; 32], usize), StateError> {
        self.write_raw(&u64::MAX.to_le_bytes())?;
        self.writer
            .flush()
            .map_err(|e| StateError::Snapshot(format!("flush streaming snapshot: {e}")))?;
        let inner = self
            .writer
            .into_inner()
            .map_err(|e| StateError::Snapshot(format!("finalize streaming snapshot: {e}")))?;
        Ok((
            inner,
            self.total_bytes,
            self.hasher.finalize().into(),
            self.sections_written,
        ))
    }
}

// ---- Per-owner permission topological ordering scratch (O(1) RAM per owner) ----

struct BufferedPermission {
    parent: u64,
    name: u64,
    start: usize,
    end: usize,
}

#[derive(Default)]
struct PermissionTopoScratch {
    arena: Vec<u8>,
    rows: Vec<BufferedPermission>,
    by_parent: Vec<usize>,
    emitted: Vec<bool>,
    frontier: Vec<usize>,
    next_frontier: Vec<usize>,
}

impl PermissionTopoScratch {
    fn clear(&mut self) {
        self.arena.clear();
        self.rows.clear();
        self.by_parent.clear();
        self.emitted.clear();
        self.frontier.clear();
        self.next_frontier.clear();
    }

    /// Emits all buffered permissions for a single `owner` in deterministic topological order:
    /// 1. Roots (`parent == 0`) first, ordered by `name` ascending.
    /// 2. Breadth-first depth-by-depth: unemitted children whose `parent` was emitted in the
    ///    previous level, ordered by `name` ascending within each depth level.
    /// 3. Deterministic fallback for orphaned or cyclic test-fixture rows (emitting orphan roots
    ///    first, then breaking pure cycles at the smallest unemitted `name`, running BFS after
    ///    each seed) so export never drops a row, duplicates a row, or infinite-loops.
    fn flush_owner<F>(&mut self, emit: &mut F) -> Result<u64, StateError>
    where
        F: FnMut(&[u8]) -> Result<(), StateError>,
    {
        let n = self.rows.len();
        if n == 0 {
            return Ok(0);
        }
        if n == 1 {
            let r = &self.rows[0];
            emit(&self.arena[r.start..r.end])?;
            self.clear();
            return Ok(1);
        }

        // Ensure deterministic ascending `name` order (`StorageSlot::Permission` already yields
        // rows sorted by `(owner, name)`, so driftsort verifies this in O(n)).
        self.rows.sort_by_key(|r| r.name);

        // Stable sort by `parent` preserves ascending `name` order within each parent group.
        self.by_parent.clear();
        self.by_parent.extend(0..n);
        self.by_parent.sort_by_key(|&idx| self.rows[idx].parent);

        self.emitted.clear();
        self.emitted.resize(n, false);
        let mut emitted_count = 0usize;

        // Depth 0: roots (`parent == 0`), already in ascending `name` order.
        self.frontier.clear();
        let roots_end = self
            .by_parent
            .partition_point(|&idx| self.rows[idx].parent == 0);
        for &idx in &self.by_parent[..roots_end] {
            self.emitted[idx] = true;
            emitted_count += 1;
            let r = &self.rows[idx];
            emit(&self.arena[r.start..r.end])?;
            self.frontier.push(idx);
        }

        self.drain_bfs(&mut emitted_count, emit)?;

        // Safe deterministic fallback for orphaned or cyclic test fixtures.
        while emitted_count < n {
            self.frontier.clear();
            for idx in 0..n {
                if self.emitted[idx] {
                    continue;
                }
                let parent = self.rows[idx].parent;
                let lo = self.rows.partition_point(|r| r.name < parent);
                let parent_still_unemitted = self.rows[lo..]
                    .iter()
                    .enumerate()
                    .take_while(|(_, r)| r.name == parent)
                    .any(|(off, _)| !self.emitted[lo + off]);
                if !parent_still_unemitted {
                    self.frontier.push(idx);
                }
            }
            if self.frontier.is_empty()
                && let Some(first_unemitted) = self.emitted.iter().position(|&e| !e)
            {
                self.frontier.push(first_unemitted);
            }
            debug_assert!(!self.frontier.is_empty());
            for &idx in &self.frontier {
                self.emitted[idx] = true;
                emitted_count += 1;
                let r = &self.rows[idx];
                emit(&self.arena[r.start..r.end])?;
            }
            self.drain_bfs(&mut emitted_count, emit)?;
        }

        debug_assert_eq!(emitted_count, n);
        self.clear();
        Ok(n as u64)
    }

    fn drain_bfs<F>(&mut self, emitted_count: &mut usize, emit: &mut F) -> Result<(), StateError>
    where
        F: FnMut(&[u8]) -> Result<(), StateError>,
    {
        while !self.frontier.is_empty() {
            self.next_frontier.clear();
            for &parent_idx in &self.frontier {
                let parent_name = self.rows[parent_idx].name;
                let lo = self
                    .by_parent
                    .partition_point(|&idx| self.rows[idx].parent < parent_name);
                for &child_idx in &self.by_parent[lo..] {
                    if self.rows[child_idx].parent != parent_name {
                        break;
                    }
                    if !self.emitted[child_idx] {
                        self.emitted[child_idx] = true;
                        *emitted_count += 1;
                        self.next_frontier.push(child_idx);
                    }
                }
            }
            // `self.rows` is sorted by `name` ascending, so sorting indices orders the full
            // depth level deterministically by `name`.
            self.next_frontier.sort_unstable();
            for &idx in &self.next_frontier {
                let r = &self.rows[idx];
                emit(&self.arena[r.start..r.end])?;
            }
            std::mem::swap(&mut self.frontier, &mut self.next_frontier);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use antelope_primitives::Name;
    use hyperion_snapshot::types::{
        Authority, BlockHeader, BlockRef, BlockStateV8, ChainConfig, FinalityCore,
        FinalizerAuthority, FinalizerPolicy, KeyWeight, PermissionRow, ProposerPolicy, PublicKey,
        QcLink, WasmConfig,
    };
    use tempfile::TempDir;

    use super::*;
    use crate::store::ReversibleLimits;

    fn n(s: &str) -> u64 {
        Name::from_str(s).expect("valid antelope name").as_u64()
    }

    fn sample_authority(seed: u8) -> Authority {
        Authority {
            threshold: 1,
            keys: vec![KeyWeight {
                key: PublicKey::K1([seed; 33]),
                weight: 1,
            }],
            accounts: vec![],
            waits: vec![],
        }
    }

    fn minimal_state_with_singletons() -> ChainState<crate::backend::MemBackend> {
        let mut state = ChainState::new_in_memory(ReversibleLimits::default());
        let mut block_id = [0u8; 32];
        block_id[..4].copy_from_slice(&5_752_577u32.to_be_bytes());

        let bs = BlockStateDataV8 {
            legacy: None,
            savanna: Some(BlockStateV8 {
                block_id,
                header: BlockHeader {
                    timestamp: 1_500_000,
                    producer: n("eosio"),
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
                        source_block_num: 5_752_577,
                        target_block_num: 5_752_576,
                        is_link_strong: true,
                    }],
                    refs: vec![BlockRef {
                        block_id,
                        timestamp: 1_500_000,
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
        let mut bs_w = BinWriter::new();
        bs.encode(&mut bs_w);
        state
            .put_slot_slice(StorageSlot::BlockState, &SINGLETON_KEY, bs_w.into_bytes())
            .unwrap();

        state
            .put_global_property(&GlobalPropertyRow {
                proposed_schedule_block_num: None,
                proposed_schedule: Default::default(),
                configuration: ChainConfig::default(),
                chain_id: [0xCCu8; 32],
                wasm_configuration: WasmConfig::default(),
            })
            .unwrap();
        state
            .put_protocol_state(&ProtocolStateRow::default())
            .unwrap();
        state
            .put_dynamic_global_property(&DynamicGlobalPropertyRow {
                global_action_sequence: 123,
            })
            .unwrap();
        state
            .put_resource_limits_state(&ResourceLimitsStateRow::default())
            .unwrap();
        state
            .put_resource_limits_config(&ResourceLimitsConfigRow::default())
            .unwrap();
        state
    }

    struct InspectedSnapshot {
        sections: Vec<(String, u64)>,
        permissions: Vec<(u64, u64, u64, i64)>,
    }

    /// Parses a raw uncompressed v8 snapshot stream and returns:
    /// - all section names with declared row counts in wire order
    /// - all emitted permission rows as `(parent, owner, name, last_used)` in exact wire order
    fn inspect_v8_snapshot_sections_and_permissions(bytes: &[u8]) -> InspectedSnapshot {
        let mut reader = Cursor::new(bytes);
        assert_eq!(read_u32_io(&mut reader, "magic").unwrap(), MAGIC);
        assert_eq!(
            read_u32_io(&mut reader, "fmt_ver").unwrap(),
            FILE_FORMAT_VERSION
        );

        let mut sections = Vec::new();
        let mut permissions = Vec::new();
        while let Some((name, rows, mut sec)) = read_next_section(&mut reader).unwrap() {
            sections.push((name.clone(), rows));
            if name == SEC_PERMISSION {
                for _ in 0..rows {
                    let (owner, perm_name, last_used, raw) = sec.read_permission_row_raw().unwrap();
                    let parent = u64::from_le_bytes(raw[0..8].try_into().unwrap());
                    permissions.push((parent, owner, perm_name, last_used));
                }
                sec.ensure_eof().unwrap();
            } else {
                let _ = sec.read_all_bounded(MAX_SIZE_OF_BYTE_ARRAYS).unwrap();
            }
        }
        InspectedSnapshot {
            sections,
            permissions,
        }
    }

    #[test]
    fn snapshot_retains_reserved_permissions_usage_owner_on_reload() {
        let mut state = minimal_state_with_singletons();
        let (system, other, owner, active, custom) =
            (n("system"), n("aaa"), n("owner"), n("active"), n("nested"));
        for (account, name, parent) in [
            (0, 0, 0),
            (other, owner, 0),
            (system, owner, 0),
            (system, active, owner),
            (system, custom, active),
        ] {
            let auth = if account == 0 {
                Authority {
                    threshold: 0,
                    keys: vec![],
                    accounts: vec![],
                    waits: vec![],
                }
            } else {
                sample_authority(3)
            };
            state
                .put_permission(&PermissionRow {
                    parent,
                    owner: account,
                    name,
                    last_updated: 0,
                    last_used: 7,
                    auth,
                })
                .unwrap();
        }
        state.set_snapshot_first_permission(system, owner).unwrap();
        for (pass, usage) in [111_i64, 222].into_iter().enumerate() {
            state.put_permission_usage(system, owner, usage).unwrap();
            let mut records = Vec::new();
            let count = state
                .for_each_permission_topo(|raw| {
                    let owner = u64::from_le_bytes(raw[8..16].try_into().unwrap());
                    let name = u64::from_le_bytes(raw[16..24].try_into().unwrap());
                    let last_used = i64::from_le_bytes(raw[32..40].try_into().unwrap());
                    records.push((owner, name, last_used));
                    Ok(())
                })
                .unwrap();
            assert_eq!(count, 5);
            assert_eq!(
                records,
                [
                    (0, 0, usage),
                    (system, owner, usage),
                    (other, owner, 7),
                    (system, active, 7),
                    (system, custom, 7)
                ]
            );
            if pass == 0 {
                let mut snapshot = Vec::new();
                state.export_to_v8_snapshot_writer(&mut snapshot).unwrap();
                let mut reloaded = ChainState::new_in_memory(ReversibleLimits::default());
                reloaded
                    .load_from_v8_snapshot(SnapshotInput::Bytes(&snapshot))
                    .unwrap();
                state = reloaded;
            }
        }
    }

    #[test]
    fn permission_export_topologically_orders_multi_level_hierarchy_seekable_and_streaming() {
        let mut state = minimal_state_with_singletons();

        let alcor = n("alcor");
        let eosio = n("eosio");
        let p_owner = n("owner");
        let p_active = n("active");
        let p_aaa = n("aaa");
        let p_zzz = n("zzz");
        let p_bbb = n("bbb");
        let p_a1 = n("a1");

        // Confirm storage key order would violate Spring parent-before-child without topo sort!
        assert!(p_a1 < p_aaa);
        assert!(p_aaa < p_active);
        assert!(p_active < p_bbb);
        assert!(p_bbb < p_owner);
        assert!(p_owner < p_zzz);

        for acct in [alcor, eosio] {
            state
                .put_account(&AccountRow {
                    name: acct,
                    creation_date: 100,
                    abi: vec![],
                })
                .unwrap();
            state
                .put_account_metadata(&AccountMetadataRow {
                    name: acct,
                    recv_sequence: 1,
                    auth_sequence: 1,
                    code_sequence: 0,
                    abi_sequence: 0,
                    code_hash: [0u8; 32],
                    last_code_update: 0,
                    flags: 0,
                    vm_type: 0,
                    vm_version: 0,
                })
                .unwrap();
            state
                .put_resource_limits(&ResourceLimitsRow {
                    owner: acct,
                    net_weight: 10,
                    cpu_weight: 10,
                    ram_bytes: 1024,
                })
                .unwrap();
            state
                .put_resource_usage(&ResourceUsageRow {
                    owner: acct,
                    net_usage: UsageAccumulator::default(),
                    cpu_usage: UsageAccumulator::default(),
                    ram_usage: 512,
                })
                .unwrap();
        }

        // Seed table_id + key_value + permission_link to exercise all section ordering invariants.
        state
            .kv_store(alcor, alcor, n("orders"), alcor, 1, b"row1")
            .unwrap();
        state
            .put_permission_link(&PermissionLinkRow {
                account: alcor,
                code: eosio,
                message_type: n("transfer"),
                required_permission: p_zzz,
            })
            .unwrap();

        // Insert alcor's 4-level + branched permission tree in deliberately scrambled order:
        //   owner (depth 0)
        //   ├── active (depth 1) -> aaa (depth 2) -> zzz (depth 3)
        //   └── bbb    (depth 1) -> a1  (depth 2)
        for (parent, name, seed, last_used) in [
            (p_aaa, p_zzz, 4u8, 4_000i64),
            (p_active, p_aaa, 3u8, 3_000i64),
            (p_owner, p_active, 2u8, 2_000i64),
            (0u64, p_owner, 1u8, 1_000i64),
            (p_bbb, p_a1, 6u8, 6_000i64),
            (p_owner, p_bbb, 5u8, 5_000i64),
        ] {
            state
                .put_permission(&PermissionRow {
                    parent,
                    owner: alcor,
                    name,
                    last_updated: 500,
                    last_used,
                    auth: sample_authority(seed),
                })
                .unwrap();
        }
        // Mutate PermissionUsage independently of Permission payload to verify bytes 32..40 join!
        state
            .put_permission_usage(alcor, p_active, 222_222)
            .unwrap();
        state.put_permission_usage(alcor, p_zzz, 444_444).unwrap();

        // Second account (`eosio`) with standard `owner -> active`, plus Alcor fork EM key (variant=3)
        // on `active` to verify raw authority bytes + last_used join stay lossless.
        state
            .put_permission(&PermissionRow {
                parent: 0,
                owner: eosio,
                name: p_owner,
                last_updated: 600,
                last_used: 700,
                auth: sample_authority(7),
            })
            .unwrap();
        let mut em_perm = BinWriter::new();
        em_perm.write_u64(p_owner); // parent
        em_perm.write_u64(eosio); // owner
        em_perm.write_u64(p_active); // name
        em_perm.write_i64(601); // last_updated
        em_perm.write_i64(800); // last_used (overridden below via PermissionUsage)
        em_perm.write_u32(1); // threshold
        em_perm.write_varuint32(1); // 1 key
        em_perm.write_varuint32(3); // variant 3 = Alcor EM 33-byte key
        em_perm.write_raw(&[0x03u8; 33]);
        em_perm.write_u16(1); // weight
        em_perm.write_varuint32(0); // accounts
        em_perm.write_varuint32(0); // waits
        state
            .put_permission_raw(eosio, p_active, 800, em_perm.into_bytes())
            .unwrap();
        state
            .put_permission_usage(eosio, p_active, 888_888)
            .unwrap();

        // 1. Seekable export (.bin file)
        let tmp = TempDir::new().unwrap();
        let bin_path = tmp.path().join("topo_seekable.bin");
        let seek_sum = state.export_to_v8_snapshot_file(&bin_path).unwrap();
        let seek_bytes = std::fs::read(&bin_path).unwrap();

        // 2. Streaming export (Write sink)
        let mut stream_bytes = Vec::new();
        let stream_sum = state
            .export_to_v8_snapshot_writer(&mut stream_bytes)
            .unwrap();

        // 3. Streaming gzip export (.bin.gz file)
        let gz_path = tmp.path().join("topo_stream.bin.gz");
        let gz_sum = state.export_to_v8_snapshot_file(&gz_path).unwrap();

        // Seekable and streaming exports MUST be byte-for-byte identical!
        assert_eq!(seek_bytes, stream_bytes);
        assert_eq!(seek_sum.uncompressed_sha256, stream_sum.uncompressed_sha256);
        assert_eq!(seek_sum.uncompressed_sha256, gz_sum.uncompressed_sha256);
        assert_eq!(seek_sum.total_rows_written, stream_sum.total_rows_written);

        // Verify all Spring v8 section-level ordering & FK invariants AND exact permission order.
        for label_and_bytes in [("seekable", &seek_bytes), ("streaming", &stream_bytes)] {
            let inspected = inspect_v8_snapshot_sections_and_permissions(label_and_bytes.1);
            let sections = &inspected.sections;
            let perms = &inspected.permissions;
            let pos = |sec: &str| {
                sections
                    .iter()
                    .position(|(n, _)| n == sec)
                    .unwrap_or_else(|| panic!("missing section {sec} in {}", label_and_bytes.0))
            };
            assert!(pos(SEC_ACCOUNT) < pos(SEC_ACCOUNT_META));
            assert!(pos(SEC_ACCOUNT) < pos(SEC_PERMISSION));
            assert!(pos(SEC_ACCOUNT) < pos(SEC_RESOURCE_LIMITS));
            assert!(pos(SEC_TABLE_ID) < pos(SEC_KEY_VALUE));
            assert!(pos(SEC_TABLE_ID) < pos(SEC_INDEX64));
            assert!(pos(SEC_TABLE_ID) < pos(SEC_INDEX128));
            assert!(pos(SEC_TABLE_ID) < pos(SEC_INDEX256));
            assert!(pos(SEC_TABLE_ID) < pos(SEC_INDEX_DOUBLE));
            assert!(pos(SEC_TABLE_ID) < pos(SEC_INDEX_LONG_DOUBLE));
            assert!(pos(SEC_PERMISSION) < pos(SEC_PERMISSION_LINK));
            assert_eq!(sections[pos(SEC_BLOCK_SUMMARY)].1, 65_536);

            // Simulate Spring `authorization_manager::read_from_snapshot`:
            // every non-zero parent MUST already exist in `(owner, parent)` before child insert!
            let mut seen = BTreeSet::new();
            for &(parent, owner, name, _) in perms {
                if parent != 0 {
                    assert!(
                        seen.contains(&(owner, parent)),
                        "{}: parent ({owner:#x}, {parent:#x}) was NOT emitted before child ({owner:#x}, {name:#x})",
                        label_and_bytes.0
                    );
                }
                assert!(
                    seen.insert((owner, name)),
                    "{}: duplicate permission ({owner:#x}, {name:#x})",
                    label_and_bytes.0
                );
            }

            // Exact deterministic BFS depth-by-depth order per owner + exact PermissionUsage join!
            let expected = vec![
                // `alcor` (`0x34...` < `eosio` `0x55...`)
                (0, alcor, p_owner, 1_000),
                (p_owner, alcor, p_active, 222_222),
                (p_owner, alcor, p_bbb, 5_000),
                (p_bbb, alcor, p_a1, 6_000),
                (p_active, alcor, p_aaa, 3_000),
                (p_aaa, alcor, p_zzz, 444_444),
                // `eosio`
                (0, eosio, p_owner, 700),
                (p_owner, eosio, p_active, 888_888),
            ];
            assert_eq!(*perms, expected, "mismatch in {}", label_and_bytes.0);
        }

        // Round-trip BOTH seekable and streaming snapshots cleanly into fresh states and re-export.
        for src in [
            SnapshotInput::Path(&bin_path),
            SnapshotInput::Bytes(&stream_bytes),
            SnapshotInput::Path(&gz_path),
        ] {
            let mut reloaded = ChainState::new_in_memory(ReversibleLimits::default());
            let load_sum = reloaded.load_from_v8_snapshot(src).unwrap();
            assert_eq!(load_sum.version, 8);
            assert_eq!(load_sum.standard_sections_loaded, 25);
            assert_eq!(
                reloaded
                    .get_permission(alcor, p_active)
                    .unwrap()
                    .unwrap()
                    .last_used,
                222_222
            );
            assert_eq!(
                reloaded
                    .get_permission(alcor, p_zzz)
                    .unwrap()
                    .unwrap()
                    .last_used,
                444_444
            );
            let em_reloaded = reloaded
                .get_permission_raw(eosio, p_active)
                .unwrap()
                .unwrap();
            assert_eq!(
                i64::from_le_bytes(em_reloaded[32..40].try_into().unwrap()),
                888_888
            );

            let mut reexported = Vec::new();
            let reexp_sum = reloaded
                .export_to_v8_snapshot_writer(&mut reexported)
                .unwrap();
            assert_eq!(reexp_sum.uncompressed_sha256, seek_sum.uncompressed_sha256);
            assert_eq!(reexported, seek_bytes);
        }
    }

    #[test]
    fn permission_topo_fallback_handles_orphans_and_cycles_without_dropping_or_looping() {
        let mut state = minimal_state_with_singletons();
        let acct = n("alcor");
        let p_owner = n("owner");
        let p_missing = n("missing");
        let p_z_orphan = n("zorphan");
        let p_a_child = n("achild");
        let p_cyc_a = n("cyca");
        let p_cyc_b = n("cycb");
        let p_cyc_leaf = n("cycleaf");
        let p_self = n("selfloop");

        // Mix a normal root, an orphaned 2-level subtree (`zorphan -> achild` where `achild < zorphan`),
        // a 2-node cycle (`cyca <-> cycb`) with a child (`cycleaf -> cycb`), and a self-loop.
        let rows = [
            (0, p_owner),
            (p_missing, p_z_orphan),
            (p_z_orphan, p_a_child),
            (p_cyc_b, p_cyc_a),
            (p_cyc_a, p_cyc_b),
            (p_cyc_b, p_cyc_leaf),
            (p_self, p_self),
        ];
        for (i, &(parent, name)) in rows.iter().enumerate() {
            state
                .put_permission(&PermissionRow {
                    parent,
                    owner: acct,
                    name,
                    last_updated: 100,
                    last_used: (i as i64 + 1) * 10,
                    auth: sample_authority(i as u8 + 1),
                })
                .unwrap();
        }

        let tmp = TempDir::new().unwrap();
        let bin_path = tmp.path().join("orphan_cycle_seekable.bin");
        let seek_sum = state.export_to_v8_snapshot_file(&bin_path).unwrap();
        let seek_bytes = std::fs::read(&bin_path).unwrap();

        let mut stream_bytes = Vec::new();
        let stream_sum = state
            .export_to_v8_snapshot_writer(&mut stream_bytes)
            .unwrap();

        assert_eq!(seek_bytes, stream_bytes);
        assert_eq!(seek_sum.uncompressed_sha256, stream_sum.uncompressed_sha256);

        let inspected = inspect_v8_snapshot_sections_and_permissions(&stream_bytes);
        let perms = inspected.permissions;
        assert_eq!(
            perms.len(),
            rows.len(),
            "no rows may be dropped or duplicated"
        );

        let emitted_names: Vec<u64> = perms.iter().map(|&(_, _, name, _)| name).collect();
        // Root first, then orphan subtree in topological order (`zorphan` before `achild`),
        // then deterministic cycle breaking (`cyca` -> `cycb` -> `cycleaf`), then `selfloop`.
        assert_eq!(
            emitted_names,
            vec![
                p_owner, p_z_orphan, p_a_child, p_cyc_a, p_cyc_b, p_cyc_leaf, p_self,
            ]
        );

        // Ensure orphaned/cyclic snapshot still round-trips cleanly back into ChainState.
        let mut reloaded = ChainState::new_in_memory(ReversibleLimits::default());
        reloaded
            .load_from_v8_snapshot(SnapshotInput::Bytes(&stream_bytes))
            .unwrap();
        for &(_, name) in &rows {
            assert!(reloaded.has_permission(acct, name).unwrap());
        }
    }
}
