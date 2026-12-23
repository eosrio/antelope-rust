//! Streaming Leap v6 / Spring v8 load and canonical Spring v8 export for [`ChainState`].
//!
//! - **Load (`load_from_v8_snapshot`):** Supports raw `.bin`, `.bin.gz`, `.bin.zst`, and
//!   in-memory byte slices; normalizes Leap v6 at the section boundary, rejects Spring v7
//!   (bug #694) and other schemas, and streams rows directly into the finalized backend
//!   (populating all 25 tables, `block_state`, `permission_usage`, and all 7 auxiliary indexes)
//!   while preserving fork trailing extension bytes and unknown fork sections in `SnapshotMeta`.
//! - **Export (`export_to_v8_snapshot_file` / `export_to_v8_snapshot_writer`):** Streams all
//!   25 standard Spring v8 sections in canonical order across `(live_overlay ∪ finalized_backend)`
//!   plus preserved fork extensions, using `O(1)`-RAM seek-patching for `.bin` files and
//!   bounded-RAM streaming for `.bin.gz` / generic `Write` sinks.

use std::collections::{BTreeSet, HashMap};
use std::fs::File;
use std::io::{self, BufReader, BufWriter, Cursor, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use antelope_primitives::Checksum256;
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use hyperion_snapshot::types::{
    BlockStateDataV8, ChainSnapshotHeader, DynamicGlobalPropertyRow, GlobalPropertyRow,
    ProtocolStateRow, ResourceLimitsConfigRow, ResourceLimitsStateRow,
};
use hyperion_snapshot::{
    BinReader, BinWriter, FILE_FORMAT_VERSION, MAGIC, MAX_SIZE_OF_BYTE_ARRAYS,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::backend::{BulkLoadWriter, DurabilityMode, FinalizedBackend, StorageWriteOp};
use crate::bulk_sort::{
    Idx64Entry, Idx128Entry, Idx256Entry, IdxDoubleEntry, IdxLongDoubleEntry, IndexBucketer,
    KvRadixBucketer, SlotSorter, compute_tid_ranks, sweep_stale_sort_dirs,
};
use crate::keys::{
    SINGLETON_KEY, decode_primary_row_key, decode_table_key, encode_block_summary_key,
    encode_code_key, encode_gen_tx_sender_key, encode_permission_key, encode_permission_link_key,
    encode_table_key, encode_tx_expiration_key, encode_u64_key,
};
use crate::state::{
    ChainState, FinalizedCheckpoint, META_CHECKPOINT_KEY, META_SNAPSHOT_LOADING_KEY,
    decode_kv_value,
};
use crate::store::StateError;
use crate::tables::StorageSlot;

mod legacy_tables;
pub use legacy_tables::decode_legacy_sort_tagged_key;
mod legacy_v6;

const IO_BUF_LEN: usize = 256 * 1024;
const FILE_READ_BUF_BYTES: usize = 2 * 1024 * 1024;
const PIPE_CHUNK_BYTES: usize = 2 * 1024 * 1024;
const PIPE_QUEUE_DEPTH: usize = 4;
const INCREMENTAL_READ_CHUNK_LEN: usize = 64 * 1024;
const TABLE_ID_PREALLOC_CAP: usize = 4_096;
const EXPORT_CHUNK_MAX_ROWS: usize = 4_096;
const PROGRESS_LOG_INTERVAL: Duration = Duration::from_secs(5);
const PROGRESS_ROW_MASK: u64 = 0xFFFF; // check clock every 65,536 rows
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];
const GZIP_MAGIC: [u8; 2] = [0x1f, 0x8b];

/// Default RAM budget for external sorting during direct `SnapshotLoadOptions::default()` calls
/// (`256 MiB`, keeping unit tests lightweight while `antelope-node` configures `2048 MiB`+ by default).
pub const DEFAULT_SNAPSHOT_SORT_MEMORY_BYTES: usize = 256 * 1024 * 1024;

/// Configuration options for [`ChainState::load_from_v8_snapshot_with_options`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotLoadOptions {
    /// Maximum RAM budget in bytes for sorting each snapshot section before spilling compressed
    /// radix buckets / runs to disk (default: `256 MiB` in library default; `2048 MiB` in node
    /// runtime, configurable up to high-RAM 64–128+ GiB hosts for zero-spill imports).
    pub sort_memory_bytes: usize,
    /// Optional parent directory for temporary external-sort spill files.
    ///
    /// Required whenever a snapshot section exceeds `sort_memory_bytes` and must spill
    /// to disk (returns an error instead of falling back to the OS temp directory).
    pub temp_dir: Option<PathBuf>,
}

impl Default for SnapshotLoadOptions {
    fn default() -> Self {
        Self {
            sort_memory_bytes: DEFAULT_SNAPSHOT_SORT_MEMORY_BYTES,
            temp_dir: None,
        }
    }
}

mod registry;
use registry::names::*;
pub(crate) use registry::parse_module_row_key;
pub use registry::{
    CORE_IDENTITY_META_KEYS, CORE_SNAPSHOT_META_KEY_PREFIXES, CORE_SNAPSHOT_META_KEYS,
    CoreSectionDescriptor, MAX_MODULE_META_KEY_SUFFIX_LEN, MAX_MODULE_META_KEYS,
    MAX_MODULE_ROW_KEY_LEN, MAX_MODULE_ROW_VALUE_LEN, MAX_MODULE_SECTION_PAYLOAD_BYTES,
    MAX_MODULE_SNAPSHOT_SECTIONS, MAX_SNAPSHOT_SECTION_NAME_LEN, MODULE_META_KEY_PREFIX,
    MODULE_ROW_BUDGET_OVERHEAD_BYTES, MODULE_TABLE_ROW_META_PREFIX, ModuleMetaKey,
    ModuleSectionOutput, ModuleSectionReadFn, ModuleSectionWriteFn, ModuleSnapshotError,
    ModuleSnapshotSection, ProfileSnapshotSchema, SNAPSHOT_HEADER_SECTION, SPRING_CORE_SECTIONS,
    SnapshotRegistryError, SnapshotSectionRegistry, normalize_section_name,
    validate_meta_key_suffix,
};
use registry::{
    CoreSection, ModuleRowSource, ModuleSectionInput, ModuleTableReader, ModuleTableWriter,
    SectionRoute,
};
pub use registry::{
    ModuleSectionInput as ModuleSnapshotSectionInput,
    ModuleTableReader as ModuleSnapshotTableReader, ModuleTableWriter as ModuleSnapshotTableWriter,
};

/// Input source for [`ChainState::load_from_v8_snapshot`].
#[derive(Debug, Clone, Copy)]
pub enum SnapshotInput<'a> {
    /// Path to a `.bin`, `.bin.gz`, or `.bin.zst` Leap v6 or Spring v8 snapshot.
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
    /// Source schema version (`6` or `8`), before normalization.
    pub version: u32,
    /// Snapshot head block number from `block_state`.
    pub head_block_num: Option<u32>,
    /// Standard sections read from the source (19 in Leap v6, 25 in Spring v8).
    pub standard_sections_loaded: usize,
    /// Number of fork-specific unknown sections preserved verbatim.
    pub unknown_sections_preserved: usize,
    /// Number of sections read by the active profile's registered module section readers.
    #[serde(default)]
    pub module_sections_loaded: usize,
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

    /// Returns the active startup-fixed snapshot section registry.
    #[must_use]
    pub fn snapshot_registry(&self) -> &Arc<SnapshotSectionRegistry> {
        &self.snapshot_registry
    }

    /// Activates the startup-built snapshot section registry of the active profile.
    ///
    /// Fails closed when the registry was resolved against a different [`crate::SlotMap`] than
    /// the state's active slot map, or when the database is stamped for another profile.
    pub fn activate_snapshot_registry(
        &mut self,
        registry: Arc<SnapshotSectionRegistry>,
    ) -> Result<(), StateError> {
        if registry.slot_map() != &self.slot_map {
            return Err(StateError::InvalidOperation(format!(
                "snapshot section registry of profile '{}' was built against a different slot map than the active state slot map",
                registry.profile_id()
            )));
        }
        if let Some(identity) = self.backend.read_persisted_identity()?
            && identity.profile_id != registry.profile_id()
        {
            return Err(StateError::InvalidOperation(format!(
                "snapshot section registry of profile '{}' cannot be activated on state stamped for profile '{}'",
                registry.profile_id(),
                identity.profile_id
            )));
        }
        self.snapshot_registry = registry;
        Ok(())
    }

    fn ensure_snapshot_registry_matches_slot_map(&self) -> Result<(), StateError> {
        if self.snapshot_registry.slot_map() != &self.slot_map {
            return Err(StateError::InvalidOperation(format!(
                "active snapshot section registry (profile '{}') does not match the active slot map; activate the profile's registry before snapshot import or export",
                self.snapshot_registry.profile_id()
            )));
        }
        Ok(())
    }

    /// Imports a snapshot under the profile described by `expected_identity` and `registry`.
    ///
    /// Before any state is cleared, verifies the persisted identity and slot map strictly
    /// read-only through the exact Step 3 PR 5 rule
    /// ([`ChainState::check_identity_and_slot_map_without_stamping`]):
    /// - A brand-new empty database is stamped atomically with `expected_identity` and
    ///   `registry.slot_map()` immediately after the snapshot import finalizes its checkpoint
    ///   (safe because a crash between checkpoint finalization and stamping leaves a non-empty
    ///   unstamped database that fails closed on reopen).
    /// - An existing database already stamped for the exact matching profile and slot map is
    ///   accepted without re-stamping.
    /// - An existing pre-PR-5 built-in Spring database (`identity:v1` matched Spring,
    ///   `slot_map:v1` absent) is accepted for canonical Spring with **zero silent migration**
    ///   (`slot_map:v1` is never written).
    /// - An existing non-empty unstamped database, or any database stamped for another profile
    ///   or slot map, is refused fail-closed before touching any state.
    pub fn load_snapshot_for_profile<'a>(
        &mut self,
        source: impl Into<SnapshotInput<'a>>,
        options: SnapshotLoadOptions,
        expected_identity: &antelope_primitives::PersistedIdentity,
        registry: Arc<SnapshotSectionRegistry>,
    ) -> Result<SnapshotLoadSummary, StateError> {
        if expected_identity.profile_id != registry.profile_id() {
            return Err(StateError::InvalidOperation(format!(
                "snapshot import identity profile '{}' does not match the snapshot section registry profile '{}'",
                expected_identity.profile_id,
                registry.profile_id()
            )));
        }
        let pre_outcome = self
            .check_identity_and_slot_map_without_stamping(expected_identity, registry.slot_map())?;
        if matches!(
            pre_outcome,
            crate::state::IdentityAndSlotMapCheckOutcome::UnstampedSpringMigratableWithoutSlotMap
        ) {
            return Err(StateError::InvalidOperation(
                "refusing to stamp persisted identity/slot map during snapshot import into a non-empty unstamped database; snapshot import stamps only into a new, empty database".to_owned(),
            ));
        }

        self.set_slot_map(registry.slot_map().clone());
        self.snapshot_registry = Arc::clone(&registry);

        let summary = self.load_from_v8_snapshot_with_options(source, options)?;
        if matches!(
            pre_outcome,
            crate::state::IdentityAndSlotMapCheckOutcome::UnstampedEmpty
        ) {
            self.backend
                .write_persisted_identity_and_slot_map(expected_identity, registry.slot_map())?;
        }
        Ok(summary)
    }

    fn resolve_active_module_slot(&self, table: &str) -> Result<u8, StateError> {
        let Some(crate::slot_map::ResolvedSlot::Module(entry)) =
            self.slot_map.resolve_by_name(table)
        else {
            return Err(StateError::InvalidOperation(format!(
                "'{table}' is not a module table of the active slot map"
            )));
        };
        let slot_id = entry.slot_id;
        match self.slot_map.resolve(slot_id) {
            Ok(crate::slot_map::ResolvedSlot::Module(resolved)) if resolved.table_name == table => {
                Ok(slot_id)
            }
            _ => Err(StateError::InvalidOperation(format!(
                "'{table}' failed SlotMap::resolve validation as a module slot"
            ))),
        }
    }

    /// Reads one `(key -> value)` row from the active profile's module table `table` (resolved
    /// strictly through [`crate::SlotMap::resolve`]). Core and retired tables are refused.
    pub fn get_module_table_row(
        &self,
        table: &str,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, StateError> {
        let slot_id = self.resolve_active_module_slot(table)?;
        self.get_module_table_row_by_slot(slot_id, key)
    }

    /// Reads one `(key -> value)` row from the active profile's module slot `slot_id` (`>= 64`),
    /// resolved strictly through [`crate::SlotMap::resolve`]. Core slots (`0..=33`), permanently
    /// retired slots (`34`, `35`), reserved core slots (`36..=63`), and unassigned module slots
    /// are unconditionally refused.
    pub fn get_module_table_row_by_slot(
        &self,
        slot_id: u8,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, StateError> {
        match self.slot_map.resolve(slot_id) {
            Ok(crate::slot_map::ResolvedSlot::Module(_)) => {}
            Ok(crate::slot_map::ResolvedSlot::Core(_)) => {
                return Err(StateError::InvalidOperation(format!(
                    "slot {slot_id} is a core table and cannot be read as a module table"
                )));
            }
            Err(err) => {
                return Err(StateError::InvalidOperation(format!(
                    "slot {slot_id} failed SlotMap::resolve validation as a module slot: {err}"
                )));
            }
        }
        if key.is_empty() || key.len() > MAX_MODULE_ROW_KEY_LEN {
            return Err(StateError::InvalidOperation(format!(
                "module row key length {} outside 1..={MAX_MODULE_ROW_KEY_LEN}",
                key.len()
            )));
        }
        let full_key = registry::module_row_key(slot_id, key);
        self.get_slot(StorageSlot::SnapshotMeta, &full_key)
    }

    /// Writes one `(key -> value)` row into the active profile's module table `table` (resolved
    /// strictly through [`crate::SlotMap::resolve`]). Core and retired tables are refused.
    pub fn put_module_table_row(
        &mut self,
        table: &str,
        key: &[u8],
        value: Vec<u8>,
    ) -> Result<(), StateError> {
        let slot_id = self.resolve_active_module_slot(table)?;
        if key.is_empty() || key.len() > MAX_MODULE_ROW_KEY_LEN {
            return Err(StateError::InvalidOperation(format!(
                "module row key length {} outside 1..={MAX_MODULE_ROW_KEY_LEN}",
                key.len()
            )));
        }
        if value.len() > MAX_MODULE_ROW_VALUE_LEN {
            return Err(StateError::InvalidOperation(format!(
                "module row value length {} exceeds {MAX_MODULE_ROW_VALUE_LEN}",
                value.len()
            )));
        }
        let full_key = registry::module_row_key(slot_id, key);
        self.put_slot(StorageSlot::SnapshotMeta, full_key, value)
    }

    /// Deletes one row from the active profile's module table `table`, returning whether it
    /// existed. Core and retired tables are refused.
    pub fn delete_module_table_row(&mut self, table: &str, key: &[u8]) -> Result<bool, StateError> {
        let slot_id = self.resolve_active_module_slot(table)?;
        if key.is_empty() || key.len() > MAX_MODULE_ROW_KEY_LEN {
            return Err(StateError::InvalidOperation(format!(
                "module row key length {} outside 1..={MAX_MODULE_ROW_KEY_LEN}",
                key.len()
            )));
        }
        let full_key = registry::module_row_key(slot_id, key);
        self.delete_slot(StorageSlot::SnapshotMeta, &full_key)
    }

    /// Visits every `(key, value)` row of the active profile's module table `table` in
    /// ascending key order (resolved strictly through the active [`crate::SlotMap`]).
    pub fn for_each_module_table_row(
        &self,
        table: &str,
        f: impl FnMut(&[u8], &[u8]) -> Result<(), StateError>,
    ) -> Result<(), StateError> {
        let slot_id = self.resolve_active_module_slot(table)?;
        self.for_each_module_table_row_by_slot(slot_id, f)
    }

    /// Visits every `(key, value)` row of the active profile's module slot `slot_id` (`>= 64`) in
    /// ascending key order, resolved strictly through [`crate::SlotMap::resolve`]. Core slots
    /// (`0..=33`), permanently retired slots (`34`, `35`), reserved core slots (`36..=63`), and
    /// unassigned module slots are unconditionally refused.
    pub fn for_each_module_table_row_by_slot(
        &self,
        slot_id: u8,
        mut f: impl FnMut(&[u8], &[u8]) -> Result<(), StateError>,
    ) -> Result<(), StateError> {
        match self.slot_map.resolve(slot_id) {
            Ok(crate::slot_map::ResolvedSlot::Module(_)) => {}
            Ok(crate::slot_map::ResolvedSlot::Core(_)) => {
                return Err(StateError::InvalidOperation(format!(
                    "slot {slot_id} is a core table and cannot be scanned as a module table"
                )));
            }
            Err(err) => {
                return Err(StateError::InvalidOperation(format!(
                    "slot {slot_id} is not an active module table in SlotMap: {err}"
                )));
            }
        }
        let prefix = registry::module_row_prefix(slot_id);
        self.for_each_merged_in_slot(StorageSlot::SnapshotMeta, |k, v| {
            if let Some(row_key) = k.strip_prefix(prefix.as_slice()) {
                f(row_key, v)
            } else {
                Ok(())
            }
        })
    }

    fn check_module_meta_key(&self, key: &ModuleMetaKey) -> Result<(), StateError> {
        if key.profile_id() != self.snapshot_registry.profile_id() {
            return Err(StateError::InvalidOperation(format!(
                "module meta key of profile '{}' cannot be used while profile '{}' is active",
                key.profile_id(),
                self.snapshot_registry.profile_id()
            )));
        }
        debug_assert!(
            key.as_bytes()
                .starts_with(MODULE_META_KEY_PREFIX.as_bytes())
        );
        Ok(())
    }

    /// Reads a profile-scoped module meta value (`module/<profile_id>/<suffix>`).
    pub fn module_meta_get(&self, key: &ModuleMetaKey) -> Result<Option<Vec<u8>>, StateError> {
        self.check_module_meta_key(key)?;
        self.get_slot(StorageSlot::SnapshotMeta, key.as_bytes())
    }

    /// Writes a profile-scoped module meta value (`module/<profile_id>/<suffix>`).
    pub fn module_meta_put(
        &mut self,
        key: &ModuleMetaKey,
        value: Vec<u8>,
    ) -> Result<(), StateError> {
        self.check_module_meta_key(key)?;
        if value.len() > MAX_MODULE_ROW_VALUE_LEN {
            return Err(StateError::InvalidOperation(format!(
                "module meta value length {} exceeds {MAX_MODULE_ROW_VALUE_LEN}",
                value.len()
            )));
        }
        self.put_slot(StorageSlot::SnapshotMeta, key.as_bytes().to_vec(), value)
    }

    /// Deletes a profile-scoped module meta value, returning whether it existed.
    pub fn module_meta_delete(&mut self, key: &ModuleMetaKey) -> Result<bool, StateError> {
        self.check_module_meta_key(key)?;
        self.delete_slot(StorageSlot::SnapshotMeta, key.as_bytes())
    }

    /// Loads a Leap v6 or Spring v8 snapshot (`.bin`, `.bin.gz`, `.bin.zst`, or bytes) into
    /// this [`ChainState`], replacing all existing state cleanly using default
    /// [`SnapshotLoadOptions`].
    ///
    /// Both inputs yield Spring v8 state. Rejects v7 (Spring 1.0.0 bug #694) and other versions.
    pub fn load_from_v8_snapshot<'a>(
        &mut self,
        source: impl Into<SnapshotInput<'a>>,
    ) -> Result<SnapshotLoadSummary, StateError> {
        self.load_from_v8_snapshot_with_options(source, SnapshotLoadOptions::default())
    }

    /// Loads a Leap v6 or Spring v8 snapshot (`.bin`, `.bin.gz`, `.bin.zst`, or bytes) into
    /// this [`ChainState`] with explicit sort memory budget and spill directory options.
    ///
    /// Uses pipelined native `libzstd` decompression, bounded-RAM parallel external merge sorting,
    /// and native sorted `MDBX_APPEND` bulk commits (with crash-safe `PRR-058` sentinel protection).
    pub fn load_from_v8_snapshot_with_options<'a>(
        &mut self,
        source: impl Into<SnapshotInput<'a>>,
        options: SnapshotLoadOptions,
    ) -> Result<SnapshotLoadSummary, StateError> {
        let input = source.into();
        self.ensure_snapshot_registry_matches_slot_map()?;
        let (mut reader, progress_counters, seekable_raw_bin) = open_snapshot_stream(input)?;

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

        // Validate the schema before clearing any state.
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
        let leap = hdr.version == 6;
        if !leap && hdr.version != 8 {
            let reason = match hdr.version {
                7 => {
                    "Spring 1.0.0 snapshot v7 is rejected (missing latest_qc_claim_block_active_finalizer_policy & block_ref generations; controller.cpp:2398-2402)"
                }
                0..=5 => "legacy snapshot formats before Leap v6 are unsupported",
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

        // Validated header -> clear old state, durably persist the in-DB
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

        let sort_mem = options.sort_memory_bytes;
        let half_sort_mem = (sort_mem / 2).max(16 * 1024);
        let temp_base: Option<PathBuf> = options.temp_dir.inspect(|dir| {
            // Sweep stale `antelope-snap-sort-*` dirs left by a prior SIGKILL/crash inside
            // our dedicated node-owned `snapshot_temp_dir` (never sweeps shared `/tmp`).
            sweep_stale_sort_dirs(dir);
        });
        let mut progress = ProgressTracker::new(progress_counters);

        let mut bulk = self.backend.begin_bulk_load()?;
        let mut scratch: Vec<u8> = Vec::with_capacity(4096);
        let mut table_id_map: Vec<(u64, u64, u64)> = Vec::new();
        let mut tid_ranks: Arc<Vec<u32>> = Arc::new(Vec::new());
        let mut num_tid_ranks: u32 = 0;
        let mut seen_sections: BTreeSet<String> = BTreeSet::new();
        seen_sections.insert(SEC_HEADER.to_owned());
        let mut head_block_num: Option<u32> = None;
        let mut finalized_ckpt: Option<FinalizedCheckpoint> = None;
        let mut standard_sections_loaded = 1usize; // chain_snapshot_header
        let mut unknown_sections_preserved = 0usize;
        let mut module_sections_loaded = 0usize;
        let mut trailing_extensions_preserved = 0usize;
        let mut total_rows_loaded = 1u64;
        // Section dispatch comes strictly from the startup-fixed registry of the active profile.
        let registry = Arc::clone(&self.snapshot_registry);

        while let Some((sec_name, sec_rows, mut sec)) = read_next_section(&mut reader)? {
            if !seen_sections.insert(sec_name.clone()) {
                return Err(StateError::Snapshot(format!(
                    "duplicate snapshot section '{sec_name}'"
                )));
            }
            if leap && legacy_v6::SPLIT_TABLES.contains(&sec_name.as_str()) {
                return Err(StateError::Snapshot(format!(
                    "unexpected split table section '{sec_name}' in Leap v6 snapshot"
                )));
            }
            let sec_started = Instant::now();
            let rows_before = total_rows_loaded;
            match registry.route(&sec_name) {
                SectionRoute::Core(CoreSection::BlockState) => {
                    if sec_rows != 1 {
                        return Err(StateError::Snapshot(format!(
                            "{SEC_BLOCK_STATE}: expected 1 row, found {sec_rows}"
                        )));
                    }
                    let mut raw = sec.read_all_bounded(MAX_SIZE_OF_BYTE_ARRAYS)?;
                    let (bs, encoded_len) = if leap {
                        legacy_v6::block_state(&mut raw)
                    } else {
                        let mut r = BinReader::new(&raw);
                        BlockStateDataV8::decode(&mut r).map(|bs| (bs, raw.len() - r.remaining()))
                    }
                    .map_err(|e| StateError::Snapshot(format!("decode {SEC_BLOCK_STATE}: {e}")))?;
                    head_block_num = bs.block_num();
                    let trailing = singleton_tail(&raw, encoded_len, leap, SEC_BLOCK_STATE)?;
                    bulk.append_sorted(
                        StorageSlot::BlockState,
                        &SINGLETON_KEY,
                        &raw[..encoded_len],
                    )?;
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
                        bulk.put_unsorted(
                            StorageSlot::SnapshotMeta,
                            &trail_meta_key(SEC_BLOCK_STATE),
                            trailing,
                        )?;
                    }
                    standard_sections_loaded += 1;
                    total_rows_loaded += 1;
                }
                SectionRoute::Core(CoreSection::GlobalProperty) => {
                    if sec_rows != 1 {
                        return Err(StateError::Snapshot(format!(
                            "{SEC_GLOBAL_PROP}: expected 1 row, found {sec_rows}"
                        )));
                    }
                    let mut raw = sec.read_all_bounded(MAX_SIZE_OF_BYTE_ARRAYS)?;
                    let encoded_len = if leap {
                        legacy_v6::global_property(&mut raw)
                    } else {
                        let mut r = BinReader::new(&raw);
                        GlobalPropertyRow::decode(&mut r).map(|_| raw.len() - r.remaining())
                    }
                    .map_err(|e| StateError::Snapshot(format!("decode {SEC_GLOBAL_PROP}: {e}")))?;
                    let trailing = singleton_tail(&raw, encoded_len, leap, SEC_GLOBAL_PROP)?;
                    bulk.append_sorted(
                        StorageSlot::GlobalProperty,
                        &SINGLETON_KEY,
                        &raw[..encoded_len],
                    )?;
                    if !trailing.is_empty() {
                        trailing_extensions_preserved += 1;
                        bulk.put_unsorted(
                            StorageSlot::SnapshotMeta,
                            &trail_meta_key(SEC_GLOBAL_PROP),
                            trailing,
                        )?;
                    }
                    standard_sections_loaded += 1;
                    total_rows_loaded += 1;
                }
                SectionRoute::Core(CoreSection::ProtocolState) => {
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
                    let trailing = singleton_tail(&raw, encoded_len, leap, SEC_PROTOCOL_STATE)?;
                    bulk.append_sorted(
                        StorageSlot::ProtocolState,
                        &SINGLETON_KEY,
                        &raw[..encoded_len],
                    )?;
                    if !trailing.is_empty() {
                        trailing_extensions_preserved += 1;
                        bulk.put_unsorted(
                            StorageSlot::SnapshotMeta,
                            &trail_meta_key(SEC_PROTOCOL_STATE),
                            trailing,
                        )?;
                    }
                    standard_sections_loaded += 1;
                    total_rows_loaded += 1;
                }
                SectionRoute::Core(CoreSection::DynamicGlobalProperty) => {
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
                    let trailing = singleton_tail(&raw, encoded_len, leap, SEC_DYN_GLOBAL_PROP)?;
                    bulk.append_sorted(
                        StorageSlot::DynamicGlobalProperty,
                        &SINGLETON_KEY,
                        &raw[..encoded_len],
                    )?;
                    if !trailing.is_empty() {
                        trailing_extensions_preserved += 1;
                        bulk.put_unsorted(
                            StorageSlot::SnapshotMeta,
                            &trail_meta_key(SEC_DYN_GLOBAL_PROP),
                            trailing,
                        )?;
                    }
                    standard_sections_loaded += 1;
                    total_rows_loaded += 1;
                }
                SectionRoute::Core(CoreSection::ResourceLimitsState) => {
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
                    let trailing =
                        singleton_tail(&raw, encoded_len, leap, SEC_RESOURCE_LIMITS_STATE)?;
                    bulk.append_sorted(
                        StorageSlot::ResourceLimitsState,
                        &SINGLETON_KEY,
                        &raw[..encoded_len],
                    )?;
                    if !trailing.is_empty() {
                        trailing_extensions_preserved += 1;
                        bulk.put_unsorted(
                            StorageSlot::SnapshotMeta,
                            &trail_meta_key(SEC_RESOURCE_LIMITS_STATE),
                            trailing,
                        )?;
                    }
                    standard_sections_loaded += 1;
                    total_rows_loaded += 1;
                }
                SectionRoute::Core(CoreSection::ResourceLimitsConfig) => {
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
                    let trailing =
                        singleton_tail(&raw, encoded_len, leap, SEC_RESOURCE_LIMITS_CONFIG)?;
                    bulk.append_sorted(
                        StorageSlot::ResourceLimitsConfig,
                        &SINGLETON_KEY,
                        &raw[..encoded_len],
                    )?;
                    if !trailing.is_empty() {
                        trailing_extensions_preserved += 1;
                        bulk.put_unsorted(
                            StorageSlot::SnapshotMeta,
                            &trail_meta_key(SEC_RESOURCE_LIMITS_CONFIG),
                            trailing,
                        )?;
                    }
                    standard_sections_loaded += 1;
                    total_rows_loaded += 1;
                }
                SectionRoute::Core(CoreSection::Account) => {
                    let mut sorter = SlotSorter::new(sort_mem, temp_base.clone());
                    for _ in 0..sec_rows {
                        let name = sec.read_account_raw_into(&mut scratch)?;
                        sorter.push(&encode_u64_key(name), &scratch)?;
                        total_rows_loaded += 1;
                        progress.maybe_log(SEC_ACCOUNT, "reading", total_rows_loaded);
                    }
                    sec.ensure_eof()?;
                    drain_slot_to_bulk(
                        sorter,
                        StorageSlot::Account,
                        SEC_ACCOUNT,
                        &mut *bulk,
                        &mut progress,
                        total_rows_loaded,
                    )?;
                    standard_sections_loaded += 1;
                }
                SectionRoute::Core(CoreSection::AccountMetadata) => {
                    let mut sorter = SlotSorter::new(sort_mem, temp_base.clone());
                    for _ in 0..sec_rows {
                        let raw = sec.read_array::<86>("account_metadata_row")?;
                        let name = u64::from_le_bytes(raw[0..8].try_into().expect("8 bytes"));
                        sorter.push(&encode_u64_key(name), &raw)?;
                        total_rows_loaded += 1;
                        progress.maybe_log(SEC_ACCOUNT_META, "reading", total_rows_loaded);
                    }
                    sec.ensure_eof()?;
                    drain_slot_to_bulk(
                        sorter,
                        StorageSlot::AccountMetadata,
                        SEC_ACCOUNT_META,
                        &mut *bulk,
                        &mut progress,
                        total_rows_loaded,
                    )?;
                    standard_sections_loaded += 1;
                }
                SectionRoute::Core(CoreSection::AccountRamCorrection) => {
                    let mut sorter = SlotSorter::new(sort_mem, temp_base.clone());
                    for _ in 0..sec_rows {
                        let raw = sec.read_array::<16>("account_ram_correction_row")?;
                        let name = u64::from_le_bytes(raw[0..8].try_into().expect("8 bytes"));
                        sorter.push(&encode_u64_key(name), &raw)?;
                        total_rows_loaded += 1;
                        progress.maybe_log(SEC_ACCOUNT_RAM_CORR, "reading", total_rows_loaded);
                    }
                    sec.ensure_eof()?;
                    drain_slot_to_bulk(
                        sorter,
                        StorageSlot::AccountRamCorrection,
                        SEC_ACCOUNT_RAM_CORR,
                        &mut *bulk,
                        &mut progress,
                        total_rows_loaded,
                    )?;
                    standard_sections_loaded += 1;
                }
                SectionRoute::Core(CoreSection::BlockSummary) => {
                    if sec_rows > 65_536 {
                        return Err(StateError::Snapshot(format!(
                            "block_summary_object has {sec_rows} rows (max 65536)"
                        )));
                    }
                    // Strictly ascending keys `0..sec_rows`: bypass sorter and stream straight
                    // into `MDBX_APPEND`.
                    for slot_idx in 0..sec_rows {
                        let block_id = sec.read_array::<32>("block_summary.block_id")?;
                        bulk.append_sorted(
                            StorageSlot::BlockSummary,
                            &encode_block_summary_key(slot_idx as u16),
                            &block_id,
                        )?;
                    }
                    sec.ensure_eof()?;
                    standard_sections_loaded += 1;
                    total_rows_loaded += sec_rows;
                }
                SectionRoute::Core(CoreSection::Transaction) => {
                    let mut pri_sorter = SlotSorter::new(half_sort_mem, temp_base.clone());
                    let mut exp_sorter = SlotSorter::new(half_sort_mem, temp_base.clone());
                    for _ in 0..sec_rows {
                        let raw = sec.read_array::<36>("transaction_row")?;
                        let expiration = u32::from_le_bytes(raw[0..4].try_into().expect("4 bytes"));
                        let trx_id: [u8; 32] = raw[4..36].try_into().expect("32 bytes");
                        pri_sorter.push(&trx_id, &raw)?;
                        exp_sorter.push(&encode_tx_expiration_key(expiration, &trx_id), &[])?;
                        total_rows_loaded += 1;
                        progress.maybe_log(SEC_TRANSACTION, "reading", total_rows_loaded);
                    }
                    sec.ensure_eof()?;
                    drain_slot_to_bulk(
                        pri_sorter,
                        StorageSlot::Transaction,
                        SEC_TRANSACTION,
                        &mut *bulk,
                        &mut progress,
                        total_rows_loaded,
                    )?;
                    drain_slot_to_bulk(
                        exp_sorter,
                        StorageSlot::TransactionByExpiration,
                        SEC_TRANSACTION,
                        &mut *bulk,
                        &mut progress,
                        total_rows_loaded,
                    )?;
                    standard_sections_loaded += 1;
                }
                SectionRoute::Core(CoreSection::GeneratedTransaction) => {
                    let mut pri_sorter = SlotSorter::new(half_sort_mem, temp_base.clone());
                    let mut snd_sorter = SlotSorter::new(half_sort_mem, temp_base.clone());
                    for _ in 0..sec_rows {
                        let (trx_id, sender, sender_id) = sec.read_gen_tx_raw_into(&mut scratch)?;
                        pri_sorter.push(&trx_id, &scratch)?;
                        snd_sorter.push(&encode_gen_tx_sender_key(sender, sender_id), &trx_id)?;
                        total_rows_loaded += 1;
                        progress.maybe_log(SEC_GEN_TRANSACTION, "reading", total_rows_loaded);
                    }
                    sec.ensure_eof()?;
                    drain_slot_to_bulk(
                        pri_sorter,
                        StorageSlot::GeneratedTransaction,
                        SEC_GEN_TRANSACTION,
                        &mut *bulk,
                        &mut progress,
                        total_rows_loaded,
                    )?;
                    drain_slot_to_bulk(
                        snd_sorter,
                        StorageSlot::GeneratedTransactionBySenderId,
                        SEC_GEN_TRANSACTION,
                        &mut *bulk,
                        &mut progress,
                        total_rows_loaded,
                    )?;
                    standard_sections_loaded += 1;
                }
                SectionRoute::Core(CoreSection::LegacyContractTables) => {
                    if !leap {
                        return Err(StateError::Snapshot(
                            "unexpected Leap contract_tables section in Spring v8 snapshot"
                                .to_owned(),
                        ));
                    }
                    legacy_tables::load(
                        &mut sec,
                        sec_rows,
                        sort_mem,
                        temp_base.as_deref(),
                        &self.slot_map,
                        &mut *bulk,
                        &mut progress,
                        &mut total_rows_loaded,
                    )?;
                    standard_sections_loaded += 1;
                }
                SectionRoute::Core(CoreSection::TableId) => {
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
                    let mut sorter = SlotSorter::new(sort_mem, temp_base.clone());
                    for _ in 0..sec_rows {
                        let raw = sec.read_array::<36>("table_id_row")?;
                        let code = u64::from_le_bytes(raw[0..8].try_into().expect("8 bytes"));
                        let scope = u64::from_le_bytes(raw[8..16].try_into().expect("8 bytes"));
                        let table = u64::from_le_bytes(raw[16..24].try_into().expect("8 bytes"));
                        table_id_map.push((code, scope, table));
                        sorter.push(&encode_table_key(code, scope, table), &raw)?;
                        total_rows_loaded += 1;
                        progress.maybe_log(SEC_TABLE_ID, "reading", total_rows_loaded);
                    }
                    sec.ensure_eof()?;
                    let (ranks, unique_ranks) = compute_tid_ranks(&table_id_map);
                    tid_ranks = ranks;
                    num_tid_ranks = unique_ranks;
                    drain_slot_to_bulk(
                        sorter,
                        StorageSlot::TableId,
                        SEC_TABLE_ID,
                        &mut *bulk,
                        &mut progress,
                        total_rows_loaded,
                    )?;
                    standard_sections_loaded += 1;
                }
                SectionRoute::Core(CoreSection::Code) => {
                    let mut sorter = SlotSorter::new(sort_mem, temp_base.clone());
                    for _ in 0..sec_rows {
                        let (code_hash, vm_type, vm_version) =
                            sec.read_code_raw_into(&mut scratch)?;
                        sorter.push(&encode_code_key(&code_hash, vm_type, vm_version), &scratch)?;
                        total_rows_loaded += 1;
                        progress.maybe_log(SEC_CODE, "reading", total_rows_loaded);
                    }
                    sec.ensure_eof()?;
                    drain_slot_to_bulk(
                        sorter,
                        StorageSlot::Code,
                        SEC_CODE,
                        &mut *bulk,
                        &mut progress,
                        total_rows_loaded,
                    )?;
                    standard_sections_loaded += 1;
                }
                SectionRoute::Core(CoreSection::KeyValue) => {
                    // Seekable uncompressed local `.bin` zero-spill fast path: when payload
                    // exceeds `sort_mem`, scan chunk offsets once and stream non-overlapping
                    // ascending chunks directly from the `.bin` file in sorted `tid_rank` order!
                    let mut handled_seekable = false;
                    if let Some(ref bin_path) = seekable_raw_bin
                        && sec.remaining > sort_mem as u64
                    {
                        let payload_start = sec.stream_offset();
                        let payload_len = sec.remaining;
                        if let Some(rows_added) = try_load_kv_seekable_bin(
                            bin_path,
                            payload_start,
                            payload_len,
                            sec_rows,
                            &table_id_map,
                            &tid_ranks,
                            &mut sec,
                            &mut *bulk,
                            &mut progress,
                            total_rows_loaded,
                        )? {
                            total_rows_loaded += rows_added;
                            handled_seekable = true;
                        } else {
                            // Non-ascending or overlapping chunks in raw `.bin`: reopen payload
                            // region and route through `KvRadixBucketer` for exact LWW parity.
                            let mut raw_f = File::open(bin_path).map_err(|e| {
                                StateError::Snapshot(format!(
                                    "reopen raw snapshot '{}': {e}",
                                    bin_path.display()
                                ))
                            })?;
                            raw_f.seek(SeekFrom::Start(payload_start)).map_err(|e| {
                                StateError::Snapshot(format!(
                                    "seek raw snapshot '{}': {e}",
                                    bin_path.display()
                                ))
                            })?;
                            let mut sub_stream = BufferedSnapshotStream {
                                buf: Vec::new(),
                                pos: 0,
                                end: 0,
                                eof: false,
                                bytes_consumed: 0,
                                source: StreamSource::Direct(Box::new(BufReader::with_capacity(
                                    FILE_READ_BUF_BYTES,
                                    raw_f.take(payload_len),
                                ))),
                                uncompressed_read: Arc::new(AtomicU64::new(0)),
                            };
                            let mut sub_sec = BoundedSectionReader {
                                reader: &mut sub_stream,
                                remaining: payload_len,
                            };
                            total_rows_loaded = load_kv_section_radix(
                                &mut sub_sec,
                                sec_rows,
                                &table_id_map,
                                Arc::clone(&tid_ranks),
                                num_tid_ranks,
                                sort_mem,
                                temp_base.clone(),
                                &mut scratch,
                                &mut *bulk,
                                &mut progress,
                                total_rows_loaded,
                            )?;
                            handled_seekable = true;
                        }
                    }
                    if !handled_seekable {
                        total_rows_loaded = load_kv_section_radix(
                            &mut sec,
                            sec_rows,
                            &table_id_map,
                            Arc::clone(&tid_ranks),
                            num_tid_ranks,
                            sort_mem,
                            temp_base.clone(),
                            &mut scratch,
                            &mut *bulk,
                            &mut progress,
                            total_rows_loaded,
                        )?;
                    }
                    standard_sections_loaded += 1;
                }
                SectionRoute::Core(CoreSection::Index64) => {
                    let mut bucketer = IndexBucketer::<Idx64Entry>::new(
                        Arc::clone(&tid_ranks),
                        num_tid_ranks,
                        sort_mem,
                        temp_base.clone(),
                    );
                    let mut declared_consumed = 0u64;
                    while sec.remaining > 0 {
                        let tid = sec.read_i64("idx64.table_id")?;
                        let tid_u32 = resolve_tid_index(&table_id_map, tid, SEC_INDEX64)?;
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
                        bucketer.begin_chunk(tid_u32)?;
                        for _ in 0..chunk_len {
                            let pk = sec.read_u64("idx64.primary_key")?;
                            let payer = sec.read_u64("idx64.payer")?;
                            let secondary = sec.read_u64("idx64.secondary_key")?;
                            bucketer.push_entry(Idx64Entry {
                                tid: tid_u32,
                                pk,
                                payer,
                                secondary,
                            })?;
                            total_rows_loaded += 1;
                            progress.maybe_log(SEC_INDEX64, "reading", total_rows_loaded);
                        }
                        bucketer.end_chunk()?;
                    }
                    if declared_consumed != sec_rows {
                        return Err(StateError::Snapshot(format!(
                            "{SEC_INDEX64}: declared row_count {sec_rows} != actual chunk framing+rows {declared_consumed}"
                        )));
                    }
                    bucketer.drain_into(&table_id_map, &mut *bulk, |merged| {
                        if (merged & PROGRESS_ROW_MASK) == 0 {
                            progress.maybe_log_unmasked(SEC_INDEX64, "merging", total_rows_loaded);
                        }
                    })?;
                    standard_sections_loaded += 1;
                }
                SectionRoute::Core(CoreSection::Index128) => {
                    let mut bucketer = IndexBucketer::<Idx128Entry>::new(
                        Arc::clone(&tid_ranks),
                        num_tid_ranks,
                        sort_mem,
                        temp_base.clone(),
                    );
                    let mut declared_consumed = 0u64;
                    while sec.remaining > 0 {
                        let tid = sec.read_i64("idx128.table_id")?;
                        let tid_u32 = resolve_tid_index(&table_id_map, tid, SEC_INDEX128)?;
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
                        bucketer.begin_chunk(tid_u32)?;
                        for _ in 0..chunk_len {
                            let pk = sec.read_u64("idx128.primary_key")?;
                            let payer = sec.read_u64("idx128.payer")?;
                            let secondary = sec.read_u128("idx128.secondary_key")?;
                            bucketer.push_entry(Idx128Entry {
                                tid: tid_u32,
                                pk,
                                payer,
                                secondary,
                            })?;
                            total_rows_loaded += 1;
                            progress.maybe_log(SEC_INDEX128, "reading", total_rows_loaded);
                        }
                        bucketer.end_chunk()?;
                    }
                    if declared_consumed != sec_rows {
                        return Err(StateError::Snapshot(format!(
                            "{SEC_INDEX128}: declared row_count {sec_rows} != actual chunk framing+rows {declared_consumed}"
                        )));
                    }
                    bucketer.drain_into(&table_id_map, &mut *bulk, |merged| {
                        if (merged & PROGRESS_ROW_MASK) == 0 {
                            progress.maybe_log_unmasked(SEC_INDEX128, "merging", total_rows_loaded);
                        }
                    })?;
                    standard_sections_loaded += 1;
                }
                SectionRoute::Core(CoreSection::Index256) => {
                    let mut bucketer = IndexBucketer::<Idx256Entry>::new(
                        Arc::clone(&tid_ranks),
                        num_tid_ranks,
                        sort_mem,
                        temp_base.clone(),
                    );
                    let mut declared_consumed = 0u64;
                    while sec.remaining > 0 {
                        let tid = sec.read_i64("idx256.table_id")?;
                        let tid_u32 = resolve_tid_index(&table_id_map, tid, SEC_INDEX256)?;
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
                        bucketer.begin_chunk(tid_u32)?;
                        for _ in 0..chunk_len {
                            let pk = sec.read_u64("idx256.primary_key")?;
                            let payer = sec.read_u64("idx256.payer")?;
                            let lo = sec.read_u128("idx256.sec0")?;
                            let hi = sec.read_u128("idx256.sec1")?;
                            bucketer.push_entry(Idx256Entry {
                                tid: tid_u32,
                                pk,
                                payer,
                                lo,
                                hi,
                            })?;
                            total_rows_loaded += 1;
                            progress.maybe_log(SEC_INDEX256, "reading", total_rows_loaded);
                        }
                        bucketer.end_chunk()?;
                    }
                    if declared_consumed != sec_rows {
                        return Err(StateError::Snapshot(format!(
                            "{SEC_INDEX256}: declared row_count {sec_rows} != actual chunk framing+rows {declared_consumed}"
                        )));
                    }
                    bucketer.drain_into(&table_id_map, &mut *bulk, |merged| {
                        if (merged & PROGRESS_ROW_MASK) == 0 {
                            progress.maybe_log_unmasked(SEC_INDEX256, "merging", total_rows_loaded);
                        }
                    })?;
                    standard_sections_loaded += 1;
                }
                SectionRoute::Core(CoreSection::IndexDouble) => {
                    let mut bucketer = IndexBucketer::<IdxDoubleEntry>::new(
                        Arc::clone(&tid_ranks),
                        num_tid_ranks,
                        sort_mem,
                        temp_base.clone(),
                    );
                    let mut declared_consumed = 0u64;
                    while sec.remaining > 0 {
                        let tid = sec.read_i64("idx_double.table_id")?;
                        let tid_u32 = resolve_tid_index(&table_id_map, tid, SEC_INDEX_DOUBLE)?;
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
                        bucketer.begin_chunk(tid_u32)?;
                        for _ in 0..chunk_len {
                            let pk = sec.read_u64("idx_double.primary_key")?;
                            let payer = sec.read_u64("idx_double.payer")?;
                            let bits = sec.read_u64("idx_double.secondary_key")?;
                            bucketer.push_entry(IdxDoubleEntry::new(tid_u32, pk, payer, bits)?)?;
                            total_rows_loaded += 1;
                            progress.maybe_log(SEC_INDEX_DOUBLE, "reading", total_rows_loaded);
                        }
                        bucketer.end_chunk()?;
                    }
                    if declared_consumed != sec_rows {
                        return Err(StateError::Snapshot(format!(
                            "{SEC_INDEX_DOUBLE}: declared row_count {sec_rows} != actual chunk framing+rows {declared_consumed}"
                        )));
                    }
                    bucketer.drain_into(&table_id_map, &mut *bulk, |merged| {
                        if (merged & PROGRESS_ROW_MASK) == 0 {
                            progress.maybe_log_unmasked(
                                SEC_INDEX_DOUBLE,
                                "merging",
                                total_rows_loaded,
                            );
                        }
                    })?;
                    standard_sections_loaded += 1;
                }
                SectionRoute::Core(CoreSection::IndexLongDouble) => {
                    let mut bucketer = IndexBucketer::<IdxLongDoubleEntry>::new(
                        Arc::clone(&tid_ranks),
                        num_tid_ranks,
                        sort_mem,
                        temp_base.clone(),
                    );
                    let mut declared_consumed = 0u64;
                    while sec.remaining > 0 {
                        let tid = sec.read_i64("idx_long_double.table_id")?;
                        let tid_u32 = resolve_tid_index(&table_id_map, tid, SEC_INDEX_LONG_DOUBLE)?;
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
                        bucketer.begin_chunk(tid_u32)?;
                        for _ in 0..chunk_len {
                            let pk = sec.read_u64("idx_long_double.primary_key")?;
                            let payer = sec.read_u64("idx_long_double.payer")?;
                            let bits = sec.read_array::<16>("idx_long_double.secondary_key")?;
                            bucketer
                                .push_entry(IdxLongDoubleEntry::new(tid_u32, pk, payer, bits)?)?;
                            total_rows_loaded += 1;
                            progress.maybe_log(SEC_INDEX_LONG_DOUBLE, "reading", total_rows_loaded);
                        }
                        bucketer.end_chunk()?;
                    }
                    if declared_consumed != sec_rows {
                        return Err(StateError::Snapshot(format!(
                            "{SEC_INDEX_LONG_DOUBLE}: declared row_count {sec_rows} != actual chunk framing+rows {declared_consumed}"
                        )));
                    }
                    bucketer.drain_into(&table_id_map, &mut *bulk, |merged| {
                        if (merged & PROGRESS_ROW_MASK) == 0 {
                            progress.maybe_log_unmasked(
                                SEC_INDEX_LONG_DOUBLE,
                                "merging",
                                total_rows_loaded,
                            );
                        }
                    })?;
                    standard_sections_loaded += 1;
                }
                SectionRoute::Core(CoreSection::Permission) => {
                    // 2-for-1 optimization: Permission and PermissionUsage share the exact same
                    // 16-byte key, and `last_used` sits at fixed offset `32..40` inside raw
                    // permission bytes (`parent:8 | owner:8 | name:8 | last_updated:8 | last_used:8`).
                    // Sort once and append both slots simultaneously via `MDBX_APPEND`.
                    let mut sorter = SlotSorter::new(sort_mem, temp_base.clone());
                    let mut has_reserved = false;
                    for index in 0..sec_rows {
                        let (owner, name) = sec.read_permission_row_into(&mut scratch)?;
                        let key = encode_permission_key(owner, name);
                        if index == 0 {
                            has_reserved = owner == 0 && name == 0;
                        } else if index == 1 && has_reserved {
                            bulk.put_unsorted(
                                StorageSlot::SnapshotMeta,
                                META_FIRST_PERMISSION,
                                &key,
                            )?;
                        }
                        sorter.push(&key, &scratch)?;
                        total_rows_loaded += 1;
                        progress.maybe_log(SEC_PERMISSION, "reading", total_rows_loaded);
                    }
                    sec.ensure_eof()?;
                    if !sorter.is_empty() {
                        let mut perm_emitted = 0u64;
                        let mut usage_emitted = 0u64;
                        let sorter_emitted = sorter.drain_into(|k, v| {
                            bulk.append_sorted(StorageSlot::Permission, k, v)?;
                            perm_emitted += 1;
                            bulk.append_sorted(StorageSlot::PermissionUsage, k, &v[32..40])?;
                            usage_emitted += 1;
                            if (perm_emitted & PROGRESS_ROW_MASK) == 0 {
                                progress.maybe_log_unmasked(
                                    SEC_PERMISSION,
                                    "merging",
                                    total_rows_loaded,
                                );
                            }
                            Ok(())
                        })?;
                        if perm_emitted != sorter_emitted || usage_emitted != sorter_emitted {
                            return Err(StateError::Snapshot(format!(
                                "{SEC_PERMISSION} 2-for-1 row-count mismatch: perm={perm_emitted}, usage={usage_emitted}, sorter={sorter_emitted}"
                            )));
                        }
                    }
                    standard_sections_loaded += 1;
                }
                SectionRoute::Core(CoreSection::PermissionLink) => {
                    let mut sorter = SlotSorter::new(sort_mem, temp_base.clone());
                    for _ in 0..sec_rows {
                        let raw = sec.read_array::<32>("permission_link_row")?;
                        let account = u64::from_le_bytes(raw[0..8].try_into().expect("8 bytes"));
                        let code = u64::from_le_bytes(raw[8..16].try_into().expect("8 bytes"));
                        let message_type =
                            u64::from_le_bytes(raw[16..24].try_into().expect("8 bytes"));
                        sorter.push(
                            &encode_permission_link_key(account, code, message_type),
                            &raw,
                        )?;
                        total_rows_loaded += 1;
                        progress.maybe_log(SEC_PERMISSION_LINK, "reading", total_rows_loaded);
                    }
                    sec.ensure_eof()?;
                    drain_slot_to_bulk(
                        sorter,
                        StorageSlot::PermissionLink,
                        SEC_PERMISSION_LINK,
                        &mut *bulk,
                        &mut progress,
                        total_rows_loaded,
                    )?;
                    standard_sections_loaded += 1;
                }
                SectionRoute::Core(CoreSection::ResourceLimits) => {
                    let mut sorter = SlotSorter::new(sort_mem, temp_base.clone());
                    for _ in 0..sec_rows {
                        let raw = sec.read_array::<32>("resource_limits_row")?;
                        let owner = u64::from_le_bytes(raw[0..8].try_into().expect("8 bytes"));
                        sorter.push(&encode_u64_key(owner), &raw)?;
                        total_rows_loaded += 1;
                        progress.maybe_log(SEC_RESOURCE_LIMITS, "reading", total_rows_loaded);
                    }
                    sec.ensure_eof()?;
                    drain_slot_to_bulk(
                        sorter,
                        StorageSlot::ResourceLimits,
                        SEC_RESOURCE_LIMITS,
                        &mut *bulk,
                        &mut progress,
                        total_rows_loaded,
                    )?;
                    standard_sections_loaded += 1;
                }
                SectionRoute::Core(CoreSection::ResourceUsage) => {
                    let mut sorter = SlotSorter::new(sort_mem, temp_base.clone());
                    for _ in 0..sec_rows {
                        let raw = sec.read_array::<56>("resource_usage_row")?;
                        let owner = u64::from_le_bytes(raw[0..8].try_into().expect("8 bytes"));
                        sorter.push(&encode_u64_key(owner), &raw)?;
                        total_rows_loaded += 1;
                        progress.maybe_log(SEC_RESOURCE_USAGE, "reading", total_rows_loaded);
                    }
                    sec.ensure_eof()?;
                    drain_slot_to_bulk(
                        sorter,
                        StorageSlot::ResourceUsage,
                        SEC_RESOURCE_USAGE,
                        &mut *bulk,
                        &mut progress,
                        total_rows_loaded,
                    )?;
                    standard_sections_loaded += 1;
                }
                SectionRoute::Module(idx) => {
                    total_rows_loaded += load_module_section(
                        &registry, idx, &mut sec, sec_rows, sort_mem, &mut *bulk,
                    )?;
                    module_sections_loaded += 1;
                }
                SectionRoute::Foreign(owner) => {
                    return Err(StateError::Snapshot(format!(
                        "snapshot section '{sec_name}' belongs to profile module '{owner}' and cannot be imported under profile '{}'; refusing (registered module sections are never preserved as unknown sections)",
                        registry.profile_id()
                    )));
                }
                SectionRoute::Unknown => {
                    // Fork-specific unknown section (e.g. Ultra account_free_actions_object):
                    // preserve verbatim in SnapshotMeta for lossless v8 round-trip export.
                    let payload = sec.read_all_bounded(MAX_SIZE_OF_BYTE_ARRAYS)?;
                    let unknown_idx = u32::try_from(unknown_sections_preserved).map_err(|_| {
                        StateError::Snapshot("unknown section count exceeds u32::MAX".to_owned())
                    })?;
                    let sec_name_len = u32::try_from(sec_name.len()).map_err(|_| {
                        StateError::Snapshot("unknown section name exceeds u32::MAX".to_owned())
                    })?;
                    let meta_key = unknown_meta_key(unknown_idx);
                    let mut encoded = Vec::with_capacity(12 + sec_name.len() + payload.len());
                    encoded.extend_from_slice(&sec_rows.to_le_bytes());
                    encoded.extend_from_slice(&sec_name_len.to_le_bytes());
                    encoded.extend_from_slice(sec_name.as_bytes());
                    encoded.extend_from_slice(&payload);
                    bulk.put_unsorted(StorageSlot::SnapshotMeta, &meta_key, &encoded)?;
                    unknown_sections_preserved += 1;
                }
            }
            let sec_rows_added = total_rows_loaded.saturating_sub(rows_before);
            let sec_elapsed = sec_started.elapsed();
            if sec_rows_added >= 10_000 || sec_elapsed >= Duration::from_secs(1) {
                progress.log_section_done(
                    &sec_name,
                    sec_rows_added,
                    sec_elapsed,
                    total_rows_loaded,
                );
            }
        }

        if leap {
            legacy_v6::require_sections(&seen_sections)?;
        }

        // Every module snapshot section registered by the active profile MUST be present in the
        // imported snapshot; otherwise fail closed before committing the checkpoint or clearing
        // `snap_loading:v1` (preventing e.g. a plain Spring snapshot from silently initializing
        // empty module tables under a non-Spring profile).
        let missing_module_sections: Vec<&str> = registry
            .module_section_names()
            .filter(|&name| !seen_sections.contains(name))
            .collect();
        if !missing_module_sections.is_empty() {
            return Err(StateError::Snapshot(format!(
                "snapshot is missing required module section(s) for active profile '{}': {}",
                registry.profile_id(),
                missing_module_sections.join(", ")
            )));
        }

        // Flush final bulk chunk and restore original MDBX sync flags & geometry before the
        // final durable checkpoint commit (`PRR-058`).
        bulk.finish()?;

        let mut final_ops = Vec::with_capacity(2);
        final_ops.push(StorageWriteOp::Delete {
            slot: StorageSlot::SnapshotMeta,
            key: META_SNAPSHOT_LOADING_KEY.to_vec(),
        });
        if let Some(ckpt) = finalized_ckpt {
            final_ops.push(StorageWriteOp::Put {
                slot: StorageSlot::SnapshotMeta,
                key: META_CHECKPOINT_KEY.to_vec(),
                value: ckpt.encode().to_vec(),
            });
        }
        self.backend
            .apply_batch(&final_ops, Some(DurabilityMode::Durable))?;
        self.backend.sync()?;
        if let Some(bn) = head_block_num {
            self.committed_lib = bn;
        }

        progress.log_complete(head_block_num, total_rows_loaded);

        Ok(SnapshotLoadSummary {
            version: hdr.version,
            head_block_num,
            standard_sections_loaded,
            unknown_sections_preserved,
            module_sections_loaded,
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
        if self.has_speculative_block() || self.undo_depth() != 0 {
            return Err(StateError::InvalidOperation(format!(
                "cannot export v8 snapshot while {} undo session(s) are open (speculative_block_open={})",
                self.undo_depth(),
                self.has_speculative_block()
            )));
        }
        let path = path.as_ref();
        self.ensure_snapshot_registry_matches_slot_map()?;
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
        self.ensure_snapshot_registry_matches_slot_map()?;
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
        let registry = Arc::clone(&self.snapshot_registry);
        let mut total_rows = 1u64; // chain_snapshot_header written by SeekableV8Sink::new
        let mut head_block_num = None;
        let mut tid_map: Option<HashMap<(u64, u64, u64), i64>> = None;

        // Core sections strictly in the startup registry's fixed Spring order.
        for desc in registry.core_sections().iter().filter(|d| d.exported) {
            total_rows += match desc.kind {
                CoreSection::BlockState => {
                    let (bs_bytes, num) = self.export_block_state()?;
                    head_block_num = num;
                    let bs_trail = self.trailing_for(desc.name)?;
                    sink.write_singleton(desc.name, &bs_bytes, &bs_trail)?;
                    1
                }
                CoreSection::GlobalProperty
                | CoreSection::ProtocolState
                | CoreSection::DynamicGlobalProperty
                | CoreSection::ResourceLimitsState
                | CoreSection::ResourceLimitsConfig => {
                    self.write_singleton_slot_seekable(sink, desc.name, desc.primary_table())?
                }
                CoreSection::Account
                | CoreSection::AccountMetadata
                | CoreSection::AccountRamCorrection
                | CoreSection::Transaction
                | CoreSection::GeneratedTransaction
                | CoreSection::TableId
                | CoreSection::Code
                | CoreSection::PermissionLink
                | CoreSection::ResourceLimits
                | CoreSection::ResourceUsage => {
                    self.write_flat_slot_seekable(sink, desc.name, desc.primary_table())?
                }
                CoreSection::BlockSummary => self.write_block_summary_seekable(sink)?,
                CoreSection::KeyValue => {
                    let map = self.export_tid_map(&mut tid_map)?;
                    self.write_chunked_kv_seekable(sink, map)?
                }
                CoreSection::Index64
                | CoreSection::Index128
                | CoreSection::Index256
                | CoreSection::IndexDouble
                | CoreSection::IndexLongDouble => {
                    let val_len = match desc.kind {
                        CoreSection::Index64 | CoreSection::IndexDouble => 16,
                        CoreSection::Index128 | CoreSection::IndexLongDouble => 24,
                        _ => 40,
                    };
                    let map = self.export_tid_map(&mut tid_map)?;
                    self.write_chunked_fixed_sec_seekable(
                        sink,
                        desc.name,
                        desc.primary_table(),
                        map,
                        val_len,
                    )?
                }
                CoreSection::Permission => self.write_permissions_seekable(sink)?,
                CoreSection::LegacyContractTables => {
                    return Err(StateError::Snapshot(format!(
                        "import-only section '{}' cannot be exported",
                        desc.name
                    )));
                }
            };
        }

        // Active profile's module sections, in registration order.
        for idx in 0..registry.module_section_count() {
            let (name, rows, payload) = self.encode_module_section(&registry, idx)?;
            let mut sec = sink.begin_section(name)?;
            sec.write_bytes(&payload)?;
            sec.finish(rows)?;
            total_rows += rows;
        }

        // Preserved unknown fork sections.
        self.write_unknown_sections_seekable(sink, &registry)?;

        Ok((head_block_num, total_rows))
    }

    fn export_block_state(&self) -> Result<(Vec<u8>, Option<u32>), StateError> {
        let bs_bytes = self
            .get_slot(StorageSlot::BlockState, &SINGLETON_KEY)?
            .ok_or_else(|| StateError::Snapshot("missing block_state for export".to_owned()))?;
        let head_block_num = {
            let mut r = BinReader::new(&bs_bytes);
            BlockStateDataV8::decode(&mut r)
                .map_err(|e| StateError::Snapshot(format!("decode stored block_state: {e}")))?
                .block_num()
        };
        Ok((bs_bytes, head_block_num))
    }

    fn export_tid_map<'m>(
        &self,
        cache: &'m mut Option<HashMap<(u64, u64, u64), i64>>,
    ) -> Result<&'m HashMap<(u64, u64, u64), i64>, StateError> {
        if cache.is_none() {
            *cache = Some(self.collect_table_id_lookup()?);
        }
        Ok(cache.as_ref().expect("table_id lookup populated"))
    }

    fn encode_module_section(
        &self,
        registry: &SnapshotSectionRegistry,
        idx: usize,
    ) -> Result<(&'static str, u64, Vec<u8>), StateError> {
        let section = registry.module_section(idx);
        let source = StateModuleRowSource { state: self };
        let reader = ModuleTableReader::new(registry, section, &source);
        let mut out = ModuleSectionOutput::default();
        let write_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            (section.decl.write)(&reader, &mut out)
        }))
        .map_err(|payload| {
            StateError::Snapshot(format!(
                "module snapshot section '{}' (profile '{}') writer panicked: {}",
                section.decl.name,
                registry.profile_id(),
                format_panic_payload(payload.as_ref())
            ))
        })?;
        write_res.map_err(|e| module_section_error(registry, section.decl.name, "writer", &e))?;
        let (rows, payload) = out.into_parts();
        Ok((section.decl.name, rows, payload))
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
        registry: &SnapshotSectionRegistry,
    ) -> Result<(), StateError> {
        let module_prefix = registry.meta_key_prefix();
        self.for_each_merged_in_slot(StorageSlot::SnapshotMeta, |k, v| {
            ensure_meta_key_owned_by_active_profile(registry, &module_prefix, k)?;
            if !k.starts_with(META_UNKNOWN_PREFIX) {
                return Ok(());
            }
            let (rows, name, payload) = decode_and_check_unknown_meta(registry, v)?;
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
        let registry = Arc::clone(&self.snapshot_registry);
        let mut total_rows = 1u64;
        let mut head_block_num = None;
        let mut tid_map: Option<HashMap<(u64, u64, u64), i64>> = None;

        // Core sections strictly in the startup registry's fixed Spring order.
        for desc in registry.core_sections().iter().filter(|d| d.exported) {
            total_rows += match desc.kind {
                CoreSection::BlockState => {
                    let (bs_bytes, num) = self.export_block_state()?;
                    head_block_num = num;
                    let bs_trail = self.trailing_for(desc.name)?;
                    sink.write_singleton(desc.name, &bs_bytes, &bs_trail)?;
                    1
                }
                CoreSection::GlobalProperty
                | CoreSection::ProtocolState
                | CoreSection::DynamicGlobalProperty
                | CoreSection::ResourceLimitsState
                | CoreSection::ResourceLimitsConfig => {
                    self.write_singleton_slot_streaming(sink, desc.name, desc.primary_table())?
                }
                CoreSection::Account
                | CoreSection::AccountMetadata
                | CoreSection::AccountRamCorrection
                | CoreSection::Transaction
                | CoreSection::GeneratedTransaction
                | CoreSection::TableId
                | CoreSection::Code
                | CoreSection::PermissionLink
                | CoreSection::ResourceLimits
                | CoreSection::ResourceUsage => {
                    self.write_flat_slot_streaming(sink, desc.name, desc.primary_table())?
                }
                CoreSection::BlockSummary => self.write_block_summary_streaming(sink)?,
                CoreSection::KeyValue => {
                    let map = self.export_tid_map(&mut tid_map)?;
                    self.write_chunked_kv_streaming(sink, map)?
                }
                CoreSection::Index64
                | CoreSection::Index128
                | CoreSection::Index256
                | CoreSection::IndexDouble
                | CoreSection::IndexLongDouble => {
                    let val_len = match desc.kind {
                        CoreSection::Index64 | CoreSection::IndexDouble => 16,
                        CoreSection::Index128 | CoreSection::IndexLongDouble => 24,
                        _ => 40,
                    };
                    let map = self.export_tid_map(&mut tid_map)?;
                    self.write_chunked_fixed_sec_streaming(
                        sink,
                        desc.name,
                        desc.primary_table(),
                        map,
                        val_len,
                    )?
                }
                CoreSection::Permission => self.write_permissions_streaming(sink)?,
                CoreSection::LegacyContractTables => {
                    return Err(StateError::Snapshot(format!(
                        "import-only section '{}' cannot be exported",
                        desc.name
                    )));
                }
            };
        }

        // Active profile's module sections, in registration order.
        for idx in 0..registry.module_section_count() {
            let (name, rows, payload) = self.encode_module_section(&registry, idx)?;
            sink.write_section_header(name, rows, payload.len() as u64)?;
            sink.write_payload(&payload)?;
            total_rows += rows;
        }

        // Preserved unknown fork sections.
        let module_prefix = registry.meta_key_prefix();
        self.for_each_merged_in_slot(StorageSlot::SnapshotMeta, |k, v| {
            ensure_meta_key_owned_by_active_profile(&registry, &module_prefix, k)?;
            if !k.starts_with(META_UNKNOWN_PREFIX) {
                return Ok(());
            }
            let (rows, name, payload) = decode_and_check_unknown_meta(&registry, v)?;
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
// Module snapshot sections (registry-dispatched)
// ============================================================================

/// Core-side read access for module section writers over `live_overlay ∪ finalized_backend`.
struct StateModuleRowSource<'a, B: FinalizedBackend> {
    state: &'a ChainState<B>,
}

impl<B: FinalizedBackend> ModuleRowSource for StateModuleRowSource<'_, B> {
    fn for_each_prefixed(
        &self,
        prefix: &[u8],
        f: crate::backend::SlotVisitor<'_>,
    ) -> Result<(), StateError> {
        self.state
            .for_each_merged_in_slot(StorageSlot::SnapshotMeta, |k, v| {
                if k.starts_with(prefix) {
                    f(k, v)
                } else {
                    Ok(())
                }
            })
    }

    fn get_meta(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        self.state.get_slot(StorageSlot::SnapshotMeta, key)
    }
}

fn format_panic_payload(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(msg) = payload.downcast_ref::<&str>() {
        (*msg).to_owned()
    } else if let Some(msg) = payload.downcast_ref::<String>() {
        msg.clone()
    } else {
        "non-string panic payload".to_owned()
    }
}

fn module_section_error(
    registry: &SnapshotSectionRegistry,
    section: &str,
    phase: &str,
    err: &ModuleSnapshotError,
) -> StateError {
    StateError::Snapshot(format!(
        "module snapshot section '{section}' (profile '{}') {phase} failed: {err}",
        registry.profile_id()
    ))
}

/// Decodes a preserved `unk:` entry and refuses to export it if the section name now routes to
/// a core section, an active module section, or a foreign compiled-in module section (preventing
/// duplicate or cross-profile section emission after an upgrade).
fn decode_and_check_unknown_meta<'a>(
    registry: &SnapshotSectionRegistry,
    v: &'a [u8],
) -> Result<(u64, &'a str, &'a [u8]), StateError> {
    let (rows, name, payload) = decode_unknown_meta(v)?;
    match registry.route(name) {
        SectionRoute::Unknown => Ok((rows, name, payload)),
        SectionRoute::Core(_) => Err(StateError::Snapshot(format!(
            "refusing export: preserved unknown section '{name}' collides with a core snapshot section"
        ))),
        SectionRoute::Module(_) => Err(StateError::Snapshot(format!(
            "refusing export: preserved unknown section '{name}' is registered as a module section of active profile '{}'",
            registry.profile_id()
        ))),
        SectionRoute::Foreign(owner) => Err(StateError::Snapshot(format!(
            "refusing export: preserved unknown section '{name}' belongs to compiled-in profile module '{owner}'"
        ))),
    }
}

/// Reads one registered module section with core-enforced bounds: the payload is capped by
/// [`MAX_MODULE_SECTION_PAYLOAD_BYTES`] (the existing singleton / unknown-section cap), the
/// declared row count by payload capacity, and buffered rows by the import's sort memory
/// budget. Rows reach storage only after the reader fully succeeded; any failure or panic
/// leaves the durable `snap_loading:v1` sentinel in place, so no partial import is ever usable.
fn load_module_section(
    registry: &SnapshotSectionRegistry,
    idx: usize,
    sec: &mut BoundedSectionReader<'_, '_>,
    sec_rows: u64,
    sort_mem: usize,
    bulk: &mut dyn BulkLoadWriter,
) -> Result<u64, StateError> {
    let section = registry.module_section(idx);
    let name = section.decl.name;
    let payload = sec.read_all_bounded(MAX_MODULE_SECTION_PAYLOAD_BYTES)?;
    if sec_rows > payload.len() as u64 {
        return Err(StateError::Snapshot(format!(
            "{name}: declared {sec_rows} rows exceeds payload capacity ({} bytes)",
            payload.len()
        )));
    }
    let mut input = ModuleSectionInput::new(sec_rows, &payload);
    let mut writer = ModuleTableWriter::new(registry, section, sort_mem);
    let read_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        (section.decl.read)(&mut input, &mut writer)
    }))
    .map_err(|payload| {
        StateError::Snapshot(format!(
            "module snapshot section '{name}' (profile '{}') reader panicked: {}",
            registry.profile_id(),
            format_panic_payload(payload.as_ref())
        ))
    })?;
    read_res.map_err(|e| module_section_error(registry, name, "reader", &e))?;
    if !input.is_empty() {
        return Err(StateError::Snapshot(format!(
            "{name}: module reader left {} unparsed trailing bytes",
            input.remaining()
        )));
    }
    for (key, value) in writer.into_rows() {
        bulk.put_unsorted(StorageSlot::SnapshotMeta, &key, &value)?;
    }
    Ok(sec_rows)
}

/// Refuses to export state carrying module rows or module metadata that the active profile
/// does not own (fail closed instead of silently dropping another profile's data).
fn ensure_meta_key_owned_by_active_profile(
    registry: &SnapshotSectionRegistry,
    module_prefix: &[u8],
    key: &[u8],
) -> Result<(), StateError> {
    if let Some(rest) = key.strip_prefix(META_MODULE_TABLE_PREFIX) {
        if rest.len() < 2 || rest[1] != b':' || !registry.owns_module_slot(rest[0]) {
            return Err(StateError::Snapshot(format!(
                "refusing export: state carries module table rows (slot {}) not owned by active profile '{}'",
                rest.first().copied().unwrap_or_default(),
                registry.profile_id()
            )));
        }
    } else if key.starts_with(META_MODULE_PREFIX) && !key.starts_with(module_prefix) {
        return Err(StateError::Snapshot(format!(
            "refusing export: state carries module metadata not owned by active profile '{}'",
            registry.profile_id()
        )));
    }
    Ok(())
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

// Spring v8 preserves fork extensions. Leap v6 has a fixed schema; accepting
// unexplained bytes could turn a shifted configuration into a valid checkpoint.
fn singleton_tail<'a>(
    raw: &'a [u8],
    encoded_len: usize,
    leap: bool,
    name: &str,
) -> Result<&'a [u8], StateError> {
    let tail = &raw[encoded_len..];
    if leap && !tail.is_empty() {
        return Err(StateError::Snapshot(format!(
            "unexpected trailing bytes in {name} (Leap v6)"
        )));
    }
    Ok(tail)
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

fn resolve_tid_index(map: &[(u64, u64, u64)], tid: i64, section: &str) -> Result<u32, StateError> {
    let idx = usize::try_from(tid).map_err(|_| {
        StateError::Snapshot(format!("{section}: negative flattened table_id {tid}"))
    })?;
    if idx >= map.len() {
        return Err(StateError::Snapshot(format!(
            "{section}: flattened table_id {tid} out of bounds (table_id count = {})",
            map.len()
        )));
    }
    u32::try_from(idx).map_err(|_| {
        StateError::Snapshot(format!("{section}: flattened table_id {tid} overflows u32"))
    })
}

#[allow(clippy::too_many_arguments)]
fn load_kv_section_radix(
    sec: &mut BoundedSectionReader<'_, '_>,
    sec_rows: u64,
    table_id_map: &[(u64, u64, u64)],
    tid_ranks: Arc<Vec<u32>>,
    num_tid_ranks: u32,
    sort_mem: usize,
    temp_base: Option<PathBuf>,
    scratch: &mut Vec<u8>,
    bulk: &mut dyn BulkLoadWriter,
    progress: &mut ProgressTracker,
    mut total_rows_loaded: u64,
) -> Result<u64, StateError> {
    let mut bucketer = KvRadixBucketer::new(tid_ranks, num_tid_ranks, sort_mem, temp_base);
    let mut declared_consumed = 0u64;
    while sec.remaining > 0 {
        let tid = sec.read_i64("kv.table_id")?;
        let tid_u32 = resolve_tid_index(table_id_map, tid, SEC_KEY_VALUE)?;
        let chunk_len = sec.read_varuint32("kv.chunk_len")?;
        if chunk_len == 0 {
            return Err(StateError::Snapshot(format!(
                "{SEC_KEY_VALUE}: empty contract chunk (chunk_len == 0) for table_id {tid}"
            )));
        }
        declared_consumed = declared_consumed
            .checked_add(2 + u64::from(chunk_len))
            .ok_or_else(|| {
                StateError::Snapshot(format!("{SEC_KEY_VALUE}: declared row counter overflow"))
            })?;
        if declared_consumed > sec_rows {
            return Err(StateError::Snapshot(format!(
                "{SEC_KEY_VALUE}: chunk framing+rows ({declared_consumed}) exceeds declared section row_count ({sec_rows})"
            )));
        }
        bucketer.begin_chunk(tid_u32)?;
        for _ in 0..chunk_len {
            let pk = sec.read_u64("kv.primary_key")?;
            let payer = sec.read_u64("kv.payer")?;
            scratch.clear();
            scratch.extend_from_slice(&payer.to_le_bytes());
            sec.read_bytes_append_into(scratch, "kv.value")?;
            bucketer.push_row(pk, scratch)?;
            total_rows_loaded += 1;
            progress.maybe_log(SEC_KEY_VALUE, "reading", total_rows_loaded);
        }
        bucketer.end_chunk()?;
    }
    if declared_consumed != sec_rows {
        return Err(StateError::Snapshot(format!(
            "{SEC_KEY_VALUE}: declared row_count {sec_rows} != actual chunk framing+rows {declared_consumed}"
        )));
    }
    bucketer.drain_into(table_id_map, bulk, |merged| {
        if (merged & PROGRESS_ROW_MASK) == 0 {
            progress.maybe_log_unmasked(SEC_KEY_VALUE, "merging", total_rows_loaded);
        }
    })?;
    Ok(total_rows_loaded)
}

/// Seekable uncompressed local `.bin` zero-spill fast path for `SEC_KEY_VALUE`:
/// 1. Scans `sec` sequentially once, recording `(tid, tid_rank, rows_file_offset, chunk_len,
///    min_pk, max_pk, is_asc)` while validating all framing and byte bounds.
/// 2. If all chunks have strictly ascending `pk`s and sorting chunks by `(tid_rank, min_pk)`
///    shows zero overlapping `pk` ranges within any `tid_rank`, seeks directly into `bin_path`
///    in sorted order and streams every row straight to `MDBX_APPEND` with ZERO temp disk spill!
/// 3. Returns `Ok(None)` if chunks are unsorted or overlap so the caller seamlessly falls back
///    to `KvRadixBucketer` for exact last-write-wins deduplication.
#[allow(clippy::too_many_arguments)]
fn try_load_kv_seekable_bin(
    bin_path: &Path,
    _payload_start: u64,
    _payload_len: u64,
    sec_rows: u64,
    table_id_map: &[(u64, u64, u64)],
    tid_ranks: &[u32],
    sec: &mut BoundedSectionReader<'_, '_>,
    bulk: &mut dyn BulkLoadWriter,
    progress: &mut ProgressTracker,
    base_rows_loaded: u64,
) -> Result<Option<u64>, StateError> {
    struct SeekKvChunk {
        tid: u32,
        tid_rank: u32,
        rows_file_offset: u64,
        chunk_len: u32,
        min_pk: u64,
        max_pk: u64,
    }
    let mut chunks: Vec<SeekKvChunk> = Vec::new();
    let mut all_asc = true;
    let mut declared_consumed = 0u64;
    let mut total_kv_rows = 0u64;

    while sec.remaining > 0 {
        let tid = sec.read_i64("kv.table_id")?;
        let tid_u32 = resolve_tid_index(table_id_map, tid, SEC_KEY_VALUE)?;
        let chunk_len = sec.read_varuint32("kv.chunk_len")?;
        if chunk_len == 0 {
            return Err(StateError::Snapshot(format!(
                "{SEC_KEY_VALUE}: empty contract chunk (chunk_len == 0) for table_id {tid}"
            )));
        }
        declared_consumed = declared_consumed
            .checked_add(2 + u64::from(chunk_len))
            .ok_or_else(|| {
                StateError::Snapshot(format!("{SEC_KEY_VALUE}: declared row counter overflow"))
            })?;
        if declared_consumed > sec_rows {
            return Err(StateError::Snapshot(format!(
                "{SEC_KEY_VALUE}: chunk framing+rows ({declared_consumed}) exceeds declared section row_count ({sec_rows})"
            )));
        }
        let rows_file_offset = sec.stream_offset();
        let mut min_pk = u64::MAX;
        let mut max_pk = 0u64;
        let mut last_pk = 0u64;
        for row_idx in 0..chunk_len {
            let pk = sec.read_u64("kv.primary_key")?;
            let _payer = sec.read_u64("kv.payer")?;
            let val_len = sec.read_varuint32("kv.value")? as usize;
            if val_len > MAX_SIZE_OF_BYTE_ARRAYS {
                return Err(StateError::Snapshot(format!(
                    "kv.value length {val_len} exceeds MAX_SIZE_OF_BYTE_ARRAYS"
                )));
            }
            sec.skip_bytes(val_len, "kv.value")?;
            if row_idx == 0 {
                min_pk = pk;
                max_pk = pk;
                last_pk = pk;
            } else {
                if pk <= last_pk {
                    all_asc = false;
                }
                if pk < min_pk {
                    min_pk = pk;
                }
                if pk > max_pk {
                    max_pk = pk;
                }
                last_pk = pk;
            }
            total_kv_rows += 1;
        }
        if all_asc {
            chunks.push(SeekKvChunk {
                tid: tid_u32,
                tid_rank: tid_ranks[tid_u32 as usize],
                rows_file_offset,
                chunk_len,
                min_pk,
                max_pk,
            });
        }
    }
    if declared_consumed != sec_rows {
        return Err(StateError::Snapshot(format!(
            "{SEC_KEY_VALUE}: declared row_count {sec_rows} != actual chunk framing+rows {declared_consumed}"
        )));
    }
    if !all_asc {
        return Ok(None);
    }
    chunks.sort_unstable_by(|a, b| {
        a.tid_rank
            .cmp(&b.tid_rank)
            .then_with(|| a.min_pk.cmp(&b.min_pk))
    });
    let non_overlapping = chunks
        .windows(2)
        .all(|w| w[0].tid_rank < w[1].tid_rank || w[0].max_pk < w[1].min_pk);
    if !non_overlapping {
        return Ok(None);
    }

    let file = File::open(bin_path).map_err(|e| {
        StateError::Snapshot(format!(
            "reopen seekable raw snapshot '{}': {e}",
            bin_path.display()
        ))
    })?;
    let mut br = BufReader::with_capacity(256 * 1024, file);
    let mut val_buf: Vec<u8> = Vec::with_capacity(4096);
    let mut loaded = 0u64;
    let mut cur_file_pos = u64::MAX;
    let mut key = [0u8; 32];

    for chunk in chunks {
        if cur_file_pos != chunk.rows_file_offset {
            br.seek(SeekFrom::Start(chunk.rows_file_offset))
                .map_err(|e| {
                    StateError::Snapshot(format!("seek raw snapshot '{}': {e}", bin_path.display()))
                })?;
        }
        let &(code, scope, table) = table_id_map.get(chunk.tid as usize).ok_or_else(|| {
            StateError::Snapshot(format!(
                "{SEC_KEY_VALUE}: seekable chunk tid {} out of bounds",
                chunk.tid
            ))
        })?;
        key[..24].copy_from_slice(&encode_table_key(code, scope, table));
        let mut chunk_bytes = 0u64;
        for _ in 0..chunk.chunk_len {
            let mut pk_payer = [0u8; 16];
            br.read_exact(&mut pk_payer)
                .map_err(|e| StateError::Snapshot(format!("read seekable kv row header: {e}")))?;
            let pk = u64::from_le_bytes(pk_payer[0..8].try_into().expect("8 bytes"));
            let (val_len, varint_bytes) = read_varuint32_from_read(&mut br)?;
            chunk_bytes += 16 + varint_bytes as u64 + u64::from(val_len);
            val_buf.clear();
            val_buf.extend_from_slice(&pk_payer[8..16]);
            let start = val_buf.len();
            val_buf.resize(start + val_len as usize, 0);
            br.read_exact(&mut val_buf[start..])
                .map_err(|e| StateError::Snapshot(format!("read seekable kv row value: {e}")))?;
            key[24..32].copy_from_slice(&pk.to_be_bytes());
            bulk.append_sorted(StorageSlot::KeyValue, &key, &val_buf)?;
            loaded += 1;
            if (loaded & PROGRESS_ROW_MASK) == 0 {
                progress.maybe_log_unmasked(SEC_KEY_VALUE, "merging", base_rows_loaded + loaded);
            }
        }
        cur_file_pos = chunk.rows_file_offset + chunk_bytes;
    }
    if loaded != total_kv_rows {
        return Err(StateError::Snapshot(format!(
            "{SEC_KEY_VALUE} seekable fast-path row-count mismatch: scanned={total_kv_rows} != emitted={loaded}"
        )));
    }
    Ok(Some(total_kv_rows))
}

fn read_varuint32_from_read<R: Read>(r: &mut R) -> Result<(u32, usize), StateError> {
    decode_varuint32("seekable kv row", || {
        let mut b = [0u8; 1];
        r.read_exact(&mut b)
            .map_err(|e| StateError::Snapshot(format!("read seekable varuint32: {e}")))?;
        Ok(b[0])
    })
}

#[inline]
fn decode_varuint32(
    ctx: &'static str,
    mut read_byte: impl FnMut() -> Result<u8, StateError>,
) -> Result<(u32, usize), StateError> {
    let mut val = 0u32;
    let mut shift = 0u32;
    for count in 1..=5 {
        let b = read_byte()?;
        if shift == 28 && b > 0x0f {
            break;
        }
        val |= u32::from(b & 0x7f) << shift;
        if (b & 0x80) == 0 {
            return Ok((val, count));
        }
        shift += 7;
    }
    Err(StateError::Snapshot(format!(
        "malformed varuint32 in {ctx}"
    )))
}

const fn varuint32_len(mut v: u32) -> u64 {
    let mut len = 1u64;
    while v >= 0x80 {
        v >>= 7;
        len += 1;
    }
    len
}

struct ProgressCounters {
    compressed_read: Arc<AtomicU64>,
    uncompressed_read: Arc<AtomicU64>,
    total_compressed: Option<u64>,
}

struct ProgressTracker {
    started: Instant,
    last_log: Instant,
    counters: ProgressCounters,
}

impl ProgressTracker {
    fn new(counters: ProgressCounters) -> Self {
        let now = Instant::now();
        Self {
            started: now,
            last_log: now,
            counters,
        }
    }

    #[inline]
    fn maybe_log(&mut self, section: &str, phase: &'static str, rows_loaded: u64) {
        if (rows_loaded & PROGRESS_ROW_MASK) != 0 {
            return;
        }
        self.maybe_log_unmasked(section, phase, rows_loaded);
    }

    #[inline]
    fn maybe_log_unmasked(&mut self, section: &str, phase: &'static str, rows_loaded: u64) {
        let now = Instant::now();
        if now.duration_since(self.last_log) < PROGRESS_LOG_INTERVAL {
            return;
        }
        self.last_log = now;
        self.emit_log(section, phase, rows_loaded, now);
    }

    fn emit_log(&self, section: &str, phase: &'static str, rows_loaded: u64, now: Instant) {
        let elapsed_s = now.duration_since(self.started).as_secs_f64().max(1e-6);
        let compressed_bytes = self.counters.compressed_read.load(Ordering::Relaxed);
        let uncompressed_bytes = self.counters.uncompressed_read.load(Ordering::Relaxed);
        let compressed_mb = compressed_bytes as f64 / (1024.0 * 1024.0);
        let uncompressed_mb = uncompressed_bytes as f64 / (1024.0 * 1024.0);
        let rows_per_sec = (rows_loaded as f64 / elapsed_s) as u64;
        if let Some(total) = self.counters.total_compressed.filter(|&t| t > 0) {
            let total_mb = total as f64 / (1024.0 * 1024.0);
            let pct = ((compressed_bytes as f64 / total as f64) * 100.0).min(100.0);
            let eta_s = if compressed_bytes > 0 && compressed_bytes < total {
                let rate = compressed_bytes as f64 / elapsed_s;
                ((total - compressed_bytes) as f64 / rate) as u64
            } else {
                0
            };
            tracing::info!(
                target: "snapshot",
                section,
                phase,
                compressed_mb = format_args!("{compressed_mb:.1}"),
                total_mb = format_args!("{total_mb:.1}"),
                pct = format_args!("{pct:.1}"),
                uncompressed_mb = format_args!("{uncompressed_mb:.1}"),
                rows_loaded,
                rows_per_sec,
                elapsed_s = format_args!("{elapsed_s:.1}"),
                eta_s,
                "snapshot import: {section} ({phase}) {compressed_mb:.1}/{total_mb:.1} MiB ({pct:.1}%) uncomp={uncompressed_mb:.1} MiB rows={rows_loaded} ({rows_per_sec}/s) elapsed={elapsed_s:.1}s eta={eta_s}s"
            );
        } else {
            tracing::info!(
                target: "snapshot",
                section,
                phase,
                compressed_mb = format_args!("{compressed_mb:.1}"),
                uncompressed_mb = format_args!("{uncompressed_mb:.1}"),
                rows_loaded,
                rows_per_sec,
                elapsed_s = format_args!("{elapsed_s:.1}"),
                "snapshot import: {section} ({phase}) comp={compressed_mb:.1} MiB uncomp={uncompressed_mb:.1} MiB rows={rows_loaded} ({rows_per_sec}/s) elapsed={elapsed_s:.1}s"
            );
        }
    }

    fn log_section_done(
        &mut self,
        section: &str,
        section_rows: u64,
        sec_elapsed: Duration,
        total_rows: u64,
    ) {
        let now = Instant::now();
        self.last_log = now;
        let sec_s = sec_elapsed.as_secs_f64();
        let elapsed_s = now.duration_since(self.started).as_secs_f64();
        let uncompressed_mb =
            self.counters.uncompressed_read.load(Ordering::Relaxed) as f64 / (1024.0 * 1024.0);
        tracing::info!(
            target: "snapshot",
            section,
            section_rows,
            section_s = format_args!("{sec_s:.2}"),
            total_rows,
            uncompressed_mb = format_args!("{uncompressed_mb:.1}"),
            elapsed_s = format_args!("{elapsed_s:.1}"),
            "snapshot section done: {section} rows={section_rows} in {sec_s:.2}s (total_rows={total_rows}, uncomp={uncompressed_mb:.1} MiB, elapsed={elapsed_s:.1}s)"
        );
    }

    fn log_complete(&self, head_block_num: Option<u32>, total_rows: u64) {
        let elapsed_s = self.started.elapsed().as_secs_f64().max(1e-6);
        let compressed_mb =
            self.counters.compressed_read.load(Ordering::Relaxed) as f64 / (1024.0 * 1024.0);
        let uncompressed_mb =
            self.counters.uncompressed_read.load(Ordering::Relaxed) as f64 / (1024.0 * 1024.0);
        let rows_per_sec = (total_rows as f64 / elapsed_s) as u64;
        tracing::info!(
            target: "snapshot",
            head_block_num = ?head_block_num,
            total_rows,
            rows_per_sec,
            compressed_mb = format_args!("{compressed_mb:.1}"),
            uncompressed_mb = format_args!("{uncompressed_mb:.1}"),
            elapsed_s = format_args!("{elapsed_s:.2}"),
            "snapshot import complete: head={head_block_num:?} rows={total_rows} ({rows_per_sec}/s) comp={compressed_mb:.1} MiB uncomp={uncompressed_mb:.1} MiB in {elapsed_s:.2}s"
        );
    }
}

fn drain_slot_to_bulk(
    sorter: SlotSorter,
    slot: StorageSlot,
    section: &str,
    bulk: &mut dyn BulkLoadWriter,
    progress: &mut ProgressTracker,
    total_rows_loaded: u64,
) -> Result<(), StateError> {
    if sorter.is_empty() {
        return Ok(());
    }
    let mut merged = 0u64;
    sorter.drain_into(|k, v| {
        bulk.append_sorted(slot, k, v)?;
        merged += 1;
        if (merged & PROGRESS_ROW_MASK) == 0 {
            progress.maybe_log_unmasked(section, "merging", total_rows_loaded);
        }
        Ok(())
    })?;
    Ok(())
}

/// Counting `Read` wrapper tracking raw (compressed or raw `.bin`) bytes consumed from disk/memory.
struct CountingReader<R> {
    inner: R,
    bytes_read: Arc<AtomicU64>,
}

impl<R: Read> Read for CountingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.bytes_read.fetch_add(n as u64, Ordering::Relaxed);
        Ok(n)
    }
}

enum StreamSource<'a> {
    /// Background reader/decompressor thread streaming recycled 2 MiB chunks so disk read and
    /// native `libzstd` decompression overlap 100% with row parsing and sorting.
    Pipelined {
        rx: Option<Receiver<io::Result<Vec<u8>>>>,
        recycle_tx: Option<SyncSender<Vec<u8>>>,
        handle: Option<JoinHandle<()>>,
    },
    /// Synchronous direct stream used for borrowed in-memory slices (`SnapshotInput::Bytes`).
    Direct(Box<dyn Read + 'a>),
}

/// Concrete buffered snapshot stream with inline slice reads (zero virtual dispatch per field).
struct BufferedSnapshotStream<'a> {
    buf: Vec<u8>,
    pos: usize,
    end: usize,
    eof: bool,
    bytes_consumed: u64,
    source: StreamSource<'a>,
    uncompressed_read: Arc<AtomicU64>,
}

impl Drop for BufferedSnapshotStream<'_> {
    fn drop(&mut self) {
        if let StreamSource::Pipelined {
            rx,
            recycle_tx,
            handle,
        } = &mut self.source
        {
            // Drop both channels before joining so the background thread exits promptly on
            // early return/error instead of blocking on a full channel.
            drop(rx.take());
            drop(recycle_tx.take());
            if let Some(h) = handle.take() {
                let _ = h.join();
            }
        }
    }
}

impl BufferedSnapshotStream<'_> {
    fn refill(&mut self) -> Result<bool, StateError> {
        if self.eof {
            return Ok(false);
        }
        match &mut self.source {
            StreamSource::Pipelined {
                rx,
                recycle_tx,
                handle,
            } => {
                // Return previous chunk buffer to background pool for reuse (zero reallocs).
                if let Some(rtx) = recycle_tx.as_ref()
                    && self.buf.capacity() >= PIPE_CHUNK_BYTES
                {
                    let old = std::mem::take(&mut self.buf);
                    let _ = rtx.try_send(old);
                }
                let Some(rx_ref) = rx.as_ref() else {
                    self.eof = true;
                    return Ok(false);
                };
                match rx_ref.recv() {
                    Ok(Ok(chunk)) => {
                        if chunk.is_empty() {
                            self.eof = true;
                            self.pos = 0;
                            self.end = 0;
                            drop(rx.take());
                            drop(recycle_tx.take());
                            if let Some(h) = handle.take()
                                && h.join().is_err()
                            {
                                return Err(StateError::Snapshot(
                                    "snapshot reader worker thread panicked".to_owned(),
                                ));
                            }
                            return Ok(false);
                        }
                        self.uncompressed_read
                            .fetch_add(chunk.len() as u64, Ordering::Relaxed);
                        self.pos = 0;
                        self.end = chunk.len();
                        self.buf = chunk;
                        Ok(true)
                    }
                    Ok(Err(e)) => Err(StateError::Snapshot(format!("read snapshot stream: {e}"))),
                    Err(_) => {
                        // Clean EOF ALWAYS sends an empty `Ok(Vec::new())` sentinel, so a closed
                        // channel without that sentinel means the reader thread aborted/panicked!
                        self.eof = true;
                        self.pos = 0;
                        self.end = 0;
                        drop(rx.take());
                        drop(recycle_tx.take());
                        let panicked = handle.take().is_some_and(|h| h.join().is_err());
                        if panicked {
                            Err(StateError::Snapshot(
                                "snapshot reader worker thread panicked".to_owned(),
                            ))
                        } else {
                            Err(StateError::Snapshot(
                                "snapshot reader worker thread terminated unexpectedly before EOF"
                                    .to_owned(),
                            ))
                        }
                    }
                }
            }
            StreamSource::Direct(inner) => {
                if self.buf.is_empty() {
                    self.buf.resize(IO_BUF_LEN, 0);
                }
                let n = inner
                    .read(&mut self.buf)
                    .map_err(|e| StateError::Snapshot(format!("read snapshot stream: {e}")))?;
                if n == 0 {
                    self.eof = true;
                    self.pos = 0;
                    self.end = 0;
                    return Ok(false);
                }
                self.uncompressed_read
                    .fetch_add(n as u64, Ordering::Relaxed);
                self.pos = 0;
                self.end = n;
                Ok(true)
            }
        }
    }

    #[inline]
    fn read_exact_fast(&mut self, mut dst: &mut [u8], ctx: &'static str) -> Result<(), StateError> {
        let total = dst.len() as u64;
        let avail = self.end - self.pos;
        if avail >= dst.len() {
            let next = self.pos + dst.len();
            dst.copy_from_slice(&self.buf[self.pos..next]);
            self.pos = next;
            self.bytes_consumed += total;
            return Ok(());
        }
        while !dst.is_empty() {
            let avail = self.end - self.pos;
            if avail == 0 {
                if !self.refill()? {
                    return Err(StateError::Snapshot(format!("read {ctx}: unexpected EOF")));
                }
                continue;
            }
            let take = avail.min(dst.len());
            dst[..take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
            self.pos += take;
            self.bytes_consumed += take as u64;
            dst = &mut dst[take..];
        }
        Ok(())
    }

    #[inline]
    fn skip_fast(&mut self, mut len: usize, ctx: &'static str) -> Result<(), StateError> {
        while len > 0 {
            let avail = self.end - self.pos;
            if avail == 0 {
                if !self.refill()? {
                    return Err(StateError::Snapshot(format!("skip {ctx}: unexpected EOF")));
                }
                continue;
            }
            let take = avail.min(len);
            self.pos += take;
            self.bytes_consumed += take as u64;
            len -= take;
        }
        Ok(())
    }

    #[inline]
    fn read_u8_fast(&mut self, ctx: &'static str) -> Result<u8, StateError> {
        if self.pos < self.end {
            let b = self.buf[self.pos];
            self.pos += 1;
            self.bytes_consumed += 1;
            return Ok(b);
        }
        let mut arr = [0u8; 1];
        self.read_exact_fast(&mut arr, ctx)?;
        Ok(arr[0])
    }
}

fn open_snapshot_stream<'a>(
    input: SnapshotInput<'a>,
) -> Result<
    (
        BufferedSnapshotStream<'a>,
        ProgressCounters,
        Option<PathBuf>,
    ),
    StateError,
> {
    let compressed_read = Arc::new(AtomicU64::new(0));
    let uncompressed_read = Arc::new(AtomicU64::new(0));

    match input {
        SnapshotInput::Path(path) => {
            let mut file = File::open(path).map_err(|e| {
                StateError::Snapshot(format!("open snapshot '{}': {e}", path.display()))
            })?;
            let total_compressed = file.metadata().ok().map(|m| m.len());
            let mut magic = [0u8; 4];
            let n = read_prefix(&mut file, &mut magic).map_err(|e| {
                StateError::Snapshot(format!("peek snapshot '{}': {e}", path.display()))
            })?;
            let is_zst = is_zstd_input(&magic[..n], Some(path));
            let is_gz = !is_zst && is_gzip_input(&magic[..n], Some(path));
            let seekable_raw_bin =
                (!is_zst && !is_gz && total_compressed.is_some()).then(|| path.to_path_buf());

            let chained = Cursor::new(magic[..n].to_vec()).chain(file);
            let counting = CountingReader {
                inner: chained,
                bytes_read: Arc::clone(&compressed_read),
            };
            let buffered = BufReader::with_capacity(FILE_READ_BUF_BYTES, counting);
            let mut decompressed: Box<dyn Read + Send> = if is_zst {
                let dec = zstd::stream::read::Decoder::with_buffer(buffered)
                    .map_err(|e| StateError::Snapshot(format!("init zstd decoder: {e}")))?;
                Box::new(dec)
            } else if is_gz {
                Box::new(GzDecoder::new(buffered))
            } else {
                Box::new(buffered)
            };

            let (chunk_tx, chunk_rx) = mpsc::sync_channel::<io::Result<Vec<u8>>>(PIPE_QUEUE_DEPTH);
            let (recycle_tx, recycle_rx) = mpsc::sync_channel::<Vec<u8>>(PIPE_QUEUE_DEPTH + 2);
            let handle = thread::Builder::new()
                .name("antelope-snap-read".to_owned())
                .spawn(move || {
                    loop {
                        let mut buf = recycle_rx
                            .try_recv()
                            .unwrap_or_else(|_| Vec::with_capacity(PIPE_CHUNK_BYTES));
                        buf.resize(PIPE_CHUNK_BYTES, 0);
                        let mut filled = 0usize;
                        let mut err: Option<io::Error> = None;
                        while filled < PIPE_CHUNK_BYTES {
                            match decompressed.read(&mut buf[filled..]) {
                                Ok(0) => break,
                                Ok(n) => filled += n,
                                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                                Err(e) => {
                                    err = Some(e);
                                    break;
                                }
                            }
                        }
                        if filled > 0 {
                            buf.truncate(filled);
                            if chunk_tx.send(Ok(buf)).is_err() {
                                break;
                            }
                        }
                        if let Some(e) = err {
                            let _ = chunk_tx.send(Err(e));
                            break;
                        }
                        if filled < PIPE_CHUNK_BYTES {
                            let _ = chunk_tx.send(Ok(Vec::new()));
                            break;
                        }
                    }
                })
                .map_err(|e| StateError::Snapshot(format!("spawn snapshot reader thread: {e}")))?;

            let stream = BufferedSnapshotStream {
                buf: Vec::new(),
                pos: 0,
                end: 0,
                eof: false,
                bytes_consumed: 0,
                source: StreamSource::Pipelined {
                    rx: Some(chunk_rx),
                    recycle_tx: Some(recycle_tx),
                    handle: Some(handle),
                },
                uncompressed_read: Arc::clone(&uncompressed_read),
            };
            Ok((
                stream,
                ProgressCounters {
                    compressed_read,
                    uncompressed_read,
                    total_compressed,
                },
                seekable_raw_bin,
            ))
        }
        SnapshotInput::Bytes(bytes) => {
            let total_compressed = Some(bytes.len() as u64);
            let prefix_len = bytes.len().min(4);
            let is_zst = is_zstd_input(&bytes[..prefix_len], None);
            let is_gz = !is_zst && is_gzip_input(&bytes[..prefix_len], None);
            let counting = CountingReader {
                inner: Cursor::new(bytes),
                bytes_read: Arc::clone(&compressed_read),
            };
            let decompressed: Box<dyn Read + 'a> = if is_zst {
                let dec = zstd::stream::read::Decoder::with_buffer(BufReader::with_capacity(
                    IO_BUF_LEN, counting,
                ))
                .map_err(|e| StateError::Snapshot(format!("init zstd decoder: {e}")))?;
                Box::new(dec)
            } else if is_gz {
                Box::new(GzDecoder::new(BufReader::with_capacity(
                    IO_BUF_LEN, counting,
                )))
            } else {
                Box::new(counting)
            };
            let stream = BufferedSnapshotStream {
                buf: Vec::new(),
                pos: 0,
                end: 0,
                eof: false,
                bytes_consumed: 0,
                source: StreamSource::Direct(decompressed),
                uncompressed_read: Arc::clone(&uncompressed_read),
            };
            Ok((
                stream,
                ProgressCounters {
                    compressed_read,
                    uncompressed_read,
                    total_compressed,
                },
                None,
            ))
        }
    }
}

fn is_zstd_input(prefix: &[u8], path: Option<&Path>) -> bool {
    (prefix.len() >= 4 && prefix[..4] == ZSTD_MAGIC)
        || path.is_some_and(|p| {
            p.extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("zst"))
        })
}

fn is_gzip_input(prefix: &[u8], path: Option<&Path>) -> bool {
    (prefix.len() >= 2 && prefix[..2] == GZIP_MAGIC)
        || path.is_some_and(|p| {
            p.extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("gz"))
        })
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

#[inline]
fn write_varuint32_into(out: &mut Vec<u8>, mut val: u32) {
    loop {
        let mut b = (val & 0x7f) as u8;
        val >>= 7;
        if val != 0 {
            b |= 0x80;
            out.push(b);
        } else {
            out.push(b);
            break;
        }
    }
}

fn read_u32_io(r: &mut BufferedSnapshotStream<'_>, ctx: &'static str) -> Result<u32, StateError> {
    let mut b = [0u8; 4];
    r.read_exact_fast(&mut b, ctx)?;
    Ok(u32::from_le_bytes(b))
}

fn read_u64_io(r: &mut BufferedSnapshotStream<'_>, ctx: &'static str) -> Result<u64, StateError> {
    let mut b = [0u8; 8];
    r.read_exact_fast(&mut b, ctx)?;
    Ok(u64::from_le_bytes(b))
}

fn read_next_section<'a, 'r>(
    r: &'a mut BufferedSnapshotStream<'r>,
) -> Result<Option<(String, u64, BoundedSectionReader<'a, 'r>)>, StateError> {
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
    loop {
        let b = r.read_u8_fast("section name")?;
        if b == 0 {
            break;
        }
        name_bytes.push(b);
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

struct BoundedSectionReader<'a, 'r> {
    reader: &'a mut BufferedSnapshotStream<'r>,
    remaining: u64,
}

impl BoundedSectionReader<'_, '_> {
    #[inline]
    fn stream_offset(&self) -> u64 {
        self.reader.bytes_consumed
    }

    #[inline]
    fn skip_bytes(&mut self, len: usize, ctx: &'static str) -> Result<(), StateError> {
        let need = len as u64;
        if need > self.remaining {
            return Err(StateError::Snapshot(format!(
                "section underflow skipping {ctx}: need {need}, remaining {}",
                self.remaining
            )));
        }
        self.reader.skip_fast(len, ctx)?;
        self.remaining -= need;
        Ok(())
    }

    #[inline]
    fn read_exact(&mut self, buf: &mut [u8], ctx: &'static str) -> Result<(), StateError> {
        let need = buf.len() as u64;
        if need > self.remaining {
            return Err(StateError::Snapshot(format!(
                "section underflow reading {ctx}: need {need}, remaining {}",
                self.remaining
            )));
        }
        self.reader.read_exact_fast(buf, ctx)?;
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

    fn read_exact_append_into(
        &mut self,
        out: &mut Vec<u8>,
        len: usize,
        ctx: &'static str,
    ) -> Result<(), StateError> {
        let need = len as u64;
        if need > self.remaining {
            return Err(StateError::Snapshot(format!(
                "section underflow reading {ctx}: need {need}, remaining {}",
                self.remaining
            )));
        }
        if len <= INCREMENTAL_READ_CHUNK_LEN {
            let start = out.len();
            out.resize(start + len, 0);
            self.read_exact(&mut out[start..start + len], ctx)?;
            return Ok(());
        }
        let mut left = len;
        while left > 0 {
            let chunk = left.min(INCREMENTAL_READ_CHUNK_LEN);
            let start = out.len();
            out.resize(start + chunk, 0);
            self.read_exact(&mut out[start..start + chunk], ctx)?;
            left -= chunk;
        }
        Ok(())
    }

    fn read_all_bounded(&mut self, max_len: usize) -> Result<Vec<u8>, StateError> {
        let len = usize::try_from(self.remaining)
            .map_err(|_| StateError::Snapshot("section length overflows usize".to_owned()))?;
        if len > max_len {
            return Err(StateError::Snapshot(format!(
                "section length {len} exceeds bound {max_len}"
            )));
        }
        let mut buf = Vec::with_capacity(len.min(INCREMENTAL_READ_CHUNK_LEN));
        self.read_exact_append_into(&mut buf, len, "section payload")?;
        Ok(buf)
    }

    #[inline]
    fn read_array<const N: usize>(&mut self, ctx: &'static str) -> Result<[u8; N], StateError> {
        let mut arr = [0u8; N];
        self.read_exact(&mut arr, ctx)?;
        Ok(arr)
    }

    #[inline]
    fn read_u8(&mut self, ctx: &'static str) -> Result<u8, StateError> {
        if self.remaining == 0 {
            return Err(StateError::Snapshot(format!(
                "section underflow reading {ctx}: need 1, remaining 0"
            )));
        }
        let b = self.reader.read_u8_fast(ctx)?;
        self.remaining -= 1;
        Ok(b)
    }

    #[inline]
    fn read_u64(&mut self, ctx: &'static str) -> Result<u64, StateError> {
        Ok(u64::from_le_bytes(self.read_array::<8>(ctx)?))
    }

    #[inline]
    fn read_i64(&mut self, ctx: &'static str) -> Result<i64, StateError> {
        Ok(i64::from_le_bytes(self.read_array::<8>(ctx)?))
    }

    #[inline]
    fn read_u128(&mut self, ctx: &'static str) -> Result<u128, StateError> {
        Ok(u128::from_le_bytes(self.read_array::<16>(ctx)?))
    }

    #[inline]
    fn read_varuint32(&mut self, ctx: &'static str) -> Result<u32, StateError> {
        decode_varuint32(ctx, || self.read_u8(ctx)).map(|(val, _)| val)
    }

    /// Reads a varuint32-prefixed byte array and appends ONLY the raw bytes (without the length
    /// prefix) into `out`.
    fn read_bytes_append_into(
        &mut self,
        out: &mut Vec<u8>,
        ctx: &'static str,
    ) -> Result<usize, StateError> {
        let len = self.read_varuint32(ctx)? as usize;
        if len > MAX_SIZE_OF_BYTE_ARRAYS {
            return Err(StateError::Snapshot(format!(
                "{ctx} length {len} exceeds MAX_SIZE_OF_BYTE_ARRAYS"
            )));
        }
        self.read_exact_append_into(out, len, ctx)?;
        Ok(len)
    }

    /// Reads a varuint32-prefixed byte array and appends both the canonical varuint32 length and
    /// raw payload bytes into `out`.
    fn read_bytes_with_len_into(
        &mut self,
        out: &mut Vec<u8>,
        ctx: &'static str,
    ) -> Result<usize, StateError> {
        let len = self.read_varuint32(ctx)?;
        if (len as usize) > MAX_SIZE_OF_BYTE_ARRAYS {
            return Err(StateError::Snapshot(format!(
                "{ctx} length {len} exceeds MAX_SIZE_OF_BYTE_ARRAYS"
            )));
        }
        write_varuint32_into(out, len);
        self.read_exact_append_into(out, len as usize, ctx)?;
        Ok(len as usize)
    }

    fn read_account_raw_into(&mut self, out: &mut Vec<u8>) -> Result<u64, StateError> {
        out.clear();
        let hdr = self.read_array::<12>("account.header")?;
        let name = u64::from_le_bytes(hdr[0..8].try_into().expect("8 bytes"));
        out.extend_from_slice(&hdr);
        self.read_bytes_with_len_into(out, "account.abi")?;
        Ok(name)
    }

    fn read_gen_tx_raw_into(
        &mut self,
        out: &mut Vec<u8>,
    ) -> Result<([u8; 32], u64, u128), StateError> {
        out.clear();
        // trx_id:32 | sender:8 | sender_id:16 | payer:8 | delay_until:8 | expiration:8 | published:8
        let hdr = self.read_array::<88>("generated_transaction.header")?;
        let trx_id: [u8; 32] = hdr[0..32].try_into().expect("32 bytes");
        let sender = u64::from_le_bytes(hdr[32..40].try_into().expect("8 bytes"));
        let sender_id = u128::from_le_bytes(hdr[40..56].try_into().expect("16 bytes"));
        out.extend_from_slice(&hdr);
        self.read_bytes_with_len_into(out, "generated_transaction.packed_trx")?;
        Ok((trx_id, sender, sender_id))
    }

    fn read_code_raw_into(&mut self, out: &mut Vec<u8>) -> Result<([u8; 32], u8, u8), StateError> {
        out.clear();
        let code_hash = self.read_array::<32>("code.code_hash")?;
        out.extend_from_slice(&code_hash);
        self.read_bytes_with_len_into(out, "code.code")?;
        // code_ref_count:8 | first_block_used:4 | vm_type:1 | vm_version:1
        let tail = self.read_array::<14>("code.tail")?;
        out.extend_from_slice(&tail);
        Ok((code_hash, tail[12], tail[13]))
    }

    fn read_public_key_into(&mut self, out: &mut Vec<u8>) -> Result<(), StateError> {
        let variant = self.read_varuint32("public_key.variant")?;
        write_varuint32_into(out, variant);
        match variant {
            // 0 = K1 (33B compressed), 1 = R1 (33B compressed),
            // 3 = Alcor EM (33B compressed secp256k1), 10 = TR (33B compressed secp256k1)
            0 | 1 | 3 | 10 => {
                let pt = self.read_array::<33>("public_key.point")?;
                out.extend_from_slice(&pt);
                Ok(())
            }
            // 2 = WebAuthn (33B point + 1B user_presence + non-empty raw byte rpid;
            // Spring `elliptic_webauthn.hpp:55-63` & `elliptic_webauthn.cpp:276-278` do NOT require UTF-8)
            2 => {
                let hdr = self.read_array::<34>("public_key.wa.point_and_up")?;
                out.extend_from_slice(&hdr);
                let rpid_len = self.read_bytes_with_len_into(out, "public_key.wa.rpid")?;
                if rpid_len == 0 {
                    return Err(StateError::Snapshot(
                        "webauthn pubkey must have non empty rpid".to_owned(),
                    ));
                }
                Ok(())
            }
            // 4 = Alcor ED (32B Ed25519 Solana/Phantom public key)
            4 => {
                let pt = self.read_array::<32>("public_key.ed")?;
                out.extend_from_slice(&pt);
                Ok(())
            }
            other => Err(StateError::Snapshot(format!(
                "unknown public_key variant {other}"
            ))),
        }
    }

    fn read_authority_into(&mut self, out: &mut Vec<u8>) -> Result<(), StateError> {
        let threshold = self.read_array::<4>("authority.threshold")?;
        out.extend_from_slice(&threshold);
        let keys_len = self.read_varuint32("authority.keys.len")?;
        write_varuint32_into(out, keys_len);
        for _ in 0..keys_len {
            self.read_public_key_into(out)?;
            let weight = self.read_array::<2>("key_weight.weight")?;
            out.extend_from_slice(&weight);
        }
        let accounts_len = self.read_varuint32("authority.accounts.len")?;
        write_varuint32_into(out, accounts_len);
        if accounts_len > 0 {
            let bytes = usize::try_from(accounts_len)
                .ok()
                .and_then(|n| n.checked_mul(18))
                .ok_or_else(|| {
                    StateError::Snapshot("authority.accounts byte length overflow".to_owned())
                })?;
            self.read_exact_append_into(out, bytes, "permission_level_weight")?;
        }
        let waits_len = self.read_varuint32("authority.waits.len")?;
        write_varuint32_into(out, waits_len);
        if waits_len > 0 {
            let bytes = usize::try_from(waits_len)
                .ok()
                .and_then(|n| n.checked_mul(6))
                .ok_or_else(|| {
                    StateError::Snapshot("authority.waits byte length overflow".to_owned())
                })?;
            self.read_exact_append_into(out, bytes, "wait_weight")?;
        }
        Ok(())
    }

    fn read_permission_row_into(&mut self, out: &mut Vec<u8>) -> Result<(u64, u64), StateError> {
        out.clear();
        // parent:8 | owner:8 | name:8 | last_updated:8 | last_used:8
        let hdr = self.read_array::<40>("permission.header")?;
        let owner = u64::from_le_bytes(hdr[8..16].try_into().expect("8 bytes"));
        let name = u64::from_le_bytes(hdr[16..24].try_into().expect("8 bytes"));
        out.extend_from_slice(&hdr);
        self.read_authority_into(out)?;
        Ok((owner, name))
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
    mod leap_v6;

    use std::str::FromStr;

    use antelope_primitives::Name;
    use hyperion_snapshot::types::{
        AccountMetadataRow, AccountRamCorrectionRow, AccountRow, Authority, BlockHeader, BlockRef,
        BlockStateV8, BlockSummaryRow, ChainConfig, CodeRow, FinalityCore, FinalizerAuthority,
        FinalizerPolicy, GeneratedTransactionRow, KeyWeight, PermissionLinkRow, PermissionRow,
        ProposerPolicy, PublicKey, QcLink, ResourceLimitsRow, ResourceUsageRow, TableIdRow,
        TransactionRow, UsageAccumulator, WasmConfig,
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
        let (mut reader, _, _) = open_snapshot_stream(SnapshotInput::Bytes(bytes)).unwrap();
        assert_eq!(read_u32_io(&mut reader, "magic").unwrap(), MAGIC);
        assert_eq!(
            read_u32_io(&mut reader, "fmt_ver").unwrap(),
            FILE_FORMAT_VERSION
        );

        let mut sections = Vec::new();
        let mut permissions = Vec::new();
        let mut raw = Vec::new();
        while let Some((name, rows, mut sec)) = read_next_section(&mut reader).unwrap() {
            sections.push((name.clone(), rows));
            if name == SEC_PERMISSION {
                for _ in 0..rows {
                    let (owner, perm_name) = sec.read_permission_row_into(&mut raw).unwrap();
                    let parent = u64::from_le_bytes(raw[0..8].try_into().unwrap());
                    let last_used = i64::from_le_bytes(raw[32..40].try_into().unwrap());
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

    /// Builds a rich synthetic 25-section + unknown-section + trailing-extension Spring v8
    /// snapshot with out-of-order rows, duplicate keys across multiple chunks (testing
    /// last-write-wins), and `SEC_PERMISSION` reserved ID 0.
    fn build_rich_synthetic_v8_snapshot_bytes() -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&MAGIC.to_le_bytes());
        out.extend_from_slice(&FILE_FORMAT_VERSION.to_le_bytes());

        let write_sec = |out: &mut Vec<u8>, name: &str, rows: u64, payload: &[u8]| {
            let size = 8u64 + name.len() as u64 + 1 + payload.len() as u64;
            out.extend_from_slice(&size.to_le_bytes());
            out.extend_from_slice(&rows.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.push(0);
            out.extend_from_slice(payload);
        };

        // 1. chain_snapshot_header
        let mut w = BinWriter::new();
        ChainSnapshotHeader { version: 8 }.encode(&mut w);
        write_sec(&mut out, SEC_HEADER, 1, w.as_slice());

        // Base singletons with fork trailing extensions on two of them.
        let base_state = minimal_state_with_singletons();
        let mut bs_bytes = base_state
            .get_slot(StorageSlot::BlockState, &SINGLETON_KEY)
            .unwrap()
            .unwrap();
        bs_bytes.extend_from_slice(b"fork_bs_trail");
        write_sec(&mut out, SEC_BLOCK_STATE, 1, &bs_bytes);

        // 2. account_object (out-of-order + duplicate name testing last-write-wins)
        let mut w = BinWriter::new();
        for (name, cdate, abi) in [
            (n("zzzacct"), 100u32, b"old_zzz".as_slice()),
            (n("aaaacct"), 101, b"abi_aaa"),
            (n("mmmacct"), 102, b"abi_mmm"),
            (n("zzzacct"), 200, b"winner_zzz"),
        ] {
            AccountRow {
                name,
                creation_date: cdate,
                abi: abi.to_vec(),
            }
            .encode(&mut w);
        }
        write_sec(&mut out, SEC_ACCOUNT, 4, w.as_slice());

        // 3. account_metadata_object (out-of-order + duplicate)
        let mut w = BinWriter::new();
        for (name, seq) in [(n("zzzacct"), 1u64), (n("aaaacct"), 2), (n("zzzacct"), 9)] {
            AccountMetadataRow {
                name,
                recv_sequence: seq,
                auth_sequence: seq + 1,
                code_sequence: 1,
                abi_sequence: 1,
                code_hash: [seq as u8; 32],
                last_code_update: 500,
                flags: 0,
                vm_type: 0,
                vm_version: 0,
            }
            .encode(&mut w);
        }
        write_sec(&mut out, SEC_ACCOUNT_META, 3, w.as_slice());

        // 4. account_ram_correction_object (out-of-order)
        let mut w = BinWriter::new();
        for (name, corr) in [(n("zzzacct"), 42u64), (n("aaaacct"), 7)] {
            AccountRamCorrectionRow {
                name,
                ram_correction: corr,
            }
            .encode(&mut w);
        }
        write_sec(&mut out, SEC_ACCOUNT_RAM_CORR, 2, w.as_slice());

        // 5-7. global_property (+ trailing), protocol_state, dynamic_global_property
        let mut gp = base_state
            .get_slot(StorageSlot::GlobalProperty, &SINGLETON_KEY)
            .unwrap()
            .unwrap();
        gp.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        write_sec(&mut out, SEC_GLOBAL_PROP, 1, &gp);
        write_sec(
            &mut out,
            SEC_PROTOCOL_STATE,
            1,
            &base_state
                .get_slot(StorageSlot::ProtocolState, &SINGLETON_KEY)
                .unwrap()
                .unwrap(),
        );
        write_sec(
            &mut out,
            SEC_DYN_GLOBAL_PROP,
            1,
            &base_state
                .get_slot(StorageSlot::DynamicGlobalProperty, &SINGLETON_KEY)
                .unwrap()
                .unwrap(),
        );

        // 8. block_summary_object (16 slots)
        let mut w = BinWriter::new();
        for idx in 0..16u8 {
            BlockSummaryRow {
                block_id: [idx.wrapping_add(1); 32],
            }
            .encode(&mut w);
        }
        write_sec(&mut out, SEC_BLOCK_SUMMARY, 16, w.as_slice());

        // 9. transaction_object (out-of-order)
        let mut w = BinWriter::new();
        for (exp, b) in [(900u32, 0xEEu8), (300, 0x11), (600, 0x55)] {
            TransactionRow {
                expiration: exp,
                trx_id: [b; 32],
            }
            .encode(&mut w);
        }
        write_sec(&mut out, SEC_TRANSACTION, 3, w.as_slice());

        // 10. generated_transaction_object (out-of-order)
        let mut w = BinWriter::new();
        for (b, sender, sid) in [(0xCCu8, n("zzzacct"), 99u128), (0x22, n("aaaacct"), 11)] {
            GeneratedTransactionRow {
                trx_id: [b; 32],
                sender,
                sender_id: sid,
                payer: sender,
                delay_until: 10,
                expiration: 20,
                published: 5,
                packed_trx: vec![b; 24],
            }
            .encode(&mut w);
        }
        write_sec(&mut out, SEC_GEN_TRANSACTION, 2, w.as_slice());

        // 11. table_id_object (out-of-order table_id insertion order, as in real Spring!)
        let mut w = BinWriter::new();
        let tables = [
            (n("zzzacct"), n("scopez"), n("tblz")),
            (n("aaaacct"), n("scopea"), n("tbla")),
            (n("mmmacct"), n("scopem"), n("tblm")),
        ];
        for (code, scope, table) in tables {
            TableIdRow {
                code,
                scope,
                table,
                payer: code,
                count: 10,
            }
            .encode(&mut w);
        }
        write_sec(&mut out, SEC_TABLE_ID, tables.len() as u64, w.as_slice());

        // 12. code_object (out-of-order)
        let mut w = BinWriter::new();
        for b in [0x99u8, 0x11] {
            CodeRow {
                code_hash: [b; 32],
                code: vec![0x00, 0x61, 0x73, 0x6d, b],
                code_ref_count: 1,
                first_block_used: 10,
                vm_type: 0,
                vm_version: 0,
            }
            .encode(&mut w);
        }
        write_sec(&mut out, SEC_CODE, 2, w.as_slice());

        // 13. key_value_object: enough rows (>100 KiB) across out-of-order table_ids + duplicate
        //     keys across multiple chunks to force multi-run external merge at 32 KiB sort budget!
        let mut w = BinWriter::new();
        let mut kv_declared = 0u64;
        // Chunk 1: tid=0, 600 rows (some reversed PKs)
        w.write_i64(0);
        w.write_varuint32(600);
        kv_declared += 2 + 600;
        for i in (0..600u64).rev() {
            w.write_u64(i);
            w.write_u64(n("zzzacct"));
            let payload = vec![(i & 0xff) as u8; 128];
            w.write_bytes(&payload);
        }
        // Chunk 2: tid=1, 600 rows
        w.write_i64(1);
        w.write_varuint32(600);
        kv_declared += 2 + 600;
        for i in 0..600u64 {
            let pk = (i * 7919) % 100_000;
            w.write_u64(pk);
            w.write_u64(n("aaaacct"));
            let payload = vec![((i + 7) & 0xff) as u8; 128];
            w.write_bytes(&payload);
        }
        // Chunk 3: tid=0 again, overwriting PKs 0..20 (cross-chunk duplicate last-write-wins!)
        w.write_i64(0);
        w.write_varuint32(20);
        kv_declared += 2 + 20;
        for i in 0..20u64 {
            w.write_u64(i);
            w.write_u64(n("mmmacct"));
            let payload = format!("lww_winner_pk_{i:04}").into_bytes();
            w.write_bytes(&payload);
        }
        write_sec(&mut out, SEC_KEY_VALUE, kv_declared, w.as_slice());

        // 14. index64_object (out-of-order + duplicate)
        let mut w = BinWriter::new();
        w.write_i64(0);
        w.write_varuint32(3);
        w.write_u64(10);
        w.write_u64(n("zzzacct"));
        w.write_u64(500);
        w.write_u64(5);
        w.write_u64(n("zzzacct"));
        w.write_u64(100);
        w.write_u64(10);
        w.write_u64(n("aaaacct"));
        w.write_u64(500); // duplicate same (pk, sec) with updated payer
        write_sec(&mut out, SEC_INDEX64, 5, w.as_slice());

        // 15. index128_object
        let mut w = BinWriter::new();
        w.write_i64(1);
        w.write_varuint32(2);
        w.write_u64(20);
        w.write_u64(n("aaaacct"));
        w.write_u128(0xdead_beef_0000_0002);
        w.write_u64(10);
        w.write_u64(n("aaaacct"));
        w.write_u128(0xdead_beef_0000_0001);
        write_sec(&mut out, SEC_INDEX128, 4, w.as_slice());

        // 16. index256_object
        let mut w = BinWriter::new();
        w.write_i64(2);
        w.write_varuint32(2);
        w.write_u64(2);
        w.write_u64(n("mmmacct"));
        w.write_u128(9);
        w.write_u128(8);
        w.write_u64(1);
        w.write_u64(n("mmmacct"));
        w.write_u128(1);
        w.write_u128(2);
        write_sec(&mut out, SEC_INDEX256, 4, w.as_slice());

        // 17. index_double_object
        let mut w = BinWriter::new();
        w.write_i64(1);
        w.write_varuint32(2);
        w.write_u64(2);
        w.write_u64(n("aaaacct"));
        w.write_u64(3.5f64.to_bits());
        w.write_u64(1);
        w.write_u64(n("aaaacct"));
        w.write_u64((-1.25f64).to_bits());
        write_sec(&mut out, SEC_INDEX_DOUBLE, 4, w.as_slice());

        // 18. index_long_double_object
        let mut w = BinWriter::new();
        w.write_i64(1);
        w.write_varuint32(2);
        w.write_u64(2);
        w.write_u64(n("aaaacct"));
        w.write_raw(&[0u8; 16]); // +0.0
        w.write_u64(1);
        w.write_u64(n("aaaacct"));
        let mut one_f128 = [0u8; 16];
        one_f128[14] = 0xff;
        one_f128[15] = 0x3f; // 1.0 in IEEE 754 binary128 LE
        w.write_raw(&one_f128);
        write_sec(&mut out, SEC_INDEX_LONG_DOUBLE, 4, w.as_slice());

        // 19. permission_object (with reserved ID 0 + first permission + out-of-order owners)
        let mut w = BinWriter::new();
        let perms = [
            (0u64, 0u64, 0u64, 999i64, Authority::default()),
            (0, n("eosio"), n("owner"), 999, sample_authority(1)),
            (0, n("zzzacct"), n("owner"), 200, sample_authority(2)),
            (
                n("owner"),
                n("zzzacct"),
                n("active"),
                201,
                sample_authority(3),
            ),
            (0, n("aaaacct"), n("owner"), 100, sample_authority(4)),
            (
                n("owner"),
                n("aaaacct"),
                n("active"),
                101,
                sample_authority(5),
            ),
        ];
        for (parent, owner, name, last_used, auth) in perms {
            PermissionRow {
                parent,
                owner,
                name,
                last_updated: 50,
                last_used,
                auth,
            }
            .encode(&mut w);
        }
        write_sec(&mut out, SEC_PERMISSION, 6, w.as_slice());

        // 20. permission_link_object (out-of-order)
        let mut w = BinWriter::new();
        for (acc, code, msg, req) in [
            (n("zzzacct"), n("eosio"), n("transfer"), n("active")),
            (n("aaaacct"), n("eosio"), n("transfer"), n("active")),
        ] {
            PermissionLinkRow {
                account: acc,
                code,
                message_type: msg,
                required_permission: req,
            }
            .encode(&mut w);
        }
        write_sec(&mut out, SEC_PERMISSION_LINK, 2, w.as_slice());

        // 21. resource_limits_object (out-of-order)
        let mut w = BinWriter::new();
        for (owner, ram) in [(n("zzzacct"), 1000i64), (n("aaaacct"), 2000)] {
            ResourceLimitsRow {
                owner,
                net_weight: 10,
                cpu_weight: 20,
                ram_bytes: ram,
            }
            .encode(&mut w);
        }
        write_sec(&mut out, SEC_RESOURCE_LIMITS, 2, w.as_slice());

        // 22. resource_usage_object (out-of-order)
        let mut w = BinWriter::new();
        for (owner, ram) in [(n("zzzacct"), 300u64), (n("aaaacct"), 400)] {
            ResourceUsageRow {
                owner,
                net_usage: UsageAccumulator::default(),
                cpu_usage: UsageAccumulator::default(),
                ram_usage: ram,
            }
            .encode(&mut w);
        }
        write_sec(&mut out, SEC_RESOURCE_USAGE, 2, w.as_slice());

        // 23-24. resource_limits_state, resource_limits_config
        write_sec(
            &mut out,
            SEC_RESOURCE_LIMITS_STATE,
            1,
            &base_state
                .get_slot(StorageSlot::ResourceLimitsState, &SINGLETON_KEY)
                .unwrap()
                .unwrap(),
        );
        write_sec(
            &mut out,
            SEC_RESOURCE_LIMITS_CONFIG,
            1,
            &base_state
                .get_slot(StorageSlot::ResourceLimitsConfig, &SINGLETON_KEY)
                .unwrap()
                .unwrap(),
        );

        // 25. Unknown fork-specific section preserved verbatim.
        write_sec(
            &mut out,
            "fork::custom_extension_object",
            2,
            b"custom_payload_v1",
        );

        // End-of-snapshot sentinel.
        out.extend_from_slice(&u64::MAX.to_le_bytes());
        out
    }

    #[test]
    fn bulk_sorted_mdbx_load_with_forced_external_merge_matches_mem_bit_for_bit_across_all_codecs()
    {
        use std::sync::Arc;

        use crate::mdbx_backend::MdbxBackend;
        use crate::tables::StorageSlot;

        let raw_snap = build_rich_synthetic_v8_snapshot_bytes();
        let tmp = TempDir::new().unwrap();

        // 1. Write raw .bin, .bin.gz, single-frame .bin.zst, and multi-frame concatenated .bin.zst.
        let bin_path = tmp.path().join("rich.bin");
        std::fs::write(&bin_path, &raw_snap).unwrap();

        let gz_path = tmp.path().join("rich.bin.gz");
        {
            let f = File::create(&gz_path).unwrap();
            let mut gz = GzEncoder::new(f, Compression::fast());
            gz.write_all(&raw_snap).unwrap();
            gz.finish().unwrap();
        }

        let zst_path = tmp.path().join("rich.bin.zst");
        {
            let f = File::create(&zst_path).unwrap();
            let mut enc = zstd::stream::write::Encoder::new(f, 1).unwrap();
            enc.write_all(&raw_snap).unwrap();
            enc.finish().unwrap();
        }

        let multiframe_zst_path = tmp.path().join("rich_multiframe.bin.zst");
        {
            let mut mf = Vec::new();
            for chunk in raw_snap.chunks(raw_snap.len().div_ceil(4)) {
                let mut enc = zstd::stream::write::Encoder::new(&mut mf, 1).unwrap();
                enc.write_all(chunk).unwrap();
                enc.finish().unwrap();
            }
            std::fs::write(&multiframe_zst_path, &mf).unwrap();
        }

        // 2. Reference MemBackend load + export.
        let mut mem = ChainState::new_in_memory(ReversibleLimits::default());
        let mem_load = mem
            .load_from_v8_snapshot(SnapshotInput::Bytes(&raw_snap))
            .unwrap();
        assert_eq!(mem_load.standard_sections_loaded, 25);
        assert_eq!(mem_load.unknown_sections_preserved, 1);
        assert_eq!(mem_load.trailing_extensions_preserved, 2);
        let mut mem_export = Vec::new();
        let mem_exp_sum = mem.export_to_v8_snapshot_writer(&mut mem_export).unwrap();

        // Verify duplicate last-write-wins took effect on KV pk=0 and account zzzacct.
        let kv0 = mem
            .kv_get(n("zzzacct"), n("scopez"), n("tblz"), 0)
            .unwrap()
            .unwrap();
        assert_eq!(kv0.payer, n("mmmacct"));
        assert_eq!(kv0.value, b"lww_winner_pk_0000");

        // 3. Load each codec into MdbxBackend (and Arc<MdbxBackend>) with forced 32 KiB sort budget!
        let sort_tmp = tmp.path().join("sort_spill");
        std::fs::create_dir_all(&sort_tmp).unwrap();

        for (label, path) in [
            ("raw_bin", &bin_path),
            ("gzip", &gz_path),
            ("zst_single", &zst_path),
            ("zst_multiframe", &multiframe_zst_path),
        ] {
            let db_dir = tmp.path().join(format!("mdbx_{label}"));
            let backend =
                Arc::new(MdbxBackend::open_or_create(&db_dir, DurabilityMode::NoMetaSync).unwrap());
            let mut mdbx_state = ChainState::with_backend(backend, ReversibleLimits::default());
            let opts = SnapshotLoadOptions {
                sort_memory_bytes: 32 * 1024,
                temp_dir: Some(sort_tmp.clone()),
            };
            let load_sum = mdbx_state
                .load_from_v8_snapshot_with_options(SnapshotInput::Path(path), opts)
                .unwrap();
            assert_eq!(load_sum, mem_load, "summary mismatch for {label}");

            let mut mdbx_export = Vec::new();
            let exp_sum = mdbx_state
                .export_to_v8_snapshot_writer(&mut mdbx_export)
                .unwrap();
            assert_eq!(
                exp_sum.uncompressed_sha256, mem_exp_sum.uncompressed_sha256,
                "export SHA-256 mismatch for {label}"
            );
            assert_eq!(mdbx_export, mem_export, "export bytes mismatch for {label}");

            // Assert exact slot-by-slot parity across all 36 storage slots!
            for slot in StorageSlot::ALL {
                let mut mem_rows = Vec::new();
                mem.backend()
                    .for_each_in_slot(slot, &mut |k, v| {
                        mem_rows.push((k.to_vec(), v.to_vec()));
                        Ok(())
                    })
                    .unwrap();
                let mut mdbx_rows = Vec::new();
                mdbx_state
                    .backend()
                    .for_each_in_slot(slot, &mut |k, v| {
                        mdbx_rows.push((k.to_vec(), v.to_vec()));
                        Ok(())
                    })
                    .unwrap();
                assert_eq!(mdbx_rows, mem_rows, "slot {slot:?} mismatch for {label}");
            }

            // Assert zero leaked temp directories inside sort_tmp.
            let leaked: Vec<_> = std::fs::read_dir(&sort_tmp)
                .unwrap()
                .filter_map(Result::ok)
                .collect();
            assert!(
                leaked.is_empty(),
                "leaked temp sort dirs after {label}: {leaked:?}"
            );
        }
    }

    #[test]
    #[allow(clippy::unnecessary_cast)]
    fn bulk_mdbx_truncated_import_preserves_loading_sentinel_cleans_temp_and_restores_env() {
        use crate::mdbx_backend::MdbxBackend;

        let raw_snap = build_rich_synthetic_v8_snapshot_bytes();
        // Truncate right in the middle of SEC_KEY_VALUE after multiple 16 KiB runs have spilled!
        let truncated = &raw_snap[..raw_snap.len() / 2];

        let tmp = TempDir::new().unwrap();
        let trunc_zst = tmp.path().join("truncated.bin.zst");
        {
            let f = File::create(&trunc_zst).unwrap();
            let mut enc = zstd::stream::write::Encoder::new(f, 1).unwrap();
            enc.write_all(truncated).unwrap();
            enc.finish().unwrap();
        }
        let sort_tmp = tmp.path().join("sort_tmp");
        std::fs::create_dir_all(&sort_tmp).unwrap();

        for mode in [DurabilityMode::NoMetaSync, DurabilityMode::Durable] {
            let db_dir = tmp.path().join(format!("crash_{mode:?}"));
            let orig_flags;
            let orig_dp_limit;
            let orig_grow;
            {
                let backend = MdbxBackend::open_or_create(&db_dir, mode).unwrap();
                orig_flags = backend.env_flags_raw().unwrap();
                orig_dp_limit = backend.txn_dp_limit_raw().unwrap();
                orig_grow = backend.env_geo_bytes_raw().unwrap().3;

                let mut state = ChainState::with_backend(backend, ReversibleLimits::default());
                let res = state.load_from_v8_snapshot_with_options(
                    SnapshotInput::Path(&trunc_zst),
                    SnapshotLoadOptions {
                        sort_memory_bytes: 32 * 1024,
                        temp_dir: Some(sort_tmp.clone()),
                    },
                );
                assert!(res.is_err(), "truncated snapshot must fail in {mode:?}");

                // 1. Temp sort directory must be completely clean (RAII Drop).
                let leaked: Vec<_> = std::fs::read_dir(&sort_tmp)
                    .unwrap()
                    .filter_map(Result::ok)
                    .collect();
                assert!(
                    leaked.is_empty(),
                    "leaked temp files after truncated import in {mode:?}: {leaked:?}"
                );

                // 2. MDBX env flags, txn_dp_limit, and growth_step must be 100% restored!
                let after_flags = state.backend().env_flags_raw().unwrap();
                let after_dp_limit = state.backend().txn_dp_limit_raw().unwrap();
                let after_grow = state.backend().env_geo_bytes_raw().unwrap().3;
                assert_eq!(after_flags, orig_flags, "flags not restored in {mode:?}");
                assert_eq!(
                    after_flags & (mdbx_sys::MDBX_SAFE_NOSYNC as u32),
                    0,
                    "MDBX_SAFE_NOSYNC must not remain set in {mode:?}"
                );
                assert_eq!(
                    after_flags & (mdbx_sys::MDBX_UTTERLY_NOSYNC as u32),
                    0,
                    "MDBX_UTTERLY_NOSYNC must never be set in {mode:?}"
                );
                assert_eq!(
                    after_dp_limit, orig_dp_limit,
                    "txn_dp_limit not restored in {mode:?}"
                );
                assert_eq!(
                    after_grow, orig_grow,
                    "growth_step not restored in {mode:?}"
                );
            }

            // 3. Reopen database and assert PRR-058 loading sentinel remained durably set!
            let reopened = ChainState::open_mdbx(
                &db_dir,
                DurabilityMode::Durable,
                ReversibleLimits::default(),
            )
            .unwrap();
            assert!(
                reopened.has_incomplete_snapshot_load().unwrap(),
                "META_SNAPSHOT_LOADING_KEY must remain durably persisted across reopen ({mode:?})"
            );
        }

        // 4. Verify exclusive WriteMap bulk_import_v8_snapshot_into_dir ALSO preserves the PRR-058
        //    sentinel on truncated import and cleans up all temp spill files!
        let wm_dir = tmp.path().join("crash_writemap");
        let wm_err = MdbxBackend::bulk_import_v8_snapshot_into_dir(
            &wm_dir,
            crate::mdbx_backend::MdbxOptions::default(),
            SnapshotInput::Path(&trunc_zst),
            SnapshotLoadOptions {
                sort_memory_bytes: 32 * 1024,
                temp_dir: Some(sort_tmp.clone()),
            },
        );
        assert!(
            wm_err.is_err(),
            "truncated snapshot must fail under WriteMap"
        );
        let leaked: Vec<_> = std::fs::read_dir(&sort_tmp)
            .unwrap()
            .filter_map(Result::ok)
            .collect();
        assert!(
            leaked.is_empty(),
            "leaked temp files after truncated WriteMap import: {leaked:?}"
        );
        let reopened_wm = ChainState::open_mdbx(
            &wm_dir,
            DurabilityMode::Durable,
            ReversibleLimits::default(),
        )
        .unwrap();
        assert!(
            reopened_wm.has_incomplete_snapshot_load().unwrap(),
            "META_SNAPSHOT_LOADING_KEY must remain durably persisted after truncated WriteMap import"
        );
    }

    #[test]
    fn vaulta_style_giant_single_tid_index256_skew_writemap_and_seekable_bin_match_mem_bit_for_bit()
    {
        use crate::mdbx_backend::{MdbxBackend, MdbxOptions};
        use crate::tables::StorageSlot;

        // Build a synthetic Vaulta-like snapshot:
        // - 3 tables in out-of-order insertion order
        // - `key_value_object` with strictly ascending non-overlapping chunks (>100 KiB -> exercises
        //   BOTH seekable raw `.bin` zero-spill fast path AND `.bin.zst` KvRadixBucketer chunk-order fast path!)
        // - `index256_object` where ONE giant `tid` has 6,000 rows (>300 KiB -> 10x larger than
        //   forced 32 KiB sort budget -> exercises `drain_skewed_idx_bucket` ->
        //   `drain_giant_singleton_tid_index` -> 64-way `sec_top_byte` radix sub-bucketing!)
        let mut out = Vec::new();
        out.extend_from_slice(&MAGIC.to_le_bytes());
        out.extend_from_slice(&FILE_FORMAT_VERSION.to_le_bytes());
        let write_sec = |out: &mut Vec<u8>, name: &str, rows: u64, payload: &[u8]| {
            let size = 8u64 + name.len() as u64 + 1 + payload.len() as u64;
            out.extend_from_slice(&size.to_le_bytes());
            out.extend_from_slice(&rows.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.push(0);
            out.extend_from_slice(payload);
        };

        let mut w = BinWriter::new();
        ChainSnapshotHeader { version: 8 }.encode(&mut w);
        write_sec(&mut out, SEC_HEADER, 1, w.as_slice());

        let base = minimal_state_with_singletons();
        for (sec_name, slot) in [
            (SEC_BLOCK_STATE, StorageSlot::BlockState),
            (SEC_GLOBAL_PROP, StorageSlot::GlobalProperty),
            (SEC_PROTOCOL_STATE, StorageSlot::ProtocolState),
            (SEC_DYN_GLOBAL_PROP, StorageSlot::DynamicGlobalProperty),
            (SEC_RESOURCE_LIMITS_STATE, StorageSlot::ResourceLimitsState),
            (
                SEC_RESOURCE_LIMITS_CONFIG,
                StorageSlot::ResourceLimitsConfig,
            ),
        ] {
            write_sec(
                &mut out,
                sec_name,
                1,
                &base.get_slot(slot, &SINGLETON_KEY).unwrap().unwrap(),
            );
        }

        // table_id_object: 3 tables out of lexicographical order (tid 0 is largest, tid 1 is giant middle, tid 2 is smallest)
        let tables = [
            (n("zzzacct"), n("scopez"), n("tblz")),
            (n("mmmacct"), n("scopem"), n("tblm")),
            (n("aaaacct"), n("scopea"), n("tbla")),
        ];
        let mut w = BinWriter::new();
        for (code, scope, table) in tables {
            TableIdRow {
                code,
                scope,
                table,
                payer: code,
                count: 1,
            }
            .encode(&mut w);
        }
        write_sec(&mut out, SEC_TABLE_ID, 3, w.as_slice());

        // key_value_object: ascending non-overlapping chunks across out-of-order tids (>160 KiB)
        let mut w = BinWriter::new();
        let mut kv_declared = 0u64;
        for (tid, count) in [(0i64, 400u32), (2, 400), (1, 500)] {
            w.write_i64(tid);
            w.write_varuint32(count);
            kv_declared += 2 + u64::from(count);
            for pk in 0..u64::from(count) {
                w.write_u64(pk * 3 + 1);
                w.write_u64(n("mmmacct"));
                let payload = vec![((pk + tid as u64) & 0xff) as u8; 96];
                w.write_bytes(&payload);
            }
        }
        write_sec(&mut out, SEC_KEY_VALUE, kv_declared, w.as_slice());

        // index256_object: 20 rows in tid 0, 6,000 rows in GIANT tid 1 (strictly ascending pk,
        // uniformly spread + duplicate 256-bit secondary keys!), 20 rows in tid 2.
        let mut w = BinWriter::new();
        let mut idx_declared = 0u64;
        let mut rng: u64 = 0x517c_c1b7_2722_0a95;
        for (tid, count) in [(0i64, 20u32), (1, 6_000), (2, 20)] {
            w.write_i64(tid);
            w.write_varuint32(count);
            idx_declared += 2 + u64::from(count);
            for pk in 0..u64::from(count) {
                rng = rng
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                let lo = (u128::from(rng) << 64) | u128::from(rng.rotate_left(23));
                rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
                let hi = (u128::from(rng) << 64) | u128::from(pk);
                w.write_u64(pk * 2 + 10);
                w.write_u64(n("mmmacct"));
                w.write_u128(lo);
                w.write_u128(hi);
            }
        }
        write_sec(&mut out, SEC_INDEX256, idx_declared, w.as_slice());
        out.extend_from_slice(&u64::MAX.to_le_bytes());

        let tmp = TempDir::new().unwrap();
        let bin_path = tmp.path().join("skew.bin");
        std::fs::write(&bin_path, &out).unwrap();
        let zst_path = tmp.path().join("skew.bin.zst");
        {
            let f = File::create(&zst_path).unwrap();
            let mut enc = zstd::stream::write::Encoder::new(f, 1).unwrap();
            enc.write_all(&out).unwrap();
            enc.finish().unwrap();
        }
        let sort_tmp = tmp.path().join("skew_sort_tmp");
        std::fs::create_dir_all(&sort_tmp).unwrap();

        // Reference MemBackend
        let mut mem = ChainState::new_in_memory(ReversibleLimits::default());
        let mem_sum = mem
            .load_from_v8_snapshot(SnapshotInput::Bytes(&out))
            .unwrap();
        let mut mem_exp = Vec::new();
        let mem_exp_sum = mem.export_to_v8_snapshot_writer(&mut mem_exp).unwrap();

        // Test BOTH raw `.bin` (seekable zero-spill KV + WriteMap) AND `.bin.zst` (radix bucketed
        // KV + giant single-tid 64-way `sec_top_byte` index256 sub-bucketing + WriteMap)!
        for (label, path) in [
            ("seekable_bin_writemap", &bin_path),
            ("zst_skew_writemap", &zst_path),
        ] {
            let db_dir = tmp.path().join(label);
            let sum = MdbxBackend::bulk_import_v8_snapshot_into_dir(
                &db_dir,
                MdbxOptions::default(),
                SnapshotInput::Path(path),
                SnapshotLoadOptions {
                    sort_memory_bytes: 32 * 1024,
                    temp_dir: Some(sort_tmp.clone()),
                },
            )
            .unwrap();
            assert_eq!(sum, mem_sum, "load summary mismatch for {label}");

            // Reopen finished `mdbx.dat` in normal safe `NoWriteMap` + `NoMetaSync` mode!
            let reopened = ChainState::open_mdbx(
                &db_dir,
                DurabilityMode::NoMetaSync,
                ReversibleLimits::default(),
            )
            .unwrap();
            assert!(!reopened.has_incomplete_snapshot_load().unwrap());

            let mut wm_exp = Vec::new();
            let wm_exp_sum = reopened.export_to_v8_snapshot_writer(&mut wm_exp).unwrap();
            assert_eq!(
                wm_exp_sum.uncompressed_sha256, mem_exp_sum.uncompressed_sha256,
                "export SHA-256 mismatch for {label}"
            );
            assert_eq!(wm_exp, mem_exp);

            for slot in [
                StorageSlot::KeyValue,
                StorageSlot::Index256,
                StorageSlot::Index256BySecondary,
            ] {
                let mut mem_rows = Vec::new();
                mem.backend()
                    .for_each_in_slot(slot, &mut |k, v| {
                        mem_rows.push((k.to_vec(), v.to_vec()));
                        Ok(())
                    })
                    .unwrap();
                let mut mdbx_rows = Vec::new();
                reopened
                    .backend()
                    .for_each_in_slot(slot, &mut |k, v| {
                        mdbx_rows.push((k.to_vec(), v.to_vec()));
                        Ok(())
                    })
                    .unwrap();
                assert_eq!(mdbx_rows, mem_rows, "slot {slot:?} mismatch for {label}");
            }

            let leaked: Vec<_> = std::fs::read_dir(&sort_tmp)
                .unwrap()
                .filter_map(Result::ok)
                .collect();
            assert!(
                leaked.is_empty(),
                "leaked temp files after {label}: {leaked:?}"
            );
        }
    }

    /// Completely independent reference direct-apply v8 snapshot loader (matching the pre-PR#78
    /// `apply_batch` UPSERT semantics directly into [`MemBackend`] with ZERO `bulk_sort`,
    /// ZERO `BulkLoadWriter`, and ZERO radix/index bucketing).
    fn reference_direct_apply_v8_snapshot_into_mem(raw: &[u8]) -> crate::backend::MemBackend {
        use crate::backend::MemBackend;
        use crate::keys::{
            Float64Key, Float128Key, Key256, encode_idx_double_secondary_key,
            encode_idx_long_double_secondary_key, encode_idx64_secondary_key,
            encode_idx128_secondary_key, encode_idx256_secondary_key, encode_primary_row_key,
        };
        use crate::state::FinalizedCheckpoint;
        use hyperion_snapshot::types::{
            AccountMetadataRow, AccountRamCorrectionRow, AccountRow, CodeRow,
            GeneratedTransactionRow, PermissionLinkRow, PermissionRow, ResourceLimitsRow,
            ResourceUsageRow, TableIdRow, TransactionRow,
        };

        let mem = MemBackend::new();
        let mut ops: Vec<StorageWriteOp> = Vec::new();
        let mut put = |slot: StorageSlot, key: Vec<u8>, value: Vec<u8>| {
            ops.push(StorageWriteOp::Put { slot, key, value });
        };

        let mut pos = 0usize;
        assert_eq!(
            u32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap()),
            MAGIC
        );
        pos += 4;
        assert_eq!(
            u32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap()),
            FILE_FORMAT_VERSION
        );
        pos += 4;

        let mut table_id_map: Vec<(u64, u64, u64)> = Vec::new();
        let mut unknown_idx = 0u32;

        loop {
            let sec_len = u64::from_le_bytes(raw[pos..pos + 8].try_into().unwrap());
            pos += 8;
            if sec_len == u64::MAX {
                break;
            }
            let sec_end = pos + sec_len as usize;
            let sec_rows = u64::from_le_bytes(raw[pos..pos + 8].try_into().unwrap());
            pos += 8;
            let nul = raw[pos..sec_end].iter().position(|&b| b == 0).unwrap();
            let sec_name = std::str::from_utf8(&raw[pos..pos + nul]).unwrap();
            pos += nul + 1;
            let payload = &raw[pos..sec_end];
            pos = sec_end;

            let mut r = BinReader::new(payload);
            match sec_name {
                SEC_HEADER => {
                    let hdr = ChainSnapshotHeader::decode(&mut r).unwrap();
                    assert_eq!(hdr.version, 8);
                }
                SEC_BLOCK_STATE => {
                    let bs = BlockStateDataV8::decode(&mut r).unwrap();
                    let enc_len = payload.len() - r.remaining();
                    put(
                        StorageSlot::BlockState,
                        SINGLETON_KEY.to_vec(),
                        payload[..enc_len].to_vec(),
                    );
                    if enc_len < payload.len() {
                        put(
                            StorageSlot::SnapshotMeta,
                            trail_meta_key(SEC_BLOCK_STATE),
                            payload[enc_len..].to_vec(),
                        );
                    }
                    let head_id = bs
                        .savanna
                        .as_ref()
                        .map(|s| s.block_id)
                        .or_else(|| bs.legacy.as_ref().map(|l| l.id));
                    if let (Some(bn), Some(bid)) = (bs.block_num(), head_id) {
                        let ckpt = FinalizedCheckpoint {
                            block_num: bn,
                            block_id: bid,
                        };
                        put(
                            StorageSlot::SnapshotMeta,
                            META_CHECKPOINT_KEY.to_vec(),
                            ckpt.encode().to_vec(),
                        );
                    }
                }
                SEC_GLOBAL_PROP => {
                    let _ = GlobalPropertyRow::decode(&mut r).unwrap();
                    let enc_len = payload.len() - r.remaining();
                    put(
                        StorageSlot::GlobalProperty,
                        SINGLETON_KEY.to_vec(),
                        payload[..enc_len].to_vec(),
                    );
                    if enc_len < payload.len() {
                        put(
                            StorageSlot::SnapshotMeta,
                            trail_meta_key(SEC_GLOBAL_PROP),
                            payload[enc_len..].to_vec(),
                        );
                    }
                }
                SEC_PROTOCOL_STATE => {
                    let _ = ProtocolStateRow::decode(&mut r).unwrap();
                    let enc_len = payload.len() - r.remaining();
                    put(
                        StorageSlot::ProtocolState,
                        SINGLETON_KEY.to_vec(),
                        payload[..enc_len].to_vec(),
                    );
                    if enc_len < payload.len() {
                        put(
                            StorageSlot::SnapshotMeta,
                            trail_meta_key(SEC_PROTOCOL_STATE),
                            payload[enc_len..].to_vec(),
                        );
                    }
                }
                SEC_DYN_GLOBAL_PROP => {
                    let _ = DynamicGlobalPropertyRow::decode(&mut r).unwrap();
                    let enc_len = payload.len() - r.remaining();
                    put(
                        StorageSlot::DynamicGlobalProperty,
                        SINGLETON_KEY.to_vec(),
                        payload[..enc_len].to_vec(),
                    );
                    if enc_len < payload.len() {
                        put(
                            StorageSlot::SnapshotMeta,
                            trail_meta_key(SEC_DYN_GLOBAL_PROP),
                            payload[enc_len..].to_vec(),
                        );
                    }
                }
                SEC_RESOURCE_LIMITS_STATE => {
                    let _ = ResourceLimitsStateRow::decode(&mut r).unwrap();
                    let enc_len = payload.len() - r.remaining();
                    put(
                        StorageSlot::ResourceLimitsState,
                        SINGLETON_KEY.to_vec(),
                        payload[..enc_len].to_vec(),
                    );
                    if enc_len < payload.len() {
                        put(
                            StorageSlot::SnapshotMeta,
                            trail_meta_key(SEC_RESOURCE_LIMITS_STATE),
                            payload[enc_len..].to_vec(),
                        );
                    }
                }
                SEC_RESOURCE_LIMITS_CONFIG => {
                    let _ = ResourceLimitsConfigRow::decode(&mut r).unwrap();
                    let enc_len = payload.len() - r.remaining();
                    put(
                        StorageSlot::ResourceLimitsConfig,
                        SINGLETON_KEY.to_vec(),
                        payload[..enc_len].to_vec(),
                    );
                    if enc_len < payload.len() {
                        put(
                            StorageSlot::SnapshotMeta,
                            trail_meta_key(SEC_RESOURCE_LIMITS_CONFIG),
                            payload[enc_len..].to_vec(),
                        );
                    }
                }
                SEC_ACCOUNT => {
                    for _ in 0..sec_rows {
                        let start = payload.len() - r.remaining();
                        let row = AccountRow::decode(&mut r).unwrap();
                        let end = payload.len() - r.remaining();
                        put(
                            StorageSlot::Account,
                            encode_u64_key(row.name).to_vec(),
                            payload[start..end].to_vec(),
                        );
                    }
                }
                SEC_ACCOUNT_META => {
                    for _ in 0..sec_rows {
                        let start = payload.len() - r.remaining();
                        let row = AccountMetadataRow::decode(&mut r).unwrap();
                        let end = payload.len() - r.remaining();
                        put(
                            StorageSlot::AccountMetadata,
                            encode_u64_key(row.name).to_vec(),
                            payload[start..end].to_vec(),
                        );
                    }
                }
                SEC_ACCOUNT_RAM_CORR => {
                    for _ in 0..sec_rows {
                        let start = payload.len() - r.remaining();
                        let row = AccountRamCorrectionRow::decode(&mut r).unwrap();
                        let end = payload.len() - r.remaining();
                        put(
                            StorageSlot::AccountRamCorrection,
                            encode_u64_key(row.name).to_vec(),
                            payload[start..end].to_vec(),
                        );
                    }
                }
                SEC_BLOCK_SUMMARY => {
                    for idx in 0..sec_rows {
                        let val = r.read_array::<32>("ref.block_summary").unwrap();
                        put(
                            StorageSlot::BlockSummary,
                            encode_block_summary_key(idx as u16).to_vec(),
                            val.to_vec(),
                        );
                    }
                }
                SEC_TRANSACTION => {
                    for _ in 0..sec_rows {
                        let start = payload.len() - r.remaining();
                        let row = TransactionRow::decode(&mut r).unwrap();
                        let end = payload.len() - r.remaining();
                        put(
                            StorageSlot::Transaction,
                            row.trx_id.to_vec(),
                            payload[start..end].to_vec(),
                        );
                        put(
                            StorageSlot::TransactionByExpiration,
                            encode_tx_expiration_key(row.expiration, &row.trx_id).to_vec(),
                            Vec::new(),
                        );
                    }
                }
                SEC_GEN_TRANSACTION => {
                    for _ in 0..sec_rows {
                        let start = payload.len() - r.remaining();
                        let row = GeneratedTransactionRow::decode(&mut r).unwrap();
                        let end = payload.len() - r.remaining();
                        put(
                            StorageSlot::GeneratedTransaction,
                            row.trx_id.to_vec(),
                            payload[start..end].to_vec(),
                        );
                        put(
                            StorageSlot::GeneratedTransactionBySenderId,
                            encode_gen_tx_sender_key(row.sender, row.sender_id).to_vec(),
                            row.trx_id.to_vec(),
                        );
                    }
                }
                SEC_TABLE_ID => {
                    for _ in 0..sec_rows {
                        let start = payload.len() - r.remaining();
                        let row = TableIdRow::decode(&mut r).unwrap();
                        let end = payload.len() - r.remaining();
                        table_id_map.push((row.code, row.scope, row.table));
                        put(
                            StorageSlot::TableId,
                            encode_table_key(row.code, row.scope, row.table).to_vec(),
                            payload[start..end].to_vec(),
                        );
                    }
                }
                SEC_CODE => {
                    for _ in 0..sec_rows {
                        let start = payload.len() - r.remaining();
                        let row = CodeRow::decode(&mut r).unwrap();
                        let end = payload.len() - r.remaining();
                        put(
                            StorageSlot::Code,
                            encode_code_key(&row.code_hash, row.vm_type, row.vm_version).to_vec(),
                            payload[start..end].to_vec(),
                        );
                    }
                }
                SEC_KEY_VALUE => {
                    while !r.is_empty() {
                        let tid = r.read_i64("ref.kv.tid").unwrap() as usize;
                        let (code, scope, table) = table_id_map[tid];
                        let n_rows = r.read_varuint32().unwrap();
                        for _ in 0..n_rows {
                            let pk = r.read_u64("ref.kv.pk").unwrap();
                            let payer = r.read_u64("ref.kv.payer").unwrap();
                            let val = r.read_bytes("ref.kv.val").unwrap();
                            let mut encoded_val = Vec::with_capacity(8 + val.len());
                            encoded_val.extend_from_slice(&payer.to_le_bytes());
                            encoded_val.extend_from_slice(&val);
                            put(
                                StorageSlot::KeyValue,
                                encode_primary_row_key(code, scope, table, pk).to_vec(),
                                encoded_val,
                            );
                        }
                    }
                }
                SEC_INDEX64 => {
                    while !r.is_empty() {
                        let tid = r.read_i64("ref.i64.tid").unwrap() as usize;
                        let (code, scope, table) = table_id_map[tid];
                        let n_rows = r.read_varuint32().unwrap();
                        for _ in 0..n_rows {
                            let pk = r.read_u64("ref.i64.pk").unwrap();
                            let payer = r.read_u64("ref.i64.payer").unwrap();
                            let sec = r.read_u64("ref.i64.sec").unwrap();
                            let mut v = [0u8; 16];
                            v[..8].copy_from_slice(&payer.to_le_bytes());
                            v[8..16].copy_from_slice(&sec.to_le_bytes());
                            put(
                                StorageSlot::Index64,
                                encode_primary_row_key(code, scope, table, pk).to_vec(),
                                v.to_vec(),
                            );
                            put(
                                StorageSlot::Index64BySecondary,
                                encode_idx64_secondary_key(code, scope, table, sec, pk).to_vec(),
                                Vec::new(),
                            );
                        }
                    }
                }
                SEC_INDEX128 => {
                    while !r.is_empty() {
                        let tid = r.read_i64("ref.i128.tid").unwrap() as usize;
                        let (code, scope, table) = table_id_map[tid];
                        let n_rows = r.read_varuint32().unwrap();
                        for _ in 0..n_rows {
                            let pk = r.read_u64("ref.i128.pk").unwrap();
                            let payer = r.read_u64("ref.i128.payer").unwrap();
                            let sec = r.read_u128("ref.i128.sec").unwrap();
                            let mut v = [0u8; 24];
                            v[..8].copy_from_slice(&payer.to_le_bytes());
                            v[8..24].copy_from_slice(&sec.to_le_bytes());
                            put(
                                StorageSlot::Index128,
                                encode_primary_row_key(code, scope, table, pk).to_vec(),
                                v.to_vec(),
                            );
                            put(
                                StorageSlot::Index128BySecondary,
                                encode_idx128_secondary_key(code, scope, table, sec, pk).to_vec(),
                                Vec::new(),
                            );
                        }
                    }
                }
                SEC_INDEX256 => {
                    while !r.is_empty() {
                        let tid = r.read_i64("ref.i256.tid").unwrap() as usize;
                        let (code, scope, table) = table_id_map[tid];
                        let n_rows = r.read_varuint32().unwrap();
                        for _ in 0..n_rows {
                            let pk = r.read_u64("ref.i256.pk").unwrap();
                            let payer = r.read_u64("ref.i256.payer").unwrap();
                            let lo = r.read_u128("ref.i256.lo").unwrap();
                            let hi = r.read_u128("ref.i256.hi").unwrap();
                            let sec = Key256([lo, hi]);
                            let mut v = [0u8; 40];
                            v[..8].copy_from_slice(&payer.to_le_bytes());
                            v[8..40].copy_from_slice(&sec.to_le_bytes());
                            put(
                                StorageSlot::Index256,
                                encode_primary_row_key(code, scope, table, pk).to_vec(),
                                v.to_vec(),
                            );
                            put(
                                StorageSlot::Index256BySecondary,
                                encode_idx256_secondary_key(code, scope, table, sec, pk).to_vec(),
                                Vec::new(),
                            );
                        }
                    }
                }
                SEC_INDEX_DOUBLE => {
                    while !r.is_empty() {
                        let tid = r.read_i64("ref.idbl.tid").unwrap() as usize;
                        let (code, scope, table) = table_id_map[tid];
                        let n_rows = r.read_varuint32().unwrap();
                        for _ in 0..n_rows {
                            let pk = r.read_u64("ref.idbl.pk").unwrap();
                            let payer = r.read_u64("ref.idbl.payer").unwrap();
                            let bits = r.read_u64("ref.idbl.bits").unwrap();
                            let mut v = [0u8; 16];
                            v[..8].copy_from_slice(&payer.to_le_bytes());
                            v[8..16].copy_from_slice(&bits.to_le_bytes());
                            let fk = Float64Key::from_bits(bits).unwrap();
                            put(
                                StorageSlot::IndexDouble,
                                encode_primary_row_key(code, scope, table, pk).to_vec(),
                                v.to_vec(),
                            );
                            put(
                                StorageSlot::IndexDoubleBySecondary,
                                encode_idx_double_secondary_key(code, scope, table, fk, pk)
                                    .to_vec(),
                                bits.to_le_bytes().to_vec(),
                            );
                        }
                    }
                }
                SEC_INDEX_LONG_DOUBLE => {
                    while !r.is_empty() {
                        let tid = r.read_i64("ref.ildbl.tid").unwrap() as usize;
                        let (code, scope, table) = table_id_map[tid];
                        let n_rows = r.read_varuint32().unwrap();
                        for _ in 0..n_rows {
                            let pk = r.read_u64("ref.ildbl.pk").unwrap();
                            let payer = r.read_u64("ref.ildbl.payer").unwrap();
                            let bits = r.read_array::<16>("ref.ildbl.bits").unwrap();
                            let mut v = [0u8; 24];
                            v[..8].copy_from_slice(&payer.to_le_bytes());
                            v[8..24].copy_from_slice(&bits);
                            let fk = Float128Key::from_bytes(bits).unwrap();
                            put(
                                StorageSlot::IndexLongDouble,
                                encode_primary_row_key(code, scope, table, pk).to_vec(),
                                v.to_vec(),
                            );
                            put(
                                StorageSlot::IndexLongDoubleBySecondary,
                                encode_idx_long_double_secondary_key(code, scope, table, fk, pk)
                                    .to_vec(),
                                bits.to_vec(),
                            );
                        }
                    }
                }
                SEC_PERMISSION => {
                    let mut has_reserved = false;
                    for idx in 0..sec_rows {
                        let start = payload.len() - r.remaining();
                        let row = PermissionRow::decode(&mut r).unwrap();
                        let end = payload.len() - r.remaining();
                        let key = encode_permission_key(row.owner, row.name);
                        if idx == 0 {
                            has_reserved = row.owner == 0 && row.name == 0;
                        } else if idx == 1 && has_reserved {
                            put(
                                StorageSlot::SnapshotMeta,
                                META_FIRST_PERMISSION.to_vec(),
                                key.to_vec(),
                            );
                        }
                        put(
                            StorageSlot::Permission,
                            key.to_vec(),
                            payload[start..end].to_vec(),
                        );
                        put(
                            StorageSlot::PermissionUsage,
                            key.to_vec(),
                            row.last_used.to_le_bytes().to_vec(),
                        );
                    }
                }
                SEC_PERMISSION_LINK => {
                    for _ in 0..sec_rows {
                        let start = payload.len() - r.remaining();
                        let row = PermissionLinkRow::decode(&mut r).unwrap();
                        let end = payload.len() - r.remaining();
                        put(
                            StorageSlot::PermissionLink,
                            encode_permission_link_key(row.account, row.code, row.message_type)
                                .to_vec(),
                            payload[start..end].to_vec(),
                        );
                    }
                }
                SEC_RESOURCE_LIMITS => {
                    for _ in 0..sec_rows {
                        let start = payload.len() - r.remaining();
                        let row = ResourceLimitsRow::decode(&mut r).unwrap();
                        let end = payload.len() - r.remaining();
                        put(
                            StorageSlot::ResourceLimits,
                            encode_u64_key(row.owner).to_vec(),
                            payload[start..end].to_vec(),
                        );
                    }
                }
                SEC_RESOURCE_USAGE => {
                    for _ in 0..sec_rows {
                        let start = payload.len() - r.remaining();
                        let row = ResourceUsageRow::decode(&mut r).unwrap();
                        let end = payload.len() - r.remaining();
                        put(
                            StorageSlot::ResourceUsage,
                            encode_u64_key(row.owner).to_vec(),
                            payload[start..end].to_vec(),
                        );
                    }
                }
                _ => {
                    let meta_key = unknown_meta_key(unknown_idx);
                    unknown_idx += 1;
                    let mut encoded = Vec::with_capacity(12 + sec_name.len() + payload.len());
                    encoded.extend_from_slice(&sec_rows.to_le_bytes());
                    encoded.extend_from_slice(&(sec_name.len() as u32).to_le_bytes());
                    encoded.extend_from_slice(sec_name.as_bytes());
                    encoded.extend_from_slice(payload);
                    put(StorageSlot::SnapshotMeta, meta_key, encoded);
                }
            }
        }
        mem.apply_batch(&ops, Some(DurabilityMode::Durable))
            .unwrap();
        mem
    }

    #[test]
    fn bulk_loader_matches_independent_reference_direct_apply_bit_for_bit_across_all_paths() {
        use crate::mdbx_backend::{MdbxBackend, MdbxOptions};

        let assert_all_36_slots_eq =
            |label: &str, actual: &dyn FinalizedBackend, expected: &dyn FinalizedBackend| {
                for slot in StorageSlot::ALL {
                    let mut a_rows = Vec::new();
                    actual
                        .for_each_in_slot(slot, &mut |k, v| {
                            a_rows.push((k.to_vec(), v.to_vec()));
                            Ok(())
                        })
                        .unwrap();
                    let mut e_rows = Vec::new();
                    expected
                        .for_each_in_slot(slot, &mut |k, v| {
                            e_rows.push((k.to_vec(), v.to_vec()));
                            Ok(())
                        })
                        .unwrap();
                    assert_eq!(
                        a_rows.len(),
                        e_rows.len(),
                        "{label}: row count mismatch in slot {slot:?}"
                    );
                    assert_eq!(
                        a_rows, e_rows,
                        "{label}: bit-for-bit mismatch in slot {slot:?}"
                    );
                }
            };

        let tmp = TempDir::new().unwrap();
        let sort_tmp = tmp.path().join("sort_tmp");

        // Fixture A: Rich 25-section snapshot with out-of-order chunks, overlapping duplicate KV
        // rows (last-write-wins), duplicate accounts, all 5 index types, SEC_PERMISSION 2-for-1
        // with reserved ID 0, trailing extensions, and unknown fork section!
        let rich_raw = build_rich_synthetic_v8_snapshot_bytes();
        let rich_ref = reference_direct_apply_v8_snapshot_into_mem(&rich_raw);

        let rich_bin = tmp.path().join("rich_parity.bin");
        std::fs::write(&rich_bin, &rich_raw).unwrap();
        let rich_zst = tmp.path().join("rich_parity.bin.zst");
        {
            let f = File::create(&rich_zst).unwrap();
            let mut enc = zstd::stream::write::Encoder::new(f, 1).unwrap();
            enc.write_all(&rich_raw).unwrap();
            enc.finish().unwrap();
        }

        for (label, path, sort_mem) in [
            ("rich_in_ram_bin", &rich_bin, 64 * 1024 * 1024),
            ("rich_forced_spill_bin", &rich_bin, 32 * 1024),
            ("rich_in_ram_zst", &rich_zst, 64 * 1024 * 1024),
            ("rich_forced_spill_zst", &rich_zst, 32 * 1024),
        ] {
            let db_dir = tmp.path().join(label);
            MdbxBackend::bulk_import_v8_snapshot_into_dir(
                &db_dir,
                MdbxOptions::default(),
                SnapshotInput::Path(path),
                SnapshotLoadOptions {
                    sort_memory_bytes: sort_mem,
                    temp_dir: Some(sort_tmp.clone()),
                },
            )
            .unwrap();
            let reopened =
                MdbxBackend::open_or_create(&db_dir, DurabilityMode::NoMetaSync).unwrap();
            assert_all_36_slots_eq(label, &reopened, &rich_ref);
        }

        // Fixture B: Clean chunk-order KV (exercises seekable `.bin` zero-spill fast path AND
        // `KvRadixBucketer` chunk-order fast path!) + giant singleton-`tid` `index256` with
        // adversarial identical-top-byte skew (exercises BOTH 256-way MSB radix in-RAM AND
        // `drain_skewed_idx_bucket` -> `drain_giant_singleton_tid_index` -> `SlotSorter` fallback)!
        let mut skew_raw = Vec::new();
        skew_raw.extend_from_slice(&MAGIC.to_le_bytes());
        skew_raw.extend_from_slice(&FILE_FORMAT_VERSION.to_le_bytes());
        let write_sec = |dst: &mut Vec<u8>, name: &str, rows: u64, payload: &[u8]| {
            let section_len = (8 + name.len() + 1 + payload.len()) as u64;
            dst.extend_from_slice(&section_len.to_le_bytes());
            dst.extend_from_slice(&rows.to_le_bytes());
            dst.extend_from_slice(name.as_bytes());
            dst.push(0);
            dst.extend_from_slice(payload);
        };
        let mut hdr_w = BinWriter::new();
        ChainSnapshotHeader { version: 8 }.encode(&mut hdr_w);
        write_sec(&mut skew_raw, SEC_HEADER, 1, hdr_w.as_slice());

        let base_state = ChainState::new_in_memory(ReversibleLimits::default());
        let mut base_loaded = ChainState::new_in_memory(ReversibleLimits::default());
        base_loaded
            .load_from_v8_snapshot(SnapshotInput::Bytes(&rich_raw))
            .unwrap();
        let _ = base_state;
        write_sec(
            &mut skew_raw,
            SEC_BLOCK_STATE,
            1,
            &base_loaded
                .get_slot(StorageSlot::BlockState, &SINGLETON_KEY)
                .unwrap()
                .unwrap(),
        );
        // 3 tables: tid 0 (ascending KV + normal index256), tid 1 (giant 256-way radix + skew
        // index256), tid 2 (adversarial 100% identical top-byte `0xEE` index256).
        let mut tid_w = BinWriter::new();
        for (code, scope, table) in [
            (n("zzzacct"), n("scopez"), n("tblz")),
            (n("aaaacct"), n("scopea"), n("tbla")),
            (n("mmmacct"), n("scopem"), n("tblm")),
        ] {
            hyperion_snapshot::types::TableIdRow {
                code,
                scope,
                table,
                payer: code,
                count: 1,
            }
            .encode(&mut tid_w);
        }
        write_sec(&mut skew_raw, SEC_TABLE_ID, 3, tid_w.as_slice());

        // Strictly ascending disjoint KV chunks across tids 0 and 1 (triggers seekable `.bin`!).
        let mut kv_w = BinWriter::new();
        let mut kv_decl = 0u64;
        for (tid, base_pk) in [(0i64, 0u64), (1i64, 100u64), (0i64, 500u64)] {
            let chunk_n = 200u32;
            kv_w.write_i64(tid);
            kv_w.write_varuint32(chunk_n);
            for i in 0..u64::from(chunk_n) {
                kv_w.write_u64(base_pk + i);
                kv_w.write_u64(n("aaaacct"));
                kv_w.write_bytes(&format!("kv_{tid}_{i:04}").into_bytes());
            }
            kv_decl += 2 + u64::from(chunk_n);
        }
        write_sec(&mut skew_raw, SEC_KEY_VALUE, kv_decl, kv_w.as_slice());

        // Giant tid 1: 2,000 rows spanning all 256 top bytes; tid 2: 1,000 rows all sharing
        // top byte `0xEE` (triggers adversarial identical-prefix `SlotSorter` fallback under 32 KiB!).
        let mut idx_w = BinWriter::new();
        let mut idx_decl = 0u64;
        let mut rng: u64 = 0xfeed_face_cafe_beef;
        let mut next_u64 = || -> u64 {
            rng = rng
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            rng
        };
        idx_w.write_i64(1);
        idx_w.write_varuint32(2_000);
        for pk in 0..2_000u64 {
            let top = (pk % 256) as u128;
            let lo = (top << 120) | u128::from(next_u64());
            let hi = u128::from(next_u64());
            idx_w.write_u64(pk);
            idx_w.write_u64(n("aaaacct"));
            idx_w.write_u128(lo);
            idx_w.write_u128(hi);
        }
        idx_decl += 2 + 2_000;
        idx_w.write_i64(2);
        idx_w.write_varuint32(1_000);
        for pk in 0..1_000u64 {
            let lo = (0xEEu128 << 120) | u128::from(next_u64());
            let hi = u128::from(next_u64());
            idx_w.write_u64(pk);
            idx_w.write_u64(n("mmmacct"));
            idx_w.write_u128(lo);
            idx_w.write_u128(hi);
        }
        idx_decl += 2 + 1_000;
        write_sec(&mut skew_raw, SEC_INDEX256, idx_decl, idx_w.as_slice());
        skew_raw.extend_from_slice(&u64::MAX.to_le_bytes());

        let skew_ref = reference_direct_apply_v8_snapshot_into_mem(&skew_raw);
        let skew_bin = tmp.path().join("skew_parity.bin");
        std::fs::write(&skew_bin, &skew_raw).unwrap();
        let skew_zst = tmp.path().join("skew_parity.bin.zst");
        {
            let f = File::create(&skew_zst).unwrap();
            let mut enc = zstd::stream::write::Encoder::new(f, 1).unwrap();
            enc.write_all(&skew_raw).unwrap();
            enc.finish().unwrap();
        }

        for (label, path, sort_mem) in [
            ("skew_seekable_bin_spill", &skew_bin, 32 * 1024),
            ("skew_zst_in_ram", &skew_zst, 64 * 1024 * 1024),
            ("skew_zst_forced_spill", &skew_zst, 32 * 1024),
        ] {
            let db_dir = tmp.path().join(label);
            MdbxBackend::bulk_import_v8_snapshot_into_dir(
                &db_dir,
                MdbxOptions::default(),
                SnapshotInput::Path(path),
                SnapshotLoadOptions {
                    sort_memory_bytes: sort_mem,
                    temp_dir: Some(sort_tmp.clone()),
                },
            )
            .unwrap();
            let reopened =
                MdbxBackend::open_or_create(&db_dir, DurabilityMode::NoMetaSync).unwrap();
            assert_all_36_slots_eq(label, &reopened, &skew_ref);
        }
    }

    #[test]
    fn bulk_sort_temp_dir_none_fails_closed_and_explicit_dir_sweeps_without_os_tmp() {
        let raw_snap = build_rich_synthetic_v8_snapshot_bytes();
        let os_tmp = std::env::temp_dir();
        let snapshot_os_tmp_sort_entries = || -> BTreeSet<String> {
            std::fs::read_dir(&os_tmp)
                .into_iter()
                .flatten()
                .flatten()
                .filter_map(|e| e.file_name().into_string().ok())
                .filter(|name| name.starts_with("antelope-snap-sort-"))
                .collect()
        };

        // 1. Spilling with `temp_dir: None` MUST fail closed and NEVER write under OS temp dir.
        let before = snapshot_os_tmp_sort_entries();
        let mut mem_fail = ChainState::new_in_memory(ReversibleLimits::default());
        let err = mem_fail
            .load_from_v8_snapshot_with_options(
                SnapshotInput::Bytes(&raw_snap),
                SnapshotLoadOptions {
                    sort_memory_bytes: 32 * 1024,
                    temp_dir: None,
                },
            )
            .expect_err("external sort spill with temp_dir: None must fail closed");
        let msg = err.to_string();
        assert!(
            msg.contains("snapshot bulk import requires an explicit temp_dir"),
            "unexpected error: {msg}"
        );
        assert_eq!(
            snapshot_os_tmp_sort_entries(),
            before,
            "failed import must not create any sort dirs in OS temp_dir"
        );

        // 2. Explicit `temp_dir: Some(...)` sweeps stale sort dirs inside the dedicated dir,
        //    spills strictly inside it, and leaves zero entries in OS temp_dir.
        let tmp = TempDir::new().unwrap();
        let sort_tmp = tmp.path().join("operator-sort-tmp");
        std::fs::create_dir_all(&sort_tmp).unwrap();
        let stale_dir = sort_tmp.join("antelope-snap-sort-99999-stale");
        let unrelated_dir = sort_tmp.join("keep-me-untouched");
        std::fs::create_dir_all(&stale_dir).unwrap();
        std::fs::write(stale_dir.join("run_000000.bin.zst"), b"stale").unwrap();
        std::fs::create_dir_all(&unrelated_dir).unwrap();

        let before_ok = snapshot_os_tmp_sort_entries();
        let mut mem_ok = ChainState::new_in_memory(ReversibleLimits::default());
        mem_ok
            .load_from_v8_snapshot_with_options(
                SnapshotInput::Bytes(&raw_snap),
                SnapshotLoadOptions {
                    sort_memory_bytes: 32 * 1024,
                    temp_dir: Some(sort_tmp.clone()),
                },
            )
            .expect("explicit temp_dir must succeed");
        assert!(
            !stale_dir.exists(),
            "stale antelope-snap-sort-* dir must be swept on startup"
        );
        assert!(
            unrelated_dir.exists(),
            "unrelated directories inside operator sort temp dir must never be swept"
        );
        assert_eq!(
            snapshot_os_tmp_sort_entries(),
            before_ok,
            "explicit temp_dir import must not touch OS temp_dir"
        );
    }

    #[test]
    fn tr_permission_snapshot_export_import_rewrite_and_compare_roundtrip() {
        use antelope_snapshot::{
            CompareOptions, RoundTripOptions, SnapshotSection, SnapshotSource, compare_snapshots,
            roundtrip_snapshot_to_writer,
        };

        let encode_tr_permission = |parent: u64,
                                    owner: u64,
                                    name: u64,
                                    last_updated: i64,
                                    last_used: i64,
                                    tr_key: &[u8; 33]|
         -> Vec<u8> {
            let mut w = BinWriter::new();
            w.write_u64(parent);
            w.write_u64(owner);
            w.write_u64(name);
            w.write_i64(last_updated);
            w.write_i64(last_used);
            // Authority: threshold=1, 1 TR key (tag 10, 33B compressed secp256k1), 0 accounts, 0 waits
            w.write_u32(1);
            w.write_varuint32(1);
            w.write_varuint32(10);
            w.write_raw(tr_key);
            w.write_u16(1);
            w.write_varuint32(0);
            w.write_varuint32(0);
            w.into_bytes()
        };

        let alice = n("alice");
        let owner_perm = n("owner");
        let active_perm = n("active");
        let tr_key = [0x02u8; 33];

        let mut state = minimal_state_with_singletons();
        state
            .put_account(&AccountRow {
                name: alice,
                creation_date: 100,
                abi: vec![],
            })
            .unwrap();
        state
            .put_permission(&PermissionRow {
                parent: 0,
                owner: alice,
                name: owner_perm,
                last_updated: 100,
                last_used: 150,
                auth: sample_authority(0x02),
            })
            .unwrap();

        let tr_perm_raw = encode_tr_permission(owner_perm, alice, active_perm, 200, 250, &tr_key);
        let tr_perm_key = encode_permission_key(alice, active_perm);
        state
            .put_slot(
                StorageSlot::Permission,
                tr_perm_key.to_vec(),
                tr_perm_raw.clone(),
            )
            .unwrap();
        state.put_permission_usage(alice, active_perm, 250).unwrap();

        // 1. Export state containing the TR permission to a v8 snapshot.
        let mut snap_v1 = Vec::new();
        let exp1 = state.export_to_v8_snapshot_writer(&mut snap_v1).unwrap();
        assert_eq!(exp1.version, 8);

        // 2. Import snapshot into a fresh ChainState (exercises snapshot_io::read_public_key_into).
        let mut reloaded = ChainState::new_in_memory(ReversibleLimits::default());
        let load = reloaded
            .load_from_v8_snapshot(SnapshotInput::Bytes(&snap_v1))
            .unwrap();
        assert_eq!(load.version, 8);
        assert_eq!(
            reloaded
                .get_slot(StorageSlot::Permission, &tr_perm_key)
                .unwrap()
                .as_deref(),
            Some(tr_perm_raw.as_slice()),
            "reloaded TR permission bytes must match stored bytes bit-for-bit"
        );

        // 3. Re-export the imported state to a second snapshot.
        let mut snap_v2 = Vec::new();
        let exp2 = reloaded.export_to_v8_snapshot_writer(&mut snap_v2).unwrap();
        assert_eq!(exp2.uncompressed_sha256, exp1.uncompressed_sha256);

        // 4. Rewrite the snapshot (exercises antelope_snapshot::stream::read_permission_row_raw).
        let (rewritten, rt_report) = roundtrip_snapshot_to_writer(
            SnapshotSource::Bytes(&snap_v1),
            Vec::new(),
            RoundTripOptions::default(),
        )
        .unwrap();
        assert!(
            rt_report.byte_identical,
            "TR snapshot rewrite must be byte-identical: {rt_report:#?}"
        );
        assert_eq!(rewritten, snap_v1);

        // 5. Compare snapshots (exercises antelope_snapshot::stream::read_authority_canonical_into).
        let cmp_import = compare_snapshots(
            SnapshotSource::Bytes(&snap_v1),
            SnapshotSource::Bytes(&snap_v2),
            CompareOptions::default(),
        )
        .unwrap();
        assert!(
            cmp_import.is_equivalent(),
            "exported vs re-imported TR snapshots must have 0 diffs: {cmp_import:#?}"
        );
        let cmp_rewrite = compare_snapshots(
            SnapshotSource::Bytes(&snap_v1),
            SnapshotSource::Bytes(&rewritten),
            CompareOptions::default(),
        )
        .unwrap();
        assert!(
            cmp_rewrite.is_equivalent(),
            "exported vs rewritten TR snapshots must have 0 diffs: {cmp_rewrite:#?}"
        );

        // 6. Negative check: flipping one byte in the TR key must be detected by compare_snapshots.
        let mut flipped_tr_key = tr_key;
        flipped_tr_key[32] ^= 0x01;
        let mutated_raw =
            encode_tr_permission(owner_perm, alice, active_perm, 200, 250, &flipped_tr_key);
        reloaded
            .put_slot(StorageSlot::Permission, tr_perm_key.to_vec(), mutated_raw)
            .unwrap();
        let mut snap_mutated = Vec::new();
        reloaded
            .export_to_v8_snapshot_writer(&mut snap_mutated)
            .unwrap();
        let cmp_mut = compare_snapshots(
            SnapshotSource::Bytes(&snap_v1),
            SnapshotSource::Bytes(&snap_mutated),
            CompareOptions::default(),
        )
        .unwrap();
        assert!(!cmp_mut.is_equivalent());
        assert_eq!(cmp_mut.diffs.len(), 1);
        assert_eq!(cmp_mut.diffs[0].section, SnapshotSection::Permission);
    }
}
