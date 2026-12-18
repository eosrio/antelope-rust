//! Crash-safe `--resume` marker, strict pre-open durable truncation, and directory-hygiene
//! guards for offline `blocks repack` and `ship repack` (Issue #182).
//!
//! # Invariants (100% Safe Rust, Zero `unsafe`)
//! 1. **Immutable Promise + Body Checksum:** `.antelope.repack.incomplete` (v2 TOML) records
//!    source cryptographic identity (first/last block IDs + payload SHA-256s, chain ID, persisted
//!    identity sidecar hash, Spring genesis hash) and every output setting, protected by
//!    `body_sha256` and `#[serde(deny_unknown_fields)]`. Legacy v1 markers, missing markers,
//!    edited/corrupted markers, and any promise mismatch fail closed.
//! 2. **Strict Watermark Truncation:** Updates to `.antelope.repack.incomplete` happen ONLY after
//!    `dst.sync_all()` + parent directory sync, via atomic temp-file -> `sync_all` -> `rename` ->
//!    `sync_dir`. On `--resume`, files are truncated strictly to the recorded durable byte
//!    watermarks (never scanned for "the last good record"), and any durable file shorter than
//!    its watermark or any missing/resized retained segment fails closed.
//! 3. **Non-Recursive, Non-Symlink-Following Cleanup:** Before deleting or truncating anything,
//!    `dst_dir` (and non-symlink `dst_dir/retained` for segmented SHiP formats) is validated
//!    directly with `symlink_metadata`. Foreign files, unexpected subdirectories, and symlinks
//!    fail closed untouched. `archive_dir` is never deleted from: resume verifies archived
//!    leading retained segments by exact watermark size (and finishes an interrupted
//!    data-then-index move only when both halves match exact watermark sizes).

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use antelope_primitives::Checksum256;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::block_log::BLOCK_IDENTITY_FILENAME;
use crate::repack::{
    REPACK_INCOMPLETE_MARKER, RepackError, RepackFormat, Result, normalize_path_for_comparison,
    parse_rotated_segment_name,
};
use crate::segment_catalog::{ANTELOPE_LOCK_FILE_NAME, move_file_atomic_or_cross_fs, sync_dir};
use crate::ship_store::{SHIP_IDENTITY_FILENAME, SHIP_INDEX_FILENAME, SHIP_LOG_FILENAME};
use crate::ship_store_spring::{DEFAULT_SPRING_RETAINED_DIR, block_num_from_id};
use crate::zstd_segment::{SegmentKind, ZstdSegmentStore};

/// Current structured marker format version written to `.antelope.repack.incomplete`.
pub(crate) const REPACK_MARKER_VERSION: u32 = 2;

/// Default periodic wall-clock cadence between durable mid-segment repack checkpoints.
pub(crate) const DEFAULT_REPACK_CHECKPOINT_INTERVAL: Duration = Duration::from_secs(60);

const LEGACY_MARKER_V1_PREFIX: &str = "antelope-node repack in progress";
const MARKER_TMP_PREFIX: &str = ".antelope.repack.incomplete.tmp.";
const MAX_MARKER_FILE_BYTES: u64 = 64 * 1024 * 1024;
const SPRING_SHIP_PREFIXES: [&str; 3] = [
    "trace_history",
    "chain_state_history",
    "finality_data_history",
];

static MARKER_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Whether the repack marker belongs to `blocks repack` or `ship repack`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum RepackKind {
    Blocks,
    Ship,
}

impl std::fmt::Display for RepackKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Blocks => f.write_str("blocks"),
            Self::Ship => f.write_str("ship"),
        }
    }
}

/// Exact durable byte sizes of one retained rotated segment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SealedSegmentWatermark {
    pub(crate) first_block: u32,
    pub(crate) last_block: u32,
    pub(crate) data_bytes: u64,
    pub(crate) index_bytes: u64,
}

/// Exact durable watermark for one Spring SHiP catalog (`trace_history`, `chain_state_history`,
/// or `finality_data_history`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SpringShipCatalogWatermark {
    pub(crate) active_first_block: u32,
    pub(crate) active_last_block: u32,
    pub(crate) active_log_bytes: u64,
    pub(crate) active_index_bytes: u64,
    #[serde(default)]
    pub(crate) retained_segments: Vec<SealedSegmentWatermark>,
}

/// Per-backend exact durable on-disk file sizes recorded after `dst.sync_all()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "backend", rename_all = "kebab-case", deny_unknown_fields)]
pub(crate) enum DurableWatermark {
    /// No blocks have been durably checkpointed yet (`durable_last_block == 0`).
    Empty,
    /// Single-file `NativeV1` (`blocks.log`/`.index` or `ship_history.log`/`.index`).
    NativeV1 { log_bytes: u64, index_bytes: u64 },
    /// Columnar Zstd `NativeV2` (`ANTBLKZ2` / `ANTSHPZ2`).
    NativeV2 {
        active_first_block: u32,
        active_last_block: u32,
        active_chunk_count: u64,
        active_stream_mask: u16,
        active_zseg_bytes: u64,
        active_zidx_bytes: u64,
        tip_wal_bytes: u64,
        #[serde(default)]
        retained_segments: Vec<SealedSegmentWatermark>,
    },
    /// Stride-segmented Spring `blocks.log` / `blocks.index`.
    SpringBlocks {
        active_first_block: u32,
        active_last_block: u32,
        active_log_bytes: u64,
        active_index_bytes: u64,
        #[serde(default)]
        retained_segments: Vec<SealedSegmentWatermark>,
    },
    /// Three independent Spring `state-history/` catalogs.
    SpringShip {
        traces: SpringShipCatalogWatermark,
        deltas: SpringShipCatalogWatermark,
        finality: SpringShipCatalogWatermark,
    },
}

/// Immutable source-identity and output-configuration promise that MUST match on `--resume`.
///
/// `--jobs`, `--verify`, and disk-guard thresholds are intentionally excluded so operators can
/// adjust worker counts or verification mode across restarts while keeping output byte-identical.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RepackPromise {
    pub(crate) kind: RepackKind,
    pub(crate) src_format: RepackFormat,
    pub(crate) dst_format: RepackFormat,
    pub(crate) range_first: u32,
    pub(crate) range_last: u32,
    pub(crate) range_first_block_id: String,
    pub(crate) range_first_payload_sha256: String,
    pub(crate) range_last_block_id: String,
    pub(crate) range_last_payload_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) src_chain_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) src_identity_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) spring_genesis_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) dst_chain_id: Option<String>,
    pub(crate) stride: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) max_retained_files: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) archive_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) frame_blocks: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) zstd_level: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) zlib_level: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) include_raw_block: Option<bool>,
}

/// Durable progress watermark updated atomically after each `dst.sync_all()` barrier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RepackDurableProgress {
    pub(crate) durable_last_block: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) durable_last_block_id: Option<String>,
    pub(crate) phase1_complete: bool,
    pub(crate) watermark: DurableWatermark,
}

/// Structured v2 `.antelope.repack.incomplete` marker file with canonical body SHA-256.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RepackMarkerV2 {
    pub(crate) version: u32,
    pub(crate) body_sha256: String,
    pub(crate) promise: RepackPromise,
    pub(crate) progress: RepackDurableProgress,
}

#[derive(Serialize)]
struct MarkerChecksumPayload<'a> {
    version: u32,
    promise: &'a RepackPromise,
    progress: &'a RepackDurableProgress,
}

impl RepackMarkerV2 {
    pub(crate) fn new_initial(promise: RepackPromise) -> Result<Self> {
        let progress = RepackDurableProgress {
            durable_last_block: 0,
            durable_last_block_id: None,
            phase1_complete: false,
            watermark: DurableWatermark::Empty,
        };
        Self::from_parts(promise, progress)
    }

    pub(crate) fn from_parts(
        promise: RepackPromise,
        progress: RepackDurableProgress,
    ) -> Result<Self> {
        let body_sha256 = compute_marker_body_sha256(REPACK_MARKER_VERSION, &promise, &progress)?;
        Ok(Self {
            version: REPACK_MARKER_VERSION,
            body_sha256,
            promise,
            progress,
        })
    }

    pub(crate) fn recompute_checksum(&mut self) -> Result<()> {
        self.version = REPACK_MARKER_VERSION;
        self.body_sha256 = compute_marker_body_sha256(self.version, &self.promise, &self.progress)?;
        Ok(())
    }

    pub(crate) fn encode_toml(&self) -> Result<String> {
        toml::to_string_pretty(self).map_err(|err| {
            RepackError::Corrupt(format!("failed to serialize repack marker v2: {err}"))
        })
    }
}

pub(crate) fn compute_marker_body_sha256(
    version: u32,
    promise: &RepackPromise,
    progress: &RepackDurableProgress,
) -> Result<String> {
    let payload = MarkerChecksumPayload {
        version,
        promise,
        progress,
    };
    let canonical = toml::to_string(&payload).map_err(|err| {
        RepackError::Corrupt(format!(
            "failed to serialize canonical repack marker payload: {err}"
        ))
    })?;
    Ok(hex::encode(Sha256::digest(canonical.as_bytes())))
}

/// Normalizes an optional `archive_dir` into a stable, platform-consistent string for promise
/// comparison (stripping Windows `\\?\` verbatim prefixes so pre-creation and post-creation
/// paths always compare identically).
pub(crate) fn normalize_archive_dir_for_promise(
    dst_dir: &Path,
    archive_dir: Option<&Path>,
) -> Result<Option<String>> {
    let Some(arch) = archive_dir.filter(|p| !p.as_os_str().is_empty()) else {
        return Ok(None);
    };
    let resolved = if arch.is_absolute() {
        arch.to_path_buf()
    } else {
        dst_dir.join(arch)
    };
    let normalized = normalize_path_for_comparison(&resolved)?;
    Ok(Some(strip_windows_verbatim(&normalized)))
}

pub(crate) fn resolve_archive_dir_path(
    dst_dir: &Path,
    archive_dir: Option<&Path>,
) -> Option<PathBuf> {
    archive_dir
        .filter(|p| !p.as_os_str().is_empty())
        .map(|arch| {
            if arch.is_absolute() {
                arch.to_path_buf()
            } else {
                dst_dir.join(arch)
            }
        })
}

fn strip_windows_verbatim(path: &Path) -> String {
    let raw = path.to_string_lossy();
    #[cfg(windows)]
    {
        if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
            return format!(r"\\{unc}");
        }
        if let Some(rest) = raw.strip_prefix(r"\\?\") {
            return rest.to_owned();
        }
    }
    raw.into_owned()
}

/// Writes and fsyncs a brand-new v2 incomplete marker (`create_new(true)`) before any
/// destination storage files are created.
pub(crate) fn write_initial_marker_v2(dst_dir: &Path, marker: &RepackMarkerV2) -> Result<()> {
    fs::create_dir_all(dst_dir)?;
    let encoded = marker.encode_toml()?;
    let marker_path = dst_dir.join(REPACK_INCOMPLETE_MARKER);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&marker_path)?;
    std::io::Write::write_all(&mut file, encoded.as_bytes())?;
    file.sync_all()?;
    drop(file);
    sync_dir(dst_dir).map_err(|err| RepackError::Io(io::Error::other(err.to_string())))?;
    Ok(())
}

/// Atomically replaces `.antelope.repack.incomplete` via a sibling temp file + `sync_all` +
/// `rename` + `sync_dir`. Call ONLY after `dst.sync_all()` + directory sync succeeded.
pub(crate) fn update_marker_v2_atomic(dst_dir: &Path, marker: &RepackMarkerV2) -> Result<()> {
    let encoded = marker.encode_toml()?;
    let seq = MARKER_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let tmp_path = dst_dir.join(format!("{MARKER_TMP_PREFIX}{pid}.{seq}"));
    let dst_path = dst_dir.join(REPACK_INCOMPLETE_MARKER);

    let write_res = (|| -> Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        std::io::Write::write_all(&mut f, encoded.as_bytes())?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp_path, &dst_path)?;
        sync_dir(dst_dir).map_err(|err| RepackError::Io(io::Error::other(err.to_string())))?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

fn dir_has_non_lock_entries(dst_dir: &Path) -> bool {
    let Ok(mut entries) = fs::read_dir(dst_dir) else {
        return false;
    };
    let lock_name = std::ffi::OsStr::new(ANTELOPE_LOCK_FILE_NAME);
    entries.any(|entry| entry.ok().is_none_or(|e| e.file_name() != lock_name))
}

fn missing_incomplete_marker_error(dst_dir: &Path) -> RepackError {
    if dir_has_non_lock_entries(dst_dir) {
        RepackError::ResumeRejected(format!(
            "no incomplete repack marker ({REPACK_INCOMPLETE_MARKER}) found in {}: \
             --resume can only continue an interrupted repack; destination is non-empty, \
             so a previous repack may have already completed (which removes the marker) — \
             check the destination with --verify before deleting or rerunning",
            dst_dir.display()
        ))
    } else {
        RepackError::ResumeRejected(format!(
            "no incomplete repack marker ({REPACK_INCOMPLETE_MARKER}) found in {}: \
             --resume can only continue an interrupted repack (destination directory is empty; \
             omit --resume to start a fresh repack)",
            dst_dir.display()
        ))
    }
}

/// Cheap pre-lock check that `.antelope.repack.incomplete` exists as a regular non-symlink file.
///
/// Call this BEFORE `DirLock::acquire` on `--resume` so pointing `--resume` at a completed or
/// unrelated directory fails closed without dropping a stray `.antelope.lock` file into it, then
/// call [`read_and_verify_marker_v2`] + [`validate_marker_promise`] UNDER the held `DirLock`.
pub(crate) fn ensure_incomplete_marker_present(dst_dir: &Path) -> Result<()> {
    let marker_path = dst_dir.join(REPACK_INCOMPLETE_MARKER);
    let meta = match fs::symlink_metadata(&marker_path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Err(missing_incomplete_marker_error(dst_dir));
        }
        Err(err) => return Err(RepackError::Io(err)),
    };
    if meta.file_type().is_symlink() {
        return Err(RepackError::ResumeRejected(format!(
            "incomplete repack marker {} is a symlink",
            marker_path.display()
        )));
    }
    if !meta.file_type().is_file() {
        return Err(RepackError::ResumeRejected(format!(
            "incomplete repack marker {} is not a regular file",
            marker_path.display()
        )));
    }
    Ok(())
}

/// Reads, parses, and checksum-verifies `.antelope.repack.incomplete` for `--resume`.
///
/// Refuses missing markers, symlinked markers, legacy v1 plain-text markers, unknown TOML
/// fields, unsupported versions, and checksum mismatches.
pub(crate) fn read_and_verify_marker_v2(dst_dir: &Path) -> Result<RepackMarkerV2> {
    let marker_path = dst_dir.join(REPACK_INCOMPLETE_MARKER);
    let meta = match fs::symlink_metadata(&marker_path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Err(missing_incomplete_marker_error(dst_dir));
        }
        Err(err) => return Err(RepackError::Io(err)),
    };
    if meta.file_type().is_symlink() {
        return Err(RepackError::ResumeRejected(format!(
            "incomplete repack marker {} is a symlink",
            marker_path.display()
        )));
    }
    if !meta.file_type().is_file() {
        return Err(RepackError::ResumeRejected(format!(
            "incomplete repack marker {} is not a regular file",
            marker_path.display()
        )));
    }
    if meta.len() > MAX_MARKER_FILE_BYTES {
        return Err(RepackError::ResumeRejected(format!(
            "incomplete repack marker {} exceeds size ceiling ({} bytes)",
            marker_path.display(),
            meta.len()
        )));
    }

    let mut raw = Vec::new();
    let f = fs::File::open(&marker_path)?;
    f.take(MAX_MARKER_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut raw)?;
    let text = String::from_utf8(raw).map_err(|err| {
        RepackError::ResumeRejected(format!(
            "incomplete repack marker {} is not valid UTF-8: {err}",
            marker_path.display()
        ))
    })?;

    if text.trim_start().starts_with(LEGACY_MARKER_V1_PREFIX) {
        return Err(RepackError::ResumeRejected(format!(
            "destination {} carries a legacy v1 incomplete repack marker that cannot be resumed; \
             delete the directory and retry",
            dst_dir.display()
        )));
    }

    let marker: RepackMarkerV2 = toml::from_str(&text).map_err(|err| {
        RepackError::ResumeRejected(format!(
            "failed to parse incomplete repack marker {}: {err}",
            marker_path.display()
        ))
    })?;

    if marker.version != REPACK_MARKER_VERSION {
        return Err(RepackError::ResumeRejected(format!(
            "unsupported repack marker version {} in {} (expected {REPACK_MARKER_VERSION})",
            marker.version,
            marker_path.display()
        )));
    }

    let expected_sha =
        compute_marker_body_sha256(marker.version, &marker.promise, &marker.progress)?;
    if marker.body_sha256 != expected_sha {
        return Err(RepackError::ResumeRejected(format!(
            "incomplete repack marker {} checksum mismatch (marker was edited or corrupted: \
             recorded {}, computed {expected_sha})",
            marker_path.display(),
            marker.body_sha256
        )));
    }

    Ok(marker)
}

/// Validates that every immutable promise field in `marker` matches `expected`.
pub(crate) fn validate_marker_promise(
    marker: &RepackMarkerV2,
    expected: &RepackPromise,
) -> Result<()> {
    let p = &marker.promise;
    macro_rules! check_field {
        ($field:ident, $label:expr) => {
            if p.$field != expected.$field {
                return Err(RepackError::ResumeRejected(format!(
                    "repack --resume mismatch on {}: marker recorded {:?}, current invocation has {:?}",
                    $label, p.$field, expected.$field
                )));
            }
        };
    }

    check_field!(kind, "repack kind");
    check_field!(src_format, "source format");
    check_field!(dst_format, "destination format");
    check_field!(range_first, "range_first");
    check_field!(range_last, "range_last");
    check_field!(range_first_block_id, "source first block_id");
    check_field!(
        range_first_payload_sha256,
        "source first block payload digest"
    );
    check_field!(range_last_block_id, "source last block_id");
    check_field!(
        range_last_payload_sha256,
        "source last block payload digest"
    );
    check_field!(src_chain_id, "source chain_id");
    check_field!(src_identity_sha256, "source persisted identity sidecar");
    check_field!(spring_genesis_sha256, "Spring genesis_state");
    check_field!(dst_chain_id, "destination chain_id");
    check_field!(stride, "stride");
    check_field!(max_retained_files, "max_retained_files");
    check_field!(archive_dir, "archive_dir");
    check_field!(frame_blocks, "frame_blocks");
    check_field!(zstd_level, "zstd_level");
    check_field!(zlib_level, "zlib_level");
    check_field!(include_raw_block, "include_raw_block");
    Ok(())
}

/// Result of validating and truncating a resumed destination directory strictly to the marker's
/// durable watermark.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PreparedResumeState {
    /// Last durably committed block (`0` when restarting from `range_first`).
    pub(crate) durable_last_block: u32,
    /// Block ID of `durable_last_block` (`None` when `durable_last_block == 0`).
    pub(crate) durable_last_block_id: Option<Checksum256>,
    /// `true` iff Phase 1 (`dst.finish()` + identity sidecar) already completed durably.
    pub(crate) phase1_complete: bool,
    /// Inclusive tail range `[check_first..=check_last]` that MUST be verified against `src`
    /// before appending (or before clearing the marker when `phase1_complete && !verify`).
    /// `None` when `durable_last_block == 0` or when `max_retained_files == Some(0)` left `dst`
    /// intentionally empty at a rotation boundary.
    pub(crate) tail_check_range: Option<(u32, u32)>,
    /// Earliest block number expected to exist in `dst` (`None` when `dst` is intentionally empty).
    pub(crate) expected_dst_first: Option<u32>,
    /// Whether `dst` is intentionally empty at the watermark (`durable_last_block == 0` or
    /// `max_retained_files == Some(0)` at a rotation boundary).
    pub(crate) expect_empty_dst: bool,
}

/// Validates progress consistency, enforces directory hygiene (no foreign files, no symlinks, no
/// unexpected subdirectories), truncates `dst_dir` strictly to the marker's durable watermark,
/// and computes the tail range to verify against `src` before appending.
///
/// Caller MUST hold `DirLock` on `dst_dir` for the duration of this call.
pub(crate) fn prepare_resumed_destination<LookupId>(
    dst_dir: &Path,
    marker: &mut RepackMarkerV2,
    archive_dir: Option<&Path>,
    lookup_src_block_id: LookupId,
) -> Result<PreparedResumeState>
where
    LookupId: FnOnce(u32) -> Result<Option<Checksum256>>,
{
    // 1. Validate marker progress internal invariants BEFORE touching disk.
    let durable_last_block = marker.progress.durable_last_block;
    let phase1_complete = marker.progress.phase1_complete;
    let kind = marker.promise.kind;
    let dst_format = marker.promise.dst_format;
    let range_first = marker.promise.range_first;
    let max_retained_files = marker.promise.max_retained_files;
    let frame_blocks_opt = marker.promise.frame_blocks;

    let durable_last_block_id = if durable_last_block == 0 {
        if phase1_complete
            || marker.progress.durable_last_block_id.is_some()
            || !matches!(marker.progress.watermark, DurableWatermark::Empty)
        {
            return Err(RepackError::ResumeRejected(
                "inconsistent marker progress: durable_last_block == 0 must have empty watermark and phase1_complete == false".into(),
            ));
        }
        None
    } else {
        if durable_last_block < range_first || durable_last_block > marker.promise.range_last {
            return Err(RepackError::ResumeRejected(format!(
                "marker durable_last_block {durable_last_block} falls outside [{range_first}..={}]",
                marker.promise.range_last
            )));
        }
        if phase1_complete && durable_last_block != marker.promise.range_last {
            return Err(RepackError::ResumeRejected(format!(
                "marker has phase1_complete = true but durable_last_block {durable_last_block} != range_last {}",
                marker.promise.range_last
            )));
        }
        let id_hex = marker
            .progress
            .durable_last_block_id
            .as_deref()
            .ok_or_else(|| {
                RepackError::ResumeRejected(
                    "marker missing durable_last_block_id for durable_last_block > 0".into(),
                )
            })?;
        let parsed_id = parse_hex_checksum256(id_hex, "durable_last_block_id")?;
        if block_num_from_id(&parsed_id) != durable_last_block {
            return Err(RepackError::ResumeRejected(format!(
                "marker durable_last_block_id {parsed_id} encodes height {}, expected {durable_last_block}",
                block_num_from_id(&parsed_id)
            )));
        }
        let src_id = lookup_src_block_id(durable_last_block)?.ok_or(RepackError::MissingBlock {
            block_num: durable_last_block,
        })?;
        if src_id != parsed_id {
            return Err(RepackError::ResumeRejected(format!(
                "source block {durable_last_block} id {src_id} disagrees with marker durable_last_block_id {parsed_id}"
            )));
        }
        validate_watermark_variant(&marker.promise, &marker.progress)?;
        Some(parsed_id)
    };

    // 2. Enforce strict non-recursive, non-symlink-following directory hygiene BEFORE removing or
    //    truncating a single byte.
    validate_destination_hygiene(dst_dir, kind, dst_format)?;

    // Clean up any stale marker temp files directly inside `dst_dir`.
    cleanup_stale_marker_tmp_files(dst_dir)?;

    // If Phase 1 is not yet complete, remove any partial persisted identity sidecar written right
    // before a crash prior to the `phase1_complete = true` marker update so it gets cleanly
    // re-written after `dst.finish()`.
    if !phase1_complete {
        let sidecar = identity_sidecar_filename(kind);
        let sidecar_path = dst_dir.join(sidecar);
        if path_is_regular_file_no_follow(&sidecar_path)? {
            remove_recognized_file(&sidecar_path)?;
        }
    }

    // 3. Truncate strictly back to the durable watermark.
    if durable_last_block == 0 {
        wipe_recognized_files_at_zero_watermark(dst_dir, kind, dst_format)?;
        sync_dst_dirs(dst_dir, kind, dst_format)?;
        return Ok(PreparedResumeState {
            durable_last_block: 0,
            durable_last_block_id: None,
            phase1_complete: false,
            tail_check_range: None,
            expected_dst_first: None,
            expect_empty_dst: true,
        });
    }

    let (tail_check_range, expected_dst_first, expect_empty_dst) = match &marker.progress.watermark
    {
        DurableWatermark::Empty => unreachable!("checked above"),
        DurableWatermark::NativeV1 {
            log_bytes,
            index_bytes,
        } => {
            let (log_name, idx_name) = match kind {
                RepackKind::Blocks => ("blocks.log", "blocks.index"),
                RepackKind::Ship => (SHIP_LOG_FILENAME, SHIP_INDEX_FILENAME),
            };
            truncate_file_to_exact_watermark(&dst_dir.join(log_name), *log_bytes, true)?;
            truncate_file_to_exact_watermark(&dst_dir.join(idx_name), *index_bytes, true)?;
            (
                Some((range_first, durable_last_block)),
                Some(range_first),
                false,
            )
        }
        DurableWatermark::NativeV2 {
            active_first_block,
            active_last_block,
            active_chunk_count,
            active_stream_mask,
            active_zseg_bytes,
            active_zidx_bytes,
            tip_wal_bytes,
            retained_segments,
        } => {
            let active_first_block = *active_first_block;
            let active_chunk_count = *active_chunk_count;
            let active_stream_mask = *active_stream_mask;
            let active_zseg_bytes = *active_zseg_bytes;
            let active_zidx_bytes = *active_zidx_bytes;
            let tip_wal_bytes = *tip_wal_bytes;
            let last_recorded_retained_end = retained_segments.last().map(|s| s.last_block);
            let _ = active_last_block;

            let seg_kind = match kind {
                RepackKind::Blocks => SegmentKind::Blocks,
                RepackKind::Ship => SegmentKind::Ship,
            };
            let retained_dir = native_v2_retained_dir(dst_dir, kind);
            let active_data_path = dst_dir.join(seg_kind.active_data_filename());
            let active_zidx_path = dst_dir.join(seg_kind.active_index_filename());
            let tip_wal_path = dst_dir.join(seg_kind.tip_wal_filename());
            let tip_wal_prev_path =
                dst_dir.join(format!("{}.previous", seg_kind.tip_wal_filename()));

            let empty_active_policy = if phase1_complete && active_first_block == 0 {
                EmptyActivePolicy::KeepExactSizes {
                    data_bytes: crate::zstd_segment::ZSEG_FILE_HEADER_BYTES as u64,
                    idx_bytes: 0,
                }
            } else {
                EmptyActivePolicy::Remove
            };
            let plan = plan_segmented_reconcile(SegmentedReconcileSpec {
                retained_dir: &retained_dir,
                prefix: seg_kind.prefix(),
                data_ext: seg_kind.data_ext(),
                idx_ext: "zidx",
                active_data_path: active_data_path.clone(),
                active_idx_path: active_zidx_path,
                durable_last_block,
                active_first_block,
                active_data_bytes: active_zseg_bytes,
                active_idx_bytes: active_zidx_bytes,
                retained_segments,
                max_retained_files,
                archive_dir,
                phase1_complete,
                empty_active_policy,
            })?;
            let present_retained = plan.present_retained.clone();

            // In unlink-eviction mode (`archive_dir = None`), persist the pruned `retained_segments`
            // BEFORE deleting the uncommitted post-checkpoint rotation so a second crash stays
            // idempotent.
            if plan.dropped_unlinked_leading > 0 {
                if let DurableWatermark::NativeV2 {
                    retained_segments, ..
                } = &mut marker.progress.watermark
                {
                    *retained_segments = present_retained.clone();
                }
                marker.recompute_checksum()?;
                update_marker_v2_atomic(dst_dir, marker)?;
            }

            apply_segmented_reconcile(plan)?;

            if active_chunk_count > 0 {
                let frame_blocks = frame_blocks_opt.ok_or_else(|| {
                    RepackError::ResumeRejected(
                        "NativeV2 marker missing frame_blocks setting".into(),
                    )
                })?;
                ZstdSegmentStore::sanitize_active_header_for_resume(
                    &active_data_path,
                    seg_kind,
                    active_first_block,
                    frame_blocks,
                    active_stream_mask,
                )?;
            }

            if path_is_regular_file_no_follow(&tip_wal_prev_path)? {
                remove_recognized_file(&tip_wal_prev_path)?;
            }
            if !phase1_complete {
                if path_is_regular_file_no_follow(&tip_wal_path)? {
                    remove_recognized_file(&tip_wal_path)?;
                }
            } else if tip_wal_bytes == 0 {
                // After `dst.finish()` seals the tail, `ZstdSegmentStore` leaves an empty
                // 32-byte WAL header (`tip_wal_bytes == 0` in the watermark). Keep it intact so
                // resumed Phase-2 output stays byte-identical to an uninterrupted run, and fail
                // closed if it contains unexpected record bytes.
                if path_is_regular_file_no_follow(&tip_wal_path)? {
                    verify_file_exact_size(
                        &tip_wal_path,
                        crate::zstd_segment::ZSEG_FILE_HEADER_BYTES as u64,
                    )?;
                }
            } else {
                verify_file_exact_size(&tip_wal_path, tip_wal_bytes)?;
            }

            let expected_first = present_retained
                .first()
                .map(|s| s.first_block)
                .or_else(|| (active_chunk_count > 0).then_some(active_first_block))
                .or_else(|| {
                    (tip_wal_bytes > 0).then_some(
                        last_recorded_retained_end.map_or(range_first, |end| end.saturating_add(1)),
                    )
                });
            let expect_empty = expected_first.is_none();
            let tail_range = if active_chunk_count > 0 {
                Some((active_first_block, durable_last_block))
            } else if tip_wal_bytes > 0 {
                let start = present_retained
                    .last()
                    .map(|s| s.first_block)
                    .unwrap_or_else(|| {
                        last_recorded_retained_end.map_or(range_first, |end| end.saturating_add(1))
                    });
                Some((start, durable_last_block))
            } else {
                present_retained
                    .last()
                    .map(|last_seg| (last_seg.first_block, last_seg.last_block))
            };
            (tail_range, expected_first, expect_empty)
        }
        DurableWatermark::SpringBlocks {
            active_first_block,
            active_last_block: _,
            active_log_bytes,
            active_index_bytes,
            retained_segments,
        } => {
            let active_first_block = *active_first_block;
            let active_log_bytes = *active_log_bytes;
            let active_index_bytes = *active_index_bytes;
            let active_log_path = dst_dir.join("blocks.log");
            let active_idx_path = dst_dir.join("blocks.index");
            let empty_active_policy = if phase1_complete && active_first_block == 0 {
                EmptyActivePolicy::KeepExactSizes {
                    data_bytes: 0,
                    idx_bytes: 0,
                }
            } else {
                EmptyActivePolicy::Remove
            };
            let plan = plan_segmented_reconcile(SegmentedReconcileSpec {
                retained_dir: dst_dir,
                prefix: "blocks",
                data_ext: "log",
                idx_ext: "index",
                active_data_path: active_log_path,
                active_idx_path,
                durable_last_block,
                active_first_block,
                active_data_bytes: active_log_bytes,
                active_idx_bytes: active_index_bytes,
                retained_segments,
                max_retained_files,
                archive_dir,
                phase1_complete,
                empty_active_policy,
            })?;
            let present_retained = plan.present_retained.clone();

            if plan.dropped_unlinked_leading > 0 {
                if let DurableWatermark::SpringBlocks {
                    retained_segments, ..
                } = &mut marker.progress.watermark
                {
                    *retained_segments = present_retained.clone();
                }
                marker.recompute_checksum()?;
                update_marker_v2_atomic(dst_dir, marker)?;
            }

            apply_segmented_reconcile(plan)?;

            let expected_first = present_retained
                .first()
                .map(|s| s.first_block)
                .or_else(|| (active_first_block > 0).then_some(active_first_block));
            let expect_empty = expected_first.is_none();
            let tail_range = if active_first_block > 0 {
                Some((active_first_block, durable_last_block))
            } else {
                present_retained
                    .last()
                    .map(|s| (s.first_block, s.last_block))
            };
            (tail_range, expected_first, expect_empty)
        }
        DurableWatermark::SpringShip {
            traces,
            deltas,
            finality,
        } => {
            let retained_dir = dst_dir.join(DEFAULT_SPRING_RETAINED_DIR);
            let cat_specs = [
                ("trace_history", traces),
                ("chain_state_history", deltas),
                ("finality_data_history", finality),
            ];
            let mut plans = Vec::with_capacity(3);
            let mut had_durable_data = [false; 3];
            let mut active_firsts = [0u32; 3];
            for (idx, (prefix, cat)) in cat_specs.into_iter().enumerate() {
                had_durable_data[idx] =
                    !cat.retained_segments.is_empty() || cat.active_first_block > 0;
                active_firsts[idx] = cat.active_first_block;
                let active_log_path = dst_dir.join(format!("{prefix}.log"));
                let active_idx_path = dst_dir.join(format!("{prefix}.index"));
                let empty_active_policy = if phase1_complete && cat.active_first_block == 0 {
                    // `SpringShipCatalog::rotate_active_segment` (and empty unused catalogs such
                    // as pre-Savanna `finality_data_history`) leave 0-byte active `.log`/`.index`
                    // files after Phase 1 completes. Verify they are 0 bytes and keep them intact
                    // so Phase-2-only resume produces a byte-identical directory tree.
                    EmptyActivePolicy::KeepExactSizes {
                        data_bytes: 0,
                        idx_bytes: 0,
                    }
                } else {
                    EmptyActivePolicy::Remove
                };
                plans.push(plan_segmented_reconcile(SegmentedReconcileSpec {
                    retained_dir: &retained_dir,
                    prefix,
                    data_ext: "log",
                    idx_ext: "index",
                    active_data_path: active_log_path,
                    active_idx_path,
                    durable_last_block,
                    active_first_block: cat.active_first_block,
                    active_data_bytes: cat.active_log_bytes,
                    active_idx_bytes: cat.active_index_bytes,
                    retained_segments: &cat.retained_segments,
                    max_retained_files,
                    archive_dir,
                    phase1_complete,
                    empty_active_policy,
                })?);
            }

            let any_dropped_unlinked = plans.iter().any(|p| p.dropped_unlinked_leading > 0);
            if any_dropped_unlinked {
                if let DurableWatermark::SpringShip {
                    traces,
                    deltas,
                    finality,
                } = &mut marker.progress.watermark
                {
                    traces.retained_segments = plans[0].present_retained.clone();
                    deltas.retained_segments = plans[1].present_retained.clone();
                    finality.retained_segments = plans[2].present_retained.clone();
                }
                marker.recompute_checksum()?;
                update_marker_v2_atomic(dst_dir, marker)?;
            }

            let mut min_first: Option<u32> = None;
            let mut common_durable_first: Option<u32> = None;
            let mut any_durable_catalog_emptied = false;
            let mut min_tail_start: Option<u32> = None;
            for (idx, plan) in plans.into_iter().enumerate() {
                let present_retained = plan.present_retained.clone();
                let active_first = active_firsts[idx];
                apply_segmented_reconcile(plan)?;

                let cat_first = present_retained
                    .first()
                    .map(|s| s.first_block)
                    .or_else(|| (active_first > 0).then_some(active_first));
                if let Some(f) = cat_first {
                    min_first = Some(min_first.map_or(f, |cur| cur.min(f)));
                    if had_durable_data[idx] {
                        common_durable_first =
                            Some(common_durable_first.map_or(f, |cur| cur.max(f)));
                    }
                } else if had_durable_data[idx] {
                    any_durable_catalog_emptied = true;
                }
                let cat_tail_start = if active_first > 0 {
                    Some(active_first)
                } else {
                    present_retained.last().map(|s| s.first_block)
                };
                if let Some(t) = cat_tail_start {
                    min_tail_start = Some(min_tail_start.map_or(t, |cur| cur.min(t)));
                }
            }
            let expect_empty = min_first.is_none();
            let tail_range = if any_durable_catalog_emptied {
                None
            } else {
                min_tail_start.and_then(|start| {
                    let clamped = common_durable_first.map_or(start, |f| start.max(f));
                    (clamped <= durable_last_block).then_some((clamped, durable_last_block))
                })
            };
            (tail_range, min_first, expect_empty)
        }
    };

    sync_dst_dirs(dst_dir, kind, dst_format)?;

    Ok(PreparedResumeState {
        durable_last_block,
        durable_last_block_id,
        phase1_complete,
        tail_check_range,
        expected_dst_first,
        expect_empty_dst,
    })
}

fn validate_watermark_variant(
    promise: &RepackPromise,
    progress: &RepackDurableProgress,
) -> Result<()> {
    let durable = progress.durable_last_block;
    match (promise.kind, promise.dst_format, &progress.watermark) {
        (
            _,
            RepackFormat::NativeV1,
            DurableWatermark::NativeV1 {
                log_bytes,
                index_bytes,
            },
        ) => {
            let expected_blocks = u64::from(durable - promise.range_first) + 1;
            let entry_bytes: u64 = match promise.kind {
                RepackKind::Blocks => 44,
                RepackKind::Ship => 80,
            };
            let expected_index = expected_blocks.saturating_mul(entry_bytes);
            if *index_bytes != expected_index || *log_bytes < 16 {
                return Err(RepackError::ResumeRejected(format!(
                    "inconsistent NativeV1 watermark: log_bytes={log_bytes}, index_bytes={index_bytes} (expected index_bytes={expected_index})"
                )));
            }
            Ok(())
        }
        (
            _,
            RepackFormat::NativeV2,
            DurableWatermark::NativeV2 {
                active_first_block,
                active_last_block,
                active_chunk_count,
                active_zseg_bytes,
                active_zidx_bytes,
                tip_wal_bytes,
                retained_segments,
                ..
            },
        ) => {
            validate_retained_segment_list(retained_segments, promise.range_first, durable)?;
            if *active_chunk_count == 0 {
                if *active_first_block != 0
                    || *active_last_block != 0
                    || *active_zseg_bytes != 0
                    || *active_zidx_bytes != 0
                {
                    return Err(RepackError::ResumeRejected(
                        "inconsistent NativeV2 watermark: active_chunk_count == 0 with non-zero active fields".into(),
                    ));
                }
            } else {
                if *active_first_block < promise.range_first
                    || *active_first_block > *active_last_block
                    || *active_last_block > durable
                    || *active_zseg_bytes < 32
                    || *active_zidx_bytes != active_chunk_count.saturating_mul(16)
                {
                    return Err(RepackError::ResumeRejected(
                        "inconsistent NativeV2 active segment watermark".into(),
                    ));
                }
                if let Some(last_seg) = retained_segments.last()
                    && *active_first_block != last_seg.last_block.saturating_add(1)
                {
                    return Err(RepackError::ResumeRejected(format!(
                        "inconsistent NativeV2 watermark: active_first_block {active_first_block} not contiguous after sealed segment ending at {}",
                        last_seg.last_block
                    )));
                }
            }
            if !progress.phase1_complete && *tip_wal_bytes != 0 {
                return Err(RepackError::ResumeRejected(
                    "inconsistent NativeV2 watermark: non-zero tip_wal_bytes before phase1_complete".into(),
                ));
            }
            if *tip_wal_bytes == 0 {
                if *active_chunk_count > 0 && *active_last_block != durable {
                    return Err(RepackError::ResumeRejected(format!(
                        "inconsistent NativeV2 watermark: active_last_block {active_last_block} != durable_last_block {durable}"
                    )));
                }
                if *active_chunk_count == 0
                    && let Some(last_seg) = retained_segments.last()
                    && last_seg.last_block != durable
                {
                    return Err(RepackError::ResumeRejected(format!(
                        "inconsistent NativeV2 watermark: last retained segment end {} != durable_last_block {durable}",
                        last_seg.last_block
                    )));
                }
            }
            Ok(())
        }
        (
            RepackKind::Blocks,
            RepackFormat::Spring,
            DurableWatermark::SpringBlocks {
                active_first_block,
                active_last_block,
                active_log_bytes,
                active_index_bytes,
                retained_segments,
            },
        ) => {
            validate_retained_segment_list(retained_segments, promise.range_first, durable)?;
            validate_spring_active_watermark(
                "blocks",
                *active_first_block,
                *active_last_block,
                *active_log_bytes,
                *active_index_bytes,
                retained_segments,
                promise.range_first,
                durable,
                true,
            )
        }
        (
            RepackKind::Ship,
            RepackFormat::Spring,
            DurableWatermark::SpringShip {
                traces,
                deltas,
                finality,
            },
        ) => {
            let mut max_tip = 0u32;
            for (name, cat) in [
                ("trace_history", traces),
                ("chain_state_history", deltas),
                ("finality_data_history", finality),
            ] {
                validate_retained_segment_list(
                    &cat.retained_segments,
                    promise.range_first,
                    durable,
                )?;
                validate_spring_active_watermark(
                    name,
                    cat.active_first_block,
                    cat.active_last_block,
                    cat.active_log_bytes,
                    cat.active_index_bytes,
                    &cat.retained_segments,
                    promise.range_first,
                    durable,
                    false,
                )?;
                let cat_tip = if cat.active_last_block > 0 {
                    cat.active_last_block
                } else {
                    cat.retained_segments.last().map_or(0, |s| s.last_block)
                };
                max_tip = max_tip.max(cat_tip);
            }
            if promise.max_retained_files != Some(0) && max_tip != durable {
                return Err(RepackError::ResumeRejected(format!(
                    "inconsistent SpringShip watermark: catalog tip {max_tip} != durable_last_block {durable}"
                )));
            }
            Ok(())
        }
        _ => Err(RepackError::ResumeRejected(format!(
            "marker watermark backend does not match ({}, {})",
            promise.kind, promise.dst_format
        ))),
    }
}

fn validate_retained_segment_list(
    segments: &[SealedSegmentWatermark],
    range_first: u32,
    durable_last: u32,
) -> Result<()> {
    let mut prev_end: Option<u32> = None;
    for seg in segments {
        if seg.first_block < range_first
            || seg.first_block > seg.last_block
            || seg.last_block > durable_last
            || seg.data_bytes == 0
        {
            return Err(RepackError::ResumeRejected(format!(
                "invalid retained segment watermark {}..={} (data_bytes={}, durable_last={durable_last})",
                seg.first_block, seg.last_block, seg.data_bytes
            )));
        }
        if let Some(prev) = prev_end
            && seg.first_block != prev.saturating_add(1)
        {
            return Err(RepackError::ResumeRejected(format!(
                "non-contiguous retained segment watermarks: {prev} followed by {}",
                seg.first_block
            )));
        }
        prev_end = Some(seg.last_block);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn validate_spring_active_watermark(
    name: &str,
    active_first: u32,
    active_last: u32,
    active_log_bytes: u64,
    active_index_bytes: u64,
    retained_segments: &[SealedSegmentWatermark],
    range_first: u32,
    durable_last: u32,
    must_match_durable_when_nonempty: bool,
) -> Result<()> {
    if active_first == 0 {
        if active_last != 0 || active_log_bytes != 0 || active_index_bytes != 0 {
            return Err(RepackError::ResumeRejected(format!(
                "inconsistent Spring {name} watermark: active_first_block == 0 with non-zero active fields"
            )));
        }
        if must_match_durable_when_nonempty
            && let Some(last_seg) = retained_segments.last()
            && last_seg.last_block != durable_last
        {
            return Err(RepackError::ResumeRejected(format!(
                "inconsistent Spring {name} watermark: last retained segment end {} != durable_last_block {durable_last}",
                last_seg.last_block
            )));
        }
        return Ok(());
    }
    if active_first < range_first || active_first > active_last || active_last > durable_last {
        return Err(RepackError::ResumeRejected(format!(
            "inconsistent Spring {name} active range {active_first}..={active_last} (durable_last={durable_last})"
        )));
    }
    let expected_idx = (u64::from(active_last - active_first) + 1).saturating_mul(8);
    if active_index_bytes != expected_idx || active_log_bytes == 0 {
        return Err(RepackError::ResumeRejected(format!(
            "inconsistent Spring {name} active sizes: log_bytes={active_log_bytes}, index_bytes={active_index_bytes} (expected {expected_idx})"
        )));
    }
    if let Some(last_seg) = retained_segments.last()
        && active_first != last_seg.last_block.saturating_add(1)
    {
        return Err(RepackError::ResumeRejected(format!(
            "inconsistent Spring {name} watermark: active_first {active_first} not contiguous after retained end {}",
            last_seg.last_block
        )));
    }
    if must_match_durable_when_nonempty && active_last != durable_last {
        return Err(RepackError::ResumeRejected(format!(
            "inconsistent Spring {name} watermark: active_last {active_last} != durable_last {durable_last}"
        )));
    }
    Ok(())
}

/// Strictly validates every direct entry inside `dst_dir` (and non-symlink `dst_dir/retained`
/// when applicable) WITHOUT recursing arbitrarily and WITHOUT following symlinks.
fn validate_destination_hygiene(
    dst_dir: &Path,
    kind: RepackKind,
    dst_format: RepackFormat,
) -> Result<()> {
    let dir_meta = fs::symlink_metadata(dst_dir)?;
    if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
        return Err(RepackError::ResumeRejected(format!(
            "destination {} is not a real directory",
            dst_dir.display()
        )));
    }

    let allows_retained_subdir = matches!(
        (kind, dst_format),
        (
            RepackKind::Ship,
            RepackFormat::NativeV2 | RepackFormat::Spring
        )
    );

    for entry in fs::read_dir(dst_dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            return Err(RepackError::ResumeRejected(format!(
                "refusing to resume: unexpected symlink '{}' in destination {}",
                path.display(),
                dst_dir.display()
            )));
        }
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            return Err(RepackError::ResumeRejected(format!(
                "refusing to resume: non-UTF-8 entry '{}' in destination {}",
                path.display(),
                dst_dir.display()
            )));
        };
        if ft.is_dir() {
            if allows_retained_subdir && name == DEFAULT_SPRING_RETAINED_DIR {
                validate_retained_subdir_hygiene(&path, kind, dst_format)?;
                continue;
            }
            return Err(RepackError::ResumeRejected(format!(
                "refusing to resume: unexpected subdirectory '{}' in destination {}",
                name,
                dst_dir.display()
            )));
        }
        if !ft.is_file() {
            return Err(RepackError::ResumeRejected(format!(
                "refusing to resume: non-regular file '{}' in destination {}",
                name,
                dst_dir.display()
            )));
        }
        if !is_recognized_dst_root_file(&name, kind, dst_format) {
            return Err(RepackError::ResumeRejected(format!(
                "refusing to resume: unexpected foreign file '{}' in destination {}",
                name,
                dst_dir.display()
            )));
        }
    }
    Ok(())
}

fn validate_retained_subdir_hygiene(
    retained_dir: &Path,
    kind: RepackKind,
    dst_format: RepackFormat,
) -> Result<()> {
    for entry in fs::read_dir(retained_dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            return Err(RepackError::ResumeRejected(format!(
                "refusing to resume: unexpected symlink '{}' in {}",
                path.display(),
                retained_dir.display()
            )));
        }
        if !ft.is_file() {
            return Err(RepackError::ResumeRejected(format!(
                "refusing to resume: unexpected non-file entry '{}' in {}",
                path.display(),
                retained_dir.display()
            )));
        }
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            return Err(RepackError::ResumeRejected(format!(
                "refusing to resume: non-UTF-8 entry '{}' in {}",
                path.display(),
                retained_dir.display()
            )));
        };
        if !is_recognized_retained_file(&name, kind, dst_format) {
            return Err(RepackError::ResumeRejected(format!(
                "refusing to resume: unexpected foreign file '{}' in {}",
                name,
                retained_dir.display()
            )));
        }
    }
    Ok(())
}

fn is_ascii_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn is_pid_seq_suffix(s: &str) -> bool {
    s.split_once('.')
        .is_some_and(|(a, b)| is_ascii_digits(a) && is_ascii_digits(b))
}

fn is_marker_tmp_filename(name: &str) -> bool {
    name.strip_prefix(MARKER_TMP_PREFIX)
        .is_some_and(is_pid_seq_suffix)
}

fn is_retired_tmp_filename(name: &str) -> bool {
    name.strip_prefix(".tmp.retired.")
        .is_some_and(is_pid_seq_suffix)
}

fn is_identity_tmp_filename(name: &str, kind: RepackKind) -> bool {
    let prefix = match kind {
        RepackKind::Blocks => ".tmp.block_identity.",
        RepackKind::Ship => ".tmp.ship_identity.",
    };
    name.strip_prefix(prefix)
        .and_then(|rest| rest.strip_suffix(".tmp"))
        .is_some_and(is_pid_seq_suffix)
}

fn is_zstd_tmp_filename(name: &str, prefix: &str, data_ext: &str) -> bool {
    if let Some(rest) = name
        .strip_prefix(&format!("{prefix}_tip.wal."))
        .and_then(|s| s.strip_suffix(".tmp"))
    {
        return is_ascii_digits(rest);
    }
    if let Some(rest) = name
        .strip_prefix(&format!("{prefix}_active.zidx."))
        .and_then(|s| s.strip_suffix(".tmp"))
    {
        return is_ascii_digits(rest);
    }
    if let Some(body) = name.strip_prefix(".tmp.") {
        // Cross-fs copy/rename staging names inside retained/dst dirs.
        if let Some((stem, tail)) = body.rsplit_once('.')
            && is_ascii_digits(tail)
            && let Some((base, pid)) = stem.rsplit_once('.')
            && is_ascii_digits(pid)
        {
            return base == format!("{prefix}_active.{data_ext}")
                || base == format!("{prefix}_active.zidx")
                || parse_rotated_segment_name(base, prefix, data_ext).is_some()
                || parse_rotated_segment_name(base, prefix, "zidx").is_some();
        }
    }
    if let Some((base, seq_tmp)) = name.rsplit_once(".zidx.")
        && let Some(seq) = seq_tmp.strip_suffix(".tmp")
        && is_ascii_digits(seq)
    {
        return parse_rotated_segment_name(&format!("{base}.zidx"), prefix, "zidx").is_some();
    }
    false
}

fn is_spring_tmp_filename(name: &str, prefixes: &[&str]) -> bool {
    if is_retired_tmp_filename(name) {
        return true;
    }
    if let Some(body) = name.strip_prefix(".tmp.")
        && let Some((stem, tail)) = body.rsplit_once('.')
        && is_ascii_digits(tail)
        && let Some((base, pid)) = stem.rsplit_once('.')
        && is_ascii_digits(pid)
    {
        return prefixes.iter().any(|p| {
            base == format!("{p}.log")
                || base == format!("{p}.index")
                || parse_rotated_segment_name(base, p, "log").is_some()
                || parse_rotated_segment_name(base, p, "index").is_some()
        });
    }
    for p in prefixes {
        if let Some(rest) = name
            .strip_prefix(&format!("{p}.index.rebuild."))
            .and_then(|s| s.strip_suffix(".tmp"))
            && is_pid_seq_suffix(rest)
        {
            return true;
        }
        if let Some(rest) = name
            .strip_prefix(&format!("{p}.index.tmp."))
            .and_then(|s| s.strip_suffix(".tmp").or(Some(s)))
            && (is_ascii_digits(rest) || is_pid_seq_suffix(rest))
        {
            return true;
        }
    }
    false
}

fn is_recognized_dst_root_file(name: &str, kind: RepackKind, dst_format: RepackFormat) -> bool {
    if name == REPACK_INCOMPLETE_MARKER
        || name == ANTELOPE_LOCK_FILE_NAME
        || name == identity_sidecar_filename(kind)
        || is_marker_tmp_filename(name)
        || is_retired_tmp_filename(name)
        || is_identity_tmp_filename(name, kind)
    {
        return true;
    }
    match (kind, dst_format) {
        (RepackKind::Blocks, RepackFormat::NativeV1) => {
            name == "blocks.log"
                || name == "blocks.index"
                || is_spring_tmp_filename(name, &["blocks"])
        }
        (RepackKind::Blocks, RepackFormat::NativeV2) => {
            name == "blocks_active.zblk"
                || name == "blocks_active.zidx"
                || name == "blocks_tip.wal"
                || name == "blocks_tip.wal.previous"
                || parse_rotated_segment_name(name, "blocks", "zblk").is_some()
                || parse_rotated_segment_name(name, "blocks", "zidx").is_some()
                || is_zstd_tmp_filename(name, "blocks", "zblk")
        }
        (RepackKind::Blocks, RepackFormat::Spring) => {
            name == "blocks.log"
                || name == "blocks.index"
                || parse_rotated_segment_name(name, "blocks", "log").is_some()
                || parse_rotated_segment_name(name, "blocks", "index").is_some()
                || is_spring_tmp_filename(name, &["blocks"])
        }
        (RepackKind::Ship, RepackFormat::NativeV1) => {
            name == SHIP_LOG_FILENAME
                || name == SHIP_INDEX_FILENAME
                || name.starts_with("ship_history.index.tmp.")
        }
        (RepackKind::Ship, RepackFormat::NativeV2) => {
            name == "ship_active.zseg"
                || name == "ship_active.zidx"
                || name == "ship_tip.wal"
                || name == "ship_tip.wal.previous"
                || is_zstd_tmp_filename(name, "ship", "zseg")
        }
        (RepackKind::Ship, RepackFormat::Spring) => {
            SPRING_SHIP_PREFIXES
                .iter()
                .any(|p| name == format!("{p}.log") || name == format!("{p}.index"))
                || is_spring_tmp_filename(name, &SPRING_SHIP_PREFIXES)
        }
        (_, RepackFormat::Auto) => false,
    }
}

fn is_recognized_retained_file(name: &str, kind: RepackKind, dst_format: RepackFormat) -> bool {
    match (kind, dst_format) {
        (RepackKind::Ship, RepackFormat::NativeV2) => {
            parse_rotated_segment_name(name, "ship", "zseg").is_some()
                || parse_rotated_segment_name(name, "ship", "zidx").is_some()
                || is_zstd_tmp_filename(name, "ship", "zseg")
                || is_retired_tmp_filename(name)
        }
        (RepackKind::Ship, RepackFormat::Spring) => {
            SPRING_SHIP_PREFIXES.iter().any(|p| {
                parse_rotated_segment_name(name, p, "log").is_some()
                    || parse_rotated_segment_name(name, p, "index").is_some()
            }) || is_spring_tmp_filename(name, &SPRING_SHIP_PREFIXES)
        }
        _ => false,
    }
}

pub(crate) fn identity_sidecar_filename(kind: RepackKind) -> &'static str {
    match kind {
        RepackKind::Blocks => BLOCK_IDENTITY_FILENAME,
        RepackKind::Ship => SHIP_IDENTITY_FILENAME,
    }
}

fn native_v2_retained_dir(dst_dir: &Path, kind: RepackKind) -> PathBuf {
    match kind {
        RepackKind::Blocks => dst_dir.to_path_buf(),
        RepackKind::Ship => dst_dir.join(DEFAULT_SPRING_RETAINED_DIR),
    }
}

fn path_is_regular_file_no_follow(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(RepackError::ResumeRejected(format!(
                    "refusing to touch symlink '{}'",
                    path.display()
                )));
            }
            Ok(meta.file_type().is_file())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(RepackError::Io(err)),
    }
}

/// Safely removes one recognized regular non-symlink file after logging its path.
fn remove_recognized_file(path: &Path) -> Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(RepackError::Io(err)),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(RepackError::ResumeRejected(format!(
            "refusing to remove non-regular file or symlink '{}'",
            path.display()
        )));
    }
    tracing::info!(
        path = %path.display(),
        "removing uncommitted repack file during --resume"
    );
    fs::remove_file(path)?;
    Ok(())
}

fn cleanup_stale_marker_tmp_files(dst_dir: &Path) -> Result<()> {
    for entry in fs::read_dir(dst_dir)? {
        let entry = entry?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if is_marker_tmp_filename(&name) {
            remove_recognized_file(&entry.path())?;
        }
    }
    Ok(())
}

/// Removes ONLY recognized repack data/index/wal/temp files directly inside `dst_dir` (and
/// directly inside non-symlink `dst_dir/retained` for segmented SHiP formats) when resuming from
/// `durable_last_block == 0`. Never touches `.antelope.repack.incomplete`, `.antelope.lock`, or
/// `archive_dir`.
fn wipe_recognized_files_at_zero_watermark(
    dst_dir: &Path,
    kind: RepackKind,
    dst_format: RepackFormat,
) -> Result<()> {
    for entry in fs::read_dir(dst_dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            return Err(RepackError::ResumeRejected(format!(
                "refusing to resume: unexpected symlink '{}'",
                path.display()
            )));
        }
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if meta.file_type().is_dir() {
            if name == DEFAULT_SPRING_RETAINED_DIR
                && matches!(
                    (kind, dst_format),
                    (
                        RepackKind::Ship,
                        RepackFormat::NativeV2 | RepackFormat::Spring
                    )
                )
            {
                for ret_entry in fs::read_dir(&path)? {
                    let ret_entry = ret_entry?;
                    let ret_path = ret_entry.path();
                    let Some(ret_name) = ret_entry.file_name().to_str().map(str::to_owned) else {
                        continue;
                    };
                    if is_recognized_retained_file(&ret_name, kind, dst_format) {
                        remove_recognized_file(&ret_path)?;
                    }
                }
            }
            continue;
        }
        if name == REPACK_INCOMPLETE_MARKER || name == ANTELOPE_LOCK_FILE_NAME {
            continue;
        }
        if is_recognized_dst_root_file(&name, kind, dst_format) {
            remove_recognized_file(&path)?;
        }
    }
    Ok(())
}

fn verify_file_exact_size(path: &Path, expected_bytes: u64) -> Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Err(RepackError::ResumeRejected(format!(
                "missing durable repack file '{}' (expected {} bytes)",
                path.display(),
                expected_bytes
            )));
        }
        Err(err) => return Err(RepackError::Io(err)),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(RepackError::ResumeRejected(format!(
            "durable repack path '{}' is not a regular file",
            path.display()
        )));
    }
    let actual = meta.len();
    if actual != expected_bytes {
        return Err(RepackError::ResumeRejected(format!(
            "durable repack file '{}' has size {actual} bytes, expected exact watermark {expected_bytes} bytes",
            path.display()
        )));
    }
    Ok(())
}

fn truncate_file_to_exact_watermark(
    path: &Path,
    expected_bytes: u64,
    must_exist: bool,
) -> Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound && !must_exist && expected_bytes == 0 => {
            return Ok(());
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Err(RepackError::ResumeRejected(format!(
                "missing durable repack file '{}' (expected at least {expected_bytes} bytes)",
                path.display()
            )));
        }
        Err(err) => return Err(RepackError::Io(err)),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(RepackError::ResumeRejected(format!(
            "durable repack path '{}' is not a regular file",
            path.display()
        )));
    }
    let actual = meta.len();
    if actual < expected_bytes {
        return Err(RepackError::ResumeRejected(format!(
            "durable repack file '{}' is shorter than watermark ({actual} < {expected_bytes} bytes)",
            path.display()
        )));
    }
    if actual > expected_bytes {
        tracing::info!(
            path = %path.display(),
            actual_bytes = actual,
            watermark_bytes = expected_bytes,
            "truncating uncommitted repack tail to durable watermark"
        );
        let file = OpenOptions::new().read(true).write(true).open(path)?;
        file.set_len(expected_bytes)?;
        file.sync_all()?;
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EmptyActivePolicy {
    /// Remove any uncommitted active files when `active_first_block == 0`.
    Remove,
    /// Keep existing empty post-seal active files iff they match these exact byte sizes
    /// (`32 / 0` for `NativeV2`, `0 / 0` for `SpringBlocks` and `SpringShip`).
    KeepExactSizes { data_bytes: u64, idx_bytes: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ArchiveFileState {
    ExactMatch,
    Missing,
    WrongSize(u64),
    NotRegularOrSymlink,
}

fn check_archive_file(path: &Path, expected_bytes: u64) -> Result<ArchiveFileState> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(ArchiveFileState::Missing),
        Err(err) => return Err(RepackError::Io(err)),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Ok(ArchiveFileState::NotRegularOrSymlink);
    }
    let actual = meta.len();
    if actual == expected_bytes {
        Ok(ArchiveFileState::ExactMatch)
    } else {
        Ok(ArchiveFileState::WrongSize(actual))
    }
}

fn ensure_archive_dir_if_present(arch: &Path) -> Result<bool> {
    match fs::symlink_metadata(arch) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(RepackError::ResumeRejected(format!(
                    "archive directory '{}' is not a real directory",
                    arch.display()
                )));
            }
            Ok(true)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(RepackError::Io(err)),
    }
}

fn missing_retained_segment_error(
    expected_path: &Path,
    filename: &str,
    expected_bytes: u64,
    archive_dir: Option<&Path>,
    reason_suffix: &str,
) -> RepackError {
    let archive_note = match archive_dir {
        Some(arch) => {
            let candidate = arch.join(filename);
            match check_archive_file(&candidate, expected_bytes) {
                Ok(ArchiveFileState::ExactMatch) => format!(
                    "; a matching file '{}' ({expected_bytes} bytes) exists in archive_dir{reason_suffix}",
                    candidate.display()
                ),
                Ok(ArchiveFileState::WrongSize(actual)) => format!(
                    "; file '{}' in archive_dir has size {actual} bytes, expected exact watermark {expected_bytes} bytes",
                    candidate.display()
                ),
                Ok(ArchiveFileState::NotRegularOrSymlink) => format!(
                    "; '{}' in archive_dir is not a regular file",
                    candidate.display()
                ),
                Ok(ArchiveFileState::Missing) | Err(_) => format!(
                    "; no matching file was found in archive_dir '{}'",
                    arch.display()
                ),
            }
        }
        None => reason_suffix.to_string(),
    };
    RepackError::ResumeRejected(format!(
        "missing durable retained segment '{}' recorded in repack marker{archive_note}",
        expected_path.display()
    ))
}

fn validate_file_at_least(path: &Path, expected_bytes: u64) -> Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Err(RepackError::ResumeRejected(format!(
                "missing durable repack file '{}' (expected at least {expected_bytes} bytes)",
                path.display()
            )));
        }
        Err(err) => return Err(RepackError::Io(err)),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(RepackError::ResumeRejected(format!(
            "durable repack path '{}' is not a regular file",
            path.display()
        )));
    }
    let actual = meta.len();
    if actual < expected_bytes {
        return Err(RepackError::ResumeRejected(format!(
            "durable repack file '{}' is shorter than watermark ({actual} < {expected_bytes} bytes)",
            path.display()
        )));
    }
    Ok(())
}

fn copy_exact_prefix_to_file(src: &Path, dst: &Path, exact_bytes: u64) -> Result<()> {
    if path_is_regular_file_no_follow(dst)? {
        remove_recognized_file(dst)?;
    }
    let src_file = fs::File::open(src)?;
    let mut limited = src_file.take(exact_bytes);
    let mut dst_file = OpenOptions::new().write(true).create_new(true).open(dst)?;
    let copied = io::copy(&mut limited, &mut dst_file)?;
    if copied != exact_bytes {
        return Err(RepackError::ResumeRejected(format!(
            "archived continuation '{}' yielded {copied} bytes, expected {exact_bytes} bytes",
            src.display()
        )));
    }
    dst_file.sync_all()?;
    Ok(())
}

struct SegmentedReconcileSpec<'a> {
    retained_dir: &'a Path,
    prefix: &'a str,
    data_ext: &'a str,
    idx_ext: &'a str,
    active_data_path: PathBuf,
    active_idx_path: PathBuf,
    durable_last_block: u32,
    active_first_block: u32,
    active_data_bytes: u64,
    active_idx_bytes: u64,
    retained_segments: &'a [SealedSegmentWatermark],
    max_retained_files: Option<u32>,
    archive_dir: Option<&'a Path>,
    phase1_complete: bool,
    empty_active_policy: EmptyActivePolicy,
}

enum LeadingEvictionAction {
    /// Complete an interrupted `move(data)` -> crash -> `move(idx)` eviction to `archive_dir`.
    MoveIdxToArchive { src_idx: PathBuf, dst_idx: PathBuf },
    /// Remove an orphaned `.index`/`.zidx` from `dst_dir` whose `.log`/`.zblk` was already moved
    /// (with an exact-sized index copy already in `archive_dir`) or unlinked.
    RemoveOrphanIdx { src_idx: PathBuf },
}

enum ActiveContinuation {
    None,
    /// Uncommitted rotation sitting in `dst_dir`/`retained_dir` (move back to active & truncate).
    RotatedInDst {
        data_path: PathBuf,
        idx_path: Option<PathBuf>,
    },
    /// Uncommitted rotation that was immediately archived (e.g., `max_retained_files = 0`): copy
    /// the exact durable prefix back to active without mutating `archive_dir`.
    ArchivedPrefix {
        data_path: PathBuf,
        idx_path: PathBuf,
    },
}

struct SegmentedReconcilePlan {
    present_retained: Vec<SealedSegmentWatermark>,
    dropped_unlinked_leading: usize,
    eviction_actions: Vec<LeadingEvictionAction>,
    delete_extra_files: Vec<PathBuf>,
    active_continuation: ActiveContinuation,
    active_data_path: PathBuf,
    active_idx_path: PathBuf,
    active_first_block: u32,
    active_data_bytes: u64,
    active_idx_bytes: u64,
    empty_active_policy: EmptyActivePolicy,
}

fn find_archived_active_continuation(
    archive_dir: &Path,
    spec: &SegmentedReconcileSpec<'_>,
) -> Result<Option<(PathBuf, PathBuf)>> {
    let prefix = spec.prefix;
    let data_ext = spec.data_ext;
    let idx_ext = spec.idx_ext;
    let active_first_block = spec.active_first_block;
    let durable_last_block = spec.durable_last_block;
    let active_data_bytes = spec.active_data_bytes;
    let active_idx_bytes = spec.active_idx_bytes;
    if !ensure_archive_dir_if_present(archive_dir)? {
        return Ok(None);
    }
    let mut matches: Vec<(u32, PathBuf)> = Vec::new();
    for entry in fs::read_dir(archive_dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            continue;
        }
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        if let Some((first_bn, last_bn)) = parse_rotated_segment_name(name, prefix, data_ext)
            && first_bn == active_first_block
            && last_bn >= durable_last_block
        {
            matches.push((last_bn, path));
        }
    }
    if matches.is_empty() {
        return Ok(None);
    }
    if matches.len() > 1 {
        return Err(RepackError::ResumeRejected(format!(
            "multiple archived continuations found in '{}' for {prefix}-{active_first_block}-*",
            archive_dir.display()
        )));
    }
    let (last_bn, data_path) = matches.pop().expect("len == 1");
    let data_len = fs::symlink_metadata(&data_path)?.len();
    if data_len < active_data_bytes {
        return Err(RepackError::ResumeRejected(format!(
            "archived continuation '{}' shorter than durable watermark ({data_len} < {active_data_bytes} bytes)",
            data_path.display()
        )));
    }
    let idx_path = archive_dir.join(format!("{prefix}-{active_first_block}-{last_bn}.{idx_ext}"));
    let idx_meta = match fs::symlink_metadata(&idx_path) {
        Ok(m) if m.file_type().is_file() && !m.file_type().is_symlink() => m,
        _ => {
            return Err(RepackError::ResumeRejected(format!(
                "archived continuation '{}' is missing matching index file '{}'",
                data_path.display(),
                idx_path.display()
            )));
        }
    };
    if idx_meta.len() < active_idx_bytes {
        return Err(RepackError::ResumeRejected(format!(
            "archived continuation index '{}' shorter than durable watermark ({} < {active_idx_bytes} bytes)",
            idx_path.display(),
            idx_meta.len()
        )));
    }
    Ok(Some((data_path, idx_path)))
}

/// Strictly read-only planning pass for segmented backends (`NativeV2`, `SpringBlocks`,
/// `SpringShip`). Validates every retained segment (including leading segments already evicted
/// between rotation and checkpoint), every extra rotated file, and active-file watermarks BEFORE
/// mutating a single byte on disk.
fn plan_segmented_reconcile(spec: SegmentedReconcileSpec<'_>) -> Result<SegmentedReconcilePlan> {
    let SegmentedReconcileSpec {
        retained_dir,
        prefix,
        data_ext,
        idx_ext,
        ref active_data_path,
        ref active_idx_path,
        durable_last_block,
        active_first_block,
        active_data_bytes,
        active_idx_bytes,
        retained_segments,
        max_retained_files,
        archive_dir,
        phase1_complete,
        empty_active_policy,
    } = spec;

    // 1. Discover every direct rotated data/index file for `prefix` in `retained_dir` (no
    //    recursion, no symlink following).
    let mut disk_data: BTreeMap<(u32, u32), PathBuf> = BTreeMap::new();
    let mut disk_idx: BTreeMap<(u32, u32), PathBuf> = BTreeMap::new();
    if retained_dir.exists() {
        let dir_meta = fs::symlink_metadata(retained_dir)?;
        if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
            return Err(RepackError::ResumeRejected(format!(
                "retained directory '{}' is not a real directory",
                retained_dir.display()
            )));
        }
        for entry in fs::read_dir(retained_dir)? {
            let entry = entry?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)?;
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if let Some(range) = parse_rotated_segment_name(&name, prefix, data_ext) {
                disk_data.insert(range, path);
            } else if let Some(range) = parse_rotated_segment_name(&name, prefix, idx_ext) {
                disk_idx.insert(range, path);
            }
        }
    }

    // 2. Classify every extra rotated segment on disk not in `retained_segments` FIRST so we know
    //    how many post-checkpoint rotations occurred on disk (needed to bound unlink evictions).
    let expected_ranges: std::collections::BTreeSet<(u32, u32)> = retained_segments
        .iter()
        .map(|s| (s.first_block, s.last_block))
        .collect();
    type RotatedContinuation = ((u32, u32), Option<PathBuf>, Option<PathBuf>);
    let mut post_cp_active_in_dst: Option<RotatedContinuation> = None;
    let mut delete_extra_files: Vec<PathBuf> = Vec::new();
    let mut post_cp_rotations = 0usize;

    let mut extra_keys: Vec<(u32, u32)> = disk_data
        .keys()
        .chain(disk_idx.keys())
        .copied()
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .filter(|k| !expected_ranges.contains(k))
        .collect();
    extra_keys.sort();

    for key in extra_keys {
        let (first_bn, last_bn) = key;
        if first_bn > durable_last_block {
            // Uncommitted segment rotated strictly past our durable watermark: safe to delete.
            if let Some(p) = disk_data.get(&key) {
                if fs::symlink_metadata(p)?.len() > 0 {
                    post_cp_rotations += 1;
                }
                delete_extra_files.push(p.clone());
            }
            if let Some(p) = disk_idx.get(&key) {
                delete_extra_files.push(p.clone());
            }
        } else if active_first_block > 0
            && first_bn == active_first_block
            && last_bn >= durable_last_block
            && post_cp_active_in_dst.is_none()
        {
            // Our open active segment either continued past the checkpoint and rotated before the
            // crash (`last_bn > durable_last_block`), or was sealed at `durable_last_block ==
            // range_last` by `dst.finish()` right before crashing prior to `phase1_complete = true`.
            if let Some(p) = disk_data.get(&key)
                && fs::symlink_metadata(p)?.len() > 0
            {
                post_cp_rotations += 1;
            }
            post_cp_active_in_dst = Some((
                key,
                disk_data.get(&key).cloned(),
                disk_idx.get(&key).cloned(),
            ));
        } else {
            return Err(RepackError::ResumeRejected(format!(
                "unexpected rotated segment {prefix}-{first_bn}-{last_bn} at or before durable_last_block {durable_last_block}"
            )));
        }
    }

    // 3. Verify every durable retained segment oldest-to-newest.
    //    When retention is active during Phase 1 (`!phase1_complete && max_retained_files.is_some()`),
    //    a crash can land AFTER a rotation evicted a leading prefix of `retained_segments` and
    //    BEFORE `write_progress_checkpoint` updated the marker:
    //    - With `archive_dir = Some(arch)`: accept a contiguous leading prefix whose files exist
    //      in `archive_dir` with exact watermark sizes (or whose data file already moved with exact
    //      size while its exact-sized index file is still in `dst_dir`). If both `dst_dir` and
    //      `archive_dir` hold copies (interrupted cross-FS copy-then-delete), keep `dst_dir` and
    //      treat the archive copy as uncommitted.
    //    - With `archive_dir = None` (unlink eviction): accept at most
    //      `(retained_segments.len() + post_cp_rotations).saturating_sub(max_retained)` contiguous
    //      leading segments missing on disk, and persist the pruned watermark before deleting
    //      `delete_extra_files`. Manual deletion with zero post-checkpoint rotations always fails
    //      closed.
    let allow_archive_evictions =
        !phase1_complete && max_retained_files.is_some() && archive_dir.is_some();
    let max_unlinked_evictions: usize = if !phase1_complete && archive_dir.is_none() {
        match max_retained_files {
            Some(max) => retained_segments
                .len()
                .saturating_add(post_cp_rotations)
                .saturating_sub(max as usize),
            None => 0,
        }
    } else {
        0
    };

    let mut still_in_eviction_prefix = allow_archive_evictions || max_unlinked_evictions > 0;
    let mut unlinked_used = 0usize;
    let mut present_retained: Vec<SealedSegmentWatermark> =
        Vec::with_capacity(retained_segments.len());
    let mut eviction_actions: Vec<LeadingEvictionAction> = Vec::new();

    for seg in retained_segments {
        let key = (seg.first_block, seg.last_block);
        let data_name = format!("{prefix}-{}-{}.{data_ext}", seg.first_block, seg.last_block);
        let idx_name = format!("{prefix}-{}-{}.{idx_ext}", seg.first_block, seg.last_block);
        let data_path = retained_dir.join(&data_name);
        let idx_path = retained_dir.join(&idx_name);

        let has_dst_data = disk_data.contains_key(&key);
        let has_dst_idx = disk_idx.contains_key(&key);

        if has_dst_data && has_dst_idx {
            verify_file_exact_size(&data_path, seg.data_bytes)?;
            verify_file_exact_size(&idx_path, seg.index_bytes)?;
            still_in_eviction_prefix = false;
            present_retained.push(seg.clone());
            continue;
        }

        if has_dst_data && !has_dst_idx {
            // Every backend moves/unlinks data BEFORE index; missing index with data present is
            // never a legitimate eviction state and must always fail closed.
            return Err(missing_retained_segment_error(
                &idx_path,
                &idx_name,
                seg.index_bytes,
                archive_dir,
                " (data file is still present in destination, so index deletion is unexpected)",
            ));
        }

        // `!has_dst_data` from here on.
        if still_in_eviction_prefix && allow_archive_evictions {
            let arch = archive_dir.expect("checked Some");
            let _ = ensure_archive_dir_if_present(arch)?;
            let arch_data = arch.join(&data_name);
            let arch_idx = arch.join(&idx_name);
            match check_archive_file(&arch_data, seg.data_bytes)? {
                ArchiveFileState::ExactMatch => {}
                ArchiveFileState::Missing
                | ArchiveFileState::WrongSize(_)
                | ArchiveFileState::NotRegularOrSymlink => {
                    return Err(missing_retained_segment_error(
                        &data_path,
                        &data_name,
                        seg.data_bytes,
                        archive_dir,
                        "",
                    ));
                }
            }
            if !has_dst_idx {
                match check_archive_file(&arch_idx, seg.index_bytes)? {
                    ArchiveFileState::ExactMatch => {
                        tracing::info!(
                            segment = %format!("{prefix}-{}-{}", seg.first_block, seg.last_block),
                            archive_dir = %arch.display(),
                            "accepting leading retained segment already archived before checkpoint"
                        );
                        continue;
                    }
                    ArchiveFileState::Missing
                    | ArchiveFileState::WrongSize(_)
                    | ArchiveFileState::NotRegularOrSymlink => {
                        return Err(missing_retained_segment_error(
                            &idx_path,
                            &idx_name,
                            seg.index_bytes,
                            archive_dir,
                            "",
                        ));
                    }
                }
            } else {
                // Crash landed right between moving data and moving index into `archive_dir`.
                verify_file_exact_size(&idx_path, seg.index_bytes)?;
                match check_archive_file(&arch_idx, seg.index_bytes)? {
                    ArchiveFileState::ExactMatch => {
                        tracing::info!(
                            segment = %format!("{prefix}-{}-{}", seg.first_block, seg.last_block),
                            archive_dir = %arch.display(),
                            "removing duplicate index in dst_dir whose archive_dir copy already completed"
                        );
                        eviction_actions
                            .push(LeadingEvictionAction::RemoveOrphanIdx { src_idx: idx_path });
                        continue;
                    }
                    ArchiveFileState::Missing => {
                        tracing::info!(
                            segment = %format!("{prefix}-{}-{}", seg.first_block, seg.last_block),
                            archive_dir = %arch.display(),
                            "completing interrupted index archive move after data eviction"
                        );
                        eviction_actions.push(LeadingEvictionAction::MoveIdxToArchive {
                            src_idx: idx_path,
                            dst_idx: arch_idx,
                        });
                        continue;
                    }
                    ArchiveFileState::WrongSize(_) | ArchiveFileState::NotRegularOrSymlink => {
                        return Err(missing_retained_segment_error(
                            &idx_path,
                            &idx_name,
                            seg.index_bytes,
                            archive_dir,
                            "",
                        ));
                    }
                }
            }
        }

        if still_in_eviction_prefix
            && archive_dir.is_none()
            && unlinked_used < max_unlinked_evictions
        {
            if has_dst_idx {
                verify_file_exact_size(&idx_path, seg.index_bytes)?;
                eviction_actions.push(LeadingEvictionAction::RemoveOrphanIdx { src_idx: idx_path });
            }
            tracing::info!(
                segment = %format!("{prefix}-{}-{}", seg.first_block, seg.last_block),
                "accepting leading retained segment already unlinked by retention before checkpoint"
            );
            unlinked_used += 1;
            continue;
        }

        let suffix = if !still_in_eviction_prefix && archive_dir.is_some() {
            " (non-prefix segment missing while an older retained segment is still in dst_dir)"
        } else if phase1_complete && archive_dir.is_some() {
            " (retention eviction cannot occur after phase1_complete = true)"
        } else if max_retained_files.is_none() && archive_dir.is_some() {
            " (max_retained_files is not set, so eviction could not have moved this segment)"
        } else {
            ""
        };
        return Err(missing_retained_segment_error(
            &data_path,
            &data_name,
            seg.data_bytes,
            archive_dir,
            suffix,
        ));
    }

    // 4. Validate active segment files strictly BEFORE mutating anything.
    let active_continuation = if active_first_block == 0 {
        if let EmptyActivePolicy::KeepExactSizes {
            data_bytes,
            idx_bytes,
        } = empty_active_policy
        {
            if path_is_regular_file_no_follow(active_data_path)? {
                verify_file_exact_size(active_data_path, data_bytes)?;
            }
            if path_is_regular_file_no_follow(active_idx_path)? {
                verify_file_exact_size(active_idx_path, idx_bytes)?;
            }
        }
        ActiveContinuation::None
    } else if let Some(((first_bn, last_bn), rot_data, rot_idx)) = post_cp_active_in_dst {
        let rot_data_path = rot_data.ok_or_else(|| {
            RepackError::ResumeRejected(format!(
                "rotated continuation {prefix}-{first_bn}-{last_bn}.{data_ext} missing data file"
            ))
        })?;
        let rot_data_len = fs::symlink_metadata(&rot_data_path)?.len();
        if rot_data_len < active_data_bytes {
            return Err(RepackError::ResumeRejected(format!(
                "rotated continuation '{}' shorter than durable watermark ({rot_data_len} < {active_data_bytes} bytes)",
                rot_data_path.display()
            )));
        }
        if let Some(ref rot_idx_path) = rot_idx {
            let rot_idx_len = fs::symlink_metadata(rot_idx_path)?.len();
            if rot_idx_len < active_idx_bytes {
                return Err(RepackError::ResumeRejected(format!(
                    "rotated continuation index '{}' shorter than durable watermark ({rot_idx_len} < {active_idx_bytes} bytes)",
                    rot_idx_path.display()
                )));
            }
        } else {
            // Crash mid-rotation after moving data and before moving index: active_idx_path must
            // still exist and cover our durable index watermark.
            let active_idx_len = match fs::symlink_metadata(active_idx_path) {
                Ok(m) if m.file_type().is_file() && !m.file_type().is_symlink() => m.len(),
                _ => {
                    return Err(RepackError::ResumeRejected(format!(
                        "rotated continuation {prefix}-{first_bn}-{last_bn} missing both rotated and active index files"
                    )));
                }
            };
            if active_idx_len < active_idx_bytes {
                return Err(RepackError::ResumeRejected(format!(
                    "active index '{}' shorter than durable watermark ({active_idx_len} < {active_idx_bytes} bytes)",
                    active_idx_path.display()
                )));
            }
        }
        ActiveContinuation::RotatedInDst {
            data_path: rot_data_path,
            idx_path: rot_idx,
        }
    } else if allow_archive_evictions
        && let Some((arch_data, arch_idx)) =
            find_archived_active_continuation(archive_dir.expect("checked Some"), &spec)?
    {
        tracing::info!(
            active_first_block,
            archived_data = %arch_data.display(),
            "restoring durable active prefix from immediately-archived continuation"
        );
        ActiveContinuation::ArchivedPrefix {
            data_path: arch_data,
            idx_path: arch_idx,
        }
    } else {
        validate_file_at_least(active_data_path, active_data_bytes)?;
        validate_file_at_least(active_idx_path, active_idx_bytes)?;
        ActiveContinuation::None
    };

    Ok(SegmentedReconcilePlan {
        present_retained,
        dropped_unlinked_leading: unlinked_used,
        eviction_actions,
        delete_extra_files,
        active_continuation,
        active_data_path: spec.active_data_path,
        active_idx_path: spec.active_idx_path,
        active_first_block,
        active_data_bytes,
        active_idx_bytes,
        empty_active_policy,
    })
}

fn apply_segmented_reconcile(plan: SegmentedReconcilePlan) -> Result<()> {
    for action in plan.eviction_actions {
        match action {
            LeadingEvictionAction::MoveIdxToArchive { src_idx, dst_idx } => {
                move_file_atomic_or_cross_fs(&src_idx, &dst_idx)
                    .map_err(|err| RepackError::Io(io::Error::other(err.to_string())))?;
            }
            LeadingEvictionAction::RemoveOrphanIdx { src_idx } => {
                if path_is_regular_file_no_follow(&src_idx)? {
                    remove_recognized_file(&src_idx)?;
                }
            }
        }
    }

    for extra in plan.delete_extra_files {
        if path_is_regular_file_no_follow(&extra)? {
            remove_recognized_file(&extra)?;
        }
    }

    if plan.active_first_block == 0 {
        match plan.empty_active_policy {
            EmptyActivePolicy::KeepExactSizes { .. } => {
                // Already verified exact empty header sizes in the planning pass; keep intact.
                return Ok(());
            }
            EmptyActivePolicy::Remove => {
                if path_is_regular_file_no_follow(&plan.active_data_path)? {
                    remove_recognized_file(&plan.active_data_path)?;
                }
                if path_is_regular_file_no_follow(&plan.active_idx_path)? {
                    remove_recognized_file(&plan.active_idx_path)?;
                }
                return Ok(());
            }
        }
    }

    match plan.active_continuation {
        ActiveContinuation::RotatedInDst {
            data_path: rot_data_path,
            idx_path: rot_idx,
        } => {
            if path_is_regular_file_no_follow(&plan.active_data_path)? {
                remove_recognized_file(&plan.active_data_path)?;
            }
            fs::rename(&rot_data_path, &plan.active_data_path)?;
            if let Some(rot_idx_path) = rot_idx {
                if path_is_regular_file_no_follow(&plan.active_idx_path)? {
                    remove_recognized_file(&plan.active_idx_path)?;
                }
                fs::rename(&rot_idx_path, &plan.active_idx_path)?;
            }
            truncate_file_to_exact_watermark(&plan.active_data_path, plan.active_data_bytes, true)?;
            truncate_file_to_exact_watermark(&plan.active_idx_path, plan.active_idx_bytes, true)?;
        }
        ActiveContinuation::ArchivedPrefix {
            data_path: arch_data,
            idx_path: arch_idx,
        } => {
            copy_exact_prefix_to_file(&arch_data, &plan.active_data_path, plan.active_data_bytes)?;
            copy_exact_prefix_to_file(&arch_idx, &plan.active_idx_path, plan.active_idx_bytes)?;
        }
        ActiveContinuation::None => {
            truncate_file_to_exact_watermark(&plan.active_data_path, plan.active_data_bytes, true)?;
            truncate_file_to_exact_watermark(&plan.active_idx_path, plan.active_idx_bytes, true)?;
        }
    }
    Ok(())
}

pub(crate) fn sync_dst_dirs(
    dst_dir: &Path,
    kind: RepackKind,
    dst_format: RepackFormat,
) -> Result<()> {
    sync_dir(dst_dir).map_err(|err| RepackError::Io(io::Error::other(err.to_string())))?;
    if matches!(
        (kind, dst_format),
        (
            RepackKind::Ship,
            RepackFormat::NativeV2 | RepackFormat::Spring
        )
    ) {
        let retained_dir = dst_dir.join(DEFAULT_SPRING_RETAINED_DIR);
        if retained_dir.is_dir() {
            sync_dir(&retained_dir)
                .map_err(|err| RepackError::Io(io::Error::other(err.to_string())))?;
        }
    }
    Ok(())
}

pub(crate) fn parse_hex_checksum256(raw: &str, field_name: &str) -> Result<Checksum256> {
    let bytes = hex::decode(raw).map_err(|err| {
        RepackError::ResumeRejected(format!(
            "invalid hex for {field_name} in repack marker: {err}"
        ))
    })?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| {
        RepackError::ResumeRejected(format!(
            "{field_name} in repack marker must be 32 bytes (64 hex chars)"
        ))
    })?;
    Ok(Checksum256::from_bytes(arr))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::repack::REPACK_INCOMPLETE_MARKER;
    use tempfile::TempDir;

    fn sample_block_id(bn: u32, salt: u8) -> Checksum256 {
        let mut bytes = [salt; 32];
        bytes[0..4].copy_from_slice(&bn.to_be_bytes());
        Checksum256::from_bytes(bytes)
    }

    fn sample_blocks_promise() -> RepackPromise {
        RepackPromise {
            kind: RepackKind::Blocks,
            src_format: RepackFormat::NativeV1,
            dst_format: RepackFormat::NativeV2,
            range_first: 1,
            range_last: 200,
            range_first_block_id: sample_block_id(1, 0x11).to_string(),
            range_first_payload_sha256: "aa".repeat(32),
            range_last_block_id: sample_block_id(200, 0x22).to_string(),
            range_last_payload_sha256: "bb".repeat(32),
            src_chain_id: Some("cc".repeat(32)),
            src_identity_sha256: Some("dd".repeat(32)),
            spring_genesis_sha256: Some("ee".repeat(32)),
            dst_chain_id: Some("ff".repeat(32)),
            stride: 64,
            max_retained_files: Some(2),
            archive_dir: Some("/archive/example".into()),
            frame_blocks: Some(64),
            zstd_level: Some(3),
            zlib_level: Some(1),
            include_raw_block: Some(true),
        }
    }

    /// Creates a file symlink; panics on Unix if creation fails, returns `false` on Windows only
    /// when the current token lacks symlink privileges (`ERROR_PRIVILEGE_NOT_HELD`).
    fn create_file_symlink_for_test(original: &Path, link: &Path) -> bool {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(original, link).expect("unix file symlink");
            true
        }
        #[cfg(windows)]
        {
            match std::os::windows::fs::symlink_file(original, link) {
                Ok(()) => true,
                Err(err) if err.raw_os_error() == Some(1314) => false,
                Err(err) => panic!("unexpected windows file symlink error: {err}"),
            }
        }
    }

    fn create_dir_symlink_for_test(original: &Path, link: &Path) -> bool {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(original, link).expect("unix dir symlink");
            true
        }
        #[cfg(windows)]
        {
            match std::os::windows::fs::symlink_dir(original, link) {
                Ok(()) => true,
                Err(err) if err.raw_os_error() == Some(1314) => false,
                Err(err) => panic!("unexpected windows dir symlink error: {err}"),
            }
        }
    }

    #[test]
    fn marker_v2_roundtrip_checksum_tamper_and_format_refusals() {
        let dir = TempDir::new().unwrap();
        let promise = sample_blocks_promise();

        // Missing marker fails closed (empty dir vs non-empty completed dir guidance).
        let err = ensure_incomplete_marker_present(dir.path()).unwrap_err();
        assert!(
            matches!(err, RepackError::ResumeRejected(ref m)
                if m.contains("no incomplete repack marker")
                    && m.contains("destination directory is empty")
                    && !m.contains("already completed")),
            "{err}"
        );
        // A directory containing only `.antelope.lock` is still treated as empty.
        let lock_path = dir.path().join(ANTELOPE_LOCK_FILE_NAME);
        fs::write(&lock_path, b"").unwrap();
        let err = read_and_verify_marker_v2(dir.path()).unwrap_err();
        assert!(
            matches!(err, RepackError::ResumeRejected(ref m)
                if m.contains("no incomplete repack marker")
                    && m.contains("destination directory is empty")
                    && !m.contains("already completed")),
            "{err}"
        );
        fs::remove_file(&lock_path).unwrap();

        // Non-empty directory without marker hints that a previous repack may have already
        // completed (removing the marker) and advises checking with `--verify`.
        let non_empty = TempDir::new().unwrap();
        fs::write(non_empty.path().join("blocks-1-64.zblk"), b"sealed").unwrap();
        for err in [
            ensure_incomplete_marker_present(non_empty.path()).unwrap_err(),
            read_and_verify_marker_v2(non_empty.path()).unwrap_err(),
        ] {
            assert!(
                matches!(err, RepackError::ResumeRejected(ref m)
                    if m.contains("no incomplete repack marker")
                        && m.contains("can only continue an interrupted repack")
                        && m.contains("already completed")
                        && m.contains("--verify")),
                "{err}"
            );
        }

        // Initial v2 marker round-trips cleanly.
        let mut marker = RepackMarkerV2::new_initial(promise.clone()).unwrap();
        write_initial_marker_v2(dir.path(), &marker).unwrap();
        let loaded = read_and_verify_marker_v2(dir.path()).unwrap();
        assert_eq!(loaded, marker);

        // Update with populated NativeV2 watermark and round-trip.
        marker.progress = RepackDurableProgress {
            durable_last_block: 128,
            durable_last_block_id: Some(sample_block_id(128, 0x33).to_string()),
            phase1_complete: false,
            watermark: DurableWatermark::NativeV2 {
                active_first_block: 65,
                active_last_block: 128,
                active_chunk_count: 1,
                active_stream_mask: 0x01,
                active_zseg_bytes: 4096,
                active_zidx_bytes: 16,
                tip_wal_bytes: 0,
                retained_segments: vec![SealedSegmentWatermark {
                    first_block: 1,
                    last_block: 64,
                    data_bytes: 2048,
                    index_bytes: 16,
                }],
            },
        };
        marker.recompute_checksum().unwrap();
        update_marker_v2_atomic(dir.path(), &marker).unwrap();
        let loaded = read_and_verify_marker_v2(dir.path()).unwrap();
        assert_eq!(loaded, marker);

        // Hand-editing a byte in the marker body triggers `body_sha256` refusal.
        let marker_path = dir.path().join(REPACK_INCOMPLETE_MARKER);
        let raw = fs::read_to_string(&marker_path).unwrap();
        let edited = raw.replacen("durable_last_block = 128", "durable_last_block = 127", 1);
        assert_ne!(raw, edited);
        fs::write(&marker_path, &edited).unwrap();
        let err = read_and_verify_marker_v2(dir.path()).unwrap_err();
        assert!(
            matches!(err, RepackError::ResumeRejected(ref m) if m.contains("checksum mismatch")),
            "{err}"
        );

        // Adding an unknown field is rejected by `#[serde(deny_unknown_fields)]`.
        let with_unknown = format!("{raw}\nrogue_field = 1\n");
        fs::write(&marker_path, &with_unknown).unwrap();
        let err = read_and_verify_marker_v2(dir.path()).unwrap_err();
        assert!(matches!(err, RepackError::ResumeRejected(_)), "{err}");

        // Legacy v1 marker is refused with a clear upgrade/delete hint.
        fs::write(&marker_path, "antelope-node repack in progress (v1)\n").unwrap();
        let err = read_and_verify_marker_v2(dir.path()).unwrap_err();
        assert!(
            matches!(err, RepackError::ResumeRejected(ref m) if m.contains("legacy v1")),
            "{err}"
        );

        // Unsupported version is refused.
        let bad_ver = raw.replacen("version = 2", "version = 99", 1);
        fs::write(&marker_path, &bad_ver).unwrap();
        let err = read_and_verify_marker_v2(dir.path()).unwrap_err();
        assert!(
            matches!(err, RepackError::ResumeRejected(ref m) if m.contains("unsupported")),
            "{err}"
        );

        // Symlinked marker file is refused.
        let outside = TempDir::new().unwrap();
        let target = outside.path().join("real_marker.toml");
        fs::write(&target, &raw).unwrap();
        fs::remove_file(&marker_path).unwrap();
        if create_file_symlink_for_test(&target, &marker_path) {
            let err = read_and_verify_marker_v2(dir.path()).unwrap_err();
            assert!(
                matches!(err, RepackError::ResumeRejected(ref m) if m.contains("symlink")),
                "{err}"
            );
        }
    }

    #[test]
    fn marker_promise_tamper_matrix_with_recomputed_checksum() {
        let base = sample_blocks_promise();
        let valid = RepackMarkerV2::new_initial(base.clone()).unwrap();
        validate_marker_promise(&valid, &base).unwrap();

        type Mutator = (&'static str, Box<dyn Fn(&mut RepackPromise)>);
        let mutations: Vec<Mutator> = vec![
            ("kind", Box::new(|p| p.kind = RepackKind::Ship)),
            (
                "src_format",
                Box::new(|p| p.src_format = RepackFormat::Spring),
            ),
            (
                "dst_format",
                Box::new(|p| p.dst_format = RepackFormat::NativeV1),
            ),
            ("range_first", Box::new(|p| p.range_first = 2)),
            ("range_last", Box::new(|p| p.range_last = 199)),
            (
                "range_first_block_id",
                Box::new(|p| p.range_first_block_id = sample_block_id(1, 0x99).to_string()),
            ),
            (
                "range_first_payload_sha256",
                Box::new(|p| p.range_first_payload_sha256 = "01".repeat(32)),
            ),
            (
                "range_last_block_id",
                Box::new(|p| p.range_last_block_id = sample_block_id(200, 0x99).to_string()),
            ),
            (
                "range_last_payload_sha256",
                Box::new(|p| p.range_last_payload_sha256 = "02".repeat(32)),
            ),
            ("src_chain_id", Box::new(|p| p.src_chain_id = None)),
            (
                "src_identity_sha256",
                Box::new(|p| p.src_identity_sha256 = None),
            ),
            (
                "spring_genesis_sha256",
                Box::new(|p| p.spring_genesis_sha256 = None),
            ),
            ("dst_chain_id", Box::new(|p| p.dst_chain_id = None)),
            ("stride", Box::new(|p| p.stride = 128)),
            (
                "max_retained_files",
                Box::new(|p| p.max_retained_files = Some(3)),
            ),
            (
                "archive_dir",
                Box::new(|p| p.archive_dir = Some("/archive/other".into())),
            ),
            ("frame_blocks", Box::new(|p| p.frame_blocks = Some(128))),
            ("zstd_level", Box::new(|p| p.zstd_level = Some(5))),
            ("zlib_level", Box::new(|p| p.zlib_level = Some(6))),
            (
                "include_raw_block",
                Box::new(|p| p.include_raw_block = Some(false)),
            ),
        ];

        for (field, mutate) in mutations {
            let mut tampered = base.clone();
            mutate(&mut tampered);
            let mut marker = RepackMarkerV2::new_initial(tampered).unwrap();
            marker.recompute_checksum().unwrap();
            let err = validate_marker_promise(&marker, &base).expect_err(&format!(
                "tampered promise field `{field}` must be rejected even with recomputed checksum"
            ));
            assert!(
                matches!(err, RepackError::ResumeRejected(_)),
                "field {field}: {err}"
            );
        }
    }

    #[test]
    fn destination_hygiene_refuses_foreign_files_dirs_and_symlinks_untouched() {
        let outside = TempDir::new().unwrap();
        let outside_file = outside.path().join("precious.txt");
        fs::write(&outside_file, b"do not delete me").unwrap();
        let outside_dir = outside.path().join("precious_dir");
        fs::create_dir_all(&outside_dir).unwrap();
        let outside_nested = outside_dir.join("inside.txt");
        fs::write(&outside_nested, b"keep nested").unwrap();

        let archive_dir = TempDir::new().unwrap();
        let archived_file = archive_dir.path().join("ship-1-64.zseg");
        fs::write(&archived_file, b"archived bytes").unwrap();

        let mut ship_promise = sample_blocks_promise();
        ship_promise.kind = RepackKind::Ship;
        ship_promise.dst_format = RepackFormat::NativeV2;
        ship_promise.archive_dir = Some(
            normalize_archive_dir_for_promise(outside.path(), Some(archive_dir.path()))
                .unwrap()
                .unwrap(),
        );

        let setup_dst = || {
            let dst = TempDir::new().unwrap();
            let marker = RepackMarkerV2::new_initial(ship_promise.clone()).unwrap();
            write_initial_marker_v2(dst.path(), &marker).unwrap();
            // Place a recognized active file that must NOT be unlinked when hygiene fails.
            fs::write(dst.path().join("ship_active.zseg"), b"partial").unwrap();
            fs::create_dir_all(dst.path().join("retained")).unwrap();
            (dst, marker)
        };

        // 1. Foreign file in dst root.
        {
            let (dst, mut marker) = setup_dst();
            let foreign = dst.path().join("notes.txt");
            fs::write(&foreign, b"operator notes").unwrap();
            let err = prepare_resumed_destination(
                dst.path(),
                &mut marker,
                Some(archive_dir.path()),
                |_| Ok(None),
            )
            .unwrap_err();
            assert!(
                matches!(err, RepackError::ResumeRejected(ref m) if m.contains("foreign file")),
                "{err}"
            );
            assert_eq!(fs::read(&foreign).unwrap(), b"operator notes");
            assert!(dst.path().join("ship_active.zseg").is_file());
        }

        // 2. Unexpected subdirectory in dst root.
        {
            let (dst, mut marker) = setup_dst();
            let extra_sub = dst.path().join("extra");
            fs::create_dir_all(&extra_sub).unwrap();
            let nested = extra_sub.join("keep.dat");
            fs::write(&nested, b"keep").unwrap();
            let err = prepare_resumed_destination(
                dst.path(),
                &mut marker,
                Some(archive_dir.path()),
                |_| Ok(None),
            )
            .unwrap_err();
            assert!(
                matches!(err, RepackError::ResumeRejected(ref m) if m.contains("subdirectory")),
                "{err}"
            );
            assert_eq!(fs::read(&nested).unwrap(), b"keep");
        }

        // 3. Foreign file inside `dst/retained`.
        {
            let (dst, mut marker) = setup_dst();
            let foreign = dst.path().join("retained").join("readme.md");
            fs::write(&foreign, b"do not touch").unwrap();
            let err = prepare_resumed_destination(
                dst.path(),
                &mut marker,
                Some(archive_dir.path()),
                |_| Ok(None),
            )
            .unwrap_err();
            assert!(
                matches!(err, RepackError::ResumeRejected(ref m) if m.contains("foreign file")),
                "{err}"
            );
            assert_eq!(fs::read(&foreign).unwrap(), b"do not touch");
        }

        // 4. Symlink in dst root and symlinked `dst/retained` must be refused without touching targets.
        {
            let (dst, mut marker) = setup_dst();
            let link = dst.path().join("ship_active.zidx");
            if create_file_symlink_for_test(&outside_file, &link) {
                let err = prepare_resumed_destination(
                    dst.path(),
                    &mut marker,
                    Some(archive_dir.path()),
                    |_| Ok(None),
                )
                .unwrap_err();
                assert!(
                    matches!(err, RepackError::ResumeRejected(ref m) if m.contains("symlink")),
                    "{err}"
                );
                assert!(fs::symlink_metadata(&link).is_ok());
                assert_eq!(fs::read(&outside_file).unwrap(), b"do not delete me");
            }
        }
        {
            let (dst, mut marker) = setup_dst();
            let ret = dst.path().join("retained");
            fs::remove_dir(&ret).unwrap();
            if create_dir_symlink_for_test(&outside_dir, &ret) {
                let err = prepare_resumed_destination(
                    dst.path(),
                    &mut marker,
                    Some(archive_dir.path()),
                    |_| Ok(None),
                )
                .unwrap_err();
                assert!(
                    matches!(err, RepackError::ResumeRejected(ref m) if m.contains("symlink")),
                    "{err}"
                );
                assert_eq!(fs::read(&outside_nested).unwrap(), b"keep nested");
            }
        }

        // 5. Clean zero-watermark wipe removes only recognized files and never touches `archive_dir`.
        {
            let (dst, mut marker) = setup_dst();
            fs::write(
                dst.path().join("retained").join("ship-1-64.zseg"),
                b"uncommitted",
            )
            .unwrap();
            let prepared = prepare_resumed_destination(
                dst.path(),
                &mut marker,
                Some(archive_dir.path()),
                |_| Ok(None),
            )
            .unwrap();
            assert!(prepared.expect_empty_dst);
            assert!(!dst.path().join("ship_active.zseg").exists());
            assert!(!dst.path().join("retained").join("ship-1-64.zseg").exists());
            assert!(dst.path().join(REPACK_INCOMPLETE_MARKER).is_file());
            assert_eq!(fs::read(&archived_file).unwrap(), b"archived bytes");
        }
    }
}
