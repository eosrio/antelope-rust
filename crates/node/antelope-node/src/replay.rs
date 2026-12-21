//! Production validating-node snapshot-forward replay driver (`antelope-node replay`)
//! with Layer 4 SHiP delta emission/verification and Layer 5 full-state Spring v8
//! portable snapshot export & canonical 25-section comparison.
//!
//! Wires all 5 Antelope layers through legacy DPoS and Savanna validation:
//! - Layer 1: `antelope-primitives`, `antelope-crypto`
//! - Layer 2: `antelope-state` (`MemBackend` / `RedbBackend`, flat 3-level nested undo)
//! - Layer 3: `antelope-wasm-frontend`, `antelope-wasm-wasmi`, `antelope-host`
//! - Layer 4: `antelope-finality` (BLS12-381 QCs + Savanna LIB) + `antelope-chain`
//! - Layer 5: `antelope-snapshot` (25-section v8 export & canonical comparator) + P2P/RPC/file replay

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use antelope_chain::{ExecutionTier, TxAccessRecord};
use antelope_primitives::{ChainSpec, Checksum256, FcEncode};
use antelope_snapshot::{CompareOptions, SnapshotSource, compare_snapshots};
use antelope_state::{
    BlockWriteSet, ChainState, DurabilityMode, FinalizedBackend, SnapshotInput, TableMutation,
};
use anyhow::{Context, Result, anyhow, bail};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;

use crate::disk_guard::{
    DiskGuardConfig, DiskGuardRole, DiskGuardTarget, DiskSpaceProber, OsDiskSpaceProber,
    PeriodicDiskGuard, collect_output_targets,
};
use crate::p2p::{
    DEFAULT_SYNC_BATCH_SIZE, GoAwayMessage, NetMessage, P2pClient, P2pError, SignedBlock,
    TimeMessage,
};
use crate::reversible_wal::{open_scratch_reversible_wal, open_scratch_reversible_wal_in};
use crate::rpc::{DEFAULT_MAX_RPC_RESPONSE_BYTES, RpcBlockClient};

mod controller;
use controller::ReplayController;

/// Magic header for compact binary offline block-log files (`[ABLG\x01]` followed by
/// repeated `[u32 LE byte_len][raw fc::raw SignedBlock bytes]`).
pub const BLOCKS_FILE_MAGIC: [u8; 5] = *b"ABLG\x01";

/// Hard upper bound on a single offline block payload (`32 MiB`) to prevent OOM on corrupt files.
const MAX_OFFLINE_BLOCK_BYTES: usize = 32 * 1024 * 1024;

/// Hard upper bound on buffered out-of-order blocks during P2P sync.
const MAX_P2P_PENDING_BLOCKS: usize = 2_048;

/// Default periodic `time_message` keepalive ping interval while replaying from a P2P peer.
///
/// Spring's `net_plugin` sends a re-handshake if it receives no blocks for 10 s and drops
/// any peer it has received nothing from for 20 s (`heartbeat timed out`). Pinging every
/// 5 s keeps the peer's heartbeat timer continuously fresh even while applying heavy blocks
/// synchronously.
const P2P_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(5);

/// Dedicated subdirectory under an explicit operator directory for temporary replay staging files.
pub(crate) const REPLAY_TMP_DIR_NAME: &str = ".replay-tmp";
/// Dedicated subdirectory under an explicit operator directory for snapshot external-sort spill files.
pub(crate) const SNAPSHOT_SORT_TMP_DIR_NAME: &str = ".snapshot-sort-tmp";
/// Prefix for temporary downloaded snapshot files inside `.replay-tmp`.
const REPLAY_SNAP_DOWNLOAD_PREFIX: &str = "antelope-replay-snap-";
/// Prefix for temporary exported comparison snapshots inside `.replay-tmp`.
const REPLAY_COMPARE_EXPORT_PREFIX: &str = "antelope-replay-compare-";

/// Finalized storage backend selection for `antelope-node replay`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReplayBackendKind {
    /// Fast in-memory `BTreeMap` finalized backend (`MemBackend`).
    #[default]
    Mem,
    /// Persistent pure-Rust `redb 5.0` CoW B+tree backend (`RedbBackend`).
    Redb,
    /// Persistent `libmdbx 0.9` mmap B+tree backend (`MdbxBackend`, `NoMetaSync` + durable LIB barriers).
    Mdbx,
}

impl ReplayBackendKind {
    /// Lowercase string label emitted in [`ReplayReport::backend`].
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mem => "mem",
            Self::Redb => "redb",
            Self::Mdbx => "mdbx",
        }
    }
}

/// Block input transport for `antelope-node replay`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplaySource {
    /// Offline file containing raw `fc::raw` `SignedBlock` payloads (binary `ABLG\x01`,
    /// raw length-prefixed frames, JSON array, golden JSON object, or JSONL).
    BlocksFile(PathBuf),
    /// Public Antelope P2P `net_plugin` peer (`HOST:PORT`).
    P2pPeer(String),
    /// Public Antelope HTTP/HTTPS `chain_api_plugin` endpoint (`https://...`).
    Rpc(String),
}

impl ReplaySource {
    /// Short transport label emitted in [`ReplayReport::source`].
    #[must_use]
    pub const fn kind_label(&self) -> &'static str {
        match self {
            Self::BlocksFile(_) => "blocks-file",
            Self::P2pPeer(_) => "p2p",
            Self::Rpc(_) => "rpc",
        }
    }
}

/// Full runtime configuration for [`run_replay`].
#[derive(Debug, Clone)]
pub struct ReplayConfig {
    /// Loaded chain specification (`specs/*.toml`).
    pub spec: ChainSpec,
    /// Target `chain_id` (verified against `spec.network.chain_id` unless `allow_chain_id_override`).
    pub chain_id: Checksum256,
    /// Allow `chain_id` to differ from `spec.network.chain_id` (for testnet timing reuse).
    pub allow_chain_id_override: bool,
    /// Spring snapshot local path OR `https://` URL (or `http://` with `allow_insecure_http`).
    pub snapshot: String,
    /// Optional SHA-256 hex digest pinning the raw snapshot file or URL stream.
    pub snapshot_sha256: Option<Checksum256>,
    /// Explicitly allow plain `http://` URLs and HTTPS->HTTP redirects for `--snapshot`.
    pub allow_insecure_http: bool,
    /// Finalized state backend (`mem`, `redb`, or `mdbx`).
    pub backend: ReplayBackendKind,
    /// Persistent `.redb` file path (required when `backend == ReplayBackendKind::Redb`).
    pub redb_path: Option<PathBuf>,
    /// Persistent `libmdbx` directory path (required when `backend == ReplayBackendKind::Mdbx`).
    pub mdbx_path: Option<PathBuf>,
    /// Explicit operator-mapped directory for temporary replay staging files (HTTP snapshot
    /// downloads, temporary `--compare-snapshot` exports, bulk-sort spill, and `--backend mem`
    /// reversible WAL). Never falls back to the OS temp directory.
    pub temp_dir: Option<PathBuf>,
    /// Optional RAM budget in MiB for sorting snapshot sections during import (default: `2048` on
    /// 64-bit, `256` on 32-bit; validated `>= 16`).
    pub snapshot_sort_memory_mb: Option<u64>,
    /// WASM execution tier (`wasmi`, `winch`, `cranelift`, `tiered`, or `lockstep`).
    pub engine: ExecutionTier,
    /// Block input source (optional only when zero blocks are requested).
    pub source: Option<ReplaySource>,
    /// Optional maximum number of blocks to replay before stopping.
    pub max_blocks: Option<u64>,
    /// Optional inclusive target end block height.
    pub end_block: Option<u32>,
    /// Optional path to export a post-replay 25-section Spring v8 portable snapshot.
    pub export_snapshot: Option<PathBuf>,
    /// Optional expected Spring v8 snapshot path for strict Layer 5 comparison.
    pub compare_snapshot: Option<PathBuf>,
    /// Strictly compare non-consensus `code_object::first_block_used` metadata during
    /// `--compare-snapshot` (`--strict-code-meta`, default `false`).
    pub strict_code_meta: bool,
    /// Optional path to emit per-block Layer 4 SHiP deltas (NDJSON).
    pub deltas_out: Option<PathBuf>,
    /// Optional path to stream per-transaction read/write/scan access logs (NDJSON).
    pub tx_access_log: Option<PathBuf>,
    /// Optional expected Layer 4 SHiP delta fixture (NDJSON or JSON array) to verify against.
    pub verify_ship_deltas: Option<PathBuf>,
    /// Optional path to emit the machine-readable JSON [`ReplayReport`].
    pub json_report: Option<PathBuf>,
    /// Per-socket / HTTP request timeout.
    pub timeout: Duration,
    /// Strict `SB-06` incoming P2P frame byte ceiling.
    pub max_frame_bytes: usize,
    /// Maximum blocks requested per P2P `sync_request_message` batch.
    pub sync_batch_size: u32,
    /// Maximum HTTP RPC response body bytes (`None` -> `16 MiB` default).
    pub max_rpc_response_bytes: Option<usize>,
    /// Capture WASM contract console output (`prints*`).
    pub contracts_console: bool,
    /// Proactive disk free-space guard thresholds (disabled by default for programmatic callers
    /// and tests; `antelope-node replay` CLI defaults to `98.0%` / `4.0 GiB` / `10s`).
    pub disk_guard: DiskGuardConfig,
}

/// One deterministic SHiP-covered table mutation emitted for a committed block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShipDeltaEntry {
    /// Canonical Spring SHiP `table_delta` name (one of the 19 SHiP tables, e.g. `"contract_row"`).
    pub table: String,
    /// `true` for insert/update (`present = true`), `false` for delete (`present = false`).
    pub present: bool,
    /// Lowercase hex-encoded canonical primary/domain key bytes.
    pub key_hex: String,
    /// Lowercase hex-encoded serialized row bytes (`None` for deletes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_hex: Option<String>,
}

/// Per-block Layer 4 SHiP-table delta bundle emitted by `antelope-node replay`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockShipDeltas {
    /// Committed block number.
    pub block_num: u32,
    /// Hex-encoded canonical block ID.
    pub block_id: String,
    /// Lowercase hex-encoded Spring `state_history::pack_deltas()` binary `table_delta_v0` payload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ship_bytes_hex: Option<String>,
    /// Deterministic ordered SHiP-covered table mutations for this block.
    pub deltas: Vec<ShipDeltaEntry>,
}

impl BlockShipDeltas {
    /// Projects a [`BlockWriteSet`] down to its 19 SHiP-covered tables in deterministic order,
    /// optionally attaching exact Spring `state_history::pack_deltas()` wire bytes.
    #[must_use]
    pub fn from_write_set(ws: &BlockWriteSet) -> Self {
        Self::from_write_set_with_ship_bytes(ws, None)
    }

    /// Projects a [`BlockWriteSet`] down to its 19 SHiP-covered tables and attaches the exact
    /// Spring `state_history::pack_deltas()` binary wire bytes when available.
    #[must_use]
    pub fn from_write_set_with_ship_bytes(
        ws: &BlockWriteSet,
        ship_wire_bytes: Option<&[u8]>,
    ) -> Self {
        let mut deltas = Vec::with_capacity(ws.mutations.len());
        for m in &ws.mutations {
            match m {
                TableMutation::Upsert { table, key, value } => {
                    if let Some(ship_name) = table.ship_table_name() {
                        deltas.push(ShipDeltaEntry {
                            table: ship_name.to_owned(),
                            present: true,
                            key_hex: hex::encode(key),
                            value_hex: Some(hex::encode(value)),
                        });
                    }
                }
                TableMutation::Delete { table, key } => {
                    if let Some(ship_name) = table.ship_table_name() {
                        deltas.push(ShipDeltaEntry {
                            table: ship_name.to_owned(),
                            present: false,
                            key_hex: hex::encode(key),
                            value_hex: None,
                        });
                    }
                }
            }
        }
        Self {
            block_num: ws.block_num,
            block_id: ws.block_id.to_string(),
            ship_bytes_hex: ship_wire_bytes.map(hex::encode),
            deltas,
        }
    }
}

/// Structured machine-readable verification report emitted by `antelope-node replay`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplayReport {
    /// Chain name from `--spec`.
    pub network: String,
    /// Active 32-byte chain ID (hex).
    pub chain_id: String,
    /// Finalized state backend (`"mem"`, `"redb"`, or `"mdbx"`).
    pub backend: String,
    /// Active WASM execution tier (`"wasmi"`, `"winch"`, `"cranelift"`, `"tiered"`, or `"lockstep"`).
    pub engine: String,
    /// Block input transport (`"blocks-file"`, `"p2p"`, `"rpc"`, or `"none"`).
    pub source: String,
    /// Initial snapshot block height.
    pub snapshot_block_num: u32,
    /// Total consecutive blocks cryptographically validated and applied.
    pub blocks_replayed: u64,
    /// Total transactions executed and applied across all replayed blocks.
    pub txs_applied: u64,
    /// Total actions executed (including `eosio::onblock`, inline, and notification actions).
    pub actions_executed: u64,
    /// Total Savanna BLS12-381 Quorum Certificates verified.
    pub qcs_verified: u64,
    /// Final head block number reached.
    pub head_block_num: u32,
    /// Final head block ID (hex).
    pub head_block_id: String,
    /// Final consensus Last Irreversible Block (DPoS or Savanna LIB) reached.
    pub lib_final: u32,
    /// Wall-clock replay execution duration in seconds (excludes snapshot load/export).
    pub elapsed_s: f64,
    /// Sustained block validation throughput (`blocks_replayed / elapsed_s`).
    pub blk_per_s: f64,
    /// Average actual transaction execution time in microseconds per applied transaction
    /// (`tx_exec_us_total / txs_applied`; `0.0` when `txs_applied == 0`), excluding idle,
    /// network, and empty-block overhead.
    pub tx_us_avg: f64,
    /// Total Layer 5 snapshot section/unknown-section diffs (`0` means byte-exact canonical match).
    pub snapshot_diffs: u64,
    /// Whether `--strict-code-meta` (`code_object::first_block_used` comparison) was enabled.
    pub strict_code_meta: bool,
    /// Total Layer 4 SHiP delta diffs (`0` means exact per-block SHiP delta match).
    pub delta_diffs: u64,
    /// Path of the exported post-replay Spring v8 snapshot (when `--export-snapshot` was passed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exported_snapshot_path: Option<String>,
    /// Uncompressed SHA-256 of the exported post-replay v8 snapshot, if exported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exported_snapshot_sha256: Option<String>,
}

/// RAII cleanup guard removing temporary files on normal return or error.
struct TempFileGuard(tempfile::TempPath);

impl TempFileGuard {
    fn path(&self) -> &Path {
        self.0.as_ref()
    }
}

pub(crate) fn parent_dir_or_dot(path: &Path) -> PathBuf {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
}

/// Resolves the dedicated `.replay-tmp` staging directory from explicit operator paths:
/// `--temp-dir` > `--mdbx-path` > `--redb-path` parent > (optional) `--compare-snapshot` parent.
/// Returns `None` if no explicit directory is configured (never falls back to OS `/tmp`).
fn resolve_replay_staging_dir(cfg: &ReplayConfig, allow_compare_parent: bool) -> Option<PathBuf> {
    if let Some(dir) = &cfg.temp_dir {
        return Some(dir.join(REPLAY_TMP_DIR_NAME));
    }
    if let Some(dir) = &cfg.mdbx_path {
        return Some(dir.join(REPLAY_TMP_DIR_NAME));
    }
    if let Some(redb) = &cfg.redb_path {
        return Some(parent_dir_or_dot(redb).join(REPLAY_TMP_DIR_NAME));
    }
    if allow_compare_parent && let Some(compare) = &cfg.compare_snapshot {
        return Some(parent_dir_or_dot(compare).join(REPLAY_TMP_DIR_NAME));
    }
    None
}

/// Sweeps stale regular non-symlink staging files matching `prefix` inside our dedicated
/// `.replay-tmp` subdirectory (never sweeps a shared parent or OS temp dir).
fn sweep_stale_replay_staging_files(staging_dir: &Path, prefix: &str) {
    let Ok(entries) = fs::read_dir(staging_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.starts_with(prefix) {
            continue;
        }
        let path = entry.path();
        if let Ok(meta) = fs::symlink_metadata(&path)
            && !meta.file_type().is_symlink()
            && meta.is_file()
        {
            let _ = fs::remove_file(&path);
        }
    }
}

/// Ensures `staging_dir` exists, sweeps stale files matching `prefix`, and creates a fresh
/// exclusive (`O_EXCL`, unpredictable 12-byte random suffix) temporary file inside `staging_dir`.
fn create_replay_staging_file(
    staging_dir: &Path,
    prefix: &str,
    suffix: &str,
) -> Result<tempfile::NamedTempFile> {
    crate::snapshot_staging::prepare(staging_dir)?;
    sweep_stale_replay_staging_files(staging_dir, prefix);
    tempfile::Builder::new()
        .prefix(prefix)
        .suffix(suffix)
        .rand_bytes(12)
        .tempfile_in(staging_dir)
        .with_context(|| {
            format!(
                "failed creating exclusive replay staging file inside {}",
                staging_dir.display()
            )
        })
}

/// Writes raw `fc::raw`-encoded `SignedBlock` payloads into the compact binary offline
/// block-log format (`ABLG\x01` + repeated `[u32 LE len][raw bytes]`).
pub fn write_binary_blocks_file(path: &Path, blocks: &[Vec<u8>]) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let file = File::create(path)
        .with_context(|| format!("failed to create blocks file {}", path.display()))?;
    let mut writer = BufWriter::new(file);
    writer.write_all(&BLOCKS_FILE_MAGIC)?;
    for block in blocks {
        let len = u32::try_from(block.len())
            .map_err(|_| anyhow!("block byte length {} overflows u32", block.len()))?;
        writer.write_all(&len.to_le_bytes())?;
        writer.write_all(block)?;
    }
    writer.flush()?;
    Ok(())
}

/// Reads raw `fc::raw`-encoded `SignedBlock` payloads from `--blocks-file <PATH>`.
///
/// Automatically supports all 4 offline formats:
/// 1. Compact binary block-log (`ABLG\x01` + repeated `[u32 LE len][raw bytes]`).
/// 2. Raw length-prefixed binary stream (`[u32 LE len][raw bytes]` repeated to EOF).
/// 3. JSON array (`["<hex>", ...]`), object with `"blocks": ["<hex>", ...]`, or golden
///    fixture object with `"block_<NUM>_hex": "<hex>"` keys (sorted numerically by `<NUM>`).
/// 4. JSONL / NDJSON lines each containing `"signed_block_hex"` (or `"raw_hex"` / `"hex"`).
pub fn read_blocks_file(path: &Path) -> Result<Vec<Vec<u8>>> {
    let mut file = File::open(path)
        .with_context(|| format!("failed to open blocks file {}", path.display()))?;
    let mut peek = [0u8; 64];
    let n = file.read(&mut peek)?;
    if n == 0 {
        return Ok(Vec::new());
    }
    drop(file);

    // 1. Magic-tagged compact binary block-log.
    if n >= BLOCKS_FILE_MAGIC.len() && peek[..BLOCKS_FILE_MAGIC.len()] == BLOCKS_FILE_MAGIC {
        return read_binary_blocks_file(path, true);
    }

    // 2. Sniff JSON / JSONL if first non-whitespace byte is '{' or '['.
    let first_non_ws = peek[..n].iter().copied().find(|b| !b.is_ascii_whitespace());
    if matches!(first_non_ws, Some(b'{' | b'[')) {
        return read_json_or_jsonl_blocks_file(path);
    }

    // 3. Fallback: magicless raw length-prefixed binary frames `[u32 LE len][raw bytes]`.
    read_binary_blocks_file(path, false)
}

fn read_binary_blocks_file(path: &Path, has_magic: bool) -> Result<Vec<Vec<u8>>> {
    let file = File::open(path)
        .with_context(|| format!("failed to open binary blocks file {}", path.display()))?;
    let mut reader = BufReader::new(file);
    if has_magic {
        let mut magic = [0u8; 5];
        reader
            .read_exact(&mut magic)
            .with_context(|| format!("reading magic from {}", path.display()))?;
        anyhow::ensure!(magic == BLOCKS_FILE_MAGIC, "invalid blocks file magic");
    }

    let mut out = Vec::new();
    let mut len_buf = [0u8; 4];
    loop {
        match reader.read_exact(&mut len_buf) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("reading block length in {}", path.display()));
            }
        }
        let len = u32::from_le_bytes(len_buf) as usize;
        anyhow::ensure!(
            len > 0 && len <= MAX_OFFLINE_BLOCK_BYTES,
            "offline block #{} in {} has invalid length {} (allowed 1..={})",
            out.len(),
            path.display(),
            len,
            MAX_OFFLINE_BLOCK_BYTES
        );
        let mut payload = vec![0u8; len];
        reader.read_exact(&mut payload).with_context(|| {
            format!(
                "truncated binary block #{} ({len} bytes) in {}",
                out.len(),
                path.display()
            )
        })?;
        out.push(payload);
    }
    Ok(out)
}

fn read_json_or_jsonl_blocks_file(path: &Path) -> Result<Vec<Vec<u8>>> {
    let text = fs::read_to_string(path)
        .with_context(|| format!("failed to read JSON blocks file {}", path.display()))?;

    // Try single JSON document first (array, `{"blocks": [...]}`, or golden `block_<N>_hex`).
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(&text) {
        if let Some(arr) = val.as_array() {
            let mut out = Vec::with_capacity(arr.len());
            for (idx, item) in arr.iter().enumerate() {
                let hex_str = extract_hex_from_json_value(item).ok_or_else(|| {
                    anyhow!(
                        "JSON blocks array entry #{idx} in {} must be a hex string or object with 'signed_block_hex'",
                        path.display()
                    )
                })?;
                out.push(decode_bounded_hex(hex_str, idx, path)?);
            }
            return Ok(out);
        }

        if let Some(obj) = val.as_object() {
            if let Some(blocks_arr) = obj.get("blocks").and_then(serde_json::Value::as_array) {
                let mut out = Vec::with_capacity(blocks_arr.len());
                for (idx, item) in blocks_arr.iter().enumerate() {
                    let hex_str = extract_hex_from_json_value(item).ok_or_else(|| {
                        anyhow!(
                            "'blocks[{idx}]' in {} must be a hex string or object with 'signed_block_hex'",
                            path.display()
                        )
                    })?;
                    out.push(decode_bounded_hex(hex_str, idx, path)?);
                }
                return Ok(out);
            }

            // Single JSONL object (`{"signed_block_hex": "..."}`) on a 1-line file.
            if let Some(hex_str) = extract_hex_from_json_value(&val) {
                return Ok(vec![decode_bounded_hex(hex_str, 0, path)?]);
            }

            // Golden fixture object with `"block_<NUM>_hex": "..."` entries sorted numerically.
            let mut numbered: Vec<(u64, &str)> = Vec::new();
            for (k, v) in obj {
                if let Some(num_str) = k
                    .strip_prefix("block_")
                    .and_then(|rest| rest.strip_suffix("_hex"))
                    && let Ok(num) = num_str.parse::<u64>()
                {
                    let hex_str = v.as_str().ok_or_else(|| {
                        anyhow!("key '{k}' in {} is not a hex string", path.display())
                    })?;
                    numbered.push((num, hex_str));
                }
            }
            if !numbered.is_empty() {
                numbered.sort_by_key(|(n, _)| *n);
                let mut out = Vec::with_capacity(numbered.len());
                for (idx, (_, hex_str)) in numbered.into_iter().enumerate() {
                    out.push(decode_bounded_hex(hex_str, idx, path)?);
                }
                return Ok(out);
            }

            bail!(
                "JSON object in {} contains neither 'blocks', 'signed_block_hex', nor 'block_<NUM>_hex' keys",
                path.display()
            );
        }
    }

    // Fallback: NDJSON / JSONL (one JSON object or hex string per non-empty line).
    let mut out = Vec::new();
    for (line_idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let val: serde_json::Value = serde_json::from_str(trimmed).with_context(|| {
            format!(
                "failed to parse JSONL line {} in {}",
                line_idx + 1,
                path.display()
            )
        })?;
        let hex_str = extract_hex_from_json_value(&val).ok_or_else(|| {
            anyhow!(
                "JSONL line {} in {} missing 'signed_block_hex'/'raw_hex'/'hex'",
                line_idx + 1,
                path.display()
            )
        })?;
        out.push(decode_bounded_hex(hex_str, out.len(), path)?);
    }
    Ok(out)
}

fn extract_hex_from_json_value(val: &serde_json::Value) -> Option<&str> {
    if let Some(s) = val.as_str() {
        return Some(s);
    }
    let obj = val.as_object()?;
    obj.get("signed_block_hex")
        .or_else(|| obj.get("raw_hex"))
        .or_else(|| obj.get("block_hex"))
        .or_else(|| obj.get("hex"))
        .and_then(serde_json::Value::as_str)
}

fn decode_bounded_hex(hex_str: &str, idx: usize, path: &Path) -> Result<Vec<u8>> {
    let trimmed = hex_str.trim();
    let max_hex_len = MAX_OFFLINE_BLOCK_BYTES.saturating_mul(2);
    anyhow::ensure!(
        !trimmed.is_empty() && trimmed.len() <= max_hex_len,
        "hex block #{idx} in {} has invalid length {}",
        path.display(),
        trimmed.len()
    );
    hex::decode(trimmed)
        .with_context(|| format!("invalid hex for block #{idx} in {}", path.display()))
}

/// Reads expected Layer 4 SHiP delta fixtures from either NDJSON (one [`BlockShipDeltas`]
/// per line) or a JSON array (`[BlockShipDeltas, ...]`).
pub fn read_ship_deltas_file(path: &Path) -> Result<Vec<BlockShipDeltas>> {
    let text = fs::read_to_string(path)
        .with_context(|| format!("failed to read SHiP deltas file {}", path.display()))?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if trimmed.starts_with('[') {
        let parsed: Vec<BlockShipDeltas> = serde_json::from_str(trimmed)
            .with_context(|| format!("failed to parse JSON array in {}", path.display()))?;
        return Ok(parsed);
    }
    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let l = line.trim();
        if l.is_empty() {
            continue;
        }
        let rec: BlockShipDeltas = serde_json::from_str(l).with_context(|| {
            format!(
                "failed to parse NDJSON delta line {} in {}",
                idx + 1,
                path.display()
            )
        })?;
        out.push(rec);
    }
    Ok(out)
}

/// Compares actual emitted [`BlockShipDeltas`] against expected fixtures, returning
/// `(total_diff_count, first_mismatch_detail)`.
#[must_use]
pub fn compare_ship_deltas(
    expected: &[BlockShipDeltas],
    actual: &[BlockShipDeltas],
) -> (u64, Option<String>) {
    let exp_map: BTreeMap<u32, &BlockShipDeltas> =
        expected.iter().map(|b| (b.block_num, b)).collect();
    let act_map: BTreeMap<u32, &BlockShipDeltas> =
        actual.iter().map(|b| (b.block_num, b)).collect();

    let all_blocks: BTreeSet<u32> = exp_map.keys().chain(act_map.keys()).copied().collect();
    let mut diffs = 0u64;
    let mut first_detail: Option<String> = None;

    for bn in all_blocks {
        match (exp_map.get(&bn), act_map.get(&bn)) {
            (Some(_), None) => {
                diffs += 1;
                first_detail.get_or_insert_with(|| {
                    format!("block #{bn}: present in expected SHiP deltas but missing in replay")
                });
            }
            (None, Some(_)) => {
                diffs += 1;
                first_detail.get_or_insert_with(|| {
                    format!("block #{bn}: unexpected block emitted in replay SHiP deltas")
                });
            }
            (Some(exp), Some(act)) => {
                if !exp.block_id.eq_ignore_ascii_case(&act.block_id) {
                    diffs += 1;
                    first_detail.get_or_insert_with(|| {
                        format!(
                            "block #{bn}: block_id mismatch (expected {}, actual {})",
                            exp.block_id, act.block_id
                        )
                    });
                }
                if let (Some(exp_wire), Some(act_wire)) = (&exp.ship_bytes_hex, &act.ship_bytes_hex)
                    && !exp_wire.eq_ignore_ascii_case(act_wire)
                {
                    diffs += 1;
                    first_detail.get_or_insert_with(|| {
                        format!(
                            "block #{bn}: Spring SHiP wire table_delta_v0 bytes mismatch (expected {} hex chars, actual {} hex chars)",
                            exp_wire.len(),
                            act_wire.len()
                        )
                    });
                } else if exp.ship_bytes_hex.is_some() != act.ship_bytes_hex.is_some() {
                    diffs += 1;
                    first_detail.get_or_insert_with(|| {
                        format!("block #{bn}: ship_bytes_hex presence mismatch")
                    });
                }
                let max_len = exp.deltas.len().max(act.deltas.len());
                for i in 0..max_len {
                    match (exp.deltas.get(i), act.deltas.get(i)) {
                        (Some(e), Some(a)) if e == a => {}
                        (Some(e), Some(a)) => {
                            diffs += 1;
                            first_detail.get_or_insert_with(|| {
                                format!(
                                    "block #{bn} delta #{i}: mismatch (expected table={} present={} key={}, actual table={} present={} key={})",
                                    e.table, e.present, e.key_hex, a.table, a.present, a.key_hex
                                )
                            });
                        }
                        (Some(e), None) => {
                            diffs += 1;
                            first_detail.get_or_insert_with(|| {
                                format!(
                                    "block #{bn} delta #{i}: missing expected delta table={} key={}",
                                    e.table, e.key_hex
                                )
                            });
                        }
                        (None, Some(a)) => {
                            diffs += 1;
                            first_detail.get_or_insert_with(|| {
                                format!(
                                    "block #{bn} delta #{i}: unexpected extra delta table={} key={}",
                                    a.table, a.key_hex
                                )
                            });
                        }
                        (None, None) => {}
                    }
                }
            }
            (None, None) => {}
        }
    }

    (diffs, first_detail)
}

pub(crate) fn is_http_url(s: &str) -> bool {
    let lower = s.trim().to_ascii_lowercase();
    lower.starts_with("https://") || lower.starts_with("http://")
}

fn sha256_file(path: &Path) -> Result<Checksum256> {
    let file =
        File::open(path).with_context(|| format!("open '{}' for SHA-256", path.display()))?;
    let mut reader = BufReader::new(file);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader
            .read(&mut buf)
            .with_context(|| format!("read '{}' for SHA-256", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest: [u8; 32] = hasher.finalize().into();
    Ok(Checksum256::from_bytes(digest))
}

async fn resolve_snapshot_path(
    cfg: &ReplayConfig,
    disk_guard: &PeriodicDiskGuard,
) -> Result<(PathBuf, Option<TempFileGuard>)> {
    if !is_http_url(&cfg.snapshot) {
        let path = PathBuf::from(&cfg.snapshot);
        anyhow::ensure!(
            path.exists(),
            "snapshot file does not exist: {}",
            path.display()
        );
        if let Some(expected) = cfg.snapshot_sha256 {
            let actual = sha256_file(&path)?;
            if actual != expected {
                bail!("snapshot SHA-256 mismatch: expected {expected}, actual {actual}");
            }
        }
        return Ok((path, None));
    }

    let url = cfg.snapshot.trim();
    let lower = url.to_ascii_lowercase();
    if lower.starts_with("http://") && !cfg.allow_insecure_http {
        bail!(
            "plain http:// snapshot URL rejected (use https:// or pass --allow-insecure-http): {url}"
        );
    }

    let staging_dir = resolve_replay_staging_dir(cfg, false).ok_or_else(|| {
        anyhow!(
            "downloading remote snapshot requires an explicit staging directory (pass --temp-dir / --snapshot-temp-dir, --mdbx-path, or --redb-path)"
        )
    })?;

    let suffix = if lower.ends_with(".zst") {
        ".bin.zst"
    } else if lower.ends_with(".gz") {
        ".bin.gz"
    } else {
        ".bin"
    };
    let mut tmp = create_replay_staging_file(&staging_dir, REPLAY_SNAP_DOWNLOAD_PREFIX, suffix)?;
    let allow_insecure = cfg.allow_insecure_http;
    let redirect_policy = reqwest::redirect::Policy::custom(move |attempt| {
        if attempt.previous().len() >= 10 {
            attempt.error("too many HTTP redirects")
        } else if !allow_insecure && attempt.url().scheme() != "https" {
            attempt.error("refusing HTTPS-to-HTTP redirect downgrade without --allow-insecure-http")
        } else {
            attempt.follow()
        }
    });

    let client = Client::builder()
        .timeout(cfg.timeout)
        .redirect(redirect_policy)
        .user_agent("antelope-rust-replay/0.1")
        .build()
        .context("failed to build HTTP client for snapshot download")?;

    let mut resp = client
        .get(url)
        .send()
        .await
        .with_context(|| format!("GET {url} failed"))?;
    let status = resp.status();
    if !status.is_success() {
        bail!("GET {url} returned HTTP {status}");
    }

    let mut hasher = Sha256::new();
    {
        let mut writer = BufWriter::new(tmp.as_file_mut());
        while let Some(chunk) = resp
            .chunk()
            .await
            .with_context(|| format!("reading snapshot stream from {url}"))?
        {
            disk_guard.check()?;
            hasher.update(&chunk);
            writer.write_all(&chunk)?;
        }
        writer.flush()?;
    }

    if let Some(expected) = cfg.snapshot_sha256 {
        let digest: [u8; 32] = hasher.finalize().into();
        let actual = Checksum256::from_bytes(digest);
        if actual != expected {
            bail!("snapshot SHA-256 mismatch: expected {expected}, actual {actual}");
        }
    }

    let guard = TempFileGuard(tmp.into_temp_path());
    Ok((guard.path().to_path_buf(), Some(guard)))
}

fn collect_replay_output_targets(cfg: &ReplayConfig) -> Vec<DiskGuardTarget> {
    let export_parent = cfg.export_snapshot.as_deref().map(parent_dir_or_dot);
    let deltas_parent = cfg.deltas_out.as_deref().map(parent_dir_or_dot);
    let access_parent = cfg.tx_access_log.as_deref().map(parent_dir_or_dot);
    let report_parent = cfg.json_report.as_deref().map(parent_dir_or_dot);
    let compare_staging = if cfg.compare_snapshot.is_some() && cfg.export_snapshot.is_none() {
        resolve_replay_staging_dir(cfg, true)
    } else {
        None
    };

    let mut entries: Vec<(DiskGuardRole, &Path)> = Vec::new();
    if let Some(p) = cfg.mdbx_path.as_deref() {
        entries.push((DiskGuardRole::State, p));
    }
    if let Some(p) = cfg.redb_path.as_deref() {
        entries.push((DiskGuardRole::State, p));
    }
    if let Some(p) = cfg.temp_dir.as_deref() {
        entries.push((DiskGuardRole::SnapshotTemp, p));
    }
    if let Some(p) = compare_staging.as_deref() {
        entries.push((DiskGuardRole::SnapshotTemp, p));
    }
    if let Some(p) = export_parent.as_deref() {
        entries.push((DiskGuardRole::SnapshotDir, p));
    }
    if let Some(p) = deltas_parent.as_deref() {
        entries.push((DiskGuardRole::DataDir, p));
    }
    if let Some(p) = access_parent.as_deref() {
        entries.push((DiskGuardRole::DataDir, p));
    }
    if let Some(p) = report_parent.as_deref() {
        entries.push((DiskGuardRole::DataDir, p));
    }
    collect_output_targets(&entries)
}

/// Runs the full validating-node snapshot-forward replay CLI workflow, returning the
/// verified [`ReplayReport`] on success.
///
/// If `--compare-snapshot` or `--verify-ship-deltas` detects any discrepancy
/// (`snapshot_diffs > 0 || delta_diffs > 0`), this function still writes `--json-report`
/// (if configured) and prints the summary before returning an `Err` so the CLI exits
/// non-zero while preserving machine-readable diagnostics.
///
/// Applies blocks on the polling thread, which needs an execution-sized stack (PRR-075,
/// see [`crate::exec_stack`]); the `antelope-node` binary provides one, and a smaller
/// thread is reported with a warning once the snapshot's `wasm_config` is known.
pub async fn run_replay(cfg: ReplayConfig) -> Result<ReplayReport> {
    run_replay_with_prober(cfg, Arc::new(OsDiskSpaceProber)).await
}

/// Same as [`run_replay`] using an explicitly resolved startup [`crate::profile_registry::ResolvedProfile`].
pub async fn run_replay_with_profile(
    cfg: ReplayConfig,
    resolved_profile: crate::profile_registry::ResolvedProfile,
) -> Result<ReplayReport> {
    let feature_registry = antelope_chain::ProtocolFeatureRegistry::for_spec(&cfg.spec)?;
    run_replay_with_profile_and_features(cfg, resolved_profile, feature_registry).await
}

/// Same as [`run_replay_with_profile`] using an explicitly constructed startup
/// [`antelope_chain::ProtocolFeatureRegistry`].
pub async fn run_replay_with_profile_and_features(
    cfg: ReplayConfig,
    resolved_profile: crate::profile_registry::ResolvedProfile,
    feature_registry: Arc<antelope_chain::ProtocolFeatureRegistry>,
) -> Result<ReplayReport> {
    anyhow::ensure!(
        resolved_profile.is_spring(),
        "non-Spring profile '{}' requires an explicit startup SnapshotSectionRegistry",
        resolved_profile.profile_id()
    );
    run_replay_with_profile_features_and_snapshot_registry(
        cfg,
        resolved_profile,
        feature_registry,
        antelope_state::SnapshotSectionRegistry::spring(),
    )
    .await
}

/// Same as [`run_replay_with_profile_and_features`] using an explicitly constructed startup
/// [`antelope_state::SnapshotSectionRegistry`].
pub async fn run_replay_with_profile_features_and_snapshot_registry(
    cfg: ReplayConfig,
    resolved_profile: crate::profile_registry::ResolvedProfile,
    feature_registry: Arc<antelope_chain::ProtocolFeatureRegistry>,
    snapshot_registry: Arc<antelope_state::SnapshotSectionRegistry>,
) -> Result<ReplayReport> {
    let check_interval = cfg.disk_guard.check_interval();
    let probe_timeout = cfg.disk_guard.probe_timeout();
    run_replay_inner_with_profile(
        cfg,
        Arc::new(OsDiskSpaceProber),
        resolved_profile,
        feature_registry,
        snapshot_registry,
        check_interval,
        probe_timeout,
        |_| {},
    )
    .await
}

/// Same as [`run_replay`] with an injectable [`DiskSpaceProber`] for deterministic testing.
pub async fn run_replay_with_prober(
    cfg: ReplayConfig,
    prober: Arc<dyn DiskSpaceProber>,
) -> Result<ReplayReport> {
    let resolved_profile =
        crate::profile_registry::ProfileRegistry::builtin_spring_only().resolve_spec(&cfg.spec)?;
    let feature_registry = antelope_chain::ProtocolFeatureRegistry::for_spec(&cfg.spec)?;
    let check_interval = cfg.disk_guard.check_interval();
    let probe_timeout = cfg.disk_guard.probe_timeout();
    run_replay_inner_with_profile(
        cfg,
        prober,
        resolved_profile,
        feature_registry,
        antelope_state::SnapshotSectionRegistry::spring(),
        check_interval,
        probe_timeout,
        |_| {},
    )
    .await
}

#[cfg(test)]
async fn run_replay_inner<F>(
    cfg: ReplayConfig,
    prober: Arc<dyn DiskSpaceProber>,
    check_interval: Duration,
    probe_timeout: Duration,
    after_block: F,
) -> Result<ReplayReport>
where
    F: FnMut(&PeriodicDiskGuard),
{
    let resolved_profile =
        crate::profile_registry::ProfileRegistry::builtin_spring_only().resolve_spec(&cfg.spec)?;
    let feature_registry = antelope_chain::ProtocolFeatureRegistry::for_spec(&cfg.spec)?;
    run_replay_inner_with_profile(
        cfg,
        prober,
        resolved_profile,
        feature_registry,
        antelope_state::SnapshotSectionRegistry::spring(),
        check_interval,
        probe_timeout,
        after_block,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_replay_inner_with_profile<F>(
    cfg: ReplayConfig,
    prober: Arc<dyn DiskSpaceProber>,
    resolved_profile: crate::profile_registry::ResolvedProfile,
    feature_registry: Arc<antelope_chain::ProtocolFeatureRegistry>,
    snapshot_registry: Arc<antelope_state::SnapshotSectionRegistry>,
    check_interval: Duration,
    probe_timeout: Duration,
    after_block: F,
) -> Result<ReplayReport>
where
    F: FnMut(&PeriodicDiskGuard),
{
    cfg.spec.validate().context("invalid chain specification")?;
    resolved_profile.verify_matches_spec(&cfg.spec)?;
    anyhow::ensure!(
        snapshot_registry.profile_id() == resolved_profile.profile_id(),
        "snapshot section registry was built for profile '{}', but the resolved profile is '{}'",
        snapshot_registry.profile_id(),
        resolved_profile.profile_id()
    );
    anyhow::ensure!(
        snapshot_registry.slot_map() == &resolved_profile.slot_map(),
        "snapshot section registry slot map does not match resolved profile '{}'",
        resolved_profile.profile_id()
    );
    cfg.disk_guard.validate()?;
    anyhow::ensure!(
        cfg.chain_id != Checksum256::ZERO,
        "chain_id must not be all zeros"
    );

    if !cfg.allow_chain_id_override && cfg.chain_id != cfg.spec.network.chain_id {
        bail!(
            "chain_id mismatch against ChainSpec '{}': expected {}, got {} (pass --chain-id to override explicitly)",
            cfg.spec.network.name,
            cfg.spec.network.chain_id,
            cfg.chain_id
        );
    }

    // Run bounded disk-space pre-flight BEFORE creating/opening any output files or directories.
    let disk_targets = collect_replay_output_targets(&cfg);
    let disk_guard = PeriodicDiskGuard::start_with_cadence(
        disk_targets,
        prober,
        cfg.disk_guard,
        check_interval,
        probe_timeout,
    )?;

    // Fail fast BEFORE downloading/loading snapshots or opening MDBX/Redb: reject existing
    // files, replay input/output path collisions, or paths inside replay state directories,
    // and atomically create the output file with `create_new(true)` (never truncating).
    let tx_access_writer = match &cfg.tx_access_log {
        Some(path) => Some(TxAccessLogWriter::validate_and_open(&cfg, path)?),
        None => None,
    };

    let expected_identity = resolved_profile.persisted_identity(cfg.chain_id);
    let code_binding = resolved_profile
        .default_code_cache_binding()
        .context("failed deriving replay compiled-code cache binding")?;

    // Strictly read-only block-log identity guard for offline `--blocks-file`:
    // never stamps an unstamped directory, and refuses a stamped block log directory (or sibling
    // `block_identity.bin`) whose chain/profile identity disagrees with `expected_identity` or is
    // corrupt.
    if let Some(ReplaySource::BlocksFile(ref blocks_path)) = cfg.source {
        if blocks_path.is_dir() {
            crate::block_log::BlockLog::verify_identity_read_only(
                blocks_path,
                &expected_identity,
                None,
            )
            .with_context(|| {
                format!(
                    "replay block log identity verification failed at {}",
                    blocks_path.display()
                )
            })?;
        } else if let Some(parent) = blocks_path.parent().filter(|p| !p.as_os_str().is_empty())
            && let Some(found) = crate::block_log::BlockLog::read_persisted_identity(parent)
                .with_context(|| {
                    format!(
                        "replay block log identity sidecar check failed at {}",
                        parent.display()
                    )
                })?
            && let Some(mismatch) = expected_identity.describe_mismatch(&found)
        {
            bail!(
                "replay block source {} sits inside block log directory {} with conflicting persisted identity: {mismatch} (found: {found}; expected: {expected_identity})",
                blocks_path.display(),
                parent.display()
            );
        }
    }

    let (snapshot_path, _snap_tmp_guard) = resolve_snapshot_path(&cfg, &disk_guard).await?;

    let expected_slot_map = resolved_profile.slot_map();
    match cfg.backend {
        ReplayBackendKind::Mem => {
            // PRR-052: long replays must survive historical finality stalls, so reversible
            // blocks spill to a private WAL under an explicit operator directory instead of
            // falling back to OS `/tmp` or hitting the in-memory cap.
            let (limits, _wal_guard) = match cfg.temp_dir.as_deref() {
                Some(dir) => open_scratch_reversible_wal_in(&dir.join(".reversible-wal"))?,
                None => open_scratch_reversible_wal(None)?,
            };
            let mut state = ChainState::new_in_memory(limits);
            state
                .verify_or_stamp_identity_and_activate_slot_map(
                    &expected_identity,
                    &expected_slot_map,
                )
                .context("in-memory replay state identity/slot-map verification failed")?;
            state
                .activate_snapshot_registry(snapshot_registry)
                .context("in-memory replay state snapshot registry activation failed")?;
            run_replay_with_state(
                &cfg,
                &snapshot_path,
                state,
                feature_registry,
                Arc::clone(resolved_profile.ship_registry().tables()),
                resolved_profile.native_action_registry(),
                resolved_profile.action_admission_registry(),
                code_binding,
                tx_access_writer,
                &disk_guard,
                after_block,
            )
            .await
        }
        ReplayBackendKind::Redb => {
            let redb_path = cfg.redb_path.as_ref().ok_or_else(|| {
                anyhow!("--redb-path <PATH> is required when --backend redb is selected")
            })?;
            crate::store_identity::verify_existing_state_db_with_slot_map_read_only(
                ReplayBackendKind::Redb,
                redb_path,
                &expected_identity,
                &expected_slot_map,
                false,
            )?;
            let (limits, _wal_guard) = open_scratch_reversible_wal(Some(redb_path))?;
            let mut state = ChainState::open_redb(redb_path, DurabilityMode::Deferred, limits)
                .with_context(|| format!("failed to open redb state at {}", redb_path.display()))?;
            state
                .verify_or_stamp_identity_and_activate_slot_map(
                    &expected_identity,
                    &expected_slot_map,
                )
                .with_context(|| {
                    format!(
                        "replay redb state identity/slot-map verification failed at {}",
                        redb_path.display()
                    )
                })?;
            state
                .activate_snapshot_registry(snapshot_registry)
                .with_context(|| {
                    format!(
                        "replay redb state snapshot registry activation failed at {}",
                        redb_path.display()
                    )
                })?;
            run_replay_with_state(
                &cfg,
                &snapshot_path,
                state,
                feature_registry,
                Arc::clone(resolved_profile.ship_registry().tables()),
                resolved_profile.native_action_registry(),
                resolved_profile.action_admission_registry(),
                code_binding,
                tx_access_writer,
                &disk_guard,
                after_block,
            )
            .await
        }
        ReplayBackendKind::Mdbx => {
            let mdbx_path = cfg.mdbx_path.as_ref().ok_or_else(|| {
                anyhow!("--mdbx-path <DIR> is required when --backend mdbx is selected")
            })?;
            crate::store_identity::verify_existing_state_db_with_slot_map_read_only(
                ReplayBackendKind::Mdbx,
                mdbx_path,
                &expected_identity,
                &expected_slot_map,
                false,
            )?;
            let mdbx_options = resolved_profile
                .apply_to_mdbx_options(antelope_state::MdbxOptions::default())
                .context("failed applying profile storage options to replay MDBX config")?;
            if !mdbx_path.join("mdbx.dat").is_file() {
                let fresh = ChainState::open_mdbx_with_options(
                    mdbx_path,
                    DurabilityMode::NoMetaSync,
                    mdbx_options,
                    antelope_state::ReversibleLimits::default(),
                )
                .with_context(|| {
                    format!(
                        "failed to initialize fresh mdbx state at {}",
                        mdbx_path.display()
                    )
                })?;
                fresh
                    .verify_or_stamp_identity_and_slot_map(&expected_identity, &expected_slot_map)
                    .with_context(|| {
                        format!(
                            "failed stamping fresh replay mdbx state at {}",
                            mdbx_path.display()
                        )
                    })?;
            }
            let (limits, _wal_guard) = open_scratch_reversible_wal(Some(mdbx_path))?;
            let load_opts = replay_snapshot_load_options(&cfg, Some(mdbx_path))?;
            let t_load = Instant::now();
            let load_summary =
                antelope_state::MdbxBackend::bulk_import_v8_snapshot_into_dir_with_registry(
                    mdbx_path,
                    mdbx_options,
                    SnapshotInput::Path(&snapshot_path),
                    load_opts,
                    Arc::clone(&snapshot_registry),
                )
                .with_context(|| {
                    format!(
                        "failed to bulk-import Spring snapshot from {}",
                        snapshot_path.display()
                    )
                })?;
            disk_guard.check()?;
            let mut state = ChainState::open_mdbx_with_options(
                mdbx_path,
                DurabilityMode::NoMetaSync,
                mdbx_options,
                limits,
            )
            .with_context(|| format!("failed to open mdbx state at {}", mdbx_path.display()))?;
            state
                .verify_or_stamp_identity_and_activate_slot_map(
                    &expected_identity,
                    &expected_slot_map,
                )
                .with_context(|| {
                    format!(
                        "replay mdbx state identity/slot-map verification failed at {}",
                        mdbx_path.display()
                    )
                })?;
            state
                .activate_snapshot_registry(snapshot_registry)
                .with_context(|| {
                    format!(
                        "replay mdbx state snapshot registry activation failed at {}",
                        mdbx_path.display()
                    )
                })?;
            run_replay_with_loaded_state(
                &cfg,
                state,
                feature_registry,
                Arc::clone(resolved_profile.ship_registry().tables()),
                resolved_profile.native_action_registry(),
                resolved_profile.action_admission_registry(),
                code_binding,
                load_summary,
                t_load,
                tx_access_writer,
                &disk_guard,
                after_block,
            )
            .await
        }
    }
}

fn replay_snapshot_load_options(
    cfg: &ReplayConfig,
    state_dir: Option<&Path>,
) -> Result<antelope_state::SnapshotLoadOptions> {
    let sort_mb = cfg
        .snapshot_sort_memory_mb
        .unwrap_or(crate::config::DEFAULT_SNAPSHOT_SORT_MEMORY_MB);
    anyhow::ensure!(
        sort_mb >= crate::config::MIN_SNAPSHOT_SORT_MEMORY_MB,
        "--snapshot-sort-memory-mb must be >= {} (got {sort_mb})",
        crate::config::MIN_SNAPSHOT_SORT_MEMORY_MB
    );
    let sort_memory_bytes = usize::try_from(
        sort_mb
            .checked_mul(1024 * 1024)
            .ok_or_else(|| anyhow!("--snapshot-sort-memory-mb ({sort_mb}) overflows u64"))?,
    )
    .map_err(|_| anyhow!("--snapshot-sort-memory-mb ({sort_mb}) exceeds platform memory"))?;
    let temp_dir = cfg
        .temp_dir
        .as_deref()
        .map(|d| d.join(SNAPSHOT_SORT_TMP_DIR_NAME))
        .or_else(|| state_dir.map(|d| d.join(SNAPSHOT_SORT_TMP_DIR_NAME)));
    Ok(antelope_state::SnapshotLoadOptions {
        sort_memory_bytes,
        temp_dir,
    })
}

/// Lexically resolves `.` and `..` components on an absolute path without requiring the leaf
/// to exist, then canonicalizes the deepest existing ancestor so symlink aliases and platform
/// verbatim prefixes compare consistently across existing inputs and not-yet-created outputs.
fn normalize_path_for_comparison(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    };
    if let Ok(canon) = fs::canonicalize(&abs) {
        return canon;
    }

    let mut lexical = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                let _ = lexical.pop();
            }
            other => lexical.push(other.as_os_str()),
        }
    }

    let mut tail = Vec::new();
    let mut cur = lexical.as_path();
    loop {
        if let Ok(canon) = fs::canonicalize(cur) {
            let mut out = canon;
            for seg in tail.into_iter().rev() {
                out.push(seg);
            }
            return out;
        }
        let Some(name) = cur.file_name() else {
            return lexical;
        };
        tail.push(name.to_os_string());
        let Some(parent) = cur.parent() else {
            return lexical;
        };
        cur = parent;
    }
}

fn normalized_components(path: &Path) -> Vec<String> {
    path.components()
        .map(|c| {
            let s = c.as_os_str().to_string_lossy();
            #[cfg(windows)]
            {
                s.to_ascii_lowercase()
            }
            #[cfg(not(windows))]
            {
                s.into_owned()
            }
        })
        .collect()
}

fn normalized_paths_equal(a: &Path, b: &Path) -> bool {
    normalized_components(a) == normalized_components(b)
}

fn normalized_path_is_inside(path: &Path, dir: &Path) -> bool {
    let p = normalized_components(path);
    let d = normalized_components(dir);
    !d.is_empty() && p.len() >= d.len() && p[..d.len()] == d[..]
}

/// Sibling input/output paths and state/staging directories checked when validating
/// `--mldsa-shadow-capture <FILE>` on `replay` and `shadow`.
pub(crate) struct MldsaShadowCaptureValidationContext<'a> {
    /// Peer input/output file paths that `--mldsa-shadow-capture` must not collide with
    /// (e.g. `--snapshot`, `--tx-access-log`, `--redb-path`, `--deltas-out`).
    pub peer_paths: &'a [(&'static str, &'a Path)],
    /// State or staging root directories that `--mldsa-shadow-capture` must not sit inside
    /// (e.g. `--mdbx-path`, `--temp-dir`).
    pub forbidden_dirs: &'a [(&'static str, &'a Path)],
    /// Internal staging/sort scratch directories that `--mldsa-shadow-capture` must not sit
    /// inside (e.g. `<redb-parent>/.snapshot-sort-tmp`, `.replay-tmp`, `.shadow-downloads`).
    pub scratch_dirs: &'a [PathBuf],
}

/// Validates `--mldsa-shadow-capture <FILE>` using the same path-normalization, peer collision,
/// and state/staging-directory refusal guards as `--tx-access-log`, without creating or modifying
/// the file on disk (zero-disagreement runs never touch the capture path).
pub(crate) fn validate_mldsa_shadow_capture_path(
    path: &Path,
    ctx: &MldsaShadowCaptureValidationContext<'_>,
) -> Result<()> {
    anyhow::ensure!(
        !path.as_os_str().is_empty(),
        "--mldsa-shadow-capture path must not be empty"
    );
    anyhow::ensure!(
        path.file_name().is_some(),
        "--mldsa-shadow-capture ({}) must be a regular file path (not a directory root)",
        path.display()
    );

    let target_norm = normalize_path_for_comparison(path);

    for &(flag, other) in ctx.peer_paths {
        let other_norm = normalize_path_for_comparison(other);
        if normalized_paths_equal(&target_norm, &other_norm) {
            bail!(
                "--mldsa-shadow-capture ({}) must not match {flag} ({})",
                path.display(),
                other.display()
            );
        }
    }

    for &(flag, dir) in ctx.forbidden_dirs {
        let dir_norm = normalize_path_for_comparison(dir);
        if normalized_path_is_inside(&target_norm, &dir_norm) {
            bail!(
                "--mldsa-shadow-capture ({}) must not be placed inside {flag} ({})",
                path.display(),
                dir.display()
            );
        }
    }

    for scratch in ctx.scratch_dirs {
        let scratch_norm = normalize_path_for_comparison(scratch);
        if normalized_path_is_inside(&target_norm, &scratch_norm) {
            bail!(
                "--mldsa-shadow-capture ({}) must not be placed inside staging scratch directory ({})",
                path.display(),
                scratch.display()
            );
        }
    }

    // Never follow an existing symlink or accept an existing directory; existing regular files
    // are allowed because `antelope-crypto` appends bounded JSONL samples on disagreement.
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        bail!(
            "--mldsa-shadow-capture ({}) must be a regular file path (refusing symlink or directory)",
            path.display()
        );
    }

    // Walk up `path.parent()` to the nearest existing ancestor without creating anything on disk:
    // if an existing ancestor is a regular file or dangling symlink, fail fast at startup rather
    // than waiting until the first disagreement write.
    let mut ancestor = path.parent();
    while let Some(cur) = ancestor {
        if cur.as_os_str().is_empty() {
            break;
        }
        match fs::symlink_metadata(cur) {
            Ok(_) => {
                let is_dir = fs::metadata(cur).is_ok_and(|m| m.is_dir());
                anyhow::ensure!(
                    is_dir,
                    "--mldsa-shadow-capture ({}) has non-directory ancestor ({})",
                    path.display(),
                    cur.display()
                );
                break;
            }
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                ancestor = cur.parent();
            }
            Err(err) => {
                return Err(err).with_context(|| {
                    format!(
                        "failed inspecting ancestor directory {} for --mldsa-shadow-capture ({})",
                        cur.display(),
                        path.display()
                    )
                });
            }
        }
    }

    Ok(())
}

struct TxAccessLogWriter {
    path: PathBuf,
    writer: BufWriter<File>,
}

impl TxAccessLogWriter {
    fn validate_and_open(cfg: &ReplayConfig, path: &Path) -> Result<Self> {
        anyhow::ensure!(
            !path.as_os_str().is_empty(),
            "--tx-access-log path must not be empty"
        );

        let target_norm = normalize_path_for_comparison(path);

        // 1. Reject collisions with any other replay input or output path before touching disk.
        let mut peer_paths: Vec<(&'static str, &Path)> = Vec::new();
        if !cfg.snapshot.starts_with("http://") && !cfg.snapshot.starts_with("https://") {
            peer_paths.push(("--snapshot", Path::new(&cfg.snapshot)));
        }
        if let Some(ReplaySource::BlocksFile(p)) = &cfg.source {
            peer_paths.push(("--blocks-file", p.as_path()));
        }
        if let Some(p) = &cfg.compare_snapshot {
            peer_paths.push(("--compare-snapshot", p.as_path()));
        }
        if let Some(p) = &cfg.verify_ship_deltas {
            peer_paths.push(("--verify-ship-deltas", p.as_path()));
        }
        if let Some(p) = &cfg.deltas_out {
            peer_paths.push(("--deltas-out", p.as_path()));
        }
        if let Some(p) = &cfg.export_snapshot {
            peer_paths.push(("--export-snapshot", p.as_path()));
        }
        if let Some(p) = &cfg.json_report {
            peer_paths.push(("--json-report", p.as_path()));
        }
        if let Some(p) = &cfg.redb_path {
            peer_paths.push(("--redb-path", p.as_path()));
        }
        for (flag, other) in peer_paths {
            let other_norm = normalize_path_for_comparison(other);
            if normalized_paths_equal(&target_norm, &other_norm) {
                bail!(
                    "--tx-access-log ({}) must not match {flag} ({})",
                    path.display(),
                    other.display()
                );
            }
        }

        // 2. Reject paths inside the replay's MDBX state directory or internal scratch dirs.
        if let Some(mdbx_dir) = &cfg.mdbx_path {
            let mdbx_norm = normalize_path_for_comparison(mdbx_dir);
            if normalized_path_is_inside(&target_norm, &mdbx_norm) {
                bail!(
                    "--tx-access-log ({}) must not be placed inside --mdbx-path ({})",
                    path.display(),
                    mdbx_dir.display()
                );
            }
        }
        if let Some(temp_dir) = &cfg.temp_dir {
            let temp_norm = normalize_path_for_comparison(temp_dir);
            if normalized_path_is_inside(&target_norm, &temp_norm) {
                bail!(
                    "--tx-access-log ({}) must not be placed inside --temp-dir ({})",
                    path.display(),
                    temp_dir.display()
                );
            }
        }
        if let Some(redb_parent) = cfg
            .redb_path
            .as_deref()
            .and_then(Path::parent)
            .filter(|p| !p.as_os_str().is_empty())
        {
            let sort_tmp = redb_parent.join(SNAPSHOT_SORT_TMP_DIR_NAME);
            let sort_tmp_norm = normalize_path_for_comparison(&sort_tmp);
            if normalized_path_is_inside(&target_norm, &sort_tmp_norm) {
                bail!(
                    "--tx-access-log ({}) must not be placed inside replay scratch directory ({})",
                    path.display(),
                    sort_tmp.display()
                );
            }
        }

        // 3. Refuse to overwrite any existing file or symlink (and enforce atomically with
        //    `create_new(true)` below).
        if fs::symlink_metadata(path).is_ok() {
            bail!(
                "--tx-access-log output file already exists ({}); refusing to overwrite existing files",
                path.display()
            );
        }

        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).with_context(|| {
                format!(
                    "failed creating parent directory for --tx-access-log {}",
                    path.display()
                )
            })?;
        }
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .with_context(|| {
                format!(
                    "failed creating --tx-access-log output file {} (refusing to overwrite existing files)",
                    path.display()
                )
            })?;
        Ok(Self {
            path: path.to_path_buf(),
            writer: BufWriter::new(file),
        })
    }

    fn write_records(&mut self, records: &[TxAccessRecord]) -> Result<()> {
        for rec in records {
            serde_json::to_writer(&mut self.writer, rec).with_context(|| {
                format!(
                    "failed serializing tx access record to {}",
                    self.path.display()
                )
            })?;
            self.writer.write_all(b"\n").with_context(|| {
                format!(
                    "failed writing tx access log newline to {}",
                    self.path.display()
                )
            })?;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<()> {
        self.writer
            .flush()
            .with_context(|| format!("failed flushing --tx-access-log {}", self.path.display()))
    }
}

struct ReplayMetrics {
    blocks_replayed: u64,
    txs_applied: u64,
    tx_exec_us_total: u64,
    actions_executed: u64,
    qcs_verified: u64,
    emitted_deltas: Vec<BlockShipDeltas>,
    tx_access_writer: Option<TxAccessLogWriter>,
}

/// Computes the average actual transaction execution time in microseconds per applied transaction
/// from cumulative transaction execution duration (`0.0` when no transactions were applied).
fn compute_tx_us_avg(tx_exec_us_total: u64, txs_applied: u64) -> f64 {
    if txs_applied > 0 {
        (tx_exec_us_total as f64) / (txs_applied as f64)
    } else {
        0.0
    }
}

/// Accumulates per-block transaction execution time in microseconds into `metrics`.
///
/// Prefers the sum of per-transaction measured `elapsed_us` from `ship_trace_extras` so empty
/// blocks, network latency, and idle time never pollute `tx_us_avg`, falling back to
/// `profile_trx_exec_us` when trace extras are absent on a non-empty block.
fn accumulate_block_tx_exec_us(
    txs_applied: u32,
    trace_elapsed_us: impl IntoIterator<Item = i64>,
    profile_trx_exec_us: u64,
) -> u64 {
    if txs_applied == 0 {
        return 0;
    }
    let mut trace_count = 0usize;
    let mut sum_us = 0u64;
    for us in trace_elapsed_us {
        trace_count += 1;
        sum_us = sum_us.saturating_add(u64::try_from(us).unwrap_or(0));
    }
    if trace_count > 0 {
        sum_us
    } else {
        profile_trx_exec_us
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_replay_with_state<B: FinalizedBackend + Send, F>(
    cfg: &ReplayConfig,
    snapshot_path: &Path,
    mut state: ChainState<B>,
    feature_registry: Arc<antelope_chain::ProtocolFeatureRegistry>,
    ship_table_registry: Arc<antelope_chain::ShipTableRegistry>,
    native_action_registry: Arc<antelope_chain::NativeActionRegistry>,
    action_admission_registry: Arc<antelope_chain::ActionAdmissionRegistry>,
    code_binding: antelope_chain::CodeCacheBinding,
    tx_access_writer: Option<TxAccessLogWriter>,
    disk_guard: &PeriodicDiskGuard,
    after_block: F,
) -> Result<ReplayReport>
where
    F: FnMut(&PeriodicDiskGuard),
{
    let t_load = Instant::now();
    let state_dir = cfg
        .redb_path
        .as_deref()
        .and_then(Path::parent)
        .filter(|p| !p.as_os_str().is_empty());
    let load_opts = replay_snapshot_load_options(cfg, state_dir)?;
    let load_summary = state
        .load_from_v8_snapshot_with_options(SnapshotInput::Path(snapshot_path), load_opts)
        .with_context(|| {
            format!(
                "failed to load Spring snapshot from {}",
                snapshot_path.display()
            )
        })?;
    disk_guard.check()?;
    run_replay_with_loaded_state(
        cfg,
        state,
        feature_registry,
        ship_table_registry,
        native_action_registry,
        action_admission_registry,
        code_binding,
        load_summary,
        t_load,
        tx_access_writer,
        disk_guard,
        after_block,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_replay_with_loaded_state<B: FinalizedBackend + Send, F>(
    cfg: &ReplayConfig,
    state: ChainState<B>,
    feature_registry: Arc<antelope_chain::ProtocolFeatureRegistry>,
    ship_table_registry: Arc<antelope_chain::ShipTableRegistry>,
    native_action_registry: Arc<antelope_chain::NativeActionRegistry>,
    action_admission_registry: Arc<antelope_chain::ActionAdmissionRegistry>,
    code_binding: antelope_chain::CodeCacheBinding,
    load_summary: antelope_state::SnapshotLoadSummary,
    t_load: Instant,
    tx_access_writer: Option<TxAccessLogWriter>,
    disk_guard: &PeriodicDiskGuard,
    after_block: F,
) -> Result<ReplayReport>
where
    F: FnMut(&PeriodicDiskGuard),
{
    let snapshot_block_num = load_summary
        .head_block_num
        .ok_or_else(|| anyhow!("snapshot missing block_state head block number"))?;

    // Verify `global_property_object.chain_id` against configured chain_id!
    if let Some(gp) = state.get_global_property()? {
        let snap_cid = Checksum256::from_bytes(gp.chain_id);
        if snap_cid != Checksum256::ZERO && snap_cid != cfg.chain_id {
            bail!(
                "snapshot chain_id mismatch: expected {}, snapshot global_property_object has {}",
                cfg.chain_id,
                snap_cid
            );
        }
    }

    // PRR-075: blocks are applied on this thread; flag a stack too small for the
    // snapshot's `wasm_config` (the engine would fall back to the wasmi interpreter).
    let active_wasm_cfg = crate::exec_stack::active_wasm_config(&state)?
        .unwrap_or(antelope_wasm_frontend::WasmConfig::SPRING_DEFAULT);
    crate::exec_stack::warn_if_current_thread_stack_short("replay", &active_wasm_cfg);

    println!(
        "antelope-node replay: loaded v{} snapshot head={} ({} rows, {} sections) into {} backend (engine={}) in {:.2}s",
        load_summary.version,
        snapshot_block_num,
        load_summary.total_rows_loaded,
        load_summary.standard_sections_loaded,
        cfg.backend.as_str(),
        cfg.engine.as_str(),
        t_load.elapsed().as_secs_f64(),
    );

    if let Some(end) = cfg.end_block
        && end < snapshot_block_num
    {
        bail!("--end-block {end} precedes snapshot head block {snapshot_block_num}");
    }

    let mut ctrl = ReplayController::new(
        cfg,
        state,
        &active_wasm_cfg,
        feature_registry,
        ship_table_registry,
        native_action_registry,
        action_admission_registry,
        code_binding,
        None,
    )?;
    // PRR-054: this mode writes no block log (blocks come from an external source and the state
    // is a scratch copy of the snapshot), so there is no block-log-before-state ordering to
    // enforce: the controller keeps its default in-line LIB commits (`set_defer_lib_commit`
    // stays `false`). Only the node runtime, which owns a block log, defers them.

    // Ensure target block count check is honored cleanly even when 0 blocks requested.
    let zero_blocks_requested =
        cfg.max_blocks == Some(0) || cfg.end_block == Some(snapshot_block_num);

    if !zero_blocks_requested && cfg.source.is_none() {
        bail!(
            "one block input source is required (--blocks-file, --p2p-peer, or --rpc) unless --max-blocks 0"
        );
    }

    let mut metrics = ReplayMetrics {
        blocks_replayed: 0,
        txs_applied: 0,
        tx_exec_us_total: 0,
        actions_executed: 0,
        qcs_verified: 0,
        emitted_deltas: Vec::new(),
        tx_access_writer,
    };

    let t_replay = Instant::now();
    if !zero_blocks_requested {
        match cfg.source.as_ref() {
            Some(ReplaySource::BlocksFile(path)) => {
                replay_from_blocks_file(path, &mut ctrl, &mut metrics, disk_guard, after_block)?;
            }
            Some(ReplaySource::P2pPeer(peer)) => {
                replay_from_p2p(peer, &mut ctrl, &mut metrics, disk_guard, after_block).await?;
            }
            Some(ReplaySource::Rpc(url)) => {
                replay_from_rpc(url, &mut ctrl, &mut metrics, disk_guard, after_block).await?;
            }
            None => unreachable!(),
        }
    }
    let elapsed_s = t_replay.elapsed().as_secs_f64();
    let safe_elapsed = elapsed_s.max(1e-6);
    let blk_per_s = if metrics.blocks_replayed > 0 {
        (metrics.blocks_replayed as f64) / safe_elapsed
    } else {
        0.0
    };
    let tx_us_avg = compute_tx_us_avg(metrics.tx_exec_us_total, metrics.txs_applied);

    // Flush streaming `--tx-access-log` output (fail closed on write/flush error).
    if let Some(writer) = metrics.tx_access_writer.as_mut() {
        writer.flush()?;
    }

    // Flush finalized backend before snapshot export / report.
    ctrl.state()?.backend().sync()?;

    // Layer 4: Emit `--deltas-out` and verify `--verify-ship-deltas`.
    if let Some(deltas_path) = &cfg.deltas_out {
        disk_guard.check()?;
        write_ship_deltas_ndjson(deltas_path, &metrics.emitted_deltas)?;
    }

    let (delta_diffs, first_delta_err) = if let Some(expected_path) = &cfg.verify_ship_deltas {
        let expected = read_ship_deltas_file(expected_path)?;
        compare_ship_deltas(&expected, &metrics.emitted_deltas)
    } else {
        (0, None)
    };

    // Layer 5: Export post-replay Spring v8 snapshot & run canonical 25-section comparison.
    let mut exported_snapshot_path: Option<String> = None;
    let mut exported_snapshot_sha256: Option<String> = None;
    let mut tmp_export_guard: Option<TempFileGuard> = None;
    if cfg.export_snapshot.is_some() || cfg.compare_snapshot.is_some() {
        ctrl.validate_export_head()?;
    }

    let compare_candidate_path: Option<PathBuf> = if let Some(out_path) = &cfg.export_snapshot {
        disk_guard.check()?;
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let exp = ctrl
            .state()?
            .export_to_v8_snapshot_file(out_path)
            .with_context(|| {
                format!(
                    "failed exporting post-replay v8 snapshot to {}",
                    out_path.display()
                )
            })?;
        exported_snapshot_path = Some(out_path.display().to_string());
        exported_snapshot_sha256 = Some(exp.uncompressed_sha256.to_string());
        Some(out_path.clone())
    } else if cfg.compare_snapshot.is_some() {
        disk_guard.check()?;
        let staging_dir = resolve_replay_staging_dir(cfg, true).ok_or_else(|| {
            anyhow!(
                "--compare-snapshot temporary export requires an explicit staging directory (pass --temp-dir / --snapshot-temp-dir, --mdbx-path, or --redb-path)"
            )
        })?;
        let mut tmp =
            create_replay_staging_file(&staging_dir, REPLAY_COMPARE_EXPORT_PREFIX, ".bin")?;
        let tmp_display = tmp.path().display().to_string();
        {
            let mut writer = BufWriter::new(tmp.as_file_mut());
            let _exp = ctrl
                .state()?
                .export_to_v8_snapshot_writer(&mut writer)
                .with_context(|| {
                    format!("failed exporting temporary v8 snapshot to {tmp_display}")
                })?;
            writer.flush()?;
        }
        let guard = TempFileGuard(tmp.into_temp_path());
        let p = guard.path().to_path_buf();
        tmp_export_guard = Some(guard);
        Some(p)
    } else {
        None
    };

    let mut snapshot_diffs = 0u64;
    let mut first_snap_err: Option<String> = None;
    if let (Some(expected_snap), Some(actual_snap)) =
        (&cfg.compare_snapshot, &compare_candidate_path)
    {
        let opts = CompareOptions {
            normalize_by_id_order: true,
            strict_code_meta: cfg.strict_code_meta,
            allow_unknown_sections: true,
            allow_trailing_bytes: true,
            require_all_25_sections: true,
            ..CompareOptions::default()
        };
        let diff_report = compare_snapshots(
            SnapshotSource::Path(expected_snap),
            SnapshotSource::Path(actual_snap),
            opts,
        )
        .with_context(|| {
            format!(
                "Layer 5 snapshot comparison failed ({} vs {})",
                expected_snap.display(),
                actual_snap.display()
            )
        })?;
        if !diff_report.is_equivalent() {
            snapshot_diffs =
                (diff_report.diffs.len() + diff_report.unknown_section_diffs.len()).max(1) as u64;
            if let Some(d) = diff_report.diffs.first() {
                first_snap_err = Some(format!(
                    "section {}: {}",
                    d.section.section_name(),
                    d.first_mismatch
                ));
            } else if let Some(u) = diff_report.unknown_section_diffs.first() {
                first_snap_err = Some(format!("unknown section {}: {}", u.name, u.detail));
            }
        }
    }
    drop(tmp_export_guard);

    let head = ctrl.head()?;
    let report = ReplayReport {
        network: cfg.spec.network.name.clone(),
        chain_id: cfg.chain_id.to_string(),
        backend: cfg.backend.as_str().to_owned(),
        engine: cfg.engine.as_str().to_owned(),
        source: cfg
            .source
            .as_ref()
            .map_or("none", ReplaySource::kind_label)
            .to_owned(),
        snapshot_block_num,
        blocks_replayed: metrics.blocks_replayed,
        txs_applied: metrics.txs_applied,
        actions_executed: metrics.actions_executed,
        qcs_verified: metrics.qcs_verified,
        head_block_num: head.block_num,
        head_block_id: head.block_id.to_string(),
        lib_final: head.last_irreversible_block_num,
        elapsed_s,
        blk_per_s,
        tx_us_avg,
        snapshot_diffs,
        strict_code_meta: cfg.strict_code_meta,
        delta_diffs,
        exported_snapshot_path,
        exported_snapshot_sha256,
    };

    println!(
        "antelope-node replay SUMMARY: network={} backend={} engine={} source={} blocks={} txs={} actions={} qcs={} head={} lib={} elapsed={:.3}s rate={:.1} blk/s tx_us_avg={:.1} snap_diffs={} strict_code_meta={} delta_diffs={}",
        report.network,
        report.backend,
        report.engine,
        report.source,
        report.blocks_replayed,
        report.txs_applied,
        report.actions_executed,
        report.qcs_verified,
        report.head_block_num,
        report.lib_final,
        report.elapsed_s,
        report.blk_per_s,
        report.tx_us_avg,
        report.snapshot_diffs,
        report.strict_code_meta,
        report.delta_diffs,
    );

    if let Some(report_path) = &cfg.json_report {
        disk_guard.check()?;
        if let Some(parent) = report_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(&report)?;
        fs::write(report_path, json)
            .with_context(|| format!("failed to write JSON report to {}", report_path.display()))?;
    }

    if snapshot_diffs > 0 {
        bail!(
            "Layer 5 snapshot comparison FAILED with {snapshot_diffs} section diff(s): {}",
            first_snap_err.unwrap_or_else(|| "see diff report".to_owned())
        );
    }
    if delta_diffs > 0 {
        bail!(
            "Layer 4 SHiP delta verification FAILED with {delta_diffs} diff(s): {}",
            first_delta_err.unwrap_or_else(|| "see delta report".to_owned())
        );
    }

    Ok(report)
}

fn should_stop(cfg: &ReplayConfig, head_block_num: u32, blocks_replayed: u64) -> bool {
    if let Some(max) = cfg.max_blocks
        && blocks_replayed >= max
    {
        return true;
    }
    if let Some(end) = cfg.end_block
        && head_block_num >= end
    {
        return true;
    }
    false
}

fn replay_from_blocks_file<B: FinalizedBackend + Send, F>(
    path: &Path,
    ctrl: &mut ReplayController<'_, B>,
    metrics: &mut ReplayMetrics,
    disk_guard: &PeriodicDiskGuard,
    mut after_block: F,
) -> Result<()>
where
    F: FnMut(&PeriodicDiskGuard),
{
    let cfg = ctrl.cfg;
    let blocks = read_blocks_file(path)?;
    let mut head = ctrl.head()?;
    for raw in blocks {
        if should_stop(cfg, head.block_num, metrics.blocks_replayed) {
            break;
        }
        disk_guard.check()?;
        head = ctrl.apply(&raw, metrics)?;
        after_block(disk_guard);
    }
    if let Some(end) = cfg.end_block
        && head.block_num < end
        && cfg
            .max_blocks
            .is_none_or(|max| metrics.blocks_replayed < max)
    {
        bail!(
            "blocks file {} ended at block #{} before requested --end-block {end}",
            path.display(),
            head.block_num
        );
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ReplayHeadState {
    lib_num: u32,
    lib_id: Checksum256,
    head_num: u32,
    head_id: Checksum256,
}

fn current_replay_head_state<B: FinalizedBackend + Send>(
    ctrl: &ReplayController<'_, B>,
) -> Result<ReplayHeadState> {
    let head = ctrl.head()?;
    let (lib_num, lib_id) = ctrl.handshake_lib()?;
    Ok(ReplayHeadState {
        lib_num,
        lib_id,
        head_num: head.block_num,
        head_id: head.block_id,
    })
}

enum ReplayOutbound {
    TimeReply(TimeMessage),
    SendHandshake(ReplayHeadState),
    SyncRequest { start: u32, end: u32 },
}

#[derive(Debug)]
enum ReplayInbound {
    SignedBlock(Box<SignedBlock>),
    Handshake { peer_head: u32 },
    ChainSize { lib_num: u32 },
    GoAway(GoAwayMessage),
    Fatal(anyhow::Error),
    Transient(P2pError),
}

async fn send_inbound_or_shutdown(
    inbound_tx: &mpsc::Sender<ReplayInbound>,
    shutdown_rx: &mut watch::Receiver<bool>,
    msg: ReplayInbound,
) -> bool {
    if *shutdown_rx.borrow() {
        return false;
    }
    let permit = loop {
        tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    return false;
                }
            }
            res = inbound_tx.reserve() => match res {
                Ok(permit) => break permit,
                Err(_) => return false,
            },
        }
    };
    permit.send(msg);
    true
}

/// Full-duplex P2P session transport for `antelope-node replay`, decoupled from synchronous
/// block execution (`ctrl.apply()`).
///
/// Dedicated reader and writer tasks answer incoming `time_message` pings and
/// `handshake_message` heartbeat probes promptly and emit periodic `time_message` keepalive
/// pings every `keepalive_interval` even while the main replay loop is busy applying heavy
/// blocks. Unlike live-tip shadowing, inbound `SignedBlock` delivery uses bounded channel
/// backpressure rather than dropping frames so no block in a `sync_request` batch is ever lost.
struct ReplayP2pTransport {
    head_tx: watch::Sender<ReplayHeadState>,
    ctrl_tx: mpsc::Sender<ReplayOutbound>,
    inbound_rx: mpsc::Receiver<ReplayInbound>,
    writer_dead_rx: Option<oneshot::Receiver<P2pError>>,
    shutdown_tx: watch::Sender<bool>,
    reader_task: Option<JoinHandle<()>>,
    writer_task: Option<JoinHandle<()>>,
}

impl ReplayP2pTransport {
    fn spawn(
        client: P2pClient,
        chain_id: Checksum256,
        peer_addr: String,
        initial_head: ReplayHeadState,
        io_timeout: Duration,
        keepalive_interval: Duration,
    ) -> Self {
        Self::spawn_with_capacity(
            client,
            chain_id,
            peer_addr,
            initial_head,
            io_timeout,
            keepalive_interval,
            MAX_P2P_PENDING_BLOCKS,
        )
    }

    fn spawn_with_capacity(
        client: P2pClient,
        chain_id: Checksum256,
        peer_addr: String,
        initial_head: ReplayHeadState,
        io_timeout: Duration,
        keepalive_interval: Duration,
        inbound_capacity: usize,
    ) -> Self {
        let inbound_capacity = inbound_capacity.max(1);
        let keepalive_interval = keepalive_interval.max(Duration::from_millis(1));
        let (mut rx_half, mut tx_half) = client.into_split();
        let (head_tx, head_rx) = watch::channel(initial_head);
        let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<ReplayOutbound>(64);
        let (inbound_tx, inbound_rx) = mpsc::channel::<ReplayInbound>(inbound_capacity);
        let (shutdown_tx, mut writer_shutdown) = watch::channel(false);
        let mut reader_shutdown = shutdown_tx.subscribe();
        let (writer_dead_tx, writer_dead_rx) = oneshot::channel::<P2pError>();
        let writer_shutdown_signal = shutdown_tx.clone();

        let writer_task = tokio::spawn(async move {
            let mut keepalive = tokio::time::interval(keepalive_interval);
            keepalive.set_missed_tick_behavior(MissedTickBehavior::Delay);
            // Consume the immediate 0ms tick so the first ping fires after one interval.
            keepalive.tick().await;

            let err_opt: Option<P2pError> = loop {
                tokio::select! {
                    biased;
                    changed = writer_shutdown.changed() => {
                        if changed.is_err() || *writer_shutdown.borrow() {
                            break None;
                        }
                    }
                    ctrl = ctrl_rx.recv() => match ctrl {
                        Some(ReplayOutbound::TimeReply(tm)) => {
                            if let Err(e) = tx_half.send_time_reply(&tm, io_timeout).await {
                                break Some(e);
                            }
                        }
                        Some(ReplayOutbound::SendHandshake(hs)) => {
                            if let Err(e) = tx_half
                                .send_handshake(
                                    chain_id,
                                    hs.lib_num,
                                    hs.lib_id,
                                    hs.head_num,
                                    hs.head_id,
                                    io_timeout,
                                )
                                .await
                            {
                                break Some(e);
                            }
                        }
                        Some(ReplayOutbound::SyncRequest { start, end }) => {
                            if let Err(e) = tx_half.request_sync_blocks(start, end, io_timeout).await {
                                break Some(e);
                            }
                        }
                        None => break None,
                    },
                    _ = keepalive.tick() => {
                        if let Err(e) = tx_half.send_time_ping(io_timeout).await {
                            break Some(e);
                        }
                    }
                }
            };

            if let Some(err) = err_opt {
                // Deliver the specific writer error before waking the reader shutdown watch so
                // consumers observing channel close always recover the underlying P2pError.
                let _ = writer_dead_tx.send(err);
                let _ = writer_shutdown_signal.send(true);
            }
        });

        let ctrl_tx_reader = ctrl_tx.clone();
        let reader_task = tokio::spawn(async move {
            loop {
                let msg_res = tokio::select! {
                    biased;
                    changed = reader_shutdown.changed() => {
                        if changed.is_err() || *reader_shutdown.borrow() {
                            break;
                        }
                        continue;
                    }
                    res = rx_half.recv_message_with_raw(io_timeout) => res,
                };

                match msg_res {
                    Ok((NetMessage::Time(tm), _)) => {
                        // Peer-initiated ping (`org == 0 && xmt != 0`): reply promptly so Spring
                        // keeps the connection fresh. Pongs (`org != 0`) answer our own periodic
                        // keepalive pings and must NOT be bounced back.
                        if tm.xmt != 0
                            && tm.org == 0
                            && matches!(
                                ctrl_tx_reader.try_send(ReplayOutbound::TimeReply(tm)),
                                Err(mpsc::error::TrySendError::Closed(_))
                            )
                        {
                            let _ = inbound_tx.try_send(ReplayInbound::Transient(P2pError::Closed));
                            break;
                        }
                    }
                    Ok((NetMessage::Handshake(hs), _)) => {
                        if hs.chain_id != chain_id {
                            let _ = send_inbound_or_shutdown(
                                &inbound_tx,
                                &mut reader_shutdown,
                                ReplayInbound::Fatal(anyhow!(
                                    "peer {peer_addr} re-handshake chain_id mismatch: expected {chain_id}, got {}",
                                    hs.chain_id
                                )),
                            )
                            .await;
                            break;
                        }
                        // Spring sends a `handshake_message` as its 10s heartbeat probe when we
                        // send no blocks; reply promptly with our current head/LIB/time so
                        // Spring never disconnects us with `heartbeat timed out`.
                        let cur = *head_rx.borrow();
                        if matches!(
                            ctrl_tx_reader.try_send(ReplayOutbound::SendHandshake(cur)),
                            Err(mpsc::error::TrySendError::Closed(_))
                        ) {
                            let _ = inbound_tx.try_send(ReplayInbound::Transient(P2pError::Closed));
                            break;
                        }
                        if !send_inbound_or_shutdown(
                            &inbound_tx,
                            &mut reader_shutdown,
                            ReplayInbound::Handshake {
                                peer_head: hs.fork_db_head_num,
                            },
                        )
                        .await
                        {
                            break;
                        }
                    }
                    Ok((NetMessage::SignedBlock(sb), _)) => {
                        // Never drop blocks when the channel is full: apply bounded backpressure
                        // to pause TCP reads while `writer_task` keeps sending periodic keepalives.
                        if !send_inbound_or_shutdown(
                            &inbound_tx,
                            &mut reader_shutdown,
                            ReplayInbound::SignedBlock(sb),
                        )
                        .await
                        {
                            break;
                        }
                    }
                    Ok((NetMessage::GoAway(ga), _)) => {
                        let _ = send_inbound_or_shutdown(
                            &inbound_tx,
                            &mut reader_shutdown,
                            ReplayInbound::GoAway(ga),
                        )
                        .await;
                        break;
                    }
                    Ok((NetMessage::ChainSize(cs), _)) => {
                        if !send_inbound_or_shutdown(
                            &inbound_tx,
                            &mut reader_shutdown,
                            ReplayInbound::ChainSize {
                                lib_num: cs.last_irreversible_block_num,
                            },
                        )
                        .await
                        {
                            break;
                        }
                    }
                    Ok((_, _)) => {}
                    Err(P2pError::GoAway { reason, detail }) => {
                        let _ = send_inbound_or_shutdown(
                            &inbound_tx,
                            &mut reader_shutdown,
                            ReplayInbound::Fatal(anyhow!(
                                "peer {peer_addr} sent go_away: {reason:?} ({detail})"
                            )),
                        )
                        .await;
                        break;
                    }
                    Err(e @ (P2pError::Closed | P2pError::Io(_) | P2pError::Timeout(_))) => {
                        let _ = send_inbound_or_shutdown(
                            &inbound_tx,
                            &mut reader_shutdown,
                            ReplayInbound::Transient(e),
                        )
                        .await;
                        break;
                    }
                    Err(e) => {
                        let _ = send_inbound_or_shutdown(
                            &inbound_tx,
                            &mut reader_shutdown,
                            ReplayInbound::Fatal(
                                anyhow::Error::from(e)
                                    .context(format!("P2P recv error from {peer_addr}")),
                            ),
                        )
                        .await;
                        break;
                    }
                }
            }
        });

        Self {
            head_tx,
            ctrl_tx,
            inbound_rx,
            writer_dead_rx: Some(writer_dead_rx),
            shutdown_tx,
            reader_task: Some(reader_task),
            writer_task: Some(writer_task),
        }
    }

    fn update_head(&self, head: ReplayHeadState) {
        self.head_tx.send_replace(head);
    }

    async fn request_sync_blocks(
        &mut self,
        start: u32,
        end: u32,
    ) -> std::result::Result<(), P2pError> {
        self.ctrl_tx
            .send(ReplayOutbound::SyncRequest { start, end })
            .await
            .map_err(|_| self.take_writer_error())
    }

    async fn send_handshake(&mut self, head: ReplayHeadState) -> std::result::Result<(), P2pError> {
        self.head_tx.send_replace(head);
        self.ctrl_tx
            .send(ReplayOutbound::SendHandshake(head))
            .await
            .map_err(|_| self.take_writer_error())
    }

    async fn recv_event(&mut self) -> ReplayInbound {
        // Drain already-decoded frames first so trailing blocks delivered right before a peer
        // disconnects are still consumed cleanly.
        if let Ok(evt) = self.inbound_rx.try_recv() {
            return evt;
        }
        if let Some(writer_dead_rx) = self.writer_dead_rx.as_mut() {
            tokio::select! {
                biased;
                writer_err = writer_dead_rx => {
                    self.writer_dead_rx = None;
                    ReplayInbound::Transient(writer_err.unwrap_or(P2pError::Closed))
                }
                maybe_evt = self.inbound_rx.recv() => match maybe_evt {
                    Some(evt) => evt,
                    None => ReplayInbound::Transient(self.take_writer_error()),
                },
            }
        } else {
            self.inbound_rx
                .recv()
                .await
                .unwrap_or(ReplayInbound::Transient(P2pError::Closed))
        }
    }

    fn take_writer_error(&mut self) -> P2pError {
        self.writer_dead_rx
            .take()
            .and_then(|mut rx| rx.try_recv().ok())
            .unwrap_or(P2pError::Closed)
    }

    fn stop(&self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = &self.reader_task {
            handle.abort();
        }
        if let Some(handle) = &self.writer_task {
            handle.abort();
        }
    }

    async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        let graceful = Duration::from_millis(50);
        if let Some(mut handle) = self.reader_task.take()
            && tokio::time::timeout(graceful, &mut handle).await.is_err()
        {
            handle.abort();
            let _ = handle.await;
        }
        if let Some(mut handle) = self.writer_task.take()
            && tokio::time::timeout(graceful, &mut handle).await.is_err()
        {
            handle.abort();
            let _ = handle.await;
        }
    }

    #[cfg(test)]
    fn tasks_finished(&self) -> bool {
        self.reader_task
            .as_ref()
            .is_none_or(JoinHandle::is_finished)
            && self
                .writer_task
                .as_ref()
                .is_none_or(JoinHandle::is_finished)
    }
}

impl Drop for ReplayP2pTransport {
    fn drop(&mut self) {
        self.stop();
    }
}

async fn replay_from_p2p<B: FinalizedBackend + Send, F>(
    peer_addr: &str,
    ctrl: &mut ReplayController<'_, B>,
    metrics: &mut ReplayMetrics,
    disk_guard: &PeriodicDiskGuard,
    after_block: F,
) -> Result<()>
where
    F: FnMut(&PeriodicDiskGuard),
{
    replay_from_p2p_with_keepalive(
        peer_addr,
        ctrl,
        metrics,
        disk_guard,
        P2P_KEEPALIVE_INTERVAL,
        after_block,
    )
    .await
}

async fn replay_from_p2p_with_keepalive<B: FinalizedBackend + Send, F>(
    peer_addr: &str,
    ctrl: &mut ReplayController<'_, B>,
    metrics: &mut ReplayMetrics,
    disk_guard: &PeriodicDiskGuard,
    keepalive_interval: Duration,
    mut after_block: F,
) -> Result<()>
where
    F: FnMut(&PeriodicDiskGuard),
{
    const MAX_P2P_RECONNECTS: usize = 5;
    let cfg = ctrl.cfg;
    let mut consecutive_disconnects = 0usize;

    while !should_stop(cfg, ctrl.head()?.block_num, metrics.blocks_replayed) {
        disk_guard.check()?;
        let blocks_before_session = metrics.blocks_replayed;
        match replay_from_p2p_session(
            peer_addr,
            ctrl,
            metrics,
            disk_guard,
            keepalive_interval,
            &mut after_block,
        )
        .await
        {
            Ok(()) => return Ok(()),
            Err(P2pSessionErr::Transient(err)) => {
                if metrics.blocks_replayed > blocks_before_session {
                    consecutive_disconnects = 0;
                }
                consecutive_disconnects += 1;
                let height = ctrl.head()?.block_num;
                if consecutive_disconnects > MAX_P2P_RECONNECTS {
                    return Err(err).with_context(|| {
                        format!(
                            "P2P recv error from {peer_addr} after {} replayed blocks (head={}) and {MAX_P2P_RECONNECTS} reconnect attempts",
                            metrics.blocks_replayed,
                            height
                        )
                    });
                }
                eprintln!(
                    "antelope-node replay: P2P peer {peer_addr} disconnected ({err}) at head=#{}, reconnecting ({consecutive_disconnects}/{MAX_P2P_RECONNECTS})...",
                    height
                );
                tokio::time::sleep(Duration::from_millis(250 * consecutive_disconnects as u64))
                    .await;
            }
            Err(P2pSessionErr::Fatal(err)) => return Err(err),
        }
    }
    Ok(())
}

enum P2pSessionErr {
    Transient(P2pError),
    Fatal(anyhow::Error),
}

async fn replay_from_p2p_session<B: FinalizedBackend + Send, F>(
    peer_addr: &str,
    ctrl: &mut ReplayController<'_, B>,
    metrics: &mut ReplayMetrics,
    disk_guard: &PeriodicDiskGuard,
    keepalive_interval: Duration,
    after_block: &mut F,
) -> std::result::Result<(), P2pSessionErr>
where
    F: FnMut(&PeriodicDiskGuard),
{
    let cfg = ctrl.cfg;
    let is_reconnect = metrics.blocks_replayed > 0;
    let map_connect_err = |e: P2pError, ctx: String| match e {
        e @ (P2pError::Closed | P2pError::Io(_) | P2pError::Timeout(_)) if is_reconnect => {
            P2pSessionErr::Transient(e)
        }
        other => P2pSessionErr::Fatal(anyhow::Error::from(other).context(ctx)),
    };

    let mut client = P2pClient::connect(peer_addr, cfg.chain_id, cfg.timeout, cfg.max_frame_bytes)
        .await
        .map_err(|e| map_connect_err(e, format!("failed to connect P2P peer {peer_addr}")))?;

    let initial_head = current_replay_head_state(ctrl).map_err(P2pSessionErr::Fatal)?;
    let head = ctrl.head().map_err(P2pSessionErr::Fatal)?;

    let peer_hs = client
        .handshake(
            cfg.chain_id,
            initial_head.lib_num,
            initial_head.lib_id,
            initial_head.head_num,
            initial_head.head_id,
            cfg.timeout,
        )
        .await
        .map_err(|e| map_connect_err(e, format!("P2P handshake failed with {peer_addr}")))?;

    let peer_head = peer_hs.fork_db_head_num;
    println!(
        "antelope-node replay: P2P handshake OK peer={} agent='{}' proto_v={} peer_head={} peer_lib={}",
        peer_addr,
        peer_hs.agent,
        peer_hs.protocol_version(),
        peer_head,
        peer_hs.fork_db_root_num,
    );

    let effective_keepalive =
        keepalive_interval.min((cfg.timeout / 2).max(Duration::from_millis(50)));
    let mut transport = ReplayP2pTransport::spawn(
        client,
        cfg.chain_id,
        peer_addr.to_owned(),
        initial_head,
        cfg.timeout,
        effective_keepalive,
    );

    let res = run_replay_p2p_session_loop(
        peer_addr,
        ctrl,
        metrics,
        disk_guard,
        after_block,
        &mut transport,
        head,
        peer_head,
    )
    .await;
    transport.shutdown().await;
    res
}

#[allow(clippy::too_many_arguments)]
async fn run_replay_p2p_session_loop<B: FinalizedBackend + Send, F>(
    peer_addr: &str,
    ctrl: &mut ReplayController<'_, B>,
    metrics: &mut ReplayMetrics,
    disk_guard: &PeriodicDiskGuard,
    after_block: &mut F,
    transport: &mut ReplayP2pTransport,
    mut head: antelope_chain::HeadState,
    mut peer_head: u32,
) -> std::result::Result<(), P2pSessionErr>
where
    F: FnMut(&PeriodicDiskGuard),
{
    let cfg = ctrl.cfg;
    let batch_size = cfg.sync_batch_size.clamp(1, DEFAULT_SYNC_BATCH_SIZE * 4);
    let mut pending: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
    let mut inflight_end: u32 = 0;

    let compute_batch =
        |head_num: u32, current_peer_head: u32, replayed: u64| -> Option<(u32, u32)> {
            let mut count = batch_size;
            if let Some(max) = cfg.max_blocks {
                let rem = max.saturating_sub(replayed);
                if rem == 0 {
                    return None;
                }
                count = count.min(u32::try_from(rem).unwrap_or(u32::MAX));
            }
            let start = head_num.saturating_add(1);
            let mut end = start.saturating_add(count.saturating_sub(1));
            if let Some(target_end) = cfg.end_block {
                if start > target_end {
                    return None;
                }
                end = end.min(target_end);
            }
            if start > current_peer_head {
                return None;
            }
            end = end.min(current_peer_head);
            Some((start, end))
        };

    if let Some((start, end)) = compute_batch(head.block_num, peer_head, metrics.blocks_replayed) {
        transport
            .request_sync_blocks(start, end)
            .await
            .map_err(P2pSessionErr::Transient)?;
        inflight_end = end;
    }

    while !should_stop(cfg, head.block_num, metrics.blocks_replayed) {
        disk_guard
            .check()
            .map_err(|t| P2pSessionErr::Fatal(t.into()))?;

        match transport.recv_event().await {
            ReplayInbound::SignedBlock(sb) => {
                let bnum = sb.block_num();
                if bnum > peer_head {
                    peer_head = bnum;
                }
                let expected_next = head.block_num.saturating_add(1);
                if bnum < expected_next {
                    continue;
                }

                let raw = sb
                    .to_fc_bytes()
                    .with_context(|| format!("failed encoding P2P block #{bnum} to fc::raw"))
                    .map_err(P2pSessionErr::Fatal)?;

                if bnum == expected_next {
                    disk_guard
                        .check()
                        .map_err(|t| P2pSessionErr::Fatal(t.into()))?;
                    head = ctrl.apply(&raw, metrics).map_err(P2pSessionErr::Fatal)?;
                    after_block(disk_guard);
                    transport.update_head(
                        current_replay_head_state(ctrl).map_err(P2pSessionErr::Fatal)?,
                    );
                    tokio::task::yield_now().await;
                    // Drain any contiguous buffered blocks.
                    while !should_stop(cfg, head.block_num, metrics.blocks_replayed) {
                        let next = head.block_num.saturating_add(1);
                        let Some(buffered) = pending.remove(&next) else {
                            break;
                        };
                        disk_guard
                            .check()
                            .map_err(|t| P2pSessionErr::Fatal(t.into()))?;
                        head = ctrl
                            .apply(&buffered, metrics)
                            .map_err(P2pSessionErr::Fatal)?;
                        after_block(disk_guard);
                        transport.update_head(
                            current_replay_head_state(ctrl).map_err(P2pSessionErr::Fatal)?,
                        );
                        tokio::task::yield_now().await;
                    }
                    if metrics.blocks_replayed > 0 && metrics.blocks_replayed.is_multiple_of(500) {
                        println!(
                            "antelope-node replay: progress blocks={} head={} lib={} txs={} actions={}",
                            metrics.blocks_replayed,
                            head.block_num,
                            head.last_irreversible_block_num,
                            metrics.txs_applied,
                            metrics.actions_executed,
                        );
                    }
                } else if bnum <= inflight_end.max(expected_next.saturating_add(batch_size))
                    && pending.len() < MAX_P2P_PENDING_BLOCKS
                {
                    pending.entry(bnum).or_insert(raw);
                }

                if !should_stop(cfg, head.block_num, metrics.blocks_replayed)
                    && head.block_num >= inflight_end
                {
                    if let Some((start, end)) =
                        compute_batch(head.block_num, peer_head, metrics.blocks_replayed)
                    {
                        transport
                            .request_sync_blocks(start, end)
                            .await
                            .map_err(P2pSessionErr::Transient)?;
                        inflight_end = end;
                    } else if inflight_end > 0 {
                        let head_state =
                            current_replay_head_state(ctrl).map_err(P2pSessionErr::Fatal)?;
                        transport
                            .send_handshake(head_state)
                            .await
                            .map_err(P2pSessionErr::Transient)?;
                        inflight_end = 0;
                    }
                }
            }
            ReplayInbound::Handshake { peer_head: hs_head } => {
                if hs_head > peer_head {
                    peer_head = hs_head;
                }
                if !should_stop(cfg, head.block_num, metrics.blocks_replayed)
                    && head.block_num >= inflight_end
                    && let Some((start, end)) =
                        compute_batch(head.block_num, peer_head, metrics.blocks_replayed)
                {
                    transport
                        .request_sync_blocks(start, end)
                        .await
                        .map_err(P2pSessionErr::Transient)?;
                    inflight_end = end;
                }
            }
            ReplayInbound::ChainSize { lib_num } => {
                if lib_num > peer_head {
                    peer_head = lib_num;
                }
            }
            ReplayInbound::GoAway(ga) => {
                return Err(P2pSessionErr::Fatal(anyhow!(
                    "peer {peer_addr} sent go_away: {:?} ({})",
                    ga.reason,
                    ga.reason.as_str()
                )));
            }
            ReplayInbound::Transient(e) => return Err(P2pSessionErr::Transient(e)),
            ReplayInbound::Fatal(e) => return Err(P2pSessionErr::Fatal(e)),
        }
    }

    Ok(())
}

async fn replay_from_rpc<B: FinalizedBackend + Send, F>(
    rpc_url: &str,
    ctrl: &mut ReplayController<'_, B>,
    metrics: &mut ReplayMetrics,
    disk_guard: &PeriodicDiskGuard,
    mut after_block: F,
) -> Result<()>
where
    F: FnMut(&PeriodicDiskGuard),
{
    let cfg = ctrl.cfg;
    let max_bytes = cfg
        .max_rpc_response_bytes
        .unwrap_or(DEFAULT_MAX_RPC_RESPONSE_BYTES);
    let client = RpcBlockClient::with_max_response_bytes(rpc_url, cfg.timeout, max_bytes)?;
    let info = client.get_info().await?;
    let remote_cid = Checksum256::from_str(&info.chain_id)
        .with_context(|| format!("invalid chain_id '{}' from RPC get_info", info.chain_id))?;
    if remote_cid != cfg.chain_id {
        bail!(
            "RPC chain_id mismatch at {rpc_url}: expected {}, remote reported {remote_cid}",
            cfg.chain_id
        );
    }

    println!(
        "antelope-node replay: RPC connected url={} server='{}' remote_head={} remote_lib={}",
        rpc_url, info.server_version_string, info.head_block_num, info.last_irreversible_block_num,
    );

    let mut head = ctrl.head()?;
    while !should_stop(cfg, head.block_num, metrics.blocks_replayed) {
        disk_guard.check()?;
        let next_num = head.block_num.saturating_add(1);
        let sb = client
            .fetch_signed_block(next_num, &cfg.spec.timing)
            .await
            .with_context(|| format!("RPC fetch_signed_block({next_num}) failed"))?;
        anyhow::ensure!(
            sb.transactions.is_some(),
            "RPC endpoint {rpc_url} returned header-only response for block #{next_num}; full /v1/chain/get_raw_block is required for validating replay"
        );
        let raw = sb
            .to_fc_bytes()
            .with_context(|| format!("failed encoding RPC block #{next_num} to fc::raw"))?;
        disk_guard.check()?;
        head = ctrl.apply(&raw, metrics)?;
        after_block(disk_guard);
        if metrics.blocks_replayed > 0 && metrics.blocks_replayed.is_multiple_of(500) {
            println!(
                "antelope-node replay: progress blocks={} head={} lib={} txs={} actions={}",
                metrics.blocks_replayed,
                head.block_num,
                head.last_irreversible_block_num,
                metrics.txs_applied,
                metrics.actions_executed,
            );
        }
    }

    Ok(())
}

fn write_ship_deltas_ndjson(path: &Path, deltas: &[BlockShipDeltas]) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let file = File::create(path)
        .with_context(|| format!("failed to create SHiP deltas file {}", path.display()))?;
    let mut writer = BufWriter::new(file);
    for rec in deltas {
        serde_json::to_writer(&mut writer, rec)?;
        writer.write_all(b"\n")?;
    }
    writer.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_blocks_file_roundtrip_and_bounds() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("antelope_test_blks.bin");
        let sample = vec![vec![0xDE, 0xAD, 0xBE, 0xEF], vec![1, 2, 3, 4, 5]];
        write_binary_blocks_file(&path, &sample).expect("write binary blocks");
        let loaded = read_blocks_file(&path).expect("read binary blocks");
        assert_eq!(loaded, sample);
    }

    #[test]
    fn reads_golden_json_array_and_jsonl_block_formats() {
        let dir = tempfile::tempdir().unwrap();
        // 1. JSON array
        let p1 = dir.path().join("antelope_test_arr.json");
        fs::write(&p1, r#"["aabbcc", "0102"]"#).unwrap();
        assert_eq!(
            read_blocks_file(&p1).unwrap(),
            vec![vec![0xaa, 0xbb, 0xcc], vec![0x01, 0x02]]
        );

        // 2. Golden numbered keys sorted numerically
        let p2 = dir.path().join("antelope_test_gold.json");
        fs::write(
            &p2,
            r#"{"block_10_hex":"0a0b","block_2_hex":"0203","chain":"test"}"#,
        )
        .unwrap();
        assert_eq!(
            read_blocks_file(&p2).unwrap(),
            vec![vec![0x02, 0x03], vec![0x0a, 0x0b]]
        );

        // 3. JSONL
        let p3 = dir.path().join("antelope_test_jsonl.jsonl");
        fs::write(
            &p3,
            "{\"block_num\":1,\"signed_block_hex\":\"ff00\"}\n{\"block_num\":2,\"signed_block_hex\":\"ee11\"}\n",
        )
        .unwrap();
        assert_eq!(
            read_blocks_file(&p3).unwrap(),
            vec![vec![0xff, 0x00], vec![0xee, 0x11]]
        );
    }

    #[test]
    fn ship_delta_comparison_detects_missing_and_mutated_entries() {
        let a = vec![BlockShipDeltas {
            block_num: 100,
            block_id: Checksum256::from([0x11; 32]).to_string(),
            ship_bytes_hex: Some("0100".to_owned()),
            deltas: vec![ShipDeltaEntry {
                table: "contract_row".to_owned(),
                present: true,
                key_hex: "0102".to_owned(),
                value_hex: Some("aabb".to_owned()),
            }],
        }];
        assert_eq!(compare_ship_deltas(&a, &a), (0, None));

        let mut mutated_wire = a.clone();
        mutated_wire[0].ship_bytes_hex = Some("0101".to_owned());
        let (wire_diffs, wire_detail) = compare_ship_deltas(&a, &mutated_wire);
        assert_eq!(wire_diffs, 1);
        assert!(wire_detail.is_some());

        let mut mutated = a.clone();
        mutated[0].deltas[0].value_hex = Some("aabc".to_owned());
        let (diffs, detail) = compare_ship_deltas(&a, &mutated);
        assert_eq!(diffs, 1);
        assert!(detail.is_some());
    }

    #[test]
    fn tx_us_avg_measures_actual_tx_execution_not_wall_wait() {
        // Zero transactions always reports 0.0 regardless of wall time.
        assert_eq!(compute_tx_us_avg(0, 0), 0.0);

        // Simulate a long sync with many empty blocks (huge wall wait) and 3 blocks carrying
        // actual transactions: empty blocks contribute 0 us, only executed txs contribute.
        let mut metrics = ReplayMetrics {
            blocks_replayed: 0,
            txs_applied: 0,
            tx_exec_us_total: 0,
            actions_executed: 0,
            qcs_verified: 0,
            emitted_deltas: Vec::new(),
            tx_access_writer: None,
        };

        // 1,000 empty blocks (e.g. during a slow 1,644s sync): even if block profile reported
        // onblock time, 0 txs_applied contributes 0 us to tx_exec_us_total.
        for _ in 0..1_000 {
            metrics.blocks_replayed += 1;
            metrics.tx_exec_us_total += accumulate_block_tx_exec_us(0, std::iter::empty(), 5_000);
        }

        // Block with 2 transactions taking 300 us and 500 us.
        metrics.blocks_replayed += 1;
        metrics.txs_applied += 2;
        metrics.tx_exec_us_total += accumulate_block_tx_exec_us(2, [300, 500], 99_999);

        // Block with 2 transactions where trace extras are empty (fallback to profile_trx_exec_us).
        metrics.blocks_replayed += 1;
        metrics.txs_applied += 2;
        metrics.tx_exec_us_total += accumulate_block_tx_exec_us(2, std::iter::empty(), 1_200);

        // Negative elapsed_us entries are clamped safely to 0.
        metrics.blocks_replayed += 1;
        metrics.txs_applied += 1;
        metrics.tx_exec_us_total += accumulate_block_tx_exec_us(1, [-50], 500);

        // Total = (300 + 500) + 1_200 + 0 = 2_000 us across 5 txs => 400.0 us/tx.
        assert_eq!(metrics.tx_exec_us_total, 2_000);
        assert_eq!(
            compute_tx_us_avg(metrics.tx_exec_us_total, metrics.txs_applied),
            400.0
        );
    }

    fn minimal_replay_cfg(snapshot: String) -> ReplayConfig {
        let spec_path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../specs/telos-testnet.toml");
        let spec = ChainSpec::from_toml_file(&spec_path).expect("load telos-testnet spec");
        ReplayConfig {
            chain_id: spec.network.chain_id,
            spec,
            allow_chain_id_override: false,
            snapshot,
            snapshot_sha256: None,
            allow_insecure_http: true,
            backend: ReplayBackendKind::Mem,
            redb_path: None,
            mdbx_path: None,
            temp_dir: None,
            snapshot_sort_memory_mb: None,
            engine: ExecutionTier::Wasmi,
            source: None,
            max_blocks: Some(0),
            end_block: None,
            export_snapshot: None,
            compare_snapshot: None,
            strict_code_meta: false,
            deltas_out: None,
            tx_access_log: None,
            verify_ship_deltas: None,
            json_report: None,
            timeout: Duration::from_secs(5),
            max_frame_bytes: 1024 * 1024,
            sync_batch_size: DEFAULT_SYNC_BATCH_SIZE,
            max_rpc_response_bytes: None,
            contracts_console: false,
            disk_guard: DiskGuardConfig::disabled(),
        }
    }

    #[tokio::test]
    async fn replay_snapshot_download_and_compare_staging_never_use_os_tmp() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let os_tmp = std::env::temp_dir();
        let os_replay_entries = || -> BTreeSet<String> {
            fs::read_dir(&os_tmp)
                .into_iter()
                .flatten()
                .flatten()
                .filter_map(|e| e.file_name().into_string().ok())
                .filter(|n| {
                    n.starts_with(REPLAY_SNAP_DOWNLOAD_PREFIX)
                        || n.starts_with(REPLAY_COMPARE_EXPORT_PREFIX)
                        || n.starts_with("antelope_replay_")
                })
                .collect()
        };
        let before = os_replay_entries();

        let payload = b"synthetic-replay-snapshot-bytes".to_vec();
        let expected_sha = Checksum256::from_bytes(Sha256::digest(&payload).into());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let serve_payload = payload.clone();
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let body = serve_payload.clone();
                tokio::spawn(async move {
                    let mut req_buf = [0u8; 1024];
                    let _ = stream.read(&mut req_buf).await;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.write_all(&body).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        let url = format!("http://{addr}/snap.bin.gz");

        // 1. Missing staging directory fails closed and never writes under OS temp_dir.
        let mut cfg_missing = minimal_replay_cfg(url.clone());
        cfg_missing.snapshot_sha256 = Some(expected_sha);
        let disabled_guard = PeriodicDiskGuard::disabled();
        let err = resolve_snapshot_path(&cfg_missing, &disabled_guard)
            .await
            .err()
            .expect("missing staging dir must fail closed");
        assert!(
            err.to_string()
                .contains("requires an explicit staging directory"),
            "unexpected error: {err}"
        );
        assert_eq!(os_replay_entries(), before);

        // 2. Explicit --temp-dir stages inside <temp_dir>/.replay-tmp, sweeps stale files,
        //    preserves unrelated files, uses unpredictable O_EXCL filenames, and cleans up.
        let root = tempfile::tempdir().unwrap();
        let staging_dir = root.path().join(REPLAY_TMP_DIR_NAME);
        fs::create_dir_all(&staging_dir).unwrap();
        let stale_dl = staging_dir.join(format!("{REPLAY_SNAP_DOWNLOAD_PREFIX}stale.bin.gz"));
        let stale_cmp = staging_dir.join(format!("{REPLAY_COMPARE_EXPORT_PREFIX}stale.bin"));
        let unrelated = staging_dir.join("keep-note.txt");
        fs::write(&stale_dl, b"stale").unwrap();
        fs::write(&stale_cmp, b"stale-cmp").unwrap();
        fs::write(&unrelated, b"keep").unwrap();

        let mut cfg_ok = minimal_replay_cfg(url);
        cfg_ok.snapshot_sha256 = Some(expected_sha);
        cfg_ok.temp_dir = Some(root.path().to_path_buf());
        #[cfg(unix)]
        crate::snapshot_staging::assert_rejected_before_sweep(
            &stale_dl,
            resolve_snapshot_path(&cfg_ok, &disabled_guard),
        )
        .await;
        let (dl_path, dl_guard) = resolve_snapshot_path(&cfg_ok, &disabled_guard)
            .await
            .expect("download into explicit temp_dir must succeed");
        assert!(!stale_dl.exists(), "stale replay download must be swept");
        assert!(unrelated.exists(), "unrelated file must be preserved");
        assert_eq!(dl_path.parent(), Some(staging_dir.as_path()));
        let dl_name = dl_path.file_name().unwrap().to_str().unwrap();
        assert!(dl_name.starts_with(REPLAY_SNAP_DOWNLOAD_PREFIX));
        assert!(dl_name.ends_with(".bin.gz"));
        assert!(dl_name.len() >= REPLAY_SNAP_DOWNLOAD_PREFIX.len() + 12 + ".bin.gz".len());
        assert_eq!(fs::read(&dl_path).unwrap(), payload);
        drop(dl_guard);
        assert!(
            !dl_path.exists(),
            "downloaded snapshot must be removed on drop"
        );

        // 3. Compare-snapshot temporary export staging falls back to compare_snapshot parent
        //    when no temp_dir/state_dir is set, sweeps stale compare files, and uses O_EXCL.
        let mut cfg_cmp = minimal_replay_cfg("local.bin".to_owned());
        cfg_cmp.compare_snapshot = Some(root.path().join("expected.bin"));
        let cmp_dir = resolve_replay_staging_dir(&cfg_cmp, true).expect("compare staging dir");
        assert_eq!(cmp_dir, staging_dir);
        let cmp_tmp =
            create_replay_staging_file(&cmp_dir, REPLAY_COMPARE_EXPORT_PREFIX, ".bin").unwrap();
        assert!(!stale_cmp.exists(), "stale compare export must be swept");
        assert!(unrelated.exists());
        let cmp_path = cmp_tmp.path().to_path_buf();
        let cmp_name = cmp_path.file_name().unwrap().to_str().unwrap();
        assert!(cmp_name.starts_with(REPLAY_COMPARE_EXPORT_PREFIX));
        assert!(cmp_name.ends_with(".bin"));
        assert!(cmp_name.len() >= REPLAY_COMPARE_EXPORT_PREFIX.len() + 12 + ".bin".len());
        let guard = TempFileGuard(cmp_tmp.into_temp_path());
        drop(guard);
        assert!(!cmp_path.exists());
        assert_eq!(os_replay_entries(), before);

        server.abort();
    }

    #[tokio::test]
    async fn tx_access_log_refuses_overwrite_collisions_and_state_or_temp_dirs() {
        let root = tempfile::tempdir().unwrap();
        let snap = root.path().join("snap.bin");
        let blocks = root.path().join("blocks.bin");
        let redb = root.path().join("state.redb");
        let mdbx_dir = root.path().join("state-mdbx");
        let temp_dir = root.path().join("scratch");
        let existing_out = root.path().join("existing-access.ndjson");

        fs::write(&snap, b"sentinel-snapshot-bytes").unwrap();
        fs::write(&blocks, b"sentinel-blocks-bytes").unwrap();
        fs::write(&redb, b"sentinel-redb-bytes").unwrap();
        fs::write(&existing_out, b"do-not-truncate\n").unwrap();
        fs::create_dir_all(&mdbx_dir).unwrap();
        fs::create_dir_all(&temp_dir).unwrap();

        // (a) Existing file at `--tx-access-log` fails without modifying or truncating it.
        let mut cfg_existing = minimal_replay_cfg(snap.display().to_string());
        cfg_existing.tx_access_log = Some(existing_out.clone());
        let err = run_replay(cfg_existing)
            .await
            .expect_err("existing --tx-access-log must be rejected");
        assert!(
            err.to_string().contains("refusing to overwrite"),
            "unexpected error: {err:#}"
        );
        assert_eq!(fs::read(&existing_out).unwrap(), b"do-not-truncate\n");

        // (b) Path inside `--mdbx-path` (including `..` spelling) fails before creating any file.
        let mdbx_nested = mdbx_dir.join("sub").join("..").join("access.ndjson");
        let mut cfg_mdbx = minimal_replay_cfg(snap.display().to_string());
        cfg_mdbx.backend = ReplayBackendKind::Mdbx;
        cfg_mdbx.mdbx_path = Some(mdbx_dir.clone());
        cfg_mdbx.tx_access_log = Some(mdbx_nested);
        let err = run_replay(cfg_mdbx)
            .await
            .expect_err("--tx-access-log inside --mdbx-path must be rejected");
        assert!(
            err.to_string().contains("--mdbx-path"),
            "unexpected error: {err:#}"
        );
        assert!(!mdbx_dir.join("access.ndjson").exists());

        // (c) Path inside `--temp-dir` (including `..` spelling) fails before creating any file.
        let temp_nested = temp_dir.join("sub").join("..").join("access.ndjson");
        let mut cfg_temp = minimal_replay_cfg(snap.display().to_string());
        cfg_temp.temp_dir = Some(temp_dir.clone());
        cfg_temp.tx_access_log = Some(temp_nested);
        let err = run_replay(cfg_temp)
            .await
            .expect_err("--tx-access-log inside --temp-dir must be rejected");
        assert!(
            err.to_string().contains("--temp-dir"),
            "unexpected error: {err:#}"
        );
        assert!(!temp_dir.join("access.ndjson").exists());

        // (d) Collisions with `--snapshot`, `--blocks-file`, `--redb-path`, and `--deltas-out`
        //     (including `..` and relative-vs-absolute spellings) fail before mutating anything.
        let snap_dotdot = root.path().join("nonexistent").join("..").join("snap.bin");
        let mut cfg_snap = minimal_replay_cfg(snap.display().to_string());
        cfg_snap.tx_access_log = Some(snap_dotdot);
        let err = run_replay(cfg_snap)
            .await
            .expect_err("--tx-access-log matching --snapshot via .. must be rejected");
        assert!(
            err.to_string().contains("--snapshot"),
            "unexpected error: {err:#}"
        );
        assert_eq!(fs::read(&snap).unwrap(), b"sentinel-snapshot-bytes");

        let blocks_dotdot = root.path().join(".").join("blocks.bin");
        let mut cfg_blocks = minimal_replay_cfg(snap.display().to_string());
        cfg_blocks.source = Some(ReplaySource::BlocksFile(blocks.clone()));
        cfg_blocks.tx_access_log = Some(blocks_dotdot);
        let err = run_replay(cfg_blocks)
            .await
            .expect_err("--tx-access-log matching --blocks-file must be rejected");
        assert!(
            err.to_string().contains("--blocks-file"),
            "unexpected error: {err:#}"
        );
        assert_eq!(fs::read(&blocks).unwrap(), b"sentinel-blocks-bytes");

        let mut cfg_redb = minimal_replay_cfg(snap.display().to_string());
        cfg_redb.backend = ReplayBackendKind::Redb;
        cfg_redb.redb_path = Some(redb.clone());
        cfg_redb.tx_access_log = Some(root.path().join("x").join("..").join("state.redb"));
        let err = run_replay(cfg_redb)
            .await
            .expect_err("--tx-access-log matching --redb-path must be rejected");
        assert!(
            err.to_string().contains("--redb-path"),
            "unexpected error: {err:#}"
        );
        assert_eq!(fs::read(&redb).unwrap(), b"sentinel-redb-bytes");

        // Relative-vs-absolute collision on a non-existent output path (`--deltas-out`).
        let cwd = std::env::current_dir().unwrap();
        let rel_probe = PathBuf::from("nonexistent-replay-collision-check.ndjson");
        let abs_probe = cwd.join(&rel_probe);
        assert!(!abs_probe.exists());
        let mut cfg_rel = minimal_replay_cfg(snap.display().to_string());
        cfg_rel.deltas_out = Some(abs_probe.clone());
        cfg_rel.tx_access_log = Some(rel_probe);
        let err = run_replay(cfg_rel)
            .await
            .expect_err("relative vs absolute --tx-access-log / --deltas-out collision must fail");
        assert!(
            err.to_string().contains("--deltas-out"),
            "unexpected error: {err:#}"
        );
        assert!(!abs_probe.exists());
    }

    #[tokio::test]
    async fn replay_disk_guard_preflight_mid_run_and_export_abort() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use antelope_chain::{exec::LegacyBlockExecutor, legacy_dpos::LegacyReplayState};
        use antelope_primitives::{FcDecode, FcReader, SignedBlock};
        use antelope_state::ReversibleLimits;
        use antelope_wasm_frontend::WasmConfig;

        use crate::disk_guard::DiskSpaceSnapshot;
        use crate::genesis::{
            ALCOR_TESTNET_LEGACY_GENESIS_JSON, resolve_legacy_spring_genesis,
            seed_legacy_genesis_chain_state,
        };

        const GIB: u64 = 1024 * 1024 * 1024;

        struct FlipProber {
            calls: AtomicUsize,
            trip_after: usize,
        }
        impl DiskSpaceProber for FlipProber {
            fn probe(&self, _path: &Path) -> Result<DiskSpaceSnapshot> {
                let n = self.calls.fetch_add(1, Ordering::SeqCst);
                let avail = if n >= self.trip_after { GIB } else { 50 * GIB };
                Ok(DiskSpaceSnapshot {
                    total_bytes: 100 * GIB,
                    available_bytes: avail,
                    reserved_bytes: 0,
                    fs_id: Some(88),
                })
            }
        }

        // Build real Alcor snapshot at #15 + binary blocks file (#16..=#20).
        let root = tempfile::tempdir().unwrap();
        let spec = ChainSpec::from_toml_str(include_str!("../../../../specs/alcor-testnet.toml"))
            .expect("load alcor spec");
        let genesis =
            resolve_legacy_spring_genesis(ALCOR_TESTNET_LEGACY_GENESIS_JSON, &spec, None).unwrap();
        let mut source = ChainState::new_in_memory(ReversibleLimits::default());
        seed_legacy_genesis_chain_state(&mut source, &spec, &genesis).unwrap();
        let mut leg = LegacyReplayState::from_genesis(
            spec.clone(),
            genesis.header.timestamp,
            genesis.spring_genesis.initial_key,
        )
        .unwrap();
        let mut exec =
            LegacyBlockExecutor::new(ExecutionTier::Wasmi, &WasmConfig::SPRING_DEFAULT, None)
                .unwrap();
        let mut reader = FcReader::new(include_bytes!(
            "../../../core/antelope-chain/tests/fixtures/alcor_legacy_blocks_1_to_33.fc"
        ));
        let mut blocks = Vec::new();
        while reader.remaining() != 0 {
            blocks.push(SignedBlock::fc_decode(&mut reader).unwrap());
        }
        for block in &blocks[1..=15] {
            leg = leg.apply_block(&mut source, &mut exec, block).unwrap();
        }
        source.commit_irreversible_with_sync(15, true).unwrap();
        source.pop_reversible_block().unwrap();
        let snap_path = root.path().join("alcor-15.bin");
        source
            .export_to_v8_snapshot_writer(&mut File::create(&snap_path).unwrap())
            .unwrap();

        let blocks_file = root.path().join("blocks-16-20.bin");
        let raw_blocks: Vec<Vec<u8>> = blocks[15..20]
            .iter()
            .map(|b| b.to_fc_bytes().unwrap())
            .collect();
        write_binary_blocks_file(&blocks_file, &raw_blocks).unwrap();

        // 1. Pre-flight trip leaves ALL configured outputs (mdbx, export, deltas, tx-access-log,
        //    json-report) completely uncreated.
        let mdbx_dir = root.path().join("preflight-mdbx");
        let export_out = root.path().join("preflight-export.bin");
        let deltas_out = root.path().join("preflight-deltas.ndjson");
        let access_out = root.path().join("preflight-access.ndjson");
        let report_out = root.path().join("preflight-report.json");
        let mut cfg_preflight = minimal_replay_cfg(snap_path.display().to_string());
        cfg_preflight.chain_id = spec.network.chain_id;
        cfg_preflight.spec = spec.clone();
        cfg_preflight.backend = ReplayBackendKind::Mdbx;
        cfg_preflight.mdbx_path = Some(mdbx_dir.clone());
        cfg_preflight.source = Some(ReplaySource::BlocksFile(blocks_file.clone()));
        cfg_preflight.max_blocks = Some(5);
        cfg_preflight.export_snapshot = Some(export_out.clone());
        cfg_preflight.deltas_out = Some(deltas_out.clone());
        cfg_preflight.tx_access_log = Some(access_out.clone());
        cfg_preflight.json_report = Some(report_out.clone());
        cfg_preflight.disk_guard = DiskGuardConfig::default();

        let err = run_replay_with_prober(
            cfg_preflight,
            Arc::new(FlipProber {
                calls: AtomicUsize::new(0),
                trip_after: 0,
            }),
        )
        .await
        .expect_err("99% full mount must fail replay pre-flight");
        assert!(
            err.to_string()
                .contains("disk free-space threshold exceeded"),
            "unexpected error: {err:#}"
        );
        assert!(!mdbx_dir.exists(), "mdbx_path must not be created");
        assert!(!export_out.exists(), "export_snapshot must not be created");
        assert!(!deltas_out.exists(), "deltas_out must not be created");
        assert!(!access_out.exists(), "tx_access_log must not be created");
        assert!(!report_out.exists(), "json_report must not be created");

        // 2. Mid-run abort inside the per-block replay loop: block #16 applies, then we arm the
        //    disk-full flip so the next background tick trips the guard and block #17 aborts
        //    before writing `deltas_out` or `export_snapshot`.
        use std::sync::atomic::AtomicBool;
        struct ArmedProber {
            armed: Arc<AtomicBool>,
        }
        impl DiskSpaceProber for ArmedProber {
            fn probe(&self, _path: &Path) -> Result<DiskSpaceSnapshot> {
                let avail = if self.armed.load(Ordering::SeqCst) {
                    GIB
                } else {
                    50 * GIB
                };
                Ok(DiskSpaceSnapshot {
                    total_bytes: 100 * GIB,
                    available_bytes: avail,
                    reserved_bytes: 0,
                    fs_id: Some(88),
                })
            }
        }

        let mid_export = root.path().join("mid-export.bin");
        let mid_deltas = root.path().join("mid-deltas.ndjson");
        let mid_access = root.path().join("mid-access.ndjson");
        let mut cfg_mid = minimal_replay_cfg(snap_path.display().to_string());
        cfg_mid.chain_id = spec.network.chain_id;
        cfg_mid.spec = spec.clone();
        cfg_mid.backend = ReplayBackendKind::Mem;
        cfg_mid.temp_dir = Some(root.path().join("mid-scratch"));
        cfg_mid.source = Some(ReplaySource::BlocksFile(blocks_file.clone()));
        cfg_mid.max_blocks = Some(5);
        cfg_mid.export_snapshot = Some(mid_export.clone());
        cfg_mid.deltas_out = Some(mid_deltas.clone());
        cfg_mid.tx_access_log = Some(mid_access.clone());
        cfg_mid.disk_guard = DiskGuardConfig::default();

        let armed_mid = Arc::new(AtomicBool::new(false));
        let armed_mid_hook = Arc::clone(&armed_mid);
        let mut applied_before_abort = 0u64;
        let mid_err = run_replay_inner(
            cfg_mid,
            Arc::new(ArmedProber { armed: armed_mid }),
            Duration::from_millis(15),
            Duration::from_millis(200),
            |guard| {
                applied_before_abort += 1;
                armed_mid_hook.store(true, Ordering::SeqCst);
                let deadline = Instant::now() + Duration::from_secs(3);
                while guard.check().is_ok() && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(5));
                }
            },
        )
        .await
        .expect_err("mid-run disk-full tick must abort replay loop");
        assert!(
            mid_err
                .to_string()
                .contains("disk free-space threshold exceeded"),
            "unexpected mid-run error: {mid_err:#}"
        );
        assert_eq!(applied_before_abort, 1);
        assert!(
            !mid_deltas.exists(),
            "deltas_out must not be written after abort"
        );
        assert!(
            !mid_export.exists(),
            "export_snapshot must not be written after abort"
        );

        // 3. Post-replay pre-write check: even after the single requested block finishes, a trip
        //    before `deltas_out` / `export_snapshot` aborts without writing either file.
        let post_export = root.path().join("post-export.bin");
        let post_deltas = root.path().join("post-deltas.ndjson");
        let mut cfg_post = minimal_replay_cfg(snap_path.display().to_string());
        cfg_post.chain_id = spec.network.chain_id;
        cfg_post.spec = spec;
        cfg_post.backend = ReplayBackendKind::Mem;
        cfg_post.temp_dir = Some(root.path().join("post-scratch"));
        cfg_post.source = Some(ReplaySource::BlocksFile(blocks_file));
        cfg_post.max_blocks = Some(1);
        cfg_post.export_snapshot = Some(post_export.clone());
        cfg_post.deltas_out = Some(post_deltas.clone());
        cfg_post.disk_guard = DiskGuardConfig::default();

        let armed_post = Arc::new(AtomicBool::new(false));
        let armed_post_hook = Arc::clone(&armed_post);
        let post_err = run_replay_inner(
            cfg_post,
            Arc::new(ArmedProber { armed: armed_post }),
            Duration::from_millis(15),
            Duration::from_millis(200),
            |guard| {
                armed_post_hook.store(true, Ordering::SeqCst);
                let deadline = Instant::now() + Duration::from_secs(3);
                while guard.check().is_ok() && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(5));
                }
            },
        )
        .await
        .expect_err("post-replay trip must abort before writing deltas_out/export_snapshot");
        assert!(
            post_err
                .to_string()
                .contains("disk free-space threshold exceeded"),
            "unexpected post-replay error: {post_err:#}"
        );
        assert!(!post_deltas.exists());
        assert!(!post_export.exists());
    }

    async fn read_mock_p2p_frame<R: tokio::io::AsyncRead + Unpin>(
        stream: &mut R,
        timeout: Duration,
    ) -> NetMessage {
        use tokio::io::AsyncReadExt;

        let mut hdr = [0u8; 4];
        tokio::time::timeout(timeout, stream.read_exact(&mut hdr))
            .await
            .expect("read frame header timeout")
            .expect("read frame header");
        let len = u32::from_le_bytes(hdr) as usize;
        let mut payload = vec![0u8; len];
        tokio::time::timeout(timeout, stream.read_exact(&mut payload))
            .await
            .expect("read frame payload timeout")
            .expect("read frame payload");
        NetMessage::decode_payload(&payload).expect("decode NetMessage")
    }

    async fn write_mock_p2p_frame<W: tokio::io::AsyncWrite + Unpin>(
        stream: &mut W,
        msg: &NetMessage,
    ) {
        use tokio::io::AsyncWriteExt;

        let payload = msg.encode_payload().expect("encode NetMessage");
        let len = u32::try_from(payload.len()).unwrap().to_le_bytes();
        stream.write_all(&len).await.unwrap();
        stream.write_all(&payload).await.unwrap();
        stream.flush().await.unwrap();
    }

    async fn write_mock_p2p_block<W: tokio::io::AsyncWrite + Unpin>(
        stream: &mut W,
        block: &SignedBlock,
    ) {
        use tokio::io::AsyncWriteExt;

        let raw = block.to_fc_bytes().expect("encode SignedBlock");
        let mut payload = Vec::with_capacity(1 + raw.len());
        payload.push(7u8); // Spring net_message variant 7 = signed_block
        payload.extend_from_slice(&raw);
        let len = u32::try_from(payload.len()).unwrap().to_le_bytes();
        stream.write_all(&len).await.unwrap();
        stream.write_all(&payload).await.unwrap();
        stream.flush().await.unwrap();
    }

    fn synthetic_p2p_block(block_num: u32) -> SignedBlock {
        use antelope_primitives::{BlockHeader, BlockSlot, Name, SignedBlockHeader, WireSignature};

        assert!(block_num >= 1);
        let mut prev = [0u8; 32];
        prev[..4].copy_from_slice(&(block_num - 1).to_be_bytes());
        let block = SignedBlock {
            header: SignedBlockHeader {
                header: BlockHeader {
                    timestamp: BlockSlot::new(block_num),
                    producer: Name::from_str("eosio").unwrap(),
                    confirmed: 0,
                    previous: Checksum256::from_bytes(prev),
                    transaction_mroot: Checksum256::ZERO,
                    action_mroot: Checksum256::ZERO,
                    schedule_version: 1,
                    new_producers: None,
                    header_extensions: Vec::new(),
                },
                producer_signature: WireSignature::K1([0x1F; 65]),
            },
            transaction_count: 0,
            transactions: Some(Vec::new()),
            block_extensions: Vec::new(),
        };
        assert_eq!(block.block_num(), block_num);
        block
    }

    async fn connect_mock_replay_transport(
        chain_id: Checksum256,
        peer_node_id: Checksum256,
        initial_head: ReplayHeadState,
        peer_head: u32,
        keepalive_interval: Duration,
        inbound_capacity: usize,
    ) -> (ReplayP2pTransport, tokio::net::TcpStream) {
        use crate::p2p::HandshakeMessage;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let client_fut = async move {
            let mut client = P2pClient::connect(
                &addr.to_string(),
                chain_id,
                Duration::from_secs(2),
                crate::p2p::DEFAULT_MAX_FRAME_BYTES,
            )
            .await
            .unwrap();
            let _peer_hs = client
                .handshake(
                    chain_id,
                    initial_head.lib_num,
                    initial_head.lib_id,
                    initial_head.head_num,
                    initial_head.head_id,
                    Duration::from_secs(2),
                )
                .await
                .unwrap();
            ReplayP2pTransport::spawn_with_capacity(
                client,
                chain_id,
                addr.to_string(),
                initial_head,
                Duration::from_secs(2),
                keepalive_interval,
                inbound_capacity,
            )
        };

        let server_fut = async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let _ = sock.set_nodelay(true);
            let first = read_mock_p2p_frame(&mut sock, Duration::from_secs(2)).await;
            assert!(matches!(first, NetMessage::Handshake(_)));
            let peer_hs = HandshakeMessage::new_full_node(
                chain_id,
                peer_node_id,
                initial_head.lib_num,
                initial_head.lib_id,
                peer_head,
                initial_head.head_id,
                1,
            );
            write_mock_p2p_frame(&mut sock, &NetMessage::Handshake(Box::new(peer_hs))).await;
            sock
        };

        tokio::join!(client_fut, server_fut)
    }

    #[tokio::test]
    async fn replay_p2p_transport_keepalive_pings_and_probe_replies_during_slow_consumption() {
        use crate::p2p::HandshakeMessage;

        let chain_id = Checksum256::from_bytes([0x42; 32]);
        let peer_node_id = Checksum256::from_bytes([0x77; 32]);
        let initial_head = ReplayHeadState {
            lib_num: 100,
            lib_id: Checksum256::from_bytes([0x10; 32]),
            head_num: 105,
            head_id: Checksum256::from_bytes([0x15; 32]),
        };

        let (mut transport, mut server_sock) = connect_mock_replay_transport(
            chain_id,
            peer_node_id,
            initial_head,
            200,
            Duration::from_millis(35),
            MAX_P2P_PENDING_BLOCKS,
        )
        .await;

        // Advance local head while consumer intentionally holds off reading `inbound_rx`
        // (simulating slow synchronous `ctrl.apply()` on a heavy PQ block).
        let updated_head = ReplayHeadState {
            lib_num: 108,
            lib_id: Checksum256::from_bytes([0x28; 32]),
            head_num: 112,
            head_id: Checksum256::from_bytes([0x32; 32]),
        };
        transport.update_head(updated_head);

        // Push a batch of 12 blocks followed immediately by a peer `Time` ping, a `Time` pong
        // (must NOT be bounced), and a Spring-style heartbeat `Handshake` probe.
        for height in 106..=117 {
            write_mock_p2p_block(&mut server_sock, &synthetic_p2p_block(height)).await;
        }
        let peer_ping_xmt = 1_700_000_000_000_123_456_i64;
        write_mock_p2p_frame(
            &mut server_sock,
            &NetMessage::Time(TimeMessage {
                org: 0,
                rec: 0,
                xmt: peer_ping_xmt,
                dst: 0,
            }),
        )
        .await;
        // Peer pong (`org != 0`): must be silently ignored, never echoed back.
        let synthetic_pong_org = 1_700_000_000_000_777_777_i64;
        write_mock_p2p_frame(
            &mut server_sock,
            &NetMessage::Time(TimeMessage {
                org: synthetic_pong_org,
                rec: synthetic_pong_org + 50,
                xmt: synthetic_pong_org + 100,
                dst: 0,
            }),
        )
        .await;
        let probe_hs = HandshakeMessage::new_full_node(
            chain_id,
            peer_node_id,
            110,
            Checksum256::from_bytes([0x2A; 32]),
            500,
            Checksum256::from_bytes([0x3A; 32]),
            2,
        );
        write_mock_p2p_frame(&mut server_sock, &NetMessage::Handshake(Box::new(probe_hs))).await;

        // While the consumer still hasn't touched `inbound_rx`, observe:
        // - >= 2 periodic keepalive pings (`org == 0, xmt > 0`)
        // - exact Time reply (`org == peer_ping_xmt`)
        // - exact Handshake reply carrying `updated_head`
        // - ZERO bounced pongs (`org != 0 && org != peer_ping_xmt`)
        let mut keepalive_pings = 0usize;
        let mut got_time_reply = false;
        let mut got_handshake_reply: Option<HandshakeMessage> = None;

        let deadline = Instant::now() + Duration::from_secs(2);
        while !(keepalive_pings >= 2 && got_time_reply && got_handshake_reply.is_some()) {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for keepalive/probe frames (pings={keepalive_pings}, time_reply={got_time_reply}, hs={})",
                got_handshake_reply.is_some()
            );
            match read_mock_p2p_frame(&mut server_sock, Duration::from_secs(1)).await {
                NetMessage::Time(tm) if tm.org == 0 => {
                    assert!(tm.xmt > 0, "keepalive ping must carry positive xmt");
                    keepalive_pings += 1;
                    // Answer our transport's ping with a pong and confirm it is not bounced.
                    write_mock_p2p_frame(
                        &mut server_sock,
                        &NetMessage::Time(TimeMessage {
                            org: tm.xmt,
                            rec: tm.xmt + 10,
                            xmt: tm.xmt + 20,
                            dst: 0,
                        }),
                    )
                    .await;
                }
                NetMessage::Time(tm) if tm.org == peer_ping_xmt => {
                    assert!(tm.rec > 0 && tm.xmt > 0);
                    got_time_reply = true;
                }
                NetMessage::Time(tm) => {
                    panic!(
                        "transport bounced a Time pong or sent unexpected org={}: {tm:?}",
                        tm.org
                    );
                }
                NetMessage::Handshake(reply) => {
                    got_handshake_reply = Some(*reply);
                }
                other => panic!("unexpected frame from replay transport: {other:?}"),
            }
        }

        let hs_reply = got_handshake_reply.expect("handshake probe reply");
        assert_eq!(hs_reply.chain_id, chain_id);
        assert!(
            hs_reply.generation >= 2,
            "re-handshake must bump generation"
        );
        assert_eq!(hs_reply.fork_db_root_num, updated_head.lib_num);
        assert_eq!(hs_reply.fork_db_root_id, updated_head.lib_id);
        assert_eq!(hs_reply.fork_db_head_num, updated_head.head_num);
        assert_eq!(hs_reply.fork_db_head_id, updated_head.head_id);
        assert!(hs_reply.time > 0);

        // Consumer now drains all 12 blocks + Handshake event in exact order.
        for expected in 106..=117 {
            match tokio::time::timeout(Duration::from_secs(1), transport.recv_event())
                .await
                .expect("block recv timeout")
            {
                ReplayInbound::SignedBlock(sb) => assert_eq!(sb.block_num(), expected),
                other => panic!("expected SignedBlock #{expected}, got {other:?}"),
            }
        }
        match tokio::time::timeout(Duration::from_secs(1), transport.recv_event())
            .await
            .expect("handshake evt timeout")
        {
            ReplayInbound::Handshake { peer_head } => assert_eq!(peer_head, 500),
            other => panic!("expected Handshake event, got {other:?}"),
        }

        // Re-handshake with mismatched chain_id must surface Fatal.
        let bad_chain = Checksum256::from_bytes([0xEE; 32]);
        let bad_hs = HandshakeMessage::new_full_node(
            bad_chain,
            peer_node_id,
            110,
            Checksum256::from_bytes([0x2A; 32]),
            501,
            Checksum256::from_bytes([0x3B; 32]),
            3,
        );
        write_mock_p2p_frame(&mut server_sock, &NetMessage::Handshake(Box::new(bad_hs))).await;
        match tokio::time::timeout(Duration::from_secs(1), transport.recv_event())
            .await
            .expect("fatal handshake evt timeout")
        {
            ReplayInbound::Fatal(err) => {
                assert!(
                    err.to_string().contains("chain_id mismatch"),
                    "unexpected fatal error: {err:#}"
                );
            }
            other => panic!("expected Fatal on chain_id mismatch, got {other:?}"),
        }

        transport.shutdown().await;
    }

    #[tokio::test]
    async fn replay_p2p_transport_backpressure_never_drops_blocks_while_keepalive_ticks() {
        let chain_id = Checksum256::from_bytes([0x51; 32]);
        let peer_node_id = Checksum256::from_bytes([0x52; 32]);
        let initial_head = ReplayHeadState {
            lib_num: 200,
            lib_id: Checksum256::from_bytes([0x01; 32]),
            head_num: 200,
            head_id: Checksum256::from_bytes([0x02; 32]),
        };

        // Tiny inbound channel capacity (4) forces backpressure well before 24 blocks finish.
        let (mut transport, server_sock) = connect_mock_replay_transport(
            chain_id,
            peer_node_id,
            initial_head,
            224,
            Duration::from_millis(25),
            4,
        )
        .await;

        let (mut server_rx, mut server_tx) = server_sock.into_split();
        let producer = tokio::spawn(async move {
            for height in 201..=224 {
                write_mock_p2p_block(&mut server_tx, &synthetic_p2p_block(height)).await;
            }
            server_tx
        });

        // Hold off reading `inbound_rx` while `reader_task` hits backpressure on the 4-slot
        // channel, and assert `writer_task` keeps emitting periodic keepalive pings uninterrupted.
        let mut pings = 0usize;
        while pings < 3 {
            match read_mock_p2p_frame(&mut server_rx, Duration::from_secs(1)).await {
                NetMessage::Time(tm) => {
                    assert_eq!(tm.org, 0);
                    assert!(tm.xmt > 0);
                    pings += 1;
                }
                other => {
                    panic!("expected periodic keepalive ping under backpressure, got {other:?}")
                }
            }
        }

        // Now drain every single block and assert ZERO drops and exact ordering.
        for expected in 201..=224 {
            match tokio::time::timeout(Duration::from_secs(2), transport.recv_event())
                .await
                .expect("block recv timeout under backpressure drain")
            {
                ReplayInbound::SignedBlock(sb) => assert_eq!(sb.block_num(), expected),
                other => panic!("expected SignedBlock #{expected}, got {other:?}"),
            }
        }

        let _server_tx = producer.await.unwrap();
        transport.shutdown().await;
    }

    #[tokio::test]
    async fn replay_p2p_transport_clean_shutdown_and_writer_error_propagation() {
        use tokio::io::AsyncReadExt;

        let chain_id = Checksum256::from_bytes([0x61; 32]);
        let peer_node_id = Checksum256::from_bytes([0x62; 32]);
        let initial_head = ReplayHeadState {
            lib_num: 10,
            lib_id: Checksum256::from_bytes([0x11; 32]),
            head_num: 10,
            head_id: Checksum256::from_bytes([0x12; 32]),
        };

        // 1. Clean `shutdown().await` stops both tasks and closes the TCP socket immediately.
        let (transport, mut server_sock) = connect_mock_replay_transport(
            chain_id,
            peer_node_id,
            initial_head,
            20,
            Duration::from_millis(25),
            8,
        )
        .await;
        // Confirm keepalive is live before shutting down.
        let first_ping = read_mock_p2p_frame(&mut server_sock, Duration::from_secs(1)).await;
        assert!(matches!(first_ping, NetMessage::Time(tm) if tm.org == 0 && tm.xmt > 0));

        transport.shutdown().await;

        // Peer must observe clean EOF (at most draining any in-flight frame written before stop).
        let eof_deadline = Instant::now() + Duration::from_secs(1);
        let mut buf = [0u8; 256];
        loop {
            assert!(
                Instant::now() < eof_deadline,
                "peer did not observe EOF after transport shutdown"
            );
            match tokio::time::timeout(Duration::from_millis(200), server_sock.read(&mut buf)).await
            {
                Ok(Ok(0)) => break,
                Ok(Ok(_)) => continue,
                Ok(Err(_)) => break,
                Err(_) => panic!("timed out waiting for peer EOF after transport shutdown"),
            }
        }

        // 2. Writer error while `reader_task` is paused on full `inbound_tx` backpressure:
        //    both tasks must exit cleanly via `shutdown_tx`, and `recv_event()` must surface
        //    all already-buffered blocks followed by `Transient`.
        let (mut transport2, mut server_sock2) = connect_mock_replay_transport(
            chain_id,
            peer_node_id,
            initial_head,
            20,
            Duration::from_millis(25),
            2,
        )
        .await;
        for height in 11..=13 {
            write_mock_p2p_block(&mut server_sock2, &synthetic_p2p_block(height)).await;
        }
        // Drop the peer socket while `inbound_tx` (cap 2) holds blocks #11..=#12 and
        // `reader_task` is blocked trying to send block #13.
        drop(server_sock2);

        let finish_deadline = Instant::now() + Duration::from_secs(2);
        while !transport2.tasks_finished() {
            assert!(
                Instant::now() < finish_deadline,
                "writer error must wake backpressured reader and terminate both tasks cleanly"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        for expected in 11..=12 {
            match tokio::time::timeout(Duration::from_secs(1), transport2.recv_event())
                .await
                .expect("buffered block timeout")
            {
                ReplayInbound::SignedBlock(sb) => assert_eq!(sb.block_num(), expected),
                other => panic!("expected buffered SignedBlock #{expected}, got {other:?}"),
            }
        }
        match tokio::time::timeout(Duration::from_secs(1), transport2.recv_event())
            .await
            .expect("transient error timeout")
        {
            ReplayInbound::Transient(_) => {}
            other => panic!("expected Transient after writer/peer disconnect, got {other:?}"),
        }
        transport2.shutdown().await;
    }

    #[tokio::test]
    async fn replay_from_p2p_reconnects_after_disconnect_and_answers_probes() {
        use antelope_chain::{exec::LegacyBlockExecutor, legacy_dpos::LegacyReplayState};
        use antelope_primitives::{FcDecode, FcReader, SignedBlock as PrimSignedBlock};
        use antelope_state::ReversibleLimits;
        use antelope_wasm_frontend::WasmConfig;
        use tokio::net::TcpListener;

        use crate::genesis::{
            ALCOR_TESTNET_LEGACY_GENESIS_JSON, resolve_legacy_spring_genesis,
            seed_legacy_genesis_chain_state,
        };
        use crate::p2p::{HandshakeMessage, SyncRequestMessage};

        // Build real Alcor snapshot at #15 + real blocks #16..=#20.
        let root = tempfile::tempdir().unwrap();
        let spec = ChainSpec::from_toml_str(include_str!("../../../../specs/alcor-testnet.toml"))
            .expect("load alcor spec");
        let chain_id = spec.network.chain_id;
        let genesis =
            resolve_legacy_spring_genesis(ALCOR_TESTNET_LEGACY_GENESIS_JSON, &spec, None).unwrap();
        let mut source = ChainState::new_in_memory(ReversibleLimits::default());
        seed_legacy_genesis_chain_state(&mut source, &spec, &genesis).unwrap();
        let mut leg = LegacyReplayState::from_genesis(
            spec.clone(),
            genesis.header.timestamp,
            genesis.spring_genesis.initial_key,
        )
        .unwrap();
        let mut exec =
            LegacyBlockExecutor::new(ExecutionTier::Wasmi, &WasmConfig::SPRING_DEFAULT, None)
                .unwrap();
        let mut reader = FcReader::new(include_bytes!(
            "../../../core/antelope-chain/tests/fixtures/alcor_legacy_blocks_1_to_33.fc"
        ));
        let mut blocks = Vec::new();
        while reader.remaining() != 0 {
            blocks.push(PrimSignedBlock::fc_decode(&mut reader).unwrap());
        }
        for block in &blocks[1..=15] {
            leg = leg.apply_block(&mut source, &mut exec, block).unwrap();
        }
        source.commit_irreversible_with_sync(15, true).unwrap();
        source.pop_reversible_block().unwrap();
        let snap_path = root.path().join("alcor-15.bin");
        source
            .export_to_v8_snapshot_writer(&mut File::create(&snap_path).unwrap())
            .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = listener.local_addr().unwrap();
        let p2p_blocks: Vec<SignedBlock> = blocks[15..20]
            .iter()
            .cloned()
            .map(SignedBlock::from_primitives)
            .collect();
        let expected_head_id = blocks[19].block_id().unwrap();
        let block_15_id = blocks[14].block_id().unwrap();
        let block_20_id = expected_head_id;

        let peer_task = tokio::spawn(async move {
            let peer_node_id = Checksum256::from_bytes([0x99; 32]);

            // Session 1: serve #16..=#17 (out-of-order to exercise buffered-drain loop),
            // send Time + Handshake heartbeat probes, verify fresh head=#17 reply, then drop.
            let (mut s1, _) = listener.accept().await.unwrap();
            let _ = s1.set_nodelay(true);
            let NetMessage::Handshake(hs1) =
                read_mock_p2p_frame(&mut s1, Duration::from_secs(2)).await
            else {
                panic!("expected initial handshake on session 1");
            };
            assert_eq!(hs1.fork_db_head_num, 15);
            let peer_hs1 = HandshakeMessage::new_full_node(
                chain_id,
                peer_node_id,
                15,
                block_15_id,
                20,
                block_20_id,
                1,
            );
            write_mock_p2p_frame(&mut s1, &NetMessage::Handshake(Box::new(peer_hs1))).await;

            assert_eq!(
                read_mock_p2p_frame(&mut s1, Duration::from_secs(2)).await,
                NetMessage::SyncRequest(SyncRequestMessage {
                    start_block: 16,
                    end_block: 17,
                })
            );
            // Send #17 before #16 so `pending` drain loop runs.
            write_mock_p2p_block(&mut s1, &p2p_blocks[1]).await;
            write_mock_p2p_block(&mut s1, &p2p_blocks[0]).await;

            // Wait for SyncRequest(18..=19), which proves #16 and #17 are applied and head=#17
            // has been published to the transport watch channel.
            assert_eq!(
                read_mock_p2p_frame(&mut s1, Duration::from_secs(2)).await,
                NetMessage::SyncRequest(SyncRequestMessage {
                    start_block: 18,
                    end_block: 19,
                })
            );

            // Probe both Time ping and Handshake heartbeat on session 1 before dropping it.
            let ping_xmt = 1_700_000_123_456_789_000_i64;
            write_mock_p2p_frame(
                &mut s1,
                &NetMessage::Time(TimeMessage {
                    org: 0,
                    rec: 0,
                    xmt: ping_xmt,
                    dst: 0,
                }),
            )
            .await;
            let rehs = HandshakeMessage::new_full_node(
                chain_id,
                peer_node_id,
                15,
                block_15_id,
                20,
                block_20_id,
                2,
            );
            write_mock_p2p_frame(&mut s1, &NetMessage::Handshake(Box::new(rehs))).await;

            let mut saw_time = false;
            let mut saw_hs = false;
            while !(saw_time && saw_hs) {
                match read_mock_p2p_frame(&mut s1, Duration::from_secs(2)).await {
                    NetMessage::Time(tm) if tm.org == ping_xmt => saw_time = true,
                    NetMessage::Time(tm) if tm.org == 0 => {}
                    NetMessage::Handshake(reply) => {
                        assert_eq!(
                            reply.fork_db_head_num, 17,
                            "re-handshake reply must carry updated head #17"
                        );
                        saw_hs = true;
                    }
                    other => panic!("unexpected frame on session 1 probe: {other:?}"),
                }
            }
            // Abruptly disconnect to force reconnect.
            drop(s1);

            // Session 2: accept reconnect, verify head=#17, and serve remaining blocks #18..=#20.
            let (mut s2, _) = listener.accept().await.unwrap();
            let _ = s2.set_nodelay(true);
            let NetMessage::Handshake(hs2) =
                read_mock_p2p_frame(&mut s2, Duration::from_secs(2)).await
            else {
                panic!("expected reconnect handshake on session 2");
            };
            assert_eq!(hs2.fork_db_head_num, 17);
            let peer_hs2 = HandshakeMessage::new_full_node(
                chain_id,
                peer_node_id,
                15,
                block_15_id,
                20,
                block_20_id,
                1,
            );
            write_mock_p2p_frame(&mut s2, &NetMessage::Handshake(Box::new(peer_hs2))).await;

            assert_eq!(
                read_mock_p2p_frame(&mut s2, Duration::from_secs(2)).await,
                NetMessage::SyncRequest(SyncRequestMessage {
                    start_block: 18,
                    end_block: 19,
                })
            );
            write_mock_p2p_block(&mut s2, &p2p_blocks[2]).await;
            write_mock_p2p_block(&mut s2, &p2p_blocks[3]).await;

            assert_eq!(
                read_mock_p2p_frame(&mut s2, Duration::from_secs(2)).await,
                NetMessage::SyncRequest(SyncRequestMessage {
                    start_block: 20,
                    end_block: 20,
                })
            );
            write_mock_p2p_block(&mut s2, &p2p_blocks[4]).await;
        });

        let mut cfg = minimal_replay_cfg(snap_path.display().to_string());
        cfg.chain_id = chain_id;
        cfg.spec = spec;
        cfg.backend = ReplayBackendKind::Mem;
        cfg.temp_dir = Some(root.path().join("scratch"));
        cfg.source = Some(ReplaySource::P2pPeer(peer_addr.to_string()));
        cfg.max_blocks = None;
        cfg.end_block = Some(20);
        cfg.sync_batch_size = 2;
        cfg.timeout = Duration::from_secs(5);

        let report = tokio::time::timeout(Duration::from_secs(10), run_replay(cfg))
            .await
            .expect("P2P replay with reconnect timed out")
            .expect("P2P replay with reconnect must succeed");
        peer_task.await.unwrap();

        assert_eq!(report.blocks_replayed, 5);
        assert_eq!(report.head_block_num, 20);
        assert_eq!(report.head_block_id, expected_head_id.to_string());
    }
}
