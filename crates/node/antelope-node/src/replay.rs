//! Production validating-node snapshot-forward replay driver (`antelope-node replay`)
//! with Layer 4 SHiP delta emission/verification and Layer 5 full-state Spring v8
//! portable snapshot export & canonical 25-section comparison.
//!
//! Wires all 5 Antelope layers via [`SavannaChainController`]:
//! - Layer 1: `antelope-primitives`, `antelope-crypto`
//! - Layer 2: `antelope-state` (`MemBackend` / `RedbBackend`, flat 3-level nested undo)
//! - Layer 3: `antelope-wasm-frontend`, `antelope-wasm-wasmi`, `antelope-host`
//! - Layer 4: `antelope-finality` (BLS12-381 QCs + Savanna LIB) + `antelope-chain`
//! - Layer 5: `antelope-snapshot` (25-section v8 export & canonical comparator) + P2P/RPC/file replay

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::{Duration, Instant};

use antelope_chain::{ChainController, ExecutionTier, SavannaChainController};
use antelope_primitives::{ChainSpec, Checksum256, FcEncode};
use antelope_snapshot::{CompareOptions, SnapshotSource, compare_snapshots};
use antelope_state::{
    BlockWriteSet, ChainState, DeltaSink, DurabilityMode, FinalizedBackend, SnapshotInput,
    StateError, TableMutation,
};
use anyhow::{Context, Result, anyhow, bail};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::p2p::{DEFAULT_SYNC_BATCH_SIZE, NetMessage, P2pClient, P2pError};
use crate::reversible_wal::{open_scratch_reversible_wal, open_scratch_reversible_wal_in};
use crate::rpc::{DEFAULT_MAX_RPC_RESPONSE_BYTES, RpcBlockClient};

/// Magic header for compact binary offline block-log files (`[ABLG\x01]` followed by
/// repeated `[u32 LE byte_len][raw fc::raw SignedBlock bytes]`).
pub const BLOCKS_FILE_MAGIC: [u8; 5] = *b"ABLG\x01";

/// Hard upper bound on a single offline block payload (`32 MiB`) to prevent OOM on corrupt files.
const MAX_OFFLINE_BLOCK_BYTES: usize = 32 * 1024 * 1024;

/// Hard upper bound on buffered out-of-order blocks during P2P sync.
const MAX_P2P_PENDING_BLOCKS: usize = 2_048;

/// Dedicated subdirectory under an explicit operator directory for temporary replay staging files.
const REPLAY_TMP_DIR_NAME: &str = ".replay-tmp";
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
    /// Spring v8 snapshot local path OR `https://` URL (or `http://` with `allow_insecure_http`).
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
    /// Final Savanna Last Irreversible Block (LIB) reached.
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

fn parent_dir_or_dot(path: &Path) -> PathBuf {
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
    fs::create_dir_all(staging_dir).with_context(|| {
        format!(
            "failed creating replay staging directory {}",
            staging_dir.display()
        )
    })?;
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

fn is_http_url(s: &str) -> bool {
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

async fn resolve_snapshot_path(cfg: &ReplayConfig) -> Result<(PathBuf, Option<TempFileGuard>)> {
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

    let suffix = if lower.ends_with(".zst") {
        ".bin.zst"
    } else if lower.ends_with(".gz") {
        ".bin.gz"
    } else {
        ".bin"
    };
    let mut tmp = create_replay_staging_file(&staging_dir, REPLAY_SNAP_DOWNLOAD_PREFIX, suffix)?;
    let mut hasher = Sha256::new();
    {
        let mut writer = BufWriter::new(tmp.as_file_mut());
        while let Some(chunk) = resp
            .chunk()
            .await
            .with_context(|| format!("reading snapshot stream from {url}"))?
        {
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
    if cfg.spec.extensions.profile.is_ultra() {
        bail!("{}", crate::node_runtime::ULTRA_PR1_STATEFUL_DISABLED_ERROR);
    }
    cfg.spec.require_spring_profile()?;
    cfg.spec.validate().context("invalid chain specification")?;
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

    let (snapshot_path, _snap_tmp_guard) = resolve_snapshot_path(&cfg).await?;

    match cfg.backend {
        ReplayBackendKind::Mem => {
            // PRR-052: long replays must survive historical finality stalls, so reversible
            // blocks spill to a private WAL under an explicit operator directory instead of
            // falling back to OS `/tmp` or hitting the in-memory cap.
            let (limits, _wal_guard) = match cfg.temp_dir.as_deref() {
                Some(dir) => open_scratch_reversible_wal_in(&dir.join(".reversible-wal"))?,
                None => open_scratch_reversible_wal(None)?,
            };
            let state = ChainState::new_in_memory(limits);
            run_replay_with_state(&cfg, &snapshot_path, state).await
        }
        ReplayBackendKind::Redb => {
            let redb_path = cfg.redb_path.as_ref().ok_or_else(|| {
                anyhow!("--redb-path <PATH> is required when --backend redb is selected")
            })?;
            let (limits, _wal_guard) = open_scratch_reversible_wal(Some(redb_path))?;
            let state = ChainState::open_redb(redb_path, DurabilityMode::Deferred, limits)
                .with_context(|| format!("failed to open redb state at {}", redb_path.display()))?;
            run_replay_with_state(&cfg, &snapshot_path, state).await
        }
        ReplayBackendKind::Mdbx => {
            let mdbx_path = cfg.mdbx_path.as_ref().ok_or_else(|| {
                anyhow!("--mdbx-path <DIR> is required when --backend mdbx is selected")
            })?;
            let (limits, _wal_guard) = open_scratch_reversible_wal(Some(mdbx_path))?;
            let load_opts = replay_snapshot_load_options(&cfg, Some(mdbx_path))?;
            let t_load = Instant::now();
            let load_summary = antelope_state::MdbxBackend::bulk_import_v8_snapshot_into_dir(
                mdbx_path,
                antelope_state::MdbxOptions::default(),
                SnapshotInput::Path(&snapshot_path),
                load_opts,
            )
            .with_context(|| {
                format!(
                    "failed to bulk-import Spring v8 snapshot from {}",
                    snapshot_path.display()
                )
            })?;
            let state = ChainState::open_mdbx(mdbx_path, DurabilityMode::NoMetaSync, limits)
                .with_context(|| format!("failed to open mdbx state at {}", mdbx_path.display()))?;
            run_replay_with_loaded_state(&cfg, state, load_summary, t_load).await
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
        .map(|d| d.join(".snapshot-sort-tmp"))
        .or_else(|| state_dir.map(|d| d.join(".snapshot-sort-tmp")));
    Ok(antelope_state::SnapshotLoadOptions {
        sort_memory_bytes,
        temp_dir,
    })
}

struct ReplayMetrics {
    blocks_replayed: u64,
    txs_applied: u64,
    tx_exec_us_total: u64,
    actions_executed: u64,
    qcs_verified: u64,
    emitted_deltas: Vec<BlockShipDeltas>,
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

async fn run_replay_with_state<B: FinalizedBackend + Send>(
    cfg: &ReplayConfig,
    snapshot_path: &Path,
    mut state: ChainState<B>,
) -> Result<ReplayReport> {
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
                "failed to load Spring v8 snapshot from {}",
                snapshot_path.display()
            )
        })?;
    run_replay_with_loaded_state(cfg, state, load_summary, t_load).await
}

async fn run_replay_with_loaded_state<B: FinalizedBackend + Send>(
    cfg: &ReplayConfig,
    state: ChainState<B>,
    load_summary: antelope_state::SnapshotLoadSummary,
    t_load: Instant,
) -> Result<ReplayReport> {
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

    let need_deltas = cfg.deltas_out.is_some() || cfg.verify_ship_deltas.is_some();

    let mut ctrl =
        SavannaChainController::from_chain_state_with_tier(cfg.spec.clone(), state, cfg.engine)
            .context("failed to initialize SavannaChainController from loaded snapshot")?;
    ctrl.set_contracts_console(cfg.contracts_console);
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
    };

    let t_replay = Instant::now();
    if !zero_blocks_requested {
        match cfg.source.as_ref() {
            Some(ReplaySource::BlocksFile(path)) => {
                replay_from_blocks_file(cfg, path, &mut ctrl, need_deltas, &mut metrics)?;
            }
            Some(ReplaySource::P2pPeer(peer)) => {
                replay_from_p2p(cfg, peer, &mut ctrl, need_deltas, &mut metrics).await?;
            }
            Some(ReplaySource::Rpc(url)) => {
                replay_from_rpc(cfg, url, &mut ctrl, need_deltas, &mut metrics).await?;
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

    // Flush finalized backend before snapshot export / report.
    ctrl.state().backend().sync()?;

    // Layer 4: Emit `--deltas-out` and verify `--verify-ship-deltas`.
    if let Some(deltas_path) = &cfg.deltas_out {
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

    let compare_candidate_path: Option<PathBuf> = if let Some(out_path) = &cfg.export_snapshot {
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let bs_bytes = ctrl
            .encode_v8_block_state_bytes()
            .context("failed encoding post-replay v8 block_state")?;
        ctrl.state_mut()
            .set_block_state_raw(bs_bytes)
            .context("failed persisting post-replay v8 block_state")?;
        let exp = ctrl
            .state()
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
        let staging_dir = resolve_replay_staging_dir(cfg, true).ok_or_else(|| {
            anyhow!(
                "--compare-snapshot temporary export requires an explicit staging directory (pass --temp-dir / --snapshot-temp-dir, --mdbx-path, or --redb-path)"
            )
        })?;
        let mut tmp =
            create_replay_staging_file(&staging_dir, REPLAY_COMPARE_EXPORT_PREFIX, ".bin")?;
        let bs_bytes = ctrl
            .encode_v8_block_state_bytes()
            .context("failed encoding post-replay v8 block_state")?;
        ctrl.state_mut()
            .set_block_state_raw(bs_bytes)
            .context("failed persisting post-replay v8 block_state")?;
        let tmp_display = tmp.path().display().to_string();
        {
            let mut writer = BufWriter::new(tmp.as_file_mut());
            let _exp = ctrl
                .state()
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

    let head = ctrl.head();
    let report = ReplayReport {
        network: cfg.spec.network.name.clone(),
        chain_id: ctrl.chain_id().to_string(),
        backend: cfg.backend.as_str().to_owned(),
        engine: ctrl.execution_tier().as_str().to_owned(),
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

struct ReplayDeltaSink {
    captured: Option<BlockWriteSet>,
}

impl DeltaSink for ReplayDeltaSink {
    fn on_block_deltas(&mut self, write_set: &BlockWriteSet) -> Result<(), StateError> {
        self.captured = Some(write_set.clone());
        Ok(())
    }
}

fn apply_one_block<B: FinalizedBackend + Send>(
    ctrl: &mut SavannaChainController<B>,
    raw_block: &[u8],
    need_deltas: bool,
    metrics: &mut ReplayMetrics,
) -> Result<u32> {
    let mut sink = ReplayDeltaSink { captured: None };
    let detailed = ctrl
        .apply_block_with_sink(
            raw_block,
            need_deltas.then_some(&mut sink as &mut dyn DeltaSink),
        )
        .with_context(|| {
            format!(
                "consensus validation failed after head block #{}",
                ctrl.head().block_num
            )
        })?;
    metrics.blocks_replayed += 1;
    metrics.txs_applied += u64::from(detailed.outcome.transactions_applied);
    let block_tx_exec_us = accumulate_block_tx_exec_us(
        detailed.outcome.transactions_applied,
        detailed.ship_trace_extras.iter().map(|e| e.elapsed_us),
        detailed.profile.trx_exec_us,
    );
    metrics.tx_exec_us_total = metrics.tx_exec_us_total.saturating_add(block_tx_exec_us);
    metrics.actions_executed += u64::from(detailed.outcome.actions_executed);
    if detailed.qc_verified {
        metrics.qcs_verified += 1;
    }
    if need_deltas && let Some(ws) = sink.captured.take() {
        let ship_bytes = detailed
            .ship_deltas
            .to_ship_bytes()
            .context("failed encoding Spring SHiP table_delta_v0 wire bytes")?;
        metrics
            .emitted_deltas
            .push(BlockShipDeltas::from_write_set_with_ship_bytes(
                &ws,
                Some(&ship_bytes),
            ));
    }
    Ok(detailed.outcome.block_num)
}

fn replay_from_blocks_file<B: FinalizedBackend + Send>(
    cfg: &ReplayConfig,
    path: &Path,
    ctrl: &mut SavannaChainController<B>,
    need_deltas: bool,
    metrics: &mut ReplayMetrics,
) -> Result<()> {
    let blocks = read_blocks_file(path)?;
    for raw in blocks {
        if should_stop(cfg, ctrl.head().block_num, metrics.blocks_replayed) {
            break;
        }
        apply_one_block(ctrl, &raw, need_deltas, metrics)?;
    }
    if let Some(end) = cfg.end_block
        && ctrl.head().block_num < end
        && cfg
            .max_blocks
            .is_none_or(|max| metrics.blocks_replayed < max)
    {
        bail!(
            "blocks file {} ended at block #{} before requested --end-block {end}",
            path.display(),
            ctrl.head().block_num
        );
    }
    Ok(())
}

async fn replay_from_p2p<B: FinalizedBackend + Send>(
    cfg: &ReplayConfig,
    peer_addr: &str,
    ctrl: &mut SavannaChainController<B>,
    need_deltas: bool,
    metrics: &mut ReplayMetrics,
) -> Result<()> {
    const MAX_P2P_RECONNECTS: usize = 5;
    let mut consecutive_disconnects = 0usize;

    while !should_stop(cfg, ctrl.head().block_num, metrics.blocks_replayed) {
        let blocks_before_session = metrics.blocks_replayed;
        match replay_from_p2p_session(cfg, peer_addr, ctrl, need_deltas, metrics).await {
            Ok(()) => return Ok(()),
            Err(P2pSessionErr::Transient(err)) => {
                if metrics.blocks_replayed > blocks_before_session {
                    consecutive_disconnects = 0;
                }
                consecutive_disconnects += 1;
                if consecutive_disconnects > MAX_P2P_RECONNECTS {
                    return Err(err).with_context(|| {
                        format!(
                            "P2P recv error from {peer_addr} after {} replayed blocks (head={}) and {MAX_P2P_RECONNECTS} reconnect attempts",
                            metrics.blocks_replayed,
                            ctrl.head().block_num
                        )
                    });
                }
                eprintln!(
                    "antelope-node replay: P2P peer {peer_addr} disconnected ({err}) at head=#{}, reconnecting ({consecutive_disconnects}/{MAX_P2P_RECONNECTS})...",
                    ctrl.head().block_num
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

async fn replay_from_p2p_session<B: FinalizedBackend + Send>(
    cfg: &ReplayConfig,
    peer_addr: &str,
    ctrl: &mut SavannaChainController<B>,
    need_deltas: bool,
    metrics: &mut ReplayMetrics,
) -> std::result::Result<(), P2pSessionErr> {
    let mut client = P2pClient::connect(peer_addr, cfg.chain_id, cfg.timeout, cfg.max_frame_bytes)
        .await
        .with_context(|| format!("failed to connect P2P peer {peer_addr}"))
        .map_err(P2pSessionErr::Fatal)?;

    let head = ctrl.head();
    let lib_num = head.last_irreversible_block_num;
    let lib_id = ctrl
        .header_state()
        .core()
        .get_block_reference(lib_num)
        .map_or(head.block_id, |r| r.block_id);

    let peer_hs = client
        .handshake(
            cfg.chain_id,
            lib_num,
            lib_id,
            head.block_num,
            head.block_id,
            cfg.timeout,
        )
        .await
        .with_context(|| format!("P2P handshake failed with {peer_addr}"))
        .map_err(P2pSessionErr::Fatal)?;

    let mut peer_head = peer_hs.fork_db_head_num;
    println!(
        "antelope-node replay: P2P handshake OK peer={} agent='{}' proto_v={} peer_head={} peer_lib={}",
        peer_addr,
        peer_hs.agent,
        peer_hs.protocol_version(),
        peer_head,
        peer_hs.fork_db_root_num,
    );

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

    if let Some((start, end)) =
        compute_batch(ctrl.head().block_num, peer_head, metrics.blocks_replayed)
    {
        client
            .request_sync_blocks(start, end, cfg.timeout)
            .await
            .map_err(P2pSessionErr::Transient)?;
        inflight_end = end;
    }

    while !should_stop(cfg, ctrl.head().block_num, metrics.blocks_replayed) {
        let msg = match client.recv_message(cfg.timeout).await {
            Ok(m) => m,
            Err(P2pError::GoAway { reason, detail }) => {
                return Err(P2pSessionErr::Fatal(anyhow!(
                    "peer {peer_addr} sent go_away: {reason:?} ({detail})"
                )));
            }
            Err(e @ (P2pError::Closed | P2pError::Io(_) | P2pError::Timeout(_))) => {
                return Err(P2pSessionErr::Transient(e));
            }
            Err(e) => {
                return Err(P2pSessionErr::Fatal(anyhow::Error::from(e).context(
                    format!(
                        "P2P recv error from {peer_addr} after {} replayed blocks (head={})",
                        metrics.blocks_replayed,
                        ctrl.head().block_num
                    ),
                )));
            }
        };

        match msg {
            NetMessage::SignedBlock(sb) => {
                let bnum = sb.block_num();
                if bnum > peer_head {
                    peer_head = bnum;
                }
                let expected_next = ctrl.head().block_num.saturating_add(1);
                if bnum < expected_next {
                    continue;
                }

                let raw = sb
                    .to_fc_bytes()
                    .with_context(|| format!("failed encoding P2P block #{bnum} to fc::raw"))
                    .map_err(P2pSessionErr::Fatal)?;

                if bnum == expected_next {
                    apply_one_block(ctrl, &raw, need_deltas, metrics)
                        .map_err(P2pSessionErr::Fatal)?;
                    // Drain any contiguous buffered blocks.
                    while !should_stop(cfg, ctrl.head().block_num, metrics.blocks_replayed) {
                        let next = ctrl.head().block_num.saturating_add(1);
                        let Some(buffered) = pending.remove(&next) else {
                            break;
                        };
                        apply_one_block(ctrl, &buffered, need_deltas, metrics)
                            .map_err(P2pSessionErr::Fatal)?;
                    }
                    if metrics.blocks_replayed > 0 && metrics.blocks_replayed.is_multiple_of(500) {
                        println!(
                            "antelope-node replay: progress blocks={} head={} lib={} txs={} actions={}",
                            metrics.blocks_replayed,
                            ctrl.head().block_num,
                            ctrl.head().last_irreversible_block_num,
                            metrics.txs_applied,
                            metrics.actions_executed,
                        );
                    }
                } else if bnum <= inflight_end.max(expected_next.saturating_add(batch_size))
                    && pending.len() < MAX_P2P_PENDING_BLOCKS
                {
                    pending.entry(bnum).or_insert(raw);
                }

                if !should_stop(cfg, ctrl.head().block_num, metrics.blocks_replayed)
                    && ctrl.head().block_num >= inflight_end
                {
                    if let Some((start, end)) =
                        compute_batch(ctrl.head().block_num, peer_head, metrics.blocks_replayed)
                    {
                        client
                            .request_sync_blocks(start, end, cfg.timeout)
                            .await
                            .map_err(P2pSessionErr::Transient)?;
                        inflight_end = end;
                    } else if inflight_end > 0 {
                        let cur = ctrl.head();
                        let lib_id = ctrl
                            .header_state()
                            .core()
                            .get_block_reference(cur.last_irreversible_block_num)
                            .map_or(cur.block_id, |r| r.block_id);
                        client
                            .send_handshake(
                                cfg.chain_id,
                                cur.last_irreversible_block_num,
                                lib_id,
                                cur.block_num,
                                cur.block_id,
                                cfg.timeout,
                            )
                            .await
                            .map_err(P2pSessionErr::Transient)?;
                        inflight_end = 0;
                    }
                }
            }
            NetMessage::Handshake(hs) => {
                if hs.chain_id != cfg.chain_id {
                    return Err(P2pSessionErr::Fatal(anyhow!(
                        "peer {peer_addr} re-handshake chain_id mismatch: expected {}, got {}",
                        cfg.chain_id,
                        hs.chain_id
                    )));
                }
                if hs.fork_db_head_num > peer_head {
                    peer_head = hs.fork_db_head_num;
                }
                if !should_stop(cfg, ctrl.head().block_num, metrics.blocks_replayed)
                    && ctrl.head().block_num >= inflight_end
                    && let Some((start, end)) =
                        compute_batch(ctrl.head().block_num, peer_head, metrics.blocks_replayed)
                {
                    client
                        .request_sync_blocks(start, end, cfg.timeout)
                        .await
                        .map_err(P2pSessionErr::Transient)?;
                    inflight_end = end;
                }
            }
            NetMessage::Time(tm) => {
                let _ = client.send_time_reply(&tm, cfg.timeout).await;
            }
            NetMessage::GoAway(ga) => {
                return Err(P2pSessionErr::Fatal(anyhow!(
                    "peer {peer_addr} sent go_away: {:?} ({})",
                    ga.reason,
                    ga.reason.as_str()
                )));
            }
            NetMessage::ChainSize(cs) if cs.last_irreversible_block_num > peer_head => {
                peer_head = cs.last_irreversible_block_num;
            }
            _ => {}
        }
    }

    Ok(())
}

async fn replay_from_rpc<B: FinalizedBackend + Send>(
    cfg: &ReplayConfig,
    rpc_url: &str,
    ctrl: &mut SavannaChainController<B>,
    need_deltas: bool,
    metrics: &mut ReplayMetrics,
) -> Result<()> {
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

    while !should_stop(cfg, ctrl.head().block_num, metrics.blocks_replayed) {
        let next_num = ctrl.head().block_num.saturating_add(1);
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
        apply_one_block(ctrl, &raw, need_deltas, metrics)?;
        if metrics.blocks_replayed > 0 && metrics.blocks_replayed.is_multiple_of(500) {
            println!(
                "antelope-node replay: progress blocks={} head={} lib={} txs={} actions={}",
                metrics.blocks_replayed,
                ctrl.head().block_num,
                ctrl.head().last_irreversible_block_num,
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
            verify_ship_deltas: None,
            json_report: None,
            timeout: Duration::from_secs(5),
            max_frame_bytes: 1024 * 1024,
            sync_batch_size: DEFAULT_SYNC_BATCH_SIZE,
            max_rpc_response_bytes: None,
            contracts_console: false,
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
        let err = resolve_snapshot_path(&cfg_missing)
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
        let (dl_path, dl_guard) = resolve_snapshot_path(&cfg_ok)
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
}
