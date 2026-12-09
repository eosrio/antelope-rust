//! Single-writer full-node runtime (`antelope-node run`) orchestrating:
//! - Dedicated single-threaded OS chain writer owning [`SavannaChainController`]
//!   (`Mem` / `Redb` / `Mdbx`, `Wasmi` / `Winch` / `Cranelift` / `Tiered` / `Lockstep`),
//!   [`ForkDbStore`], and durable append-only [`BlockLog`] progression,
//! - Inbound binary P2P server ([`P2pServer`]) + outbound P2P sync peers ([`P2pClient`]),
//! - Off-thread HTTP/1.1 Spring `chain_api_plugin` server ([`HttpApiServer`], keeping
//!   all JSON & `rs_abieos` ABI work strictly off the consensus writer thread),
//! - Pure-Rust RFC 6455 SHiP v1 WebSocket server ([`ShipServer`] + [`ShipArchive`]),
//! - Periodic and on-demand atomic 25-section Spring v8 portable snapshot export.
//!
//! Zero `unsafe` code throughout.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufWriter, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock, mpsc as std_mpsc};
use std::thread::JoinHandle as ThreadJoinHandle;
use std::time::{Duration, Instant};

use antelope_chain::{
    AccountQueryInfo, AccountsByAuthorizersRequest, AccountsByAuthorizersResult, Asset,
    BlockApplyOutcome, BlockExecutionProfile, BlockFinalityData, ChainController, ChainError,
    ChainInfoSnapshot, CurrencyStats, DeepBlockEvent, DeepEventSink, DetailedBlockOutcome,
    ExecutionTier, HeadState, PreRecoveredBlock, PreRecoveredTx, PreRecoveryPool,
    ProduceBlockRequest, ProducedBlockOutcome, ProducersQueryRequest, ProducersQueryResult,
    RawCodeAndAbi, SavannaChainController, ShipBlockDeltas, TableRowsRawResult, TableRowsRequest,
    TransactionTrace, speculative_advance_header_state,
};
use antelope_crypto::{LocalKeyStore, SavannaMerkle, parse_signature_provider_lines};
use antelope_finality::{
    BlsSecretKey, FileSafetyStore, SavannaBlockHeaderState, SavannaBootstrapState, VerifiedQcProof,
};
use antelope_primitives::{
    BlockSlot, ChainSpec, Checksum256, FcDecode, FcEncode, FinalityLeafNode, IncrementalMerkleTree,
    Name, PackedTransaction, SavannaValidState, SignedBlock, TimingSpec, Transaction,
    TransactionReceiptTrx, WirePublicKey,
};
use antelope_state::{
    BlockWriteSet, ChainState, DurabilityMode, FinalizedBackend, MdbxBackend, MemBackend,
    RedbBackend, ReversibleLimits, RollingSha256CommitmentHook, SnapshotInput, StateCommitmentHook,
    StateError, StateStore, StorageSlot, get_finalized_account_abi, scan_contract_kv_at_watermark,
};
use anyhow::{Context, Result, anyhow, bail, ensure};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::{broadcast, mpsc as tokio_mpsc, oneshot, watch};
use tokio::task::JoinHandle;

use crate::block_log::{
    BlockLog, BlockLogConfig, BlockLogFormat, ForkDbEntry, ForkDbStore,
    HYBRID_CUTOFF_FILENAME as BLOCKS_HYBRID_CUTOFF_FILENAME,
    HybridCutoffManifest as BlocksHybridCutoffManifest,
    detect_on_disk_format as detect_block_log_format,
};
use crate::block_log_spring::{SpringBlockLog, SpringBlockLogConfig};
use crate::config::parse_p2p_tx_isolated_peer;
pub use crate::config::{DeepApiRuntimeConfig, NodeStorageConfig};
use crate::deep_api::{
    DeepActionRecord, DeepApiError, DeepApiServer, DeepApiStats, DeepApiStatsSnapshot,
    DeepApiStatus, DeepDeltaArchive, DeepMutationRecord, DeepScanResult, DeepScanRow,
    DeepStateSource, DeepStreamEvent, ERR_BAD_REQUEST,
};
use crate::ha_mesh::{
    HaChainHealth, HaHandoffRequest, HaHandoffResponse, HaMeshHandle, HaMeshService, HaMeshStatus,
    HaRoleEvent, HaSafetyStore, HaSigningGate,
};
use crate::http_api::{
    ActionProofResponse, ApiError, BlockLookup, ChainApiService, HttpApiConfig, HttpApiHandle,
    HttpApiServer, LightBootstrapLookup, LightBootstrapResponse, SnapshotCreatedInfo,
};
use crate::monitor::{
    ActionSample, BlockLogBoundsFn, BlockTelemetryInput, ForkTreeView, MonitorConfig,
    MonitorServer, MonitorServerHandle, SharedStateCommitment, TelemetryHub, TelemetryInit,
};
use crate::p2p::{
    DEFAULT_SYNC_BATCH_SIZE, GoAwayReason, NetMessage, P2pClient, P2pError, TimeMessage,
    VoteMessage as WireVoteMessage, generate_ephemeral_node_id,
};
use crate::p2p_server::{
    BlockProvider, ChainHeadInfo, InboundP2pEvent, IpCidr, P2pServer, P2pServerConfig,
    P2pServerHandle, PeerRegistry, encode_raw_variant_frame, encode_vote_payload, frame_payload,
};
use crate::producer::{
    BranchInsertOutcome, DEFAULT_DRAIN_MIN_QUIET_SECONDS, FinalizerVoterPool, ForkVoteOutcome,
    PendingTrxPool, ProducerDrainRequest, ProducerDrainState, ProducerDrainStatus,
    ProducerNodeConfig, ProducerRuntimeOptions, ProducerRuntimeOptionsUpdate, QcProofMatchKind,
    SavannaForkTree, compute_producer_window, current_unix_sec, current_unix_us,
    extract_qc_from_signed_block, finality_vote_to_wire, is_last_block_of_round,
    is_safe_to_drain_now, next_production_slot, scheduled_producer_at, unix_us_to_slot,
    wire_vote_to_finality,
};
use crate::replay::ReplayBackendKind;
use crate::reversible_wal::{ReversibleWalGuard, ReversibleWalSettings, open_node_reversible_wal};
use crate::shadow::export_snapshot_v8_atomic;
use crate::ship_server::{
    BlockPosition, DEFAULT_SHIP_ARCHIVE_CAPACITY, DEFAULT_SHIP_DISK_HOT_RAM_CAPACITY, ShipArchive,
    ShipBlockLookup, ShipBlockRecord, ShipServer, ShipServerConfig, ShipServerHandle,
    ShipWriteBarrier, pack_ship_traces,
};
use crate::ship_store::{
    HYBRID_CUTOFF_FILENAME as SHIP_HYBRID_CUTOFF_FILENAME, ShipDiskStore, ShipDiskStoreOptions,
    ShipStorageFormat, ShipStreamMask, detect_ship_storage_format,
};
use crate::ship_store_spring::{
    DEFAULT_SPRING_RETAINED_DIR, MAX_SPRING_ZLIB_LEVEL, SpringShipCatalogConfig, SpringShipStore,
    SpringShipStoreConfig,
};
use crate::snapshot_import_marker::{
    SnapshotImportMarker, ensure_no_incomplete_snapshot_load, ensure_no_interrupted_snapshot_import,
};
use crate::wormwire::{
    WormDbActionRecord, WormDbMutationRecord, WormDbPushConfig, WormDbPushEvent, WormDbPushHandle,
    WormDbPushSender, WormDbPushWorker, WormDbSinkStats, WormDbSinkStatsSnapshot,
};

/// Bounded command channel depth between async networking/API tasks and the single chain writer.
const WRITER_CHANNEL_CAPACITY: usize = 256;

/// Bounded ordered queue depth between `antelope-chain-writer` and the dedicated background
/// `antelope-ship-writer` serialization/compression/persistence thread.
const SHIP_WRITER_CHANNEL_CAPACITY: usize = 128;

/// Maximum buffered out-of-order blocks per outbound P2P peer sync session.
const MAX_OUTBOUND_PENDING_BLOCKS: usize = 1_024;

/// Recent canonical blocks kept in the lock-minimal P2P/HTTP read cache. Only finalized blocks
/// (`<= LIB`, already in the block log) are evicted: every reversible block above LIB stays
/// cached however deep a finality stall gets, because the block log cannot serve it yet
/// (PRR-053).
const MAX_REVERSIBLE_CACHE_BLOCKS: usize = 2_048;

/// Reversible depth (`head - LIB`) at which the node starts warning that finality is stalled.
/// Savanna normally finalizes within a few blocks; 240 blocks is about two minutes at 0.5 s.
const REVERSIBLE_DEPTH_WARN_BLOCKS: u32 = 240;

/// Maximum recent canonical blocks kept in the lock-minimal Savanna light-client bootstrap &
/// action-proof cache (`GET/POST /v1/chain/get_light_bootstrap`, `POST /v1/chain/get_action_proof`).
const MAX_LIGHT_PROOF_CACHE_BLOCKS: usize = 512;

/// Monotonic counter for temporary snapshot download paths.
static TMP_DOWNLOAD_SEQ: AtomicU64 = AtomicU64::new(1);

/// Full configuration for [`NodeRuntime::start`].
#[derive(Debug, Clone)]
pub struct NodeRuntimeConfig {
    /// Loaded chain specification (`specs/*.toml`).
    pub spec: ChainSpec,
    /// Active 32-byte chain ID.
    pub chain_id: Checksum256,
    /// Allow `chain_id` to differ from `spec.network.chain_id`.
    pub allow_chain_id_override: bool,
    /// Spring v8 portable snapshot local path or `https://` URL.
    ///
    /// Optional when resuming an already-initialized persistent (`mdbx` / `redb`) `data_dir`;
    /// required on fresh bootstrap, with `--backend mem`, or when `reset_from_snapshot` is `true`.
    pub snapshot: Option<String>,
    /// Force wiping and re-importing `snapshot` even when valid persisted state already exists.
    pub reset_from_snapshot: bool,
    /// Optional expected SHA-256 hex digest pinning `snapshot`.
    pub snapshot_sha256: Option<Checksum256>,
    /// Explicitly allow plain `http://` snapshot URLs (disabled by default).
    pub allow_insecure_http: bool,
    /// Finalized state backend (`mem`, `redb`, or `mdbx`).
    pub backend: ReplayBackendKind,
    /// Root node data directory (`blocks/`, `fork_db.dat`, optional default state & snapshots).
    pub data_dir: PathBuf,
    /// Optional explicit `.redb` file path (defaults to `<data_dir>/state.redb`).
    pub redb_path: Option<PathBuf>,
    /// Optional explicit `libmdbx` directory path (defaults to `<data_dir>/state-mdbx`).
    pub mdbx_path: Option<PathBuf>,
    /// WASM execution tier (`wasmi`, `winch`, `cranelift`, `tiered`, or `lockstep`).
    pub engine: ExecutionTier,
    /// Optional local TCP address for inbound binary Antelope P2P server (`--p2p-listen`).
    pub p2p_listen: Option<SocketAddr>,
    /// Outbound P2P peers (`HOST:PORT`) to sync and follow (`--p2p-peer`, repeatable).
    pub p2p_peers: Vec<String>,
    /// Suppress outbound `packed_transaction` gossip for all P2P peers (e.g., private BP nodes),
    /// while blocks and Savanna votes continue flowing at full priority.
    pub p2p_suppress_tx_gossip: bool,
    /// Peer IPv4/IPv6 addresses or CIDR ranges isolated from outbound `packed_transaction` gossip
    /// (parsed via [`IpCidr`]).
    pub p2p_tx_isolated_peers: Vec<String>,
    /// Optional local TCP address for off-thread HTTP/1.1 Chain API server (`--http-listen`).
    pub http_listen: Option<SocketAddr>,
    /// Optional local TCP address for pure-Rust RFC 6455 SHiP v1 WebSocket server (`--ship-listen`).
    pub ship_listen: Option<SocketAddr>,
    /// Optional directory for persistent crash-safe indexed on-disk SHiP v1 history archive
    /// (`ship_history.log` + `ship_history.index`; `--ship-dir`).
    pub ship_dir: Option<PathBuf>,
    /// Optional isolated local TCP address for read-only operator WebUI, SSE, and Prometheus
    /// `/metrics` server (`--monitor-listen`).
    pub monitor_listen: Option<SocketAddr>,
    /// Optional opt-in `ADEP` v1 Deep API binary TCP server configuration (`[deep_api]`).
    /// When `None` (default), zero delta archive or deep-event work runs on the hot path.
    pub deep_api: Option<DeepApiRuntimeConfig>,
    /// Optional opt-in native WormWire v1 asynchronous push sink configuration (`[wormdb]`).
    /// When `None` (default), zero WormWire push work runs on the hot path.
    pub wormdb: Option<WormDbPushConfig>,
    /// Enable deterministic rolling SHA-256 finalized state commitment hook (`[node].state_commitment_hook`).
    /// When `false` (default), zero write-set buffering or commitment hashing occurs.
    pub state_commitment_hook: bool,
    /// Enable Savanna `finality_data` history on SHiP v1 (`--finality-data-history`).
    pub finality_data_history: bool,
    /// Maximum recent blocks retained in the SHiP archive ring.
    pub ship_retain_blocks: usize,
    /// Optional directory for periodic & on-demand atomic Spring v8 snapshot exports (`--snapshot-dir`).
    pub snapshot_dir: Option<PathBuf>,
    /// Optional periodic atomic v8 snapshot interval in applied blocks (`--snapshot-interval-blocks`).
    pub snapshot_interval_blocks: Option<u64>,
    /// Explicitly enable `POST /v1/producer/create_snapshot` over HTTP (`--enable-admin-snapshot-api`).
    /// Disabled (`false` -> `403 Forbidden`) by default even when `snapshot_dir` is set.
    pub enable_admin_snapshot_api: bool,
    /// Per-socket I/O timeout for P2P, HTTP, and SHiP transports.
    pub io_timeout: Duration,
    /// Strict `SB-06` incoming P2P frame ceiling.
    pub max_frame_bytes: usize,
    /// Maximum blocks requested per outbound P2P `sync_request_message` batch.
    pub sync_batch_size: u32,
    /// Enable WASM contract console output (`prints*`).
    pub contracts_console: bool,
}

/// Describes how [`NodeRuntime`] initialized chain state on startup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BootMode {
    /// Bootstrapped fresh state from a Spring v8 portable snapshot.
    Snapshot {
        /// Snapshot head block height.
        block_num: u32,
    },
    /// Resumed directly from persisted `MDBX` or `Redb` finalized state (+ optional `fork_db.dat` replay).
    Resumed {
        /// Persistent storage backend name (`"mdbx"` or `"redb"`).
        backend: &'static str,
        /// Finalized checkpoint block height loaded from disk.
        checkpoint_block_num: u32,
        /// Number of reversible blocks replayed from `fork_db.dat` above the checkpoint.
        replayed_fork_db_blocks: usize,
    },
}

/// Result metadata returned by periodic or on-demand atomic v8 snapshot export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotExportSummary {
    /// Head block number captured in the exported v8 snapshot.
    pub block_num: u32,
    /// Canonical head block ID captured in the exported v8 snapshot.
    pub block_id: Checksum256,
    /// Final destination path of the atomically renamed snapshot file.
    pub path: PathBuf,
    /// Uncompressed SHA-256 digest of the exported 25-section v8 snapshot.
    pub uncompressed_sha256: Checksum256,
    /// Total chainbase rows serialized into the exported snapshot.
    pub total_rows: u64,
}

/// Snapshot of Track P2 fast-path hit/miss counters observed by [`NodeRuntimeHandle`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FastPathStats {
    /// Incoming block QCs verified via Fast Path 1 (`~0.01 us`, exact match with local best QC).
    pub qc_proof_exact_hits: u64,
    /// Incoming block QCs verified via Fast Path 2 (`~18 us`, cached-vote BLS12-381 G2 subset
    /// proof via `try_verify_incoming_qc_from_votes`).
    pub qc_proof_subset_hits: u64,
    /// Incoming block QCs that missed both fast paths and fell back to full BLS12-381 pairing.
    pub qc_proof_misses: u64,
    /// Non-empty incoming blocks dispatched to the off-thread [`PreRecoveryPool`].
    pub prerecover_block_dispatches: u64,
    /// Empty (0 packed-tx) incoming blocks that skipped [`PreRecoveryPool`] dispatch cleanly.
    pub prerecover_block_empty_skips: u64,
    /// Individual packed block transactions pre-recovered off-thread across dispatched blocks.
    pub prerecover_block_txs_recovered: u64,
    /// Incoming `push_transaction` calls whose signatures pre-recovered off-thread cleanly.
    pub prerecover_tx_hits: u64,
    /// Incoming `push_transaction` calls whose off-thread pre-recovery missed/failed (fail-closed
    /// fallback to canonical writer validation).
    pub prerecover_tx_misses: u64,
    /// Cached [`PreRecoveredTx`] mempool hints supplied to `produce_block_with_pre_recovered`.
    pub prerecover_mempool_hints_supplied: u64,
}

#[derive(Default)]
struct FastPathCounters {
    qc_proof_exact_hits: AtomicU64,
    qc_proof_subset_hits: AtomicU64,
    qc_proof_misses: AtomicU64,
    prerecover_block_dispatches: AtomicU64,
    prerecover_block_empty_skips: AtomicU64,
    prerecover_block_txs_recovered: AtomicU64,
    prerecover_tx_hits: AtomicU64,
    prerecover_tx_misses: AtomicU64,
    prerecover_mempool_hints_supplied: AtomicU64,
}

impl FastPathCounters {
    fn snapshot(&self) -> FastPathStats {
        FastPathStats {
            qc_proof_exact_hits: self.qc_proof_exact_hits.load(Ordering::Relaxed),
            qc_proof_subset_hits: self.qc_proof_subset_hits.load(Ordering::Relaxed),
            qc_proof_misses: self.qc_proof_misses.load(Ordering::Relaxed),
            prerecover_block_dispatches: self.prerecover_block_dispatches.load(Ordering::Relaxed),
            prerecover_block_empty_skips: self.prerecover_block_empty_skips.load(Ordering::Relaxed),
            prerecover_block_txs_recovered: self
                .prerecover_block_txs_recovered
                .load(Ordering::Relaxed),
            prerecover_tx_hits: self.prerecover_tx_hits.load(Ordering::Relaxed),
            prerecover_tx_misses: self.prerecover_tx_misses.load(Ordering::Relaxed),
            prerecover_mempool_hints_supplied: self
                .prerecover_mempool_hints_supplied
                .load(Ordering::Relaxed),
        }
    }

    fn record_qc_lookup(&self, block_num: u32, kind: Option<QcProofMatchKind>) {
        match kind {
            Some(QcProofMatchKind::Exact) => {
                self.qc_proof_exact_hits.fetch_add(1, Ordering::Relaxed);
            }
            Some(QcProofMatchKind::SubsetVotes) => {
                self.qc_proof_subset_hits.fetch_add(1, Ordering::Relaxed);
            }
            None => {
                self.qc_proof_misses.fetch_add(1, Ordering::Relaxed);
            }
        }
        let exact_hits = self.qc_proof_exact_hits.load(Ordering::Relaxed);
        let subset_hits = self.qc_proof_subset_hits.load(Ordering::Relaxed);
        let misses = self.qc_proof_misses.load(Ordering::Relaxed);
        tracing::debug!(
            block_num,
            qc_match = ?kind,
            exact_hits,
            subset_hits,
            misses,
            "Savanna VerifiedQcProof lookup"
        );
    }
}

#[derive(Debug, Default)]
struct ReversibleBlockCache {
    head: ChainHeadInfo,
    by_num: BTreeMap<u32, (Checksum256, Arc<[u8]>)>,
    by_id: HashMap<Checksum256, Arc<[u8]>>,
}

impl ReversibleBlockCache {
    /// Records canonical block `block_num` as the new head, dropping any stale higher heights
    /// from an abandoned branch, then trims the cache back to [`MAX_REVERSIBLE_CACHE_BLOCKS`]
    /// by evicting only finalized blocks (`<= LIB`). Reversible blocks above LIB are never
    /// evicted: until they are finalized and appended, this cache is the only place P2P peers
    /// and `get_block` can read them from (PRR-053).
    fn record(
        &mut self,
        block_num: u32,
        block_id: Checksum256,
        raw_signed_block: Arc<[u8]>,
        new_head: ChainHeadInfo,
    ) {
        self.head = new_head;
        // On fork switch, remove any stale higher block numbers from the abandoned branch.
        if let Some(next_num) = block_num.checked_add(1) {
            for (_, (old_id, _)) in self.by_num.split_off(&next_num) {
                self.by_id.remove(&old_id);
            }
        }
        if let Some((old_id, _)) = self
            .by_num
            .insert(block_num, (block_id, Arc::clone(&raw_signed_block)))
            && old_id != block_id
        {
            self.by_id.remove(&old_id);
        }
        self.by_id.insert(block_id, raw_signed_block);

        let lib = new_head.lib_block_num;
        while self.by_num.len() > MAX_REVERSIBLE_CACHE_BLOCKS {
            match self.by_num.first_key_value() {
                Some((&oldest, _)) if oldest <= lib => {}
                _ => break,
            }
            let Some((_, (old_id, _))) = self.by_num.pop_first() else {
                break;
            };
            self.by_id.remove(&old_id);
        }
    }
}

/// Per-block Savanna action-proof inputs cached in [`LightProofCache`] so
/// `POST /v1/chain/get_action_proof` serves complete two-step proofs off-thread with zero
/// consensus-writer roundtrips.
#[derive(Debug, Clone)]
struct BlockActionProofRecord {
    block_num: u32,
    block_id: Checksum256,
    action_mroot: Checksum256,
    finality_mroot: Checksum256,
    finality_leaf: FinalityLeafNode,
    pre_validation_tree: IncrementalMerkleTree,
    action_receipt_digests: Vec<Checksum256>,
}

/// Bounded, fork-switch-safe cache of recent Savanna light-client bootstrap checkpoints and
/// per-block action-receipt proof records (`MAX_LIGHT_PROOF_CACHE_BLOCKS = 512`).
#[derive(Debug, Default)]
struct LightProofCache {
    head_block_num: u32,
    lib_block_num: u32,
    bootstraps: BTreeMap<u32, (Checksum256, SavannaBootstrapState)>,
    bootstrap_ids: HashMap<Checksum256, u32>,
    action_proofs: BTreeMap<u32, BlockActionProofRecord>,
    action_proof_ids: HashMap<Checksum256, u32>,
}

impl LightProofCache {
    fn seed_bootstrap(
        &mut self,
        head: ChainHeadInfo,
        block_num: u32,
        block_id: Checksum256,
        bootstrap: SavannaBootstrapState,
    ) {
        self.head_block_num = head.head_block_num;
        self.lib_block_num = head.lib_block_num;
        if let Some(next_num) = block_num.checked_add(1) {
            for (_, (old_id, _)) in self.bootstraps.split_off(&next_num) {
                self.bootstrap_ids.remove(&old_id);
            }
        }
        if let Some((old_id, _)) = self.bootstraps.insert(block_num, (block_id, bootstrap))
            && old_id != block_id
        {
            self.bootstrap_ids.remove(&old_id);
        }
        self.bootstrap_ids.insert(block_id, block_num);
        while self.bootstraps.len() > MAX_LIGHT_PROOF_CACHE_BLOCKS {
            let Some((_, (old_id, _))) = self.bootstraps.pop_first() else {
                break;
            };
            self.bootstrap_ids.remove(&old_id);
        }
    }

    fn record_block(
        &mut self,
        new_head: ChainHeadInfo,
        bootstrap: SavannaBootstrapState,
        proof_record: BlockActionProofRecord,
    ) {
        let block_num = proof_record.block_num;
        let block_id = proof_record.block_id;
        self.head_block_num = new_head.head_block_num;
        self.lib_block_num = new_head.lib_block_num;

        // On fork switch, evict any stale higher heights from abandoned branches across both maps.
        if let Some(next_num) = block_num.checked_add(1) {
            for (_, (old_id, _)) in self.bootstraps.split_off(&next_num) {
                self.bootstrap_ids.remove(&old_id);
            }
            for (_, old_rec) in self.action_proofs.split_off(&next_num) {
                self.action_proof_ids.remove(&old_rec.block_id);
            }
        }

        if let Some((old_id, _)) = self.bootstraps.insert(block_num, (block_id, bootstrap))
            && old_id != block_id
        {
            self.bootstrap_ids.remove(&old_id);
        }
        self.bootstrap_ids.insert(block_id, block_num);

        if let Some(old_rec) = self.action_proofs.insert(block_num, proof_record)
            && old_rec.block_id != block_id
        {
            self.action_proof_ids.remove(&old_rec.block_id);
        }
        self.action_proof_ids.insert(block_id, block_num);

        while self.bootstraps.len() > MAX_LIGHT_PROOF_CACHE_BLOCKS {
            let Some((_, (old_id, _))) = self.bootstraps.pop_first() else {
                break;
            };
            self.bootstrap_ids.remove(&old_id);
        }
        while self.action_proofs.len() > MAX_LIGHT_PROOF_CACHE_BLOCKS {
            let Some((_, old_rec)) = self.action_proofs.pop_first() else {
                break;
            };
            self.action_proof_ids.remove(&old_rec.block_id);
        }
    }

    fn lookup_bootstrap(
        &self,
        lookup: LightBootstrapLookup,
    ) -> Result<(u32, Checksum256, &SavannaBootstrapState), ApiError> {
        match lookup {
            LightBootstrapLookup::Default => {
                if let Some((id, bs)) = self.bootstraps.get(&self.lib_block_num) {
                    return Ok((self.lib_block_num, *id, bs));
                }
                if let Some((id, bs)) = self.bootstraps.get(&self.head_block_num) {
                    return Ok((self.head_block_num, *id, bs));
                }
                self.bootstraps
                    .last_key_value()
                    .map(|(&bn, (id, bs))| (bn, *id, bs))
                    .ok_or_else(|| {
                        ApiError::UnknownBlock("no light-client bootstrap state cached yet".into())
                    })
            }
            LightBootstrapLookup::Block(BlockLookup::Num(n)) => self
                .bootstraps
                .get(&n)
                .map(|(id, bs)| (n, *id, bs))
                .ok_or_else(|| {
                    ApiError::UnknownBlock(format!(
                        "light-client bootstrap for block #{n} not found in cache"
                    ))
                }),
            LightBootstrapLookup::Block(BlockLookup::Id(id)) => self
                .bootstrap_ids
                .get(&id)
                .and_then(|bn| {
                    self.bootstraps
                        .get(bn)
                        .filter(|(stored_id, _)| *stored_id == id)
                        .map(|(stored_id, bs)| (*bn, *stored_id, bs))
                })
                .ok_or_else(|| {
                    ApiError::UnknownBlock(format!(
                        "light-client bootstrap for block {id} not found in cache"
                    ))
                }),
            LightBootstrapLookup::BlocksBehindHead(behind) => {
                let latest_bn = self.bootstraps.keys().next_back().copied().ok_or_else(|| {
                    ApiError::UnknownBlock("no light-client bootstrap state cached yet".into())
                })?;
                let target = latest_bn.saturating_sub(behind);
                self.bootstraps
                    .range(..=target)
                    .next_back()
                    .or_else(|| self.bootstraps.first_key_value())
                    .map(|(&bn, (id, bs))| (bn, *id, bs))
                    .ok_or_else(|| {
                        ApiError::UnknownBlock("no light-client bootstrap state cached yet".into())
                    })
            }
        }
    }

    fn lookup_action_proof(
        &self,
        lookup: BlockLookup,
    ) -> Result<&BlockActionProofRecord, ApiError> {
        match lookup {
            BlockLookup::Num(n) => self.action_proofs.get(&n).ok_or_else(|| {
                ApiError::UnknownBlock(format!(
                    "action proof record for block #{n} not found in cache"
                ))
            }),
            BlockLookup::Id(id) => self
                .action_proof_ids
                .get(&id)
                .and_then(|bn| self.action_proofs.get(bn).filter(|rec| rec.block_id == id))
                .ok_or_else(|| {
                    ApiError::UnknownBlock(format!(
                        "action proof record for block {id} not found in cache"
                    ))
                }),
        }
    }
}

/// Lock-minimal [`BlockProvider`] shared across `P2pServer`, `HttpApiServer`, and the
/// dedicated chain writer thread.
///
/// Serves reversible tip blocks from an in-memory bounded cache, Savanna light-client
/// bootstraps and action proofs from a dedicated bounded [`LightProofCache`], and finalized
/// historical blocks from the crash-safe [`BlockLog`], never blocking on consensus execution.
pub(crate) struct RuntimeBlockProvider {
    chain_id: Checksum256,
    cache: RwLock<ReversibleBlockCache>,
    light_cache: RwLock<LightProofCache>,
    block_log: RwLock<BlockLog>,
    /// Block number the first append into an EMPTY block log must carry (`0` = not pinned).
    /// Set at startup to the committed state block + 1 (Spring `blog.reset(chain_id, head + 1)`).
    block_log_empty_next: AtomicU32,
    /// Highest block number known to be durably stored (fsynced) in the block log, or the
    /// committed state block the log starts after while it is still empty (PRR-054). `fork_db`
    /// entries above this tip are never pruned, so a crash can be repaired from `fork_db.dat`.
    block_log_durable_tip: AtomicU32,
    /// Highest block committed to the finalized state backend, published by the chain writer
    /// after every deferred LIB commit (PRR-054). Always `<= block_log_durable_tip` once the
    /// block log holds blocks; the consensus LIB reported to clients is the header-state LIB.
    committed_lib: AtomicU32,
    /// Fault-injection failpoint: number of upcoming block log appends that must fail.
    injected_append_failures: AtomicU32,
}

impl RuntimeBlockProvider {
    fn new(
        chain_id: Checksum256,
        block_log: BlockLog,
        initial_head: ChainHeadInfo,
        initial_bootstrap: SavannaBootstrapState,
    ) -> Self {
        let mut light_cache = LightProofCache::default();
        let seed_num = initial_bootstrap.header.block_num();
        let seed_id = initial_bootstrap.block_id;
        light_cache.seed_bootstrap(initial_head, seed_num, seed_id, initial_bootstrap);
        let durable_tip = block_log.last_block_num().unwrap_or(0);
        Self {
            chain_id,
            cache: RwLock::new(ReversibleBlockCache {
                head: initial_head,
                by_num: BTreeMap::new(),
                by_id: HashMap::new(),
            }),
            light_cache: RwLock::new(light_cache),
            block_log: RwLock::new(block_log),
            block_log_empty_next: AtomicU32::new(0),
            block_log_durable_tip: AtomicU32::new(durable_tip),
            committed_lib: AtomicU32::new(0),
            injected_append_failures: AtomicU32::new(0),
        }
    }

    /// Publishes the finalized state backend's committed LIB (see `committed_lib`).
    fn publish_committed_lib(&self, block_num: u32) {
        self.committed_lib.store(block_num, Ordering::Release);
    }

    /// Highest block committed to the finalized state backend (see `committed_lib`).
    fn committed_lib_block_num(&self) -> u32 {
        self.committed_lib.load(Ordering::Acquire)
    }

    /// Pins where the block log continues relative to the committed state block `base`: an
    /// empty log must start at `base + 1`, and `base` itself counts as durable (nothing at or
    /// below it ever needs to be written by this process).
    fn set_block_log_base(&self, base: u32) {
        let empty = {
            let log = self
                .block_log
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            log.last_block_num().is_none()
        };
        if empty {
            self.block_log_empty_next
                .store(base.saturating_add(1), Ordering::Release);
            self.block_log_durable_tip.store(base, Ordering::Release);
        }
    }

    /// Next block number the block log accepts (`0` when the log is empty and not pinned).
    fn block_log_next_block_num(&self) -> u32 {
        let log = self
            .block_log
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match log.last_block_num() {
            Some(last) => last.saturating_add(1),
            None => self.block_log_empty_next.load(Ordering::Acquire),
        }
    }

    /// Highest block number durably stored in the block log (see `block_log_durable_tip`).
    fn block_log_durable_tip(&self) -> u32 {
        self.block_log_durable_tip.load(Ordering::Acquire)
    }

    /// Consumes one pending injected append failure, if any.
    fn take_injected_append_failure(&self) -> bool {
        let mut cur = self.injected_append_failures.load(Ordering::Acquire);
        while cur > 0 {
            match self.injected_append_failures.compare_exchange_weak(
                cur,
                cur - 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
        false
    }

    /// Makes the next `count` block log appends fail with an injected I/O error.
    fn inject_block_log_append_failures(&self, count: u32) {
        self.injected_append_failures
            .store(count, Ordering::Release);
    }

    fn record_applied_block(
        &self,
        block_num: u32,
        block_id: Checksum256,
        raw_signed_block: Arc<[u8]>,
        new_head: ChainHeadInfo,
    ) {
        self.cache
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .record(block_num, block_id, raw_signed_block, new_head);
    }

    fn record_light_proof(
        &self,
        new_head: ChainHeadInfo,
        bootstrap: SavannaBootstrapState,
        proof_record: BlockActionProofRecord,
    ) {
        let mut guard = self
            .light_cache
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.record_block(new_head, bootstrap, proof_record);
    }

    fn get_light_bootstrap(
        &self,
        lookup: LightBootstrapLookup,
        timing_spec: TimingSpec,
    ) -> Result<LightBootstrapResponse, ApiError> {
        let guard = self
            .light_cache
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (block_num, block_id, bs) = guard.lookup_bootstrap(lookup)?;
        Ok(LightBootstrapResponse {
            chain_id: self.chain_id,
            block_num,
            block_id,
            last_irreversible_block_num: bs.core.last_final_block_num(),
            timing_spec,
            bootstrap: bs.clone(),
        })
    }

    fn get_action_proof(
        &self,
        lookup: BlockLookup,
        action_index: Option<usize>,
        receipt_digest: Option<Checksum256>,
    ) -> Result<ActionProofResponse, ApiError> {
        if action_index.is_some() && receipt_digest.is_some() {
            return Err(ApiError::BadRequest(
                "provide either 'action_index' or 'receipt_digest', not both".into(),
            ));
        }
        let guard = self
            .light_cache
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let rec = guard.lookup_action_proof(lookup)?;
        let leaf_count = rec.action_receipt_digests.len();
        if leaf_count == 0 {
            return Err(ApiError::BadRequest(format!(
                "block #{} contains 0 action receipts",
                rec.block_num
            )));
        }
        let (leaf_index, target_digest) = match receipt_digest {
            Some(digest) => {
                let idx = rec
                    .action_receipt_digests
                    .iter()
                    .position(|d| *d == digest)
                    .ok_or_else(|| {
                        ApiError::BadRequest(format!(
                            "receipt_digest {digest} not found in block #{}",
                            rec.block_num
                        ))
                    })?;
                (idx, digest)
            }
            None => {
                let idx = action_index.unwrap_or(0);
                if idx >= leaf_count {
                    return Err(ApiError::BadRequest(format!(
                        "action_index {idx} out of range for block #{} (leaf_count={leaf_count})",
                        rec.block_num
                    )));
                }
                (idx, rec.action_receipt_digests[idx])
            }
        };
        let action_proof =
            SavannaMerkle::generate_inclusion_proof(&rec.action_receipt_digests, leaf_index)
                .ok_or_else(|| {
                    ApiError::Internal(format!(
                        "failed generating SavannaMerkleProof for block #{} index {leaf_index}",
                        rec.block_num
                    ))
                })?;
        Ok(ActionProofResponse {
            block_num: rec.block_num,
            block_id: rec.block_id,
            action_mroot: rec.action_mroot,
            finality_mroot: rec.finality_mroot,
            finality_leaf: rec.finality_leaf,
            pre_validation_tree: rec.pre_validation_tree.clone(),
            receipt_digest: target_digest,
            leaf_index,
            leaf_count,
            action_proof,
        })
    }

    fn append_finalized_to_log_with_sync(
        &self,
        block_num: u32,
        block_id: Checksum256,
        raw_signed_block: &[u8],
        sync: bool,
    ) -> Result<()> {
        if self.take_injected_append_failure() {
            return Err(anyhow::Error::new(std::io::Error::other(
                "injected block log append failure",
            ))
            .context(format!(
                "failed appending finalized block #{block_num} to BlockLog"
            )));
        }
        let mut log = self
            .block_log
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // PRR-054: a non-contiguous append is a hard error, never a silent skip. Skipping would
        // freeze the block log forever at the gap while the node keeps running.
        let expected = match log.last_block_num() {
            Some(last) => last.saturating_add(1),
            None => self.block_log_empty_next.load(Ordering::Acquire),
        };
        if expected != 0 && block_num != expected {
            bail!(
                "non-contiguous BlockLog append at {}: the block log expects block #{expected} next but finalized block #{block_num} was offered; refusing to leave a gap",
                log.dir().display()
            );
        }
        log.append_raw_with_sync(block_num, block_id, raw_signed_block, sync)
            .with_context(|| {
                format!(
                    "failed appending finalized block #{block_num} to BlockLog at {}",
                    log.dir().display()
                )
            })?;
        if sync {
            self.block_log_durable_tip
                .fetch_max(block_num, Ordering::AcqRel);
        }
        Ok(())
    }

    fn sync_block_log(&self) -> Result<()> {
        let log = self
            .block_log
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        log.sync_all()
            .with_context(|| format!("failed syncing BlockLog at {}", log.dir().display()))?;
        if let Some(last) = log.last_block_num() {
            self.block_log_durable_tip.fetch_max(last, Ordering::AcqRel);
        }
        Ok(())
    }

    fn block_log_bounds(&self) -> (u32, u32) {
        let log = self
            .block_log
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (
            log.first_block_num().unwrap_or(0),
            log.last_block_num().unwrap_or(0),
        )
    }

    fn earliest_available_block_num(&self) -> u32 {
        let log_first = {
            let log = self
                .block_log
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            log.first_block_num().unwrap_or(0)
        };
        if log_first > 0 {
            return log_first;
        }
        let cache = self
            .cache
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cache
            .by_num
            .keys()
            .next()
            .copied()
            .unwrap_or(cache.head.head_block_num)
    }

    fn block_log_last_num(&self) -> u32 {
        let log = self
            .block_log
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        log.last_block_num().unwrap_or(0)
    }

    fn block_log_format(&self) -> BlockLogFormat {
        let log = self
            .block_log
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        log.format()
    }
}

impl BlockProvider for RuntimeBlockProvider {
    fn chain_id(&self) -> Checksum256 {
        self.chain_id
    }

    fn head_info(&self) -> ChainHeadInfo {
        let guard = self
            .cache
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.head
    }

    fn get_raw_block_by_num(&self, block_num: u32) -> Option<Vec<u8>> {
        {
            let guard = self
                .cache
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some((_, raw)) = guard.by_num.get(&block_num) {
                return Some(raw.to_vec());
            }
        }
        let log = self
            .block_log
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        log.get_raw_block_by_num(block_num).ok().flatten()
    }

    fn get_raw_block_by_id(&self, block_id: &Checksum256) -> Option<Vec<u8>> {
        {
            let guard = self
                .cache
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(raw) = guard.by_id.get(block_id) {
                return Some(raw.to_vec());
            }
        }
        let log = self
            .block_log
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        log.get_raw_block_by_id(block_id).ok().flatten()
    }
}

/// Outbound gossip envelope carrying optional originating outbound peer ID so peers never receive
/// echoes of frames they just sent.
#[derive(Clone)]
struct OutboundGossipMsg {
    source_outbound_id: Option<u64>,
    is_tx: bool,
    frame: Vec<u8>,
}

/// Unified gossip broadcaster sending verified blocks, transactions, and BLS12-381 votes to
/// BOTH inbound [`P2pServer`] peers and outbound [`P2pClient`] full-duplex peer sessions,
/// excluding the originating peer to prevent gossip echo storms.
#[derive(Clone)]
struct GossipHub {
    p2p_slot: Arc<RwLock<Option<P2pServerHandle>>>,
    outbound_tx: broadcast::Sender<OutboundGossipMsg>,
    next_outbound_id: Arc<AtomicU64>,
    max_frame_bytes: usize,
}

impl GossipHub {
    fn new(p2p_slot: Arc<RwLock<Option<P2pServerHandle>>>, max_frame_bytes: usize) -> Self {
        let (outbound_tx, _) = broadcast::channel(512);
        Self {
            p2p_slot,
            outbound_tx,
            next_outbound_id: Arc::new(AtomicU64::new(1)),
            max_frame_bytes,
        }
    }

    fn subscribe_outbound(&self) -> (u64, broadcast::Receiver<OutboundGossipMsg>) {
        let id = self.next_outbound_id.fetch_add(1, Ordering::Relaxed);
        (id, self.outbound_tx.subscribe())
    }

    fn broadcast_raw_signed_block(&self, raw_signed_block: Vec<u8>) {
        self.broadcast_raw_signed_block_except(raw_signed_block, None, None);
    }

    fn broadcast_raw_signed_block_except(
        &self,
        raw_signed_block: Vec<u8>,
        exclude_inbound: Option<SocketAddr>,
        exclude_outbound: Option<u64>,
    ) {
        if let Some(frame) = encode_raw_variant_frame(7, &raw_signed_block, self.max_frame_bytes) {
            let _ = self.outbound_tx.send(OutboundGossipMsg {
                source_outbound_id: exclude_outbound,
                is_tx: false,
                frame,
            });
        }
        if let Ok(guard) = self.p2p_slot.read()
            && let Some(p2p) = guard.as_ref()
        {
            let _ = p2p.broadcast_raw_signed_block_except(raw_signed_block, exclude_inbound);
        }
    }

    fn broadcast_packed_transaction(&self, raw_trx: Vec<u8>) {
        self.broadcast_packed_transaction_except(raw_trx, None, None);
    }

    fn broadcast_packed_transaction_except(
        &self,
        raw_trx: Vec<u8>,
        exclude_inbound: Option<SocketAddr>,
        exclude_outbound: Option<u64>,
    ) {
        if let Some(frame) = encode_raw_variant_frame(8, &raw_trx, self.max_frame_bytes) {
            let _ = self.outbound_tx.send(OutboundGossipMsg {
                source_outbound_id: exclude_outbound,
                is_tx: true,
                frame,
            });
        }
        if let Ok(guard) = self.p2p_slot.read()
            && let Some(p2p) = guard.as_ref()
        {
            let _ = p2p.broadcast_packed_transaction_except(raw_trx, exclude_inbound);
        }
    }

    fn broadcast_vote(&self, vote: &WireVoteMessage) {
        self.broadcast_vote_except(vote, None, None);
    }

    fn broadcast_vote_except(
        &self,
        vote: &WireVoteMessage,
        exclude_inbound: Option<SocketAddr>,
        exclude_outbound: Option<u64>,
    ) {
        if let Ok(payload) = encode_vote_payload(vote)
            && let Some(frame) = frame_payload(&payload, self.max_frame_bytes)
        {
            let _ = self.outbound_tx.send(OutboundGossipMsg {
                source_outbound_id: exclude_outbound,
                is_tx: false,
                frame,
            });
        }
        if let Ok(guard) = self.p2p_slot.read()
            && let Some(p2p) = guard.as_ref()
        {
            let _ = p2p.broadcast_vote_except(vote, exclude_inbound);
        }
    }
}

/// Result returned by applying a raw block on the chain writer (including verified local/drained
/// BLS12-381 votes to gossip over P2P).
struct WriterBlockApplyResult {
    outcome: BlockApplyOutcome,
    applied_block_id: Checksum256,
    newly_applied: bool,
    emitted_votes: Vec<WireVoteMessage>,
}

/// Reply channel carrying an optional produced block alongside any locally emitted Savanna votes.
type ProduceBlockReply =
    oneshot::Sender<Result<Option<(ProducedBlockOutcome, Vec<WireVoteMessage>)>>>;

/// Typed command messages processed sequentially on the dedicated single-writer OS thread.
#[allow(clippy::large_enum_variant)]
enum WriterCommand {
    ApplyRawBlock {
        raw_signed_block: Vec<u8>,
        parsed_block: Option<SignedBlock>,
        pre_recovered: Option<PreRecoveredBlock>,
        reply: oneshot::Sender<Result<WriterBlockApplyResult>>,
    },
    ProduceBlock {
        slot: Option<BlockSlot>,
        reply: ProduceBlockReply,
    },
    IngestVote {
        vote: WireVoteMessage,
        reply: oneshot::Sender<Result<ForkVoteOutcome>>,
    },
    MempoolLen {
        reply: oneshot::Sender<usize>,
    },
    ProducerPauseSync {
        reply: std_mpsc::SyncSender<()>,
    },
    ProducerResumeSync {
        reply: std_mpsc::SyncSender<()>,
    },
    ProducerPausedSync {
        reply: std_mpsc::SyncSender<bool>,
    },
    ProducerGetOptionsSync {
        reply: std_mpsc::SyncSender<ProducerRuntimeOptions>,
    },
    ProducerUpdateOptionsSync {
        update: ProducerRuntimeOptionsUpdate,
        reply: std_mpsc::SyncSender<Result<()>>,
    },
    ProducerScheduleFeaturesSync {
        digests: Vec<Checksum256>,
        reply: std_mpsc::SyncSender<Result<(), ChainError>>,
    },
    ProducerPauseFinalizerSync {
        reply: std_mpsc::SyncSender<()>,
    },
    ProducerResumeFinalizerSync {
        reply: std_mpsc::SyncSender<()>,
    },
    ProducerDrainSync {
        req: ProducerDrainRequest,
        now_slot: Option<BlockSlot>,
        reply: std_mpsc::SyncSender<ProducerDrainStatus>,
    },
    ProducerDrainStatusSync {
        now_slot: Option<BlockSlot>,
        reply: std_mpsc::SyncSender<ProducerDrainStatus>,
    },
    HeadState {
        reply: oneshot::Sender<HeadState>,
    },
    ExportSnapshotAsync {
        output_path: Option<PathBuf>,
        reply: oneshot::Sender<Result<SnapshotExportSummary>>,
    },
    ExportSnapshotSync {
        output_path: Option<PathBuf>,
        reply: std_mpsc::SyncSender<Result<(SnapshotExportSummary, i64)>>,
    },
    ChainInfoSync {
        reply: std_mpsc::SyncSender<Result<ChainInfoSnapshot, ChainError>>,
    },
    GetAccountSync {
        account: Name,
        reply: std_mpsc::SyncSender<Result<Option<AccountQueryInfo>, ChainError>>,
    },
    GetAbiSync {
        account: Name,
        reply: std_mpsc::SyncSender<Result<Option<Vec<u8>>, ChainError>>,
    },
    GetCodeHashSync {
        account: Name,
        reply: std_mpsc::SyncSender<Result<Option<Checksum256>, ChainError>>,
    },
    GetRawCodeAndAbiSync {
        account: Name,
        reply: std_mpsc::SyncSender<Result<Option<RawCodeAndAbi>, ChainError>>,
    },
    GetTableRowsSync {
        req: TableRowsRequest,
        reply: std_mpsc::SyncSender<Result<TableRowsRawResult, ChainError>>,
    },
    GetCurrencyBalanceSync {
        code: Name,
        account: Name,
        symbol_filter: Option<String>,
        reply: std_mpsc::SyncSender<Result<Vec<Asset>, ChainError>>,
    },
    GetCurrencyStatsSync {
        code: Name,
        symbol: String,
        reply: std_mpsc::SyncSender<Result<BTreeMap<String, CurrencyStats>, ChainError>>,
    },
    GetProducersSync {
        req: ProducersQueryRequest,
        reply: std_mpsc::SyncSender<Result<ProducersQueryResult, ChainError>>,
    },
    GetRequiredKeysSync {
        trx: Transaction,
        available_keys: Vec<WirePublicKey>,
        reply: std_mpsc::SyncSender<Result<Vec<WirePublicKey>, ChainError>>,
    },
    GetAccountsByAuthorizersSync {
        req: AccountsByAuthorizersRequest,
        reply: std_mpsc::SyncSender<Result<AccountsByAuthorizersResult, ChainError>>,
    },
    PushTransactionAsync {
        packed_trx: PackedTransaction,
        pre_recovered: Option<PreRecoveredTx>,
        read_only: bool,
        reply: oneshot::Sender<Result<(TransactionTrace, bool), ChainError>>,
    },
    PushTransactionSync {
        packed_trx: PackedTransaction,
        pre_recovered: Option<PreRecoveredTx>,
        read_only: bool,
        reply: std_mpsc::SyncSender<Result<(TransactionTrace, bool), ChainError>>,
    },
    HaApplyRole {
        active: bool,
        reason: String,
    },
    HaReloadSafety,
    HaArmHandoff {
        target_id: String,
        min_quiet_seconds: u32,
    },
    Shutdown,
    /// Test-only fault injection: panics the chain writer thread (PRR-078 regression tests).
    #[cfg(test)]
    PanicForTest(String),
}

/// Dispatch client wrapping a bounded `std::sync::mpsc::SyncSender` to the dedicated
/// single-writer OS thread, safe from both async Tokio tasks and blocking HTTP worker threads.
#[derive(Clone)]
struct WriterClient {
    tx: std_mpsc::SyncSender<WriterCommand>,
    provider: Arc<RuntimeBlockProvider>,
    pre_recovery: Arc<PreRecoveryPool>,
    chain_id: Checksum256,
    spec: Arc<ChainSpec>,
    fast_path_counters: Arc<FastPathCounters>,
    latest_header_state: Arc<RwLock<Arc<SavannaBlockHeaderState>>>,
}

/// Maximum in-flight P2P blocks pipelined through off-thread `PreRecoveryPool` ahead of the
/// single-threaded chain writer so block `N+1..N+8` pre-recover concurrently while block `N` applies.
const P2P_BLOCK_PIPELINE_DEPTH: usize = 8;

/// Handle to an off-thread block pre-recovery job (`PreRecoveryPool`) launched immediately on
/// P2P block arrival before submitting to the single-threaded chain writer.
enum PreRecoverPending {
    Ready {
        raw_signed_block: Vec<u8>,
        parsed_block: Option<Box<SignedBlock>>,
        pre_recovered: Option<Box<PreRecoveredBlock>>,
    },
    Running {
        raw_signed_block: Vec<u8>,
        counters: Arc<FastPathCounters>,
        handle: tokio::task::JoinHandle<(SignedBlock, PreRecoveredBlock)>,
    },
}

impl PreRecoverPending {
    async fn finish(self) -> (Vec<u8>, Option<SignedBlock>, Option<PreRecoveredBlock>) {
        match self {
            Self::Ready {
                raw_signed_block,
                parsed_block,
                pre_recovered,
            } => (
                raw_signed_block,
                parsed_block.map(|b| *b),
                pre_recovered.map(|p| *p),
            ),
            Self::Running {
                raw_signed_block,
                counters,
                handle,
            } => match handle.await {
                Ok((sb, p)) => {
                    counters
                        .prerecover_block_txs_recovered
                        .fetch_add(p.recovered_count() as u64, Ordering::Relaxed);
                    let pre =
                        (!p.is_empty() || p.total_transactions() > 0 || p.verified_qc().is_some())
                            .then_some(p);
                    (raw_signed_block, Some(sb), pre)
                }
                Err(_) => (raw_signed_block, None, None),
            },
        }
    }
}

impl WriterClient {
    async fn send_cmd_async(&self, cmd: WriterCommand) -> Result<()> {
        match self.tx.try_send(cmd) {
            Ok(()) => Ok(()),
            Err(std_mpsc::TrySendError::Full(cmd)) => {
                let tx = self.tx.clone();
                let sent = tokio::task::spawn_blocking(move || tx.send(cmd).is_ok())
                    .await
                    .map_err(|e| anyhow!("writer dispatch join error: {e}"))?;
                if sent {
                    Ok(())
                } else {
                    bail!("chain writer thread has stopped")
                }
            }
            Err(std_mpsc::TrySendError::Disconnected(_)) => {
                bail!("chain writer thread has stopped")
            }
        }
    }

    async fn apply_raw_block(&self, raw_signed_block: Vec<u8>) -> Result<WriterBlockApplyResult> {
        self.apply_raw_block_with_parsed(raw_signed_block, None)
            .await
    }

    /// Launches off-thread `PreRecoveryPool` signature recovery, `transaction_mroot`, and Savanna
    /// BLS12-381 QC pre-verification immediately on block arrival without blocking on the
    /// single-threaded chain writer.
    fn spawn_pre_recover_block(
        &self,
        raw_signed_block: Vec<u8>,
        parsed: Option<SignedBlock>,
    ) -> PreRecoverPending {
        self.spawn_pre_recover_block_with_cursor(raw_signed_block, parsed, None)
    }

    /// Pipeline-aware variant of [`Self::spawn_pre_recover_block`] that advances a non-authoritative
    /// speculative header cursor across contiguous in-flight P2P blocks (`N+1..N+8`) so BOTH loaded
    /// and empty blocks offload BLS12-381 QC pairing verification off the writer thread fail-closed.
    fn spawn_pre_recover_block_with_cursor(
        &self,
        raw_signed_block: Vec<u8>,
        parsed: Option<SignedBlock>,
        speculative_head: Option<&mut Option<Arc<SavannaBlockHeaderState>>>,
    ) -> PreRecoverPending {
        let parsed_opt = parsed.or_else(|| SignedBlock::from_fc_bytes(&raw_signed_block).ok());
        match parsed_opt {
            Some(sb) => {
                let prev_id = sb.signed_header.header.previous;
                let parent_header_state = match speculative_head.as_deref() {
                    Some(Some(hs)) if hs.block_id() == prev_id => Some(Arc::clone(hs)),
                    _ => self.latest_header_state.read().ok().and_then(|guard| {
                        (guard.block_id() == prev_id).then(|| Arc::clone(&*guard))
                    }),
                };
                if let Some(cursor) = speculative_head {
                    *cursor = parent_header_state
                        .as_deref()
                        .and_then(|parent| {
                            speculative_advance_header_state(parent, &sb, &self.spec.timing)
                        })
                        .map(Arc::new);
                }

                let has_packed_txs = sb
                    .transactions
                    .iter()
                    .any(|r| matches!(r.trx, TransactionReceiptTrx::Packed(_)));
                if has_packed_txs {
                    self.fast_path_counters
                        .prerecover_block_dispatches
                        .fetch_add(1, Ordering::Relaxed);
                    let pool = Arc::clone(&self.pre_recovery);
                    let chain_id = self.chain_id;
                    let spec = Arc::clone(&self.spec);
                    let handle = tokio::task::spawn_blocking(move || {
                        let pre = pool.pre_recover_signed_block_with_header(
                            chain_id,
                            &spec,
                            &sb,
                            parent_header_state.as_deref(),
                        );
                        (sb, pre)
                    });
                    PreRecoverPending::Running {
                        raw_signed_block,
                        counters: Arc::clone(&self.fast_path_counters),
                        handle,
                    }
                } else {
                    self.fast_path_counters
                        .prerecover_block_empty_skips
                        .fetch_add(1, Ordering::Relaxed);
                    if parent_header_state.is_some() && extract_qc_from_signed_block(&sb).is_some()
                    {
                        let pool = Arc::clone(&self.pre_recovery);
                        let chain_id = self.chain_id;
                        let spec = Arc::clone(&self.spec);
                        let handle = tokio::task::spawn_blocking(move || {
                            let pre = pool.pre_recover_signed_block_with_header(
                                chain_id,
                                &spec,
                                &sb,
                                parent_header_state.as_deref(),
                            );
                            (sb, pre)
                        });
                        PreRecoverPending::Running {
                            raw_signed_block,
                            counters: Arc::clone(&self.fast_path_counters),
                            handle,
                        }
                    } else {
                        PreRecoverPending::Ready {
                            raw_signed_block,
                            parsed_block: Some(Box::new(sb)),
                            pre_recovered: None,
                        }
                    }
                }
            }
            None => PreRecoverPending::Ready {
                raw_signed_block,
                parsed_block: None,
                pre_recovered: None,
            },
        }
    }

    /// Submits an already pre-recovered block to the single-threaded chain writer and awaits its
    /// deterministic apply outcome.
    async fn apply_pre_recovered_block(
        &self,
        raw_signed_block: Vec<u8>,
        parsed_block: Option<SignedBlock>,
        pre_recovered: Option<PreRecoveredBlock>,
    ) -> Result<WriterBlockApplyResult> {
        let (reply, rx) = oneshot::channel();
        self.send_cmd_async(WriterCommand::ApplyRawBlock {
            raw_signed_block,
            parsed_block,
            pre_recovered,
            reply,
        })
        .await?;
        rx.await
            .map_err(|_| anyhow!("chain writer dropped ApplyRawBlock reply"))?
    }

    async fn apply_raw_block_with_parsed(
        &self,
        raw_signed_block: Vec<u8>,
        parsed: Option<SignedBlock>,
    ) -> Result<WriterBlockApplyResult> {
        let (raw_signed_block, parsed_block, pre_recovered) = self
            .spawn_pre_recover_block(raw_signed_block, parsed)
            .finish()
            .await;
        self.apply_pre_recovered_block(raw_signed_block, parsed_block, pre_recovered)
            .await
    }

    fn pre_recover_tx_sync(
        &self,
        packed_trx: &PackedTransaction,
        read_only: bool,
    ) -> Option<PreRecoveredTx> {
        if read_only || packed_trx.signatures.is_empty() {
            return None;
        }
        match PreRecoveredTx::recover(self.chain_id, &self.spec, packed_trx) {
            Ok(pre) => {
                self.fast_path_counters
                    .prerecover_tx_hits
                    .fetch_add(1, Ordering::Relaxed);
                Some(pre)
            }
            Err(_) => {
                self.fast_path_counters
                    .prerecover_tx_misses
                    .fetch_add(1, Ordering::Relaxed);
                None
            }
        }
    }

    async fn produce_block(
        &self,
        slot: Option<BlockSlot>,
    ) -> Result<Option<(ProducedBlockOutcome, Vec<WireVoteMessage>)>> {
        let (reply, rx) = oneshot::channel();
        self.send_cmd_async(WriterCommand::ProduceBlock { slot, reply })
            .await?;
        rx.await
            .map_err(|_| anyhow!("chain writer dropped ProduceBlock reply"))?
    }

    async fn ingest_vote(&self, vote: WireVoteMessage) -> Result<ForkVoteOutcome> {
        let (reply, rx) = oneshot::channel();
        self.send_cmd_async(WriterCommand::IngestVote { vote, reply })
            .await?;
        rx.await
            .map_err(|_| anyhow!("chain writer dropped IngestVote reply"))?
    }

    async fn mempool_len(&self) -> Result<usize> {
        let (reply, rx) = oneshot::channel();
        self.send_cmd_async(WriterCommand::MempoolLen { reply })
            .await?;
        rx.await
            .map_err(|_| anyhow!("chain writer dropped MempoolLen reply"))
    }

    async fn head_state(&self) -> Result<HeadState> {
        let (reply, rx) = oneshot::channel();
        self.send_cmd_async(WriterCommand::HeadState { reply })
            .await?;
        rx.await
            .map_err(|_| anyhow!("chain writer dropped HeadState reply"))
    }

    async fn export_snapshot(&self, output_path: Option<PathBuf>) -> Result<SnapshotExportSummary> {
        let (reply, rx) = oneshot::channel();
        self.send_cmd_async(WriterCommand::ExportSnapshotAsync { output_path, reply })
            .await?;
        rx.await
            .map_err(|_| anyhow!("chain writer dropped ExportSnapshot reply"))?
    }

    async fn push_transaction_async(
        &self,
        packed_trx: PackedTransaction,
        read_only: bool,
    ) -> Result<(TransactionTrace, bool), ChainError> {
        let (packed_trx, pre_recovered) = if !read_only && !packed_trx.signatures.is_empty() {
            let chain_id = self.chain_id;
            let spec = Arc::clone(&self.spec);
            let counters = Arc::clone(&self.fast_path_counters);
            match tokio::task::spawn_blocking(move || {
                let pre = PreRecoveredTx::recover(chain_id, &spec, &packed_trx).ok();
                (packed_trx, pre)
            })
            .await
            {
                Ok((packed, pre)) => {
                    if pre.is_some() {
                        counters.prerecover_tx_hits.fetch_add(1, Ordering::Relaxed);
                    } else {
                        counters
                            .prerecover_tx_misses
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    (packed, pre)
                }
                Err(_) => {
                    return Err(ChainError::Spec(
                        "pre-recovery task cancelled during push_transaction".into(),
                    ));
                }
            }
        } else {
            (packed_trx, None)
        };

        let (reply, rx) = oneshot::channel();
        self.send_cmd_async(WriterCommand::PushTransactionAsync {
            packed_trx,
            pre_recovered,
            read_only,
            reply,
        })
        .await
        .map_err(|e| ChainError::Spec(e.to_string()))?;
        rx.await
            .map_err(|_| ChainError::Spec("chain writer dropped PushTransaction reply".into()))?
    }
}

/// Off-thread [`ChainApiService`] adapter connecting [`HttpApiServer`] blocking workers to
/// the single-writer chain thread and lock-minimal [`RuntimeBlockProvider`].
struct RuntimeChainApiService {
    timing: TimingSpec,
    writer: WriterClient,
    gossip: GossipHub,
    allow_snapshot_api: bool,
    allow_producer_api: bool,
    ha_mesh: Option<HaMeshHandle>,
    rt_handle: tokio::runtime::Handle,
}

impl RuntimeChainApiService {
    fn call_sync<T>(
        &self,
        build: impl FnOnce(std_mpsc::SyncSender<T>) -> WriterCommand,
    ) -> Result<T, ApiError> {
        let (reply_tx, reply_rx) = std_mpsc::sync_channel(1);
        self.writer
            .tx
            .send(build(reply_tx))
            .map_err(|_| ApiError::Internal("chain writer thread is not running".into()))?;
        reply_rx
            .recv()
            .map_err(|_| ApiError::Internal("chain writer dropped synchronous query reply".into()))
    }
}

impl ChainApiService for RuntimeChainApiService {
    fn timing_spec(&self) -> TimingSpec {
        self.timing
    }

    fn get_info(&self) -> Result<ChainInfoSnapshot, ApiError> {
        self.call_sync(|reply| WriterCommand::ChainInfoSync { reply })?
            .map_err(ApiError::from)
    }

    fn get_signed_block(&self, lookup: BlockLookup) -> Result<SignedBlock, ApiError> {
        let raw = match lookup {
            BlockLookup::Num(n) => self
                .writer
                .provider
                .get_raw_block_by_num(n)
                .ok_or_else(|| ApiError::UnknownBlock(format!("block #{n} not found")))?,
            BlockLookup::Id(id) => self
                .writer
                .provider
                .get_raw_block_by_id(&id)
                .ok_or_else(|| ApiError::UnknownBlock(format!("block {id} not found")))?,
        };
        SignedBlock::from_fc_bytes(&raw)
            .map_err(|e| ApiError::Internal(format!("failed decoding stored block: {e}")))
    }

    fn get_light_bootstrap(
        &self,
        lookup: LightBootstrapLookup,
    ) -> Result<LightBootstrapResponse, ApiError> {
        self.writer
            .provider
            .get_light_bootstrap(lookup, self.timing)
    }

    fn get_action_proof(
        &self,
        lookup: BlockLookup,
        action_index: Option<usize>,
        receipt_digest: Option<Checksum256>,
    ) -> Result<ActionProofResponse, ApiError> {
        self.writer
            .provider
            .get_action_proof(lookup, action_index, receipt_digest)
    }

    fn get_account(&self, account: Name) -> Result<AccountQueryInfo, ApiError> {
        let maybe = self
            .call_sync(|reply| WriterCommand::GetAccountSync { account, reply })?
            .map_err(ApiError::from)?;
        maybe.ok_or_else(|| ApiError::UnknownAccount(account.to_string()))
    }

    fn get_abi_bytes(&self, account: Name) -> Result<Vec<u8>, ApiError> {
        let maybe = self
            .call_sync(|reply| WriterCommand::GetAbiSync { account, reply })?
            .map_err(ApiError::from)?;
        maybe.ok_or_else(|| ApiError::UnknownAccount(account.to_string()))
    }

    fn get_code_hash(&self, account: Name) -> Result<Checksum256, ApiError> {
        let maybe = self
            .call_sync(|reply| WriterCommand::GetCodeHashSync { account, reply })?
            .map_err(ApiError::from)?;
        maybe.ok_or_else(|| ApiError::UnknownAccount(account.to_string()))
    }

    fn get_raw_code_and_abi(&self, account: Name) -> Result<RawCodeAndAbi, ApiError> {
        let maybe = self
            .call_sync(|reply| WriterCommand::GetRawCodeAndAbiSync { account, reply })?
            .map_err(ApiError::from)?;
        maybe.ok_or_else(|| ApiError::UnknownAccount(account.to_string()))
    }

    fn get_table_rows_raw(&self, req: &TableRowsRequest) -> Result<TableRowsRawResult, ApiError> {
        self.call_sync(|reply| WriterCommand::GetTableRowsSync {
            req: req.clone(),
            reply,
        })?
        .map_err(ApiError::from)
    }

    fn get_currency_balance(
        &self,
        code: Name,
        account: Name,
        symbol_filter: Option<&str>,
    ) -> Result<Vec<Asset>, ApiError> {
        let filter = symbol_filter.map(str::to_owned);
        self.call_sync(|reply| WriterCommand::GetCurrencyBalanceSync {
            code,
            account,
            symbol_filter: filter,
            reply,
        })?
        .map_err(ApiError::from)
    }

    fn get_currency_stats(
        &self,
        code: Name,
        symbol: &str,
    ) -> Result<BTreeMap<String, CurrencyStats>, ApiError> {
        let sym = symbol.to_owned();
        self.call_sync(|reply| WriterCommand::GetCurrencyStatsSync {
            code,
            symbol: sym,
            reply,
        })?
        .map_err(ApiError::from)
    }

    fn get_producers_raw(
        &self,
        req: &ProducersQueryRequest,
    ) -> Result<ProducersQueryResult, ApiError> {
        self.call_sync(|reply| WriterCommand::GetProducersSync {
            req: req.clone(),
            reply,
        })?
        .map_err(ApiError::from)
    }

    fn get_required_keys(
        &self,
        trx: &Transaction,
        available_keys: &[WirePublicKey],
    ) -> Result<Vec<WirePublicKey>, ApiError> {
        self.call_sync(|reply| WriterCommand::GetRequiredKeysSync {
            trx: trx.clone(),
            available_keys: available_keys.to_vec(),
            reply,
        })?
        .map_err(ApiError::from)
    }

    fn get_accounts_by_authorizers(
        &self,
        req: &AccountsByAuthorizersRequest,
    ) -> Result<AccountsByAuthorizersResult, ApiError> {
        self.call_sync(|reply| WriterCommand::GetAccountsByAuthorizersSync {
            req: req.clone(),
            reply,
        })?
        .map_err(ApiError::from)
    }

    fn push_transaction(
        &self,
        packed_trx: &PackedTransaction,
        read_only: bool,
    ) -> Result<TransactionTrace, ApiError> {
        let pre_recovered = self.writer.pre_recover_tx_sync(packed_trx, read_only);
        let (trace, newly_queued) = self
            .call_sync(|reply| WriterCommand::PushTransactionSync {
                packed_trx: packed_trx.clone(),
                pre_recovered,
                read_only,
                reply,
            })?
            .map_err(ApiError::from)?;

        if !read_only
            && newly_queued
            && let Ok(raw_trx) = packed_trx.to_fc_bytes()
        {
            self.gossip.broadcast_packed_transaction(raw_trx);
        }

        Ok(trace)
    }

    fn create_snapshot(&self) -> Result<SnapshotCreatedInfo, ApiError> {
        if !self.allow_snapshot_api {
            return Err(ApiError::Forbidden(
                "create_snapshot is disabled (pass --enable-admin-snapshot-api explicitly)".into(),
            ));
        }
        let (summary, head_block_time_us) = self
            .call_sync(|reply| WriterCommand::ExportSnapshotSync {
                output_path: None,
                reply,
            })?
            .map_err(|e| ApiError::Internal(e.to_string()))?;
        Ok(SnapshotCreatedInfo {
            head_block_id: summary.block_id,
            head_block_num: summary.block_num,
            head_block_time_us,
            version: 8,
            snapshot_name: summary.path.display().to_string(),
        })
    }

    fn producer_pause(&self) -> Result<(), ApiError> {
        if !self.allow_producer_api {
            return Err(ApiError::Forbidden(
                "producer API is disabled (pass --enable-producer-api explicitly)".into(),
            ));
        }
        self.call_sync(|reply| WriterCommand::ProducerPauseSync { reply })
    }

    fn producer_resume(&self) -> Result<(), ApiError> {
        if !self.allow_producer_api {
            return Err(ApiError::Forbidden(
                "producer API is disabled (pass --enable-producer-api explicitly)".into(),
            ));
        }
        self.call_sync(|reply| WriterCommand::ProducerResumeSync { reply })
    }

    fn producer_paused(&self) -> Result<bool, ApiError> {
        if !self.allow_producer_api {
            return Err(ApiError::Forbidden(
                "producer API is disabled (pass --enable-producer-api explicitly)".into(),
            ));
        }
        self.call_sync(|reply| WriterCommand::ProducerPausedSync { reply })
    }

    fn producer_get_runtime_options(&self) -> Result<ProducerRuntimeOptions, ApiError> {
        if !self.allow_producer_api {
            return Err(ApiError::Forbidden(
                "producer API is disabled (pass --enable-producer-api explicitly)".into(),
            ));
        }
        self.call_sync(|reply| WriterCommand::ProducerGetOptionsSync { reply })
    }

    fn producer_update_runtime_options(
        &self,
        update: &ProducerRuntimeOptionsUpdate,
    ) -> Result<(), ApiError> {
        if !self.allow_producer_api {
            return Err(ApiError::Forbidden(
                "producer API is disabled (pass --enable-producer-api explicitly)".into(),
            ));
        }
        self.call_sync(|reply| WriterCommand::ProducerUpdateOptionsSync {
            update: update.clone(),
            reply,
        })?
        .map_err(|e| ApiError::BadRequest(e.to_string()))
    }

    fn producer_schedule_protocol_feature_activations(
        &self,
        digests: &[Checksum256],
    ) -> Result<(), ApiError> {
        if !self.allow_producer_api {
            return Err(ApiError::Forbidden(
                "producer API is disabled (pass --enable-producer-api explicitly)".into(),
            ));
        }
        self.call_sync(|reply| WriterCommand::ProducerScheduleFeaturesSync {
            digests: digests.to_vec(),
            reply,
        })?
        .map_err(|e| ApiError::BadRequest(e.to_string()))
    }

    fn producer_pause_finalizer(&self) -> Result<(), ApiError> {
        if !self.allow_producer_api {
            return Err(ApiError::Forbidden(
                "producer API is disabled (pass --enable-producer-api explicitly)".into(),
            ));
        }
        self.call_sync(|reply| WriterCommand::ProducerPauseFinalizerSync { reply })
    }

    fn producer_resume_finalizer(&self) -> Result<(), ApiError> {
        if !self.allow_producer_api {
            return Err(ApiError::Forbidden(
                "producer API is disabled (pass --enable-producer-api explicitly)".into(),
            ));
        }
        self.call_sync(|reply| WriterCommand::ProducerResumeFinalizerSync { reply })
    }

    fn producer_drain(&self, req: &ProducerDrainRequest) -> Result<ProducerDrainStatus, ApiError> {
        if !self.allow_producer_api {
            return Err(ApiError::Forbidden(
                "producer API is disabled (pass --enable-producer-api explicitly)".into(),
            ));
        }
        self.call_sync(|reply| WriterCommand::ProducerDrainSync {
            req: req.clone(),
            now_slot: None,
            reply,
        })
    }

    fn producer_drain_status(&self) -> Result<ProducerDrainStatus, ApiError> {
        if !self.allow_producer_api {
            return Err(ApiError::Forbidden(
                "producer API is disabled (pass --enable-producer-api explicitly)".into(),
            ));
        }
        self.call_sync(|reply| WriterCommand::ProducerDrainStatusSync {
            now_slot: None,
            reply,
        })
    }

    fn ha_status(&self) -> Result<HaMeshStatus, ApiError> {
        if !self.allow_producer_api {
            return Err(ApiError::Forbidden(
                "producer API is disabled (pass --enable-producer-api explicitly)".into(),
            ));
        }
        let Some(ha) = &self.ha_mesh else {
            return Err(ApiError::Forbidden(
                "ha_mesh is not enabled on this node".into(),
            ));
        };
        self.rt_handle
            .block_on(ha.status())
            .map_err(|e| ApiError::Internal(e.to_string()))
    }

    fn ha_handoff(&self, req: &HaHandoffRequest) -> Result<HaHandoffResponse, ApiError> {
        if !self.allow_producer_api {
            return Err(ApiError::Forbidden(
                "producer API is disabled (pass --enable-producer-api explicitly)".into(),
            ));
        }
        let Some(ha) = &self.ha_mesh else {
            return Err(ApiError::Forbidden(
                "ha_mesh is not enabled on this node".into(),
            ));
        };
        self.rt_handle
            .block_on(ha.request_handoff(req.clone()))
            .map_err(|e| ApiError::BadRequest(e.to_string()))
    }
}

/// Zero-contention MVCC [`DeepStateSource`] backed directly by the shared `Arc<dyn FinalizedBackend>`
/// for lock-free MDBX/Redb/Mem watermark scans, with writer fallback ONLY for newly deployed
/// reversible ABIs not yet flushed to finalized state.
struct RuntimeDeepStateSource {
    backend: Arc<dyn FinalizedBackend>,
    provider: Arc<RuntimeBlockProvider>,
    archive: Arc<DeepDeltaArchive>,
    latest_commitment: SharedStateCommitment,
    writer_tx: std_mpsc::SyncSender<WriterCommand>,
}

impl DeepStateSource for RuntimeDeepStateSource {
    fn status(&self) -> DeepApiStatus {
        let head = self.provider.head_info();
        let latest_state_commitment = self
            .latest_commitment
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .map(|(_, digest)| digest);
        let (delta_begin_block, delta_end_block) = self.archive.delta_bounds();
        DeepApiStatus {
            chain_id: self.provider.chain_id(),
            head_block_num: head.head_block_num,
            head_block_id: head.head_block_id,
            lib_block_num: head.lib_block_num,
            lib_block_id: head.lib_block_id,
            latest_state_commitment,
            delta_begin_block,
            delta_end_block,
        }
    }

    fn scan_prefix(
        &self,
        slot_id: u8,
        prefix: &[u8],
        after_key: Option<&[u8]>,
        limit: usize,
    ) -> Result<DeepScanResult, DeepApiError> {
        let slot = StorageSlot::from_u8(slot_id).ok_or_else(|| DeepApiError::ServerError {
            code: ERR_BAD_REQUEST,
            message: format!("unknown storage slot_id {slot_id}"),
        })?;
        let page = self
            .backend
            .scan_prefix_at_watermark(slot, prefix, after_key, limit)?;
        Ok(DeepScanResult {
            lib_block_num: page.watermark.lib_block_num,
            lib_block_id: page.watermark.lib_block_id,
            rows: page
                .rows
                .into_iter()
                .map(|(key, value)| DeepScanRow {
                    key,
                    value,
                    decoded_json: None,
                })
                .collect(),
            next_cursor: page.next_cursor,
            has_more: page.has_more,
        })
    }

    fn scan_contract_rows(
        &self,
        code: u64,
        scope: Option<u64>,
        table: Option<u64>,
        after_key: Option<&[u8]>,
        limit: usize,
    ) -> Result<DeepScanResult, DeepApiError> {
        let page =
            scan_contract_kv_at_watermark(&*self.backend, code, scope, table, after_key, limit)?;
        Ok(DeepScanResult {
            lib_block_num: page.watermark.lib_block_num,
            lib_block_id: page.watermark.lib_block_id,
            rows: page
                .rows
                .into_iter()
                .map(|(key, value)| DeepScanRow {
                    key,
                    value,
                    decoded_json: None,
                })
                .collect(),
            next_cursor: page.next_cursor,
            has_more: page.has_more,
        })
    }

    fn raw_abi(&self, account: u64) -> Option<Vec<u8>> {
        if let Ok(Some(abi)) = get_finalized_account_abi(&*self.backend, account) {
            return Some(abi);
        }
        let (reply_tx, reply_rx) = std_mpsc::sync_channel(1);
        if self
            .writer_tx
            .send(WriterCommand::GetAbiSync {
                account: Name(account),
                reply: reply_tx,
            })
            .is_err()
        {
            return None;
        }
        match reply_rx.recv() {
            Ok(Ok(Some(abi))) if !abi.is_empty() => Some(abi),
            _ => None,
        }
    }
}

/// Thin wrapper publishing every [`RollingSha256CommitmentHook`] finalized digest to lock-minimal
/// shared runtime/telemetry state without requiring a [`DeepEventSink`] to be installed.
struct PublishedCommitmentHook {
    inner: RollingSha256CommitmentHook,
    latest: SharedStateCommitment,
    blocks_committed: Arc<AtomicU64>,
}

impl StateCommitmentHook for PublishedCommitmentHook {
    fn on_irreversible_write_set(
        &mut self,
        write_set: &BlockWriteSet,
    ) -> Result<Option<Checksum256>, StateError> {
        let commit_opt = self.inner.on_irreversible_write_set(write_set)?;
        if let Some(digest) = commit_opt {
            let mut guard = self
                .latest
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *guard = Some((write_set.block_num, digest));
            self.blocks_committed
                .store(self.inner.blocks_committed(), Ordering::Relaxed);
        }
        Ok(commit_opt)
    }
}

/// Non-blocking [`DeepEventSink`] fanning rollback-aware [`DeepBlockEvent`]s into the optional
/// [`DeepDeltaArchive`] and/or [`WormDbPushSender`] without ever stalling consensus execution.
struct NodeDeepEventSink {
    deep_archive: Option<Arc<DeepDeltaArchive>>,
    wormdb_sender: Option<WormDbPushSender>,
    latest_commitment: SharedStateCommitment,
}

impl DeepEventSink for NodeDeepEventSink {
    fn on_deep_event(&mut self, event: DeepBlockEvent) -> Result<(), ChainError> {
        match event {
            DeepBlockEvent::BlockApplied {
                block_num,
                block_id,
                previous_id,
                timestamp_us,
                producer,
                lib_block_num,
                write_set,
                actions,
            } => {
                if let Some(archive) = self.deep_archive.as_ref() {
                    let mutations = write_set
                        .mutations
                        .iter()
                        .map(DeepMutationRecord::from_table_mutation)
                        .collect();
                    let deep_actions = actions
                        .iter()
                        .map(|a| DeepActionRecord {
                            global_sequence: a.global_sequence,
                            recv_sequence: a.recv_sequence,
                            account: a.account,
                            receiver: a.receiver,
                            name: a.name,
                            data: a.data.clone(),
                            return_value: a.return_value.clone(),
                            decoded_json: None,
                            trx_id: a.trx_id,
                        })
                        .collect();
                    archive.push(DeepStreamEvent::BlockApplied {
                        block_num,
                        block_id,
                        previous_id,
                        timestamp_us,
                        producer,
                        lib_block_num,
                        mutations,
                        actions: deep_actions,
                    });
                }
                if let Some(sender) = self.wormdb_sender.as_ref() {
                    let mutations = write_set
                        .mutations
                        .into_iter()
                        .map(WormDbMutationRecord::from)
                        .collect();
                    let worm_actions = actions
                        .into_iter()
                        .map(|a| WormDbActionRecord {
                            global_sequence: a.global_sequence,
                            recv_sequence: a.recv_sequence,
                            account: a.account,
                            receiver: a.receiver,
                            name: a.name,
                            authorization: a.authorization,
                            data: a.data,
                            return_value: a.return_value,
                            console: a.console,
                            trx_id: a.trx_id,
                        })
                        .collect();
                    let _ = sender.try_enqueue(WormDbPushEvent::BlockApplied {
                        block_num,
                        block_id,
                        previous_id,
                        timestamp_us,
                        producer,
                        lib_block_num,
                        is_irreversible: block_num <= lib_block_num,
                        mutations,
                        actions: worm_actions,
                    });
                }
            }
            DeepBlockEvent::BlockReverted {
                block_num,
                block_id,
                new_head_block_num,
                new_head_block_id,
            } => {
                if let Some(archive) = self.deep_archive.as_ref() {
                    archive.push(DeepStreamEvent::BlockReverted {
                        block_num,
                        block_id,
                        new_head_block_num,
                        new_head_block_id,
                    });
                }
                if let Some(sender) = self.wormdb_sender.as_ref() {
                    let _ = sender.try_enqueue(WormDbPushEvent::BlockReverted {
                        block_num,
                        block_id,
                        new_head_block_num,
                        new_head_block_id,
                    });
                }
            }
            DeepBlockEvent::IrreversibleAdvanced {
                lib_block_num,
                lib_block_id,
                state_commitment,
            } => {
                if let Some(digest) = state_commitment {
                    let mut guard = self
                        .latest_commitment
                        .write()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    *guard = Some((lib_block_num, digest));
                }
                if let Some(archive) = self.deep_archive.as_ref() {
                    archive.push(DeepStreamEvent::LibAdvanced {
                        lib_block_num,
                        lib_block_id,
                        state_commitment,
                    });
                }
                if let Some(sender) = self.wormdb_sender.as_ref() {
                    let _ = sender.try_enqueue(WormDbPushEvent::IrreversibleAdvanced {
                        lib_block_num,
                        lib_block_id,
                        state_commitment,
                    });
                }
            }
        }
        Ok(())
    }
}

/// Top-level orchestrator for `antelope-node run`.
pub struct NodeRuntime;

/// Live handle to a running full node spawned by [`NodeRuntime::start`] or
/// [`NodeRuntime::start_with_producer`].
pub struct NodeRuntimeHandle {
    writer: WriterClient,
    gossip: GossipHub,
    p2p_slot: Arc<RwLock<Option<P2pServerHandle>>>,
    peer_registry: Arc<PeerRegistry>,
    p2p_local_addr: Option<SocketAddr>,
    http_handle: Option<HttpApiHandle>,
    http_local_addr: Option<SocketAddr>,
    ship_handle: Option<ShipServerHandle>,
    ship_local_addr: Option<SocketAddr>,
    ship_archive: Option<ShipArchive>,
    monitor_handle: Option<MonitorServerHandle>,
    monitor_local_addr: Option<SocketAddr>,
    deep_api_server: Option<DeepApiServer>,
    deep_api_local_addr: Option<SocketAddr>,
    deep_api_stats: Option<Arc<DeepApiStats>>,
    wormdb_handle: Option<WormDbPushHandle>,
    wormdb_stats: Option<Arc<WormDbSinkStats>>,
    ha_mesh: Option<HaMeshHandle>,
    latest_commitment: Option<SharedStateCommitment>,
    boot_mode: BootMode,
    outbound_connected_peers: Arc<AtomicUsize>,
    shutdown_tx: watch::Sender<bool>,
    drain_exit_rx: watch::Receiver<bool>,
    background_tasks: Vec<JoinHandle<()>>,
    writer_thread: Option<ThreadJoinHandle<()>>,
    writer_exit_rx: watch::Receiver<WriterThreadExit>,
    critical_failure: Arc<CriticalFailureSlot>,
    writer_execution_stack_bytes: Option<usize>,
}

/// First fatal failure (panic) observed on a critical runtime thread or task (PRR-078).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CriticalThreadFailure {
    /// Thread or task name (e.g. `antelope-chain-writer`).
    pub thread: String,
    /// Panic payload text or failure description.
    pub message: String,
}

impl std::fmt::Display for CriticalThreadFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "critical thread '{}' failed: {}",
            self.thread, self.message
        )
    }
}

/// Lifecycle of the dedicated `antelope-chain-writer` OS thread as seen by the runtime handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WriterThreadExit {
    Running,
    Returned,
    Panicked,
}

/// Shared first-failure slot written by supervised critical threads (chain writer, SHiP writer)
/// and observed by [`NodeRuntimeHandle::wait_for_drain_exit`] / [`NodeRuntimeHandle::wait_stopped`].
#[derive(Debug)]
struct CriticalFailureSlot {
    tx: watch::Sender<Option<CriticalThreadFailure>>,
}

impl CriticalFailureSlot {
    fn new() -> Arc<Self> {
        let (tx, _rx) = watch::channel(None);
        Arc::new(Self { tx })
    }

    /// Logs `message` at error level and keeps the first recorded failure.
    fn record(&self, thread: &str, message: String) {
        tracing::error!(thread, "critical runtime thread failed: {message}");
        let failure = CriticalThreadFailure {
            thread: thread.to_owned(),
            message,
        };
        self.tx.send_if_modified(|cur| {
            if cur.is_none() {
                *cur = Some(failure);
                true
            } else {
                false
            }
        });
    }

    fn get(&self) -> Option<CriticalThreadFailure> {
        self.tx.borrow().clone()
    }

    fn subscribe(&self) -> watch::Receiver<Option<CriticalThreadFailure>> {
        self.tx.subscribe()
    }
}

/// Extracts a printable message from a `catch_unwind` / `JoinHandle::join` panic payload.
fn panic_payload_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(msg) = payload.downcast_ref::<&str>() {
        (*msg).to_owned()
    } else if let Some(msg) = payload.downcast_ref::<String>() {
        msg.clone()
    } else {
        "non-string panic payload".to_owned()
    }
}

/// Runs `body` on the current (critical) thread, converting a panic into a recorded
/// [`CriticalThreadFailure`] instead of a silent unwind.
fn run_supervised_critical<F: FnOnce()>(
    thread: &str,
    failure: &CriticalFailureSlot,
    body: F,
) -> bool {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(body)) {
        Ok(()) => true,
        Err(payload) => {
            failure.record(thread, panic_payload_message(payload.as_ref()));
            false
        }
    }
}

/// Resolves the outcome once the graceful-drain watcher has stopped: `Ok` only for a real
/// graceful drain or an explicitly requested shutdown, `Err` for any critical thread failure or
/// an unexpected writer exit (PRR-078: a dead writer must never look like a graceful drain).
async fn wait_drain_or_critical_failure(
    mut drain_rx: watch::Receiver<bool>,
    mut failure_rx: watch::Receiver<Option<CriticalThreadFailure>>,
    mut writer_exit_rx: watch::Receiver<WriterThreadExit>,
    shutdown_requested: impl Fn() -> bool,
) -> Result<()> {
    loop {
        if *drain_rx.borrow_and_update() {
            return Ok(());
        }
        if let Some(failure) = failure_rx.borrow_and_update().clone() {
            return Err(anyhow!("{failure}"));
        }
        tokio::select! {
            changed = drain_rx.changed() => {
                if changed.is_err() {
                    break;
                }
            }
            changed = failure_rx.changed() => {
                if changed.is_err() {
                    break;
                }
            }
        }
    }
    if *drain_rx.borrow() {
        return Ok(());
    }
    if let Some(failure) = failure_rx.borrow().clone() {
        return Err(anyhow!("{failure}"));
    }
    if shutdown_requested() {
        return Ok(());
    }
    // The drain watcher stopped without a drain signal or shutdown request: the chain writer
    // dropped its drain trigger, i.e. it exited. Wait for its exit report (sent right after any
    // panic has been recorded) before deciding.
    let exit = writer_exit_rx
        .wait_for(|state| *state != WriterThreadExit::Running)
        .await
        .map(|state| *state)
        .unwrap_or(WriterThreadExit::Panicked);
    if let Some(failure) = failure_rx.borrow().clone() {
        return Err(anyhow!("{failure}"));
    }
    match exit {
        WriterThreadExit::Panicked => Err(anyhow!(
            "antelope-chain-writer terminated abnormally without reporting a failure"
        )),
        WriterThreadExit::Returned | WriterThreadExit::Running => Err(anyhow!(
            "antelope-chain-writer exited unexpectedly without a graceful drain or shutdown request"
        )),
    }
}

impl NodeRuntimeHandle {
    /// How this node initialized state (`Snapshot` vs `Resumed` from persistent storage).
    #[must_use]
    pub const fn boot_mode(&self) -> &BootMode {
        &self.boot_mode
    }

    /// OS stack the chain writer thread runs on, as reported by the thread itself (PRR-075).
    #[must_use]
    pub const fn writer_execution_stack_bytes(&self) -> Option<usize> {
        self.writer_execution_stack_bytes
    }

    /// Active on-disk [`BlockLogFormat`] resolved for `<data_dir>/blocks`.
    #[must_use]
    pub fn block_log_format(&self) -> BlockLogFormat {
        self.writer.provider.block_log_format()
    }

    /// Snapshot of Track P2 fast-path hit/miss counters (`VerifiedQcProof` exact/subset hits vs
    /// misses and off-thread `PreRecoveryPool` block/tx/mempool dispatch statistics).
    #[must_use]
    pub fn fast_path_stats(&self) -> FastPathStats {
        self.writer.fast_path_counters.snapshot()
    }

    /// Total number of currently handshaked peers (outbound sync peers + inbound P2P peers).
    #[must_use]
    pub fn connected_peers(&self) -> usize {
        let outbound = self.outbound_connected_peers.load(Ordering::Relaxed);
        let inbound = self
            .p2p_slot
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(P2pServerHandle::peer_count))
            .unwrap_or(0);
        outbound.saturating_add(inbound)
    }

    /// Resolves once a graceful producer drain reaches a safe quiet window and signals clean exit.
    ///
    /// Returns `Err` (never a graceful drain) when the chain writer or another critical runtime
    /// thread panicked or the writer exited unexpectedly, so callers can exit non-zero.
    pub async fn wait_for_drain_exit(&self) -> Result<()> {
        let shutdown_rx = self.shutdown_tx.subscribe();
        wait_drain_or_critical_failure(
            self.drain_exit_rx.clone(),
            self.critical_failure.subscribe(),
            self.writer_exit_rx.clone(),
            move || *shutdown_rx.borrow(),
        )
        .await
    }

    /// First critical runtime thread failure (panic) recorded so far, if any.
    #[must_use]
    pub fn critical_failure(&self) -> Option<CriticalThreadFailure> {
        self.critical_failure.get()
    }

    /// Fault-injection failpoint for crash/fail-stop tests (PRR-054): the next `count` appends
    /// of finalized blocks to the block log fail as if the disk returned an I/O error.
    #[doc(hidden)]
    pub fn inject_block_log_append_failures_for_test(&self, count: u32) {
        self.writer.provider.inject_block_log_append_failures(count);
    }

    /// Highest block number currently stored in the node's block log (`0` when empty).
    #[must_use]
    pub fn block_log_last_block_num(&self) -> u32 {
        self.writer.provider.block_log_last_num()
    }

    /// Highest block number known to be durably (fsynced) stored in the node's block log, or
    /// the committed state block the log continues from while it is still empty (PRR-054).
    #[must_use]
    pub fn block_log_durable_tip(&self) -> u32 {
        self.writer.provider.block_log_durable_tip()
    }

    /// Highest block committed to the finalized state backend (PRR-054). It trails the
    /// consensus LIB ([`HeadState::last_irreversible_block_num`]) by the batched commit window
    /// and never passes [`Self::block_log_durable_tip`].
    #[must_use]
    pub fn committed_lib_block_num(&self) -> u32 {
        self.writer.provider.committed_lib_block_num()
    }

    /// Pauses local Savanna BLS finalizer vote emission without pausing block production.
    pub async fn producer_pause_finalizer(&self) -> Result<()> {
        let (reply, rx) = std_mpsc::sync_channel(1);
        self.writer
            .send_cmd_async(WriterCommand::ProducerPauseFinalizerSync { reply })
            .await?;
        rx.recv()
            .map_err(|_| anyhow!("chain writer dropped ProducerPauseFinalizerSync reply"))
    }

    /// Resumes local Savanna BLS finalizer vote emission.
    pub async fn producer_resume_finalizer(&self) -> Result<()> {
        let (reply, rx) = std_mpsc::sync_channel(1);
        self.writer
            .send_cmd_async(WriterCommand::ProducerResumeFinalizerSync { reply })
            .await?;
        rx.recv()
            .map_err(|_| anyhow!("chain writer dropped ProducerResumeFinalizerSync reply"))
    }

    /// Requests (or cancels) a graceful producer drain exit (optionally at an explicit `now_slot`
    /// for deterministic tests).
    pub async fn producer_drain_at(
        &self,
        req: ProducerDrainRequest,
        now_slot: Option<BlockSlot>,
    ) -> Result<ProducerDrainStatus> {
        let (reply, rx) = std_mpsc::sync_channel(1);
        self.writer
            .send_cmd_async(WriterCommand::ProducerDrainSync {
                req,
                now_slot,
                reply,
            })
            .await?;
        rx.recv()
            .map_err(|_| anyhow!("chain writer dropped ProducerDrainSync reply"))
    }

    /// Queries the current schedule quiet window and graceful-drain status.
    pub async fn producer_drain_status_at(
        &self,
        now_slot: Option<BlockSlot>,
    ) -> Result<ProducerDrainStatus> {
        let (reply, rx) = std_mpsc::sync_channel(1);
        self.writer
            .send_cmd_async(WriterCommand::ProducerDrainStatusSync { now_slot, reply })
            .await?;
        rx.recv()
            .map_err(|_| anyhow!("chain writer dropped ProducerDrainStatusSync reply"))
    }
    /// Bound local address of the inbound binary P2P server, if enabled.
    #[must_use]
    pub const fn p2p_local_addr(&self) -> Option<SocketAddr> {
        self.p2p_local_addr
    }

    /// Bound local address of the off-thread HTTP/1.1 Chain API server, if enabled.
    #[must_use]
    pub const fn http_local_addr(&self) -> Option<SocketAddr> {
        self.http_local_addr
    }

    /// Bound local address of the pure-Rust RFC 6455 SHiP v1 WebSocket server, if enabled.
    #[must_use]
    pub const fn ship_local_addr(&self) -> Option<SocketAddr> {
        self.ship_local_addr
    }

    /// Bound local address of the isolated read-only monitoring & profiling WebUI server, if enabled.
    #[must_use]
    pub const fn monitor_local_addr(&self) -> Option<SocketAddr> {
        self.monitor_local_addr
    }

    /// Bound local address of the `ADEP` v1 Deep API binary TCP server, if enabled.
    #[must_use]
    pub const fn deep_api_addr(&self) -> Option<SocketAddr> {
        self.deep_api_local_addr
    }

    /// Point-in-time telemetry snapshot for the `ADEP` v1 Deep API server, if enabled.
    #[must_use]
    pub fn deep_api_stats(&self) -> Option<DeepApiStatsSnapshot> {
        self.deep_api_stats.as_ref().map(|s| s.snapshot())
    }

    /// Point-in-time telemetry snapshot for the asynchronous WormDB push worker, if enabled.
    #[must_use]
    pub fn wormdb_stats(&self) -> Option<WormDbSinkStatsSnapshot> {
        self.wormdb_stats.as_ref().map(|s| s.snapshot())
    }

    /// Reference to the running `[ha_mesh]` quorum handle, if HA mesh mode is enabled.
    #[must_use]
    pub const fn ha_mesh(&self) -> Option<&HaMeshHandle> {
        self.ha_mesh.as_ref()
    }

    /// Most recent finalized `(block_num, digest)` computed by the rolling state commitment hook,
    /// if `state_commitment_hook` is enabled and at least one block has finalized.
    #[must_use]
    pub fn latest_state_commitment(&self) -> Option<(u32, Checksum256)> {
        self.latest_commitment.as_ref().and_then(|lock| {
            *lock
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        })
    }

    /// Reference to the live [`ShipArchive`], if SHiP serving is enabled.
    #[must_use]
    pub const fn ship_archive(&self) -> Option<&ShipArchive> {
        self.ship_archive.as_ref()
    }

    /// Returns the shared inbound/outbound P2P [`PeerRegistry`] backing this runtime.
    #[must_use]
    pub fn peer_registry(&self) -> Arc<PeerRegistry> {
        Arc::clone(&self.peer_registry)
    }

    /// Submits a raw `fc::raw`-encoded `SignedBlock` directly to the single chain writer,
    /// supporting linear tip advancement and multi-branch Savanna fork switches, updating
    /// `BlockLog`, `ForkDbStore`, `ShipArchive`, triggering active finalizer voting, and
    /// broadcasting newly applied blocks + verified BLS votes to all inbound & outbound peers.
    pub async fn apply_raw_block(&self, raw_signed_block: Vec<u8>) -> Result<BlockApplyOutcome> {
        let broadcast_bytes = raw_signed_block.clone();
        let res = self.writer.apply_raw_block(raw_signed_block).await?;
        if res.newly_applied {
            self.gossip.broadcast_raw_signed_block(broadcast_bytes);
        }
        for vote in &res.emitted_votes {
            self.gossip.broadcast_vote(vote);
        }
        Ok(res.outcome)
    }

    /// Triggers one block production attempt for `slot` (or the current wall-clock slot when
    /// `None`), broadcasting the signed block and any local BLS12-381 finalizer votes to all
    /// connected inbound and outbound peers.
    pub async fn produce_block_for_slot(
        &self,
        slot: Option<BlockSlot>,
    ) -> Result<Option<ProducedBlockOutcome>> {
        let Some((produced, votes)) = self.writer.produce_block(slot).await? else {
            return Ok(None);
        };
        self.gossip
            .broadcast_raw_signed_block(produced.raw_signed_block.clone());
        for vote in &votes {
            self.gossip.broadcast_vote(vote);
        }
        Ok(Some(produced))
    }

    /// Validates and executes `packed_trx` (queueing it into the mempool and gossiping to peers
    /// when `read_only == false` and novel).
    pub async fn push_transaction(
        &self,
        packed_trx: PackedTransaction,
        read_only: bool,
    ) -> Result<TransactionTrace, ChainError> {
        let raw_opt = (!read_only)
            .then(|| packed_trx.to_fc_bytes().ok())
            .flatten();
        let (trace, newly_queued) = self
            .writer
            .push_transaction_async(packed_trx, read_only)
            .await?;
        if !read_only
            && newly_queued
            && let Some(raw) = raw_opt
        {
            self.gossip.broadcast_packed_transaction(raw);
        }
        Ok(trace)
    }

    /// Submits a BLS12-381 finalizer vote for verification & aggregation; relays to peers ONLY
    /// when verified and newly accepted.
    pub async fn ingest_vote(&self, vote: WireVoteMessage) -> Result<ForkVoteOutcome> {
        let outcome = self.writer.ingest_vote(vote.clone()).await?;
        if matches!(outcome, ForkVoteOutcome::Accepted { .. }) {
            self.gossip.broadcast_vote(&vote);
        }
        Ok(outcome)
    }

    /// Returns the number of currently queued pending transactions in the mempool.
    pub async fn mempool_len(&self) -> Result<usize> {
        self.writer.mempool_len().await
    }

    /// Pauses scheduled block production.
    pub async fn pause_production(&self) -> Result<()> {
        let (tx, rx) = std_mpsc::sync_channel(1);
        self.writer
            .send_cmd_async(WriterCommand::ProducerPauseSync { reply: tx })
            .await?;
        tokio::task::spawn_blocking(move || rx.recv())
            .await
            .map_err(|e| anyhow!("pause join error: {e}"))?
            .map_err(|_| anyhow!("writer dropped pause reply"))
    }

    /// Resumes scheduled block production.
    pub async fn resume_production(&self) -> Result<()> {
        let (tx, rx) = std_mpsc::sync_channel(1);
        self.writer
            .send_cmd_async(WriterCommand::ProducerResumeSync { reply: tx })
            .await?;
        tokio::task::spawn_blocking(move || rx.recv())
            .await
            .map_err(|e| anyhow!("resume join error: {e}"))?
            .map_err(|_| anyhow!("writer dropped resume reply"))
    }

    /// Returns whether block production is currently paused.
    pub async fn is_production_paused(&self) -> Result<bool> {
        let (tx, rx) = std_mpsc::sync_channel(1);
        self.writer
            .send_cmd_async(WriterCommand::ProducerPausedSync { reply: tx })
            .await?;
        tokio::task::spawn_blocking(move || rx.recv())
            .await
            .map_err(|e| anyhow!("paused join error: {e}"))?
            .map_err(|_| anyhow!("writer dropped paused reply"))
    }

    /// Returns the node's current canonical [`HeadState`].
    pub async fn head_state(&self) -> Result<HeadState> {
        self.writer.head_state().await
    }

    /// Triggers an immediate atomic 25-section Spring v8 portable snapshot export on the
    /// single chain writer thread.
    pub async fn export_snapshot_now(
        &self,
        output_path: Option<PathBuf>,
    ) -> Result<SnapshotExportSummary> {
        self.writer.export_snapshot(output_path).await
    }

    /// Signals graceful shutdown to all networking tasks, servers, and the chain writer.
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        if let Ok(guard) = self.p2p_slot.read()
            && let Some(p2p) = guard.as_ref()
        {
            p2p.shutdown();
        }
        if let Some(http) = &self.http_handle {
            http.shutdown();
        }
        if let Some(ship) = &self.ship_handle {
            ship.shutdown();
        }
        if let Some(monitor) = &self.monitor_handle {
            monitor.shutdown();
        }
        if let Some(deep_api) = &self.deep_api_server {
            deep_api.signal_shutdown();
        }
        if let Some(ha) = &self.ha_mesh {
            ha.shutdown();
        }
        let _ = self.writer.tx.try_send(WriterCommand::Shutdown);
    }

    /// Signals graceful shutdown and awaits complete teardown of every background task,
    /// server listener, and the dedicated chain writer OS thread.
    pub async fn wait_stopped(mut self) -> Result<()> {
        self.shutdown();
        let _ = self.writer.send_cmd_async(WriterCommand::Shutdown).await;

        for task in self.background_tasks.drain(..) {
            if let Err(err) = task.await
                && err.is_panic()
            {
                self.critical_failure.record(
                    "runtime-background-task",
                    panic_payload_message(err.into_panic().as_ref()),
                );
            }
        }
        if let Some(monitor) = self.monitor_handle.take() {
            monitor.wait_stopped().await;
        }
        if let Some(http) = self.http_handle.take() {
            let _ = http.wait_stopped().await;
        }
        let p2p_taken = {
            let mut guard = self
                .p2p_slot
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.take()
        };
        if let Some(p2p) = p2p_taken {
            p2p.wait_stopped().await;
        }
        if let Some(ship) = self.ship_handle.take() {
            ship.wait_stopped().await;
        }
        if let Some(deep_api) = self.deep_api_server.take() {
            let _ = deep_api.shutdown().await;
        }
        if let Some(thread) = self.writer_thread.take()
            && let Ok(Err(payload)) = tokio::task::spawn_blocking(move || thread.join()).await
        {
            self.critical_failure.record(
                "antelope-chain-writer",
                panic_payload_message(payload.as_ref()),
            );
        }
        if let Some(wormdb) = self.wormdb_handle.take() {
            wormdb.shutdown().await;
        }
        if let Some(failure) = self.critical_failure.get() {
            return Err(anyhow!("{failure}"));
        }
        Ok(())
    }
}

struct TempSnapshotFile(PathBuf);

impl Drop for TempSnapshotFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

async fn resolve_runtime_snapshot(
    snapshot: &str,
    expected_sha256: Option<Checksum256>,
    allow_insecure_http: bool,
    timeout: Duration,
) -> Result<(PathBuf, Option<TempSnapshotFile>)> {
    let lower = snapshot.to_ascii_lowercase();
    if !lower.starts_with("http://") && !lower.starts_with("https://") {
        let path = PathBuf::from(snapshot);
        anyhow::ensure!(
            path.exists(),
            "snapshot file does not exist: {}",
            path.display()
        );
        if let Some(expected) = expected_sha256 {
            let mut file = File::open(&path)?;
            let mut hasher = Sha256::new();
            let mut buf = [0u8; 64 * 1024];
            loop {
                let n = file.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            let actual = Checksum256::from_bytes(hasher.finalize().into());
            if actual != expected {
                bail!("snapshot SHA-256 mismatch: expected {expected}, actual {actual}");
            }
        }
        return Ok((path, None));
    }

    if lower.starts_with("http://") && !allow_insecure_http {
        bail!(
            "plain http:// snapshot URL rejected (use https:// or pass --allow-insecure-http): {snapshot}"
        );
    }

    let redirect_policy = reqwest::redirect::Policy::custom(move |attempt| {
        if attempt.previous().len() >= 10 {
            attempt.error("too many HTTP redirects")
        } else if !allow_insecure_http && attempt.url().scheme() != "https" {
            attempt.error("refusing HTTPS-to-HTTP redirect downgrade without --allow-insecure-http")
        } else {
            attempt.follow()
        }
    });

    let client = Client::builder()
        .timeout(timeout)
        .redirect(redirect_policy)
        .user_agent("antelope-rust-node/0.1")
        .build()?;
    let mut resp = client.get(snapshot).send().await?;
    if !resp.status().is_success() {
        bail!("GET {snapshot} returned HTTP {}", resp.status());
    }

    let suffix = if lower.ends_with(".zst") {
        ".bin.zst"
    } else if lower.ends_with(".gz") {
        ".bin.gz"
    } else {
        ".bin"
    };
    let seq = TMP_DOWNLOAD_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = std::env::temp_dir().join(format!(
        "antelope_node_snap_{}_{seq}{suffix}",
        std::process::id()
    ));
    let guard = TempSnapshotFile(tmp.clone());
    let mut writer = BufWriter::new(File::create(&tmp)?);
    let mut hasher = Sha256::new();
    while let Some(chunk) = resp.chunk().await? {
        hasher.update(&chunk);
        writer.write_all(&chunk)?;
    }
    writer.flush()?;

    if let Some(expected) = expected_sha256 {
        let actual = Checksum256::from_bytes(hasher.finalize().into());
        if actual != expected {
            bail!("snapshot SHA-256 mismatch: expected {expected}, actual {actual}");
        }
    }
    Ok((tmp, Some(guard)))
}

struct WriterStartupState {
    provider: Arc<RuntimeBlockProvider>,
    ship_archive: Option<ShipArchive>,
    initial_head: HeadState,
    boot_mode: BootMode,
    active_chain_id: Checksum256,
    latest_header_state: Arc<RwLock<Arc<SavannaBlockHeaderState>>>,
    /// OS stack the writer thread runs on (PRR-075); `None` if not an execution thread.
    execution_stack_bytes: Option<usize>,
}

enum OpenedChainState {
    Mem {
        state: Box<ChainState<Arc<MemBackend>>>,
        shared_backend: Arc<dyn FinalizedBackend>,
    },
    Redb {
        state: Box<ChainState<Arc<RedbBackend>>>,
        shared_backend: Arc<dyn FinalizedBackend>,
    },
    Mdbx {
        state: Box<ChainState<Arc<MdbxBackend>>>,
        shared_backend: Arc<dyn FinalizedBackend>,
    },
}

impl OpenedChainState {
    fn shared_backend(&self) -> Arc<dyn FinalizedBackend> {
        match self {
            Self::Mem { shared_backend, .. }
            | Self::Redb { shared_backend, .. }
            | Self::Mdbx { shared_backend, .. } => Arc::clone(shared_backend),
        }
    }

    /// `wasm_config` active in the opened state (`None` before a snapshot is loaded).
    fn active_wasm_config(&self) -> Result<Option<antelope_wasm_frontend::WasmConfig>> {
        match self {
            Self::Mem { state, .. } => crate::exec_stack::active_wasm_config(state),
            Self::Redb { state, .. } => crate::exec_stack::active_wasm_config(state),
            Self::Mdbx { state, .. } => crate::exec_stack::active_wasm_config(state),
        }
    }

    /// OS stack for the chain writer (PRR-075): sized from the active `wasm_config` (Winch
    /// requirement), never below the execution baseline (32 MiB, which covers the Spring
    /// defaults and `max_call_depth = 1024`). The former fixed 16 MiB was below the 1024 need.
    ///
    /// An unreadable stored config (for example a partial store about to be wiped by
    /// `--reset-from-snapshot`) falls back to the baseline: the writer re-checks the active
    /// config after bootstrap and warns if it outgrows the thread.
    fn writer_stack_bytes(&self) -> usize {
        let active = self.active_wasm_config().unwrap_or_else(|err| {
            tracing::warn!(
                "cannot read the stored wasm_config to size the chain-writer stack ({err:#});                  using the execution baseline"
            );
            None
        });
        crate::exec_stack::execution_thread_stack_bytes_for(active.as_ref())
    }
}

/// Path of the persistent finalized state store (`None` for the in-memory backend).
fn persistent_state_path(config: &NodeRuntimeConfig) -> Option<PathBuf> {
    match config.backend {
        ReplayBackendKind::Mem => None,
        ReplayBackendKind::Redb => Some(
            config
                .redb_path
                .clone()
                .unwrap_or_else(|| config.data_dir.join("state.redb")),
        ),
        ReplayBackendKind::Mdbx => Some(
            config
                .mdbx_path
                .clone()
                .unwrap_or_else(|| config.data_dir.join("state-mdbx")),
        ),
    }
}

enum ResumeDecision {
    Resumed,
    BootstrapFromSnapshot { legacy_upgrade: bool },
}

fn inspect_persisted_state<B: FinalizedBackend>(
    state: &ChainState<B>,
    expected_chain_id: Checksum256,
    backend_is_persistent: bool,
    reset_from_snapshot: bool,
    state_label: &str,
) -> Result<ResumeDecision> {
    if let Some(gp) = state.get_global_property()? {
        let existing_cid = Checksum256::from_bytes(gp.chain_id);
        if !reset_from_snapshot
            && existing_cid != Checksum256::ZERO
            && existing_cid != expected_chain_id
        {
            bail!(
                "existing persistent state ({state_label}) belongs to chain_id {existing_cid}, refusing to run against {expected_chain_id} (use a separate --data-dir or pass --reset-from-snapshot)"
            );
        }
    }

    if !backend_is_persistent || reset_from_snapshot {
        return Ok(ResumeDecision::BootstrapFromSnapshot {
            legacy_upgrade: false,
        });
    }

    let raw_bs = state.get_block_state_raw()?;
    let ckpt = state.get_finalized_checkpoint()?;
    match (ckpt, raw_bs) {
        (Some(c), Some(bs_bytes)) => {
            let bootstrap = SavannaBootstrapState::from_snapshot_v8_section_bytes(&bs_bytes)
                .map_err(|e| anyhow!("corrupt persisted block_state ({state_label}): {e}"))?;
            if bootstrap.header.block_num() == c.block_num
                && bootstrap.block_id.as_bytes() == &c.block_id
            {
                Ok(ResumeDecision::Resumed)
            } else {
                Ok(ResumeDecision::BootstrapFromSnapshot {
                    legacy_upgrade: true,
                })
            }
        }
        (None, Some(_)) => Ok(ResumeDecision::BootstrapFromSnapshot {
            legacy_upgrade: true,
        }),
        _ => Ok(ResumeDecision::BootstrapFromSnapshot {
            legacy_upgrade: false,
        }),
    }
}

/// Opens the finalized state backend with reversible WAL spillover always enabled (PRR-052),
/// returning the WAL ownership guard that must outlive the `ChainState`.
fn open_and_probe_state(
    config: &NodeRuntimeConfig,
    wal_settings: &ReversibleWalSettings,
) -> Result<(OpenedChainState, ResumeDecision, ReversibleWalGuard)> {
    let (limits, wal_guard) = open_node_reversible_wal(wal_settings)?;
    let (opened, decision) = open_and_probe_state_with_limits(config, limits)?;
    Ok((opened, decision, wal_guard))
}

fn open_and_probe_state_with_limits(
    config: &NodeRuntimeConfig,
    limits: ReversibleLimits,
) -> Result<(OpenedChainState, ResumeDecision)> {
    match config.backend {
        ReplayBackendKind::Mem => {
            let backend = Arc::new(MemBackend::new());
            let shared_backend: Arc<dyn FinalizedBackend> =
                Arc::clone(&backend) as Arc<dyn FinalizedBackend>;
            let state = ChainState::with_backend(backend, limits);
            Ok((
                OpenedChainState::Mem {
                    state: Box::new(state),
                    shared_backend,
                },
                ResumeDecision::BootstrapFromSnapshot {
                    legacy_upgrade: false,
                },
            ))
        }
        ReplayBackendKind::Redb => {
            let path = config
                .redb_path
                .clone()
                .unwrap_or_else(|| config.data_dir.join("state.redb"));
            // PRR-058: never resume a store whose snapshot import did not complete.
            ensure_no_interrupted_snapshot_import(&path, config.reset_from_snapshot)?;
            let backend = Arc::new(
                RedbBackend::open_or_create(&path, DurabilityMode::Deferred)
                    .with_context(|| format!("failed opening redb state at {}", path.display()))?,
            );
            let shared_backend: Arc<dyn FinalizedBackend> =
                Arc::clone(&backend) as Arc<dyn FinalizedBackend>;
            let state = ChainState::with_backend(backend, limits);
            // PRR-058: the state layer's in-DB sentinel proves an incomplete import even when
            // the marker file is gone; checked before anything reads the partial store.
            ensure_no_incomplete_snapshot_load(&state, &path, config.reset_from_snapshot)?;
            let decision = inspect_persisted_state(
                &state,
                config.chain_id,
                true,
                config.reset_from_snapshot,
                &path.display().to_string(),
            )?;
            Ok((
                OpenedChainState::Redb {
                    state: Box::new(state),
                    shared_backend,
                },
                decision,
            ))
        }
        ReplayBackendKind::Mdbx => {
            let path = config
                .mdbx_path
                .clone()
                .unwrap_or_else(|| config.data_dir.join("state-mdbx"));
            // PRR-058: never resume a store whose snapshot import did not complete.
            ensure_no_interrupted_snapshot_import(&path, config.reset_from_snapshot)?;
            let backend = Arc::new(
                MdbxBackend::open_or_create(&path, DurabilityMode::NoMetaSync)
                    .with_context(|| format!("failed opening mdbx state at {}", path.display()))?,
            );
            let shared_backend: Arc<dyn FinalizedBackend> =
                Arc::clone(&backend) as Arc<dyn FinalizedBackend>;
            let state = ChainState::with_backend(backend, limits);
            // PRR-058: the state layer's in-DB sentinel proves an incomplete import even when
            // the marker file is gone; checked before anything reads the partial store.
            ensure_no_incomplete_snapshot_load(&state, &path, config.reset_from_snapshot)?;
            let decision = inspect_persisted_state(
                &state,
                config.chain_id,
                true,
                config.reset_from_snapshot,
                &path.display().to_string(),
            )?;
            Ok((
                OpenedChainState::Mdbx {
                    state: Box::new(state),
                    shared_backend,
                },
                decision,
            ))
        }
    }
}

impl NodeRuntime {
    /// Bootstraps state from `config.snapshot`, starts the dedicated single-writer OS chain
    /// thread, and binds configured P2P, HTTP, and SHiP servers + outbound P2P sync peers
    /// in non-producing validating mode.
    pub async fn start(config: NodeRuntimeConfig) -> Result<NodeRuntimeHandle> {
        Self::start_with_producer_and_storage(
            config,
            ProducerNodeConfig::default(),
            NodeStorageConfig::legacy_default(),
        )
        .await
    }

    /// Bootstraps state from `config.snapshot` with explicit multi-format `[blocks]` and `[ship]`
    /// [`NodeStorageConfig`] options in non-producing validating mode.
    pub async fn start_with_storage_options(
        config: NodeRuntimeConfig,
        storage_cfg: NodeStorageConfig,
    ) -> Result<NodeRuntimeHandle> {
        Self::start_with_producer_and_storage(config, ProducerNodeConfig::default(), storage_cfg)
            .await
    }

    /// Bootstraps state from `config.snapshot`, loads optional block-producer & active Savanna
    /// finalizer BLS12-381 keys (`SB-04` durable `safety.dat`), starts the single-writer chain
    /// thread, binds P2P/HTTP/SHiP servers, and launches outbound bidirectional P2P peers and
    /// scheduled block production.
    pub async fn start_with_producer(
        config: NodeRuntimeConfig,
        producer_cfg: ProducerNodeConfig,
    ) -> Result<NodeRuntimeHandle> {
        Self::start_with_producer_and_storage(
            config,
            producer_cfg,
            NodeStorageConfig::legacy_default(),
        )
        .await
    }

    /// Full runtime entrypoint accepting explicit [`NodeRuntimeConfig`], [`ProducerNodeConfig`],
    /// and multi-format [`NodeStorageConfig`] options (`[blocks]` + extended `[ship]`).
    pub async fn start_with_producer_and_storage(
        config: NodeRuntimeConfig,
        producer_cfg: ProducerNodeConfig,
        storage_cfg: NodeStorageConfig,
    ) -> Result<NodeRuntimeHandle> {
        config
            .spec
            .validate()
            .context("invalid chain specification")?;
        anyhow::ensure!(
            config.chain_id != Checksum256::ZERO,
            "chain_id must not be all zeros"
        );
        anyhow::ensure!(
            storage_cfg.ship_zlib_level <= u32::from(MAX_SPRING_ZLIB_LEVEL),
            "ship_zlib_level ({}) must be in 0..={MAX_SPRING_ZLIB_LEVEL}",
            storage_cfg.ship_zlib_level
        );
        anyhow::ensure!(
            storage_cfg.blocks_hybrid_cutoff_block != Some(0),
            "blocks_hybrid_cutoff_block must be >= 1"
        );
        anyhow::ensure!(
            storage_cfg.ship_hybrid_cutoff_block != Some(0),
            "ship_hybrid_cutoff_block must be >= 1"
        );
        if !config.allow_chain_id_override && config.chain_id != config.spec.network.chain_id {
            bail!(
                "chain_id mismatch against ChainSpec '{}': expected {}, got {} (pass --chain-id to override)",
                config.spec.network.name,
                config.spec.network.chain_id,
                config.chain_id
            );
        }

        let mut p2p_isolated_ips: Vec<IpAddr> = Vec::new();
        let mut p2p_isolated_cidrs: Vec<IpCidr> = Vec::new();
        let mut p2p_isolated_all_cidrs: Vec<IpCidr> =
            Vec::with_capacity(config.p2p_tx_isolated_peers.len());
        for raw in &config.p2p_tx_isolated_peers {
            let cidr = parse_p2p_tx_isolated_peer(raw)?;
            let is_single_host = matches!(
                (cidr.network(), cidr.prefix_len()),
                (IpAddr::V4(_), 32) | (IpAddr::V6(_), 128)
            );
            if is_single_host && !raw.trim().contains('/') {
                p2p_isolated_ips.push(cidr.network());
            } else {
                p2p_isolated_cidrs.push(cidr);
            }
            p2p_isolated_all_cidrs.push(cidr);
        }
        let p2p_isolated_all_cidrs = Arc::new(p2p_isolated_all_cidrs);
        let peer_registry = Arc::new(PeerRegistry::new());
        let local_p2p_seed = config.p2p_listen.map_or_else(
            || config.data_dir.display().to_string(),
            |addr| addr.to_string(),
        );
        let local_p2p_node_id = generate_ephemeral_node_id(config.chain_id, &local_p2p_seed);

        fs::create_dir_all(&config.data_dir)
            .with_context(|| format!("failed creating data_dir {}", config.data_dir.display()))?;
        let blocks_dir = config.data_dir.join("blocks");
        let fork_db_path = config.data_dir.join("fork_db.dat");
        let allow_snapshot_api = config.enable_admin_snapshot_api;
        let allow_producer_api = producer_cfg.enable_producer_api;
        let default_snapshot_dir = config
            .snapshot_dir
            .clone()
            .unwrap_or_else(|| config.data_dir.join("snapshots"));

        // Parse local signature providers & optional key file (verifying derived public keys).
        let mut key_store = LocalKeyStore::new();
        for spec_str in &producer_cfg.signature_providers {
            key_store
                .add_signature_provider(spec_str)
                .map_err(|e| anyhow!("invalid --signature-provider specification: {e}"))?;
        }
        if let Some(key_file) = &producer_cfg.signature_provider_file {
            let contents = fs::read_to_string(key_file).with_context(|| {
                format!(
                    "failed reading signature provider file {}",
                    key_file.display()
                )
            })?;
            let entries = parse_signature_provider_lines(&contents)
                .map_err(|e| anyhow!("invalid signature provider file entry: {e}"))?;
            for entry in entries {
                key_store.insert_provider_entry(entry);
            }
        }

        let probe_cfg = config.clone();
        let wal_settings = storage_cfg.reversible_wal_settings(&config.data_dir);
        let (opened_state, resume_decision, reversible_wal_guard) =
            tokio::task::spawn_blocking(move || open_and_probe_state(&probe_cfg, &wal_settings))
                .await
                .map_err(|e| anyhow!("state open task panicked: {e}"))??;
        let shared_backend = opened_state.shared_backend();
        let writer_stack_bytes = opened_state.writer_stack_bytes();

        let (snapshot_path, _tmp_snap_guard) = match resume_decision {
            ResumeDecision::Resumed => (None, None),
            ResumeDecision::BootstrapFromSnapshot { legacy_upgrade } => {
                if legacy_upgrade {
                    println!(
                        "INFO   uncheckpointed legacy state in {}; re-bootstrapping once from snapshot to enable instant resume",
                        config.data_dir.display()
                    );
                }
                let snap_spec = config.snapshot.as_deref().ok_or_else(|| {
                    if legacy_upgrade {
                        anyhow!(
                            "persisted state in {} predates atomic checkpoints; pass --snapshot <PATH_OR_URL> once to upgrade it",
                            config.data_dir.display()
                        )
                    } else {
                        anyhow!(
                            "no persisted state found in {}; pass --snapshot <PATH_OR_URL> or set [chain].snapshot in --config",
                            config.data_dir.display()
                        )
                    }
                })?;
                let (path, guard) = resolve_runtime_snapshot(
                    snap_spec,
                    config.snapshot_sha256,
                    config.allow_insecure_http,
                    config.io_timeout,
                )
                .await?;
                (Some(path), guard)
            }
        };

        let state_path_for_telemetry = persistent_state_path(&config);
        let boot_label_placeholder = match resume_decision {
            ResumeDecision::Resumed => format!("resumed {}", config.backend.as_str()),
            ResumeDecision::BootstrapFromSnapshot { .. } => "snapshot".to_owned(),
        };
        let finalizer_keys_count = key_store.finalizer_key_count();
        let wormdb_endpoint_label = config.wormdb.as_ref().map(|w| w.endpoint.clone());
        let telemetry = TelemetryHub::new(TelemetryInit {
            network: config.spec.network.name.clone(),
            chain_id: config.chain_id,
            backend: config.backend.as_str(),
            engine: config.engine.as_str(),
            timing: config.spec.timing,
            boot_mode_label: boot_label_placeholder,
            data_dir: config.data_dir.clone(),
            state_path: state_path_for_telemetry,
            blocks_dir: blocks_dir.clone(),
            fork_db_path: fork_db_path.clone(),
            configured_peers: config.p2p_peers.clone(),
            http_listen: config.http_listen,
            ship_listen: config.ship_listen,
            p2p_listen: config.p2p_listen,
            monitor_listen: config.monitor_listen,
            deep_api_listen: config.deep_api.as_ref().map(|d| d.server.listen_addr),
            wormdb_endpoint: wormdb_endpoint_label.clone(),
            producer_names: producer_cfg
                .producer_names
                .iter()
                .map(ToString::to_string)
                .collect(),
            finalizer_keys_count,
        });
        let blocks_extra_dirs = resolve_telemetry_extra_dirs(
            storage_cfg.blocks_spring_dir.as_deref(),
            storage_cfg.blocks_spring_retained_dir.as_deref(),
        );
        let ship_extra_dirs = resolve_telemetry_extra_dirs(
            storage_cfg.ship_spring_dir.as_deref(),
            storage_cfg.ship_spring_retained_dir.as_deref(),
        );
        telemetry.set_storage_dirs(config.ship_dir.clone(), blocks_extra_dirs, ship_extra_dirs);

        let deep_archive: Option<Arc<DeepDeltaArchive>> = config
            .deep_api
            .as_ref()
            .map(|d| Arc::new(DeepDeltaArchive::new(d.retain_blocks)));
        let wormdb_handle: Option<WormDbPushHandle> = match config.wormdb.clone() {
            Some(worm_cfg) => Some(
                WormDbPushWorker::spawn(worm_cfg)
                    .context("failed spawning asynchronous WormDB push worker")?,
            ),
            None => None,
        };
        let wormdb_sender = wormdb_handle.as_ref().and_then(WormDbPushHandle::sender);
        let wormdb_stats = wormdb_handle.as_ref().map(WormDbPushHandle::stats);
        let latest_commitment: Arc<RwLock<Option<(u32, Checksum256)>>> =
            Arc::new(RwLock::new(None));
        let commitment_blocks_committed = Arc::new(AtomicU64::new(0));

        let (cmd_tx, cmd_rx) = std_mpsc::sync_channel::<WriterCommand>(WRITER_CHANNEL_CAPACITY);
        let (ready_tx, ready_rx) = oneshot::channel::<Result<WriterStartupState>>();
        let (drain_trigger_tx, mut drain_trigger_rx) = watch::channel::<Option<Duration>>(None);
        let (drain_exit_tx, drain_exit_rx) = watch::channel(false);
        let (ha_handoff_ready_tx, mut ha_handoff_ready_rx) = watch::channel::<Option<String>>(None);
        let p2p_slot: Arc<RwLock<Option<P2pServerHandle>>> = Arc::new(RwLock::new(None));
        let gossip = GossipHub::new(Arc::clone(&p2p_slot), config.max_frame_bytes);
        let fast_path_counters = Arc::new(FastPathCounters::default());

        // Start optional Track P5 `[ha_mesh]` service BEFORE spawning the chain writer so
        // `FinalizerVoterPool<HaSafetyStore>` shares the exact same `FileSafetyStore` and
        // lock-free `HaSigningGate`.
        let (ha_mesh_handle, ha_role_rx, ha_gate, ha_safety_store, ha_threshold_signer) =
            match producer_cfg.ha_mesh.clone() {
                Some(ha_cfg) if ha_cfg.enabled => {
                    let safety_path = producer_cfg
                        .safety_file
                        .clone()
                        .unwrap_or_else(|| config.data_dir.join("safety.dat"));
                    let safety_file = if producer_cfg.allow_non_durable_safety_store
                        || ha_cfg.allow_non_durable_state
                    {
                        FileSafetyStore::open_without_dir_sync_for_dev(&safety_path)
                    } else {
                        FileSafetyStore::open(&safety_path)
                    }
                    .with_context(|| {
                        format!(
                            "failed opening ha_mesh Savanna safety store at {}",
                            safety_path.display()
                        )
                    })?;
                    let (ha_handle, role_rx) = HaMeshService::start(ha_cfg, safety_file)
                        .await
                        .context("failed starting [ha_mesh] service")?;
                    let gate = ha_handle.signing_gate();
                    let store = ha_handle.safety_store();
                    let thresh_signer = ha_handle.threshold_signer();
                    telemetry.set_ha_handle(Some(ha_handle.clone()));
                    (
                        Some(ha_handle),
                        Some(role_rx),
                        gate,
                        Some(store),
                        thresh_signer,
                    )
                }
                _ => (
                    None,
                    None,
                    HaSigningGate::standalone_always_open(),
                    None,
                    None,
                ),
            };

        let writer_cfg = config.clone();
        let writer_prod_cfg = producer_cfg.clone();
        let writer_storage_cfg = storage_cfg.clone();
        let snap_for_thread = snapshot_path.clone();
        let snap_dir_for_thread = default_snapshot_dir.clone();
        let writer_gossip = gossip.clone();
        let writer_telemetry = Arc::clone(&telemetry);
        let writer_fast_path_counters = Arc::clone(&fast_path_counters);
        let writer_deep_archive = deep_archive.clone();
        let writer_latest_commitment = Arc::clone(&latest_commitment);
        let writer_commitment_blocks = Arc::clone(&commitment_blocks_committed);
        let writer_ha_gate = ha_gate.clone();
        let critical_failure = CriticalFailureSlot::new();
        let writer_critical_failure = Arc::clone(&critical_failure);
        let (writer_exit_tx, writer_exit_rx) = watch::channel(WriterThreadExit::Running);

        // PRR-075: the writer applies every block and runs all contract code, so its stack is
        // sized from the active `wasm_config` (not a fixed 16 MiB). A later governance raise
        // past it is reported by the writer's `ExecutionStackMonitor`; the engine then runs
        // contracts on the wasmi fallback until a restart re-sizes the thread.
        let writer_thread = crate::exec_stack::spawn_execution_thread(
            "antelope-chain-writer",
            writer_stack_bytes,
            move || {
                // Owns the reversible WAL directory lock for the whole writer lifetime.
                let _reversible_wal_guard = reversible_wal_guard;
                let ship_critical_failure = Arc::clone(&writer_critical_failure);
                let returned = run_supervised_critical(
                    "antelope-chain-writer",
                    &writer_critical_failure,
                    move || {
                        run_writer_thread(
                            writer_cfg,
                            writer_prod_cfg,
                            writer_storage_cfg,
                            key_store,
                            opened_state,
                            snap_for_thread,
                            blocks_dir,
                            fork_db_path,
                            snap_dir_for_thread,
                            writer_gossip,
                            writer_telemetry,
                            writer_fast_path_counters,
                            writer_deep_archive,
                            wormdb_sender,
                            writer_latest_commitment,
                            writer_commitment_blocks,
                            drain_trigger_tx,
                            writer_ha_gate,
                            ha_safety_store,
                            ha_threshold_signer,
                            ha_handoff_ready_tx,
                            cmd_rx,
                            ready_tx,
                            ship_critical_failure,
                        )
                    },
                );
                let _ = writer_exit_tx.send(if returned {
                    WriterThreadExit::Returned
                } else {
                    WriterThreadExit::Panicked
                });
            },
        )
        .context("failed spawning dedicated antelope-chain-writer OS thread")?;

        let startup = match ready_rx.await {
            Ok(Ok(startup)) => startup,
            Ok(Err(err)) => {
                drop(shared_backend);
                if let Some(ha) = ha_mesh_handle {
                    ha.shutdown();
                }
                let _ = tokio::task::spawn_blocking(move || writer_thread.join()).await;
                return Err(err);
            }
            Err(_) => {
                drop(shared_backend);
                if let Some(ha) = ha_mesh_handle {
                    ha.shutdown();
                }
                let _ = tokio::task::spawn_blocking(move || writer_thread.join()).await;
                if let Some(failure) = critical_failure.get() {
                    return Err(anyhow!(
                        "antelope-chain-writer failed before completing bootstrap: {failure}"
                    ));
                }
                return Err(anyhow!(
                    "antelope-chain-writer exited before completing bootstrap"
                ));
            }
        };

        let pre_recovery = Arc::new(PreRecoveryPool::with_default_workers());
        let writer_client = WriterClient {
            tx: cmd_tx,
            provider: Arc::clone(&startup.provider),
            pre_recovery,
            chain_id: startup.active_chain_id,
            spec: Arc::new(config.spec.clone()),
            fast_path_counters,
            latest_header_state: Arc::clone(&startup.latest_header_state),
        };

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut background_tasks: Vec<JoinHandle<()>> = Vec::new();

        // Graceful drain grace-timer task: sleeps briefly after the writer signals
        // safe quiet-window exit so HTTP replies and final round P2P broadcasts flush first.
        {
            let mut drain_shutdown = shutdown_rx.clone();
            let drain_exit_tx_task = drain_exit_tx;
            let drain_task = tokio::spawn(async move {
                loop {
                    let pending_grace = *drain_trigger_rx.borrow();
                    if let Some(grace) = pending_grace {
                        tokio::select! {
                            _ = drain_shutdown.changed() => break,
                            _ = tokio::time::sleep(grace) => {
                                let _ = drain_exit_tx_task.send(true);
                                break;
                            }
                        }
                    }
                    tokio::select! {
                        changed = drain_shutdown.changed() => {
                            if changed.is_err() || *drain_shutdown.borrow() {
                                break;
                            }
                        }
                        changed = drain_trigger_rx.changed() => {
                            if changed.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
            background_tasks.push(drain_task);
        }

        // Track P5 `[ha_mesh]` role-bridge + chain-health + coordinated handoff task.
        if let (Some(ha_handle), Some(mut role_rx)) = (ha_mesh_handle.clone(), ha_role_rx) {
            let ha_writer = writer_client.clone();
            let ha_timing = config.spec.timing;
            let ha_header_state = Arc::clone(&startup.latest_header_state);
            let mut ha_shutdown = shutdown_rx.clone();
            let ha_bridge = tokio::spawn(async move {
                let mut health_tick = tokio::time::interval(Duration::from_millis(250));
                health_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tokio::select! {
                        changed = ha_shutdown.changed() => {
                            if changed.is_err() || *ha_shutdown.borrow() {
                                break;
                            }
                        }
                        _ = health_tick.tick() => {
                            if let Ok(hs) = ha_header_state.read() {
                                let head_num = hs.block_num();
                                let slot_us = ha_timing
                                    .slot_to_timestamp_us(hs.timestamp())
                                    .unwrap_or(0);
                                let age_ms = u64::try_from(
                                    current_unix_us().saturating_sub(slot_us).max(0) / 1_000,
                                )
                                .unwrap_or(0);
                                ha_handle.update_chain_health(HaChainHealth {
                                    head_block_num: head_num,
                                    head_age_ms: age_ms,
                                });
                            }
                        }
                        changed = ha_handoff_ready_rx.changed() => {
                            if changed.is_ok() {
                                let target_ready = ha_handoff_ready_rx.borrow_and_update().clone();
                                if let Some(target_id) = target_ready {
                                    if let Err(err) = ha_handle.complete_handoff_drain().await {
                                        eprintln!("HA     handoff transfer to '{target_id}' failed: {err}");
                                    } else {
                                        eprintln!("HA     transferred active lease & safety.dat to '{target_id}' (now hot standby)");
                                    }
                                }
                            }
                        }
                        maybe_ev = role_rx.recv() => {
                            let Some(ev) = maybe_ev else { break; };
                            match ev {
                                HaRoleEvent::Promoted { epoch } => {
                                    let _ = ha_writer
                                        .send_cmd_async(WriterCommand::HaApplyRole {
                                            active: true,
                                            reason: format!("promoted to ACTIVE in epoch {epoch}"),
                                        })
                                        .await;
                                }
                                HaRoleEvent::SteppedDown { epoch, new_state, reason } => {
                                    let _ = ha_writer
                                        .send_cmd_async(WriterCommand::HaApplyRole {
                                            active: false,
                                            reason: format!(
                                                "stepped down -> {} (epoch {epoch}): {reason}",
                                                new_state.as_str()
                                            ),
                                        })
                                        .await;
                                }
                                HaRoleEvent::SafetyUpdated { .. } => {
                                    let _ = ha_writer
                                        .send_cmd_async(WriterCommand::HaReloadSafety)
                                        .await;
                                }
                                HaRoleEvent::HandoffDrainRequested { target_id, min_quiet_seconds } => {
                                    let _ = ha_writer
                                        .send_cmd_async(WriterCommand::HaArmHandoff {
                                            target_id,
                                            min_quiet_seconds: u32::try_from(min_quiet_seconds).unwrap_or(10),
                                        })
                                        .await;
                                }
                            }
                        }
                    }
                }
            });
            background_tasks.push(ha_bridge);
        }

        // 1. Bind pure-Rust RFC 6455 SHiP v1 WebSocket server if requested.
        let (ship_handle, ship_local_addr) = if let Some(listen_addr) = config.ship_listen {
            let archive = startup
                .ship_archive
                .clone()
                .expect("ship_archive initialized when ship_listen is Some");
            let mut ship_cfg = ShipServerConfig::new(listen_addr);
            ship_cfg.io_timeout = config.io_timeout;
            ship_cfg.finality_data_history = config.finality_data_history;
            let handle = ShipServer::bind(ship_cfg, archive)
                .await
                .with_context(|| format!("failed binding SHiP server on {listen_addr}"))?;
            let addr = handle.local_addr();
            (Some(handle), Some(addr))
        } else {
            (None, None)
        };

        // 2. Bind inbound Antelope binary P2P server if requested.
        let mut p2p_local_addr: Option<SocketAddr> = None;
        if let Some(listen_addr) = config.p2p_listen {
            let mut p2p_cfg = P2pServerConfig::for_chain(listen_addr, config.chain_id);
            p2p_cfg.node_id = local_p2p_node_id;
            let short_id = &hex::encode(local_p2p_node_id.as_bytes())[..7];
            p2p_cfg.p2p_address = format!("{listen_addr} - {short_id}");
            p2p_cfg.max_frame_bytes = config.max_frame_bytes;
            p2p_cfg.io_timeout = config.io_timeout;
            p2p_cfg.max_sync_batch_blocks = config.sync_batch_size.max(1);
            p2p_cfg.suppress_tx_gossip = config.p2p_suppress_tx_gossip;
            p2p_cfg.tx_isolated_peers = p2p_isolated_ips;
            p2p_cfg.tx_isolated_cidrs = p2p_isolated_cidrs;
            let provider_dyn: Arc<dyn BlockProvider> =
                Arc::clone(&startup.provider) as Arc<dyn BlockProvider>;
            let (handle, mut inbound_rx) =
                P2pServer::bind_with_registry(p2p_cfg, provider_dyn, Arc::clone(&peer_registry))
                    .await
                    .with_context(|| format!("failed binding P2P server on {listen_addr}"))?;
            let addr = handle.local_addr();
            {
                let mut guard = p2p_slot
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                *guard = Some(handle);
            }
            let pump_writer = writer_client.clone();
            let pump_gossip = gossip.clone();
            let pump_telemetry = Arc::clone(&telemetry);
            let mut pump_shutdown = shutdown_rx.clone();
            let pump_task = tokio::spawn(async move {
                // Dedicated bounded pipeline consumer overlapping off-thread `PreRecoveryPool`
                // of inbound blocks `N+1..N+8` with the single chain writer applying block `N`.
                let (in_blk_tx, mut in_blk_rx) =
                    tokio_mpsc::channel::<(SocketAddr, Vec<u8>, PreRecoverPending)>(
                        P2P_BLOCK_PIPELINE_DEPTH,
                    );
                let apply_writer = pump_writer.clone();
                let apply_gossip = pump_gossip.clone();
                let mut apply_shutdown = pump_shutdown.clone();
                let inbound_apply_task = tokio::spawn(async move {
                    loop {
                        let item = tokio::select! {
                            changed = apply_shutdown.changed() => {
                                if changed.is_err() || *apply_shutdown.borrow() {
                                    break;
                                }
                                continue;
                            }
                            it = in_blk_rx.recv() => match it {
                                Some(v) => v,
                                None => break,
                            }
                        };
                        let (peer_addr, relay, pre_pending) = item;
                        let (raw_signed_block, parsed_block, pre_recovered) =
                            pre_pending.finish().await;
                        if let Ok(res) = apply_writer
                            .apply_pre_recovered_block(
                                raw_signed_block,
                                parsed_block,
                                pre_recovered,
                            )
                            .await
                        {
                            if res.newly_applied {
                                apply_gossip.broadcast_raw_signed_block_except(
                                    relay,
                                    Some(peer_addr),
                                    None,
                                );
                            }
                            for vote in &res.emitted_votes {
                                apply_gossip.broadcast_vote(vote);
                            }
                        }
                    }
                });
                let mut inbound_speculative_head: Option<Arc<SavannaBlockHeaderState>> = None;
                loop {
                    let event = tokio::select! {
                        changed = pump_shutdown.changed() => {
                            if changed.is_err() || *pump_shutdown.borrow() {
                                break;
                            }
                            continue;
                        }
                        ev = inbound_rx.recv() => match ev {
                            Some(e) => e,
                            None => break,
                        }
                    };
                    match event {
                        InboundP2pEvent::SignedBlock {
                            peer_addr,
                            raw_signed_block,
                            block,
                        } => {
                            let relay = raw_signed_block.clone();
                            let crate::p2p::SignedBlock {
                                header,
                                transactions,
                                block_extensions,
                                ..
                            } = *block;
                            let parsed = transactions.map(|transactions| SignedBlock {
                                signed_header: header,
                                transactions,
                                block_extensions,
                            });
                            let pre_pending = pump_writer.spawn_pre_recover_block_with_cursor(
                                raw_signed_block,
                                parsed,
                                Some(&mut inbound_speculative_head),
                            );
                            if in_blk_tx
                                .send((peer_addr, relay, pre_pending))
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        InboundP2pEvent::PackedTransaction {
                            peer_addr,
                            raw_payload,
                        } => {
                            if let Ok(packed) = PackedTransaction::from_fc_bytes(&raw_payload)
                                && let Ok((_, true)) =
                                    pump_writer.push_transaction_async(packed, false).await
                            {
                                pump_gossip.broadcast_packed_transaction_except(
                                    raw_payload,
                                    Some(peer_addr),
                                    None,
                                );
                            }
                        }
                        InboundP2pEvent::Vote { peer_addr, vote } => {
                            // Verify BLS12-381 signature & finalizer policy strictly BEFORE relay.
                            if let Ok(outcome) = pump_writer.ingest_vote((*vote).clone()).await {
                                record_vote_telemetry(&pump_telemetry, &outcome);
                                if matches!(outcome, ForkVoteOutcome::Accepted { .. }) {
                                    pump_gossip.broadcast_vote_except(&vote, Some(peer_addr), None);
                                }
                            }
                        }
                    }
                }
                drop(in_blk_tx);
                inbound_apply_task.abort();
                let _ = inbound_apply_task.await;
            });
            background_tasks.push(pump_task);
            p2p_local_addr = Some(addr);
        }

        // 3. Bind off-thread HTTP/1.1 Spring Chain API server if requested.
        let (http_handle, http_local_addr) = if let Some(listen_addr) = config.http_listen {
            let mut http_cfg = HttpApiConfig::new(listen_addr);
            http_cfg.enable_admin_snapshot_api = allow_snapshot_api;
            http_cfg.enable_producer_api = allow_producer_api;
            if allow_snapshot_api {
                http_cfg.request_timeout = config.io_timeout.max(Duration::from_secs(10));
            }
            let api_service: Arc<dyn ChainApiService> = Arc::new(RuntimeChainApiService {
                timing: config.spec.timing,
                writer: writer_client.clone(),
                gossip: gossip.clone(),
                allow_snapshot_api,
                allow_producer_api,
                ha_mesh: ha_mesh_handle.clone(),
                rt_handle: tokio::runtime::Handle::current(),
            });
            let handle = HttpApiServer::bind(http_cfg, api_service)
                .await
                .with_context(|| format!("failed binding HTTP API server on {listen_addr}"))?;
            let addr = handle.local_addr();
            (Some(handle), Some(addr))
        } else {
            (None, None)
        };

        // 3b. Bind opt-in `ADEP` v1 Deep API binary TCP server if requested.
        let (deep_api_server, deep_api_local_addr, deep_api_stats) =
            if let Some(deep_cfg) = config.deep_api.clone() {
                let archive = deep_archive
                    .clone()
                    .expect("deep_archive initialized when deep_api is Some");
                let state_source: Arc<dyn DeepStateSource> = Arc::new(RuntimeDeepStateSource {
                    backend: shared_backend,
                    provider: Arc::clone(&startup.provider),
                    archive: Arc::clone(&archive),
                    latest_commitment: Arc::clone(&latest_commitment),
                    writer_tx: writer_client.tx.clone(),
                });
                let listen_addr = deep_cfg.server.listen_addr;
                let server = DeepApiServer::bind(deep_cfg.server, state_source, archive)
                    .await
                    .with_context(|| format!("failed binding Deep API server on {listen_addr}"))?;
                let addr = server.local_addr();
                let stats = server.stats();
                (Some(server), Some(addr), Some(stats))
            } else {
                drop(shared_backend);
                (None, None, None)
            };

        let commitment_handle = config
            .state_commitment_hook
            .then(|| Arc::clone(&latest_commitment));
        telemetry.attach_deep_telemetry(
            deep_api_stats.clone(),
            wormdb_stats.clone(),
            commitment_handle.clone(),
        );

        // 3c. Bind isolated read-only monitoring & profiling WebUI / SSE / Prometheus server if requested.
        let (monitor_handle, monitor_local_addr) = if let Some(listen_addr) = config.monitor_listen
        {
            let provider_for_bounds = Arc::clone(&startup.provider);
            let bounds_fn: BlockLogBoundsFn =
                Arc::new(move || provider_for_bounds.block_log_bounds());
            let handle = MonitorServer::bind(
                MonitorConfig::new(listen_addr),
                Arc::clone(&telemetry),
                Arc::clone(&p2p_slot),
                bounds_fn,
            )
            .await
            .with_context(|| format!("failed binding monitor server on {listen_addr}"))?;
            let addr = handle.local_addr();
            (Some(handle), Some(addr))
        } else {
            (None, None)
        };

        // 4. Spawn bidirectional outbound P2P sync + gossip tasks for each configured peer.
        let outbound_connected_peers = Arc::new(AtomicUsize::new(0));
        for peer_addr in &config.p2p_peers {
            let peer = peer_addr.clone();
            let sync_writer = writer_client.clone();
            let sync_gossip = gossip.clone();
            let sync_chain_id = config.chain_id;
            let sync_timeout = config.io_timeout;
            let sync_max_frame = config.max_frame_bytes;
            let sync_batch = config.sync_batch_size.clamp(1, DEFAULT_SYNC_BATCH_SIZE * 4);
            let sync_peers_counter = Arc::clone(&outbound_connected_peers);
            let sync_peer_registry = Arc::clone(&peer_registry);
            let sync_suppress_tx = config.p2p_suppress_tx_gossip;
            let sync_isolated_cidrs = Arc::clone(&p2p_isolated_all_cidrs);
            let sync_telemetry = Arc::clone(&telemetry);
            let sync_shutdown = shutdown_rx.clone();
            let task = tokio::spawn(async move {
                run_outbound_p2p_peer(
                    peer,
                    sync_chain_id,
                    local_p2p_node_id,
                    sync_timeout,
                    sync_max_frame,
                    sync_batch,
                    sync_writer,
                    sync_gossip,
                    sync_peers_counter,
                    sync_peer_registry,
                    sync_suppress_tx,
                    sync_isolated_cidrs,
                    sync_telemetry,
                    sync_shutdown,
                )
                .await;
            });
            background_tasks.push(task);
        }

        // 5. Spawn scheduled wall-clock Savanna block production loop when producers configured.
        if !producer_cfg.producer_names.is_empty() && producer_cfg.enable_production_loop {
            let prod_writer = writer_client.clone();
            let prod_gossip = gossip.clone();
            let prod_telemetry = Arc::clone(&telemetry);
            let prod_timing = config.spec.timing;
            let mut prod_shutdown = shutdown_rx.clone();
            // Poll at `block_interval / 40` (5 ms on 200 ms Alcor, 12 ms on 500 ms chains)
            // so produced blocks and negative handoff offsets fire with <= 5 ms precision.
            let tick_ms = (prod_timing.block_interval_ms / 40).clamp(5, 25);
            let prod_task = tokio::spawn(async move {
                let mut ticker = tokio::time::interval(Duration::from_millis(tick_ms));
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                let mut last_err_log: Option<Instant> = None;
                loop {
                    tokio::select! {
                        changed = prod_shutdown.changed() => {
                            if changed.is_err() || *prod_shutdown.borrow() {
                                break;
                            }
                        }
                        _ = ticker.tick() => {
                            match prod_writer.produce_block(None).await {
                                Ok(Some((produced, votes))) => {
                                    let bn = produced.detailed.outcome.block_num;
                                    let prod_name = produced.signed_block.signed_header.header.producer;
                                    let slot = produced.detailed.outcome.slot.as_u32();
                                    let txs = produced.detailed.outcome.transactions_applied;
                                    let has_qc = extract_qc_from_signed_block(&produced.signed_block).is_some();
                                    let bytes = produced.raw_signed_block.len();
                                    let us = produced.detailed.profile.total_us;
                                    prod_gossip.broadcast_raw_signed_block(produced.raw_signed_block);
                                    for vote in &votes {
                                        prod_gossip.broadcast_vote(vote);
                                    }
                                    eprintln!(
                                        "PROD   #{bn} ({prod_name}) slot={slot} txs={txs} qc={has_qc} {bytes}B in {us}us"
                                    );
                                }
                                Ok(None) => {}
                                Err(err) => {
                                    let should_log = last_err_log
                                        .is_none_or(|t| t.elapsed() >= Duration::from_secs(5));
                                    if should_log {
                                        let msg = format!("Block production error: {err:#}");
                                        eprintln!("PROD   {msg}");
                                        prod_telemetry.record_event("error", "producer", msg);
                                        last_err_log = Some(Instant::now());
                                    }
                                }
                            }
                        }
                    }
                }
            });
            background_tasks.push(prod_task);
        }

        let boot_desc = match &startup.boot_mode {
            BootMode::Snapshot { block_num } => format!("snapshot #{block_num}"),
            BootMode::Resumed {
                backend,
                checkpoint_block_num,
                replayed_fork_db_blocks: 0,
            } => format!("resumed {backend} @ #{checkpoint_block_num}"),
            BootMode::Resumed {
                backend,
                checkpoint_block_num,
                replayed_fork_db_blocks,
            } => format!(
                "resumed {backend} @ #{checkpoint_block_num} +{replayed_fork_db_blocks} fork_db"
            ),
        };
        telemetry.set_runtime_metadata(
            boot_desc.clone(),
            http_local_addr,
            ship_local_addr,
            p2p_local_addr,
            monitor_local_addr,
            deep_api_local_addr,
            wormdb_endpoint_label.clone(),
        );
        let mut endpoints = Vec::new();
        if let Some(addr) = http_local_addr {
            endpoints.push(format!("http={addr}"));
        }
        if let Some(addr) = ship_local_addr {
            endpoints.push(format!("ship={addr}"));
        }
        if let Some(ref dir) = config.ship_dir {
            endpoints.push(format!("ship_dir={}", dir.display()));
        }
        if let Some(addr) = p2p_local_addr {
            endpoints.push(format!("p2p={addr}"));
        }
        if let Some(addr) = monitor_local_addr {
            endpoints.push(format!("ui=http://{addr}"));
        }
        if let Some(addr) = deep_api_local_addr {
            endpoints.push(format!("deep_api={addr}"));
        }
        if let Some(ref ep) = wormdb_endpoint_label {
            endpoints.push(format!("wormdb={ep}"));
        }
        if config.state_commitment_hook {
            endpoints.push("state_commit=on".to_owned());
        }
        if !producer_cfg.producer_names.is_empty() {
            endpoints.push(format!("producers={}", producer_cfg.producer_names.len()));
        }
        if finalizer_keys_count > 0 {
            endpoints.push(format!("finalizers={finalizer_keys_count}"));
        }
        if let Some(ref ha) = ha_mesh_handle {
            endpoints.push(format!("ha_mesh={}", ha.local_addr()));
        }
        let endpoints_str = if endpoints.is_empty() {
            String::new()
        } else {
            format!(" {}", endpoints.join(" "))
        };
        println!(
            "READY  {} head=#{} lib=#{} ({boot_desc}){endpoints_str}",
            config.spec.network.name,
            startup.initial_head.block_num,
            startup.initial_head.last_irreversible_block_num,
        );

        Ok(NodeRuntimeHandle {
            writer: writer_client,
            gossip,
            p2p_slot,
            peer_registry,
            p2p_local_addr,
            http_handle,
            http_local_addr,
            ship_handle,
            ship_local_addr,
            ship_archive: startup.ship_archive,
            monitor_handle,
            monitor_local_addr,
            deep_api_server,
            deep_api_local_addr,
            deep_api_stats,
            wormdb_handle,
            wormdb_stats,
            ha_mesh: ha_mesh_handle,
            latest_commitment: commitment_handle,
            boot_mode: startup.boot_mode,
            outbound_connected_peers,
            shutdown_tx,
            drain_exit_rx,
            background_tasks,
            writer_thread: Some(writer_thread),
            writer_exit_rx,
            critical_failure,
            writer_execution_stack_bytes: startup.execution_stack_bytes,
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn run_writer_thread(
    config: NodeRuntimeConfig,
    producer_cfg: ProducerNodeConfig,
    storage_cfg: NodeStorageConfig,
    key_store: LocalKeyStore,
    opened_state: OpenedChainState,
    snapshot_path: Option<PathBuf>,
    blocks_dir: PathBuf,
    fork_db_path: PathBuf,
    snapshot_dir: PathBuf,
    gossip: GossipHub,
    telemetry: Arc<TelemetryHub>,
    fast_path_counters: Arc<FastPathCounters>,
    deep_archive: Option<Arc<DeepDeltaArchive>>,
    wormdb_sender: Option<WormDbPushSender>,
    latest_commitment: Arc<RwLock<Option<(u32, Checksum256)>>>,
    commitment_blocks_committed: Arc<AtomicU64>,
    drain_trigger_tx: watch::Sender<Option<Duration>>,
    ha_gate: HaSigningGate,
    ha_safety_store: Option<HaSafetyStore>,
    ha_threshold_signer: Option<Arc<dyn antelope_finality::FinalizerVoteSigner>>,
    ha_handoff_ready_tx: watch::Sender<Option<String>>,
    cmd_rx: std_mpsc::Receiver<WriterCommand>,
    ready_tx: oneshot::Sender<Result<WriterStartupState>>,
    critical_failure: Arc<CriticalFailureSlot>,
) {
    match opened_state {
        OpenedChainState::Mem {
            state,
            shared_backend,
        } => {
            drop(shared_backend);
            run_writer_loop(
                config,
                producer_cfg,
                storage_cfg,
                key_store,
                snapshot_path,
                blocks_dir,
                fork_db_path,
                snapshot_dir,
                gossip,
                telemetry,
                fast_path_counters,
                deep_archive,
                wormdb_sender,
                latest_commitment,
                commitment_blocks_committed,
                drain_trigger_tx,
                ha_gate,
                ha_safety_store,
                ha_threshold_signer,
                ha_handoff_ready_tx,
                *state,
                cmd_rx,
                ready_tx,
                critical_failure,
            );
        }
        OpenedChainState::Redb {
            state,
            shared_backend,
        } => {
            drop(shared_backend);
            run_writer_loop(
                config,
                producer_cfg,
                storage_cfg,
                key_store,
                snapshot_path,
                blocks_dir,
                fork_db_path,
                snapshot_dir,
                gossip,
                telemetry,
                fast_path_counters,
                deep_archive,
                wormdb_sender,
                latest_commitment,
                commitment_blocks_committed,
                drain_trigger_tx,
                ha_gate,
                ha_safety_store,
                ha_threshold_signer,
                ha_handoff_ready_tx,
                *state,
                cmd_rx,
                ready_tx,
                critical_failure,
            );
        }
        OpenedChainState::Mdbx {
            state,
            shared_backend,
        } => {
            drop(shared_backend);
            run_writer_loop(
                config,
                producer_cfg,
                storage_cfg,
                key_store,
                snapshot_path,
                blocks_dir,
                fork_db_path,
                snapshot_dir,
                gossip,
                telemetry,
                fast_path_counters,
                deep_archive,
                wormdb_sender,
                latest_commitment,
                commitment_blocks_committed,
                drain_trigger_tx,
                ha_gate,
                ha_safety_store,
                ha_threshold_signer,
                ha_handoff_ready_tx,
                *state,
                cmd_rx,
                ready_tx,
                critical_failure,
            );
        }
    }
}

/// Ordered background job sent from `antelope-chain-writer` to `antelope-ship-writer`
/// so SHiP binary trace/delta/finality serialization, compression, and `ShipDiskStore`
/// writes never burn consensus writer CPU.
struct ShipWriterJob {
    seq: u64,
    block_num: u32,
    block_id: Checksum256,
    prev_block_id: Checksum256,
    raw_block: Option<Arc<[u8]>>,
    onblock_trace: Option<TransactionTrace>,
    transaction_traces: Vec<TransactionTrace>,
    ship_deltas: Option<ShipBlockDeltas>,
    finality_data: Option<BlockFinalityData>,
    head: BlockPosition,
    last_irreversible: BlockPosition,
}

/// Dedicated bounded (`SHIP_WRITER_CHANNEL_CAPACITY = 128`), strictly-ordered background
/// SHiP writer thread (`antelope-ship-writer`).
struct ShipWriterHandle {
    tx: Option<std_mpsc::SyncSender<ShipWriterJob>>,
    barrier: Arc<ShipWriteBarrier>,
    thread: Option<ThreadJoinHandle<()>>,
    critical_failure: Arc<CriticalFailureSlot>,
}

impl ShipWriterHandle {
    fn spawn(
        archive: ShipArchive,
        barrier: Arc<ShipWriteBarrier>,
        enable_traces: bool,
        enable_deltas: bool,
        enable_finality_data: bool,
        critical_failure: Arc<CriticalFailureSlot>,
    ) -> Result<Self> {
        let (tx, rx) = std_mpsc::sync_channel::<ShipWriterJob>(SHIP_WRITER_CHANNEL_CAPACITY);
        let thread_barrier = Arc::clone(&barrier);
        let thread_failure = Arc::clone(&critical_failure);
        let thread = std::thread::Builder::new()
            .name("antelope-ship-writer".to_owned())
            .spawn(move || {
                struct CloseBarrierOnExit(Arc<ShipWriteBarrier>);
                impl Drop for CloseBarrierOnExit {
                    fn drop(&mut self) {
                        self.0.mark_closed();
                    }
                }
                thread_barrier.register_writer_thread();
                let _close_guard = CloseBarrierOnExit(Arc::clone(&thread_barrier));
                run_supervised_critical("antelope-ship-writer", &thread_failure, move || {
                    while let Ok(job) = rx.recv() {
                        let traces_bytes = if enable_traces {
                            pack_ship_traces(
                                job.onblock_trace.as_ref(),
                                &job.transaction_traces,
                                false,
                            )
                            .ok()
                        } else {
                            None
                        };
                        let deltas_bytes = if enable_deltas {
                            job.ship_deltas.and_then(|d| d.to_ship_bytes().ok())
                        } else {
                            None
                        };
                        let finality_bytes = if enable_finality_data {
                            job.finality_data
                                .and_then(|fd| fd.to_ship_finality_data_bytes().ok())
                        } else {
                            None
                        };
                        let record = ShipBlockRecord {
                            block_num: job.block_num,
                            block_id: job.block_id,
                            prev_block_id: Some(job.prev_block_id),
                            raw_block: job.raw_block.map(|b| b.to_vec()),
                            traces: traces_bytes,
                            deltas: deltas_bytes,
                            finality_data: finality_bytes,
                        };
                        archive.record_block_from_writer(record, job.head, job.last_irreversible);
                        thread_barrier.mark_completed(job.seq);
                    }
                });
            })
            .context("failed spawning dedicated antelope-ship-writer OS thread")?;
        Ok(Self {
            tx: Some(tx),
            barrier,
            thread: Some(thread),
            critical_failure,
        })
    }

    fn enqueue(&self, mut job: ShipWriterJob) {
        let Some(tx) = self.tx.as_ref() else {
            return;
        };
        let seq = self.barrier.begin_enqueue();
        job.seq = seq;
        if tx.send(job).is_err() {
            self.barrier.mark_closed();
        }
    }

    fn shutdown_and_join(mut self) {
        self.join_inner();
    }

    fn join_inner(&mut self) {
        self.tx.take();
        if let Some(handle) = self.thread.take()
            && let Err(payload) = handle.join()
        {
            self.critical_failure.record(
                "antelope-ship-writer",
                panic_payload_message(payload.as_ref()),
            );
        }
    }
}

impl Drop for ShipWriterHandle {
    fn drop(&mut self) {
        self.join_inner();
    }
}

/// Computes the bounded hot RAM tip cache capacity when `[ship].dir` is enabled on disk:
/// `DEFAULT_SHIP_DISK_HOT_RAM_CAPACITY` (`64`) for unlimited retention (`0`), or
/// `ship_retain_blocks.min(DEFAULT_SHIP_DISK_HOT_RAM_CAPACITY)` when finite.
const fn ship_disk_hot_ram_capacity(ship_retain_blocks: usize) -> usize {
    if ship_retain_blocks == 0 {
        DEFAULT_SHIP_DISK_HOT_RAM_CAPACITY
    } else if ship_retain_blocks < DEFAULT_SHIP_DISK_HOT_RAM_CAPACITY {
        ship_retain_blocks
    } else {
        DEFAULT_SHIP_DISK_HOT_RAM_CAPACITY
    }
}

struct ShipSideEffectPayload {
    onblock_trace: Option<TransactionTrace>,
    transaction_traces: Vec<TransactionTrace>,
    ship_deltas: Option<ShipBlockDeltas>,
    finality_data: Option<BlockFinalityData>,
}

struct SideEffectDetailed {
    outcome: BlockApplyOutcome,
    qc_verified: bool,
    finality_leaf: FinalityLeafNode,
    validation_mroot: Checksum256,
    pre_validation_tree: IncrementalMerkleTree,
    action_receipt_digests: Vec<Checksum256>,
    profile: BlockExecutionProfile,
    included_ids: Vec<Checksum256>,
    action_samples: Vec<ActionSample>,
    ship_payload: Option<ShipSideEffectPayload>,
}

impl SideEffectDetailed {
    fn collect_action_samples(
        onblock_trace: Option<&TransactionTrace>,
        transaction_traces: &[TransactionTrace],
        actions_executed: u32,
        monitor_enabled: bool,
    ) -> Vec<ActionSample> {
        let mut action_samples = Vec::new();
        if monitor_enabled {
            action_samples.reserve(actions_executed as usize);
            if let Some(onb) = onblock_trace {
                for at in &onb.action_traces {
                    action_samples.push(ActionSample {
                        contract: at.receiver.to_string(),
                        action: at.act.name.to_string(),
                        elapsed_us: at.elapsed_us,
                        executed_wasm: at.executed_wasm,
                    });
                }
            }
            for tr in transaction_traces {
                for at in &tr.action_traces {
                    action_samples.push(ActionSample {
                        contract: at.receiver.to_string(),
                        action: at.act.name.to_string(),
                        elapsed_us: at.elapsed_us,
                        executed_wasm: at.executed_wasm,
                    });
                }
            }
        }
        action_samples
    }

    fn from_owned(
        detailed: DetailedBlockOutcome,
        need_ship: bool,
        need_traces: bool,
        need_deltas: bool,
        need_finality: bool,
        monitor_enabled: bool,
    ) -> Self {
        let included_ids: Vec<Checksum256> =
            detailed.transaction_traces.iter().map(|t| t.id).collect();
        let action_samples = Self::collect_action_samples(
            detailed.onblock_trace.as_ref(),
            &detailed.transaction_traces,
            detailed.outcome.actions_executed,
            monitor_enabled,
        );
        let ship_payload = need_ship.then(|| ShipSideEffectPayload {
            onblock_trace: if need_traces {
                detailed.onblock_trace
            } else {
                None
            },
            transaction_traces: if need_traces {
                detailed.transaction_traces
            } else {
                Vec::new()
            },
            ship_deltas: need_deltas.then_some(detailed.ship_deltas),
            finality_data: need_finality.then_some(detailed.finality_data),
        });
        Self {
            outcome: detailed.outcome,
            qc_verified: detailed.qc_verified,
            finality_leaf: detailed.finality_leaf,
            validation_mroot: detailed.validation_mroot,
            pre_validation_tree: detailed.pre_validation_tree,
            action_receipt_digests: detailed.action_receipt_digests,
            profile: detailed.profile,
            included_ids,
            action_samples,
            ship_payload,
        }
    }

    fn from_borrowed(
        detailed: &DetailedBlockOutcome,
        need_ship: bool,
        need_traces: bool,
        need_deltas: bool,
        need_finality: bool,
        monitor_enabled: bool,
    ) -> Self {
        let included_ids: Vec<Checksum256> =
            detailed.transaction_traces.iter().map(|t| t.id).collect();
        let action_samples = Self::collect_action_samples(
            detailed.onblock_trace.as_ref(),
            &detailed.transaction_traces,
            detailed.outcome.actions_executed,
            monitor_enabled,
        );
        let ship_payload = need_ship.then(|| ShipSideEffectPayload {
            onblock_trace: if need_traces {
                detailed.onblock_trace.clone()
            } else {
                None
            },
            transaction_traces: if need_traces {
                detailed.transaction_traces.clone()
            } else {
                Vec::new()
            },
            ship_deltas: need_deltas.then(|| detailed.ship_deltas.clone()),
            finality_data: need_finality.then(|| detailed.finality_data.clone()),
        });
        Self {
            outcome: detailed.outcome.clone(),
            qc_verified: detailed.qc_verified,
            finality_leaf: detailed.finality_leaf,
            validation_mroot: detailed.validation_mroot,
            pre_validation_tree: detailed.pre_validation_tree.clone(),
            action_receipt_digests: detailed.action_receipt_digests.clone(),
            profile: detailed.profile,
            included_ids,
            action_samples,
            ship_payload,
        }
    }
}

struct WriterContext<B: FinalizedBackend> {
    ctrl: SavannaChainController<B>,
    spec: ChainSpec,
    fork_db: ForkDbStore,
    fork_tree: SavannaForkTree,
    mempool: PendingTrxPool,
    finalizer_pool: Option<FinalizerVoterPool<HaSafetyStore>>,
    key_store: LocalKeyStore,
    producer_names: HashSet<Name>,
    runtime_options: ProducerRuntimeOptions,
    paused: bool,
    finalizer_paused: bool,
    drain_state: ProducerDrainState,
    drain_min_quiet_seconds: u32,
    drain_trigger_tx: watch::Sender<Option<Duration>>,
    ha_gate: HaSigningGate,
    ha_handoff_armed: Option<(String, u32)>,
    ha_handoff_ready_tx: watch::Sender<Option<String>>,
    scheduled_features: Vec<Checksum256>,
    timing: TimingSpec,
    provider: Arc<RuntimeBlockProvider>,
    gossip: GossipHub,
    telemetry: Arc<TelemetryHub>,
    monitor_enabled: bool,
    fast_path_counters: Arc<FastPathCounters>,
    ship_archive: Option<ShipArchive>,
    ship_writer: Option<ShipWriterHandle>,
    ship_trace_history: bool,
    ship_chain_state_history: bool,
    ship_finality_data_history: bool,
    ship_store_raw_block: bool,
    snapshot_dir: PathBuf,
    snapshot_interval_blocks: Option<u64>,
    applied_since_boot: u64,
    finalized_since_durable_sync: u32,
    fork_db_persist_after_snapshot_flush: bool,
    last_telemetry_schedule_version: Option<u32>,
    vote_only_when_live: bool,
    enable_stale_production: bool,
    synced_to_live: bool,
    last_stale_prod_warn: Option<Instant>,
    replaying_startup_fork_db: bool,
    local_votes_emitted_total: u64,
    latest_header_state: Arc<RwLock<Arc<SavannaBlockHeaderState>>>,
    /// Spring `max-reversible-blocks` production cap (`0` = disabled).
    max_reversible_blocks: u32,
    /// Whether production is currently paused by `max_reversible_blocks` (edge-logged).
    production_paused_max_reversible: bool,
    /// Reversible depth at which the last "finality stalled" warning was logged (`0` = not
    /// currently alerting).
    reversible_depth_warned_at: u32,
    /// First fatal block log failure, or failed finalized-state commit after a block log sync
    /// (PRR-054); once set the writer applies no further blocks and its command loop stops the
    /// node.
    fatal_error: Option<String>,
    /// Reports an active `wasm_config` that outgrows this thread's stack (PRR-075).
    exec_stack_monitor: crate::exec_stack::ExecutionStackMonitor,
}

/// Coalesced durable filesystem checkpoint cadence (`fsync` barrier on MDBX, `BlockLog`, and
/// `fork_db.dat`) for live full nodes. Every transaction remains atomic Copy-on-Write in libmdbx
/// and every `BlockLog` entry carries IEEE CRC-32; clean shutdown always forces an immediate full
/// sync, and `FileSafetyStore` (`safety.dat`) voting durability (`SB-04`) is NEVER batched.
const RUNTIME_DURABLE_SYNC_INTERVAL_BLOCKS: u32 = 25;

fn read_blocks_hybrid_cutoff(blocks_dir: &Path) -> Result<Option<u32>> {
    let path = blocks_dir.join(BLOCKS_HYBRID_CUTOFF_FILENAME);
    if !path.is_file() {
        return Ok(None);
    }
    let raw =
        fs::read_to_string(&path).with_context(|| format!("failed reading {}", path.display()))?;
    let manifest: BlocksHybridCutoffManifest =
        toml::from_str(&raw).with_context(|| format!("failed parsing {}", path.display()))?;
    Ok(Some(manifest.cutoff_block))
}

fn verify_initial_hybrid_blocks_cutoff_le_lib(
    blocks_dir: &Path,
    cfg: &BlockLogConfig,
    committed_lib: u32,
) -> Result<()> {
    if cfg.format != BlockLogFormat::Hybrid
        || blocks_dir.join(BLOCKS_HYBRID_CUTOFF_FILENAME).is_file()
    {
        return Ok(());
    }
    if let Some(req_cutoff) = cfg.hybrid_cutoff_block {
        anyhow::ensure!(
            req_cutoff <= committed_lib,
            "Hybrid BlockLog cutoff block #{req_cutoff} is ahead of committed LIB #{committed_lib}; cutoff must be <= committed LIB so forks cannot cross into read-only Spring history"
        );
        return Ok(());
    }
    if let Some(ref spring_dir) = cfg.spring_dir
        && !spring_dir.as_os_str().is_empty()
        && spring_dir.exists()
    {
        let mut scfg = SpringBlockLogConfig::new(spring_dir);
        if let Some(ref ret) = cfg.spring_retained_dir
            && !ret.as_os_str().is_empty()
        {
            scfg.retained_dir = ret.clone();
        }
        scfg.chain_id = cfg.chain_id;
        if let Ok(spring_ro) = SpringBlockLog::open_ro(scfg)
            && let Some(spring_last) = spring_ro.last_block_num()
        {
            anyhow::ensure!(
                spring_last <= committed_lib,
                "Hybrid BlockLog Spring source {} ends at block #{spring_last} which is ahead of committed LIB #{committed_lib}; set [blocks].hybrid_cutoff_block <= {committed_lib} or advance LIB first",
                spring_dir.display()
            );
        }
    }
    Ok(())
}

fn resolve_telemetry_extra_dirs(
    spring_dir: Option<&Path>,
    spring_retained_dir: Option<&Path>,
) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let active_spring = spring_dir.filter(|p| !p.as_os_str().is_empty());
    if let Some(sp) = active_spring {
        dirs.push(sp.to_path_buf());
    }
    if let Some(ret) = spring_retained_dir.filter(|p| !p.as_os_str().is_empty()) {
        if ret.is_absolute() {
            dirs.push(ret.to_path_buf());
        } else if let Some(sp) = active_spring {
            dirs.push(sp.join(ret));
        }
        // When `spring_retained_dir` is relative and `spring_dir` is unset (e.g. resuming an
        // existing Hybrid store via `hybrid_cutoff.toml`), never pass an unresolved CWD-relative
        // path; `monitor.rs` resolves `spring_retained_dir` against `hybrid_cutoff.toml`'s
        // `spring_dir`.
    }
    dirs
}

fn has_rotated_spring_ship_segments_in_dir(dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    entries.flatten().any(|e| {
        e.path().is_file()
            && e.file_name().to_str().is_some_and(|name| {
                [
                    "trace_history",
                    "chain_state_history",
                    "finality_data_history",
                ]
                .into_iter()
                .any(|prefix| {
                    crate::segment_catalog::parse_segment_filename(name, prefix, "log").is_some()
                })
            })
    })
}

fn verify_initial_hybrid_ship_cutoff_le_lib(
    ship_dir: &Path,
    opts: &ShipDiskStoreOptions,
    committed_lib: u32,
) -> Result<()> {
    if opts.format != ShipStorageFormat::Hybrid
        || ship_dir.join(SHIP_HYBRID_CUTOFF_FILENAME).is_file()
    {
        return Ok(());
    }
    if let Some(req_cutoff) = opts.hybrid_cutoff_block {
        anyhow::ensure!(
            req_cutoff <= committed_lib,
            "Hybrid SHiP cutoff block #{req_cutoff} is ahead of committed LIB #{committed_lib}; cutoff must be <= committed LIB so forks cannot cross into read-only Spring history"
        );
        return Ok(());
    }
    if let Some(ref spring_dir) = opts.spring_dir
        && !spring_dir.as_os_str().is_empty()
        && spring_dir.is_dir()
    {
        let explicit_retained = opts
            .spring_retained_dir
            .clone()
            .filter(|p| !p.as_os_str().is_empty());
        let primary_retained = match explicit_retained.clone() {
            Some(ret) => ret,
            // Match `HybridShipStore::open` (`resolve_spring_retained_dir_opt`): when rotated
            // `<stream>-*-*.log` segments sit directly in `spring_dir` root (and not in
            // `spring_dir/retained/`), probe `spring_dir` root (`PathBuf::new()`).
            None if has_rotated_spring_ship_segments_in_dir(spring_dir)
                && !has_rotated_spring_ship_segments_in_dir(
                    &spring_dir.join(DEFAULT_SPRING_RETAINED_DIR),
                ) =>
            {
                PathBuf::new()
            }
            None => PathBuf::from(DEFAULT_SPRING_RETAINED_DIR),
        };
        let probe_last = |retained_dir: PathBuf| -> Option<u32> {
            let scfg = SpringShipStoreConfig {
                catalog: SpringShipCatalogConfig {
                    retained_dir,
                    retain_blocks: None,
                    ..SpringShipCatalogConfig::default()
                },
                store_traces: true,
                store_deltas: true,
                store_finality_data: true,
            };
            SpringShipStore::open_ro(spring_dir, scfg)
                .ok()
                .and_then(|spring_ro| spring_ro.last_block_num())
        };
        let mut spring_last = probe_last(primary_retained.clone());
        if spring_last.is_none()
            && explicit_retained.is_none()
            && !primary_retained.as_os_str().is_empty()
        {
            spring_last = probe_last(PathBuf::new());
        }
        if let Some(spring_last) = spring_last {
            anyhow::ensure!(
                spring_last <= committed_lib,
                "Hybrid SHiP Spring source {} ends at block #{spring_last} which is ahead of committed LIB #{committed_lib}; set [ship].hybrid_cutoff_block <= {committed_lib} or advance LIB first",
                spring_dir.display()
            );
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_writer_loop<B: FinalizedBackend + Send>(
    config: NodeRuntimeConfig,
    producer_cfg: ProducerNodeConfig,
    storage_cfg: NodeStorageConfig,
    key_store: LocalKeyStore,
    snapshot_path: Option<PathBuf>,
    blocks_dir: PathBuf,
    fork_db_path: PathBuf,
    snapshot_dir: PathBuf,
    gossip: GossipHub,
    telemetry: Arc<TelemetryHub>,
    fast_path_counters: Arc<FastPathCounters>,
    deep_archive: Option<Arc<DeepDeltaArchive>>,
    wormdb_sender: Option<WormDbPushSender>,
    latest_commitment: Arc<RwLock<Option<(u32, Checksum256)>>>,
    commitment_blocks_committed: Arc<AtomicU64>,
    drain_trigger_tx: watch::Sender<Option<Duration>>,
    ha_gate: HaSigningGate,
    ha_safety_store: Option<HaSafetyStore>,
    ha_threshold_signer: Option<Arc<dyn antelope_finality::FinalizerVoteSigner>>,
    ha_handoff_ready_tx: watch::Sender<Option<String>>,
    mut state: ChainState<B>,
    cmd_rx: std_mpsc::Receiver<WriterCommand>,
    ready_tx: oneshot::Sender<Result<WriterStartupState>>,
    critical_failure: Arc<CriticalFailureSlot>,
) {
    let init_res = (|| -> Result<(WriterContext<B>, WriterStartupState)> {
        let resumed_checkpoint = if let Some(snap_path) = &snapshot_path {
            // PRR-058: the backend persists the finalized checkpoint early in the import, so a
            // durable marker records that the import is in progress until it fully succeeded.
            let import_marker = persistent_state_path(&config)
                .map(|state_path| {
                    SnapshotImportMarker::begin(&state_path).with_context(|| {
                        format!(
                            "failed creating snapshot import marker for state at {}",
                            state_path.display()
                        )
                    })
                })
                .transpose()?;
            let load_res = state.load_from_v8_snapshot(SnapshotInput::Path(snap_path));
            if let Err(err) = &load_res
                && let Some(marker) = &import_marker
            {
                tracing::error!(
                    snapshot = %snap_path.display(),
                    marker = %marker.path().display(),
                    error = %err,
                    "snapshot import failed; the partial state is marked incomplete and will not be resumed"
                );
            }
            let _summary = load_res.with_context(|| {
                let marker_note = import_marker.as_ref().map_or_else(String::new, |m| {
                    format!(
                        " (the partial import is marked by {}; restart with --reset-from-snapshot to import again)",
                        m.path().display()
                    )
                });
                format!(
                    "failed loading Spring v8 snapshot from {}{marker_note}",
                    snap_path.display()
                )
            })?;
            if config.reset_from_snapshot && fork_db_path.exists() {
                let _ = fs::remove_file(&fork_db_path);
            }
            // PRR-058: a successful import clears the in-DB loading sentinel together with its
            // final checkpoint; never retire the marker file while the sentinel is still set.
            anyhow::ensure!(
                !state
                    .has_incomplete_snapshot_load()
                    .context("failed checking the snapshot load sentinel after import")?,
                "snapshot import from {} returned but the state still carries the in-progress snapshot load sentinel; refusing to use it",
                snap_path.display()
            );
            if let Some(marker) = import_marker {
                state
                    .sync_backend()
                    .context("failed syncing state after snapshot import")?;
                let marker_path = marker.path().to_path_buf();
                marker.complete().with_context(|| {
                    format!(
                        "failed removing snapshot import marker {}",
                        marker_path.display()
                    )
                })?;
            }
            None
        } else {
            let ckpt = state.get_finalized_checkpoint()?.ok_or_else(|| {
                anyhow!("persisted state missing finalized checkpoint metadata during resume")
            })?;
            state.set_committed_lib_block_num(ckpt.block_num);
            Some(ckpt)
        };

        if let Some(gp) = state.get_global_property()? {
            let state_cid = Checksum256::from_bytes(gp.chain_id);
            if state_cid != Checksum256::ZERO && state_cid != config.chain_id {
                bail!(
                    "state chain_id mismatch: expected {}, state has {}",
                    config.chain_id,
                    state_cid
                );
            }
        }

        let cranelift_cache_dir = matches!(
            config.engine,
            ExecutionTier::Tiered | ExecutionTier::Cranelift
        )
        .then(|| config.data_dir.join("cranelift-cache"));
        if let Some(ref cache_dir) = cranelift_cache_dir {
            fs::create_dir_all(cache_dir).with_context(|| {
                format!(
                    "failed creating Cranelift cache directory {}",
                    cache_dir.display()
                )
            })?;
        }
        let mut ctrl = SavannaChainController::from_chain_state_with_tier_and_cache_dir(
            config.spec.clone(),
            state,
            config.engine,
            cranelift_cache_dir,
        )
        .context("failed initializing SavannaChainController from state")?;
        ctrl.set_contracts_console(config.contracts_console);

        // Zero-overhead conditional Track P4 hooks: ONLY installed when explicitly enabled.
        if config.state_commitment_hook {
            ctrl.set_commitment_hook(Some(Box::new(PublishedCommitmentHook {
                inner: RollingSha256CommitmentHook::new(),
                latest: Arc::clone(&latest_commitment),
                blocks_committed: commitment_blocks_committed,
            })));
        }
        if deep_archive.is_some() || wormdb_sender.is_some() {
            ctrl.set_deep_event_sink(Some(Box::new(NodeDeepEventSink {
                deep_archive,
                wormdb_sender,
                latest_commitment,
            })));
        }

        let initial_committed_lib = ctrl.state().committed_lib_block_num();
        let blocks_effective_format = if storage_cfg.legacy_v1_empty_default
            && storage_cfg.blocks_format == BlockLogFormat::Auto
        {
            match detect_block_log_format(&blocks_dir, None).with_context(|| {
                format!(
                    "failed detecting BlockLog format at {}",
                    blocks_dir.display()
                )
            })? {
                Some(_) => BlockLogFormat::Auto,
                None => BlockLogFormat::NativeV1,
            }
        } else {
            storage_cfg.blocks_format
        };
        let block_log_cfg = BlockLogConfig {
            format: blocks_effective_format,
            stride: storage_cfg.blocks_stride,
            max_retained_files: storage_cfg.blocks_max_retained_files.map(|n| n as usize),
            archive_dir: storage_cfg.blocks_archive_dir.clone(),
            chain_id: Some(config.chain_id),
            spring_dir: storage_cfg.blocks_spring_dir.clone(),
            spring_retained_dir: storage_cfg.blocks_spring_retained_dir.clone(),
            hybrid_cutoff_block: storage_cfg.blocks_hybrid_cutoff_block,
            ..BlockLogConfig::default()
        };
        verify_initial_hybrid_blocks_cutoff_le_lib(
            &blocks_dir,
            &block_log_cfg,
            initial_committed_lib,
        )?;
        let mut block_log = BlockLog::open_with_config(&blocks_dir, block_log_cfg)
            .with_context(|| format!("failed opening BlockLog at {}", blocks_dir.display()))?;
        let blocks_hybrid_cutoff = if block_log.format() == BlockLogFormat::Hybrid {
            read_blocks_hybrid_cutoff(&blocks_dir)?
        } else {
            None
        };
        if resumed_checkpoint.is_none()
            && let Some(cutoff) = blocks_hybrid_cutoff
        {
            anyhow::ensure!(
                cutoff <= initial_committed_lib,
                "Hybrid BlockLog cutoff block #{cutoff} is ahead of committed LIB #{initial_committed_lib}; cutoff must be <= committed LIB so forks cannot cross into read-only Spring history"
            );
        }
        let (fork_db, fork_db_corrupt) = ForkDbStore::open_or_recover(&fork_db_path)
            .with_context(|| format!("failed opening ForkDbStore at {}", fork_db_path.display()))?;
        if let Some(reason) = fork_db_corrupt {
            tracing::warn!(
                path = %fork_db_path.display(),
                reason = %reason,
                "corrupt fork_db.dat quarantined; resuming cleanly from finalized state + BlockLog + P2P"
            );
            eprintln!(
                "WARN   fork_db.dat corrupt ({reason}); quarantined and resuming cleanly from finalized state + BlockLog + P2P"
            );
        }
        // PRR-054: the block log must continue exactly where the committed state is, before
        // `fork_db` is pruned: repair a lost block log tail from `fork_db.dat`, or fail fast.
        let block_log_base = match resumed_checkpoint {
            Some(ckpt) => BlockLogBase {
                origin: StateOrigin::Resumed,
                block_num: ckpt.block_num,
                block_id: Checksum256::from_bytes(ckpt.block_id),
            },
            None => {
                let head = ctrl.head();
                BlockLogBase {
                    origin: StateOrigin::Snapshot,
                    block_num: head.block_num,
                    block_id: head.block_id,
                }
            }
        };
        reconcile_block_log_with_state(&mut block_log, &fork_db, block_log_base)?;
        let fork_tree = SavannaForkTree::new_from_root(
            ctrl.header_state().clone(),
            ctrl.valid_state().clone(),
        )?;

        let custom_signers: Vec<Arc<dyn antelope_finality::FinalizerVoteSigner>> =
            ha_threshold_signer.into_iter().collect();
        let finalizer_pool = if key_store.finalizer_key_count() > 0 || !custom_signers.is_empty() {
            let mut bls_keys = Vec::with_capacity(key_store.finalizer_key_count());
            for (_, sk_bytes) in key_store.finalizer_bls_keys() {
                bls_keys.push(
                    BlsSecretKey::from_bytes(*sk_bytes)
                        .map_err(|e| anyhow!("invalid BLS finalizer secret key: {e}"))?,
                );
            }
            let ha_store = match ha_safety_store {
                Some(store) => store,
                None => {
                    let safety_path = producer_cfg
                        .safety_file
                        .clone()
                        .unwrap_or_else(|| config.data_dir.join("safety.dat"));
                    let file_store = if producer_cfg.allow_non_durable_safety_store {
                        FileSafetyStore::open_without_dir_sync_for_dev(&safety_path)
                    } else {
                        FileSafetyStore::open(&safety_path)
                    }
                    .with_context(|| {
                        format!(
                            "failed opening Savanna finalizer safety store at {}",
                            safety_path.display()
                        )
                    })?;
                    HaSafetyStore::standalone(file_store)
                }
            };
            Some(
                FinalizerVoterPool::new_with_signers(
                    ha_store,
                    ctrl.header_state(),
                    bls_keys,
                    custom_signers,
                )
                .context("failed initializing SavannaFinalityEngine pool")?,
            )
        } else {
            None
        };

        let base_head = ctrl.head();
        let base_lib_num = base_head.last_irreversible_block_num;
        let base_lib_id = ctrl
            .header_state()
            .core()
            .get_block_reference(base_lib_num)
            .map_or(base_head.block_id, |r| r.block_id);

        let head_info = ChainHeadInfo {
            lib_block_num: base_lib_num,
            lib_block_id: base_lib_id,
            head_block_num: base_head.block_num,
            head_block_id: base_head.block_id,
        };
        let provider = Arc::new(RuntimeBlockProvider::new(
            config.chain_id,
            block_log,
            head_info,
            ctrl.header_state().to_bootstrap(),
        ));
        provider.set_block_log_base(block_log_base.block_num);

        let mut ship_hybrid_cutoff: Option<u32> = None;
        let mut ship_store_raw_block = true;
        let (ship_archive, ship_writer) = if config.ship_listen.is_some()
            || config.ship_dir.is_some()
        {
            let archive = if let Some(ref ship_dir) = config.ship_dir {
                let retain_blocks = if config.ship_retain_blocks == 0 {
                    None
                } else {
                    Some(u32::try_from(config.ship_retain_blocks).unwrap_or(u32::MAX))
                };
                let ship_effective_format = if storage_cfg.legacy_v1_empty_default
                    && storage_cfg.ship_format == ShipStorageFormat::Auto
                {
                    match detect_ship_storage_format(ship_dir).with_context(|| {
                        format!("failed detecting SHiP format at {}", ship_dir.display())
                    })? {
                        Some(_) => ShipStorageFormat::Auto,
                        None => ShipStorageFormat::NativeV1,
                    }
                } else {
                    storage_cfg.ship_format
                };
                let ship_opts = ShipDiskStoreOptions {
                    format: ship_effective_format,
                    retain_blocks,
                    sync_on_append: false,
                    stride: storage_cfg.ship_stride,
                    max_retained_files: storage_cfg.ship_max_retained_files,
                    archive_dir: storage_cfg.ship_archive_dir.clone(),
                    zlib_level: storage_cfg.ship_zlib_level,
                    spring_dir: storage_cfg.ship_spring_dir.clone(),
                    spring_retained_dir: storage_cfg.ship_spring_retained_dir.clone(),
                    hybrid_cutoff_block: storage_cfg.ship_hybrid_cutoff_block,
                    chain_id: Some(config.chain_id),
                    streams: ShipStreamMask {
                        raw_block: true,
                        traces: storage_cfg.ship_trace_history,
                        deltas: storage_cfg.ship_chain_state_history,
                        finality_data: config.finality_data_history,
                    },
                    ..ShipDiskStoreOptions::default()
                };
                verify_initial_hybrid_ship_cutoff_le_lib(
                    ship_dir,
                    &ship_opts,
                    initial_committed_lib,
                )?;
                let disk_store = ShipDiskStore::open_with_options(ship_dir, ship_opts)
                    .with_context(|| {
                        format!("failed opening SHiP disk store at {}", ship_dir.display())
                    })?;
                ship_hybrid_cutoff = disk_store.hybrid_cutoff().map(|m| m.cutoff_block);
                if resumed_checkpoint.is_none()
                    && let Some(cutoff) = ship_hybrid_cutoff
                {
                    anyhow::ensure!(
                        cutoff <= initial_committed_lib,
                        "Hybrid SHiP cutoff block #{cutoff} is ahead of committed LIB #{initial_committed_lib}; cutoff must be <= committed LIB so forks cannot cross into read-only Spring history"
                    );
                }
                // Spring `state-history/` never stores `signed_block` on disk; skip duplicating
                // raw block bytes in SHiP hot RAM and serve `fetch_block = true` via the attached
                // `RuntimeBlockProvider` fallback (`BlockLog` / `ReversibleBlockCache`).
                ship_store_raw_block = disk_store.format() != ShipStorageFormat::Spring;
                let hot_ram_cap = ship_disk_hot_ram_capacity(config.ship_retain_blocks);
                let archive = ShipArchive::with_disk_store(
                    config.chain_id,
                    hot_ram_cap,
                    storage_cfg.ship_trace_history,
                    storage_cfg.ship_chain_state_history,
                    config.finality_data_history,
                    disk_store,
                );
                if config.reset_from_snapshot {
                    archive
                        .truncate_from(1)
                        .context("failed resetting SHiP disk store on --reset-from-snapshot")?;
                }
                if let Some(st) = archive.disk_stats()
                    && st.total_block_count > 0
                    && st.last_block_num < base_head.block_num
                {
                    bail!(
                        "SHiP disk archive at {} ends at block #{} which is behind committed chain state #{} (non-contiguous gap would block appending #{}); point --ship-dir at a fresh directory or pass --reset-from-snapshot",
                        ship_dir.display(),
                        st.last_block_num,
                        base_head.block_num,
                        base_head.block_num.saturating_add(1),
                    );
                }
                if archive.status_v1().base.head.block_num < base_head.block_num {
                    archive.set_initial_head(
                        BlockPosition {
                            block_num: base_head.block_num,
                            block_id: base_head.block_id,
                        },
                        BlockPosition {
                            block_num: base_lib_num,
                            block_id: base_lib_id,
                        },
                    );
                }
                archive
            } else {
                let cap = if config.ship_retain_blocks == 0 {
                    DEFAULT_SHIP_ARCHIVE_CAPACITY
                } else {
                    config.ship_retain_blocks
                };
                let archive = ShipArchive::new(
                    config.chain_id,
                    cap,
                    storage_cfg.ship_trace_history,
                    storage_cfg.ship_chain_state_history,
                    config.finality_data_history,
                );
                archive.set_initial_head(
                    BlockPosition {
                        block_num: base_head.block_num,
                        block_id: base_head.block_id,
                    },
                    BlockPosition {
                        block_num: base_lib_num,
                        block_id: base_lib_id,
                    },
                );
                archive
            };
            let provider_for_ship = Arc::clone(&provider);
            let block_lookup: ShipBlockLookup =
                Arc::new(move |bn: u32| provider_for_ship.get_raw_block_by_num(bn));
            let barrier = ShipWriteBarrier::new();
            let archive = archive
                .with_block_lookup(block_lookup)
                .with_write_barrier(Arc::clone(&barrier));
            let writer = ShipWriterHandle::spawn(
                archive.clone(),
                barrier,
                storage_cfg.ship_trace_history,
                storage_cfg.ship_chain_state_history,
                config.finality_data_history,
                Arc::clone(&critical_failure),
            )?;
            (Some(archive), Some(writer))
        } else {
            (None, None)
        };

        let producer_names: HashSet<Name> = producer_cfg.producer_names.into_iter().collect();
        let active_chain_id = ctrl.chain_id();
        let latest_header_state = Arc::new(RwLock::new(Arc::new(ctrl.header_state().clone())));
        let timing = config.spec.timing;
        let mut ctx = WriterContext {
            ctrl,
            spec: config.spec,
            fork_db,
            fork_tree,
            mempool: PendingTrxPool::new(
                producer_cfg.max_mempool_trxs,
                producer_cfg.max_mempool_bytes,
            ),
            finalizer_pool,
            key_store,
            producer_names,
            runtime_options: producer_cfg.runtime_options,
            paused: producer_cfg.start_paused || ha_gate.is_managed(),
            finalizer_paused: ha_gate.is_managed(),
            drain_state: ProducerDrainState::Idle,
            drain_min_quiet_seconds: DEFAULT_DRAIN_MIN_QUIET_SECONDS,
            drain_trigger_tx,
            ha_gate,
            ha_handoff_armed: None,
            ha_handoff_ready_tx,
            scheduled_features: Vec::new(),
            timing,
            provider: Arc::clone(&provider),
            gossip,
            telemetry: Arc::clone(&telemetry),
            monitor_enabled: config.monitor_listen.is_some(),
            fast_path_counters,
            ship_archive: ship_archive.clone(),
            ship_writer,
            ship_trace_history: storage_cfg.ship_trace_history,
            ship_chain_state_history: storage_cfg.ship_chain_state_history,
            ship_finality_data_history: config.finality_data_history,
            ship_store_raw_block,
            snapshot_dir,
            snapshot_interval_blocks: config.snapshot_interval_blocks,
            applied_since_boot: 0,
            finalized_since_durable_sync: 0,
            fork_db_persist_after_snapshot_flush: false,
            last_telemetry_schedule_version: None,
            vote_only_when_live: producer_cfg.vote_only_when_live,
            enable_stale_production: producer_cfg.enable_stale_production,
            synced_to_live: producer_cfg.enable_stale_production,
            last_stale_prod_warn: None,
            replaying_startup_fork_db: false,
            local_votes_emitted_total: 0,
            latest_header_state: Arc::clone(&latest_header_state),
            max_reversible_blocks: producer_cfg.max_reversible_blocks,
            production_paused_max_reversible: false,
            reversible_depth_warned_at: 0,
            fatal_error: None,
            exec_stack_monitor: crate::exec_stack::ExecutionStackMonitor::for_current_thread(
                "antelope-chain-writer",
            ),
        };

        // Coalesce disk `fsync` barriers to every 25 finalized blocks (~5 s on 200 ms chains)
        // offloaded onto MDBX's dedicated background sync thread (zero consensus-thread stalls!),
        // while keeping unconditional synchronous `flush_irreversible()` on shutdown & snapshots.
        // Also skip SHiP delta payload construction whenever `ship_listen` is disabled.
        ctx.ctrl
            .set_lib_sync_interval(RUNTIME_DURABLE_SYNC_INTERVAL_BLOCKS);
        ctx.ctrl.set_async_periodic_sync(true);
        // PRR-054 strict ordering: the runtime always owns a block log, so the controller never
        // commits finalized state on its own. After every applied/produced block the writer
        // appends the newly finalized blocks to the block log, fsyncs it, and only then commits
        // the finalized state up to the durable block log tip (`commit_finalized_state_through_block_log`),
        // so a crash can never leave committed state ahead of the block log. Enabled before the
        // startup replay below so replayed blocks follow the same order.
        ctx.ctrl.set_defer_lib_commit(true);
        let committed_lib = ctx.ctrl.committed_lib_block_num();
        publish_committed_lib(&ctx, committed_lib);
        ctx.ctrl
            .set_emit_ship_deltas(ctx.ship_archive.is_some() && ctx.ship_chain_state_history);

        let init_policy = ctx.ctrl.header_state().active_proposer_policy().clone();
        sync_telemetry_active_schedule(&mut ctx, &init_policy);
        let init_head = ctx.ctrl.head();
        ctx.telemetry.record_initial_head(
            init_head.block_num,
            init_head.block_id,
            init_head.last_irreversible_block_num,
            init_head.slot,
            ctx.ctrl.header_state().header().producer.to_string(),
            ctx.ctrl.header_state().active_finalizer_policy().generation,
            ctx.ctrl.reversible_history_len() as u32,
            ctx.ctrl.state().live_overlay_bytes(),
            ctx.fork_db.len(),
        );

        // When resuming from persistent MDBX/Redb finalized state, replay any contiguous finalized
        // blocks in `BlockLog` above `ckpt.block_num` first (recovering any mid-batch deferred LIB
        // blocks after an ungraceful crash), then replay any linked reversible blocks saved in
        // `fork_db.dat` so restart returns directly to pre-crash head with zero lost blocks.
        // PRR-054 / Spring `controller.cpp` replay: on both boot paths, first replay the finalized
        // blocks the block log holds above the committed state block. A block that cannot be
        // read or applied is a hard error: continuing would leave the block log ahead of (and
        // possibly diverging from) the chain state.
        ctx.replaying_startup_fork_db = true;
        let replayed_from_block_log =
            replay_block_log_above_state(&mut ctx, block_log_base.block_num)?;
        let boot_mode = if let Some(ckpt) = resumed_checkpoint {
            let mut candidates: Vec<(u32, Checksum256, Checksum256, Vec<u8>)> = ctx
                .fork_db
                .entries()
                .filter(|e| e.block_num > ckpt.block_num)
                .map(|e| {
                    (
                        e.block_num,
                        e.block_id,
                        e.previous_id,
                        e.raw_signed_block.clone(),
                    )
                })
                .collect();
            candidates.sort_by_key(|(bn, _, _, _)| *bn);

            let mut replayed = replayed_from_block_log;
            for (bn, blk_id, prev_id, raw_blk) in candidates {
                if bn <= ctx.ctrl.head().last_irreversible_block_num
                    || ctx.fork_tree.contains(&blk_id)
                {
                    continue;
                }
                if !ctx.fork_tree.contains(&prev_id) {
                    continue;
                }
                if let Ok(res) = apply_block_in_writer(&mut ctx, raw_blk, None, None)
                    && res.newly_applied
                {
                    replayed += 1;
                }
                ensure_writer_not_halted(&ctx)?;
            }
            BootMode::Resumed {
                backend: config.backend.as_str(),
                checkpoint_block_num: ckpt.block_num,
                replayed_fork_db_blocks: replayed,
            }
        } else {
            BootMode::Snapshot {
                block_num: base_head.block_num,
            }
        };
        ctx.replaying_startup_fork_db = false;
        ctx.applied_since_boot = 0;
        if let Ok(mut guard) = ctx.latest_header_state.write() {
            *guard = Arc::new(ctx.ctrl.header_state().clone());
        }
        let committed_lib = ctx.ctrl.state().committed_lib_block_num();
        if ctx.finalized_since_durable_sync > 0
            || committed_lib > ctx.provider.block_log_durable_tip()
        {
            ctx.provider.sync_block_log()?;
            if let Some(archive) = ctx.ship_archive.as_ref() {
                let _ = archive.flush_irreversible(committed_lib);
                let _ = archive.sync_disk();
            }
            ctx.finalized_since_durable_sync = 0;
        }
        let pruned = ctx.fork_db.prune_irreversible(fork_db_prune_floor(&ctx));
        if pruned > 0 {
            let _ = ctx.fork_db.persist();
        }

        // Enforce Hybrid `cutoff <= committed_lib` safety guard (after crash-recovery replay on
        // persistent resume so any deferred LIB blocks already flushed to `BlockLog` advance
        // `committed_lib` cleanly, while still failing fast whenever any Hybrid cutoff exceeds
        // committed LIB so live forks can never cross into read-only Spring history).
        if blocks_hybrid_cutoff.is_some() || ship_hybrid_cutoff.is_some() {
            if ctx.ctrl.head().last_irreversible_block_num
                > ctx.ctrl.state().committed_lib_block_num()
            {
                // PRR-054: block log durable before the backend LIB that covers it.
                ctx.provider.sync_block_log()?;
                flush_state_through_durable_block_log(&mut ctx).context(
                    "failed flushing replayed irreversible blocks for Hybrid cutoff guard",
                )?;
            }
            let committed_lib = ctx.ctrl.state().committed_lib_block_num();
            if let Some(cutoff) = blocks_hybrid_cutoff {
                anyhow::ensure!(
                    cutoff <= committed_lib,
                    "Hybrid BlockLog cutoff block #{cutoff} is ahead of committed LIB #{committed_lib}; cutoff must be <= committed LIB so forks cannot cross into read-only Spring history"
                );
            }
            if let Some(cutoff) = ship_hybrid_cutoff {
                anyhow::ensure!(
                    cutoff <= committed_lib,
                    "Hybrid SHiP cutoff block #{cutoff} is ahead of committed LIB #{committed_lib}; cutoff must be <= committed LIB so forks cannot cross into read-only Spring history"
                );
            }
        }

        let initial_head = ctx.ctrl.head();
        if let Some(archive) = ctx.ship_archive.as_ref() {
            if archive
                .disk_stats()
                .is_some_and(|st| st.last_block_num > initial_head.block_num)
            {
                let _ = archive.truncate_from(initial_head.block_num.saturating_add(1));
            }
            if archive.status_v1().base.head.block_num < initial_head.block_num {
                let init_lib_num = initial_head.last_irreversible_block_num;
                let init_lib_id = ctx
                    .ctrl
                    .header_state()
                    .core()
                    .get_block_reference(init_lib_num)
                    .map_or(initial_head.block_id, |r| r.block_id);
                archive.set_initial_head(
                    BlockPosition {
                        block_num: initial_head.block_num,
                        block_id: initial_head.block_id,
                    },
                    BlockPosition {
                        block_num: init_lib_num,
                        block_id: init_lib_id,
                    },
                );
            }
        }
        let startup = WriterStartupState {
            provider,
            ship_archive,
            initial_head,
            boot_mode,
            active_chain_id,
            latest_header_state,
            execution_stack_bytes: ctx.exec_stack_monitor.stack_bytes(),
        };
        Ok((ctx, startup))
    })();

    let (mut ctx, startup) = match init_res {
        Ok(tuple) => tuple,
        Err(e) => {
            let _ = ready_tx.send(Err(e));
            return;
        }
    };
    // PRR-075: a snapshot or block log replay may have installed a `wasm_config` larger than the
    // stack the writer was spawned with (sized before the state held a chain).
    check_writer_execution_stack(&mut ctx);

    if ready_tx.send(Ok(startup)).is_err() {
        return;
    }

    while let Ok(cmd) = cmd_rx.recv() {
        match cmd {
            WriterCommand::Shutdown => {
                break;
            }
            #[cfg(test)]
            WriterCommand::PanicForTest(msg) => {
                panic!("{msg}");
            }
            WriterCommand::HeadState { reply } => {
                let _ = reply.send(ctx.ctrl.head());
            }
            WriterCommand::MempoolLen { reply } => {
                let _ = reply.send(ctx.mempool.len());
            }
            WriterCommand::ProducerPauseSync { reply } => {
                ctx.paused = true;
                let _ = reply.send(());
            }
            WriterCommand::ProducerResumeSync { reply } => {
                ctx.paused = false;
                let _ = reply.send(());
            }
            WriterCommand::ProducerPausedSync { reply } => {
                let _ = reply.send(ctx.paused);
            }
            WriterCommand::ProducerGetOptionsSync { reply } => {
                let _ = reply.send(ctx.runtime_options.clone());
            }
            WriterCommand::ProducerUpdateOptionsSync { update, reply } => {
                let _ = reply.send(ctx.runtime_options.apply_update(&update));
            }
            WriterCommand::ProducerScheduleFeaturesSync { digests, reply } => {
                // Spring `producer_plugin.cpp:1875-1890`: validate digests & reject
                // `preactivation_required` features before replacing the scheduled list.
                let res = ctx.ctrl.validate_protocol_features_to_schedule(&digests);
                if res.is_ok() {
                    ctx.scheduled_features = digests;
                }
                let _ = reply.send(res);
            }
            WriterCommand::ProducerPauseFinalizerSync { reply } => {
                ctx.finalizer_paused = true;
                ctx.telemetry.record_event(
                    "info",
                    "finalizer",
                    "Local Savanna BLS finalizer voting paused via producer API".to_owned(),
                );
                let _ = reply.send(());
            }
            WriterCommand::ProducerResumeFinalizerSync { reply } => {
                ctx.finalizer_paused = false;
                ctx.telemetry.record_event(
                    "info",
                    "finalizer",
                    "Local Savanna BLS finalizer voting resumed via producer API".to_owned(),
                );
                let _ = reply.send(());
            }
            WriterCommand::ProducerDrainSync {
                req,
                now_slot,
                reply,
            } => {
                let status = handle_producer_drain_in_writer(&mut ctx, &req, now_slot);
                let _ = reply.send(status);
            }
            WriterCommand::ProducerDrainStatusSync { now_slot, reply } => {
                let status = build_producer_drain_status(&ctx, now_slot);
                let _ = reply.send(status);
            }
            WriterCommand::HaApplyRole { active, reason } => {
                if active {
                    if let Some(pool) = ctx.finalizer_pool.as_mut()
                        && let Err(err) = pool.reload_safety_from_store()
                    {
                        eprintln!("HA     failed reloading safety.dat before promotion: {err}");
                        ctx.paused = true;
                        ctx.finalizer_paused = true;
                        ctx.ha_gate.revoke();
                        continue;
                    }
                    ctx.ha_handoff_armed = None;
                    ctx.paused = false;
                    ctx.finalizer_paused = false;
                    eprintln!("HA     {reason}");
                    ctx.telemetry.record_event("info", "ha_mesh", reason);
                } else {
                    ctx.paused = true;
                    ctx.finalizer_paused = true;
                    ctx.ha_handoff_armed = None;
                    eprintln!("HA     {reason}");
                    ctx.telemetry.record_event("warn", "ha_mesh", reason);
                }
            }
            WriterCommand::HaReloadSafety => {
                if let Some(pool) = ctx.finalizer_pool.as_mut() {
                    let _ = pool.reload_safety_from_store();
                }
            }
            WriterCommand::HaArmHandoff {
                target_id,
                min_quiet_seconds,
            } => {
                let now_slot = unix_us_to_slot(current_unix_us(), &ctx.timing);
                let window = compute_producer_window(
                    ctx.ctrl.header_state(),
                    &ctx.producer_names,
                    now_slot,
                    &ctx.timing,
                );
                if is_safe_to_drain_now(ctx.paused, &window, min_quiet_seconds, &ctx.timing) {
                    ctx.paused = true;
                    ctx.finalizer_paused = true;
                    ctx.ha_gate.revoke();
                    ctx.ha_handoff_armed = None;
                    let _ = ctx.ha_handoff_ready_tx.send(Some(target_id));
                } else {
                    eprintln!(
                        "HA     coordinated handoff armed for '{target_id}'; finishing current round safely"
                    );
                    ctx.ha_handoff_armed = Some((target_id, min_quiet_seconds));
                }
            }
            WriterCommand::IngestVote { vote, reply } => {
                let fin_vote = wire_vote_to_finality(&vote);
                let _ = reply.send(ctx.fork_tree.ingest_vote(&fin_vote));
            }
            WriterCommand::ApplyRawBlock {
                raw_signed_block,
                parsed_block,
                pre_recovered,
                reply,
            } => {
                let res =
                    apply_block_in_writer(&mut ctx, raw_signed_block, parsed_block, pre_recovered);
                let _ = reply.send(res);
            }
            WriterCommand::ProduceBlock { slot, reply } => {
                let res = produce_block_in_writer(&mut ctx, slot);
                let _ = reply.send(res);
            }
            WriterCommand::ExportSnapshotAsync { output_path, reply } => {
                if let Some(archive) = ctx.ship_archive.as_ref() {
                    archive.flush();
                }
                let prev_committed_lib = ctx.ctrl.state().committed_lib_block_num();
                let res = flush_block_log_then_state(&mut ctx)
                    .and_then(|()| {
                        perform_snapshot_export(&mut ctx.ctrl, &ctx.snapshot_dir, output_path)
                    })
                    .map(|(summary, _)| {
                        ctx.telemetry.record_snapshot_export(
                            summary.block_num,
                            &summary.path.display().to_string(),
                            summary.total_rows,
                        );
                        summary
                    });
                if ctx.ctrl.state().committed_lib_block_num() > prev_committed_lib {
                    ctx.fork_db_persist_after_snapshot_flush = true;
                }
                let _ = reply.send(res);
            }
            WriterCommand::ExportSnapshotSync { output_path, reply } => {
                if let Some(archive) = ctx.ship_archive.as_ref() {
                    archive.flush();
                }
                let prev_committed_lib = ctx.ctrl.state().committed_lib_block_num();
                let res = flush_block_log_then_state(&mut ctx).and_then(|()| {
                    perform_snapshot_export(&mut ctx.ctrl, &ctx.snapshot_dir, output_path)
                });
                if ctx.ctrl.state().committed_lib_block_num() > prev_committed_lib {
                    ctx.fork_db_persist_after_snapshot_flush = true;
                }
                if let Ok((ref summary, _)) = res {
                    ctx.telemetry.record_snapshot_export(
                        summary.block_num,
                        &summary.path.display().to_string(),
                        summary.total_rows,
                    );
                }
                let _ = reply.send(res);
            }
            WriterCommand::ChainInfoSync { reply } => {
                let earliest = ctx.provider.earliest_available_block_num();
                let _ = reply.send(ctx.ctrl.chain_info_snapshot(earliest));
            }
            WriterCommand::GetAccountSync { account, reply } => {
                let _ = reply.send(ctx.ctrl.get_account_info(account));
            }
            WriterCommand::GetAbiSync { account, reply } => {
                let _ = reply.send(ctx.ctrl.get_abi_bytes(account));
            }
            WriterCommand::GetCodeHashSync { account, reply } => {
                let _ = reply.send(ctx.ctrl.get_code_hash(account));
            }
            WriterCommand::GetRawCodeAndAbiSync { account, reply } => {
                let _ = reply.send(ctx.ctrl.get_raw_code_and_abi(account));
            }
            WriterCommand::GetTableRowsSync { req, reply } => {
                let _ = reply.send(ctx.ctrl.get_table_rows_raw(&req));
            }
            WriterCommand::GetCurrencyBalanceSync {
                code,
                account,
                symbol_filter,
                reply,
            } => {
                let _ = reply.send(ctx.ctrl.get_currency_balance(
                    code,
                    account,
                    symbol_filter.as_deref(),
                ));
            }
            WriterCommand::GetCurrencyStatsSync {
                code,
                symbol,
                reply,
            } => {
                let _ = reply.send(ctx.ctrl.get_currency_stats(code, &symbol));
            }
            WriterCommand::GetProducersSync { req, reply } => {
                let _ = reply.send(ctx.ctrl.get_producers_raw(&req));
            }
            WriterCommand::GetRequiredKeysSync {
                trx,
                available_keys,
                reply,
            } => {
                let _ = reply.send(ctx.ctrl.get_required_keys(&trx, &available_keys));
            }
            WriterCommand::GetAccountsByAuthorizersSync { req, reply } => {
                let _ = reply.send(ctx.ctrl.get_accounts_by_authorizers(&req));
            }
            WriterCommand::PushTransactionAsync {
                packed_trx,
                pre_recovered,
                read_only,
                reply,
            } => {
                let _ = reply.send(handle_push_trx_in_writer(
                    &mut ctx,
                    packed_trx,
                    pre_recovered,
                    read_only,
                ));
            }
            WriterCommand::PushTransactionSync {
                packed_trx,
                pre_recovered,
                read_only,
                reply,
            } => {
                let _ = reply.send(handle_push_trx_in_writer(
                    &mut ctx,
                    packed_trx,
                    pre_recovered,
                    read_only,
                ));
            }
        }
        // PRR-054 fail-stop: a block log append/sync failure halts the node instead of letting
        // it keep running without history.
        if let Some(msg) = ctx.fatal_error.clone() {
            critical_failure.record("antelope-chain-writer", msg);
            break;
        }
    }

    // Graceful shutdown: durably flush BlockLog buffers FIRST, then commit every deferred
    // finalized block and sync the MDBX pages (so the durable backend LIB never passes the
    // durable block log tip, PRR-054), the async SHiP writer queue + disk store, and fork_db.dat
    // so restarts resume cleanly at the exact pre-shutdown head with zero lost reversible blocks.
    // After a fatal block log failure the backend LIB is NOT advanced, and fork_db.dat keeps
    // every block above the committed state and the durable block log tip so the next startup
    // replays (or repairs the log from) it.
    if ctx.fatal_error.is_none() {
        match ctx.provider.sync_block_log() {
            Ok(()) => {
                if let Err(err) = flush_state_through_durable_block_log(&mut ctx) {
                    tracing::error!(
                        "failed flushing finalized state on shutdown (the next startup replays the block log above the committed state): {err:#}"
                    );
                }
            }
            Err(err) => {
                let msg = format!("{err:#}");
                critical_failure.record("antelope-chain-writer", msg.clone());
                ctx.fatal_error = Some(msg);
            }
        }
    } else {
        let _ = ctx.provider.sync_block_log();
    }
    if let Some(ship_writer) = ctx.ship_writer.take() {
        ship_writer.shutdown_and_join();
    }
    let committed_lib = ctx.ctrl.state().committed_lib_block_num();
    if let Some(archive) = ctx.ship_archive.as_ref() {
        let _ = archive.flush_irreversible(committed_lib);
        let _ = archive.sync_disk();
    }
    let prune_floor = fork_db_prune_floor(&ctx);
    let _ = ctx.fork_db.prune_irreversible(prune_floor);
    let _ = ctx.fork_db.persist();
}

/// Fsyncs the block log, then durably flushes the finalized state it covers (snapshot export),
/// keeping the durable backend LIB at or below the durable block log tip (PRR-054). A block log
/// sync failure is fatal; a state flush failure fails only the export.
fn flush_block_log_then_state<B: FinalizedBackend>(ctx: &mut WriterContext<B>) -> Result<()> {
    ensure_writer_not_halted(ctx)?;
    ctx.provider
        .sync_block_log()
        .map_err(|err| mark_writer_fatal(ctx, err))?;
    flush_state_through_durable_block_log(ctx)
        .context("failed flushing deferred irreversible blocks prior to snapshot export")?;
    Ok(())
}

fn handle_push_trx_in_writer<B: FinalizedBackend>(
    ctx: &mut WriterContext<B>,
    packed_trx: PackedTransaction,
    pre_recovered: Option<PreRecoveredTx>,
    read_only: bool,
) -> Result<(TransactionTrace, bool), ChainError> {
    // Cheap pre-execution deduplication against mempool & recently included txs so P2P/HTTP
    // duplicate floods never burn single-writer ECDSA + WASM CPU.
    if !read_only {
        let head_bn = ctx.ctrl.head().block_num;
        let trx_id = if let Some(ref pre) = pre_recovered
            && pre.matches(&ctx.ctrl.chain_id(), &ctx.spec, &packed_trx)
        {
            pre.tx_id()
        } else {
            let trx =
                packed_trx
                    .unpack_transaction()
                    .map_err(|e| ChainError::ValidationFailed {
                        block_num: head_bn,
                        reason: format!("failed unpacking packed_transaction: {e}"),
                    })?;
            trx.id().map_err(|e| ChainError::ValidationFailed {
                block_num: head_bn,
                reason: format!("failed computing transaction id: {e}"),
            })?
        };
        if ctx.mempool.contains_or_recent(&trx_id) {
            return Err(ChainError::ValidationFailed {
                block_num: head_bn,
                reason: format!("duplicate transaction {trx_id}"),
            });
        }
    }
    let trace = ctx.ctrl.push_transaction_speculative_pre_recovered(
        &packed_trx,
        pre_recovered.as_ref(),
        read_only,
    )?;
    let newly_queued = if read_only {
        false
    } else {
        let head_slot_sec = (ctx
            .timing
            .slot_to_timestamp_us(ctx.ctrl.head().slot)
            .unwrap_or(0)
            / 1_000_000) as u32;
        match ctx
            .mempool
            .insert_with_pre_recovered(packed_trx, pre_recovered, head_slot_sec)
        {
            Ok(Some(_)) => true,
            Ok(None) => false,
            Err(_) => false,
        }
    };
    Ok((trace, newly_queued))
}

/// Exports a snapshot of the head state. The caller flushes the block log and then the
/// finalized state first ([`flush_block_log_then_state`], PRR-054); this never commits state.
fn perform_snapshot_export<B: FinalizedBackend>(
    ctrl: &mut SavannaChainController<B>,
    snapshot_dir: &Path,
    output_path: Option<PathBuf>,
) -> Result<(SnapshotExportSummary, i64)> {
    let head = ctrl.head();
    let head_time_us = ctrl
        .chain_info_snapshot(head.block_num)
        .map_or(0, |info| info.head_block_time_us);
    let target = output_path.unwrap_or_else(|| {
        let id_hex = head.block_id.to_string();
        let short = &id_hex[..id_hex.len().min(12)];
        snapshot_dir.join(format!("snapshot-h{}-{short}.bin", head.block_num))
    });
    let (uncompressed_sha256, total_rows) = export_snapshot_v8_atomic(ctrl, &target)?;
    Ok((
        SnapshotExportSummary {
            block_num: head.block_num,
            block_id: head.block_id,
            path: target,
            uncompressed_sha256,
            total_rows,
        },
        head_time_us,
    ))
}

/// Publishes the active proposer schedule to [`TelemetryHub`] strictly when `version` changes
/// so normal block application incurs zero `Vec<String>` allocations on the hot path.
fn sync_telemetry_active_schedule<B: FinalizedBackend>(
    ctx: &mut WriterContext<B>,
    policy: &antelope_primitives::ProposerPolicy,
) {
    let version = policy.proposer_schedule.version;
    if ctx.last_telemetry_schedule_version == Some(version) {
        return;
    }
    let names: Vec<String> = policy
        .proposer_schedule
        .producers
        .iter()
        .map(|p| p.producer_name.to_string())
        .collect();
    ctx.telemetry.set_active_schedule(version, names);
    ctx.last_telemetry_schedule_version = Some(version);
}

/// How the committed chain state was established at startup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StateOrigin {
    /// Freshly loaded from a Spring v8 snapshot.
    Snapshot,
    /// Resumed from the persisted finalized-backend checkpoint.
    Resumed,
}

/// Committed state block the block log must continue from at startup (PRR-054).
#[derive(Debug, Clone, Copy)]
struct BlockLogBase {
    origin: StateOrigin,
    block_num: u32,
    block_id: Checksum256,
}

/// PRR-054 startup consistency check between the block log and the committed state block.
///
/// - Snapshot boot (Spring `controller.cpp` `read_from_snapshot`): an empty block log starts at
///   `snapshot head + 1`; a non-empty one must contain the snapshot head block or start right
///   after it (`first <= head + 1 && head <= last`); the blocks above the head are then replayed,
///   which verifies they extend it.
/// - Resume (Spring `first <= lib <= last` for existing state): the block log must not start
///   after `checkpoint + 1`. The writer commits state only after the block log is fsynced past
///   it (strict ordering), so the log normally ends at or above the checkpoint and the blocks
///   above it are replayed. When it still ends below the checkpoint (a data directory written
///   before strict ordering, or a block log that lost synced data or was restored separately)
///   the missing blocks are re-appended from `fork_db.dat`, which keeps every block above the
///   durable block log tip; when `fork_db.dat` cannot cover the gap the node refuses to start.
///
/// Returns the number of blocks re-appended from `fork_db`.
fn reconcile_block_log_with_state(
    block_log: &mut BlockLog,
    fork_db: &ForkDbStore,
    base: BlockLogBase,
) -> Result<u32> {
    let Some(last) = block_log.last_block_num() else {
        return Ok(0);
    };
    let first = block_log.first_block_num().unwrap_or(last);
    let num = base.block_num;
    let next = num.saturating_add(1);
    let dir = block_log.dir().display().to_string();
    match base.origin {
        StateOrigin::Snapshot => {
            ensure!(
                first <= next && num <= last,
                "BlockLog at {dir} holds blocks #{first}..=#{last} but contains neither the snapshot head block #{num} nor the block right after it. Move the blocks directory aside to start a new block log at #{next}, or start from a snapshot whose head is between #{} and #{last}",
                first.saturating_sub(1)
            );
            // As in Spring, linkage to the snapshot head is verified by replaying the blocks the
            // log holds above it (the first replayed block must extend the snapshot head).
            Ok(0)
        }
        StateOrigin::Resumed => {
            ensure!(
                first <= next,
                "BlockLog at {dir} starts at block #{first}, after the committed state block #{num}: blocks #{next}..=#{} are missing. Move the blocks directory aside to start a new block log at #{next}, or restore the missing blocks",
                first.saturating_sub(1)
            );
            if last >= num {
                // Blocks above the checkpoint are replayed next; replay verifies they extend it.
                return Ok(0);
            }
            // The block log is behind the committed state: walk the canonical chain back from the
            // committed block through fork_db.dat down to the block log tip.
            let mut missing: Vec<&ForkDbEntry> = Vec::new();
            let mut want_num = num;
            let mut want_id = base.block_id;
            while want_num > last {
                let Some(entry) = fork_db
                    .get_by_id(&want_id)
                    .filter(|e| e.block_num == want_num)
                else {
                    bail!(
                        "BlockLog at {dir} ends at block #{last} but the committed chain state is at block #{num}: blocks #{}..=#{num} are missing from the block log and fork_db.dat cannot fill the gap (block #{want_num} {want_id} is not in fork_db.dat). The node will not start with a block log gap. Restore the missing blocks into the block log, move the blocks directory aside to start a new block log at #{next}, or restart from a snapshot at or below block #{last} with --reset-from-snapshot",
                        last.saturating_add(1)
                    );
                };
                missing.push(entry);
                want_id = entry.previous_id;
                want_num -= 1;
            }
            let tip_id = block_log
                .get_block_id_by_num(last)
                .with_context(|| format!("failed reading block #{last} from BlockLog at {dir}"))?;
            ensure!(
                tip_id == Some(want_id),
                "BlockLog at {dir} ends at block #{last} ({}) which is not an ancestor of the committed state block #{num} (fork_db.dat links to {want_id}); refusing to repair the block log gap. Move the blocks directory aside or restore the matching block log",
                tip_id.map_or_else(|| "missing".to_owned(), |s| s.to_string())
            );
            let repaired = u32::try_from(missing.len()).unwrap_or(u32::MAX);
            for entry in missing.into_iter().rev() {
                block_log
                    .append_raw_with_sync(
                        entry.block_num,
                        entry.block_id,
                        &entry.raw_signed_block,
                        false,
                    )
                    .with_context(|| {
                        format!(
                            "failed repairing BlockLog at {dir}: appending block #{} from fork_db.dat",
                            entry.block_num
                        )
                    })?;
            }
            block_log
                .sync_all()
                .with_context(|| format!("failed syncing repaired BlockLog at {dir}"))?;
            tracing::warn!(
                path = %dir,
                from = last.saturating_add(1),
                to = num,
                blocks = repaired,
                "BlockLog was behind the committed chain state; re-appended the missing finalized blocks from fork_db.dat"
            );
            eprintln!(
                "WARN   BlockLog at {dir} ended at #{last} behind committed state #{num}; repaired #{}..=#{num} ({repaired} blocks) from fork_db.dat",
                last.saturating_add(1)
            );
            Ok(repaired)
        }
    }
}

/// Replays the finalized blocks the block log holds above the committed state block `base`
/// through the writer (Spring replays its block log after loading state). Returns the number of
/// newly applied blocks. Any unreadable or rejected block is a hard startup error.
fn replay_block_log_above_state<B: FinalizedBackend>(
    ctx: &mut WriterContext<B>,
    base: u32,
) -> Result<usize> {
    let block_log_last = ctx.provider.block_log_last_num();
    let mut replayed = 0usize;
    if block_log_last <= base {
        return Ok(0);
    }
    for bn in base.saturating_add(1)..=block_log_last {
        let raw_blk = ctx.provider.get_raw_block_by_num(bn).ok_or_else(|| {
            anyhow!(
                "failed reading finalized block #{bn} from the BlockLog while replaying it above committed state block #{base}"
            )
        })?;
        let res = apply_block_in_writer(ctx, raw_blk, None, None).with_context(|| {
            format!(
                "failed replaying finalized block #{bn} from the BlockLog above committed state block #{base}; the block log does not match the chain state"
            )
        })?;
        if res.newly_applied {
            replayed += 1;
        }
    }
    Ok(replayed)
}

/// Highest block number `fork_db` may be pruned through: never past the committed state LIB
/// (crash replay needs the blocks above it, including finalized blocks whose state commit is
/// still deferred) and never past the durable block log tip (startup repairs a block log that
/// lost its unsynced tail from `fork_db.dat`, PRR-054). This is the committed LIB, not the
/// consensus (header-state) LIB, which runs ahead of it by the batched commit window.
fn fork_db_prune_floor<B: FinalizedBackend>(ctx: &WriterContext<B>) -> u32 {
    ctx.ctrl
        .committed_lib_block_num()
        .min(ctx.provider.block_log_durable_tip())
}

/// Reversible block depth at which a deferred finalized-state commit is forced even inside the
/// batching window (mirrors the controller's own batched commit policy).
const DEFERRED_LIB_COMMIT_MAX_REVERSIBLE_BLOCKS: usize = 64;

/// Whether the deferred finalized-state commit (PRR-054) is due after a block whose consensus
/// LIB is `lib_num`. Mirrors the controller's batched commit policy for deferred commits:
///
/// - `lib_sync_interval <= 1`: commit on every LIB advance;
/// - always once the reversible depth reaches [`DEFERRED_LIB_COMMIT_MAX_REVERSIBLE_BLOCKS`] or
///   the configured in-memory reversible cap (the next block could not be held otherwise);
/// - applied blocks: once `lib_sync_interval` finalized blocks are pending;
/// - locally produced blocks: otherwise never, so neither the block log `fsync` nor the state
///   commit stalls a production slot; the next applied block (or shutdown) commits the batch.
fn deferred_lib_commit_due<B: FinalizedBackend>(
    ctx: &WriterContext<B>,
    lib_num: u32,
    produced_locally: bool,
) -> bool {
    let state = ctx.ctrl.state();
    let pending = lib_num.saturating_sub(state.committed_lib_block_num());
    if pending == 0 {
        return false;
    }
    let interval = state.lib_sync_interval();
    if interval <= 1 {
        return true;
    }
    let reversible = state.reversible_block_count();
    let cap = state.reversible_limits().max_in_memory_blocks as usize;
    if reversible >= DEFERRED_LIB_COMMIT_MAX_REVERSIBLE_BLOCKS || (cap > 0 && reversible >= cap) {
        return true;
    }
    !produced_locally && pending >= interval
}

/// Commits the deferred finalized state up to `lib_num`, clamped to the durable block log tip
/// (PRR-054): the caller must have fsynced the block log first. `allow_periodic_sync` keeps the
/// existing periodic (async) backend `fsync` cadence; `false` defers that barrier as well.
/// Returns the new committed LIB, also published to the provider and the monitor.
fn commit_finalized_state_through_block_log<B: FinalizedBackend>(
    ctx: &mut WriterContext<B>,
    lib_num: u32,
    allow_periodic_sync: bool,
) -> Result<u32> {
    let target = lib_num.min(ctx.provider.block_log_durable_tip());
    let committed = ctx
        .ctrl
        .commit_irreversible_up_to(target, allow_periodic_sync)
        .with_context(|| {
            format!("failed committing finalized state through block #{target} after the block log")
        })?;
    publish_committed_lib(ctx, committed);
    Ok(committed)
}

/// Durable finalized-state flush for graceful shutdown, snapshot exports, and the Hybrid cutoff
/// guard (PRR-054). The caller must have fsynced the block log first; this commits every
/// deferred finalized block up to the consensus LIB (never past the durable block log tip) and
/// syncs the state backend. Returns the new committed LIB.
fn flush_state_through_durable_block_log<B: FinalizedBackend>(
    ctx: &mut WriterContext<B>,
) -> Result<u32> {
    let lib = ctx.ctrl.head().last_irreversible_block_num;
    let durable_tip = ctx.provider.block_log_durable_tip();
    if lib <= durable_tip {
        ctx.ctrl.flush_irreversible()?;
    } else {
        tracing::warn!(
            lib,
            durable_tip,
            "finalized state flush stops at the durable block log tip, below LIB"
        );
        ctx.ctrl.commit_irreversible_up_to(durable_tip, true)?;
        ctx.ctrl.sync_state_backend()?;
    }
    let committed = ctx.ctrl.committed_lib_block_num();
    publish_committed_lib(ctx, committed);
    Ok(committed)
}

/// Publishes the committed state LIB to readers (handle, monitor).
fn publish_committed_lib<B: FinalizedBackend>(ctx: &WriterContext<B>, committed: u32) {
    ctx.provider.publish_committed_lib(committed);
    ctx.telemetry.record_committed_lib(committed);
}

/// Records a fail-stop block log error (PRR-054), or a failed finalized-state commit that runs
/// right after a block log sync. The writer refuses all further block work and its command
/// loop stops the node with this error (no silent continuation without history).
fn mark_writer_fatal<B: FinalizedBackend>(
    ctx: &mut WriterContext<B>,
    err: anyhow::Error,
) -> anyhow::Error {
    let msg = format!("{err:#}");
    tracing::error!("chain writer stopping after a fatal block log or state commit failure: {msg}");
    if ctx.fatal_error.is_none() {
        ctx.fatal_error = Some(msg);
    }
    err
}

/// Fails fast once a fatal block log error has halted the writer.
fn ensure_writer_not_halted<B: FinalizedBackend>(ctx: &WriterContext<B>) -> Result<()> {
    if let Some(msg) = ctx.fatal_error.as_deref() {
        bail!("chain writer halted after a fatal block log or state commit failure: {msg}");
    }
    Ok(())
}

/// Raw bytes of reversible canonical block `block_id` that a fork switch must pop and keep for
/// rollback. `fork_db` holds every reversible block above LIB, so it is the primary source; the
/// bounded P2P/HTTP read cache is only a fallback (`fallback`), never a requirement (PRR-053).
fn reversible_raw_block_for_pop(
    fork_db: &ForkDbStore,
    block_id: &Checksum256,
    fallback: impl FnOnce() -> Option<Vec<u8>>,
) -> Option<Vec<u8>> {
    fork_db
        .get_by_id(block_id)
        .map(|entry| entry.raw_signed_block.clone())
        .or_else(fallback)
}

/// Appends every canonical finalized block (`<= lib_num`) not yet in the block log, walking
/// strictly backwards along `block_id`'s ancestry in `fork_db` so an abandoned fork block can
/// never reach the immutable log. Returns the number of blocks appended.
///
/// PRR-054: a finalized block that should be appended but is missing from `fork_db` is a gap;
/// it is reported as an error instead of silently skipping it (which would freeze the log).
fn flush_finalized_blocks_to_log<B: FinalizedBackend>(
    ctx: &WriterContext<B>,
    block_id: Checksum256,
    lib_num: u32,
) -> Result<u32> {
    let next_needed = ctx.provider.block_log_next_block_num();
    let mut ready_finalized: Vec<(u32, Checksum256)> = Vec::new();
    let mut walk_id = block_id;
    while let Some(entry) = ctx.fork_db.get_by_id(&walk_id) {
        if entry.block_num < next_needed {
            break;
        }
        if entry.block_num <= lib_num {
            ready_finalized.push((entry.block_num, entry.block_id));
        }
        if entry.previous_id == walk_id {
            break;
        }
        walk_id = entry.previous_id;
    }
    ready_finalized.reverse();
    if next_needed != 0 && lib_num >= next_needed {
        let first = ready_finalized.first().map(|(num, _)| *num);
        if first != Some(next_needed) {
            bail!(
                "BlockLog gap: finalized block #{next_needed} is the next block the block log needs, but it is not available in fork_db (LIB is #{lib_num}, earliest appendable block is {}); the block log cannot continue without it",
                first.map_or_else(|| "none".to_owned(), |n| format!("#{n}"))
            );
        }
    }
    let mut appended = 0u32;
    for (num, id) in ready_finalized {
        let entry = ctx
            .fork_db
            .get_by_id(&id)
            .ok_or_else(|| anyhow!("finalized block #{num} vanished from fork_db"))?;
        ctx.provider
            .append_finalized_to_log_with_sync(num, id, &entry.raw_signed_block, false)?;
        appended = appended.saturating_add(1);
    }
    Ok(appended)
}

/// Warns (log and telemetry) when the active `wasm_config` needs more stack than the writer
/// thread has (PRR-075). The engine stays correct in that case, running contracts on the
/// wasmi fallback; restarting the node re-sizes the writer from the new configuration.
fn check_writer_execution_stack<B: FinalizedBackend>(ctx: &mut WriterContext<B>) -> Option<String> {
    let active = match crate::exec_stack::active_wasm_config(ctx.ctrl.state()) {
        Ok(active) => active?,
        Err(err) => {
            tracing::debug!("skipping writer stack check: {err:#}");
            return None;
        }
    };
    let warning = ctx.exec_stack_monitor.observe(&active)?;
    tracing::warn!("{warning}");
    ctx.telemetry
        .record_event("warn", "exec_stack", warning.clone());
    Some(warning)
}

#[allow(clippy::too_many_arguments)]
fn record_canonical_block_side_effects<B: FinalizedBackend>(
    ctx: &mut WriterContext<B>,
    mut detailed: SideEffectDetailed,
    header_state: SavannaBlockHeaderState,
    valid_state: SavannaValidState,
    prev_id: Checksum256,
    raw_signed_block: Vec<u8>,
    received_qc: Option<&antelope_primitives::Qc>,
    received_qc_proof: Option<&VerifiedQcProof>,
    produced_locally: bool,
) -> Result<(BlockApplyOutcome, Vec<WireVoteMessage>)> {
    ensure_writer_not_halted(ctx)?;
    // The block is already applied: catch a governance `wasm_config` raise it carried.
    check_writer_execution_stack(ctx);
    let raw_bytes_len = raw_signed_block.len();
    let block_num = detailed.outcome.block_num;
    let block_id = detailed.outcome.block_id;
    let lib_num = header_state.last_final_block_num();
    let lib_id = header_state
        .core()
        .get_block_reference(lib_num)
        .map_or(block_id, |r| r.block_id);
    let header_timestamp = header_state.timestamp();
    let header_producer = header_state.header().producer;
    let finalizer_policy_gen = header_state.active_finalizer_policy().generation;

    // Extract bootstrap & publish active proposer schedule before moving `header_state` into
    // `ctx.fork_tree` (eliminates redundant deep clones on the writer hot path).
    let light_bootstrap = header_state.to_bootstrap();
    sync_telemetry_active_schedule(ctx, header_state.active_proposer_policy());

    // Prune any scheduled protocol feature activations that were already activated by this block
    // (including when activated by another producer) so local block production never stalls.
    if !ctx.scheduled_features.is_empty() {
        let activated = header_state.activated_protocol_features();
        ctx.scheduled_features.retain(|d| !activated.contains(d));
    }

    let latest_hs = if ctx.replaying_startup_fork_db {
        None
    } else {
        let hs_arc = Arc::new(header_state.clone());
        if let Ok(mut guard) = ctx.latest_header_state.write() {
            *guard = Arc::clone(&hs_arc);
        }
        Some(hs_arc)
    };

    // Share one immutable `Arc<[u8]>` across `RuntimeBlockProvider` (`by_num` + `by_id`) and the
    // background `antelope-ship-writer` job, clone once for `fork_tree`, and move the original
    // `Vec<u8>` straight into `fork_db` (eliminates 3 full-block copies per block on the writer).
    let raw_shared: Arc<[u8]> = Arc::from(raw_signed_block.as_slice());
    let fork_tree_raw = raw_signed_block.clone();

    // 1. Update multi-branch SavannaForkTree & drain any early-arriving BLS12-381 votes.
    let drained_votes = ctx.fork_tree.record_applied_block_with_qc_proof(
        header_state,
        valid_state,
        fork_tree_raw,
        received_qc,
        received_qc_proof,
    )?;

    // 2. Mark included transaction IDs in the mempool.
    if !detailed.included_ids.is_empty() {
        ctx.mempool.mark_included(&detailed.included_ids);
    }

    // 3. Update reversible ForkDbStore and flush contiguous canonical finalized blocks into BlockLog.
    let _ = ctx.fork_db.insert(ForkDbEntry {
        block_num,
        block_id,
        previous_id: prev_id,
        raw_signed_block,
    });
    let flushed_count = flush_finalized_blocks_to_log(ctx, block_id, lib_num)
        .map_err(|err| mark_writer_fatal(ctx, err))?;
    let next_since_sync = ctx
        .finalized_since_durable_sync
        .saturating_add(flushed_count);
    // PRR-054 strict ordering: the controller defers every finalized-state commit to this step
    // (`set_defer_lib_commit(true)`), so the newly finalized blocks are already appended above
    // and the commit below runs only after the block log is fsynced, never past its durable tip.
    // `state_ahead_of_block_log` cannot happen under that ordering; it stays as a defensive
    // trigger that makes the block log durable at once should it ever occur.
    let lib_commit_due = deferred_lib_commit_due(ctx, lib_num, produced_locally);
    let state_ahead_of_block_log =
        ctx.ctrl.committed_lib_block_num() > ctx.provider.block_log_durable_tip();
    // Keep pruning strictly in memory on every block and coalesce `fork_db.dat` atomic disk
    // writes onto `do_durable_checkpoint` (every `RUNTIME_DURABLE_SYNC_INTERVAL_BLOCKS` finalized
    // blocks, whenever a deferred finalized-state commit is due), fork switches, snapshot
    // flushes, and clean shutdown. `fork_db` is never pruned past the committed state LIB nor
    // past the durable block log tip, so `fork_db.dat` always still holds every block above the
    // committed state (startup replays them) and every block the block log may have lost in a
    // crash (startup repairs the block log from it).
    let do_durable_checkpoint = lib_commit_due
        || state_ahead_of_block_log
        || (!produced_locally && next_since_sync >= RUNTIME_DURABLE_SYNC_INTERVAL_BLOCKS);
    if do_durable_checkpoint {
        // Block log first (fsync), then the finalized state that it covers.
        ctx.provider
            .sync_block_log()
            .map_err(|err| mark_writer_fatal(ctx, err))?;
        if lib_commit_due {
            let commit_t0 = Instant::now();
            commit_finalized_state_through_block_log(ctx, lib_num, !produced_locally)
                .map_err(|err| mark_writer_fatal(ctx, err))?;
            let commit_us = u64::try_from(commit_t0.elapsed().as_micros()).unwrap_or(u64::MAX);
            detailed.profile.lib_flush_us = detailed.profile.lib_flush_us.saturating_add(commit_us);
        }
        let committed_lib = ctx.ctrl.committed_lib_block_num();
        let prune_floor = fork_db_prune_floor(ctx);
        let _ = ctx.fork_db.prune_irreversible(prune_floor);
        if let Some(archive) = ctx.ship_archive.as_ref() {
            let _ = archive.flush_irreversible(committed_lib);
            let _ = archive.sync_disk();
        }
        let _ = ctx.fork_db.persist();
        ctx.finalized_since_durable_sync = 0;
        ctx.fork_db_persist_after_snapshot_flush = false;
    } else {
        let prune_floor = fork_db_prune_floor(ctx);
        let pruned = ctx.fork_db.prune_irreversible(prune_floor);
        if flushed_count > 0 {
            ctx.finalized_since_durable_sync = next_since_sync;
        }
        if pruned > 0 && ctx.fork_db_persist_after_snapshot_flush {
            let _ = ctx.fork_db.persist();
            ctx.fork_db_persist_after_snapshot_flush = false;
        }
    }

    // 4. Publish block to lock-minimal P2P/HTTP BlockProvider and Savanna light-proof caches.
    let new_head_info = ChainHeadInfo {
        lib_block_num: lib_num,
        lib_block_id: lib_id,
        head_block_num: block_num,
        head_block_id: block_id,
    };
    let ship_raw_block =
        (ctx.ship_writer.is_some() && ctx.ship_store_raw_block).then(|| Arc::clone(&raw_shared));
    ctx.provider
        .record_applied_block(block_num, block_id, raw_shared, new_head_info);
    ctx.provider.record_light_proof(
        new_head_info,
        light_bootstrap,
        BlockActionProofRecord {
            block_num,
            block_id,
            action_mroot: detailed.finality_leaf.action_mroot,
            finality_mroot: detailed.validation_mroot,
            finality_leaf: detailed.finality_leaf,
            pre_validation_tree: detailed.pre_validation_tree,
            action_receipt_digests: detailed.action_receipt_digests,
        },
    );

    // 5. Offload exact Spring SHiP v1 trace/delta/finality serialization, compression, and
    //    `ShipDiskStore` persistence onto the bounded ordered `antelope-ship-writer` thread.
    if let (Some(ship_writer), Some(payload)) = (ctx.ship_writer.as_ref(), detailed.ship_payload) {
        ship_writer.enqueue(ShipWriterJob {
            seq: 0,
            block_num,
            block_id,
            prev_block_id: prev_id,
            raw_block: ship_raw_block,
            onblock_trace: payload.onblock_trace,
            transaction_traces: payload.transaction_traces,
            ship_deltas: payload.ship_deltas,
            finality_data: payload.finality_data,
            head: BlockPosition {
                block_num,
                block_id,
            },
            last_irreversible: BlockPosition {
                block_num: lib_num,
                block_id: lib_id,
            },
        });
    }

    // 5b. Latch `synced_to_live` as soon as we accept a fresh canonical block while caught up
    //     with connected peers, so a freshly synced producer survives multi-BP missing rounds.
    if !ctx.synced_to_live
        && !ctx.replaying_startup_fork_db
        && ctx
            .timing
            .slot_to_timestamp_us(header_timestamp)
            .is_ok_and(|slot_us| {
                current_unix_us().saturating_sub(slot_us) <= STARTUP_LIVE_HEAD_MAX_AGE_US
            })
        && ctx.telemetry.max_connected_peer_head()
            <= block_num.saturating_add(STALE_PRODUCTION_MAX_PEER_LAG_BLOCKS)
    {
        ctx.synced_to_live = true;
    }

    // 6. Active Savanna finalizer voting (`SB-04` persist-before-vote + local QC aggregation).
    //    During startup `fork_db.dat` replay or historical catch-up sync (> 15 s behind wall clock
    //    in live mode), fast-forward FSI via `maybe_update_fsi_from_block_qc` without casting
    //    stale votes so restarts never burn safety.dat fsyncs or prematurely flip `has_voted`.
    let mut emitted_votes: Vec<WireVoteMessage> =
        drained_votes.iter().map(finality_vote_to_wire).collect();
    if let Some(pool) = ctx.finalizer_pool.as_mut() {
        let qc_target_hs = received_qc.and_then(|qc| {
            ctx.fork_tree
                .find_ancestor_by_num(&block_id, qc.block_num)
                .cloned()
        });
        let block_too_old_to_vote = ctx.vote_only_when_live
            && !produced_locally
            && ctx
                .timing
                .slot_to_timestamp_us(header_timestamp)
                .is_ok_and(|slot_us| current_unix_us().saturating_sub(slot_us) > 15_000_000);
        if ctx.replaying_startup_fork_db
            || block_too_old_to_vote
            || ctx.finalizer_paused
            || !ctx.ha_gate.is_signing_allowed_now()
        {
            if let (Some(qc), Some(target_hs)) = (received_qc, qc_target_hs.as_ref())
                && qc.is_strong()
            {
                let _ = pool
                    .maybe_update_fsi_from_block_qc(qc, target_hs)
                    .context("Savanna finalizer FSI fast-forward failed")?;
            }
        } else if let Some(hs_ref) = latest_hs.as_deref() {
            let local_votes = pool
                .on_block_accepted(hs_ref, received_qc, qc_target_hs.as_ref())
                .context("Savanna finalizer vote evaluation/persistence failed")?;
            if !local_votes.is_empty() {
                let prev_total = ctx.local_votes_emitted_total;
                ctx.local_votes_emitted_total = prev_total.saturating_add(local_votes.len() as u64);
                ctx.telemetry.record_votes_emitted(local_votes.len() as u64);
                if prev_total == 0 {
                    let first = &local_votes[0];
                    let msg = format!(
                        "Finalizer active: emitted first Savanna vote on #{block_num} (strong={})",
                        first.strong
                    );
                    eprintln!("VOTE   {msg}");
                    ctx.telemetry.record_event("info", "finalizer", msg);
                }
            }
            for v in local_votes {
                if let Ok(outcome) = ctx.fork_tree.ingest_vote(&v)
                    && matches!(
                        outcome,
                        ForkVoteOutcome::Accepted {
                            quorum_newly_met: true,
                            ..
                        } | ForkVoteOutcome::Accepted {
                            strong_newly_met: true,
                            ..
                        }
                    )
                {
                    record_vote_telemetry(&ctx.telemetry, &outcome);
                }
                emitted_votes.push(finality_vote_to_wire(&v));
            }
        }
    }

    // 7. Prune reversible fork tree below new LIB, then report its size and the reversible
    //    depth (alerting when finality looks stalled).
    let _ = ctx.fork_tree.prune_irreversible(lib_num);
    publish_fork_tree_telemetry(ctx);
    update_reversible_depth_alert(ctx, block_num, lib_num);

    // 8. Optional periodic atomic Spring v8 snapshot export (only when `ctx.ctrl` is at `block_id`).
    ctx.applied_since_boot = ctx.applied_since_boot.saturating_add(1);
    if !ctx.replaying_startup_fork_db
        && let Some(interval) = ctx.snapshot_interval_blocks
        && interval > 0
        && ctx.applied_since_boot.is_multiple_of(interval)
        && ctx.ctrl.head().block_id == block_id
    {
        if let Some(archive) = ctx.ship_archive.as_ref() {
            archive.flush();
        }
        // PRR-054: the block log must be durable before the backend LIB covering it is.
        ctx.provider
            .sync_block_log()
            .map_err(|err| mark_writer_fatal(ctx, err))?;
        flush_state_through_durable_block_log(ctx)
            .context(
                "failed flushing deferred irreversible blocks prior to periodic snapshot export",
            )
            .map_err(|err| mark_writer_fatal(ctx, err))?;
        let prune_floor = fork_db_prune_floor(ctx);
        if ctx.fork_db.prune_irreversible(prune_floor) > 0 {
            let _ = ctx.fork_db.persist();
            ctx.fork_db_persist_after_snapshot_flush = false;
        }
        let id_hex = block_id.to_string();
        let short = &id_hex[..id_hex.len().min(12)];
        let snap_path = ctx
            .snapshot_dir
            .join(format!("snapshot-h{block_num}-{short}.bin"));
        if let Ok((_, total_rows)) = export_snapshot_v8_atomic(&mut ctx.ctrl, &snap_path) {
            ctx.telemetry.record_snapshot_export(
                block_num,
                &snap_path.display().to_string(),
                total_rows,
            );
        }
    }

    // 9. Publish lock-minimal execution & profiler telemetry to the read-only monitor hub.
    let spill = ctx.ctrl.state().spillover_stats();
    ctx.telemetry.record_block(BlockTelemetryInput {
        block_num,
        block_id,
        producer: header_producer.to_string(),
        slot: detailed.outcome.slot,
        lib_num,
        transactions: detailed.outcome.transactions_applied,
        actions: detailed.outcome.actions_executed,
        qc_verified: detailed.qc_verified,
        strong_qc: received_qc.is_some_and(antelope_primitives::Qc::is_strong),
        finalizer_policy_gen,
        reversible_depth: detailed.outcome.reversible_depth,
        raw_bytes: raw_bytes_len,
        profile: detailed.profile,
        wasm_cache: ctx.ctrl.wasm_cache_stats(),
        live_overlay_bytes: spill.live_overlay_bytes,
        peak_live_overlay_bytes: spill.peak_live_overlay_bytes,
        spilled_blocks: spill.blocks_spilled_to_wal,
        fork_db_entries: ctx.fork_db.len(),
        mempool_len: ctx.mempool.len(),
        mempool_bytes: ctx.mempool.total_bytes(),
        produced_locally,
        action_samples: detailed.action_samples,
    });

    Ok((detailed.outcome, emitted_votes))
}

fn replay_saved_old_branch_with_qc_proofs<B: FinalizedBackend>(
    ctx: &mut WriterContext<B>,
    saved_old_branch: &[Vec<u8>],
) {
    for old_raw in saved_old_branch {
        let old_qc_proof = SignedBlock::from_fc_bytes(old_raw).ok().and_then(|sb| {
            let prev_id = sb.signed_header.header.previous;
            let qc = extract_qc_from_signed_block(&sb)?;
            ctx.fork_tree.matching_verified_qc_proof(&prev_id, &qc)
        });
        let _ = ctx
            .ctrl
            .apply_block_detailed_with_verified_qc(old_raw, old_qc_proof.as_ref());
    }
}

/// A block whose `previous` is not in the fork tree. Typed so the P2P sync loop can tell "the peer
/// is on another branch than our reversible head" apart from a block that failed validation.
#[derive(Debug, thiserror::Error)]
#[error(
    "unlinkable block #{block_num} ({block_id}): previous {prev_id} not in fork tree (head=#{head_block_num})"
)]
pub(crate) struct UnlinkableBlockError {
    pub block_num: u32,
    pub block_id: Checksum256,
    pub prev_id: Checksum256,
    pub head_block_num: u32,
}

fn apply_block_in_writer<B: FinalizedBackend>(
    ctx: &mut WriterContext<B>,
    raw_signed_block: Vec<u8>,
    parsed_block: Option<SignedBlock>,
    pre_recovered: Option<PreRecoveredBlock>,
) -> Result<WriterBlockApplyResult> {
    ensure_writer_not_halted(ctx)?;
    let parsed = match parsed_block {
        Some(sb) => sb,
        None => SignedBlock::from_fc_bytes(&raw_signed_block)
            .map_err(|e| anyhow!("failed decoding SignedBlock: {e}"))?,
    };
    let block_id = parsed
        .signed_header
        .header
        .block_id()
        .map_err(|e| anyhow!("failed computing block_id: {e}"))?;
    let prev_id = parsed.signed_header.header.previous;
    let received_qc = extract_qc_from_signed_block(&parsed);

    if ctx.fork_tree.contains(&block_id) {
        let head = ctx.ctrl.head();
        return Ok(WriterBlockApplyResult {
            outcome: BlockApplyOutcome {
                block_num: head.block_num,
                block_id: head.block_id,
                slot: head.slot,
                action_mroot: Checksum256::ZERO,
                finality_mroot_claim: None,
                last_irreversible_block_num: head.last_irreversible_block_num,
                transactions_applied: 0,
                actions_executed: 0,
                reversible_depth: ctx.ctrl.reversible_history_len() as u32,
            },
            applied_block_id: block_id,
            newly_applied: false,
            emitted_votes: Vec::new(),
        });
    }

    // Fast path: direct linear extension of current canonical head.
    if prev_id == ctx.ctrl.head().block_id {
        let qc_proof_match = received_qc.as_ref().and_then(|qc| {
            ctx.fork_tree
                .matching_verified_qc_proof_with_kind(&prev_id, qc)
        });
        if received_qc.is_some() && !ctx.replaying_startup_fork_db {
            ctx.fast_path_counters
                .record_qc_lookup(parsed.block_num(), qc_proof_match.as_ref().map(|(_, k)| *k));
        }
        let qc_proof = qc_proof_match.map(|(proof, _)| proof);
        let detailed = ctx
            .ctrl
            .apply_signed_block_with_sink_and_hints(
                &parsed,
                &raw_signed_block,
                None,
                qc_proof.as_ref(),
                pre_recovered.as_ref(),
            )
            .with_context(|| {
                format!(
                    "consensus validation failed after head #{}",
                    ctx.ctrl.head().block_num
                )
            })?;
        let hs_snap = ctx.ctrl.header_state().clone();
        let valid_snap = ctx.ctrl.valid_state().clone();
        let effective_qc_proof = qc_proof.as_ref().or_else(|| {
            pre_recovered
                .as_ref()
                .and_then(PreRecoveredBlock::verified_qc)
        });
        let side_effects = SideEffectDetailed::from_owned(
            detailed,
            ctx.ship_writer.is_some(),
            ctx.ship_trace_history,
            ctx.ship_chain_state_history,
            ctx.ship_finality_data_history,
            ctx.monitor_enabled,
        );
        let (outcome, emitted_votes) = record_canonical_block_side_effects(
            ctx,
            side_effects,
            hs_snap,
            valid_snap,
            prev_id,
            raw_signed_block,
            received_qc.as_ref(),
            effective_qc_proof,
            false,
        )?;
        return Ok(WriterBlockApplyResult {
            outcome,
            applied_block_id: block_id,
            newly_applied: true,
            emitted_votes,
        });
    }

    // Multi-branch path: validate off-head Savanna block and switch forks if superior & not SB-05 locked.
    if !ctx.fork_tree.contains(&prev_id) {
        return Err(UnlinkableBlockError {
            block_num: parsed.block_num(),
            block_id,
            prev_id,
            head_block_num: ctx.ctrl.head().block_num,
        }
        .into());
    }

    let ctrl_ref = &ctx.ctrl;
    let insert_result = ctx.fork_tree.insert_fork_candidate_checked(
        raw_signed_block,
        &ctx.timing,
        |parent_slot, cur_activated, new_features| {
            ctrl_ref.validate_header_activations_at(parent_slot, cur_activated, new_features)
        },
    );
    publish_fork_tree_telemetry(ctx);
    let (branch_outcome, drained) = insert_result?;
    let mut emitted_votes: Vec<WireVoteMessage> =
        drained.iter().map(finality_vote_to_wire).collect();

    match branch_outcome {
        BranchInsertOutcome::Duplicate => {
            let head = ctx.ctrl.head();
            Ok(WriterBlockApplyResult {
                outcome: BlockApplyOutcome {
                    block_num: head.block_num,
                    block_id: head.block_id,
                    slot: head.slot,
                    action_mroot: Checksum256::ZERO,
                    finality_mroot_claim: None,
                    last_irreversible_block_num: head.last_irreversible_block_num,
                    transactions_applied: 0,
                    actions_executed: 0,
                    reversible_depth: ctx.ctrl.reversible_history_len() as u32,
                },
                applied_block_id: block_id,
                newly_applied: false,
                emitted_votes,
            })
        }
        BranchInsertOutcome::AddedNonHead {
            locked_out_by_sb05, ..
        } => {
            // Spring `controller.cpp:4318-4324`: fast-forward FSI from verified strong QCs even on
            // accepted non-head blocks before our first local vote after startup.
            if let (Some(qc), Some(pool)) = (received_qc.as_ref(), ctx.finalizer_pool.as_mut())
                && qc.is_strong()
                && let Some(target_hs) = ctx.fork_tree.find_ancestor_by_num(&block_id, qc.block_num)
            {
                let _ = pool.maybe_update_fsi_from_block_qc(qc, target_hs)?;
            }
            let head = ctx.ctrl.head();
            Ok(WriterBlockApplyResult {
                outcome: BlockApplyOutcome {
                    block_num: head.block_num,
                    block_id: head.block_id,
                    slot: head.slot,
                    action_mroot: Checksum256::ZERO,
                    finality_mroot_claim: None,
                    last_irreversible_block_num: head.last_irreversible_block_num,
                    transactions_applied: 0,
                    actions_executed: 0,
                    reversible_depth: ctx.ctrl.reversible_history_len() as u32,
                },
                applied_block_id: block_id,
                // Never relay blocks locked out by SB-05; non-locked-out candidates already passed
                // body integrity (`transaction_mroot`), header/producer/QC & feature validation.
                newly_applied: !locked_out_by_sb05,
                emitted_votes,
            })
        }
        BranchInsertOutcome::SwitchRequired {
            pop_count,
            apply_branch,
            common_ancestor_id,
            ..
        } => {
            // Pre-flight check BEFORE mutating `ctx.ctrl` so a missing raw block or irreversible
            // boundary can NEVER leave `ctrl` partially popped.
            if pop_count > ctx.ctrl.reversible_history_len() {
                ctx.fork_tree.remove_branch(&block_id);
                bail!(
                    "cannot pop {pop_count} blocks (only {} reversible blocks available)",
                    ctx.ctrl.reversible_history_len()
                );
            }
            let old_head_id = ctx.ctrl.head().block_id;
            let pre_switch_lib = ctx.ctrl.head().last_irreversible_block_num;
            let common_ancestor_slot = ctx
                .fork_tree
                .header_state(&common_ancestor_id)
                .map(SavannaBlockHeaderState::timestamp);
            let mut saved_old_branch: Vec<Vec<u8>> = Vec::with_capacity(pop_count);
            let mut saved_old_ids: Vec<Checksum256> = Vec::with_capacity(pop_count);
            let mut saved_old_meta: Vec<(Checksum256, String, BlockSlot)> =
                Vec::with_capacity(pop_count);
            {
                let mut cur_id = old_head_id;
                for _ in 0..pop_count {
                    let raw = reversible_raw_block_for_pop(&ctx.fork_db, &cur_id, || {
                        ctx.fork_tree
                            .raw_signed_block(&cur_id)
                            .map(<[u8]>::to_vec)
                            .or_else(|| ctx.provider.get_raw_block_by_id(&cur_id))
                    })
                    .ok_or_else(|| {
                        anyhow!(
                            "missing raw bytes for canonical block {cur_id} required for atomic fork switch"
                        )
                    })?;
                    let parsed_old = SignedBlock::from_fc_bytes(&raw).map_err(|e| {
                        anyhow!("decode canonical block {cur_id} for rollback: {e}")
                    })?;
                    saved_old_ids.push(cur_id);
                    saved_old_meta.push((
                        cur_id,
                        parsed_old.signed_header.header.producer.to_string(),
                        parsed_old.signed_header.header.timestamp,
                    ));
                    cur_id = parsed_old.signed_header.header.previous;
                    saved_old_branch.push(raw);
                }
            }
            saved_old_branch.reverse();

            // Pop the old canonical branch from `ctx.ctrl` (now guaranteed reversible & backed up).
            let mut popped_actual = 0usize;
            for _ in 0..pop_count {
                match ctx.ctrl.pop_head_block() {
                    Ok(Some(_)) => popped_actual += 1,
                    Ok(None) | Err(_) => {
                        // Restore any already-popped blocks so `ctx.ctrl` never stays truncated.
                        let start_idx = pop_count.saturating_sub(popped_actual);
                        replay_saved_old_branch_with_qc_proofs(ctx, &saved_old_branch[start_idx..]);
                        ctx.fork_tree.remove_branch(&block_id);
                        bail!("failed popping reversible canonical branch during fork switch");
                    }
                }
            }

            // Execute the entire candidate branch strictly in `ctx.ctrl` FIRST, snapshotting each
            // block's exact `(header_state, valid_state)` so `provider`/`fork_db`/`ship_archive`/
            // `finalizers` are NEVER mutated on failure and multi-block switches publish exact
            // per-block state rather than the final tip's state.
            struct AppliedBranchBlock {
                detailed: DetailedBlockOutcome,
                header_state: SavannaBlockHeaderState,
                valid_state: SavannaValidState,
                prev_id: Checksum256,
                raw_signed_block: Vec<u8>,
                received_qc: Option<antelope_primitives::Qc>,
                received_qc_proof: Option<VerifiedQcProof>,
            }
            let mut applied_entries: Vec<AppliedBranchBlock> =
                Vec::with_capacity(apply_branch.len());
            let mut failed_branch_block_id: Option<Checksum256> = None;
            let mut switch_err: Option<anyhow::Error> = None;

            for raw_branch_blk in apply_branch {
                let b_parsed = match SignedBlock::from_fc_bytes(&raw_branch_blk) {
                    Ok(b) => b,
                    Err(e) => {
                        failed_branch_block_id = Some(block_id);
                        switch_err = Some(anyhow!("decode switch branch block: {e}"));
                        break;
                    }
                };
                let b_id = b_parsed.signed_header.header.block_id().unwrap_or(block_id);
                let b_prev = b_parsed.signed_header.header.previous;
                let b_qc = extract_qc_from_signed_block(&b_parsed);
                let b_qc_proof_match = b_qc.as_ref().and_then(|qc| {
                    ctx.fork_tree
                        .matching_verified_qc_proof_with_kind(&b_prev, qc)
                });
                if b_qc.is_some() && !ctx.replaying_startup_fork_db {
                    ctx.fast_path_counters.record_qc_lookup(
                        b_parsed.block_num(),
                        b_qc_proof_match.as_ref().map(|(_, k)| *k),
                    );
                }
                let b_qc_proof = b_qc_proof_match.map(|(proof, _)| proof);
                let b_pre_recovered = pre_recovered
                    .as_ref()
                    .filter(|pre| pre.block_id() == Some(b_id));
                match ctx.ctrl.apply_signed_block_with_sink_and_hints(
                    &b_parsed,
                    &raw_branch_blk,
                    None,
                    b_qc_proof.as_ref(),
                    b_pre_recovered,
                ) {
                    Ok(detailed) => {
                        applied_entries.push(AppliedBranchBlock {
                            detailed,
                            header_state: ctx.ctrl.header_state().clone(),
                            valid_state: ctx.ctrl.valid_state().clone(),
                            prev_id: b_prev,
                            raw_signed_block: raw_branch_blk,
                            received_qc: b_qc,
                            received_qc_proof: b_qc_proof,
                        });
                    }
                    Err(e) => {
                        // Prune the exact failing ancestor (and all descendants), matching
                        // Spring `controller.cpp:4596` (`fork_db.remove((*ritr)->id())`).
                        failed_branch_block_id = Some(b_id);
                        switch_err = Some(anyhow!("fork switch block execution failed: {e}"));
                        break;
                    }
                }
            }

            if let Some(err) = switch_err {
                let prune_id = failed_branch_block_id.unwrap_or(block_id);
                if ctx.ctrl.head().last_irreversible_block_num == pre_switch_lib {
                    // Clean atomic rollback: no block advanced LIB and no external side effects
                    // have been published yet.
                    for _ in 0..applied_entries.len() {
                        let _ = ctx.ctrl.pop_head_block();
                    }
                    replay_saved_old_branch_with_qc_proofs(ctx, &saved_old_branch);
                    if let Ok(mut guard) = ctx.latest_header_state.write() {
                        *guard = Arc::new(ctx.ctrl.header_state().clone());
                    }
                    ctx.fork_tree.set_canonical_head_id(old_head_id);
                    ctx.fork_tree.remove_branch(&prune_id);
                } else {
                    // An earlier valid prefix legitimately finalized (advanced LIB), so it cannot
                    // be popped; remove abandoned old-branch entries from `fork_db`, publish exact
                    // per-block side effects for that valid prefix, gossip any signed/persisted
                    // BLS votes immediately so they are never dropped, re-queue abandoned user
                    // txs, and prune only the failing suffix.
                    let mut removed_any = false;
                    for abandoned_id in &saved_old_ids {
                        removed_any |= ctx.fork_db.remove(abandoned_id);
                    }
                    if removed_any {
                        let _ = ctx.fork_db.persist();
                    }
                    ctx.telemetry
                        .record_fork_switch_rollback(&saved_old_meta, common_ancestor_slot);
                    if let (Some(archive), Some(first_entry)) =
                        (ctx.ship_archive.as_ref(), applied_entries.first())
                    {
                        let from_bn = first_entry.detailed.outcome.block_num;
                        if let Err(ship_err) = archive.truncate_from(from_bn) {
                            tracing::warn!(
                                from_block_num = from_bn,
                                error = %ship_err,
                                "failed truncating SHiP archive during partial fork switch"
                            );
                        }
                    }
                    for entry in applied_entries {
                        let side_effects = SideEffectDetailed::from_owned(
                            entry.detailed,
                            ctx.ship_writer.is_some(),
                            ctx.ship_trace_history,
                            ctx.ship_chain_state_history,
                            ctx.ship_finality_data_history,
                            ctx.monitor_enabled,
                        );
                        if let Ok((_, votes)) = record_canonical_block_side_effects(
                            ctx,
                            side_effects,
                            entry.header_state,
                            entry.valid_state,
                            entry.prev_id,
                            entry.raw_signed_block,
                            entry.received_qc.as_ref(),
                            entry.received_qc_proof.as_ref(),
                            false,
                        ) {
                            emitted_votes.extend(votes);
                        }
                    }
                    for vote in &emitted_votes {
                        ctx.gossip.broadcast_vote(vote);
                    }
                    let head_sec = (ctx
                        .timing
                        .slot_to_timestamp_us(ctx.ctrl.head().slot)
                        .unwrap_or(0)
                        / 1_000_000) as u32;
                    for old_raw in &saved_old_branch {
                        ctx.mempool.reinsert_from_popped_block(old_raw, head_sec);
                    }
                    ctx.fork_tree.remove_branch(&prune_id);
                }
                return Err(err);
            }

            // Remove abandoned popped canonical blocks from `fork_db` BEFORE publishing new branch
            // entries so abandoned fork blocks can never pollute `fork_db` or `BlockLog`.
            let mut removed_any = false;
            for abandoned_id in &saved_old_ids {
                removed_any |= ctx.fork_db.remove(abandoned_id);
            }
            if removed_any {
                let _ = ctx.fork_db.persist();
            }

            ctx.telemetry
                .record_fork_switch_rollback(&saved_old_meta, common_ancestor_slot);
            if let (Some(archive), Some(first_entry)) =
                (ctx.ship_archive.as_ref(), applied_entries.first())
            {
                let from_bn = first_entry.detailed.outcome.block_num;
                if let Err(ship_err) = archive.truncate_from(from_bn) {
                    tracing::warn!(
                        from_block_num = from_bn,
                        error = %ship_err,
                        "failed truncating SHiP archive during fork switch"
                    );
                }
            }
            let mut last_outcome: Option<BlockApplyOutcome> = None;
            for entry in applied_entries {
                let side_effects = SideEffectDetailed::from_owned(
                    entry.detailed,
                    ctx.ship_writer.is_some(),
                    ctx.ship_trace_history,
                    ctx.ship_chain_state_history,
                    ctx.ship_finality_data_history,
                    ctx.monitor_enabled,
                );
                let (outcome, votes) = record_canonical_block_side_effects(
                    ctx,
                    side_effects,
                    entry.header_state,
                    entry.valid_state,
                    entry.prev_id,
                    entry.raw_signed_block,
                    entry.received_qc.as_ref(),
                    entry.received_qc_proof.as_ref(),
                    false,
                )?;
                emitted_votes.extend(votes);
                last_outcome = Some(outcome);
            }
            if let Some(ref out) = last_outcome {
                ctx.telemetry
                    .record_fork_switch(pop_count, out.block_num, out.block_id);
            }
            // Immediately persist fork_db.dat across canonical fork switches.
            let _ = ctx.fork_db.persist();

            // Re-queue user transactions from popped abandoned blocks into the mempool.
            let head_sec = (ctx
                .timing
                .slot_to_timestamp_us(ctx.ctrl.head().slot)
                .unwrap_or(0)
                / 1_000_000) as u32;
            for old_raw in &saved_old_branch {
                ctx.mempool.reinsert_from_popped_block(old_raw, head_sec);
            }

            Ok(WriterBlockApplyResult {
                outcome: last_outcome.expect("non-empty apply_branch produced outcome"),
                applied_block_id: block_id,
                newly_applied: true,
                emitted_votes,
            })
        }
    }
}

/// Maximum blocks a producer may trail any connected P2P peer before suppressing local
/// wall-clock block production (prevents forking onto a stale head during catch-up or load lag).
const STALE_PRODUCTION_MAX_PEER_LAG_BLOCKS: u32 = 2;

/// Maximum head age (µs) required before cold-start production enables on a live chain (`15 s`,
/// matching `vote_only_when_live`).
const STARTUP_LIVE_HEAD_MAX_AGE_US: i64 = 15_000_000;

/// Hard maximum head age (µs) even after a node previously reached live sync (`30 s`, tolerating
/// up to 4–5 consecutive offline BPs while blocking stale-fork production if stalled/partitioned).
const STALE_PRODUCTION_HARD_MAX_HEAD_AGE_US: i64 = 30_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StaleProductionBlockReason {
    ReplayingForkDb,
    BehindPeers {
        head_block_num: u32,
        max_peer_head: u32,
    },
    AwaitingInitialLiveSync {
        head_age_ms: i64,
    },
    HeadTooOld {
        head_age_ms: i64,
    },
}

fn evaluate_stale_production_gate(
    enable_stale_production: bool,
    replaying_startup_fork_db: bool,
    synced_to_live: &mut bool,
    head_block_num: u32,
    head_slot_us: i64,
    now_us: i64,
    max_connected_peer_head: u32,
) -> Option<StaleProductionBlockReason> {
    if enable_stale_production {
        *synced_to_live = true;
        return None;
    }
    if replaying_startup_fork_db {
        return Some(StaleProductionBlockReason::ReplayingForkDb);
    }
    if max_connected_peer_head > head_block_num.saturating_add(STALE_PRODUCTION_MAX_PEER_LAG_BLOCKS)
    {
        return Some(StaleProductionBlockReason::BehindPeers {
            head_block_num,
            max_peer_head: max_connected_peer_head,
        });
    }
    let head_age_us = now_us.saturating_sub(head_slot_us);
    if !*synced_to_live {
        if head_age_us > STARTUP_LIVE_HEAD_MAX_AGE_US {
            return Some(StaleProductionBlockReason::AwaitingInitialLiveSync {
                head_age_ms: head_age_us / 1_000,
            });
        }
        *synced_to_live = true;
    } else if head_age_us > STALE_PRODUCTION_HARD_MAX_HEAD_AGE_US {
        return Some(StaleProductionBlockReason::HeadTooOld {
            head_age_ms: head_age_us / 1_000,
        });
    }
    None
}

#[cfg(test)]
mod stale_production_gate_tests {
    use super::{
        STALE_PRODUCTION_HARD_MAX_HEAD_AGE_US, STARTUP_LIVE_HEAD_MAX_AGE_US,
        StaleProductionBlockReason, evaluate_stale_production_gate,
    };

    #[test]
    fn blocks_production_on_40_min_stale_head_and_when_trailing_peers() {
        let now_us = 1_800_000_000_000_000i64;
        let stale_40m = now_us - 40 * 60 * 1_000_000;
        let mut synced = false;

        // Cold-start 40m behind with peer far ahead -> BehindPeers.
        assert_eq!(
            evaluate_stale_production_gate(
                false,
                false,
                &mut synced,
                1_000,
                stale_40m,
                now_us,
                13_000
            ),
            Some(StaleProductionBlockReason::BehindPeers {
                head_block_num: 1_000,
                max_peer_head: 13_000,
            })
        );
        assert!(!synced);

        // Cold-start 40m behind with no peers -> AwaitingInitialLiveSync.
        assert_eq!(
            evaluate_stale_production_gate(false, false, &mut synced, 1_000, stale_40m, now_us, 0),
            Some(StaleProductionBlockReason::AwaitingInitialLiveSync {
                head_age_ms: 40 * 60 * 1_000,
            })
        );
        assert!(!synced);
    }

    #[test]
    fn latches_live_sync_tolerates_offline_bps_and_blocks_load_lag() {
        let now_us = 1_800_000_000_000_000i64;
        let mut synced = false;

        // Caught up within 1s and within 2-block gossip tolerance -> latches synced & allows production.
        assert_eq!(
            evaluate_stale_production_gate(
                false,
                false,
                &mut synced,
                5_000,
                now_us - 1_000_000,
                now_us,
                5_002,
            ),
            None
        );
        assert!(synced);

        // 4 consecutive offline BPs (24s gap, no peer ahead) -> allowed once synced_to_live.
        assert_eq!(
            evaluate_stale_production_gate(
                false,
                false,
                &mut synced,
                5_000,
                now_us - 24_000_000,
                now_us,
                5_000,
            ),
            None
        );

        // Fell 3 blocks behind peer under load -> immediately suppressed!
        assert_eq!(
            evaluate_stale_production_gate(
                false,
                false,
                &mut synced,
                5_000,
                now_us - 1_000_000,
                now_us,
                5_003,
            ),
            Some(StaleProductionBlockReason::BehindPeers {
                head_block_num: 5_000,
                max_peer_head: 5_003,
            })
        );

        // Partitioned/stalled beyond 30s hard cap -> HeadTooOld.
        assert_eq!(
            evaluate_stale_production_gate(
                false,
                false,
                &mut synced,
                5_000,
                now_us - (STALE_PRODUCTION_HARD_MAX_HEAD_AGE_US + 1_000_000),
                now_us,
                5_000,
            ),
            Some(StaleProductionBlockReason::HeadTooOld {
                head_age_ms: 31_000
            })
        );

        // Explicit enable_stale_production=true overrides all stale/lag checks.
        let mut dev_synced = false;
        assert_eq!(
            evaluate_stale_production_gate(
                true,
                false,
                &mut dev_synced,
                10,
                now_us - (STARTUP_LIVE_HEAD_MAX_AGE_US * 100),
                now_us,
                99_999,
            ),
            None
        );
        assert!(dev_synced);
    }
}

/// Edge of the reversible-depth ("finality stalled") alert for one canonical block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReversibleDepthAlert {
    /// Nothing new to report.
    Quiet,
    /// Depth reached the threshold, or grew by another threshold since the last warning.
    Warn,
    /// Depth fell back below the threshold after an alert.
    Recovered,
}

/// Steps the reversible-depth alert: warns when `depth` first reaches `threshold`, again each
/// time it grows by another `threshold` blocks, and reports recovery once it drops below
/// `threshold`. Returns the new "warned at" depth (`0` = not alerting) and the edge to log.
fn reversible_depth_alert_step(
    warned_at: u32,
    depth: u32,
    threshold: u32,
) -> (u32, ReversibleDepthAlert) {
    if threshold == 0 {
        return (0, ReversibleDepthAlert::Quiet);
    }
    if depth >= threshold {
        if warned_at == 0 || depth >= warned_at.saturating_add(threshold) {
            return (depth, ReversibleDepthAlert::Warn);
        }
        return (warned_at, ReversibleDepthAlert::Quiet);
    }
    if warned_at != 0 {
        return (0, ReversibleDepthAlert::Recovered);
    }
    (0, ReversibleDepthAlert::Quiet)
}

/// Publishes the fork tree's canonical / non-canonical split to monitor telemetry.
fn publish_fork_tree_telemetry<B: FinalizedBackend>(ctx: &WriterContext<B>) {
    let usage = ctx.fork_tree.usage();
    ctx.telemetry.set_fork_tree(ForkTreeView {
        canonical_blocks: usage.canonical_nodes,
        noncanonical_blocks: usage.noncanonical_nodes,
        noncanonical_bytes: usage.noncanonical_raw_bytes,
        evicted_total: usage.evicted_total,
        rejected_total: usage.rejected_total,
    });
}

/// Evaluates the reversible-depth alert after a canonical block, logging a warning (and a monitor
/// event) when finality looks stalled and mirroring the alert into monitor telemetry. The node
/// keeps validating and following the canonical chain however deep it gets (PRR-053).
fn update_reversible_depth_alert<B: FinalizedBackend>(
    ctx: &mut WriterContext<B>,
    head_block_num: u32,
    lib_block_num: u32,
) {
    let depth = head_block_num.saturating_sub(lib_block_num);
    let (warned_at, edge) = reversible_depth_alert_step(
        ctx.reversible_depth_warned_at,
        depth,
        REVERSIBLE_DEPTH_WARN_BLOCKS,
    );
    ctx.reversible_depth_warned_at = warned_at;
    match edge {
        ReversibleDepthAlert::Quiet => {}
        ReversibleDepthAlert::Warn => {
            ctx.telemetry.set_reversible_depth_alert(true);
            let usage = ctx.fork_tree.usage();
            let msg = format!(
                "finality stalled: {depth} reversible blocks between LIB #{lib_block_num} and head #{head_block_num} (warning threshold {REVERSIBLE_DEPTH_WARN_BLOCKS}); still following the canonical chain ({} canonical / {} non-canonical fork tree blocks)",
                usage.canonical_nodes, usage.noncanonical_nodes
            );
            tracing::warn!("CHAIN  {msg}");
            ctx.telemetry.record_event("warn", "chain", msg);
        }
        ReversibleDepthAlert::Recovered => {
            ctx.telemetry.set_reversible_depth_alert(false);
            let msg = format!(
                "finality recovered: {depth} reversible blocks between LIB #{lib_block_num} and head #{head_block_num}"
            );
            tracing::info!("CHAIN  {msg}");
            ctx.telemetry.record_event("info", "chain", msg);
        }
    }
}

/// `true` when Spring's `max-reversible-blocks` rule forbids producing on top of `head`:
/// `max_reversible_blocks > 0 && head - LIB > max_reversible_blocks`.
fn max_reversible_production_blocked(
    max_reversible_blocks: u32,
    head_block_num: u32,
    lib_block_num: u32,
) -> bool {
    max_reversible_blocks > 0
        && head_block_num.saturating_sub(lib_block_num) > max_reversible_blocks
}

/// Evaluates the `max_reversible_blocks` production gate, edge-logging transitions and
/// mirroring the state into monitor telemetry. Returns `true` while production must pause.
fn update_max_reversible_production_gate<B: FinalizedBackend>(
    ctx: &mut WriterContext<B>,
    head_block_num: u32,
    lib_block_num: u32,
) -> bool {
    let blocked =
        max_reversible_production_blocked(ctx.max_reversible_blocks, head_block_num, lib_block_num);
    if blocked != ctx.production_paused_max_reversible {
        ctx.production_paused_max_reversible = blocked;
        ctx.telemetry.set_production_paused_max_reversible(blocked);
        let reversible = head_block_num.saturating_sub(lib_block_num);
        if blocked {
            let msg = format!(
                "not producing blocks: max_reversible_blocks {} reached (head #{head_block_num}, lib #{lib_block_num}, {reversible} reversible); still validating incoming blocks",
                ctx.max_reversible_blocks
            );
            tracing::error!("PROD   {msg}");
            ctx.telemetry.record_event("error", "producer", msg);
        } else {
            let msg = format!(
                "resuming block production: head - LIB = {reversible} is within max_reversible_blocks {}",
                ctx.max_reversible_blocks
            );
            tracing::info!("PROD   {msg}");
            ctx.telemetry.record_event("info", "producer", msg);
        }
    }
    blocked
}

fn produce_block_in_writer<B: FinalizedBackend>(
    ctx: &mut WriterContext<B>,
    explicit_slot: Option<BlockSlot>,
) -> Result<Option<(ProducedBlockOutcome, Vec<WireVoteMessage>)>> {
    ensure_writer_not_halted(ctx)?;
    if ctx.paused || ctx.producer_names.is_empty() || !ctx.ha_gate.is_signing_allowed_now() {
        maybe_finish_armed_drain_on_idle(ctx, explicit_slot);
        return Ok(None);
    }

    let head = ctx.ctrl.head();
    // Spring `max-reversible-blocks` (PRR-052): pause *production* (never validation) while the
    // unfinalized window `head - LIB` exceeds the cap, so a producer does not keep extending a
    // chain that cannot finalize. Incoming blocks, including the QC that restores finality,
    // are still applied.
    if update_max_reversible_production_gate(ctx, head.block_num, head.last_irreversible_block_num)
    {
        maybe_finish_armed_drain_on_idle(ctx, explicit_slot);
        return Ok(None);
    }
    let target_slot = match explicit_slot {
        Some(slot) => slot,
        None => {
            let Some(slot) = next_production_slot(
                current_unix_us(),
                head.slot,
                &ctx.timing,
                &ctx.runtime_options,
            ) else {
                maybe_finish_armed_drain_on_idle(ctx, None);
                return Ok(None);
            };
            slot
        }
    };
    if target_slot <= head.slot {
        maybe_finish_armed_drain_on_idle(ctx, explicit_slot);
        return Ok(None);
    }

    let scheduled = scheduled_producer_at(ctx.ctrl.header_state(), target_slot, &ctx.timing)
        .context("failed resolving scheduled producer for target slot")?;
    if !ctx.producer_names.contains(&scheduled) {
        maybe_finish_armed_drain_on_idle(ctx, explicit_slot);
        return Ok(None);
    }

    // Honor `max_irreversible_block_age` and stale-head sync gate in wall-clock production mode.
    if explicit_slot.is_none() {
        let now_us = current_unix_us();
        let head_slot_us = ctx.timing.slot_to_timestamp_us(head.slot).unwrap_or(0);
        let max_peer_head = ctx.telemetry.max_connected_peer_head();
        if let Some(reason) = evaluate_stale_production_gate(
            ctx.enable_stale_production,
            ctx.replaying_startup_fork_db,
            &mut ctx.synced_to_live,
            head.block_num,
            head_slot_us,
            now_us,
            max_peer_head,
        ) {
            let should_log = ctx
                .last_stale_prod_warn
                .is_none_or(|t| t.elapsed() >= Duration::from_secs(5));
            if should_log {
                ctx.last_stale_prod_warn = Some(Instant::now());
                tracing::warn!(
                    "PROD   suppressed stale-head production for {scheduled} at head #{}: {reason:?} (set [producer].enable_stale_production = true to override)",
                    head.block_num
                );
            }
            maybe_finish_armed_drain_on_idle(ctx, None);
            return Ok(None);
        }
        if ctx.runtime_options.max_irreversible_block_age >= 0 {
            let lib_ts_us = ctx
                .timing
                .slot_to_timestamp_us(ctx.ctrl.header_state().core().last_final_block_timestamp())
                .unwrap_or(0);
            let age_sec = (now_us.saturating_sub(lib_ts_us)) / 1_000_000;
            if age_sec > i64::from(ctx.runtime_options.max_irreversible_block_age) {
                maybe_finish_armed_drain_on_idle(ctx, None);
                return Ok(None);
            }
        }
    }

    let (qc, qc_proof) = match ctx.fork_tree.best_qc_for_parent_with_proof(&head.block_id) {
        Some((qc, proof)) => (Some(qc), proof),
        None => (None, None),
    };
    let slot_sec = (ctx
        .timing
        .slot_to_timestamp_us(target_slot)
        .unwrap_or_else(|_| i64::from(current_unix_sec()) * 1_000_000)
        / 1_000_000) as u32;
    let (candidates, pre_recovered_txs) = ctx
        .mempool
        .snapshot_candidates_with_pre_recovered(512, slot_sec);
    if !pre_recovered_txs.is_empty() {
        ctx.fast_path_counters
            .prerecover_mempool_hints_supplied
            .fetch_add(pre_recovered_txs.len() as u64, Ordering::Relaxed);
    }

    let effort_pct = if is_last_block_of_round(target_slot, &ctx.timing) {
        ctx.runtime_options.last_block_cpu_effort_percent
    } else {
        ctx.runtime_options.cpu_effort_percent
    }
    .clamp(1, 100);
    let block_cpu_limit = ctx
        .ctrl
        .state()
        .get_global_property()?
        .map_or(200_000u64, |g| {
            u64::from(g.configuration.max_block_cpu_usage)
        });
    let max_block_cpu_budget_us = Some((block_cpu_limit * u64::from(effort_pct)) / 100);
    let max_transaction_time_us = (ctx.runtime_options.max_transaction_time > 0)
        .then_some((ctx.runtime_options.max_transaction_time as u64).saturating_mul(1_000));
    let production_deadline = explicit_slot.is_none().then(|| {
        let budget_ms = (ctx.timing.block_interval_ms * u64::from(effort_pct) / 100).max(50);
        Instant::now() + Duration::from_millis(budget_ms)
    });

    // Prune any already-activated digests (e.g., activated by another producer) BEFORE calling
    // `produce_block` so a peer-activated scheduled feature never stalls local production.
    if !ctx.scheduled_features.is_empty() {
        let ctrl_ref = &ctx.ctrl;
        ctx.scheduled_features
            .retain(|d| !ctrl_ref.is_feature_digest_activated(d));
    }
    let additional_features = ctx.scheduled_features.clone();
    let prev_id = head.block_id;
    let produced = ctx.ctrl.produce_block_with_pre_recovered(
        ProduceBlockRequest {
            slot: target_slot,
            expected_producer: Some(scheduled),
            qc: qc.clone(),
            qc_proof: qc_proof.clone(),
            candidate_transactions: candidates,
            additional_protocol_feature_activations: additional_features.clone(),
            max_block_cpu_budget_us,
            max_transaction_time_us,
            production_deadline,
        },
        &pre_recovered_txs,
        &ctx.key_store,
        None,
    )?;

    if !additional_features.is_empty() {
        let activated = ctx.ctrl.header_state().activated_protocol_features();
        ctx.scheduled_features.retain(|d| !activated.contains(d));
    }

    let perm_rejected: Vec<Checksum256> = produced
        .rejected_transactions
        .iter()
        .filter(|r| r.permanent && r.trx_id != Checksum256::ZERO)
        .map(|r| r.trx_id)
        .collect();
    if !perm_rejected.is_empty() {
        ctx.mempool.evict_permanent(&perm_rejected);
    }

    let attached_qc = extract_qc_from_signed_block(&produced.signed_block);
    let attached_qc_proof = attached_qc.as_ref().and(qc_proof.as_ref());
    let hs_snap = ctx.ctrl.header_state().clone();
    let valid_snap = ctx.ctrl.valid_state().clone();
    let side_effects = SideEffectDetailed::from_borrowed(
        &produced.detailed,
        ctx.ship_writer.is_some(),
        ctx.ship_trace_history,
        ctx.ship_chain_state_history,
        ctx.ship_finality_data_history,
        ctx.monitor_enabled,
    );
    let (_, emitted_votes) = record_canonical_block_side_effects(
        ctx,
        side_effects,
        hs_snap,
        valid_snap,
        prev_id,
        produced.raw_signed_block.clone(),
        attached_qc.as_ref(),
        attached_qc_proof,
        true,
    )?;

    if ctx.drain_state == ProducerDrainState::Armed
        && is_last_block_of_round(target_slot, &ctx.timing)
    {
        trigger_drain_exit(
            ctx,
            Duration::from_millis(250),
            format!(
                "Graceful drain: completed final block #{} of round (slot {}); flushing and exiting",
                produced.detailed.outcome.block_num,
                target_slot.as_u32()
            ),
        );
    }
    if ctx.ha_handoff_armed.is_some()
        && is_last_block_of_round(target_slot, &ctx.timing)
        && let Some((target_id, _)) = ctx.ha_handoff_armed.take()
    {
        ctx.paused = true;
        ctx.finalizer_paused = true;
        ctx.ha_gate.revoke();
        let _ = ctx.ha_handoff_ready_tx.send(Some(target_id));
    }

    Ok(Some((produced, emitted_votes)))
}

fn build_producer_drain_status<B: FinalizedBackend>(
    ctx: &WriterContext<B>,
    explicit_now_slot: Option<BlockSlot>,
) -> ProducerDrainStatus {
    let now_slot =
        explicit_now_slot.unwrap_or_else(|| unix_us_to_slot(current_unix_us(), &ctx.timing));
    let window = compute_producer_window(
        ctx.ctrl.header_state(),
        &ctx.producer_names,
        now_slot,
        &ctx.timing,
    );
    let head = ctx.ctrl.head();
    ProducerDrainStatus {
        state: ctx.drain_state,
        producer_paused: ctx.paused,
        finalizer_paused: ctx.finalizer_paused,
        in_own_round: window.in_own_round,
        remaining_round_slots: window.remaining_round_slots,
        slots_until_own_round: window.slots_until_own_round,
        seconds_until_own_round: window.seconds_until_own_round,
        min_quiet_seconds: ctx.drain_min_quiet_seconds,
        head_block_num: head.block_num,
        lib_block_num: head.last_irreversible_block_num,
    }
}

fn trigger_drain_exit<B: FinalizedBackend>(
    ctx: &mut WriterContext<B>,
    grace: Duration,
    reason: String,
) {
    if ctx.drain_state == ProducerDrainState::Exiting {
        return;
    }
    ctx.paused = true;
    ctx.finalizer_paused = true;
    ctx.drain_state = ProducerDrainState::Exiting;
    eprintln!("DRAIN  {reason}");
    ctx.telemetry.record_event("info", "producer", reason);
    let _ = ctx.drain_trigger_tx.send(Some(grace));
}

fn handle_producer_drain_in_writer<B: FinalizedBackend>(
    ctx: &mut WriterContext<B>,
    req: &ProducerDrainRequest,
    explicit_now_slot: Option<BlockSlot>,
) -> ProducerDrainStatus {
    if req.cancel {
        if ctx.drain_state == ProducerDrainState::Armed {
            ctx.drain_state = ProducerDrainState::Idle;
            ctx.telemetry.record_event(
                "info",
                "producer",
                "Graceful producer drain canceled before shutdown".to_owned(),
            );
        }
        return build_producer_drain_status(ctx, explicit_now_slot);
    }

    if ctx.drain_state == ProducerDrainState::Exiting {
        return build_producer_drain_status(ctx, explicit_now_slot);
    }

    let min_quiet_seconds = req
        .min_quiet_seconds
        .unwrap_or(DEFAULT_DRAIN_MIN_QUIET_SECONDS);
    ctx.drain_min_quiet_seconds = min_quiet_seconds;

    let now_slot =
        explicit_now_slot.unwrap_or_else(|| unix_us_to_slot(current_unix_us(), &ctx.timing));
    let window = compute_producer_window(
        ctx.ctrl.header_state(),
        &ctx.producer_names,
        now_slot,
        &ctx.timing,
    );

    if is_safe_to_drain_now(ctx.paused, &window, min_quiet_seconds, &ctx.timing) {
        let reason = if ctx.paused {
            "producer paused".to_string()
        } else if let Some(secs) = window.seconds_until_own_round {
            format!("{secs:.1}s until next own round")
        } else {
            "not in active producer schedule".to_string()
        };
        trigger_drain_exit(
            ctx,
            Duration::from_millis(150),
            format!("Graceful drain: safe quiet window ({reason}); exiting cleanly"),
        );
    } else {
        ctx.drain_state = ProducerDrainState::Armed;
        let msg = if window.in_own_round {
            format!(
                "Graceful drain armed: finishing active round ({} slot(s) remaining) before exit",
                window.remaining_round_slots
            )
        } else {
            format!(
                "Graceful drain armed: own round starts in {:.1}s (< {}s quiet threshold); waiting for round end",
                window.seconds_until_own_round.unwrap_or(0.0),
                min_quiet_seconds
            )
        };
        eprintln!("DRAIN  {msg}");
        ctx.telemetry.record_event("info", "producer", msg);
    }

    build_producer_drain_status(ctx, explicit_now_slot)
}

fn maybe_finish_armed_drain_on_idle<B: FinalizedBackend>(
    ctx: &mut WriterContext<B>,
    explicit_now_slot: Option<BlockSlot>,
) {
    if let Some((ref target_id, min_quiet_seconds)) = ctx.ha_handoff_armed {
        let now_slot =
            explicit_now_slot.unwrap_or_else(|| unix_us_to_slot(current_unix_us(), &ctx.timing));
        let window = compute_producer_window(
            ctx.ctrl.header_state(),
            &ctx.producer_names,
            now_slot,
            &ctx.timing,
        );
        if is_safe_to_drain_now(ctx.paused, &window, min_quiet_seconds, &ctx.timing) {
            let tid = target_id.clone();
            ctx.ha_handoff_armed = None;
            ctx.paused = true;
            ctx.finalizer_paused = true;
            ctx.ha_gate.revoke();
            let _ = ctx.ha_handoff_ready_tx.send(Some(tid));
        }
    }
    if ctx.drain_state != ProducerDrainState::Armed {
        return;
    }
    let now_slot =
        explicit_now_slot.unwrap_or_else(|| unix_us_to_slot(current_unix_us(), &ctx.timing));
    let window = compute_producer_window(
        ctx.ctrl.header_state(),
        &ctx.producer_names,
        now_slot,
        &ctx.timing,
    );
    if is_safe_to_drain_now(
        ctx.paused,
        &window,
        ctx.drain_min_quiet_seconds,
        &ctx.timing,
    ) {
        let reason = if ctx.paused {
            "producer paused".to_string()
        } else if let Some(secs) = window.seconds_until_own_round {
            format!("{secs:.1}s until next own round")
        } else {
            "not in active producer schedule".to_string()
        };
        trigger_drain_exit(
            ctx,
            Duration::from_millis(200),
            format!("Graceful drain: entered safe quiet window ({reason}); exiting cleanly"),
        );
    }
}

struct ConnectedPeerGuard(Arc<AtomicUsize>);

impl ConnectedPeerGuard {
    fn acquire(counter: &Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        Self(Arc::clone(counter))
    }
}

impl Drop for ConnectedPeerGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_outbound_p2p_peer(
    peer_addr: String,
    chain_id: Checksum256,
    local_node_id: Checksum256,
    timeout: Duration,
    max_frame_bytes: usize,
    batch_size: u32,
    writer: WriterClient,
    gossip: GossipHub,
    connected_peers: Arc<AtomicUsize>,
    peer_registry: Arc<PeerRegistry>,
    suppress_tx_gossip: bool,
    isolated_cidrs: Arc<Vec<IpCidr>>,
    telemetry: Arc<TelemetryHub>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut backoff_ms: u64 = 250;
    let node_jitter_ms = u64::from(local_node_id.as_bytes()[0]).saturating_mul(7);
    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        telemetry.peer_connecting(&peer_addr);
        let res = run_outbound_p2p_session(
            &peer_addr,
            chain_id,
            local_node_id,
            timeout,
            max_frame_bytes,
            batch_size,
            &writer,
            &gossip,
            &connected_peers,
            &peer_registry,
            suppress_tx_gossip,
            &isolated_cidrs,
            &telemetry,
            &mut shutdown_rx,
        )
        .await;
        if *shutdown_rx.borrow() {
            break;
        }
        match res {
            Ok(()) => {
                telemetry.peer_disconnected(&peer_addr, None);
                backoff_ms = 250;
            }
            Err(err) => {
                telemetry.peer_disconnected(&peer_addr, Some(format!("{err:#}")));
                let sleep_ms = backoff_ms.saturating_add(node_jitter_ms).min(5_000);
                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    _ = tokio::time::sleep(Duration::from_millis(sleep_ms)) => {}
                }
                backoff_ms = (backoff_ms.saturating_mul(2)).min(5_000);
            }
        }
    }
}

/// Records a single inbound P2P Savanna vote ingestion result in [`TelemetryHub`].
fn record_vote_telemetry(telemetry: &TelemetryHub, outcome: &ForkVoteOutcome) {
    match outcome {
        ForkVoteOutcome::Accepted {
            block_num,
            quorum_newly_met,
            strong_newly_met,
        } => {
            let qc_info =
                (*quorum_newly_met || *strong_newly_met).then_some((*block_num, *strong_newly_met));
            telemetry.record_vote_outcome(true, false, false, qc_info);
        }
        ForkVoteOutcome::Duplicate => {
            telemetry.record_vote_outcome(false, false, false, None);
        }
        ForkVoteOutcome::Buffered => {
            telemetry.record_vote_outcome(false, true, false, None);
        }
        ForkVoteOutcome::UnknownFinalizer | ForkVoteOutcome::InvalidSignature => {
            telemetry.record_vote_outcome(false, false, true, None);
        }
    }
}

/// Outbound P2P keepalive ping cadence.
///
/// Spring `net_plugin` uses a default `p2p-keepalive-interval-ms = 10_000` (`hb_timeout = 20s`).
/// During missing-producer rounds (e.g. 18s+ with zero blocks), Spring sends a re-handshake at
/// `hb_timeout / 2` instead of a `time_message` ping and closes peers whose `latest_msg_time`
/// exceeds `hb_timeout`. Sending our own `time_message` ping (`org = 0`) every 8 seconds keeps
/// every Spring peer's `latest_msg_time` fresh and yields continuous live RTT telemetry.
const OUTBOUND_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(8);

enum OutboundControlMsg {
    SyncRequest { start: u32, end: u32 },
    SendHandshake(ChainHeadInfo),
    TimeReply(TimeMessage),
}

/// Moves an outbound sync session's cursor after block `bnum` (`applied_block_id`) was accepted.
/// While recovering, a block added to the peer's side branch (`outcome_block_id != applied_block_id`,
/// even if it shares the exact height of our old minority head) only advances the cursor; once that
/// exact block ID becomes our canonical head (linear extension or fork switch), the session follows
/// our head again.
fn advance_sync_cursor(
    recovering: bool,
    synced_to: u32,
    bnum: u32,
    applied_block_id: Checksum256,
    outcome_block_id: Checksum256,
    head_block_num: u32,
) -> (bool, u32) {
    if recovering && outcome_block_id != applied_block_id {
        (true, synced_to.max(bnum))
    } else {
        (false, head_block_num)
    }
}

/// Reconciles an outbound session's recovery cursor against the node's current `(lib, head)`.
///
/// Returns `(recovering, synced_to, exited_stale_recovery)`:
/// - When not recovering, tracks `head_block_num`.
/// - When recovering and another peer already switched forks and finalized past `synced_to`
///   (`synced_to < lib_block_num`), exits stale recovery immediately so this session never
///   deadlocks waiting on pruned blocks `<= lib_block_num`.
fn reconcile_sync_cursor_with_chain(
    recovering: bool,
    synced_to: u32,
    lib_block_num: u32,
    head_block_num: u32,
) -> (bool, u32, bool) {
    if !recovering {
        (false, head_block_num, false)
    } else if synced_to < lib_block_num {
        (false, head_block_num, true)
    } else {
        (true, synced_to, false)
    }
}

#[cfg(test)]
mod sync_cursor_tests {
    use antelope_primitives::Checksum256;

    use super::{advance_sync_cursor, reconcile_sync_cursor_with_chain};

    fn id(tag: u8) -> Checksum256 {
        Checksum256::from_bytes([tag; 32])
    }

    #[test]
    fn following_peer_tracks_head() {
        assert_eq!(
            advance_sync_cursor(false, 100, 101, id(1), id(1), 101),
            (false, 101)
        );
        // Duplicate / non-head outcome while not recovering: still follow our head.
        assert_eq!(
            advance_sync_cursor(false, 100, 101, id(2), id(1), 100),
            (false, 100)
        );
    }

    #[test]
    fn recovering_side_branch_moves_cursor_not_head_even_on_height_collision() {
        let old_head_id = id(0xAA);
        let side_479_id = id(0x11);
        let side_642_id = id(0x22);

        // Our head stays on the other fork (#5941642); the peer's block #5941479 joins as a side branch.
        assert_eq!(
            advance_sync_cursor(
                true,
                5_941_478,
                5_941_479,
                side_479_id,
                old_head_id,
                5_941_642
            ),
            (true, 5_941_479)
        );
        // Out-of-order duplicate never moves the cursor back.
        assert_eq!(
            advance_sync_cursor(true, 5_941_500, 5_941_490, id(0x12), old_head_id, 5_941_642),
            (true, 5_941_500)
        );
        // Exact height collision (`bnum == old_head == 5_941_642`, different block_id, AddedNonHead):
        // MUST remain in recovery and advance `synced_to`, not flip `recovering = false` prematurely.
        assert_eq!(
            advance_sync_cursor(
                true,
                5_941_641,
                5_941_642,
                side_642_id,
                old_head_id,
                5_941_642
            ),
            (true, 5_941_642)
        );
    }

    #[test]
    fn recovering_ends_when_branch_becomes_head_or_another_peer_advances_lib() {
        let switched_id = id(0x33);
        // Fork choice switched to the peer's branch: the block ID we sent is now our canonical head.
        assert_eq!(
            advance_sync_cursor(
                true,
                5_941_700,
                5_941_701,
                switched_id,
                switched_id,
                5_941_701
            ),
            (false, 5_941_701)
        );

        // While LIB hasn't passed `synced_to`, recovery continues.
        assert_eq!(
            reconcile_sync_cursor_with_chain(true, 5_941_500, 5_941_478, 5_941_642),
            (true, 5_941_500, false)
        );
        // Peer B switched forks and finalized LIB past Peer A's `synced_to`: exit stale recovery.
        assert_eq!(
            reconcile_sync_cursor_with_chain(true, 5_941_500, 5_941_998, 5_942_000),
            (false, 5_942_000, true)
        );
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_outbound_p2p_session(
    peer_addr: &str,
    chain_id: Checksum256,
    local_node_id: Checksum256,
    timeout: Duration,
    max_frame_bytes: usize,
    batch_size: u32,
    writer: &WriterClient,
    gossip: &GossipHub,
    connected_peers: &Arc<AtomicUsize>,
    peer_registry: &Arc<PeerRegistry>,
    suppress_tx_gossip: bool,
    isolated_cidrs: &[IpCidr],
    telemetry: &Arc<TelemetryHub>,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<()> {
    let mut client = tokio::select! {
        changed = shutdown_rx.changed() => {
            if changed.is_err() || *shutdown_rx.borrow() {
                return Ok(());
            }
            return Ok(());
        }
        res = P2pClient::connect_full_node_with_node_id(
            peer_addr,
            local_node_id,
            timeout,
            max_frame_bytes,
        ) => res?,
    };
    let peer_ip = client.peer_socket_addr().map(|addr| addr.ip());
    let head = writer.provider.head_info();
    let hs_t0 = Instant::now();
    let peer_hs = tokio::select! {
        changed = shutdown_rx.changed() => {
            if changed.is_err() || *shutdown_rx.borrow() {
                return Ok(());
            }
            return Ok(());
        }
        res = client.handshake(
            chain_id,
            head.lib_block_num,
            head.lib_block_id,
            head.head_block_num,
            head.head_block_id,
            timeout,
        ) => res?,
    };
    if peer_hs.node_id == local_node_id {
        let _ = client
            .send_go_away(GoAwayReason::SelfConnect, timeout)
            .await;
        bail!("peer {peer_addr} self-connect rejected (node_id {local_node_id})");
    }
    let mut outbound_node_guard = match peer_registry.try_register_outbound(peer_hs.node_id) {
        Some(guard) => guard,
        None => {
            let _ = client.send_go_away(GoAwayReason::Duplicate, timeout).await;
            bail!(
                "peer {peer_addr} duplicate node_id {} already connected",
                peer_hs.node_id
            );
        }
    };
    let suppress_outbound_tx = Arc::new(AtomicBool::new(
        suppress_tx_gossip
            || peer_hs.p2p_address.contains(":blk")
            || peer_ip.is_some_and(|ip| isolated_cidrs.iter().any(|cidr| cidr.contains(ip))),
    ));
    let _peer_guard = ConnectedPeerGuard::acquire(connected_peers);
    telemetry.peer_connected(
        peer_addr,
        peer_hs.fork_db_head_num,
        peer_hs.fork_db_root_num,
    );
    telemetry.peer_rtt(peer_addr, hs_t0.elapsed().as_millis() as u64);

    let peer_head_initial = peer_hs.fork_db_head_num;
    let mut inflight_end: u32 = 0;

    let (mut rx_half, mut tx_half) = client.into_split();
    let (ctrl_tx, mut ctrl_rx) = tokio_mpsc::channel::<OutboundControlMsg>(64);
    let (outbound_peer_id, mut gossip_rx) = gossip.subscribe_outbound();
    let mut tx_shutdown = shutdown_rx.clone();

    let cur_head_initial = writer.provider.head_info().head_block_num;
    if cur_head_initial < peer_head_initial {
        let start = cur_head_initial.saturating_add(1);
        let end = start
            .saturating_add(batch_size.saturating_sub(1))
            .min(peer_head_initial);
        let _ = ctrl_tx
            .send(OutboundControlMsg::SyncRequest { start, end })
            .await;
        inflight_end = end;
    }

    // Dedicated outbound writer task so `rx_half.recv_message_with_raw` is NEVER cancelled mid-frame;
    // any write error/timeout signals `writer_dead_tx` immediately so the session tears down and
    // reconnects rather than staying half-dead. Also drives periodic Spring-compatible `time_message`
    // keepalive pings so peers never drop us with heartbeat EOF during missing-producer gaps.
    let pending_ping_org = Arc::new(AtomicI64::new(0));
    let pending_ping_writer = Arc::clone(&pending_ping_org);
    let suppress_tx_writer = Arc::clone(&suppress_outbound_tx);
    let (writer_dead_tx, mut writer_dead_rx) = oneshot::channel::<()>();
    let writer_task = tokio::spawn(async move {
        let mut keepalive_tick = tokio::time::interval(OUTBOUND_KEEPALIVE_INTERVAL);
        keepalive_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Consume the immediate 0ms tick; first keepalive fires after `OUTBOUND_KEEPALIVE_INTERVAL`.
        keepalive_tick.tick().await;
        loop {
            tokio::select! {
                changed = tx_shutdown.changed() => {
                    if changed.is_err() || *tx_shutdown.borrow() {
                        break;
                    }
                }
                _ = keepalive_tick.tick() => {
                    match tx_half.send_time_ping(timeout).await {
                        Ok(org_ns) => {
                            pending_ping_writer.store(org_ns, Ordering::Relaxed);
                        }
                        Err(_) => break,
                    }
                }
                ctrl = ctrl_rx.recv() => match ctrl {
                    Some(OutboundControlMsg::SyncRequest { start, end }) => {
                        if tx_half.request_sync_blocks(start, end, timeout).await.is_err() {
                            break;
                        }
                    }
                    Some(OutboundControlMsg::SendHandshake(info)) => {
                        if tx_half
                            .send_handshake(
                                chain_id,
                                info.lib_block_num,
                                info.lib_block_id,
                                info.head_block_num,
                                info.head_block_id,
                                timeout,
                            )
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Some(OutboundControlMsg::TimeReply(tm)) => {
                        if tx_half.send_time_reply(&tm, timeout).await.is_err() {
                            break;
                        }
                    }
                    None => break,
                },
                env = gossip_rx.recv() => match env {
                    Ok(msg) => {
                        if msg.source_outbound_id == Some(outbound_peer_id) {
                            continue;
                        }
                        if msg.is_tx && suppress_tx_writer.load(Ordering::Relaxed) {
                            continue;
                        }
                        if tx_half.send_raw_frame(&msg.frame, timeout).await.is_err() {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        }
        let _ = writer_dead_tx.send(());
    });

    // Dedicated pipelined block-apply consumer task: overlaps TCP reception & off-thread
    // `PreRecoveryPool` execution of blocks `N+1..N+8` concurrently with the single chain writer
    // applying block `N`, while preserving strict FIFO ordering, `pending` out-of-order buffer
    // handling, gossip relay, and `SyncRequest` batching — without ever cancelling TCP reads.
    enum OutboundApplyItem {
        Block {
            bnum: u32,
            relay: Vec<u8>,
            pre_pending: Box<PreRecoverPending>,
        },
        PeerHeadUpdated {
            peer_head: u32,
            trigger_sync: bool,
        },
        TimeoutTick,
    }

    let (apply_tx, mut apply_rx) =
        tokio_mpsc::channel::<OutboundApplyItem>(P2P_BLOCK_PIPELINE_DEPTH);
    let (apply_err_tx, mut apply_err_rx) = oneshot::channel::<anyhow::Error>();
    let apply_writer = writer.clone();
    let apply_gossip = gossip.clone();
    let apply_ctrl_tx = ctrl_tx.clone();
    let apply_peer_addr = peer_addr.to_owned();
    let mut apply_shutdown = shutdown_rx.clone();
    let apply_task = tokio::spawn(async move {
        let mut peer_head = peer_head_initial;
        let mut pending: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
        // Highest block of the branch this session syncs from the peer. Normally our head; while
        // `recovering`, the peer's branch is a side branch of our fork tree (our reversible head is
        // on another fork), so the cursor follows the blocks we add to that branch, not our head.
        let mut synced_to = apply_writer.provider.head_info().head_block_num;
        let mut recovering = false;
        let err_res: Result<()> = loop {
            let item = tokio::select! {
                changed = apply_shutdown.changed() => {
                    if changed.is_err() || *apply_shutdown.borrow() {
                        break Ok(());
                    }
                    continue;
                }
                it = apply_rx.recv() => match it {
                    Some(v) => v,
                    None => break Ok(()),
                }
            };
            let loop_info = apply_writer.provider.head_info();
            let exited_stale_recovery;
            (recovering, synced_to, exited_stale_recovery) = reconcile_sync_cursor_with_chain(
                recovering,
                synced_to,
                loop_info.lib_block_num,
                loop_info.head_block_num,
            );
            if exited_stale_recovery {
                if inflight_end > 0
                    && apply_ctrl_tx
                        .send(OutboundControlMsg::SyncRequest { start: 0, end: 0 })
                        .await
                        .is_err()
                {
                    break Err(anyhow!(
                        "outbound peer {apply_peer_addr} control channel closed"
                    ));
                }
                inflight_end = 0;
                pending.clear();
            }
            match item {
                OutboundApplyItem::Block {
                    bnum,
                    relay,
                    pre_pending,
                } => {
                    if bnum > peer_head {
                        peer_head = bnum;
                    }
                    let (raw, parsed_block, pre_recovered) = pre_pending.finish().await;
                    match apply_writer
                        .apply_pre_recovered_block(raw, parsed_block, pre_recovered)
                        .await
                    {
                        Ok(res) => {
                            if res.newly_applied {
                                apply_gossip.broadcast_raw_signed_block_except(
                                    relay,
                                    None,
                                    Some(outbound_peer_id),
                                );
                            }
                            for vote in &res.emitted_votes {
                                apply_gossip.broadcast_vote(vote);
                            }
                            (recovering, synced_to) = advance_sync_cursor(
                                recovering,
                                synced_to,
                                bnum,
                                res.applied_block_id,
                                res.outcome.block_id,
                                apply_writer.provider.head_info().head_block_num,
                            );
                            while let Some(buf) = pending.remove(&synced_to.saturating_add(1)) {
                                let pnum = synced_to.saturating_add(1);
                                let r2 = buf.clone();
                                if let Ok(r_res) = apply_writer.apply_raw_block(buf).await {
                                    if r_res.newly_applied {
                                        apply_gossip.broadcast_raw_signed_block_except(
                                            r2,
                                            None,
                                            Some(outbound_peer_id),
                                        );
                                    }
                                    for vote in &r_res.emitted_votes {
                                        apply_gossip.broadcast_vote(vote);
                                    }
                                    (recovering, synced_to) = advance_sync_cursor(
                                        recovering,
                                        synced_to,
                                        pnum,
                                        r_res.applied_block_id,
                                        r_res.outcome.block_id,
                                        apply_writer.provider.head_info().head_block_num,
                                    );
                                } else {
                                    break;
                                }
                            }
                        }
                        Err(e) => {
                            if bnum > synced_to.saturating_add(1) {
                                if pending.len() < MAX_OUTBOUND_PENDING_BLOCKS {
                                    pending.entry(bnum).or_insert(relay);
                                }
                            } else if e.downcast_ref::<UnlinkableBlockError>().is_some() {
                                // The peer's next block does not link to our branch: our reversible
                                // head sits on a fork the peer does not have (e.g. blocks of a producer
                                // that fell behind). Requesting from `synced_to + 1` again would only
                                // return more unlinkable blocks forever, so re-sync from LIB + 1, which
                                // links to the fork-tree root; the peer's branch then grows as a side
                                // branch and the regular Savanna fork choice switches to it.
                                let info_now = apply_writer.provider.head_info();
                                let lib = info_now.lib_block_num;
                                if bnum > lib && synced_to > lib {
                                    tracing::warn!(
                                        "P2P    outbound peer {apply_peer_addr} unlinkable block #{bnum} above LIB #{lib} (head=#{}, synced_to=#{synced_to}); canceling sync range and re-syncing from LIB+1",
                                        info_now.head_block_num
                                    );
                                    // Spring `net_plugin` merges a sync_request into one still in
                                    // progress (only `end_block` is raised), so cancel the current
                                    // range first (`end_block == 0`) or the new start is ignored.
                                    if apply_ctrl_tx
                                        .send(OutboundControlMsg::SyncRequest { start: 0, end: 0 })
                                        .await
                                        .is_err()
                                    {
                                        break Err(anyhow!(
                                            "outbound peer {apply_peer_addr} control channel closed"
                                        ));
                                    }
                                    recovering = true;
                                    synced_to = lib;
                                    inflight_end = 0;
                                    pending.clear();
                                }
                            }
                        }
                    }

                    let cur_info = apply_writer.provider.head_info();
                    if synced_to >= inflight_end {
                        if synced_to < peer_head {
                            let start = synced_to.saturating_add(1);
                            let end = start
                                .saturating_add(batch_size.saturating_sub(1))
                                .min(peer_head);
                            if matches!(
                                apply_ctrl_tx
                                    .try_send(OutboundControlMsg::SyncRequest { start, end }),
                                Err(tokio_mpsc::error::TrySendError::Closed(_))
                            ) {
                                break Err(anyhow!(
                                    "outbound peer {apply_peer_addr} control channel closed"
                                ));
                            }
                            inflight_end = end;
                        } else if inflight_end > 0 {
                            // Caught up to peer_head: advertise updated head so Spring `net_plugin`
                            // transitions this connection from `peer_sync` into live broadcast mode.
                            if matches!(
                                apply_ctrl_tx.try_send(OutboundControlMsg::SendHandshake(cur_info)),
                                Err(tokio_mpsc::error::TrySendError::Closed(_))
                            ) {
                                break Err(anyhow!(
                                    "outbound peer {apply_peer_addr} control channel closed"
                                ));
                            }
                            inflight_end = 0;
                        }
                    }
                }
                OutboundApplyItem::PeerHeadUpdated {
                    peer_head: new_peer_head,
                    trigger_sync,
                } => {
                    if new_peer_head > peer_head {
                        peer_head = new_peer_head;
                    }
                    if trigger_sync && synced_to >= inflight_end && synced_to < peer_head {
                        let start = synced_to.saturating_add(1);
                        let end = start
                            .saturating_add(batch_size.saturating_sub(1))
                            .min(peer_head);
                        if matches!(
                            apply_ctrl_tx.try_send(OutboundControlMsg::SyncRequest { start, end }),
                            Err(tokio_mpsc::error::TrySendError::Closed(_))
                        ) {
                            break Err(anyhow!(
                                "outbound peer {apply_peer_addr} control channel closed"
                            ));
                        }
                        inflight_end = end;
                    }
                }
                OutboundApplyItem::TimeoutTick => {
                    if synced_to < peer_head && synced_to >= inflight_end {
                        let start = synced_to.saturating_add(1);
                        let end = start
                            .saturating_add(batch_size.saturating_sub(1))
                            .min(peer_head);
                        if matches!(
                            apply_ctrl_tx.try_send(OutboundControlMsg::SyncRequest { start, end }),
                            Err(tokio_mpsc::error::TrySendError::Closed(_))
                        ) {
                            break Err(anyhow!(
                                "outbound peer {apply_peer_addr} control channel closed"
                            ));
                        }
                        inflight_end = end;
                    }
                }
            }
        };
        if let Err(e) = err_res {
            let _ = apply_err_tx.send(e);
        }
    });

    let mut outbound_speculative_head: Option<Arc<SavannaBlockHeaderState>> = None;
    let read_res: Result<()> = loop {
        let (msg, raw_payload) = tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break Ok(());
                }
                continue;
            }
            _ = &mut writer_dead_rx => {
                break Err(anyhow!("outbound peer {peer_addr} writer task exited"));
            }
            apply_err = &mut apply_err_rx => {
                match apply_err {
                    Ok(err) => break Err(err),
                    Err(_) => break Err(anyhow!("outbound peer {peer_addr} apply task exited")),
                }
            }
            m = rx_half.recv_message_with_raw(timeout) => match m {
                Ok(pair) => pair,
                Err(P2pError::Timeout(_)) => {
                    if apply_tx.send(OutboundApplyItem::TimeoutTick).await.is_err() {
                        break Err(anyhow!("outbound peer {peer_addr} apply pipeline closed"));
                    }
                    continue;
                }
                Err(e) => break Err(e.into()),
            }
        };

        match msg {
            NetMessage::SignedBlock(sb) => {
                let bnum = sb.block_num();
                let raw = raw_payload.get(1..).unwrap_or_default().to_vec();
                telemetry.peer_block_received(peer_addr, bnum, raw.len());
                let relay = raw.clone();
                let crate::p2p::SignedBlock {
                    header,
                    transactions,
                    block_extensions,
                    ..
                } = *sb;
                let parsed = transactions.map(|transactions| SignedBlock {
                    signed_header: header,
                    transactions,
                    block_extensions,
                });
                // Launch off-thread `PreRecoveryPool` immediately before handing off to the
                // FIFO apply consumer so block `N+1..N+8` overlap with writer applying block `N`.
                let pre_pending = Box::new(writer.spawn_pre_recover_block_with_cursor(
                    raw,
                    parsed,
                    Some(&mut outbound_speculative_head),
                ));
                if apply_tx
                    .send(OutboundApplyItem::Block {
                        bnum,
                        relay,
                        pre_pending,
                    })
                    .await
                    .is_err()
                {
                    break Err(anyhow!("outbound peer {peer_addr} apply pipeline closed"));
                }
            }
            NetMessage::Handshake(hs) => {
                if hs.chain_id != chain_id {
                    break Err(anyhow!(
                        "peer {peer_addr} re-handshake chain_id mismatch: expected {}, got {}",
                        chain_id,
                        hs.chain_id
                    ));
                }
                if hs.node_id == local_node_id {
                    break Err(anyhow!(
                        "peer {peer_addr} re-handshake self-connect (node_id {local_node_id})"
                    ));
                }
                if hs.node_id != outbound_node_guard.node_id() {
                    let Some(new_guard) = peer_registry.try_register_outbound(hs.node_id) else {
                        break Err(anyhow!(
                            "peer {peer_addr} re-handshake duplicate node_id {}",
                            hs.node_id
                        ));
                    };
                    outbound_node_guard = new_guard;
                }
                if hs.p2p_address.contains(":blk") {
                    suppress_outbound_tx.store(true, Ordering::Relaxed);
                }
                telemetry.peer_handshake_updated(
                    peer_addr,
                    hs.fork_db_head_num,
                    hs.fork_db_root_num,
                );
                if apply_tx
                    .send(OutboundApplyItem::PeerHeadUpdated {
                        peer_head: hs.fork_db_head_num,
                        trigger_sync: true,
                    })
                    .await
                    .is_err()
                {
                    break Err(anyhow!("outbound peer {peer_addr} apply pipeline closed"));
                }
            }
            NetMessage::PackedTransaction { .. } => {
                let raw_trx = raw_payload.get(1..).unwrap_or_default().to_vec();
                if let Ok(packed) = PackedTransaction::from_fc_bytes(&raw_trx)
                    && let Ok((_, true)) = writer.push_transaction_async(packed, false).await
                {
                    gossip.broadcast_packed_transaction_except(
                        raw_trx,
                        None,
                        Some(outbound_peer_id),
                    );
                }
            }
            NetMessage::Vote(vote) => {
                if let Ok(outcome) = writer.ingest_vote((*vote).clone()).await {
                    record_vote_telemetry(telemetry, &outcome);
                    if matches!(outcome, ForkVoteOutcome::Accepted { .. }) {
                        gossip.broadcast_vote_except(&vote, None, Some(outbound_peer_id));
                    }
                }
            }
            NetMessage::Time(tm) => {
                if tm.xmt == 0 {
                    continue;
                }
                if tm.org == 0 {
                    // Peer-initiated ping -> reply with Spring-exact `time_message`.
                    if matches!(
                        ctrl_tx.try_send(OutboundControlMsg::TimeReply(tm)),
                        Err(tokio_mpsc::error::TrySendError::Closed(_))
                    ) {
                        break Err(anyhow!("outbound peer {peer_addr} control channel closed"));
                    }
                } else {
                    // Pong matching our keepalive ping -> record live RTT, do NOT bounce back.
                    let expected_org = pending_ping_org.load(Ordering::Relaxed);
                    if expected_org > 0 && tm.org == expected_org {
                        let now_ns = current_unix_us().saturating_mul(1_000);
                        let rtt_ms = now_ns.saturating_sub(tm.org).max(0) / 1_000_000;
                        pending_ping_org.store(0, Ordering::Relaxed);
                        telemetry.peer_rtt(peer_addr, rtt_ms as u64);
                    }
                }
            }
            NetMessage::ChainSize(cs) => {
                let _ = apply_tx
                    .send(OutboundApplyItem::PeerHeadUpdated {
                        peer_head: cs.last_irreversible_block_num,
                        trigger_sync: false,
                    })
                    .await;
            }
            NetMessage::GoAway(ga) => {
                break Err(anyhow!("peer {peer_addr} sent go_away: {:?}", ga.reason));
            }
            _ => {}
        }
    };

    drop(apply_tx);
    if *shutdown_rx.borrow() {
        apply_task.abort();
    }
    let _ = apply_task.await;
    drop(ctrl_tx);
    writer_task.abort();
    let _ = writer_task.await;
    drop(outbound_node_guard);
    read_res
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::replay::read_blocks_file;
    use crate::ship_server::{
        GetBlocksRequestV0, GetBlocksRequestV1, SHIP_ABI_JSON, ShipRequest, ShipResult,
        ShipWsClient,
    };
    use serde_json::{Value, json};
    use std::net::{IpAddr, Ipv4Addr};
    use tempfile::TempDir;

    fn workspace_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(|p| p.parent())
            .and_then(|p| p.parent())
            .expect("workspace root")
            .to_path_buf()
    }

    #[tokio::test]
    async fn full_node_runtime_serves_p2p_http_ship_and_atomic_snapshot_on_real_telos_blocks() {
        let root = workspace_root();
        let spec = ChainSpec::from_toml_file(root.join("specs/telos-testnet.toml"))
            .expect("load telos-testnet spec");
        let snap_path = root.join(
            "crates/core/antelope-chain/tests/fixtures/telos_testnet_458494128_minimal.bin.gz",
        );
        let blocks_path = root.join(
            "crates/core/antelope-chain/tests/fixtures/telos_testnet_blocks_458494129_458494130.json",
        );
        let raw_blocks = read_blocks_file(&blocks_path).expect("read golden blocks");
        assert_eq!(raw_blocks.len(), 2);

        let tmp = TempDir::new().expect("temp dir");
        let cfg = NodeRuntimeConfig {
            chain_id: spec.network.chain_id,
            spec,
            allow_chain_id_override: false,
            snapshot: Some(snap_path.display().to_string()),
            reset_from_snapshot: false,
            snapshot_sha256: None,
            allow_insecure_http: false,
            backend: ReplayBackendKind::Mem,
            data_dir: tmp.path().join("node-data"),
            redb_path: None,
            mdbx_path: None,
            engine: ExecutionTier::Wasmi,
            p2p_listen: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)),
            p2p_peers: Vec::new(),
            p2p_suppress_tx_gossip: false,
            p2p_tx_isolated_peers: Vec::new(),
            http_listen: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)),
            ship_listen: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)),
            ship_dir: None,
            monitor_listen: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)),
            deep_api: None,
            wormdb: None,
            state_commitment_hook: false,
            finality_data_history: true,
            ship_retain_blocks: 64,
            snapshot_dir: Some(tmp.path().join("snapshots")),
            snapshot_interval_blocks: Some(2),
            enable_admin_snapshot_api: true,
            io_timeout: Duration::from_secs(10),
            max_frame_bytes: crate::p2p::DEFAULT_MAX_FRAME_BYTES,
            sync_batch_size: 16,
            contracts_console: false,
        };

        let handle = NodeRuntime::start(cfg).await.expect("start NodeRuntime");
        let p2p_addr = handle.p2p_local_addr().expect("p2p addr");
        let http_addr = handle.http_local_addr().expect("http addr");
        let ship_addr = handle.ship_local_addr().expect("ship addr");

        // Apply real Savanna Telos Testnet blocks #458,494,129 & #458,494,130.
        for raw in &raw_blocks {
            handle
                .apply_raw_block(raw.clone())
                .await
                .expect("apply golden block");
        }
        let head = handle.head_state().await.expect("head_state");
        assert_eq!(head.block_num, 458_494_130);

        // 1. Verify P2pClient can sync both real blocks from our P2pServer.
        let chain_id = handle.writer.provider.chain_id();
        let mut p2p_client = P2pClient::connect(
            &p2p_addr.to_string(),
            chain_id,
            Duration::from_secs(5),
            crate::p2p::DEFAULT_MAX_FRAME_BYTES,
        )
        .await
        .expect("p2p connect");
        let peer_hs = p2p_client
            .handshake(
                chain_id,
                458_494_128,
                Checksum256::ZERO,
                458_494_128,
                Checksum256::ZERO,
                Duration::from_secs(5),
            )
            .await
            .expect("p2p handshake");
        assert_eq!(peer_hs.fork_db_head_num, 458_494_130);
        p2p_client
            .request_sync_blocks(458_494_129, 458_494_130, Duration::from_secs(5))
            .await
            .expect("sync request");
        let m1 = p2p_client
            .recv_message(Duration::from_secs(5))
            .await
            .expect("recv 458494129");
        let m2 = p2p_client
            .recv_message(Duration::from_secs(5))
            .await
            .expect("recv 458494130");
        assert!(matches!(m1, NetMessage::SignedBlock(b) if b.block_num() == 458_494_129));
        assert!(matches!(m2, NetMessage::SignedBlock(b) if b.block_num() == 458_494_130));

        // 2. Verify off-thread HTTP/1.1 Spring Chain API endpoints on the live runtime.
        let http = Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .expect("http client");
        let base_url = format!("http://{http_addr}");

        let info: Value = http
            .get(format!("{base_url}/v1/chain/get_info"))
            .send()
            .await
            .expect("get_info")
            .json()
            .await
            .expect("get_info json");
        assert_eq!(info["head_block_num"], 458_494_130);
        assert_eq!(info["chain_id"], chain_id.to_string());

        let blk: Value = http
            .post(format!("{base_url}/v1/chain/get_block"))
            .json(&json!({ "block_num_or_id": "458494130" }))
            .send()
            .await
            .expect("get_block")
            .json()
            .await
            .expect("get_block json");
        assert_eq!(blk["block_num"], 458_494_130);
        assert_eq!(blk["id"], head.block_id.to_string());

        // Verify exact post-block #458,494,129 transfer balances via off-thread HTTP Chain API!
        let alcor_bal: Value = http
            .post(format!("{base_url}/v1/chain/get_currency_balance"))
            .json(&json!({
                "code": "eosio.token",
                "account": "bp.alcor",
                "symbol": "TLOS"
            }))
            .send()
            .await
            .expect("get_currency_balance bp.alcor")
            .json()
            .await
            .expect("get_currency_balance json");
        assert_eq!(alcor_bal, json!(["14370.0871 TLOS"]));

        let bpay_bal: Value = http
            .post(format!("{base_url}/v1/chain/get_currency_balance"))
            .json(&json!({
                "code": "eosio.token",
                "account": "eosio.bpay",
                "symbol": "TLOS"
            }))
            .send()
            .await
            .expect("get_currency_balance eosio.bpay")
            .json()
            .await
            .expect("get_currency_balance json");
        assert_eq!(bpay_bal, json!(["33001975.6532 TLOS"]));

        let unknown_acct_resp = http
            .post(format!("{base_url}/v1/chain/get_account"))
            .json(&json!({ "account_name": "noaccount123" }))
            .send()
            .await
            .expect("get_account unknown");
        assert_eq!(unknown_acct_resp.status(), reqwest::StatusCode::BAD_REQUEST);

        // Verify live `/v1/chain/get_accounts_by_authorizers` queries real chain state across
        // both account and public-key authorizers with deterministic `limit` / `lower_bound` /
        // `more` cursor pagination.
        let bp_alcor_acct: Value = http
            .post(format!("{base_url}/v1/chain/get_account"))
            .json(&json!({ "account_name": "bp.alcor" }))
            .send()
            .await
            .expect("get_account bp.alcor")
            .json()
            .await
            .expect("get_account bp.alcor json");
        let bp_alcor_key = bp_alcor_acct["permissions"]
            .as_array()
            .expect("bp.alcor permissions")
            .iter()
            .find_map(|p| {
                p["required_auth"]["keys"]
                    .as_array()?
                    .first()?
                    .get("key")?
                    .as_str()
            })
            .expect("bp.alcor has at least one authorizing public key")
            .to_owned();

        let auth_page1: Value = http
            .post(format!("{base_url}/v1/chain/get_accounts_by_authorizers"))
            .json(&json!({
                "accounts": [{ "actor": "eosio" }],
                "keys": [bp_alcor_key],
                "limit": 1
            }))
            .send()
            .await
            .expect("get_accounts_by_authorizers page 1")
            .json()
            .await
            .expect("get_accounts_by_authorizers page 1 json");
        let rows1 = auth_page1["accounts"].as_array().expect("accounts array");
        assert_eq!(
            rows1.len(),
            1,
            "expected full first page of 1 entry for eosio + bp.alcor key authorizers: {auth_page1}"
        );
        let cursor = auth_page1["more"]
            .as_str()
            .expect("more cursor string must be present when >1 permissions match");
        let auth_page2: Value = http
            .post(format!("{base_url}/v1/chain/get_accounts_by_authorizers"))
            .json(&json!({
                "accounts": [{ "actor": "eosio" }],
                "keys": [bp_alcor_key],
                "limit": 1,
                "lower_bound": cursor
            }))
            .send()
            .await
            .expect("get_accounts_by_authorizers page 2")
            .json()
            .await
            .expect("get_accounts_by_authorizers page 2 json");
        let rows2 = auth_page2["accounts"]
            .as_array()
            .expect("accounts page 2 array");
        assert_eq!(rows2.len(), 1, "expected non-empty page 2: {auth_page2}");
        for row in rows2 {
            assert!(
                !rows1.contains(row),
                "page 2 must not overlap page 1: row={row}, page1={rows1:?}"
            );
        }

        let snap_resp = http
            .post(format!("{base_url}/v1/producer/create_snapshot"))
            .send()
            .await
            .expect("create_snapshot");
        assert_eq!(snap_resp.status(), reqwest::StatusCode::CREATED);
        let snap_json: Value = snap_resp.json().await.expect("create_snapshot json");
        assert_eq!(snap_json["head_block_num"], 458_494_130);
        assert_eq!(snap_json["version"], 8);
        let api_snap_path = PathBuf::from(snap_json["snapshot_name"].as_str().unwrap());
        assert!(api_snap_path.exists());

        // 3. Verify ShipWsClient gets exact ABI JSON + GetStatusV1 + GetBlocksV1.
        let (mut ship_client, abi) =
            ShipWsClient::connect(ship_addr, Duration::from_secs(5), 4 * 1024 * 1024)
                .await
                .expect("ship connect");
        assert_eq!(abi, SHIP_ABI_JSON);
        ship_client
            .send_request(&ShipRequest::GetStatusV1)
            .await
            .expect("status req");
        match ship_client.recv_result().await.expect("status resp") {
            ShipResult::GetStatusV1(st) => {
                assert_eq!(st.base.head.block_num, 458_494_130);
                assert_eq!(st.base.trace_begin_block, 458_494_129);
                assert_eq!(st.base.trace_end_block, 458_494_131);
                assert_eq!(st.base.chain_state_begin_block, 458_494_129);
                assert_eq!(st.base.chain_state_end_block, 458_494_131);
                assert_eq!(st.finality_data_begin_block, 458_494_129);
                assert_eq!(st.finality_data_end_block, 458_494_131);
            }
            other => panic!("expected GetStatusV1, got {other:?}"),
        }
        ship_client
            .send_request(&ShipRequest::GetBlocksV1(GetBlocksRequestV1 {
                base: GetBlocksRequestV0 {
                    start_block_num: 458_494_129,
                    end_block_num: 458_494_131,
                    max_messages_in_flight: 2,
                    have_positions: vec![],
                    irreversible_only: false,
                    fetch_block: true,
                    fetch_traces: true,
                    fetch_deltas: true,
                },
                fetch_finality_data: true,
            }))
            .await
            .expect("get_blocks_v1");
        let b1 = ship_client.recv_result().await.expect("ship blk 458494129");
        let b2 = ship_client.recv_result().await.expect("ship blk 458494130");
        for (expected_num, res) in [(458_494_129u32, b1), (458_494_130u32, b2)] {
            match res {
                ShipResult::GetBlocksV1(r) => {
                    assert_eq!(r.base.this_block.unwrap().block_num, expected_num);
                    assert!(r.base.block.as_ref().is_some_and(|v| !v.is_empty()));
                    assert!(r.base.traces.as_ref().is_some_and(|v| !v.is_empty()));
                    assert!(r.base.deltas.as_ref().is_some_and(|v| !v.is_empty()));
                    assert!(r.finality_data.as_ref().is_some_and(|v| !v.is_empty()));
                }
                other => panic!("expected GetBlocksV1, got {other:?}"),
            }
        }
        ship_client.close().await.expect("ship close");

        // 4. Verify on-demand atomic v8 snapshot export reloads cleanly at head #458,494,130.
        let manual_snap = tmp.path().join("manual_export_v8.bin");
        let exp = handle
            .export_snapshot_now(Some(manual_snap.clone()))
            .await
            .expect("export snapshot now");
        assert_eq!(exp.block_num, 458_494_130);
        assert!(manual_snap.exists());
        let mut verify_state = ChainState::new_in_memory(ReversibleLimits::default());
        let reloaded = verify_state
            .load_from_v8_snapshot(SnapshotInput::Path(&manual_snap))
            .expect("reload exported v8 snapshot");
        assert_eq!(reloaded.head_block_num, Some(458_494_130));

        handle.wait_stopped().await.expect("clean shutdown");
    }

    #[tokio::test]
    async fn full_node_runtime_persists_and_resumes_mdbx_without_snapshot() {
        let root = workspace_root();
        let spec = ChainSpec::from_toml_file(root.join("specs/telos-testnet.toml"))
            .expect("load telos-testnet spec");
        let snap_path = root.join(
            "crates/core/antelope-chain/tests/fixtures/telos_testnet_458494128_minimal.bin.gz",
        );
        let blocks_path = root.join(
            "crates/core/antelope-chain/tests/fixtures/telos_testnet_blocks_458494129_458494130.json",
        );
        let raw_blocks = read_blocks_file(&blocks_path).expect("read golden blocks");
        assert_eq!(raw_blocks.len(), 2);

        let tmp = TempDir::new().expect("temp dir");
        let data_dir = tmp.path().join("mdbx-resume");

        // 1. Fresh MDBX boot from snapshot, apply block #458,494,129, and stop cleanly.
        let boot_cfg = NodeRuntimeConfig {
            chain_id: spec.network.chain_id,
            spec: spec.clone(),
            allow_chain_id_override: false,
            snapshot: Some(snap_path.display().to_string()),
            reset_from_snapshot: false,
            snapshot_sha256: None,
            allow_insecure_http: false,
            backend: ReplayBackendKind::Mdbx,
            data_dir: data_dir.clone(),
            redb_path: None,
            mdbx_path: None,
            engine: ExecutionTier::Wasmi,
            p2p_listen: None,
            p2p_peers: Vec::new(),
            p2p_suppress_tx_gossip: false,
            p2p_tx_isolated_peers: Vec::new(),
            http_listen: None,
            ship_listen: None,
            ship_dir: None,
            monitor_listen: None,
            deep_api: None,
            wormdb: None,
            state_commitment_hook: false,
            finality_data_history: true,
            ship_retain_blocks: 64,
            snapshot_dir: None,
            snapshot_interval_blocks: None,
            enable_admin_snapshot_api: false,
            io_timeout: Duration::from_secs(10),
            max_frame_bytes: crate::p2p::DEFAULT_MAX_FRAME_BYTES,
            sync_batch_size: 16,
            contracts_console: false,
        };
        let handle = NodeRuntime::start(boot_cfg.clone())
            .await
            .expect("initial MDBX boot");
        assert_eq!(
            handle.boot_mode(),
            &BootMode::Snapshot {
                block_num: 458_494_128
            }
        );
        let out1 = handle
            .apply_raw_block(raw_blocks[0].clone())
            .await
            .expect("apply block 458494129");
        assert_eq!(out1.block_num, 458_494_129);
        handle.wait_stopped().await.expect("first clean shutdown");

        // 2. Restart on the EXACT same `data_dir` with `snapshot: None` — must resume from MDBX
        //    + replay reversible `fork_db.dat` right back to #458,494,129, then apply #458,494,130.
        let mut resume_cfg = boot_cfg.clone();
        resume_cfg.snapshot = None;
        let resumed = NodeRuntime::start(resume_cfg)
            .await
            .expect("resume MDBX without snapshot");
        assert!(
            matches!(
                resumed.boot_mode(),
                BootMode::Resumed {
                    backend: "mdbx",
                    ..
                }
            ),
            "expected BootMode::Resumed, got {:?}",
            resumed.boot_mode()
        );
        let resumed_head = resumed.head_state().await.expect("resumed head");
        assert_eq!(
            resumed_head.block_num, 458_494_129,
            "restart must resume directly at pre-shutdown head via persisted state + fork_db"
        );
        assert_eq!(resumed_head.block_id, out1.block_id);

        let out2 = resumed
            .apply_raw_block(raw_blocks[1].clone())
            .await
            .expect("apply block 458494130 after resume");
        assert_eq!(out2.block_num, 458_494_130);
        resumed.wait_stopped().await.expect("second clean shutdown");

        // 3. Restarting with a different `chain_id` on the same `data_dir` MUST fail fast.
        let mut wrong_cid_cfg = boot_cfg.clone();
        wrong_cid_cfg.chain_id = Checksum256::from_bytes([0x55; 32]);
        wrong_cid_cfg.allow_chain_id_override = true;
        wrong_cid_cfg.snapshot = None;
        let err = match NodeRuntime::start(wrong_cid_cfg).await {
            Ok(_) => panic!("mismatched chain_id must be rejected on resume"),
            Err(e) => e,
        };
        assert!(
            format!("{err:#}").contains("belongs to chain_id"),
            "unexpected chain_id mismatch error: {err:#}"
        );

        // 4. Explicit `reset_from_snapshot: true` forces clean re-bootstrap at #458,494,128.
        let mut reset_cfg = boot_cfg;
        reset_cfg.reset_from_snapshot = true;
        let reset_handle = NodeRuntime::start(reset_cfg)
            .await
            .expect("explicit reset_from_snapshot boot");
        assert_eq!(
            reset_handle.boot_mode(),
            &BootMode::Snapshot {
                block_num: 458_494_128
            }
        );
        assert_eq!(
            reset_handle.head_state().await.unwrap().block_num,
            458_494_128
        );
        reset_handle
            .wait_stopped()
            .await
            .expect("reset clean shutdown");
    }

    #[tokio::test]
    async fn full_node_runtime_persists_ship_disk_across_restart_and_dedups_shared_p2p_registry() {
        let root = workspace_root();
        let spec = ChainSpec::from_toml_file(root.join("specs/telos-testnet.toml"))
            .expect("load telos-testnet spec");
        let snap_path = root.join(
            "crates/core/antelope-chain/tests/fixtures/telos_testnet_458494128_minimal.bin.gz",
        );
        let blocks_path = root.join(
            "crates/core/antelope-chain/tests/fixtures/telos_testnet_blocks_458494129_458494130.json",
        );
        let raw_blocks = read_blocks_file(&blocks_path).expect("read golden blocks");
        assert_eq!(raw_blocks.len(), 2);

        let tmp = TempDir::new().expect("temp dir");
        let data_dir = tmp.path().join("ship-disk-node");
        let ship_dir = tmp.path().join("ship-history");

        let boot_cfg = NodeRuntimeConfig {
            chain_id: spec.network.chain_id,
            spec: spec.clone(),
            allow_chain_id_override: false,
            snapshot: Some(snap_path.display().to_string()),
            reset_from_snapshot: false,
            snapshot_sha256: None,
            allow_insecure_http: false,
            backend: ReplayBackendKind::Mdbx,
            data_dir: data_dir.clone(),
            redb_path: None,
            mdbx_path: None,
            engine: ExecutionTier::Wasmi,
            p2p_listen: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)),
            p2p_peers: Vec::new(),
            p2p_suppress_tx_gossip: false,
            p2p_tx_isolated_peers: vec!["127.0.0.1".to_owned(), "203.0.113.0/24".to_owned()],
            http_listen: None,
            ship_listen: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)),
            ship_dir: Some(ship_dir.clone()),
            monitor_listen: None,
            deep_api: None,
            wormdb: None,
            state_commitment_hook: false,
            finality_data_history: true,
            ship_retain_blocks: 0,
            snapshot_dir: None,
            snapshot_interval_blocks: None,
            enable_admin_snapshot_api: false,
            io_timeout: Duration::from_secs(10),
            max_frame_bytes: crate::p2p::DEFAULT_MAX_FRAME_BYTES,
            sync_batch_size: 16,
            contracts_console: false,
        };

        let handle = NodeRuntime::start(boot_cfg.clone())
            .await
            .expect("start runtime with ship_dir + P2P isolation");

        // Verify shared PeerRegistry deduplicates inbound connections against an outbound reservation
        // AND enforces configured `p2p_tx_isolated_peers` on loopback inbound peers.
        let p2p_addr = handle.p2p_local_addr().expect("p2p addr");
        let registry = handle.peer_registry();
        let peer_node_id = Checksum256::from_bytes([0xAB; 32]);
        let outbound_guard = registry
            .try_register_outbound(peer_node_id)
            .expect("reserve outbound node_id");
        let mut dup_client = P2pClient::connect_full_node_with_node_id(
            &p2p_addr.to_string(),
            peer_node_id,
            Duration::from_secs(5),
            crate::p2p::DEFAULT_MAX_FRAME_BYTES,
        )
        .await
        .expect("connect duplicate peer");
        let dup_err = dup_client
            .handshake(
                spec.network.chain_id,
                458_494_128,
                Checksum256::ZERO,
                458_494_128,
                Checksum256::ZERO,
                Duration::from_secs(5),
            )
            .await
            .expect_err(
                "duplicate node_id already reserved outbound must receive GoAway(Duplicate)",
            );
        assert!(
            matches!(
                dup_err,
                P2pError::GoAway {
                    reason: GoAwayReason::Duplicate,
                    ..
                }
            ),
            "expected GoAway(Duplicate), got {dup_err:?}"
        );
        drop(outbound_guard);

        // Once outbound reservation drops, the same `node_id` connects cleanly and inherits tx isolation.
        let mut ok_client = P2pClient::connect_full_node_with_node_id(
            &p2p_addr.to_string(),
            peer_node_id,
            Duration::from_secs(5),
            crate::p2p::DEFAULT_MAX_FRAME_BYTES,
        )
        .await
        .expect("connect peer after outbound drop");
        let _ = ok_client
            .handshake(
                spec.network.chain_id,
                458_494_128,
                Checksum256::ZERO,
                458_494_128,
                Checksum256::ZERO,
                Duration::from_secs(5),
            )
            .await
            .expect("handshake succeeds after outbound guard drops");
        // Poll briefly so `P2pServer::activate_inbound_peer` completes after writing its handshake.
        let mut isolated_policy_seen = false;
        for _ in 0..50 {
            if registry
                .peer_gossip_policy(&peer_node_id)
                .is_some_and(|p| p.suppress_tx_gossip)
            {
                isolated_policy_seen = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            isolated_policy_seen,
            "127.0.0.1 in p2p_tx_isolated_peers must suppress outbound tx gossip"
        );
        drop(ok_client);

        // Apply both golden blocks, shut down cleanly (`sync_disk()`), and verify on-disk files.
        for raw in &raw_blocks {
            handle
                .apply_raw_block(raw.clone())
                .await
                .expect("apply golden block");
        }
        let disk_stats = handle
            .ship_archive()
            .expect("ship archive")
            .disk_stats()
            .expect("disk store stats");
        assert_eq!(disk_stats.total_block_count, 2);
        assert_eq!(disk_stats.begin_block_num, 458_494_129);
        assert_eq!(disk_stats.last_block_num, 458_494_130);
        handle.wait_stopped().await.expect("clean shutdown");

        assert!(ship_dir.join(crate::ship_store::SHIP_LOG_FILENAME).exists());
        assert!(
            ship_dir
                .join(crate::ship_store::SHIP_INDEX_FILENAME)
                .exists()
        );

        // Restart WITHOUT snapshot and verify SHiP disk history serves both blocks immediately.
        let mut resume_cfg = boot_cfg;
        resume_cfg.snapshot = None;
        let resumed = NodeRuntime::start(resume_cfg)
            .await
            .expect("restart runtime with persistent SHiP disk store");
        let ship_addr = resumed.ship_local_addr().expect("ship addr");
        let (mut ship_client, _) =
            ShipWsClient::connect(ship_addr, Duration::from_secs(5), 4 * 1024 * 1024)
                .await
                .expect("ship connect after restart");
        ship_client
            .send_request(&ShipRequest::GetStatusV1)
            .await
            .expect("status v1");
        match ship_client.recv_result().await.expect("status reply") {
            ShipResult::GetStatusV1(st) => {
                assert_eq!(st.base.head.block_num, 458_494_130);
                assert_eq!(st.base.trace_begin_block, 458_494_129);
                assert_eq!(st.base.trace_end_block, 458_494_131);
                assert_eq!(st.finality_data_begin_block, 458_494_129);
                assert_eq!(st.finality_data_end_block, 458_494_131);
            }
            other => panic!("expected GetStatusV1, got {other:?}"),
        }
        ship_client
            .send_request(&ShipRequest::GetBlocksV1(GetBlocksRequestV1 {
                base: GetBlocksRequestV0 {
                    start_block_num: 458_494_129,
                    end_block_num: 458_494_131,
                    max_messages_in_flight: 2,
                    have_positions: vec![],
                    irreversible_only: false,
                    fetch_block: true,
                    fetch_traces: true,
                    fetch_deltas: true,
                },
                fetch_finality_data: true,
            }))
            .await
            .expect("get_blocks_v1 after restart");
        for expected in [458_494_129u32, 458_494_130u32] {
            match ship_client
                .recv_result()
                .await
                .expect("recv persisted block")
            {
                ShipResult::GetBlocksV1(r) => {
                    assert_eq!(r.base.this_block.unwrap().block_num, expected);
                    assert!(r.base.block.as_ref().is_some_and(|v| !v.is_empty()));
                    assert!(r.base.traces.as_ref().is_some_and(|v| !v.is_empty()));
                    assert!(r.base.deltas.as_ref().is_some_and(|v| !v.is_empty()));
                    assert!(r.finality_data.as_ref().is_some_and(|v| !v.is_empty()));
                }
                other => panic!("expected GetBlocksV1, got {other:?}"),
            }
        }
        ship_client.close().await.expect("ship close");
        resumed.wait_stopped().await.expect("second clean shutdown");

        // Verify a non-contiguous older `ship_dir` (last_block_num < committed base_head)
        // fails startup fast with an actionable error instead of silently bricking SHiP,
        // and recovers cleanly when `reset_from_snapshot = true`.
        let gapped_ship_dir = tmp.path().join("ship-gapped");
        {
            let mut stale_store =
                ShipDiskStore::open(&gapped_ship_dir).expect("open stale ship store");
            stale_store
                .append(&ShipBlockRecord {
                    block_num: 458_494_100,
                    block_id: Checksum256::from_bytes([0x44; 32]),
                    prev_block_id: Some(Checksum256::from_bytes([0x43; 32])),
                    raw_block: Some(vec![1, 2, 3]),
                    traces: None,
                    deltas: None,
                    finality_data: None,
                })
                .expect("append stale block");
        }
        let gapped_cfg = NodeRuntimeConfig {
            chain_id: spec.network.chain_id,
            spec: spec.clone(),
            allow_chain_id_override: false,
            snapshot: Some(snap_path.display().to_string()),
            reset_from_snapshot: false,
            snapshot_sha256: None,
            allow_insecure_http: false,
            backend: ReplayBackendKind::Mdbx,
            data_dir: tmp.path().join("gapped-node-data"),
            redb_path: None,
            mdbx_path: None,
            engine: ExecutionTier::Wasmi,
            p2p_listen: None,
            p2p_peers: Vec::new(),
            p2p_suppress_tx_gossip: false,
            p2p_tx_isolated_peers: Vec::new(),
            http_listen: None,
            ship_listen: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)),
            ship_dir: Some(gapped_ship_dir.clone()),
            monitor_listen: None,
            deep_api: None,
            wormdb: None,
            state_commitment_hook: false,
            finality_data_history: true,
            ship_retain_blocks: 0,
            snapshot_dir: None,
            snapshot_interval_blocks: None,
            enable_admin_snapshot_api: false,
            io_timeout: Duration::from_secs(10),
            max_frame_bytes: crate::p2p::DEFAULT_MAX_FRAME_BYTES,
            sync_batch_size: 16,
            contracts_console: false,
        };
        let gap_err = match NodeRuntime::start(gapped_cfg.clone()).await {
            Ok(_) => panic!("non-contiguous ship_dir behind base_head must fail startup"),
            Err(err) => err,
        };
        let gap_msg = format!("{gap_err:#}");
        assert!(
            gap_msg.contains("non-contiguous gap") && gap_msg.contains("--reset-from-snapshot"),
            "unexpected gapped ship_dir error: {gap_msg}"
        );

        let mut reset_gapped_cfg = gapped_cfg;
        reset_gapped_cfg.reset_from_snapshot = true;
        let recovered = NodeRuntime::start(reset_gapped_cfg)
            .await
            .expect("reset_from_snapshot must reset stale gapped ship_dir cleanly");
        recovered
            .apply_raw_block(raw_blocks[0].clone())
            .await
            .expect("apply block #458494129 after resetting gapped ship_dir");
        let st = recovered
            .ship_archive()
            .expect("ship archive")
            .disk_stats()
            .expect("disk stats");
        assert_eq!(st.total_block_count, 1);
        assert_eq!(st.last_block_num, 458_494_129);
        recovered
            .wait_stopped()
            .await
            .expect("shutdown recovered node");
    }

    #[test]
    fn light_proof_cache_bounds_fork_switch_and_lookup_semantics() {
        use antelope_crypto::{MerkleTree, sha256};
        use antelope_finality::{FinalityCore, FinalizerPolicy};
        use antelope_primitives::{BlockHeader, ProducerAuthoritySchedule, ProposerPolicy};
        use std::collections::BTreeSet;

        fn synthetic_id(block_num: u32, branch_tag: u8) -> Checksum256 {
            let mut bytes = [branch_tag; 32];
            bytes[0..4].copy_from_slice(&block_num.to_be_bytes());
            Checksum256::from_bytes(bytes)
        }

        fn synthetic_bootstrap(block_num: u32, branch_tag: u8) -> SavannaBootstrapState {
            let prev = synthetic_id(block_num.saturating_sub(1), branch_tag);
            let id = synthetic_id(block_num, branch_tag);
            let slot = BlockSlot::new(block_num);
            let header = BlockHeader {
                timestamp: slot,
                producer: Name::from_raw(0),
                confirmed: 0,
                previous: prev,
                transaction_mroot: Checksum256::ZERO,
                action_mroot: Checksum256::ZERO,
                schedule_version: 1,
                new_producers: None,
                header_extensions: Vec::new(),
            };
            SavannaBootstrapState {
                block_id: id,
                header,
                activated_protocol_features: BTreeSet::new(),
                core: FinalityCore::create_for_genesis_block(id, slot),
                active_finalizer_policy: FinalizerPolicy {
                    generation: 1,
                    threshold: 1,
                    finalizers: Vec::new(),
                },
                active_proposer_policy: ProposerPolicy {
                    proposal_time: slot,
                    proposer_schedule: ProducerAuthoritySchedule {
                        version: 1,
                        producers: Vec::new(),
                    },
                },
                latest_proposed_proposer_policy: None,
                latest_pending_proposer_policy: None,
                proposed_finalizer_policies: Vec::new(),
                pending_finalizer_policy: None,
                latest_qc_claim_block_active_finalizer_policy: None,
                finalizer_policy_generation: 1,
                last_pending_finalizer_policy_digest: Checksum256::ZERO,
                last_pending_finalizer_policy_start_timestamp: slot,
            }
        }

        fn synthetic_record(block_num: u32, branch_tag: u8) -> BlockActionProofRecord {
            let receipts = vec![
                sha256(&[b"r0", &block_num.to_le_bytes()[..], &[branch_tag]].concat()),
                sha256(&[b"r1", &block_num.to_le_bytes()[..], &[branch_tag]].concat()),
            ];
            let action_mroot = SavannaMerkle.root(&receipts);
            let leaf = FinalityLeafNode::new(
                block_num,
                BlockSlot::new(block_num),
                BlockSlot::new(block_num.saturating_sub(1)),
                sha256(&[b"fd", &block_num.to_le_bytes()[..], &[branch_tag]].concat()),
                action_mroot,
            );
            let mut tree = IncrementalMerkleTree::default();
            let pre_tree = tree.clone();
            tree.append(leaf.digest().expect("leaf digest"));
            BlockActionProofRecord {
                block_num,
                block_id: synthetic_id(block_num, branch_tag),
                action_mroot,
                finality_mroot: tree.root(),
                finality_leaf: leaf,
                pre_validation_tree: pre_tree,
                action_receipt_digests: receipts,
            }
        }

        let tmp = TempDir::new().expect("tempdir");
        let block_log = BlockLog::open(tmp.path().join("blocks")).expect("open block_log");
        let chain_id = Checksum256::from_bytes([0x42; 32]);
        let seed_head = ChainHeadInfo {
            lib_block_num: 98,
            lib_block_id: synthetic_id(98, 0x0A),
            head_block_num: 100,
            head_block_id: synthetic_id(100, 0x0A),
        };
        let provider = RuntimeBlockProvider::new(
            chain_id,
            block_log,
            seed_head,
            synthetic_bootstrap(100, 0x0A),
        );

        // Startup seed: LIB #98 is not cached, so Default falls back to head #100.
        let def0 = provider
            .get_light_bootstrap(LightBootstrapLookup::Default, TimingSpec::ANTELOPE_500MS)
            .expect("default bootstrap falls back to head");
        assert_eq!(def0.block_num, 100);
        assert_eq!(def0.block_id, synthetic_id(100, 0x0A));
        assert_eq!(def0.chain_id, chain_id);

        // Record branch A: #101..=#104 with LIB advancing to #102.
        for bn in 101..=104u32 {
            let lib = bn.saturating_sub(2);
            provider.record_light_proof(
                ChainHeadInfo {
                    lib_block_num: lib,
                    lib_block_id: synthetic_id(lib, 0x0A),
                    head_block_num: bn,
                    head_block_id: synthetic_id(bn, 0x0A),
                },
                synthetic_bootstrap(bn, 0x0A),
                synthetic_record(bn, 0x0A),
            );
        }

        // Default prefers cached LIB (#102) over head (#104).
        let def_lib = provider
            .get_light_bootstrap(LightBootstrapLookup::Default, TimingSpec::ANTELOPE_500MS)
            .expect("default prefers LIB");
        assert_eq!(def_lib.block_num, 102);

        // BlocksBehindHead(3) -> 104 - 3 = 101; BlocksBehindHead(999) clamps to earliest (#100).
        let behind3 = provider
            .get_light_bootstrap(
                LightBootstrapLookup::BlocksBehindHead(3),
                TimingSpec::ANTELOPE_500MS,
            )
            .expect("behind 3");
        assert_eq!(behind3.block_num, 101);
        let clamped = provider
            .get_light_bootstrap(
                LightBootstrapLookup::BlocksBehindHead(999),
                TimingSpec::ANTELOPE_500MS,
            )
            .expect("clamped to earliest");
        assert_eq!(clamped.block_num, 100);

        // Action proof by default index 0, explicit index 1, receipt_digest, and rejections.
        let p0 = provider
            .get_action_proof(BlockLookup::Num(103), None, None)
            .expect("default index 0");
        assert_eq!(p0.leaf_index, 0);
        assert_eq!(p0.leaf_count, 2);
        assert!(SavannaMerkle::verify_inclusion(
            &p0.action_mroot,
            &p0.receipt_digest,
            &p0.action_proof
        ));
        let p1 = provider
            .get_action_proof(BlockLookup::Id(synthetic_id(103, 0x0A)), Some(1), None)
            .expect("index 1 by block id");
        assert_eq!(p1.leaf_index, 1);
        let p1_by_digest = provider
            .get_action_proof(BlockLookup::Num(103), None, Some(p1.receipt_digest))
            .expect("lookup by receipt_digest");
        assert_eq!(p1_by_digest, p1);
        assert!(
            provider
                .get_action_proof(BlockLookup::Num(103), Some(2), None)
                .is_err()
        );
        assert!(
            provider
                .get_action_proof(BlockLookup::Num(103), Some(0), Some(p0.receipt_digest))
                .is_err()
        );

        // Record a block with 0 action receipts and verify clean BadRequest (no panic).
        let mut empty_rec = synthetic_record(105, 0x0A);
        empty_rec.action_receipt_digests.clear();
        provider.record_light_proof(
            ChainHeadInfo {
                lib_block_num: 102,
                lib_block_id: synthetic_id(102, 0x0A),
                head_block_num: 105,
                head_block_id: synthetic_id(105, 0x0A),
            },
            synthetic_bootstrap(105, 0x0A),
            empty_rec,
        );
        assert!(matches!(
            provider.get_action_proof(BlockLookup::Num(105), Some(0), None),
            Err(ApiError::BadRequest(_))
        ));

        // Fork switch to shorter branch B at #103b: must evict BOTH higher #104a AND replaced #103a!
        provider.record_light_proof(
            ChainHeadInfo {
                lib_block_num: 102,
                lib_block_id: synthetic_id(102, 0x0A),
                head_block_num: 103,
                head_block_id: synthetic_id(103, 0x0B),
            },
            synthetic_bootstrap(103, 0x0B),
            synthetic_record(103, 0x0B),
        );
        assert!(
            provider
                .get_light_bootstrap(
                    LightBootstrapLookup::Block(BlockLookup::Num(104)),
                    TimingSpec::ANTELOPE_500MS,
                )
                .is_err(),
            "stale higher height #104a must be evicted on fork switch"
        );
        assert!(
            provider
                .get_light_bootstrap(
                    LightBootstrapLookup::Block(BlockLookup::Id(synthetic_id(104, 0x0A))),
                    TimingSpec::ANTELOPE_500MS,
                )
                .is_err(),
            "stale higher block_id #104a must be evicted on fork switch"
        );
        assert!(
            provider
                .get_light_bootstrap(
                    LightBootstrapLookup::Block(BlockLookup::Id(synthetic_id(103, 0x0A))),
                    TimingSpec::ANTELOPE_500MS,
                )
                .is_err(),
            "replaced same-height block_id #103a must be evicted on fork switch"
        );
        assert!(
            provider
                .get_action_proof(BlockLookup::Id(synthetic_id(103, 0x0A)), Some(0), None)
                .is_err(),
            "replaced same-height action proof #103a must be evicted on fork switch"
        );
        assert!(
            provider
                .get_action_proof(BlockLookup::Num(104), Some(0), None)
                .is_err(),
            "stale higher action proof #104a must be evicted on fork switch"
        );
        let b103 = provider
            .get_light_bootstrap(
                LightBootstrapLookup::Block(BlockLookup::Num(103)),
                TimingSpec::ANTELOPE_500MS,
            )
            .expect("#103b present");
        assert_eq!(b103.block_id, synthetic_id(103, 0x0B));

        // Bounded capacity check: push > MAX_LIGHT_PROOF_CACHE_BLOCKS blocks and verify exact bound.
        let end_bn = 104 + (MAX_LIGHT_PROOF_CACHE_BLOCKS as u32) + 20;
        for bn in 104..=end_bn {
            provider.record_light_proof(
                ChainHeadInfo {
                    lib_block_num: bn.saturating_sub(2),
                    lib_block_id: synthetic_id(bn.saturating_sub(2), 0x0B),
                    head_block_num: bn,
                    head_block_id: synthetic_id(bn, 0x0B),
                },
                synthetic_bootstrap(bn, 0x0B),
                synthetic_record(bn, 0x0B),
            );
        }
        let guard = provider.light_cache.read().expect("light_cache read");
        assert_eq!(guard.bootstraps.len(), MAX_LIGHT_PROOF_CACHE_BLOCKS);
        assert_eq!(guard.bootstrap_ids.len(), MAX_LIGHT_PROOF_CACHE_BLOCKS);
        assert_eq!(guard.action_proofs.len(), MAX_LIGHT_PROOF_CACHE_BLOCKS);
        assert_eq!(guard.action_proof_ids.len(), MAX_LIGHT_PROOF_CACHE_BLOCKS);
        let earliest = *guard.bootstraps.keys().next().unwrap();
        assert_eq!(earliest, end_bn - (MAX_LIGHT_PROOF_CACHE_BLOCKS as u32) + 1);
        drop(guard);
        assert!(
            provider
                .get_light_bootstrap(
                    LightBootstrapLookup::Block(BlockLookup::Num(100)),
                    TimingSpec::ANTELOPE_500MS,
                )
                .is_err()
        );
        let oldest_clamped = provider
            .get_light_bootstrap(
                LightBootstrapLookup::BlocksBehindHead(10_000),
                TimingSpec::ANTELOPE_500MS,
            )
            .expect("clamped after eviction");
        assert_eq!(oldest_clamped.block_num, earliest);
    }

    #[tokio::test]
    async fn ship_disk_hot_ram_cap_and_arc_block_cache_sharing() {
        // 1. Verify hot RAM cap formula: defaults to 64 on disk, honors finite < 64, caps > 64.
        assert_eq!(
            ship_disk_hot_ram_capacity(0),
            DEFAULT_SHIP_DISK_HOT_RAM_CAPACITY
        );
        assert_eq!(DEFAULT_SHIP_DISK_HOT_RAM_CAPACITY, 64);
        assert_eq!(ship_disk_hot_ram_capacity(16), 16);
        assert_eq!(
            ship_disk_hot_ram_capacity(25_000),
            DEFAULT_SHIP_DISK_HOT_RAM_CAPACITY
        );

        let root = workspace_root();
        let spec = ChainSpec::from_toml_file(root.join("specs/telos-testnet.toml"))
            .expect("load telos-testnet spec");
        let snap_path = root.join(
            "crates/core/antelope-chain/tests/fixtures/telos_testnet_458494128_minimal.bin.gz",
        );
        let tmp = TempDir::new().expect("tempdir");

        let make_cfg =
            |name: &str, ship_dir: Option<PathBuf>, ship_retain_blocks: usize| NodeRuntimeConfig {
                chain_id: spec.network.chain_id,
                spec: spec.clone(),
                allow_chain_id_override: false,
                snapshot: Some(snap_path.display().to_string()),
                reset_from_snapshot: false,
                snapshot_sha256: None,
                allow_insecure_http: false,
                backend: ReplayBackendKind::Mem,
                data_dir: tmp.path().join(name),
                redb_path: None,
                mdbx_path: None,
                engine: ExecutionTier::Wasmi,
                p2p_listen: None,
                p2p_peers: Vec::new(),
                p2p_suppress_tx_gossip: false,
                p2p_tx_isolated_peers: Vec::new(),
                http_listen: None,
                ship_listen: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)),
                ship_dir,
                monitor_listen: None,
                deep_api: None,
                wormdb: None,
                state_commitment_hook: false,
                finality_data_history: true,
                ship_retain_blocks,
                snapshot_dir: None,
                snapshot_interval_blocks: None,
                enable_admin_snapshot_api: false,
                io_timeout: Duration::from_secs(10),
                max_frame_bytes: crate::p2p::DEFAULT_MAX_FRAME_BYTES,
                sync_batch_size: 16,
                contracts_console: false,
            };

        // 2a. Disk-backed SHiP with unlimited retention (`0`) -> hot RAM capped at 64.
        let disk_unlimited = NodeRuntime::start(make_cfg(
            "disk-unlimited",
            Some(tmp.path().join("ship-unlimited")),
            0,
        ))
        .await
        .expect("start disk-unlimited");
        assert_eq!(
            disk_unlimited
                .ship_archive()
                .expect("ship archive")
                .max_retained_blocks(),
            DEFAULT_SHIP_DISK_HOT_RAM_CAPACITY
        );
        disk_unlimited.wait_stopped().await.expect("stop");

        // 2b. Disk-backed SHiP with finite retention `16` -> hot RAM honors `16.min(64) == 16`.
        let disk_finite = NodeRuntime::start(make_cfg(
            "disk-finite",
            Some(tmp.path().join("ship-finite")),
            16,
        ))
        .await
        .expect("start disk-finite");
        assert_eq!(
            disk_finite
                .ship_archive()
                .expect("ship archive")
                .max_retained_blocks(),
            16
        );
        disk_finite.wait_stopped().await.expect("stop");

        // 2c. RAM-only SHiP (`ship_dir = None`, `ship_retain_blocks = 0`) -> keeps 4,096.
        let ram_only = NodeRuntime::start(make_cfg("ram-only", None, 0))
            .await
            .expect("start ram-only");
        assert_eq!(
            ram_only
                .ship_archive()
                .expect("ship archive")
                .max_retained_blocks(),
            DEFAULT_SHIP_ARCHIVE_CAPACITY
        );
        ram_only.wait_stopped().await.expect("stop");

        // 3. Verify `ReversibleBlockCache` shares a single `Arc<[u8]>` between `by_num` & `by_id`.
        let block_log = BlockLog::open(tmp.path().join("arc-blocks")).expect("open block_log");
        let bootstrap = {
            let mut st = ChainState::new_in_memory(ReversibleLimits::default());
            st.load_from_v8_snapshot(SnapshotInput::Path(&snap_path))
                .expect("load snap");
            let ctrl =
                SavannaChainController::from_chain_state_with_tier(spec, st, ExecutionTier::Wasmi)
                    .expect("ctrl");
            ctrl.header_state().to_bootstrap()
        };
        let provider = RuntimeBlockProvider::new(
            Checksum256::from_bytes([0x11; 32]),
            block_log,
            ChainHeadInfo::default(),
            bootstrap,
        );
        let blk_id = Checksum256::from_bytes([0x22; 32]);
        let shared: Arc<[u8]> = Arc::from(&[1u8, 2, 3, 4][..]);
        provider.record_applied_block(
            10,
            blk_id,
            Arc::clone(&shared),
            ChainHeadInfo {
                head_block_num: 10,
                head_block_id: blk_id,
                lib_block_num: 8,
                lib_block_id: Checksum256::ZERO,
            },
        );
        let cache = provider.cache.read().expect("cache read");
        let by_num_arc = &cache.by_num.get(&10).expect("by_num").1;
        let by_id_arc = cache.by_id.get(&blk_id).expect("by_id");
        assert!(
            Arc::ptr_eq(by_num_arc, by_id_arc),
            "ReversibleBlockCache must share one Arc<[u8]> between by_num and by_id"
        );
        assert!(Arc::ptr_eq(by_num_arc, &shared));
    }

    #[tokio::test]
    async fn runtime_wires_native_v2_spring_block_lookup_stream_skips_and_hybrid_lib_guard() {
        use crate::replay::read_blocks_file;
        use crate::ship_server::{
            GetBlocksRequestV0, GetBlocksRequestV1, ShipRequest, ShipResult, ShipWsClient,
        };
        use antelope_primitives::{BlockHeader, SignedBlockHeader, WireSignature};

        let root = workspace_root();
        let spec = ChainSpec::from_toml_file(root.join("specs/telos-testnet.toml"))
            .expect("load telos-testnet spec");
        let snap_path = root.join(
            "crates/core/antelope-chain/tests/fixtures/telos_testnet_458494128_minimal.bin.gz",
        );
        let blocks_path = root.join(
            "crates/core/antelope-chain/tests/fixtures/telos_testnet_blocks_458494129_458494130.json",
        );
        let raw_blocks = read_blocks_file(&blocks_path).expect("read golden blocks");
        assert_eq!(raw_blocks.len(), 2);
        let sb129 = SignedBlock::from_fc_bytes(&raw_blocks[0]).expect("decode #458494129");
        let sb130 = SignedBlock::from_fc_bytes(&raw_blocks[1]).expect("decode #458494130");
        let id128 = sb129.signed_header.header.previous;
        let id129 = sb129.block_id().expect("id129");
        let id130 = sb130.block_id().expect("id130");

        let tmp = TempDir::new().expect("tempdir");

        let mk_runtime_cfg =
            |name: &str,
             ship_dir: Option<PathBuf>,
             finality_data_history: bool,
             snapshot: Option<String>| NodeRuntimeConfig {
                chain_id: spec.network.chain_id,
                spec: spec.clone(),
                allow_chain_id_override: false,
                snapshot,
                reset_from_snapshot: false,
                snapshot_sha256: None,
                allow_insecure_http: false,
                backend: ReplayBackendKind::Mdbx,
                data_dir: tmp.path().join(name),
                redb_path: None,
                mdbx_path: None,
                engine: ExecutionTier::Wasmi,
                p2p_listen: None,
                p2p_peers: Vec::new(),
                p2p_suppress_tx_gossip: false,
                p2p_tx_isolated_peers: Vec::new(),
                http_listen: None,
                ship_listen: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)),
                ship_dir,
                monitor_listen: None,
                deep_api: None,
                wormdb: None,
                state_commitment_hook: false,
                finality_data_history,
                ship_retain_blocks: 0,
                snapshot_dir: None,
                snapshot_interval_blocks: None,
                enable_admin_snapshot_api: false,
                io_timeout: Duration::from_secs(10),
                max_frame_bytes: crate::p2p::DEFAULT_MAX_FRAME_BYTES,
                sync_batch_size: 16,
                contracts_console: false,
            };

        // -------------------------------------------------------------------------
        // 1. NativeV2 boot + hot-path stream skips (`deltas=false`, `finality=false`).
        // -------------------------------------------------------------------------
        let v2_ship_dir = tmp.path().join("v2-ship");
        let v2_storage = NodeStorageConfig {
            blocks_format: BlockLogFormat::NativeV2,
            ship_format: ShipStorageFormat::NativeV2,
            ship_trace_history: true,
            ship_chain_state_history: false,
            ..NodeStorageConfig::default()
        };
        let v2_handle = NodeRuntime::start_with_storage_options(
            mk_runtime_cfg(
                "node-v2",
                Some(v2_ship_dir.clone()),
                false,
                Some(snap_path.display().to_string()),
            ),
            v2_storage,
        )
        .await
        .expect("start NativeV2 runtime");
        assert_eq!(v2_handle.block_log_format(), BlockLogFormat::NativeV2);
        assert_eq!(
            v2_handle.ship_archive().unwrap().disk_format(),
            Some(ShipStorageFormat::NativeV2)
        );
        for raw in &raw_blocks {
            v2_handle
                .apply_raw_block(raw.clone())
                .await
                .expect("apply golden block on NativeV2");
        }
        let v2_ship_addr = v2_handle.ship_local_addr().expect("v2 ship addr");
        let (mut v2_ws, _) =
            ShipWsClient::connect(v2_ship_addr, Duration::from_secs(5), 4 * 1024 * 1024)
                .await
                .expect("connect v2 ship");
        v2_ws
            .send_request(&ShipRequest::GetStatusV1)
            .await
            .expect("v2 status");
        match v2_ws.recv_result().await.expect("v2 status reply") {
            ShipResult::GetStatusV1(st) => {
                assert_eq!(st.base.trace_begin_block, 458_494_129);
                assert_eq!(st.base.trace_end_block, 458_494_131);
                assert_eq!(st.base.chain_state_begin_block, 0);
                assert_eq!(st.base.chain_state_end_block, 0);
                assert_eq!(st.finality_data_begin_block, 0);
                assert_eq!(st.finality_data_end_block, 0);
            }
            other => panic!("expected GetStatusV1, got {other:?}"),
        }
        v2_ws
            .send_request(&ShipRequest::GetBlocksV1(GetBlocksRequestV1 {
                base: GetBlocksRequestV0 {
                    start_block_num: 458_494_129,
                    end_block_num: 458_494_131,
                    max_messages_in_flight: 2,
                    have_positions: vec![],
                    irreversible_only: false,
                    fetch_block: true,
                    fetch_traces: true,
                    fetch_deltas: true,
                },
                fetch_finality_data: true,
            }))
            .await
            .expect("v2 get_blocks_v1");
        for (i, expected_bn) in [458_494_129u32, 458_494_130u32].into_iter().enumerate() {
            match v2_ws.recv_result().await.expect("recv v2 block") {
                ShipResult::GetBlocksV1(r) => {
                    assert_eq!(r.base.this_block.unwrap().block_num, expected_bn);
                    assert_eq!(r.base.block.as_deref(), Some(raw_blocks[i].as_slice()));
                    assert!(r.base.traces.as_ref().is_some_and(|v| !v.is_empty()));
                    assert_eq!(
                        r.base.deltas, None,
                        "disabled chain_state_history must be skipped on hot path"
                    );
                    assert_eq!(
                        r.finality_data, None,
                        "disabled finality_data_history must be skipped on hot path"
                    );
                }
                other => panic!("expected GetBlocksV1, got {other:?}"),
            }
        }
        v2_ws.close().await.expect("close v2 ws");
        v2_handle.wait_stopped().await.expect("stop v2 runtime");
        assert!(
            !v2_ship_dir
                .join(crate::ship_store::SHIP_LOG_FILENAME)
                .exists(),
            "NativeV2 SHiP must not create legacy NativeV1 ship_history.log"
        );

        // Synthetic block #458,494,128 used to seed irreversible Spring `blocks.log` headers
        // (matching snapshot height) for cold Auto-detect resume and Hybrid cross-cutoff tests.
        let mut prev127 = [0x11u8; 32];
        prev127[0..4].copy_from_slice(&458_494_127u32.to_be_bytes());
        let sb128 = SignedBlock {
            signed_header: SignedBlockHeader {
                header: BlockHeader {
                    timestamp: BlockSlot::new(10_000),
                    producer: "eosio".parse::<Name>().unwrap(),
                    confirmed: 0,
                    previous: Checksum256::from_bytes(prev127),
                    transaction_mroot: Checksum256::ZERO,
                    action_mroot: Checksum256::ZERO,
                    schedule_version: 1,
                    new_producers: None,
                    header_extensions: Vec::new(),
                },
                producer_signature: WireSignature::K1([0u8; 65]),
            },
            transactions: Vec::new(),
            block_extensions: Vec::new(),
        };
        let raw128 = sb128.to_fc_bytes().expect("encode synthetic #458494128");
        let synthetic_id128 = sb128.block_id().expect("synthetic id128");

        // -------------------------------------------------------------------------
        // 2. Spring boot + `fetch_block = true` fallback via `RuntimeBlockProvider`
        //    (live + across cold Auto-detect restart).
        // -------------------------------------------------------------------------
        let spring_ship_dir = tmp.path().join("spring-ship");
        {
            // Seed irreversible Spring `blocks.log` at snapshot height #458,494,128 so `blocks/`
            // is non-empty on disk (Spring creates `blocks.log` lazily on first irreversible block)
            // and cold `Auto` resume auto-detects `BlockLogFormat::Spring`.
            let spring_blocks_dir = tmp.path().join("node-spring").join("blocks");
            let mut log = BlockLog::open_with_config(
                &spring_blocks_dir,
                BlockLogConfig::spring().with_chain_id(spec.network.chain_id),
            )
            .expect("seed node-spring blocks");
            log.append_raw(458_494_128, synthetic_id128, &raw128)
                .expect("append #458494128 to node-spring blocks");
        }
        let spring_storage = NodeStorageConfig {
            blocks_format: BlockLogFormat::Spring,
            ship_format: ShipStorageFormat::Spring,
            ship_zlib_level: 1,
            ..NodeStorageConfig::default()
        };
        let sp_handle = NodeRuntime::start_with_storage_options(
            mk_runtime_cfg(
                "node-spring",
                Some(spring_ship_dir.clone()),
                true,
                Some(snap_path.display().to_string()),
            ),
            spring_storage,
        )
        .await
        .expect("start Spring runtime");
        assert_eq!(sp_handle.block_log_format(), BlockLogFormat::Spring);
        assert_eq!(
            sp_handle.ship_archive().unwrap().disk_format(),
            Some(ShipStorageFormat::Spring)
        );
        for raw in &raw_blocks {
            sp_handle
                .apply_raw_block(raw.clone())
                .await
                .expect("apply golden block on Spring");
        }
        // Spring SHiP stores `raw_block == None` on disk & hot cache; verify `fetch_block = true`
        // serves exact signed_block bytes via attached `RuntimeBlockProvider` fallback.
        assert_eq!(
            sp_handle
                .ship_archive()
                .unwrap()
                .get_block(458_494_129)
                .unwrap()
                .raw_block,
            None
        );
        let sp_ship_addr = sp_handle.ship_local_addr().expect("spring ship addr");
        let (mut sp_ws, _) =
            ShipWsClient::connect(sp_ship_addr, Duration::from_secs(5), 4 * 1024 * 1024)
                .await
                .expect("connect spring ship");
        sp_ws
            .send_request(&ShipRequest::GetBlocksV1(GetBlocksRequestV1 {
                base: GetBlocksRequestV0 {
                    start_block_num: 458_494_129,
                    end_block_num: 458_494_131,
                    max_messages_in_flight: 2,
                    have_positions: vec![],
                    irreversible_only: false,
                    fetch_block: true,
                    fetch_traces: true,
                    fetch_deltas: true,
                },
                fetch_finality_data: true,
            }))
            .await
            .expect("spring get_blocks_v1");
        for (i, expected_bn) in [458_494_129u32, 458_494_130u32].into_iter().enumerate() {
            match sp_ws.recv_result().await.expect("recv spring block") {
                ShipResult::GetBlocksV1(r) => {
                    assert_eq!(r.base.this_block.unwrap().block_num, expected_bn);
                    assert_eq!(
                        r.base.block.as_deref(),
                        Some(raw_blocks[i].as_slice()),
                        "Spring SHiP must serve full signed_block via RuntimeBlockProvider fallback"
                    );
                    assert!(r.base.traces.as_ref().is_some_and(|v| !v.is_empty()));
                    assert!(r.base.deltas.as_ref().is_some_and(|v| !v.is_empty()));
                    assert!(r.finality_data.as_ref().is_some_and(|v| !v.is_empty()));
                }
                other => panic!("expected GetBlocksV1, got {other:?}"),
            }
        }
        sp_ws.close().await.expect("close spring ws");
        sp_handle.wait_stopped().await.expect("stop spring runtime");
        assert!(spring_ship_dir.join("trace_history.log").is_file());
        assert!(spring_ship_dir.join("chain_state_history.log").is_file());
        assert!(spring_ship_dir.join("finality_data_history.log").is_file());

        // Cold Auto-detect restart WITHOUT snapshot: Spring SHiP `fetch_block = true` continues
        // serving full signed blocks seamlessly via `RuntimeBlockProvider`.
        let sp_resumed = NodeRuntime::start_with_storage_options(
            mk_runtime_cfg("node-spring", Some(spring_ship_dir.clone()), true, None),
            NodeStorageConfig::default(),
        )
        .await
        .expect("resume Spring runtime with Auto format");
        assert_eq!(sp_resumed.block_log_format(), BlockLogFormat::Spring);
        assert_eq!(
            sp_resumed.ship_archive().unwrap().disk_format(),
            Some(ShipStorageFormat::Spring)
        );
        let (mut sp_ws2, _) = ShipWsClient::connect(
            sp_resumed.ship_local_addr().unwrap(),
            Duration::from_secs(5),
            4 * 1024 * 1024,
        )
        .await
        .expect("connect resumed spring ship");
        sp_ws2
            .send_request(&ShipRequest::GetBlocksV1(GetBlocksRequestV1 {
                base: GetBlocksRequestV0 {
                    start_block_num: 458_494_129,
                    end_block_num: 458_494_131,
                    max_messages_in_flight: 2,
                    have_positions: vec![],
                    irreversible_only: false,
                    fetch_block: true,
                    fetch_traces: true,
                    fetch_deltas: false,
                },
                fetch_finality_data: false,
            }))
            .await
            .expect("resumed spring get_blocks_v1");
        for (i, expected_bn) in [458_494_129u32, 458_494_130u32].into_iter().enumerate() {
            match sp_ws2
                .recv_result()
                .await
                .expect("recv resumed spring block")
            {
                ShipResult::GetBlocksV1(r) => {
                    assert_eq!(r.base.this_block.unwrap().block_num, expected_bn);
                    assert_eq!(r.base.block.as_deref(), Some(raw_blocks[i].as_slice()));
                }
                other => panic!("expected GetBlocksV1, got {other:?}"),
            }
        }
        sp_ws2.close().await.expect("close resumed spring ws");
        sp_resumed
            .wait_stopped()
            .await
            .expect("stop resumed spring runtime");

        // -------------------------------------------------------------------------
        // 3. Hybrid `cutoff <= committed_lib` startup guard + valid Hybrid boot.
        // -------------------------------------------------------------------------
        // 3a. Seed RO Spring blocks & SHiP ending at #458,494,130 (> committed LIB #458,494,128).
        let ahead_spring_blocks = tmp.path().join("ahead-spring-blocks");
        {
            let mut log = BlockLog::open_with_config(
                &ahead_spring_blocks,
                BlockLogConfig::spring().with_chain_id(spec.network.chain_id),
            )
            .expect("seed ahead spring blocks");
            log.append_raw(458_494_129, id129, &raw_blocks[0])
                .expect("append 129");
            log.append_raw(458_494_130, id130, &raw_blocks[1])
                .expect("append 130");
        }
        let bad_hybrid_blocks_dir = tmp.path().join("node-hybrid-bad-blocks");
        let err_blk = match NodeRuntime::start_with_storage_options(
            mk_runtime_cfg(
                "node-hybrid-bad-blocks",
                None,
                true,
                Some(snap_path.display().to_string()),
            ),
            NodeStorageConfig {
                blocks_format: BlockLogFormat::Hybrid,
                blocks_spring_dir: Some(ahead_spring_blocks.clone()),
                ..NodeStorageConfig::default()
            },
        )
        .await
        {
            Ok(_) => panic!("Hybrid blocks cutoff > committed LIB must fail fast"),
            Err(err) => err,
        };
        assert!(
            format!("{err_blk:#}").contains("ahead of committed LIB"),
            "unexpected Hybrid blocks cutoff error: {err_blk:#}"
        );
        assert!(
            !bad_hybrid_blocks_dir
                .join("blocks")
                .join(BLOCKS_HYBRID_CUTOFF_FILENAME)
                .exists(),
            "failing Hybrid blocks guard must not persist hybrid_cutoff.toml"
        );

        let bad_hybrid_ship_dir = tmp.path().join("hybrid-bad-ship");
        let err_ship = match NodeRuntime::start_with_storage_options(
            mk_runtime_cfg(
                "node-hybrid-bad-ship",
                Some(bad_hybrid_ship_dir.clone()),
                true,
                Some(snap_path.display().to_string()),
            ),
            NodeStorageConfig {
                ship_format: ShipStorageFormat::Hybrid,
                ship_spring_dir: Some(spring_ship_dir.clone()),
                ..NodeStorageConfig::default()
            },
        )
        .await
        {
            Ok(_) => panic!("Hybrid SHiP cutoff > committed LIB must fail fast"),
            Err(err) => err,
        };
        assert!(
            format!("{err_ship:#}").contains("ahead of committed LIB"),
            "unexpected Hybrid SHiP cutoff error: {err_ship:#}"
        );
        assert!(
            !bad_hybrid_ship_dir
                .join(SHIP_HYBRID_CUTOFF_FILENAME)
                .exists(),
            "failing Hybrid SHiP guard must not persist hybrid_cutoff.toml"
        );

        // 3a-ii. Frozen rotated Spring SHiP segments sitting directly in `spring_dir` root
        //        (no active `.log`, no `retained/` subdir, `spring_retained_dir = None`) ahead of
        //        committed LIB must also reject before persisting `hybrid_cutoff.toml`.
        let root_rotated_spring_ship = tmp.path().join("root-rotated-spring-ship");
        {
            let mut ship = ShipDiskStore::open_with_options(
                &root_rotated_spring_ship,
                ShipDiskStoreOptions {
                    format: ShipStorageFormat::Spring,
                    stride: 2,
                    retained_dir: Some(PathBuf::new()),
                    zlib_level: 1,
                    ..ShipDiskStoreOptions::default()
                },
            )
            .expect("seed root-rotated spring ship");
            for (bn, bid, prev) in [
                (458_494_129u32, id129, id128),
                (458_494_130u32, id130, id129),
                (
                    458_494_131u32,
                    Checksum256::from_bytes({
                        let mut b = [0x31u8; 32];
                        b[0..4].copy_from_slice(&458_494_131u32.to_be_bytes());
                        b
                    }),
                    id130,
                ),
            ] {
                let pos = BlockPosition {
                    block_num: bn,
                    block_id: bid,
                };
                ship.replace_or_append_with_lib(
                    &ShipBlockRecord {
                        block_num: bn,
                        block_id: bid,
                        prev_block_id: Some(prev),
                        raw_block: None,
                        traces: Some(vec![0x00]),
                        deltas: Some(vec![0x00]),
                        finality_data: Some(vec![0x01]),
                    },
                    pos,
                )
                .expect("append root-rotated spring ship block");
            }
            ship.sync_all().expect("sync root-rotated spring ship");
        }
        // Strip active `.log`/`.index` files so ONLY frozen rotated `<stream>-*-*.log` files
        // remain directly in `spring_dir` root (and no `retained/` subdirectory exists).
        for prefix in [
            "trace_history",
            "chain_state_history",
            "finality_data_history",
        ] {
            let _ = fs::remove_file(root_rotated_spring_ship.join(format!("{prefix}.log")));
            let _ = fs::remove_file(root_rotated_spring_ship.join(format!("{prefix}.index")));
        }
        assert!(
            !root_rotated_spring_ship
                .join(DEFAULT_SPRING_RETAINED_DIR)
                .exists()
        );
        assert!(has_rotated_spring_ship_segments_in_dir(
            &root_rotated_spring_ship
        ));
        let bad_root_hybrid_ship_dir = tmp.path().join("hybrid-bad-root-ship");
        let err_root_ship = match NodeRuntime::start_with_storage_options(
            mk_runtime_cfg(
                "node-hybrid-bad-root-ship",
                Some(bad_root_hybrid_ship_dir.clone()),
                true,
                Some(snap_path.display().to_string()),
            ),
            NodeStorageConfig {
                ship_format: ShipStorageFormat::Hybrid,
                ship_spring_dir: Some(root_rotated_spring_ship),
                ship_spring_retained_dir: None,
                ..NodeStorageConfig::default()
            },
        )
        .await
        {
            Ok(_) => panic!("Hybrid SHiP root-rotated cutoff > committed LIB must fail fast"),
            Err(err) => err,
        };
        assert!(
            format!("{err_root_ship:#}").contains("ahead of committed LIB"),
            "unexpected Hybrid SHiP root-rotated cutoff error: {err_root_ship:#}"
        );
        assert!(
            !bad_root_hybrid_ship_dir
                .join(SHIP_HYBRID_CUTOFF_FILENAME)
                .exists(),
            "failing Hybrid SHiP root-rotated guard must not persist hybrid_cutoff.toml"
        );

        // 3b. Valid Hybrid boot (`cutoff == committed_lib == 458,494,128`): RO Spring #458,494,128
        //     + RW NativeV2 #458,494,129..=#458,494,130 streamed seamlessly over SHiP WebSocket.
        let valid_spring_blocks = tmp.path().join("valid-spring-blocks");
        let valid_spring_ship = tmp.path().join("valid-spring-ship");
        {
            let mut log = BlockLog::open_with_config(
                &valid_spring_blocks,
                BlockLogConfig::spring().with_chain_id(spec.network.chain_id),
            )
            .expect("seed valid spring blocks");
            log.append_raw(458_494_128, synthetic_id128, &raw128)
                .expect("append #458494128");
        }
        {
            let mut ship = ShipDiskStore::open_with_options(
                &valid_spring_ship,
                ShipDiskStoreOptions {
                    format: ShipStorageFormat::Spring,
                    zlib_level: 1,
                    ..ShipDiskStoreOptions::default()
                },
            )
            .expect("seed valid spring ship");
            let pos128 = BlockPosition {
                block_num: 458_494_128,
                block_id: id128,
            };
            ship.replace_or_append_with_lib(
                &ShipBlockRecord {
                    block_num: 458_494_128,
                    block_id: id128,
                    prev_block_id: Some(Checksum256::from_bytes(prev127)),
                    raw_block: None,
                    traces: Some(vec![0x00]),
                    deltas: Some(vec![0x00]),
                    finality_data: Some(vec![0x01, 0x02]),
                },
                pos128,
            )
            .expect("append spring ship #458494128");
            ship.sync_all().expect("sync valid spring ship");
        }

        let hybrid_ship_dir = tmp.path().join("hybrid-ship");
        let hyb_handle = NodeRuntime::start_with_storage_options(
            mk_runtime_cfg(
                "node-hybrid-ok",
                Some(hybrid_ship_dir.clone()),
                true,
                Some(snap_path.display().to_string()),
            ),
            NodeStorageConfig {
                blocks_format: BlockLogFormat::Hybrid,
                blocks_spring_dir: Some(valid_spring_blocks),
                blocks_hybrid_cutoff_block: Some(458_494_128),
                ship_format: ShipStorageFormat::Hybrid,
                ship_spring_dir: Some(valid_spring_ship),
                ship_hybrid_cutoff_block: Some(458_494_128),
                ..NodeStorageConfig::default()
            },
        )
        .await
        .expect("valid Hybrid runtime (cutoff == committed LIB) must start cleanly");
        assert_eq!(hyb_handle.block_log_format(), BlockLogFormat::Hybrid);
        assert_eq!(
            hyb_handle.ship_archive().unwrap().disk_format(),
            Some(ShipStorageFormat::Hybrid)
        );
        for raw in &raw_blocks {
            hyb_handle
                .apply_raw_block(raw.clone())
                .await
                .expect("apply golden block on Hybrid");
        }
        let (mut hyb_ws, _) = ShipWsClient::connect(
            hyb_handle.ship_local_addr().unwrap(),
            Duration::from_secs(5),
            4 * 1024 * 1024,
        )
        .await
        .expect("connect Hybrid ship");
        hyb_ws
            .send_request(&ShipRequest::GetBlocksV1(GetBlocksRequestV1 {
                base: GetBlocksRequestV0 {
                    start_block_num: 458_494_128,
                    end_block_num: 458_494_131,
                    max_messages_in_flight: 3,
                    have_positions: vec![],
                    irreversible_only: false,
                    fetch_block: true,
                    fetch_traces: true,
                    fetch_deltas: true,
                },
                fetch_finality_data: true,
            }))
            .await
            .expect("hybrid cross-cutoff get_blocks_v1");
        let expected_blocks: [(u32, &[u8]); 3] = [
            (458_494_128, raw128.as_slice()),
            (458_494_129, raw_blocks[0].as_slice()),
            (458_494_130, raw_blocks[1].as_slice()),
        ];
        for (expected_bn, expected_raw) in expected_blocks {
            match hyb_ws.recv_result().await.expect("recv Hybrid block") {
                ShipResult::GetBlocksV1(r) => {
                    assert_eq!(r.base.this_block.unwrap().block_num, expected_bn);
                    assert_eq!(
                        r.base.block.as_deref(),
                        Some(expected_raw),
                        "Hybrid SHiP must serve block #{expected_bn} seamlessly across cutoff"
                    );
                    assert!(r.base.traces.is_some());
                    assert!(r.base.deltas.is_some());
                    assert!(r.finality_data.is_some());
                }
                other => panic!("expected GetBlocksV1, got {other:?}"),
            }
        }
        hyb_ws.close().await.expect("close Hybrid ws");
        hyb_handle
            .wait_stopped()
            .await
            .expect("stop Hybrid runtime");
        assert!(hybrid_ship_dir.join(SHIP_HYBRID_CUTOFF_FILENAME).is_file());
    }

    #[test]
    fn resolve_telemetry_extra_dirs_resolves_relative_spring_retained_against_spring_dir() {
        let tmp = TempDir::new().expect("tempdir");
        let data_dir = tmp.path().join("node");
        let blocks_dir = data_dir.join("blocks");
        let ship_dir = data_dir.join("ship");
        let spring_blocks_dir = tmp.path().join("spring-blocks");
        let spring_blocks_sibling_ret = tmp.path().join("spring-blocks-retained");
        let spring_ship_dir = tmp.path().join("spring-ship");
        let spring_ship_nested_ret = spring_ship_dir.join("retained");
        let abs_ret = tmp.path().join("abs-retained");

        fs::create_dir_all(&blocks_dir).unwrap();
        fs::create_dir_all(&ship_dir).unwrap();
        fs::create_dir_all(&spring_blocks_dir).unwrap();
        fs::create_dir_all(&spring_blocks_sibling_ret).unwrap();
        fs::create_dir_all(&spring_ship_nested_ret).unwrap();
        fs::create_dir_all(&abs_ret).unwrap();

        // 1. Direct unit checks for relative (`retained`, `../...`), absolute, and unset `spring_dir`.
        assert_eq!(
            resolve_telemetry_extra_dirs(
                Some(&spring_blocks_dir),
                Some(Path::new("../spring-blocks-retained")),
            ),
            vec![
                spring_blocks_dir.clone(),
                spring_blocks_dir.join("../spring-blocks-retained"),
            ]
        );
        assert_eq!(
            resolve_telemetry_extra_dirs(Some(&spring_ship_dir), Some(Path::new("retained"))),
            vec![spring_ship_dir.clone(), spring_ship_dir.join("retained")]
        );
        assert_eq!(
            resolve_telemetry_extra_dirs(Some(&spring_blocks_dir), Some(&abs_ret)),
            vec![spring_blocks_dir.clone(), abs_ret]
        );
        assert!(
            resolve_telemetry_extra_dirs(None, Some(Path::new("retained"))).is_empty(),
            "relative spring_retained_dir without spring_dir must never leak CWD-relative path"
        );

        // 2. End-to-end TelemetryHub byte accounting with sibling `../spring-blocks-retained`
        //    and nested `retained` (deduplicated against `spring_ship_dir` recursion).
        fs::write(blocks_dir.join("blocks_active.zblk"), vec![0x11; 100]).unwrap();
        fs::write(spring_blocks_dir.join("blocks.log"), vec![0x22; 200]).unwrap();
        fs::write(
            spring_blocks_sibling_ret.join("blocks-1-10.log"),
            vec![0x33; 300],
        )
        .unwrap();
        fs::write(
            spring_blocks_sibling_ret.join("blocks-1-10.index"),
            vec![0x44; 40],
        )
        .unwrap();

        fs::write(ship_dir.join("ship_active.zseg"), vec![0x55; 500]).unwrap();
        fs::write(
            spring_ship_nested_ret.join("trace_history-1-10.log"),
            vec![0x66; 600],
        )
        .unwrap();
        fs::write(
            spring_ship_nested_ret.join("trace_history-1-10.index"),
            vec![0x77; 70],
        )
        .unwrap();

        let telemetry = TelemetryHub::new(TelemetryInit {
            network: "test-net".to_owned(),
            chain_id: Checksum256::ZERO,
            backend: "mdbx",
            engine: "wasmi",
            timing: antelope_primitives::TimingSpec {
                block_interval_ms: 500,
                epoch_ms: 946_684_800_000,
                blocks_per_round: 12,
            },
            boot_mode_label: "snapshot".to_owned(),
            data_dir: data_dir.clone(),
            state_path: None,
            blocks_dir,
            fork_db_path: data_dir.join("fork_db.dat"),
            configured_peers: Vec::new(),
            http_listen: None,
            ship_listen: None,
            p2p_listen: None,
            monitor_listen: None,
            deep_api_listen: None,
            wormdb_endpoint: None,
            producer_names: Vec::new(),
            finalizer_keys_count: 0,
        });
        telemetry.set_storage_dirs(
            Some(ship_dir),
            resolve_telemetry_extra_dirs(
                Some(&spring_blocks_dir),
                Some(Path::new("../spring-blocks-retained")),
            ),
            resolve_telemetry_extra_dirs(Some(&spring_ship_dir), Some(Path::new("retained"))),
        );
        telemetry.sample_1hz_tick();

        let snap = telemetry.snapshot(0, 0, 0);
        assert_eq!(
            snap.storage.block_log_bytes,
            100 + 200 + 300,
            "sibling ../spring-blocks-retained .log must be counted"
        );
        assert_eq!(
            snap.storage.block_index_bytes, 40,
            "sibling ../spring-blocks-retained .index must be counted"
        );
        assert_eq!(
            snap.storage.ship_log_bytes,
            500 + 600,
            "nested spring_ship/retained .log must be counted once without double counting"
        );
        assert_eq!(
            snap.storage.ship_index_bytes, 70,
            "nested spring_ship/retained .index must be counted once"
        );
    }
}

#[cfg(test)]
mod prr052_prr078_runtime_tests {
    use super::*;
    use antelope_state::{ChainbaseTable, StateStore, encode_u64_key};
    use std::net::{IpAddr, Ipv4Addr};
    use tempfile::TempDir;

    fn workspace_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(|p| p.parent())
            .and_then(|p| p.parent())
            .expect("workspace root")
            .to_path_buf()
    }

    fn test_config(data_dir: PathBuf, backend: ReplayBackendKind) -> NodeRuntimeConfig {
        let root = workspace_root();
        let spec = ChainSpec::from_toml_file(root.join("specs/telos-testnet.toml"))
            .expect("load telos-testnet spec");
        let snap_path = root.join(
            "crates/core/antelope-chain/tests/fixtures/telos_testnet_458494128_minimal.bin.gz",
        );
        NodeRuntimeConfig {
            chain_id: spec.network.chain_id,
            spec,
            allow_chain_id_override: false,
            snapshot: Some(snap_path.display().to_string()),
            reset_from_snapshot: false,
            snapshot_sha256: None,
            allow_insecure_http: false,
            backend,
            data_dir,
            redb_path: None,
            mdbx_path: None,
            engine: ExecutionTier::Wasmi,
            p2p_listen: None,
            p2p_peers: Vec::new(),
            p2p_suppress_tx_gossip: false,
            p2p_tx_isolated_peers: Vec::new(),
            http_listen: None,
            ship_listen: None,
            ship_dir: None,
            monitor_listen: None,
            deep_api: None,
            wormdb: None,
            state_commitment_hook: false,
            finality_data_history: false,
            ship_retain_blocks: 16,
            snapshot_dir: None,
            snapshot_interval_blocks: None,
            enable_admin_snapshot_api: false,
            io_timeout: Duration::from_secs(10),
            max_frame_bytes: crate::p2p::DEFAULT_MAX_FRAME_BYTES,
            sync_batch_size: 16,
            contracts_console: false,
        }
    }

    fn synthetic_id(block_num: u32) -> Checksum256 {
        let mut bytes = [0u8; 32];
        bytes[..4].copy_from_slice(&block_num.to_be_bytes());
        bytes[31] = 0x52;
        Checksum256::from_bytes(bytes)
    }

    /// Commits `count` small synthetic blocks without ever advancing LIB (finality stall).
    fn commit_blocks_with_frozen_lib<B: FinalizedBackend>(state: &mut ChainState<B>, count: u32) {
        for bn in 1..=count {
            let mut blk = state.open_block_session().expect("open block session");
            blk.put(
                ChainbaseTable::Account,
                &encode_u64_key(u64::from(bn)),
                &[bn as u8; 24],
            )
            .expect("put");
            if let Err(e) = blk.commit_block(bn, synthetic_id(bn)) {
                panic!("block #{bn} rejected while LIB is frozen: {e}");
            }
        }
    }

    #[test]
    fn prr052_default_node_state_keeps_committing_past_256_unfinalized_blocks() {
        // Old construction path (in-memory caps with no WAL, here the former 256-block default)
        // hits the wall at 257.
        let mut legacy = ChainState::new_in_memory(ReversibleLimits {
            max_in_memory_blocks: 256,
            max_resident_bytes: 512 * 1024 * 1024,
            wal_spill_dir: None,
            ..ReversibleLimits::default()
        });
        let mut legacy_err = None;
        for bn in 1..=300u32 {
            let mut blk = legacy.open_block_session().unwrap();
            blk.put(
                ChainbaseTable::Account,
                &encode_u64_key(u64::from(bn)),
                &[1u8; 24],
            )
            .unwrap();
            if let Err(e) = blk.commit_block(bn, synthetic_id(bn)) {
                legacy_err = Some((bn, e));
                break;
            }
        }
        let (failed_at, err) = legacy_err.expect("legacy limits must reject past 256 blocks");
        assert_eq!(failed_at, 257);
        assert!(matches!(err, StateError::ReversibleLimitExceeded { .. }));

        // Node construction path with default `[node]` settings: WAL spill enabled with the
        // `antelope-state` validation-node limits (`ReversibleLimits::unlimited_validation`: 3600
        // hot blocks, no byte cap), so the same stall keeps committing. (Spilling past the
        // in-memory limit is covered by the configured-small-limits test below.)
        let tmp = TempDir::new().unwrap();
        let data_dir = tmp.path().join("node-data");
        let cfg = test_config(data_dir.clone(), ReplayBackendKind::Mem);
        let settings = NodeStorageConfig::default().reversible_wal_settings(&data_dir);
        let (opened, _decision, wal_guard) =
            open_and_probe_state(&cfg, &settings).expect("open node state");
        assert_eq!(wal_guard.dir(), data_dir.join("reversible-wal").as_path());
        assert_eq!(
            settings.max_in_memory_blocks,
            antelope_state::DEFAULT_MAX_REVERSIBLE_BLOCKS
        );
        assert_eq!(
            settings.max_resident_bytes, 0,
            "default node byte cap is unlimited (no 4x live-overlay hard error)"
        );
        assert_eq!(
            settings.limits(),
            ReversibleLimits::unlimited_validation(Some(data_dir.join("reversible-wal")))
        );
        let OpenedChainState::Mem { mut state, .. } = opened else {
            panic!("expected mem backend");
        };
        commit_blocks_with_frozen_lib(&mut state, 300);
        assert_eq!(state.reversible_block_count(), 300);
        let stats = state.spillover_stats();
        assert_eq!(stats.blocks_spilled_to_wal, 0);
        assert_eq!(stats.blocks_kept_in_ram, 300);
    }

    #[test]
    fn prr052_configured_small_limits_spill_to_wal_through_long_finality_stall_and_restart() {
        let tmp = TempDir::new().unwrap();
        let data_dir = tmp.path().join("node-data");
        let wal_dir = tmp.path().join("custom-wal");
        let toml_text = format!(
            "[chain]\nspec = \"specs/telos-testnet.toml\"\n[node]\nreversible_wal_dir = {:?}\nreversible_max_in_memory_blocks = 8\nreversible_max_resident_bytes = 16777216\n",
            wal_dir.display().to_string()
        );
        let resolved = crate::config::resolve_run_options(
            Some(crate::config::NodeConfigFile::from_toml_str(&toml_text).unwrap()),
            crate::config::RunCliOverrides::default(),
        )
        .unwrap();
        let settings = resolved.storage_config().reversible_wal_settings(&data_dir);
        assert_eq!(settings.dir, wal_dir);

        // A stale WAL from a crashed previous run must not be trusted or appended to.
        fs::create_dir_all(&wal_dir).unwrap();
        fs::write(
            wal_dir.join(crate::reversible_wal::REVERSIBLE_WAL_FILE_NAME),
            b"garbage from a previous process",
        )
        .unwrap();

        let cfg = test_config(data_dir.clone(), ReplayBackendKind::Redb);
        let (opened, _decision, wal_guard) =
            open_and_probe_state(&cfg, &settings).expect("open redb node state");
        let OpenedChainState::Redb {
            mut state,
            shared_backend,
        } = opened
        else {
            panic!("expected redb backend");
        };

        // A second node pointed at the same WAL dir is refused while this one runs.
        let other_cfg = test_config(tmp.path().join("other-node"), ReplayBackendKind::Mem);
        let err = match open_and_probe_state(&other_cfg, &settings) {
            Ok(_) => panic!("shared reversible WAL dir must be refused"),
            Err(e) => e,
        };
        assert!(format!("{err:#}").contains("locked by another running node"));

        // ~5 minutes of 0.5 s blocks with LIB frozen: every commit succeeds, old blocks spill.
        commit_blocks_with_frozen_lib(&mut state, 600);
        assert_eq!(state.reversible_block_count(), 600);
        let stats = state.spillover_stats();
        assert_eq!(stats.blocks_kept_in_ram, 8);
        assert_eq!(stats.blocks_spilled_to_wal, 592);
        assert!(stats.wal_bytes_on_disk > 0);

        // Finality resumes: LIB jumps to head, spilled blocks drain from the WAL into the backend.
        state.commit_irreversible(600).expect("advance LIB");
        assert_eq!(state.reversible_block_count(), 0);
        assert_eq!(state.spillover_stats().blocks_spilled_to_wal, 0);
        assert_eq!(
            state
                .get(ChainbaseTable::Account, &encode_u64_key(1))
                .unwrap(),
            Some(vec![1u8; 24])
        );
        assert_eq!(
            state
                .get(ChainbaseTable::Account, &encode_u64_key(600))
                .unwrap(),
            Some(vec![600u32 as u8; 24])
        );

        // Restart on the same data dir reacquires the WAL dir cleanly.
        drop(state);
        drop(shared_backend);
        drop(wal_guard);
        let (_reopened, _decision, _guard) =
            open_and_probe_state(&cfg, &settings).expect("restart reopens WAL dir");
    }

    /// Leaves the persistent store at `state_path` with an interrupted snapshot import: the core
    /// sentinel is durable, but the import never committed its final checkpoint. No node marker
    /// file is written, so only the in-DB sentinel proves the store is incomplete.
    fn prr058_interrupt_snapshot_load(backend: ReplayBackendKind, state_path: &Path) {
        use std::io::Read;
        let gz = fs::read(workspace_root().join(
            "crates/core/antelope-chain/tests/fixtures/telos_testnet_458494128_minimal.bin.gz",
        ))
        .expect("read snapshot fixture");
        let mut raw = Vec::new();
        flate2::read::GzDecoder::new(gz.as_slice())
            .read_to_end(&mut raw)
            .expect("decompress snapshot fixture");
        let truncated = &raw[..raw.len() / 2];
        let check = |res: Result<antelope_state::SnapshotLoadSummary, StateError>,
                     sentinel: bool| {
            assert!(res.is_err(), "truncated snapshot must fail to import");
            assert!(sentinel, "interrupted import must leave the in-DB sentinel");
        };
        match backend {
            ReplayBackendKind::Redb => {
                let mut st = ChainState::open_redb(
                    state_path,
                    DurabilityMode::Deferred,
                    ReversibleLimits::default(),
                )
                .expect("open redb");
                let res = st.load_from_v8_snapshot(SnapshotInput::Bytes(truncated));
                check(res, st.has_incomplete_snapshot_load().unwrap());
            }
            ReplayBackendKind::Mdbx => {
                let mut st = ChainState::open_mdbx(
                    state_path,
                    DurabilityMode::NoMetaSync,
                    ReversibleLimits::default(),
                )
                .expect("open mdbx");
                let res = st.load_from_v8_snapshot(SnapshotInput::Bytes(truncated));
                check(res, st.has_incomplete_snapshot_load().unwrap());
            }
            ReplayBackendKind::Mem => unreachable!("persistent backends only"),
        }
        assert!(
            !crate::snapshot_import_marker::snapshot_import_marker_path(state_path).exists(),
            "this simulation exercises the in-DB sentinel without the marker file"
        );
    }

    fn prr058_has_sentinel(backend: ReplayBackendKind, state_path: &Path) -> bool {
        match backend {
            ReplayBackendKind::Redb => ChainState::open_redb(
                state_path,
                DurabilityMode::Deferred,
                ReversibleLimits::default(),
            )
            .unwrap()
            .has_incomplete_snapshot_load()
            .unwrap(),
            ReplayBackendKind::Mdbx => ChainState::open_mdbx(
                state_path,
                DurabilityMode::NoMetaSync,
                ReversibleLimits::default(),
            )
            .unwrap()
            .has_incomplete_snapshot_load()
            .unwrap(),
            ReplayBackendKind::Mem => unreachable!("persistent backends only"),
        }
    }

    #[tokio::test]
    async fn prr058_in_db_snapshot_sentinel_refuses_startup_until_reset_clears_it() {
        for backend in [ReplayBackendKind::Redb, ReplayBackendKind::Mdbx] {
            let tmp = TempDir::new().unwrap();
            let data_dir = tmp.path().join("node-data");
            let cfg = test_config(data_dir.clone(), backend);
            let state_path = persistent_state_path(&cfg).expect("persistent backend");
            fs::create_dir_all(&data_dir).unwrap();
            prr058_interrupt_snapshot_load(backend, &state_path);

            // Startup (with or without a snapshot configured) refuses the partial store with the
            // same operator message as the marker file.
            let mut resume_cfg = cfg.clone();
            resume_cfg.snapshot = None;
            for attempt in [cfg.clone(), resume_cfg.clone()] {
                let err = match NodeRuntime::start(attempt).await {
                    Ok(_) => panic!("{backend:?}: store with the in-DB sentinel must not start"),
                    Err(e) => format!("{e:#}"),
                };
                assert!(
                    err.contains(&format!(
                        "a previous snapshot import into {} did not complete",
                        state_path.display()
                    )),
                    "{backend:?}: {err}"
                );
                assert!(
                    err.contains("in-progress snapshot load sentinel"),
                    "{backend:?}: {err}"
                );
                assert!(
                    err.contains("Restart with --reset-from-snapshot and --snapshot"),
                    "{backend:?}: {err}"
                );
            }
            assert!(prr058_has_sentinel(backend, &state_path));

            // Defense in depth: with the marker file present too, the marker check still fires.
            let marker = SnapshotImportMarker::begin(&state_path).unwrap();
            let marker_path = marker.path().to_path_buf();
            drop(marker);
            let err = match NodeRuntime::start(cfg.clone()).await {
                Ok(_) => panic!("{backend:?}: marker + sentinel must not start"),
                Err(e) => format!("{e:#}"),
            };
            assert!(
                err.contains("did not complete (marker"),
                "{backend:?}: {err}"
            );

            // `--reset-from-snapshot` wipes the partial store, re-imports, and clears both.
            let mut reset_cfg = cfg.clone();
            reset_cfg.reset_from_snapshot = true;
            let handle = NodeRuntime::start(reset_cfg)
                .await
                .unwrap_or_else(|e| panic!("{backend:?}: reset must succeed: {e:#}"));
            assert_eq!(
                handle.boot_mode(),
                &BootMode::Snapshot {
                    block_num: 458_494_128
                }
            );
            handle.wait_stopped().await.expect("clean shutdown");
            assert!(
                !marker_path.exists(),
                "{backend:?}: reset removes the marker"
            );
            assert!(
                !prr058_has_sentinel(backend, &state_path),
                "{backend:?}: reset clears the in-DB sentinel"
            );

            // The re-imported store resumes normally.
            let resumed = NodeRuntime::start(resume_cfg)
                .await
                .unwrap_or_else(|e| panic!("{backend:?}: resume after reset: {e:#}"));
            assert!(
                matches!(resumed.boot_mode(), BootMode::Resumed { .. }),
                "{backend:?}: {:?}",
                resumed.boot_mode()
            );
            resumed.wait_stopped().await.expect("clean shutdown");
        }
    }

    #[test]
    fn prr052_max_reversible_blocks_gate_matches_spring() {
        // Spring: `max_reversible_blocks > 0 && head - lib > max_reversible_blocks`.
        assert!(!max_reversible_production_blocked(3_600, 3_700, 100));
        assert!(max_reversible_production_blocked(3_600, 3_701, 100));
        assert!(!max_reversible_production_blocked(0, 1_000_000, 1));
        assert!(!max_reversible_production_blocked(10, 5, 10));
    }

    #[tokio::test]
    async fn prr078_panicking_writer_thread_is_an_error_not_a_graceful_drain() {
        // Mirror the runtime wiring: the writer owns the drain trigger; the drain watcher drops
        // the drain-exit sender once that trigger closes.
        let failure = CriticalFailureSlot::new();
        let (drain_trigger_tx, mut drain_trigger_rx) = watch::channel::<Option<Duration>>(None);
        let (drain_exit_tx, drain_exit_rx) = watch::channel(false);
        let (writer_exit_tx, writer_exit_rx) = watch::channel(WriterThreadExit::Running);
        let watcher = tokio::spawn(async move {
            while drain_trigger_rx.changed().await.is_ok() {}
            drop(drain_exit_tx);
        });
        let thread_failure = Arc::clone(&failure);
        let writer = std::thread::spawn(move || {
            let returned =
                run_supervised_critical("antelope-chain-writer", &thread_failure, || {
                    let _owned_trigger = drain_trigger_tx;
                    panic!("simulated writer invariant violation");
                });
            let _ = writer_exit_tx.send(if returned {
                WriterThreadExit::Returned
            } else {
                WriterThreadExit::Panicked
            });
        });

        let res = tokio::time::timeout(
            Duration::from_secs(10),
            wait_drain_or_critical_failure(
                drain_exit_rx,
                failure.subscribe(),
                writer_exit_rx,
                || false,
            ),
        )
        .await
        .expect("must resolve promptly");
        let err = res.expect_err("writer panic must not be reported as a graceful drain");
        let text = format!("{err:#}");
        assert!(text.contains("antelope-chain-writer"), "{text}");
        assert!(
            text.contains("simulated writer invariant violation"),
            "{text}"
        );
        writer.join().expect("panic was contained by supervision");
        watcher.await.unwrap();

        // A genuine graceful drain still resolves Ok.
        let (drain_exit_tx, drain_exit_rx) = watch::channel(false);
        let (_writer_exit_tx, writer_exit_rx) = watch::channel(WriterThreadExit::Running);
        let ok_failure = CriticalFailureSlot::new();
        drain_exit_tx.send(true).unwrap();
        wait_drain_or_critical_failure(
            drain_exit_rx,
            ok_failure.subscribe(),
            writer_exit_rx,
            || false,
        )
        .await
        .expect("graceful drain is Ok");
    }

    #[tokio::test]
    async fn prr078_runtime_writer_panic_yields_error_with_payload_and_nonzero_stop() {
        let tmp = TempDir::new().expect("temp dir");
        let mut cfg = test_config(tmp.path().join("node-data"), ReplayBackendKind::Mem);
        cfg.http_listen = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
        let handle = NodeRuntime::start(cfg).await.expect("start NodeRuntime");
        assert!(handle.critical_failure().is_none());

        handle
            .writer
            .send_cmd_async(WriterCommand::PanicForTest(
                "injected chain writer panic".to_owned(),
            ))
            .await
            .expect("dispatch panic command");

        let drained = tokio::time::timeout(Duration::from_secs(30), handle.wait_for_drain_exit())
            .await
            .expect("drain-exit wait must resolve after a writer panic");
        let err = drained.expect_err("a writer panic must never look like a graceful drain");
        assert!(
            format!("{err:#}").contains("injected chain writer panic"),
            "{err:#}"
        );
        let failure = handle.critical_failure().expect("failure recorded");
        assert_eq!(failure.thread, "antelope-chain-writer");

        let stopped = handle.wait_stopped().await;
        let stop_err = stopped.expect_err("wait_stopped must surface the writer panic");
        assert!(format!("{stop_err:#}").contains("injected chain writer panic"));
    }

    #[tokio::test]
    async fn prr075_chain_writer_runs_on_an_execution_sized_stack() {
        // Before PRR-075 the writer had a fixed 16 MiB, below the 24 MiB native Winch needs for
        // `max_call_depth = 1024`.
        let vaulta = antelope_wasm_frontend::WasmConfig {
            max_call_depth: 1_024,
            ..antelope_wasm_frontend::WasmConfig::SPRING_DEFAULT
        };
        let tmp = TempDir::new().expect("temp dir");
        let cfg = test_config(tmp.path().join("node-data"), ReplayBackendKind::Mem);
        let handle = NodeRuntime::start(cfg).await.expect("start NodeRuntime");
        let stack = handle
            .writer_execution_stack_bytes()
            .expect("writer reports its execution stack");
        assert!(
            stack >= antelope_chain::DEFAULT_EXECUTION_THREAD_STACK_BYTES,
            "{stack}"
        );
        assert!(stack >= 32 * 1024 * 1024, "{stack}");
        assert!(
            stack >= antelope_chain::required_execution_thread_stack_bytes(&vaulta),
            "{stack}"
        );
        handle.wait_stopped().await.expect("clean shutdown");
    }

    #[test]
    fn prr075_writer_stack_is_sized_from_the_persisted_wasm_config() {
        use antelope_state::types::GlobalPropertyRow;

        let tmp = TempDir::new().expect("temp dir");
        let data_dir = tmp.path().join("node-data");
        let cfg = test_config(data_dir.clone(), ReplayBackendKind::Mem);
        let settings = NodeStorageConfig::default().reversible_wal_settings(&data_dir);
        let (mut opened, _decision, _wal_guard) =
            open_and_probe_state(&cfg, &settings).expect("open node state");
        let baseline = crate::exec_stack::baseline_execution_thread_stack_bytes();
        assert_eq!(opened.writer_stack_bytes(), baseline);

        // Governance raised `max_call_depth` far past what 32 MiB covers.
        let OpenedChainState::Mem { state, .. } = &mut opened else {
            panic!("expected mem backend");
        };
        let gp = GlobalPropertyRow {
            wasm_configuration: antelope_state::types::WasmConfig {
                max_mutable_global_bytes: 1_024,
                max_table_elements: 1_024,
                max_section_elements: 8_192,
                max_linear_memory_init: 65_536,
                max_func_local_bytes: 8_192,
                max_nested_structures: 1_024,
                max_symbol_bytes: 8_192,
                max_module_bytes: 20 * 1024 * 1024,
                max_code_bytes: 20 * 1024 * 1024,
                max_pages: 528,
                max_call_depth: 8_192,
            },
            ..GlobalPropertyRow::default()
        };
        state
            .put_global_property(&gp)
            .expect("store global property");
        let active = opened
            .active_wasm_config()
            .expect("read")
            .expect("active config");
        let required = antelope_chain::required_execution_thread_stack_bytes(&active);
        assert!(required > baseline);
        let sized = opened.writer_stack_bytes();
        assert!(sized >= required, "{sized} < {required}");
    }

    fn prr054_id(block_num: u32) -> Checksum256 {
        let mut bytes = [0x54u8; 32];
        bytes[..4].copy_from_slice(&block_num.to_be_bytes());
        Checksum256::from_bytes(bytes)
    }

    fn prr054_log_with(dir: &Path, range: std::ops::RangeInclusive<u32>) -> BlockLog {
        let mut log = BlockLog::open(dir).expect("open block log");
        for bn in range {
            log.append_raw(bn, prr054_id(bn), &bn.to_le_bytes())
                .expect("append block");
        }
        log
    }

    fn prr054_fork_db_with(path: &Path, range: std::ops::RangeInclusive<u32>) -> ForkDbStore {
        let mut fdb = ForkDbStore::open(path).expect("open fork_db");
        for bn in range {
            fdb.insert(ForkDbEntry {
                block_num: bn,
                block_id: prr054_id(bn),
                previous_id: prr054_id(bn - 1),
                raw_signed_block: bn.to_le_bytes().to_vec(),
            })
            .expect("insert fork_db entry");
        }
        fdb
    }

    #[test]
    fn prr054_block_log_append_rejects_gaps_and_failures_instead_of_skipping() {
        let root = workspace_root();
        let spec = ChainSpec::from_toml_file(root.join("specs/telos-testnet.toml"))
            .expect("load telos-testnet spec");
        let snap_path = root.join(
            "crates/core/antelope-chain/tests/fixtures/telos_testnet_458494128_minimal.bin.gz",
        );
        let bootstrap = {
            let mut st = ChainState::new_in_memory(ReversibleLimits::default());
            st.load_from_v8_snapshot(SnapshotInput::Path(&snap_path))
                .expect("load snap");
            let ctrl =
                SavannaChainController::from_chain_state_with_tier(spec, st, ExecutionTier::Wasmi)
                    .expect("ctrl");
            ctrl.header_state().to_bootstrap()
        };
        let tmp = TempDir::new().expect("tempdir");
        let block_log = BlockLog::open(tmp.path().join("blocks")).expect("open block_log");
        let provider = RuntimeBlockProvider::new(
            Checksum256::from_bytes([0x11; 32]),
            block_log,
            ChainHeadInfo::default(),
            bootstrap,
        );
        // State committed at #100: an empty block log must continue at #101.
        provider.set_block_log_base(100);
        assert_eq!(provider.block_log_next_block_num(), 101);
        assert_eq!(provider.block_log_durable_tip(), 100);

        let err = provider
            .append_finalized_to_log_with_sync(102, prr054_id(102), b"b102", false)
            .expect_err("first append must be #101, not #102");
        assert!(format!("{err:#}").contains("expects block #101"), "{err:#}");
        assert_eq!(provider.block_log_last_num(), 0);

        provider
            .append_finalized_to_log_with_sync(101, prr054_id(101), b"b101", false)
            .expect("append #101");
        let err = provider
            .append_finalized_to_log_with_sync(103, prr054_id(103), b"b103", false)
            .expect_err("a gap must be a hard error, never a silent skip");
        assert!(format!("{err:#}").contains("non-contiguous"), "{err:#}");
        assert_eq!(provider.block_log_last_num(), 101);

        // Unsynced appends do not advance the durable tip; an fsync does.
        assert_eq!(provider.block_log_durable_tip(), 100);
        provider.sync_block_log().expect("sync");
        assert_eq!(provider.block_log_durable_tip(), 101);

        // An injected I/O failure surfaces as an error; nothing is written.
        provider.inject_block_log_append_failures(1);
        let err = provider
            .append_finalized_to_log_with_sync(102, prr054_id(102), b"b102", true)
            .expect_err("injected failure must propagate");
        assert!(
            format!("{err:#}").contains("injected block log append failure"),
            "{err:#}"
        );
        assert_eq!(provider.block_log_last_num(), 101);
        provider
            .append_finalized_to_log_with_sync(102, prr054_id(102), b"b102", true)
            .expect("append #102 after the failpoint is consumed");
        assert_eq!(provider.block_log_durable_tip(), 102);
    }

    #[test]
    fn prr054_startup_reconcile_repairs_block_log_gap_from_fork_db_or_fails_fast() {
        let tmp = TempDir::new().expect("tempdir");
        let resumed = |num: u32| BlockLogBase {
            origin: StateOrigin::Resumed,
            block_num: num,
            block_id: prr054_id(num),
        };

        // 1. Block log #101..=#105, state committed at #108, fork_db.dat holds #103..=#110:
        //    the gap #106..=#108 is re-appended from fork_db.
        let mut log = prr054_log_with(&tmp.path().join("repair"), 101..=105);
        let fdb = prr054_fork_db_with(&tmp.path().join("repair-fork_db.dat"), 103..=110);
        let repaired = reconcile_block_log_with_state(&mut log, &fdb, resumed(108))
            .expect("gap covered by fork_db is repaired");
        assert_eq!(repaired, 3);
        assert_eq!(log.last_block_num(), Some(108));
        for bn in 101..=108 {
            assert_eq!(log.get_block_id_by_num(bn).unwrap(), Some(prr054_id(bn)));
        }
        drop(log);
        let reopened = BlockLog::open(tmp.path().join("repair")).expect("reopen repaired log");
        assert_eq!(reopened.last_block_num(), Some(108));

        // 2. fork_db.dat lacks #106: fail fast with an operator message, log untouched.
        let mut log = prr054_log_with(&tmp.path().join("uncovered"), 101..=105);
        let fdb = prr054_fork_db_with(&tmp.path().join("uncovered-fork_db.dat"), 107..=110);
        let err = reconcile_block_log_with_state(&mut log, &fdb, resumed(108))
            .expect_err("uncovered gap must fail fast");
        let text = format!("{err:#}");
        assert!(text.contains("ends at block #105"), "{text}");
        assert!(text.contains("block #106"), "{text}");
        assert!(text.contains("fork_db.dat cannot fill the gap"), "{text}");
        assert_eq!(log.last_block_num(), Some(105));

        // 3. fork_db chain does not link to the block log tip: refuse to repair.
        let mut log = prr054_log_with(&tmp.path().join("unlinked"), 101..=105);
        let mut fdb = prr054_fork_db_with(&tmp.path().join("unlinked-fork_db.dat"), 107..=108);
        fdb.insert(ForkDbEntry {
            block_num: 106,
            block_id: prr054_id(106),
            previous_id: Checksum256::from_bytes([0xEE; 32]),
            raw_signed_block: vec![6],
        })
        .unwrap();
        let err = reconcile_block_log_with_state(&mut log, &fdb, resumed(108))
            .expect_err("unlinked fork_db chain must not be appended");
        assert!(format!("{err:#}").contains("not an ancestor"), "{err:#}");
        assert_eq!(log.last_block_num(), Some(105));

        // 4. Block log ahead of or at the state with a matching block: nothing to repair.
        let empty = ForkDbStore::open(tmp.path().join("empty-fork_db.dat")).expect("empty fork_db");
        assert_eq!(
            reconcile_block_log_with_state(&mut log, &empty, resumed(103)).unwrap(),
            0
        );

        // 5. Block log starting after the committed state block + 1.
        let err = reconcile_block_log_with_state(&mut log, &empty, resumed(50))
            .expect_err("block log starting after state + 1 must be rejected");
        assert!(
            format!("{err:#}").contains("starts at block #101"),
            "{err:#}"
        );

        // 6. Snapshot boot (Spring rule `first <= head + 1 && head <= last`).
        let snapshot = |num: u32| BlockLogBase {
            origin: StateOrigin::Snapshot,
            block_num: num,
            block_id: prr054_id(num),
        };
        let err = reconcile_block_log_with_state(&mut log, &empty, snapshot(110))
            .expect_err("snapshot head past the block log end must be rejected");
        let text = format!("{err:#}");
        assert!(
            text.contains("contains neither the snapshot head block #110"),
            "{text}"
        );
        assert!(text.contains("new block log at #111"), "{text}");
        assert_eq!(
            reconcile_block_log_with_state(&mut log, &empty, snapshot(104)).unwrap(),
            0
        );
        let mut log_empty = BlockLog::open(tmp.path().join("empty-log")).expect("empty log");
        assert_eq!(
            reconcile_block_log_with_state(&mut log_empty, &empty, snapshot(110)).unwrap(),
            0
        );
    }
}

#[cfg(test)]
mod prr053_runtime_tests {
    use super::*;
    use tempfile::TempDir;

    fn id(n: u32) -> Checksum256 {
        let mut bytes = [0u8; 32];
        bytes[..4].copy_from_slice(&n.to_be_bytes());
        bytes[4] = 0xAB;
        Checksum256::from_bytes(bytes)
    }

    fn head(head_num: u32, lib_num: u32) -> ChainHeadInfo {
        ChainHeadInfo {
            lib_block_num: lib_num,
            lib_block_id: id(lib_num),
            head_block_num: head_num,
            head_block_id: id(head_num),
        }
    }

    #[test]
    fn prr053_read_cache_never_evicts_reversible_blocks_above_lib() {
        let mut cache = ReversibleBlockCache::default();
        let lib = 10u32;
        let head_num = lib + MAX_REVERSIBLE_CACHE_BLOCKS as u32 + 500;
        for n in 1..=head_num {
            let raw: Arc<[u8]> = Arc::from(n.to_le_bytes().as_slice());
            cache.record(n, id(n), raw, head(n, lib));
        }
        // Finality stalled at LIB 10: every reversible block above LIB is still served.
        for n in (lib + 1)..=head_num {
            let (cached_id, raw) = cache.by_num.get(&n).expect("reversible block cached");
            assert_eq!(*cached_id, id(n));
            assert_eq!(&raw[..], n.to_le_bytes().as_slice());
            assert!(cache.by_id.contains_key(&id(n)));
        }
        // Only finalized blocks were trimmed.
        assert_eq!(cache.by_num.len(), (head_num - lib) as usize);
        assert_eq!(cache.by_num.len(), cache.by_id.len());

        // Once finality resumes, finalized blocks are trimmed back to the normal bound.
        let next = head_num + 1;
        cache.record(next, id(next), Arc::from(&[1u8][..]), head(next, next - 1));
        assert_eq!(cache.by_num.len(), MAX_REVERSIBLE_CACHE_BLOCKS);
        assert_eq!(cache.by_id.len(), MAX_REVERSIBLE_CACHE_BLOCKS);
        assert!(cache.by_num.contains_key(&next));
    }

    #[test]
    fn prr053_fork_switch_pop_reads_raw_blocks_from_fork_db_first() {
        let tmp = TempDir::new().expect("tempdir");
        let mut fork_db = ForkDbStore::open(tmp.path().join("fork_db.dat")).expect("fork_db");
        fork_db
            .insert(ForkDbEntry {
                block_num: 42,
                block_id: id(42),
                previous_id: id(41),
                raw_signed_block: vec![4, 2],
            })
            .expect("insert");

        // A block evicted from the bounded read cache is still popped from fork_db.
        let mut fallback_used = false;
        let raw = reversible_raw_block_for_pop(&fork_db, &id(42), || {
            fallback_used = true;
            None
        });
        assert_eq!(raw, Some(vec![4, 2]));
        assert!(!fallback_used);

        // Blocks fork_db does not hold fall back to the other reversible sources.
        let raw = reversible_raw_block_for_pop(&fork_db, &id(43), || Some(vec![4, 3]));
        assert_eq!(raw, Some(vec![4, 3]));
        assert_eq!(
            reversible_raw_block_for_pop(&fork_db, &id(44), || None),
            None
        );
    }

    #[test]
    fn prr053_reversible_depth_alert_warns_on_threshold_growth_and_recovery() {
        let t = 240;
        assert_eq!(
            reversible_depth_alert_step(0, 3, t),
            (0, ReversibleDepthAlert::Quiet)
        );
        assert_eq!(
            reversible_depth_alert_step(0, 240, t),
            (240, ReversibleDepthAlert::Warn)
        );
        assert_eq!(
            reversible_depth_alert_step(240, 241, t),
            (240, ReversibleDepthAlert::Quiet)
        );
        assert_eq!(
            reversible_depth_alert_step(240, 479, t),
            (240, ReversibleDepthAlert::Quiet)
        );
        assert_eq!(
            reversible_depth_alert_step(240, 480, t),
            (480, ReversibleDepthAlert::Warn)
        );
        // A small dip that stays above the threshold does not re-arm or recover.
        assert_eq!(
            reversible_depth_alert_step(480, 300, t),
            (480, ReversibleDepthAlert::Quiet)
        );
        assert_eq!(
            reversible_depth_alert_step(480, 2, t),
            (0, ReversibleDepthAlert::Recovered)
        );
        assert_eq!(
            reversible_depth_alert_step(0, 2, t),
            (0, ReversibleDepthAlert::Quiet)
        );
        assert_eq!(
            reversible_depth_alert_step(0, 1_000_000, 0),
            (0, ReversibleDepthAlert::Quiet)
        );
    }
}
