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

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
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
    ChainInfoSnapshot, CurrencyBalanceBudgetedResult, CurrencyStats, CurrencyStatsBudgetedResult,
    DeepBlockEvent, DeepEventSink, DetailedBlockOutcome, ExecutionTier, HeadState,
    PreRecoveredBlock, PreRecoveredTx, PreRecoveryPool, ProduceBlockRequest, ProducedBlockOutcome,
    ProducersQueryRequest, ProducersQueryResult, ProtocolFeature, QueryBudget, RawCodeAndAbi,
    SavannaChainController, ShipBlockDeltas, ShipTraceExtras, SpeculativeTrxOptions,
    TableRowsRawResult, TableRowsRequest, TransactionTrace, speculative_advance_header_state,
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
    StateError, StateStore, get_finalized_account_abi,
};
use anyhow::{Context, Result, anyhow, bail, ensure};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::{mpsc as tokio_mpsc, oneshot, watch};
use tokio::task::JoinHandle;

use crate::account_query_index::{
    AccountQueryIndex, AccountQueryIndexStats, AccountQuerySeeder, FanoutCommitmentHook,
};
use crate::account_system_rows::{
    AccountDetails, AccountDetailsQuery, AccountReadHead, read_account_details,
    read_account_details_at,
};
use crate::api_queue::{
    ApiDrainHost, ApiEnvelope, ApiJob, ApiLane, ApiQueue, ApiQueueCapacities, ApiQueueCloseGuard,
    ApiSkip, DoorbellError, EnqueueError, ReadWindowPolicy,
};
use crate::block_gate::{
    BlockGate, GateAdmission, HeaderPrecheck, InFlightToken, InFlightWait,
    precheck_header_against_parent,
};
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
    DeepApiStatus, DeepDeltaArchive, DeepMutationRecord, DeepScanResult, DeepStateSource,
    DeepStreamEvent, finalized_scan_contract_rows_bounded, finalized_scan_prefix_bounded,
};
use crate::finalizer_worker::{
    FinalizerJob, FinalizerJobMode, FinalizerWorker, FinalizerWorkerProbe,
};
use crate::ha_mesh::{
    HaBlockIngest, HaChainHealth, HaGatedBlockSigner, HaGatedLocalBlsSigner, HaHandoffRequest,
    HaHandoffResponse, HaIngestFuture, HaMeshHandle, HaMeshService, HaMeshStatus, HaRoleEvent,
    HaSafetyStore, HaSigningGate, HaValidatedBlockIndex,
};
use crate::http_api::{
    ActionProofResponse, ApiError, BlockLookup, ChainApiService, HttpApiConfig, HttpApiHandle,
    HttpApiServer, LightBootstrapLookup, LightBootstrapResponse, SnapshotCreatedInfo,
    SpringRpcError,
};
use crate::monitor::{
    ActionSample, BlockLogBoundsFn, BlockTelemetryInput, ForkTreeView, MonitorConfig,
    MonitorServer, MonitorServerHandle, SharedStateCommitment, TelemetryHub, TelemetryInit,
};
use crate::p2p::{
    DEFAULT_SYNC_BATCH_SIZE, GoAwayMessage, GoAwayReason, NetMessage, P2pClient, P2pError,
    TimeMessage, VoteMessage as WireVoteMessage, generate_ephemeral_node_id,
};
use crate::p2p_server::{
    BlockProvider, ChainHeadInfo, DEFAULT_PEER_CONSENSUS_QUEUE, DEFAULT_PEER_CONSENSUS_QUEUE_BYTES,
    DEFAULT_PEER_SYNC_QUEUE, DEFAULT_PEER_SYNC_QUEUE_BYTES, DEFAULT_PEER_TX_QUEUE,
    DEFAULT_PEER_TX_QUEUE_BYTES, InboundCharge, InboundP2pEvent, InboundPeerControl, IpCidr,
    P2pServer, P2pServerConfig, P2pServerHandle, PeerCloseCause, PeerGossipPolicy, PeerQueue,
    PeerRegistry, PeerSyncServer, RehandshakeReply, SYNC_RESPONSE_TIMEOUT, SessionInboundBudget,
    encode_raw_variant_frame, encode_vote_payload, frame_payload, handshake_is_valid,
    idle_timeout_for_keepalive, is_transactions_only_address, min_blocks_distance,
    notice_peer_head, rehandshake_reply,
};
use crate::producer::{
    BranchInsertOutcome, DEFAULT_DRAIN_MIN_QUIET_SECONDS, FinalizerVoterPool, ForkVoteOutcome,
    PendingTrxPool, ProducerDrainRequest, ProducerDrainState, ProducerDrainStatus,
    ProducerNodeConfig, ProducerRuntimeOptions, ProducerRuntimeOptionsUpdate,
    ProductionPauseVoteTracker, ProductionPlan, QcProofMatchKind, SavannaForkTree, VotePauseReason,
    VotePauseStatus, WallClock, calculate_pending_block_slot, compute_producer_window,
    current_unix_us, extract_qc_from_signed_block, finality_vote_to_wire, is_last_block_of_round,
    is_safe_to_drain_now, plan_wall_clock_production, scheduled_producer_at, unix_us_to_slot,
    wire_vote_to_finality,
};
use crate::read_view::{FinalizedReadView, HeaderFacts, HeaderSource, HttpReadMode, ReadViewScope};
use crate::replay::ReplayBackendKind;
use crate::reversible_wal::{ReversibleWalGuard, ReversibleWalSettings, open_node_reversible_wal};
use crate::shadow::export_snapshot_v8_atomic;
use crate::ship_server::{
    BlockPosition, DEFAULT_SHIP_ARCHIVE_CAPACITY, DEFAULT_SHIP_DISK_HOT_RAM_CAPACITY, ShipArchive,
    ShipBlockLookup, ShipBlockRecord, ShipCompactorFatalHook, ShipCompactorHandle, ShipDurableCap,
    ShipServer, ShipServerConfig, ShipServerHandle, ShipWriteBarrier, ShipWriterFault,
};
use crate::ship_store::{
    HYBRID_CUTOFF_FILENAME as SHIP_HYBRID_CUTOFF_FILENAME, ShipDiskStore, ShipDiskStoreOptions,
    ShipStorageFormat, ShipStreamMask, detect_ship_storage_format,
};
use crate::ship_store_spring::{
    DEFAULT_SPRING_RETAINED_DIR, MAX_SPRING_ZLIB_LEVEL, SpringShipCatalogConfig, SpringShipStore,
    SpringShipStoreConfig,
};
use crate::ship_traces::{ShipBlockTraceInputs, pack_block_ship_traces};
use crate::snapshot_import_marker::{
    SnapshotImportMarker, ensure_no_incomplete_snapshot_load, ensure_no_interrupted_snapshot_import,
};
use crate::vote_processor::{
    VerifiedVote, VoteEvent, VotePeer, VoteProcessor, VoteProcessorConfig, VoteRelay,
    VoteTargetRegistry,
};
use crate::wormwire::{
    WormDbActionRecord, WormDbMutationRecord, WormDbPushConfig, WormDbPushEvent, WormDbPushHandle,
    WormDbPushSender, WormDbPushWorker, WormDbSinkStats, WormDbSinkStatsSnapshot,
};

/// Bounded command channel depth between async networking/API tasks and the single chain writer.
const WRITER_CHANNEL_CAPACITY: usize = 256;

/// Longest a Deep API ABI fallback read waits for the chain writer (PRR-045).
const DEEP_ABI_FALLBACK_TIMEOUT: Duration = Duration::from_secs(2);

/// Bounded ordered queue depth between `antelope-chain-writer` and the dedicated background
/// `antelope-ship-writer` serialization/compression/persistence thread.
const SHIP_WRITER_CHANNEL_CAPACITY: usize = 128;

/// Maximum buffered out-of-order blocks per outbound P2P peer sync session. The byte budget
/// ([`outbound_pending_byte_budget`]) and the sync window bound it first (PRR-051).
const MAX_OUTBOUND_PENDING_BLOCKS: usize = 256;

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
    /// Interval of the `time_message` keepalive pings sent to every P2P connection, inbound
    /// and outbound (Spring `p2p-keepalive-interval-ms`, default
    /// [`crate::p2p_server::DEFAULT_KEEPALIVE_INTERVAL`]). A connection that sends nothing for
    /// twice this long is closed, as Spring's heartbeat timeout does.
    pub p2p_keepalive_interval: Duration,
    /// Threads verifying peer Savanna votes off the chain writer (Spring `vote-threads`, default
    /// [`crate::config::DEFAULT_VOTE_THREADS`]). `0` disables vote processing: peer votes are
    /// dropped on arrival and never relayed, as Spring does.
    pub vote_threads: usize,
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
    /// Dispatched blocks whose receipts did not match the header `transaction_mroot`: no
    /// signature was recovered for them, the chain writer rejects them (PRR-047).
    pub prerecover_block_mroot_mismatch_skips: u64,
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
    prerecover_block_mroot_mismatch_skips: AtomicU64,
    prerecover_tx_hits: AtomicU64,
    prerecover_tx_misses: AtomicU64,
    prerecover_mempool_hints_supplied: AtomicU64,
    /// P2P counters exported to Prometheus; the receipts-mismatch skips are mirrored there.
    peer_stats: Option<Arc<PeerRegistry>>,
}

impl FastPathCounters {
    /// Counts one block whose receipts do not hash to its `transaction_mroot`, here and in the
    /// exported P2P counters (PRR-047).
    fn record_mroot_mismatch_skip(&self) {
        self.prerecover_block_mroot_mismatch_skips
            .fetch_add(1, Ordering::Relaxed);
        if let Some(stats) = &self.peer_stats {
            stats.record_prerecover_mroot_mismatch_skip();
        }
    }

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
            prerecover_block_mroot_mismatch_skips: self
                .prerecover_block_mroot_mismatch_skips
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
    /// Accepted and in-flight peer block ids, checked before any pre-recovery (PRR-047).
    block_gate: Arc<BlockGate>,
    /// Blocks peer votes can be verified against off the chain writer, published by the
    /// writer's Savanna fork tree (PRR-046).
    vote_targets: Arc<VoteTargetRegistry>,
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
            block_gate: Arc::new(BlockGate::default()),
            vote_targets: Arc::new(VoteTargetRegistry::default()),
        }
    }

    /// `true` when `block_id` is our head, our LIB, a canonical reversible block, or any block
    /// of the Savanna fork tree, side branches included (PRR-047). The fork tree publishes
    /// every node it holds to `vote_targets` and removes it when the node is pruned, so this
    /// stays exact however long finality stalls; [`BlockGate`]'s bounded set of accepted ids
    /// is only a cache in front of it.
    fn knows_block_id(&self, block_id: &Checksum256, info: &ChainHeadInfo) -> bool {
        *block_id == info.head_block_id
            || *block_id == info.lib_block_id
            || self
                .cache
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .by_id
                .contains_key(block_id)
            || self.vote_targets.contains(block_id)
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
        // Taken after the cache lock is released: the gate is never locked while holding it.
        self.block_gate.record_accepted(block_id);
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

    fn block_id_for_num(&self, block_num: u32) -> Option<Checksum256> {
        {
            let guard = self
                .cache
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some((id, _)) = guard.by_num.get(&block_num) {
                return Some(*id);
            }
        }
        let log = self
            .block_log
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        log.get_block_id_by_num(block_num).ok().flatten()
    }

    fn earliest_available_block_num(&self) -> u32 {
        RuntimeBlockProvider::earliest_available_block_num(self)
    }

    /// In-memory only (head, LIB, reversible cache, fork tree, accepted-id cache): never reads
    /// the block log, since it runs for every `signed_block` frame before it is decoded.
    fn knows_block_id(&self, id: &Checksum256) -> bool {
        RuntimeBlockProvider::knows_block_id(self, id, &self.head_info())
            || self.block_gate.is_known(id)
    }
}

/// Unified gossip broadcaster sending verified blocks, transactions, and BLS12-381 votes to
/// every handshaked connection, inbound [`P2pServer`] peers and outbound [`P2pClient`] sessions
/// alike, excluding the originating peer to prevent gossip echo storms.
///
/// Every connection has its own bounded priority queues in the shared [`PeerRegistry`]
/// (PRR-049): blocks and votes go to a consensus queue that transactions can never fill, and a
/// connection whose consensus queue is full is disconnected so it resyncs, instead of silently
/// missing blocks or our own votes the way the former shared 512-slot broadcast ring did.
#[derive(Clone)]
struct GossipHub {
    registry: Arc<PeerRegistry>,
    max_frame_bytes: usize,
    /// Our chain head, for Spring's "no vote relay while syncing from a peer" rule (PRR-046).
    /// Set once the chain writer is up; until then every vote is relayed.
    chain: Arc<std::sync::OnceLock<Arc<RuntimeBlockProvider>>>,
}

impl GossipHub {
    fn new(registry: Arc<PeerRegistry>, max_frame_bytes: usize) -> Self {
        Self {
            registry,
            max_frame_bytes,
            chain: Arc::new(std::sync::OnceLock::new()),
        }
    }

    /// Lets the hub see our head (see `chain`).
    fn attach_chain(&self, provider: Arc<RuntimeBlockProvider>) {
        let _ = self.chain.set(provider);
    }

    /// `true` while we are catching up to a block a current peer already considers
    /// irreversible (Spring `sync_manager::syncing_from_peer()`, the `lib_catchup` stage).
    fn syncing_from_peer(&self) -> bool {
        self.chain.get().is_some_and(|provider| {
            self.registry
                .syncing_from_peer(provider.head_info().head_block_num)
        })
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
            self.registry.broadcast_consensus_frame_except(
                frame,
                exclude_inbound,
                exclude_outbound,
            );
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
            self.registry
                .broadcast_tx_frame_except(frame, exclude_inbound, exclude_outbound);
        }
    }

    fn broadcast_vote(&self, vote: &WireVoteMessage) {
        self.broadcast_vote_except(vote, None, None);
    }

    /// Relays a vote (ours or a verified peer vote) to every connection except the excluded
    /// ones. Like Spring's `bcast_vote_message`, nothing is relayed while we are syncing from a
    /// peer (PRR-046): our own head is behind a block the network already finalized, so votes
    /// for our blocks or relayed by us are of no use to anyone and only cost bandwidth.
    fn broadcast_vote_except(
        &self,
        vote: &WireVoteMessage,
        exclude_inbound: Option<SocketAddr>,
        exclude_outbound: Option<u64>,
    ) {
        if self.syncing_from_peer() {
            self.registry.record_vote_relay_suppressed_syncing();
            return;
        }
        if let Ok(payload) = encode_vote_payload(vote)
            && let Some(frame) = frame_payload(&payload, self.max_frame_bytes)
        {
            self.registry.broadcast_consensus_frame_except(
                frame,
                exclude_inbound,
                exclude_outbound,
            );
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

/// Reply channel carrying an optional produced block. The writer sends it before it votes on
/// the block, and gossips its own votes separately (PRR-069 reply-then-vote).
type ProduceBlockReply = oneshot::Sender<Result<Option<ProducedBlockOutcome>>>;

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
        /// When the command was queued, for the writer queue-wait metric (PRR-043).
        enqueued_at: Instant,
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
        /// `Err` when a vote round that started before the pause is still running.
        reply: std_mpsc::SyncSender<Result<(), String>>,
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
    /// Raw ABI read for the Deep API fallback (HTTP API reads go through the API queue).
    GetAbiSync {
        account: Name,
        reply: std_mpsc::SyncSender<Result<Option<Vec<u8>>, ChainError>>,
    },
    PushTransactionAsync {
        packed_trx: PackedTransaction,
        pre_recovered: Option<PreRecoveredTx>,
        read_only: bool,
        reply: oneshot::Sender<Result<(TransactionTrace, bool), ChainError>>,
    },
    /// Doorbell: HTTP API work is waiting in the [`WriterApiQueue`] (PRR-012, PRR-045).
    DrainApiQueue,
    HaApplyRole {
        active: bool,
        reason: String,
    },
    HaReloadSafety,
    HaArmHandoff {
        target_id: String,
        min_quiet_seconds: u32,
    },
    /// The finalizer worker cast votes: aggregate them in the fork tree (PRR-069 phase 2).
    LocalVotesReady,
    Shutdown,
    /// Test-only fault injection: panics the chain writer thread (PRR-078 regression tests).
    #[cfg(test)]
    PanicForTest(String),
    /// Test-only: parks the chain writer thread until the sender side of `release` is dropped
    /// or sends, to hold every later command (a busy writer).
    #[cfg(test)]
    HoldForTest(std_mpsc::Receiver<()>),
    /// Test-only probe: the controller's (speculative, read-only) transaction limits in us (PRR-012).
    #[cfg(test)]
    TrxTimeLimitsForTest {
        reply: oneshot::Sender<(u64, u64)>,
    },
    /// Test-only stall: the writer reports `entered`, then blocks until `release` fires or is
    /// dropped (PRR-045 regression tests).
    #[cfg(test)]
    BlockForTest {
        entered: oneshot::Sender<()>,
        release: std_mpsc::Receiver<()>,
    },
    /// Test-only probe: every `get_info` head published while `get_block` could not serve it
    /// yet (PRR-045 regression tests).
    #[cfg(test)]
    UnservableChainInfoHeadsForTest {
        reply: oneshot::Sender<Vec<(u32, Checksum256)>>,
    },
    /// Test-only probe: the API queue counters as the writer sees them when it reaches this
    /// command (PRR-012 regression tests).
    #[cfg(test)]
    ApiQueueStatsForTest {
        reply: oneshot::Sender<crate::api_queue::ApiQueueStatsSnapshot>,
    },
}

/// Reply channel of a [`WriterApiJob`]: the job's result, or why it never ran.
type ApiReply<T> = std_mpsc::SyncSender<Result<T, ApiSkip>>;

/// The chain writer's HTTP API work queue (PRR-012, PRR-045).
type WriterApiQueue = ApiQueue<WriterApiJob>;

/// How an API transaction executes (PRR-012).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ApiTrxMode {
    /// `push_transaction` / `send_transaction`: queued in the mempool and relayed on success.
    Signed,
    /// `compute_transaction`: Spring `trx_type::dry_run`, rolled back, never queued or relayed.
    DryRun,
    /// `send_read_only_transaction`, run inside a read window.
    ReadOnly,
}

/// HTTP API work the chain writer runs from the [`WriterApiQueue`] between its own commands
/// (PRR-012, PRR-045). Queries run under a [`QueryBudget`] built from the request deadline and
/// cancel flag; transactions run with that deadline as a hard cap.
enum WriterApiJob {
    GetAccount {
        account: Name,
        reply: ApiReply<Result<Option<AccountQueryInfo>, ChainError>>,
    },
    GetAccountDetails {
        query: AccountDetailsQuery,
        reply: ApiReply<Result<Option<AccountDetails>, ChainError>>,
    },
    GetAbi {
        account: Name,
        reply: ApiReply<Result<Option<Vec<u8>>, ChainError>>,
    },
    GetCodeHash {
        account: Name,
        reply: ApiReply<Result<Option<Checksum256>, ChainError>>,
    },
    GetRawCodeAndAbi {
        account: Name,
        reply: ApiReply<Result<Option<RawCodeAndAbi>, ChainError>>,
    },
    GetTableRows {
        req: TableRowsRequest,
        /// Spring `http-max-response-time-ms` row-walk limit, measured from the job's start.
        time_limit: Option<Duration>,
        reply: ApiReply<Result<TableRowsRawResult, ChainError>>,
    },
    GetCurrencyBalance {
        code: Name,
        account: Name,
        symbol_filter: Option<String>,
        /// Spring `http-max-response-time-ms`, measured from the job's start: bounds the
        /// writer time of one scope walk.
        time_limit: Option<Duration>,
        max_scanned_rows: usize,
        reply: ApiReply<Result<CurrencyBalanceBudgetedResult, ChainError>>,
    },
    GetCurrencyStats {
        code: Name,
        symbol: String,
        time_limit: Option<Duration>,
        max_scanned_rows: usize,
        reply: ApiReply<Result<CurrencyStatsBudgetedResult, ChainError>>,
    },
    GetProducers {
        req: ProducersQueryRequest,
        time_limit: Option<Duration>,
        reply: ApiReply<Result<ProducersQueryResult, ChainError>>,
    },
    GetRequiredKeys {
        trx: Transaction,
        available_keys: Vec<WirePublicKey>,
        reply: ApiReply<Result<Vec<WirePublicKey>, ChainError>>,
    },
    PushTransaction {
        packed_trx: PackedTransaction,
        pre_recovered: Option<PreRecoveredTx>,
        mode: ApiTrxMode,
        reply: ApiReply<Result<(TransactionTrace, bool), ChainError>>,
    },
}

impl ApiJob for WriterApiJob {
    fn lane(&self) -> ApiLane {
        match self {
            Self::PushTransaction {
                mode: ApiTrxMode::ReadOnly,
                ..
            } => ApiLane::ReadOnly,
            Self::PushTransaction { .. } => ApiLane::Txn,
            Self::GetAccount { .. }
            | Self::GetAccountDetails { .. }
            | Self::GetAbi { .. }
            | Self::GetCodeHash { .. }
            | Self::GetRawCodeAndAbi { .. }
            | Self::GetTableRows { .. }
            | Self::GetCurrencyBalance { .. }
            | Self::GetCurrencyStats { .. }
            | Self::GetProducers { .. }
            | Self::GetRequiredKeys { .. } => ApiLane::Query,
        }
    }

    fn skip(self, reason: ApiSkip) {
        match self {
            Self::GetAccount { reply, .. } => drop(reply.send(Err(reason))),
            Self::GetAccountDetails { reply, .. } => drop(reply.send(Err(reason))),
            Self::GetAbi { reply, .. } => drop(reply.send(Err(reason))),
            Self::GetCodeHash { reply, .. } => drop(reply.send(Err(reason))),
            Self::GetRawCodeAndAbi { reply, .. } => drop(reply.send(Err(reason))),
            Self::GetTableRows { reply, .. } => drop(reply.send(Err(reason))),
            Self::GetCurrencyBalance { reply, .. } => drop(reply.send(Err(reason))),
            Self::GetCurrencyStats { reply, .. } => drop(reply.send(Err(reason))),
            Self::GetProducers { reply, .. } => drop(reply.send(Err(reason))),
            Self::GetRequiredKeys { reply, .. } => drop(reply.send(Err(reason))),
            Self::PushTransaction { reply, .. } => drop(reply.send(Err(reason))),
        }
    }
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
    /// `/v1/chain/get_info` snapshot published by the writer (PRR-045).
    published_chain_info: PublishedChainInfo,
    /// HTTP API work for the writer, served between its commands (PRR-012, PRR-045).
    api_queue: Arc<WriterApiQueue>,
}

/// `/v1/chain/get_info` snapshot the chain writer republishes with every new head, so the
/// HTTP API serves `get_info` without a writer round trip (PRR-045, Spring `get_info_db`).
/// `None` until the writer finishes startup.
type PublishedChainInfo = Arc<RwLock<Option<Arc<ChainInfoSnapshot>>>>;

/// `[ha_mesh]` block hooks of the threshold cosigning path (PRR-068 Stage B).
struct NodeHaBlockIngest {
    writer: WriterClient,
    gossip: GossipHub,
}

impl HaBlockIngest for NodeHaBlockIngest {
    fn raw_block(&self, block_id: &Checksum256) -> Option<Vec<u8>> {
        self.writer.provider.get_raw_block_by_id(block_id)
    }

    /// Applies a block received in a cosign request trailer like any other block (full
    /// validation by the chain writer) and relays it, with its votes, when it was new.
    fn ingest_raw_block(&self, raw_signed_block: Vec<u8>) -> HaIngestFuture {
        let writer = self.writer.clone();
        let gossip = self.gossip.clone();
        Box::pin(async move {
            let relay = raw_signed_block.clone();
            let res = writer
                .apply_raw_block(raw_signed_block)
                .await
                .map_err(|err| format!("{err:#}"))?;
            if res.newly_applied {
                gossip.broadcast_raw_signed_block(relay);
            }
            for vote in &res.emitted_votes {
                gossip.broadcast_vote(vote);
            }
            Ok(())
        })
    }
}

/// One inbound peer block queued for the chain writer (PRR-047, PRR-050).
struct InboundBlockItem {
    peer_addr: SocketAddr,
    block_num: u32,
    block_id: Checksum256,
    relay: Vec<u8>,
    /// Launched (or not needed) at admission, deferred to the block's turn
    /// ([`PreRecoverPending::Unchecked`]), or waiting for another copy
    /// ([`PreRecoverPending::AwaitInFlight`]) (PRR-047).
    pending: PreRecoverPending,
    /// `Some` for the first copy of the block (it owns the in-flight slot), `None` for a
    /// duplicate waiting for another copy.
    in_flight: Option<InFlightToken>,
    peer: InboundPeerControl,
    charge: InboundCharge,
}

/// Runs the PRR-047 admission checks on a block an inbound peer sent and decides what reaches
/// the apply pipeline. Stale and already-known blocks are dropped (no penalty), unlinkable
/// ones are dropped and counted against the peer (Spring `block_status_monitor`), and a block
/// failing the header pre-check closes the connection at once (Spring
/// `closing_mode::immediately`). None of them is pre-recovered.
#[allow(clippy::too_many_arguments)]
fn admit_inbound_block(
    writer: &WriterClient,
    registry: &PeerRegistry,
    peer_addr: SocketAddr,
    raw_signed_block: Vec<u8>,
    block: crate::p2p::SignedBlock,
    charge: InboundCharge,
    peer: InboundPeerControl,
    speculative_head: &mut Option<Arc<SavannaBlockHeaderState>>,
) -> Option<InboundBlockItem> {
    if peer.is_closing() {
        // Already being disconnected: its queued blocks are not worth any work.
        return None;
    }
    let crate::p2p::SignedBlock {
        header,
        transactions,
        block_extensions,
        ..
    } = block;
    let block_num = header.header.block_num();
    let Some(transactions) = transactions else {
        // `signed_block` frames always decode the body; a header-only block cannot be applied.
        return None;
    };
    let sb = SignedBlock {
        signed_header: header,
        transactions,
        block_extensions,
    };
    let block_id = sb
        .signed_header
        .header
        .block_id()
        .unwrap_or(Checksum256::ZERO);
    let relay = raw_signed_block.clone();
    match writer.dispatch_peer_block(raw_signed_block, sb, Some(speculative_head)) {
        PeerBlockDispatch::Stale => {
            tracing::debug!(
                "P2P    inbound peer {peer_addr} sent stale block #{block_num}; ignoring"
            );
            None
        }
        PeerBlockDispatch::Known(_) => {
            registry.record_peer_block_duplicate_skipped();
            // Already validated: it counts as delivered for inbound sync (PRR-048).
            peer.note_block_validated(block_num);
            None
        }
        PeerBlockDispatch::Duplicate(pending) => {
            registry.record_peer_block_duplicate_skipped();
            Some(InboundBlockItem {
                peer_addr,
                block_num,
                block_id,
                relay,
                pending,
                in_flight: None,
                peer,
                charge,
            })
        }
        PeerBlockDispatch::Unlinkable(_) => {
            registry.record_peer_block_unlinkable_dropped();
            // PRR-048: the peer has blocks we lack; its connection requests the gap from it.
            peer.note_peer_ahead(block_num);
            if peer.block_rejected() {
                tracing::warn!(
                    "P2P    inbound peer {peer_addr} disconnected (Unlinkable): {} unusable blocks in {} consecutive rejected windows, last #{block_num} {block_id} does not link to any known block",
                    peer.consecutive_rejected(),
                    peer.rejected_windows()
                );
            } else {
                tracing::debug!(
                    "P2P    inbound peer {peer_addr} sent unlinkable block #{block_num}; dropped without pre-recovery"
                );
            }
            None
        }
        PeerBlockDispatch::Invalid(reason) => {
            registry.record_peer_block_header_rejected();
            if peer.disconnect(GoAwayReason::Validation) {
                tracing::warn!(
                    "P2P    inbound peer {peer_addr} disconnected (Validation): block #{block_num} {block_id} failed the header pre-check: {reason}"
                );
            }
            None
        }
        PeerBlockDispatch::Admitted(pending, token) => Some(InboundBlockItem {
            peer_addr,
            block_num,
            block_id,
            relay,
            pending,
            in_flight: Some(token),
            peer,
            charge,
        }),
        PeerBlockDispatch::Deferred(raw, sb, token) => Some(InboundBlockItem {
            peer_addr,
            block_num,
            block_id,
            relay,
            pending: PreRecoverPending::Unchecked {
                raw_signed_block: raw,
                parsed_block: sb,
            },
            in_flight: Some(token),
            peer,
            charge,
        }),
    }
}

/// Applies one admitted inbound block and reports the verdict to its connection (PRR-047):
/// accepted resets the peer's rejection count, an invalid block closes the connection, an
/// unlinkable one counts against it; local writer failures and stale blocks never do.
async fn apply_inbound_block_item(
    item: InboundBlockItem,
    writer: &WriterClient,
    gossip: &GossipHub,
    registry: &PeerRegistry,
) {
    let InboundBlockItem {
        peer_addr,
        block_num,
        block_id,
        relay,
        pending,
        mut in_flight,
        peer,
        charge,
    } = item;
    if peer.is_closing() {
        return;
    }
    // PRR-047: a deferred block gets its header pre-check now, and a duplicate whose in-flight
    // copy is done goes through every admission check again, never straight to the writer.
    let pending = match writer
        .resolve_peer_block_at_turn(pending, &mut in_flight)
        .await
    {
        TurnDispatch::Apply(pending) => pending,
        TurnDispatch::Known(_) => {
            // Another copy was accepted while this one waited: it counts as delivered.
            peer.note_block_validated(block_num);
            return;
        }
        TurnDispatch::Skip => return,
        TurnDispatch::Invalid(reason) => {
            registry.record_peer_block_header_rejected();
            if peer.disconnect(GoAwayReason::Validation) {
                tracing::warn!(
                    "P2P    inbound peer {peer_addr} disconnected (Validation): block #{block_num} {block_id} failed the header pre-check: {reason}"
                );
            }
            return;
        }
    };
    let (raw_signed_block, parsed_block, pre_recovered) = pending.finish().await;
    if in_flight.is_none() && writer.provider.block_gate.is_known(&block_id) {
        // A duplicate whose first copy was accepted while it waited: nothing to do.
        return;
    }
    if peer.is_closing() {
        return;
    }
    let res = writer
        .apply_pre_recovered_block(raw_signed_block, parsed_block, pre_recovered)
        .await;
    match res {
        Ok(res) => {
            peer.block_accepted();
            // PRR-048: only validated blocks count as sync progress from this connection.
            peer.note_block_validated(block_num);
            if res.newly_applied {
                gossip.broadcast_raw_signed_block_except(relay, Some(peer_addr), None);
            }
            for vote in &res.emitted_votes {
                gossip.broadcast_vote(vote);
            }
        }
        Err(e) => {
            let lib = writer.provider.head_info().lib_block_num;
            if block_num <= lib {
                tracing::debug!(
                    "P2P    inbound peer {peer_addr} block #{block_num} is at or below LIB #{lib}; ignoring"
                );
            } else if is_local_writer_failure(&e) {
                tracing::warn!(
                    "P2P    inbound peer {peer_addr} block #{block_num} not applied for a local reason: {e:#}"
                );
            } else if e.downcast_ref::<UnlinkableBlockError>().is_some() {
                registry.record_peer_block_unlinkable_dropped();
                peer.note_peer_ahead(block_num);
                if peer.block_rejected() {
                    tracing::warn!(
                        "P2P    inbound peer {peer_addr} disconnected (Unlinkable): {} unusable blocks in {} consecutive rejected windows, last #{block_num}",
                        peer.consecutive_rejected(),
                        peer.rejected_windows()
                    );
                }
            } else {
                match block_rejection_class(&e, writer.recheck_rejected_block_header(&relay)) {
                    // Spring closes the connection at once on an `accept_block` failure.
                    BlockRejectionClass::Header => {
                        if peer.disconnect(GoAwayReason::Validation) {
                            tracing::warn!(
                                "P2P    inbound peer {peer_addr} disconnected (Validation): block #{block_num} {block_id} failed validation: {e:#}"
                            );
                        }
                    }
                    // PRR-051: the header checks passed; an execution failure only counts in
                    // the peer's rejected-block window (Spring `block_status_monitor`).
                    BlockRejectionClass::Execution => {
                        registry.record_peer_block_execution_rejected();
                        if peer.block_rejected() {
                            tracing::warn!(
                                "P2P    inbound peer {peer_addr} disconnected: {} unusable blocks in {} consecutive rejected windows, last #{block_num} {block_id} failed execution: {e:#}",
                                peer.consecutive_rejected(),
                                peer.rejected_windows()
                            );
                        } else {
                            tracing::warn!(
                                "P2P    inbound peer {peer_addr} block #{block_num} {block_id} passed the header checks but failed execution: {e:#}"
                            );
                        }
                    }
                }
            }
        }
    }
    // The in-flight slot is released only now, after the writer recorded the block if it
    // accepted it, so waiting duplicates see the final verdict.
    drop(in_flight);
    drop(charge);
}

/// Maximum in-flight P2P blocks pipelined through off-thread `PreRecoveryPool` ahead of the
/// single-threaded chain writer so block `N+1..N+8` pre-recover concurrently while block `N` applies.
const P2P_BLOCK_PIPELINE_DEPTH: usize = 8;

/// How often an outbound session checks, independently of its reads, whether the sync range in
/// flight stalled for [`SYNC_RESPONSE_TIMEOUT`] (Spring `sync_timeout`).
const OUTBOUND_SYNC_STALL_CHECK: Duration = Duration::from_millis(500);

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
        /// `None`: nothing was recovered (the body does not match its header, PRR-047).
        handle: tokio::task::JoinHandle<(SignedBlock, Option<PreRecoveredBlock>)>,
    },
    /// A copy of a block another session is already processing (PRR-047): never pre-recovered
    /// here. [`WriterClient::resolve_peer_block_at_turn`] waits until the first copy is done
    /// and then runs the admission checks on this copy again.
    AwaitInFlight {
        raw_signed_block: Vec<u8>,
        parsed_block: Box<SignedBlock>,
        wait: InFlightWait,
    },
    /// The first copy of a block whose parent was not our head when it arrived and whose header
    /// could not be verified against the in-flight parent then (PRR-047). Nothing was launched;
    /// [`WriterClient::resolve_peer_block_at_turn`] runs the header pre-check and pre-recovery
    /// when the block's turn comes.
    Unchecked {
        raw_signed_block: Vec<u8>,
        parsed_block: Box<SignedBlock>,
    },
}

/// Longest [`WriterClient::resolve_peer_block_at_turn`] lets a copy of a block wait for another
/// copy of it to be processed before handing it to the writer as is (PRR-047). The wait only
/// saves duplicate pre-recovery work; it must never hold a pipeline for long.
const IN_FLIGHT_WAIT_TIMEOUT: Duration = Duration::from_secs(5);

/// What [`WriterClient::resolve_peer_block_at_turn`] decided for a peer block whose turn to be
/// applied came (PRR-047).
enum TurnDispatch {
    /// Send it to the chain writer once its pre-recovery (if any) finishes.
    Apply(PreRecoverPending),
    /// Another copy was accepted meanwhile. Sending it to the writer costs no validation (the
    /// writer answers from its fork tree); callers that need the writer's answer may.
    Known(PreRecoverPending),
    /// Nothing to do: at or below LIB by now.
    Skip,
    /// The header pre-check rejected it: the sender is misbehaving.
    Invalid(String),
}

/// `true` when the block's receipts hash to its header `transaction_mroot` (PRR-047). Blocks
/// that fail are still sent to the chain writer, which makes the verdict, but without any
/// signature pre-recovery.
fn receipts_match_transaction_mroot(sb: &SignedBlock) -> bool {
    matches!(
        sb.compute_transaction_mroot(),
        Ok(root) if root == sb.signed_header.header.transaction_mroot
    )
}

/// Outcome of [`WriterClient::apply_buffered_peer_block`].
enum BufferedBlockApply {
    /// Sent to the chain writer; its verdict.
    Applied(Result<WriterBlockApplyResult>),
    /// The header pre-check rejected it (PRR-047): the sender is misbehaving.
    HeaderRejected(String),
    /// At or below LIB by now: nothing was done.
    Skipped,
}

/// Outcome of [`WriterClient::dispatch_peer_block`]: the cheap PRR-047 admission checks run
/// on a peer block before any signature or QC pre-recovery.
enum PeerBlockDispatch {
    /// At or below LIB: stale, ignored without penalty.
    Stale,
    /// Already accepted by the chain writer; the pending item carries no pre-recovery.
    Known(PreRecoverPending),
    /// Another copy is in flight; the pending item waits for it and is never pre-recovered.
    Duplicate(PreRecoverPending),
    /// The parent is unknown; the pending item carries no pre-recovery.
    Unlinkable(PreRecoverPending),
    /// The block extends our head but fails the scheduled-producer / producer-signature check.
    Invalid(String),
    /// First copy of a linkable block: pre-recovery launched; keep the token until applied.
    Admitted(PreRecoverPending, InFlightToken),
    /// First copy of a block whose parent is linkable but not our head yet (it is in flight or
    /// on a side branch) and whose header did not verify against the speculative parent:
    /// nothing launched. [`WriterClient::resolve_peer_block_at_turn`] runs the header pre-check
    /// and pre-recovery once the block's turn comes.
    Deferred(Vec<u8>, Box<SignedBlock>, InFlightToken),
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
                Ok((sb, None)) => (raw_signed_block, Some(sb), None),
                Ok((sb, Some(p))) => {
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
            // Never pre-recovered and never waited for here: the writer validates it fully.
            // Callers resolve both with `WriterClient::resolve_peer_block_at_turn` first.
            Self::AwaitInFlight {
                raw_signed_block,
                parsed_block,
                ..
            }
            | Self::Unchecked {
                raw_signed_block,
                parsed_block,
            } => (raw_signed_block, Some(*parsed_block), None),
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
                    Err(WriterUnavailableError("chain writer thread has stopped".to_owned()).into())
                }
            }
            Err(std_mpsc::TrySendError::Disconnected(_)) => {
                Err(WriterUnavailableError("chain writer thread has stopped".to_owned()).into())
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

    /// Runs the PRR-047 admission checks on a block received from a peer, in order of cost,
    /// before any signature or QC pre-recovery:
    ///
    /// 1. at or below LIB: stale;
    /// 2. already accepted, or a copy is in flight: no pre-recovery at all;
    /// 3. parent unknown (not head, LIB, canonical reversible, fork tree, or in flight):
    ///    unlinkable, no pre-recovery;
    /// 4. extends our head: the scheduled producer and producer signature are checked against
    ///    the head header state (one ECDSA recovery), as Spring checks the header before any
    ///    transaction signature;
    /// 5. extends a block still in flight (pipelined sync): the same check runs against the
    ///    speculative header state of that parent (`speculative_head`).
    ///
    /// Only a block whose header passed step 4 or 5 is pre-recovered here. A block whose parent
    /// is not our head and whose header does not verify against the speculative parent (or has
    /// none) is returned as [`PeerBlockDispatch::Deferred`]: the header pre-check runs against
    /// the real head when its turn comes. No peer, inbound or outbound, can get forged heavy
    /// blocks pre-recovered by chaining them onto a real block that is still in flight. The
    /// speculative state is only trusted for a positive verdict, never to reject a block.
    fn dispatch_peer_block(
        &self,
        raw_signed_block: Vec<u8>,
        sb: SignedBlock,
        speculative_head: Option<&mut Option<Arc<SavannaBlockHeaderState>>>,
    ) -> PeerBlockDispatch {
        let header = &sb.signed_header.header;
        let block_id = match header.block_id() {
            Ok(id) => id,
            Err(e) => return PeerBlockDispatch::Invalid(format!("cannot compute block id: {e}")),
        };
        let prev_id = header.previous;
        let block_num = header.block_num();
        let info = self.provider.head_info();
        let gate = &self.provider.block_gate;
        let id_known = self.provider.knows_block_id(&block_id, &info);
        let prev_known = self.provider.knows_block_id(&prev_id, &info);
        match gate.admit(
            block_id,
            prev_id,
            block_num,
            info.lib_block_num,
            id_known,
            prev_known,
        ) {
            GateAdmission::Stale => PeerBlockDispatch::Stale,
            GateAdmission::Known => {
                self.advance_speculative_head(&sb, speculative_head);
                PeerBlockDispatch::Known(PreRecoverPending::Ready {
                    raw_signed_block,
                    parsed_block: Some(Box::new(sb)),
                    pre_recovered: None,
                })
            }
            GateAdmission::Duplicate(wait) => {
                self.advance_speculative_head(&sb, speculative_head);
                PeerBlockDispatch::Duplicate(PreRecoverPending::AwaitInFlight {
                    raw_signed_block,
                    parsed_block: Box::new(sb),
                    wait,
                })
            }
            GateAdmission::Unlinkable => PeerBlockDispatch::Unlinkable(PreRecoverPending::Ready {
                raw_signed_block,
                parsed_block: Some(Box::new(sb)),
                pre_recovered: None,
            }),
            GateAdmission::Admit(token) => {
                // Only the authoritative head header state is used here, never the speculative
                // cursor: a false rejection would drop an honest block.
                let head_hs =
                    self.latest_header_state.read().ok().and_then(|guard| {
                        (guard.block_id() == prev_id).then(|| Arc::clone(&*guard))
                    });
                match head_hs {
                    Some(parent) => {
                        if let Err(reason) = precheck_header_against_parent(
                            &parent,
                            &sb.signed_header,
                            &block_id,
                            &self.spec.timing,
                        ) {
                            return PeerBlockDispatch::Invalid(reason);
                        }
                    }
                    None => {
                        let speculative_parent = speculative_head
                            .as_deref()
                            .and_then(Option::as_ref)
                            .filter(|hs| hs.block_id() == prev_id)
                            .cloned();
                        let verified = speculative_parent.is_some_and(|parent| {
                            matches!(
                                precheck_header_against_parent(
                                    &parent,
                                    &sb.signed_header,
                                    &block_id,
                                    &self.spec.timing,
                                ),
                                Ok(HeaderPrecheck::Verified)
                            )
                        });
                        if !verified {
                            return PeerBlockDispatch::Deferred(
                                raw_signed_block,
                                Box::new(sb),
                                token,
                            );
                        }
                    }
                }
                let pending = self.spawn_pre_recover_block_with_cursor(
                    raw_signed_block,
                    Some(sb),
                    speculative_head,
                );
                PeerBlockDispatch::Admitted(pending, token)
            }
        }
    }

    /// Resolves a peer block whose turn to be applied has come (PRR-047):
    ///
    /// - [`PreRecoverPending::Unchecked`] (deferred at admission): the header pre-check runs
    ///   against our head now, then pre-recovery starts;
    /// - [`PreRecoverPending::AwaitInFlight`] (another copy was in flight): waits until that copy
    ///   is done, at most [`IN_FLIGHT_WAIT_TIMEOUT`], then runs every admission check on this
    ///   copy again. If the other copy was accepted this one is [`TurnDispatch::Known`]; if it
    ///   was rejected (a forged body under a real header, a forged producer signature) this copy
    ///   is checked and, if it passes, pre-recovered as the new first copy (its in-flight token
    ///   goes to `in_flight`). A woken copy never reaches the writer unchecked, and the
    ///   expensive work of a block id is never done by two copies at once while they wait for
    ///   each other in order;
    /// - anything else was fully admitted already.
    ///
    /// A copy never waits twice, and never longer than [`IN_FLIGHT_WAIT_TIMEOUT`]: when the wait
    /// times out, or when yet another copy took the slot meanwhile (it may have been admitted
    /// after this one, even in the same pipeline, which would then wait for itself), this copy
    /// goes to the chain writer without pre-recovery and the writer validates it fully,
    /// serially. Two pipelines can therefore never deadlock on each other's in-flight blocks.
    async fn resolve_peer_block_at_turn(
        &self,
        pending: PreRecoverPending,
        in_flight: &mut Option<InFlightToken>,
    ) -> TurnDispatch {
        self.resolve_peer_block_at_turn_within(pending, in_flight, IN_FLIGHT_WAIT_TIMEOUT)
            .await
    }

    /// [`Self::resolve_peer_block_at_turn`] with the in-flight wait bounded by `wait_limit`.
    async fn resolve_peer_block_at_turn_within(
        &self,
        pending: PreRecoverPending,
        in_flight: &mut Option<InFlightToken>,
        wait_limit: Duration,
    ) -> TurnDispatch {
        match pending {
            PreRecoverPending::Unchecked {
                raw_signed_block,
                parsed_block,
            } => match self.spawn_deferred_pre_recover(raw_signed_block, *parsed_block) {
                Ok(pending) => TurnDispatch::Apply(pending),
                Err(reason) => TurnDispatch::Invalid(reason),
            },
            PreRecoverPending::AwaitInFlight {
                raw_signed_block,
                parsed_block,
                wait,
            } => {
                if tokio::time::timeout(wait_limit, wait.wait()).await.is_err() {
                    return match self.unrecovered_after_header_check(raw_signed_block, parsed_block)
                    {
                        Ok(pending) => TurnDispatch::Apply(pending),
                        Err(reason) => TurnDispatch::Invalid(reason),
                    };
                }
                match self.dispatch_peer_block(raw_signed_block, *parsed_block, None) {
                    PeerBlockDispatch::Stale => TurnDispatch::Skip,
                    // Yet another copy is in flight: never wait again (see above).
                    PeerBlockDispatch::Duplicate(next) => match self.without_wait(next) {
                        Ok(pending) => TurnDispatch::Apply(pending),
                        Err(reason) => TurnDispatch::Invalid(reason),
                    },
                    PeerBlockDispatch::Known(pending) => TurnDispatch::Known(pending),
                    // Its parent left (a pruned side branch): the writer says so, cheaply.
                    PeerBlockDispatch::Unlinkable(pending) => TurnDispatch::Apply(pending),
                    PeerBlockDispatch::Invalid(reason) => TurnDispatch::Invalid(reason),
                    PeerBlockDispatch::Admitted(pending, token) => {
                        *in_flight = Some(token);
                        TurnDispatch::Apply(pending)
                    }
                    PeerBlockDispatch::Deferred(raw, sb, token) => {
                        *in_flight = Some(token);
                        match self.spawn_deferred_pre_recover(raw, *sb) {
                            Ok(pending) => TurnDispatch::Apply(pending),
                            Err(reason) => TurnDispatch::Invalid(reason),
                        }
                    }
                }
            }
            other => TurnDispatch::Apply(other),
        }
    }

    /// Applies an out-of-order block an outbound session buffered, once its parent is applied
    /// (PRR-047, PRR-051). It goes through the same admission checks as a block received in
    /// order (duplicate and in-flight dedup, header pre-check against our head) before any
    /// signature pre-recovery, never straight to pre-recovery.
    async fn apply_buffered_peer_block(&self, raw_signed_block: Vec<u8>) -> BufferedBlockApply {
        let Ok(sb) = SignedBlock::from_fc_bytes(&raw_signed_block) else {
            // Undecodable: the writer reports why, without any pre-recovery.
            return BufferedBlockApply::Applied(
                self.apply_pre_recovered_block(raw_signed_block, None, None)
                    .await,
            );
        };
        let mut in_flight = None;
        let pending = match self.dispatch_peer_block(raw_signed_block, sb, None) {
            PeerBlockDispatch::Stale => return BufferedBlockApply::Skipped,
            PeerBlockDispatch::Invalid(reason) => {
                return BufferedBlockApply::HeaderRejected(reason);
            }
            PeerBlockDispatch::Known(pending) | PeerBlockDispatch::Unlinkable(pending) => pending,
            // Another pipeline holds this block in flight, and it may be waiting for the block
            // this session's drain just applied: never wait for it here (a deadlock), the
            // writer validates this copy serially instead.
            PeerBlockDispatch::Duplicate(pending) => match self.without_wait(pending) {
                Ok(pending) => pending,
                Err(reason) => return BufferedBlockApply::HeaderRejected(reason),
            },
            PeerBlockDispatch::Admitted(pending, token) => {
                in_flight = Some(token);
                pending
            }
            PeerBlockDispatch::Deferred(raw, sb, token) => {
                in_flight = Some(token);
                PreRecoverPending::Unchecked {
                    raw_signed_block: raw,
                    parsed_block: sb,
                }
            }
        };
        let res = match self
            .resolve_peer_block_at_turn(pending, &mut in_flight)
            .await
        {
            TurnDispatch::Apply(pending) | TurnDispatch::Known(pending) => {
                let (raw, parsed, pre) = pending.finish().await;
                BufferedBlockApply::Applied(self.apply_pre_recovered_block(raw, parsed, pre).await)
            }
            TurnDispatch::Invalid(reason) => BufferedBlockApply::HeaderRejected(reason),
            TurnDispatch::Skip => BufferedBlockApply::Skipped,
        };
        // Released only after the writer replied (see `InFlightToken`).
        drop(in_flight);
        res
    }

    /// A copy of a block another copy of which is in flight, for the chain writer without
    /// pre-recovery and without waiting for that copy (PRR-047): see
    /// [`Self::unrecovered_after_header_check`]. Anything but
    /// [`PreRecoverPending::AwaitInFlight`] is returned as is.
    fn without_wait(&self, pending: PreRecoverPending) -> Result<PreRecoverPending, String> {
        match pending {
            PreRecoverPending::AwaitInFlight {
                raw_signed_block,
                parsed_block,
                ..
            } => self.unrecovered_after_header_check(raw_signed_block, parsed_block),
            other => Ok(other),
        }
    }

    /// A peer block for the chain writer without pre-recovery (PRR-047), after the header
    /// pre-check when it extends our head (`Err` = reject it): one ECDSA recovery, so a forged
    /// copy that skipped the in-flight wait never costs the writer a full validation. The
    /// writer validates everything else serially.
    fn unrecovered_after_header_check(
        &self,
        raw_signed_block: Vec<u8>,
        parsed_block: Box<SignedBlock>,
    ) -> Result<PreRecoverPending, String> {
        let prev_id = parsed_block.signed_header.header.previous;
        let head_hs = self
            .latest_header_state
            .read()
            .ok()
            .and_then(|guard| (guard.block_id() == prev_id).then(|| Arc::clone(&*guard)));
        if let Some(parent) = head_hs {
            let block_id = parsed_block
                .signed_header
                .header
                .block_id()
                .map_err(|e| format!("cannot compute block id: {e}"))?;
            precheck_header_against_parent(
                &parent,
                &parsed_block.signed_header,
                &block_id,
                &self.spec.timing,
            )?;
        }
        Ok(PreRecoverPending::Ready {
            raw_signed_block,
            parsed_block: Some(parsed_block),
            pre_recovered: None,
        })
    }

    /// Second half of a [`PeerBlockDispatch::Deferred`] block, run when its turn to be applied
    /// comes (PRR-047): if it now extends our head, the header pre-check runs (`Err` = reject
    /// it) and pre-recovery starts; otherwise (a side branch) it goes to the writer without
    /// pre-recovery, which links it or rejects it before recovering anything.
    fn spawn_deferred_pre_recover(
        &self,
        raw_signed_block: Vec<u8>,
        sb: SignedBlock,
    ) -> Result<PreRecoverPending, String> {
        let prev_id = sb.signed_header.header.previous;
        let head_hs = self
            .latest_header_state
            .read()
            .ok()
            .and_then(|guard| (guard.block_id() == prev_id).then(|| Arc::clone(&*guard)));
        let Some(parent) = head_hs else {
            return Ok(PreRecoverPending::Ready {
                raw_signed_block,
                parsed_block: Some(Box::new(sb)),
                pre_recovered: None,
            });
        };
        let block_id = sb
            .signed_header
            .header
            .block_id()
            .map_err(|e| format!("cannot compute block id: {e}"))?;
        precheck_header_against_parent(&parent, &sb.signed_header, &block_id, &self.spec.timing)?;
        Ok(self.spawn_pre_recover_block_with_cursor(raw_signed_block, Some(sb), None))
    }

    /// Re-runs, on a peer block the chain writer just rejected, the header checks Spring's
    /// `controller::accept_block` makes before a block enters its fork database: scheduled
    /// producer and producer signature ([`precheck_header_against_parent`]) and the receipts
    /// hashing to `transaction_mroot`. Used to tell a header failure (close the connection)
    /// from an execution failure (count it) (PRR-051). Only possible when the block's parent is
    /// still our head, which it is for a rejected linear extension; `None` otherwise. Runs only
    /// on the rejection path, so it costs one ECDSA recovery per rejected block at most.
    fn recheck_rejected_block_header(
        &self,
        raw_signed_block: &[u8],
    ) -> Option<Result<HeaderPrecheck, String>> {
        let sb = SignedBlock::from_fc_bytes(raw_signed_block).ok()?;
        let block_id = sb.signed_header.header.block_id().ok()?;
        let prev_id = sb.signed_header.header.previous;
        let parent = self
            .latest_header_state
            .read()
            .ok()
            .and_then(|guard| (guard.block_id() == prev_id).then(|| Arc::clone(&*guard)))?;
        Some(
            match precheck_header_against_parent(
                &parent,
                &sb.signed_header,
                &block_id,
                &self.spec.timing,
            ) {
                Ok(HeaderPrecheck::Verified) if !receipts_match_transaction_mroot(&sb) => {
                    Err("receipts do not hash to the header's transaction_mroot".to_owned())
                }
                other => other,
            },
        )
    }

    /// Advances the speculative header cursor across a block that is not pre-recovered here
    /// (a duplicate), so the blocks after it still get off-thread QC pre-verification.
    fn advance_speculative_head(
        &self,
        sb: &SignedBlock,
        speculative_head: Option<&mut Option<Arc<SavannaBlockHeaderState>>>,
    ) {
        if let Some(cursor) = speculative_head {
            let prev_id = sb.signed_header.header.previous;
            let parent =
                match cursor.as_ref() {
                    Some(hs) if hs.block_id() == prev_id => Some(Arc::clone(hs)),
                    _ => self.latest_header_state.read().ok().and_then(|guard| {
                        (guard.block_id() == prev_id).then(|| Arc::clone(&*guard))
                    }),
                };
            *cursor = parent
                .as_deref()
                .and_then(|parent| speculative_advance_header_state(parent, sb, &self.spec.timing))
                .map(Arc::new);
        }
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
                    let counters = Arc::clone(&self.fast_path_counters);
                    let handle = tokio::task::spawn_blocking(move || {
                        // PRR-047: a forged body under a real, correctly signed header passes
                        // every header check; hashing the receipts is far cheaper than
                        // recovering their signatures, and the chain writer rejects a mismatch
                        // anyway, so such a block costs no recovery at all.
                        if !receipts_match_transaction_mroot(&sb) {
                            counters.record_mroot_mismatch_skip();
                            return (sb, None);
                        }
                        let pre = pool.pre_recover_signed_block_with_header(
                            chain_id,
                            &spec,
                            &sb,
                            parent_header_state.as_deref(),
                        );
                        (sb, Some(pre))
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
                            (sb, Some(pre))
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
        rx.await.map_err(|_| {
            WriterUnavailableError("chain writer dropped ApplyRawBlock reply".to_owned())
        })?
    }

    async fn apply_raw_block_with_parsed(
        &self,
        raw_signed_block: Vec<u8>,
        parsed: Option<SignedBlock>,
    ) -> Result<WriterBlockApplyResult> {
        let parsed = parsed.or_else(|| SignedBlock::from_fc_bytes(&raw_signed_block).ok());
        // A block the writer already accepted needs no pre-recovery (PRR-047).
        let known = parsed.as_ref().is_some_and(|sb| {
            sb.signed_header.header.block_id().is_ok_and(|id| {
                self.provider.block_gate.is_known(&id)
                    || self
                        .provider
                        .knows_block_id(&id, &self.provider.head_info())
            })
        });
        let pending = if known {
            PreRecoverPending::Ready {
                raw_signed_block,
                parsed_block: parsed.map(Box::new),
                pre_recovered: None,
            }
        } else {
            self.spawn_pre_recover_block(raw_signed_block, parsed)
        };
        let (raw_signed_block, parsed_block, pre_recovered) = pending.finish().await;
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

    async fn produce_block(&self, slot: Option<BlockSlot>) -> Result<Option<ProducedBlockOutcome>> {
        let (reply, rx) = oneshot::channel();
        self.send_cmd_async(WriterCommand::ProduceBlock {
            slot,
            enqueued_at: Instant::now(),
            reply,
        })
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
    /// Deadline of API writer work queued outside an HTTP request context (the HTTP
    /// `request_timeout`).
    default_api_timeout: Duration,
    /// Row-scan cap of `get_currency_balance` and `get_currency_stats` (`[http]
    /// max_scanned_rows`, PRR-045).
    max_scanned_rows: usize,
    /// Writer-time limit of those two scans (`[http] max_response_time_ms`; `None` =
    /// unlimited), so one scan cannot hold a waiting block for a full `max_scanned_rows` walk.
    scan_time_limit: Option<Duration>,
    /// Authorizer index behind `get_accounts_by_authorizers` (`None` unless
    /// `enable_account_queries`, PRR-044).
    account_query_index: Option<Arc<AccountQueryIndex>>,
    /// Finalized read view serving chain reads off the writer when `[http] read_mode =
    /// "irreversible"` (`None` in the default `head` mode, PRR-045 phase 2).
    read_view: Option<Arc<FinalizedReadView>>,
}

/// Header facts of a finalized block for the [`FinalizedReadView`] (PRR-045 phase 2): the
/// writer's published head when it is that block (right after startup from a snapshot, before
/// any block is applied), else the block log or the recent block cache, checked by id.
struct RuntimeHeaderSource {
    provider: Arc<RuntimeBlockProvider>,
    published_chain_info: PublishedChainInfo,
    timing: TimingSpec,
}

impl HeaderSource for RuntimeHeaderSource {
    fn header_by_id(&self, id: &Checksum256) -> Option<HeaderFacts> {
        let published = self
            .published_chain_info
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some(info) = published
            && info.head_block_id == *id
        {
            return Some(HeaderFacts {
                slot: info.head_block_slot,
                time_us: info.head_block_time_us,
                producer: info.head_block_producer,
            });
        }
        let raw = self.provider.get_raw_block_by_id(id)?;
        let header =
            <antelope_primitives::BlockHeader as antelope_primitives::FcDecode>::from_fc_bytes(
                &raw,
            )
            .ok()?;
        if header.block_id().ok()? != *id {
            return None;
        }
        Some(HeaderFacts {
            slot: header.timestamp,
            time_us: self.timing.slot_to_timestamp_us(header.timestamp).ok()?,
            producer: header.producer,
        })
    }
}

/// `get_accounts_by_authorizers` from the authorizer index (PRR-044): HTTP 503 while it is
/// seeding or when account queries are disabled.
fn account_queries_from_index(
    index: Option<&AccountQueryIndex>,
    req: &AccountsByAuthorizersRequest,
) -> Result<AccountsByAuthorizersResult, ApiError> {
    let unavailable = |msg: String| ApiError::Spring(SpringRpcError::ServiceUnavailable(msg));
    match index {
        Some(index) => index.query(req).map_err(|e| unavailable(e.to_string())),
        None => Err(unavailable("account queries are disabled".into())),
    }
}

impl RuntimeChainApiService {
    /// The calling HTTP request's deadline and cancel flag, or the default API timeout
    /// outside a request.
    fn request_context(&self) -> crate::http_api::RequestContext {
        crate::http_api::current_request_context().unwrap_or_else(|| {
            crate::http_api::RequestContext {
                deadline: Instant::now() + self.default_api_timeout,
                cancel: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            }
        })
    }

    /// Runs `f` in the finalized read view on this HTTP worker thread, bounded by the
    /// request's deadline and cancel flag (PRR-045 phase 2). No writer work.
    fn in_view<T>(
        &self,
        view: &FinalizedReadView,
        f: impl FnOnce(&ReadViewScope<'_>, &crate::http_api::RequestContext) -> Result<T, ApiError>,
    ) -> Result<T, ApiError> {
        let ctx = self.request_context();
        view.with_view(ctx.deadline, &ctx.cancel, |scope| f(scope, &ctx))
    }

    /// Spring's row-walk budget of `get_table_rows` / `get_producers` for a read view query:
    /// `time_limit` from now, never past the request deadline.
    fn row_walk_budget(
        ctx: &crate::http_api::RequestContext,
        time_limit: Option<Duration>,
    ) -> QueryBudget {
        let started = Instant::now();
        QueryBudget {
            deadline: Some(
                time_limit.map_or(ctx.deadline, |limit| (started + limit).min(ctx.deadline)),
            ),
            max_scanned_rows: None,
            cancel: Some(Arc::clone(&ctx.cancel)),
        }
    }

    /// Budget of a whole-scope scan in the read view: `max_scanned_rows` and the request
    /// deadline. Off the writer it needs no `max_response_time_ms` slice (Spring runs these
    /// scans on a read-only thread without a time limit).
    fn scan_budget(&self, ctx: &crate::http_api::RequestContext) -> QueryBudget {
        QueryBudget {
            deadline: Some(ctx.deadline),
            max_scanned_rows: Some(self.max_scanned_rows),
            cancel: Some(Arc::clone(&ctx.cancel)),
        }
    }

    fn call_sync<T>(
        &self,
        build: impl FnOnce(std_mpsc::SyncSender<T>) -> WriterCommand,
    ) -> Result<T, ApiError> {
        let (reply_tx, reply_rx) = std_mpsc::sync_channel(1);
        self.writer
            .tx
            .send(build(reply_tx))
            .map_err(|_| ApiError::Internal("chain writer thread is not running".into()))?;
        // An HTTP request stops waiting at its deadline, so a busy writer does not pin the
        // blocking worker after the request has answered 408 (PRR-012).
        let Some(ctx) = crate::http_api::current_request_context() else {
            return reply_rx.recv().map_err(|_| {
                ApiError::Internal("chain writer dropped synchronous query reply".into())
            });
        };
        match reply_rx.recv_timeout(ctx.deadline.saturating_duration_since(Instant::now())) {
            Ok(value) => Ok(value),
            Err(std_mpsc::RecvTimeoutError::Timeout) => {
                Err(ApiError::Spring(SpringRpcError::DeadlineException(
                    "the chain writer did not answer before the request deadline".into(),
                )))
            }
            Err(std_mpsc::RecvTimeoutError::Disconnected) => Err(ApiError::Internal(
                "chain writer dropped synchronous query reply".into(),
            )),
        }
    }

    /// Queues `build`'s job on the writer's API queue and waits for it, at most until the
    /// request deadline (PRR-012, PRR-045). On timeout the job is cancelled, so the writer
    /// skips it, and the request answers 408. A full lane answers 503 at once.
    fn call_api<T>(&self, build: impl FnOnce(ApiReply<T>) -> WriterApiJob) -> Result<T, ApiError> {
        self.call_api_with_late_reply(build, drop)
    }

    /// [`Self::call_api`], handing the reply channel to `late` when the request times out, so
    /// the caller can still act on a job that was already running and completes after the
    /// deadline (the writer answers soon: it skips the cancelled job or the job stops at its
    /// next cancel check).
    fn call_api_with_late_reply<T>(
        &self,
        build: impl FnOnce(ApiReply<T>) -> WriterApiJob,
        late: impl FnOnce(std_mpsc::Receiver<Result<T, ApiSkip>>),
    ) -> Result<T, ApiError> {
        let now = Instant::now();
        let ctx = crate::http_api::current_request_context().unwrap_or_else(|| {
            crate::http_api::RequestContext {
                deadline: now + self.default_api_timeout,
                cancel: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            }
        });
        let (reply_tx, reply_rx) = std_mpsc::sync_channel(1);
        let envelope =
            ApiEnvelope::new(build(reply_tx), now, ctx.deadline, Arc::clone(&ctx.cancel));
        let lane = envelope.job.lane();
        // The wait for an HTTP slot may have used up the budget: answer 408 without leaving a
        // dead envelope in the lane.
        if now >= ctx.deadline {
            return Err(ApiError::Spring(SpringRpcError::DeadlineException(
                format!(
                    "{} request reached its deadline before it was queued for the chain writer",
                    lane.as_str()
                ),
            )));
        }
        let tx = &self.writer.tx;
        self.writer
            .api_queue
            .enqueue(envelope, || {
                match tx.try_send(WriterCommand::DrainApiQueue) {
                    Ok(()) => Ok(()),
                    Err(std_mpsc::TrySendError::Full(_)) => Err(DoorbellError::Full),
                    Err(std_mpsc::TrySendError::Disconnected(_)) => {
                        Err(DoorbellError::Disconnected)
                    }
                }
            })
            .map_err(|err| match err {
                EnqueueError::Full { lane, capacity } => {
                    ApiError::Spring(SpringRpcError::ServiceUnavailable(format!(
                        "chain writer {} API queue is full ({capacity} requests waiting)",
                        lane.as_str()
                    )))
                }
                EnqueueError::Closed => {
                    ApiError::Internal("chain writer thread is not running".into())
                }
            })?;
        let wait = ctx.deadline.saturating_duration_since(Instant::now());
        match reply_rx.recv_timeout(wait) {
            Ok(Ok(value)) => Ok(value),
            Ok(Err(ApiSkip::Expired)) => Err(ApiError::Spring(SpringRpcError::DeadlineException(
                format!(
                    "{} request expired while waiting for the chain writer",
                    lane.as_str()
                ),
            ))),
            Ok(Err(ApiSkip::Unavailable)) | Err(std_mpsc::RecvTimeoutError::Disconnected) => Err(
                ApiError::Internal("chain writer thread is not running".into()),
            ),
            Err(std_mpsc::RecvTimeoutError::Timeout) => {
                // The writer skips a cancelled job, or stops a running query or transaction
                // at its next budget check.
                ctx.cancel.store(true, Ordering::Relaxed);
                // A job that finished right at the deadline still counts: a transaction it
                // queued locally must be relayed (a client retry would be a duplicate).
                match reply_rx.try_recv() {
                    Ok(Ok(value)) => return Ok(value),
                    Ok(Err(_)) | Err(std_mpsc::TryRecvError::Disconnected) => {}
                    Err(std_mpsc::TryRecvError::Empty) => late(reply_rx),
                }
                Err(ApiError::Spring(SpringRpcError::DeadlineException(
                    format!(
                        "{} request did not complete before its deadline; the chain writer is busy",
                        lane.as_str()
                    ),
                )))
            }
        }
    }

    /// Runs one API transaction on the writer and relays a newly queued signed one.
    fn call_api_trx(
        &self,
        packed_trx: &PackedTransaction,
        mode: ApiTrxMode,
    ) -> Result<TransactionTrace, ApiError> {
        let read_only = mode == ApiTrxMode::ReadOnly;
        let pre_recovered = self.writer.pre_recover_tx_sync(packed_trx, read_only);
        let job = |reply| WriterApiJob::PushTransaction {
            packed_trx: packed_trx.clone(),
            pre_recovered,
            mode,
            reply,
        };
        let result = if mode == ApiTrxMode::Signed {
            // A signed transaction whose job passed core's last cancel check finishes in the
            // local mempool after the request timed out: relay it then, or a client retry is
            // a duplicate that no peer ever sees.
            let gossip = self.gossip.clone();
            let late_packed = packed_trx.clone();
            let rt_handle = self.rt_handle.clone();
            self.call_api_with_late_reply(job, move |reply_rx| {
                rt_handle.spawn_blocking(move || {
                    relay_late_signed_trx(&reply_rx, &gossip, &late_packed);
                });
            })
        } else {
            self.call_api(job)
        };
        let (trace, newly_queued) = result?.map_err(ApiError::from)?;

        if mode == ApiTrxMode::Signed
            && newly_queued
            && let Ok(raw_trx) = packed_trx.to_fc_bytes()
        {
            self.gossip.broadcast_packed_transaction(raw_trx);
        }
        Ok(trace)
    }
}

/// The writer's answer to an API transaction: its trace and whether it was newly queued.
type ApiTrxAnswer = Result<Result<(TransactionTrace, bool), ChainError>, ApiSkip>;

/// Longest wait for the writer's answer to a signed transaction whose request timed out.
const LATE_SIGNED_TRX_REPLY_WAIT: Duration = Duration::from_secs(30);

/// Relays a signed HTTP transaction that the writer queued locally after its request had
/// already answered 408 (PRR-012). Returns whether it was relayed.
fn relay_late_signed_trx(
    reply_rx: &std_mpsc::Receiver<ApiTrxAnswer>,
    gossip: &GossipHub,
    packed_trx: &PackedTransaction,
) -> bool {
    match reply_rx.recv_timeout(LATE_SIGNED_TRX_REPLY_WAIT) {
        Ok(Ok(Ok((_, true)))) => match packed_trx.to_fc_bytes() {
            Ok(raw_trx) => {
                gossip.broadcast_packed_transaction(raw_trx);
                true
            }
            Err(_) => false,
        },
        _ => false,
    }
}

/// A `get_currency_balance` / `get_currency_stats` scan that hit its budget answers 408
/// rather than a partial result: Spring walks the whole scope on a read-only thread (PRR-045).
fn scan_budget_exceeded(what: &str, max_scanned_rows: usize) -> ApiError {
    ApiError::Spring(SpringRpcError::DeadlineException(format!(
        "{what} stopped before completing: it reached the request deadline or the \
         max_response_time_ms writer time limit, or scanned {max_scanned_rows} rows \
         (max_scanned_rows)"
    )))
}

impl ChainApiService for RuntimeChainApiService {
    fn timing_spec(&self) -> TimingSpec {
        self.timing
    }

    /// Served from the snapshot the writer publishes with each new head, never through the
    /// writer queue, so a busy writer cannot time it out (PRR-045). As with Spring's
    /// `get_info_db`, it reflects the last accepted block.
    fn get_info(&self) -> Result<ChainInfoSnapshot, ApiError> {
        let published = self
            .writer
            .published_chain_info
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let info = published.ok_or_else(|| {
            ApiError::Spring(SpringRpcError::ServiceUnavailable(
                "chain info is not available until the chain writer has started".into(),
            ))
        })?;
        // `read_mode = irreversible`: the finalized block is head, as in Spring.
        if let Some(view) = &self.read_view {
            let ctx = self.request_context();
            return view.chain_info(&info, ctx.deadline, &ctx.cancel);
        }
        Ok((*info).clone())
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
        let maybe = if let Some(view) = &self.read_view {
            let timing = self.timing;
            self.in_view(view, |scope, _| {
                let Some((slot, time_us)) = scope.head_time() else {
                    return Err(scope.missing_head_header());
                };
                antelope_chain::get_account_info(
                    scope.state,
                    account,
                    scope.watermark.lib_block_num,
                    slot,
                    time_us,
                    timing,
                )
                .map_err(ApiError::from)
            })?
        } else {
            self.call_api(|reply| WriterApiJob::GetAccount { account, reply })?
                .map_err(ApiError::from)?
        };
        maybe.ok_or_else(|| ApiError::UnknownAccount(account.to_string()))
    }

    /// One writer job reads the account, its `eosio.any` links and the system contract rows
    /// from the same head (PRR-064).
    fn get_account_details(&self, query: &AccountDetailsQuery) -> Result<AccountDetails, ApiError> {
        let query = *query;
        let maybe = if let Some(view) = &self.read_view {
            let timing = self.timing;
            self.in_view(view, |scope, _| {
                let Some((slot, time_us)) = scope.head_time() else {
                    return Err(scope.missing_head_header());
                };
                let head = AccountReadHead {
                    block_num: scope.watermark.lib_block_num,
                    slot,
                    time_us,
                };
                read_account_details_at(scope.state, &query, head, timing).map_err(ApiError::from)
            })?
        } else {
            self.call_api(|reply| WriterApiJob::GetAccountDetails { query, reply })?
                .map_err(ApiError::from)?
        };
        maybe.ok_or_else(|| ApiError::UnknownAccount(query.account.to_string()))
    }

    fn get_abi_bytes(&self, account: Name) -> Result<Vec<u8>, ApiError> {
        let maybe = if let Some(view) = &self.read_view {
            self.in_view(view, |scope, _| {
                antelope_chain::get_abi_bytes(scope.state, account).map_err(ApiError::from)
            })?
        } else {
            self.call_api(|reply| WriterApiJob::GetAbi { account, reply })?
                .map_err(ApiError::from)?
        };
        maybe.ok_or_else(|| ApiError::UnknownAccount(account.to_string()))
    }

    fn get_code_hash(&self, account: Name) -> Result<Checksum256, ApiError> {
        let maybe = if let Some(view) = &self.read_view {
            self.in_view(view, |scope, _| {
                antelope_chain::get_code_hash(scope.state, account).map_err(ApiError::from)
            })?
        } else {
            self.call_api(|reply| WriterApiJob::GetCodeHash { account, reply })?
                .map_err(ApiError::from)?
        };
        maybe.ok_or_else(|| ApiError::UnknownAccount(account.to_string()))
    }

    fn get_raw_code_and_abi(&self, account: Name) -> Result<RawCodeAndAbi, ApiError> {
        let maybe = if let Some(view) = &self.read_view {
            self.in_view(view, |scope, _| {
                antelope_chain::get_raw_code_and_abi(scope.state, account).map_err(ApiError::from)
            })?
        } else {
            self.call_api(|reply| WriterApiJob::GetRawCodeAndAbi { account, reply })?
                .map_err(ApiError::from)?
        };
        maybe.ok_or_else(|| ApiError::UnknownAccount(account.to_string()))
    }

    fn get_table_rows_raw(&self, req: &TableRowsRequest) -> Result<TableRowsRawResult, ApiError> {
        self.get_table_rows_raw_with_time_limit(req, None)
    }

    fn get_table_rows_raw_with_time_limit(
        &self,
        req: &TableRowsRequest,
        time_limit: Option<Duration>,
    ) -> Result<TableRowsRawResult, ApiError> {
        if let Some(view) = &self.read_view {
            return self.in_view(view, |scope, ctx| {
                let budget = Self::row_walk_budget(ctx, time_limit);
                table_rows_with_progress(scope.state, req, &budget).map_err(ApiError::from)
            });
        }
        self.call_api(|reply| WriterApiJob::GetTableRows {
            req: req.clone(),
            time_limit,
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
        let max_scanned_rows = self.max_scanned_rows;
        let res = if let Some(view) = &self.read_view {
            self.in_view(view, |scope, ctx| {
                antelope_chain::get_currency_balance_budgeted(
                    scope.state,
                    code,
                    account,
                    symbol_filter,
                    &self.scan_budget(ctx),
                )
                .map_err(ApiError::from)
            })?
        } else {
            let filter = symbol_filter.map(str::to_owned);
            let time_limit = self.scan_time_limit;
            self.call_api(|reply| WriterApiJob::GetCurrencyBalance {
                code,
                account,
                symbol_filter: filter,
                time_limit,
                max_scanned_rows,
                reply,
            })?
            .map_err(ApiError::from)?
        };
        if res.more {
            return Err(scan_budget_exceeded(
                "get_currency_balance",
                max_scanned_rows,
            ));
        }
        Ok(res.balances)
    }

    fn get_currency_stats(
        &self,
        code: Name,
        symbol: &str,
    ) -> Result<BTreeMap<String, CurrencyStats>, ApiError> {
        let max_scanned_rows = self.max_scanned_rows;
        let res = if let Some(view) = &self.read_view {
            self.in_view(view, |scope, ctx| {
                antelope_chain::get_currency_stats_budgeted(
                    scope.state,
                    code,
                    symbol,
                    &self.scan_budget(ctx),
                )
                .map_err(ApiError::from)
            })?
        } else {
            let sym = symbol.to_owned();
            let time_limit = self.scan_time_limit;
            self.call_api(|reply| WriterApiJob::GetCurrencyStats {
                code,
                symbol: sym,
                time_limit,
                max_scanned_rows,
                reply,
            })?
            .map_err(ApiError::from)?
        };
        if res.more {
            return Err(scan_budget_exceeded("get_currency_stats", max_scanned_rows));
        }
        Ok(res.stats)
    }

    fn get_producers_raw(
        &self,
        req: &ProducersQueryRequest,
    ) -> Result<ProducersQueryResult, ApiError> {
        self.get_producers_raw_with_time_limit(req, None)
    }

    fn get_producers_raw_with_time_limit(
        &self,
        req: &ProducersQueryRequest,
        time_limit: Option<Duration>,
    ) -> Result<ProducersQueryResult, ApiError> {
        if let Some(view) = &self.read_view {
            return self.in_view(view, |scope, ctx| {
                let budget = Self::row_walk_budget(ctx, time_limit);
                producers_with_progress(scope.state, req, &budget).map_err(ApiError::from)
            });
        }
        self.call_api(|reply| WriterApiJob::GetProducers {
            req: req.clone(),
            time_limit,
            reply,
        })?
        .map_err(ApiError::from)
    }

    /// Always on the writer's query lane, also in `irreversible` read mode: the check needs
    /// the controller's activated protocol features, which finalized state alone does not
    /// carry. It is bounded by the transaction's authorizations.
    fn get_required_keys(
        &self,
        trx: &Transaction,
        available_keys: &[WirePublicKey],
    ) -> Result<Vec<WirePublicKey>, ApiError> {
        self.call_api(|reply| WriterApiJob::GetRequiredKeys {
            trx: trx.clone(),
            available_keys: available_keys.to_vec(),
            reply,
        })?
        .map_err(ApiError::from)
    }

    /// PRR-044: answered from the in-memory authorizer index on the HTTP worker; no writer
    /// work and no state scan. HTTP 503 while the index is seeding.
    fn get_accounts_by_authorizers(
        &self,
        req: &AccountsByAuthorizersRequest,
    ) -> Result<AccountsByAuthorizersResult, ApiError> {
        account_queries_from_index(self.account_query_index.as_deref(), req)
    }

    fn push_transaction(
        &self,
        packed_trx: &PackedTransaction,
        read_only: bool,
    ) -> Result<TransactionTrace, ApiError> {
        let mode = if read_only {
            ApiTrxMode::ReadOnly
        } else {
            ApiTrxMode::Signed
        };
        self.call_api_trx(packed_trx, mode)
    }

    fn compute_transaction(
        &self,
        packed_trx: &PackedTransaction,
    ) -> Result<TransactionTrace, ApiError> {
        self.call_api_trx(packed_trx, ApiTrxMode::DryRun)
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
        // A vote round still running after the pause fails it closed: the operator must not
        // copy `safety.dat` yet (PRR-069, PRR-067).
        self.call_sync(|reply| WriterCommand::ProducerPauseFinalizerSync { reply })?
            .map_err(|msg| ApiError::Spring(SpringRpcError::ServiceUnavailable(msg)))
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
        finalized_scan_prefix_bounded(&*self.backend, slot_id, prefix, after_key, limit, 0)
    }

    fn scan_contract_rows(
        &self,
        code: u64,
        scope: Option<u64>,
        table: Option<u64>,
        after_key: Option<&[u8]>,
        limit: usize,
    ) -> Result<DeepScanResult, DeepApiError> {
        finalized_scan_contract_rows_bounded(
            &*self.backend,
            code,
            scope,
            table,
            after_key,
            limit,
            0,
        )
    }

    // Byte-bounded pages are cut inside the backend's single MVCC read transaction, so a page
    // never materializes rows beyond `max_bytes` (PRR-066).
    fn scan_prefix_bounded(
        &self,
        slot_id: u8,
        prefix: &[u8],
        after_key: Option<&[u8]>,
        limit: usize,
        max_bytes: usize,
    ) -> Result<DeepScanResult, DeepApiError> {
        finalized_scan_prefix_bounded(&*self.backend, slot_id, prefix, after_key, limit, max_bytes)
    }

    fn scan_contract_rows_bounded(
        &self,
        code: u64,
        scope: Option<u64>,
        table: Option<u64>,
        after_key: Option<&[u8]>,
        limit: usize,
        max_bytes: usize,
    ) -> Result<DeepScanResult, DeepApiError> {
        finalized_scan_contract_rows_bounded(
            &*self.backend,
            code,
            scope,
            table,
            after_key,
            limit,
            max_bytes,
        )
    }

    fn raw_abi(&self, account: u64) -> Option<Vec<u8>> {
        if let Ok(Some(abi)) = get_finalized_account_abi(&*self.backend, account) {
            return Some(abi);
        }
        let (reply_tx, reply_rx) = std_mpsc::sync_channel(1);
        // `try_send`: a full writer channel must not block a Deep API worker either (PRR-045).
        if self
            .writer_tx
            .try_send(WriterCommand::GetAbiSync {
                account: Name(account),
                reply: reply_tx,
            })
            .is_err()
        {
            return None;
        }
        // Bounded: a busy writer must not pin a Deep API worker (PRR-045).
        match reply_rx.recv_timeout(DEEP_ABI_FALLBACK_TIMEOUT) {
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
                restore,
                ..
            } => {
                // `restore` holds the exact pre-images that undo the popped block; both mirrors
                // roll their rows back from it.
                if let Some(archive) = self.deep_archive.as_ref() {
                    archive.push(DeepStreamEvent::BlockReverted {
                        block_num,
                        block_id,
                        new_head_block_num,
                        new_head_block_id,
                        restore: restore
                            .iter()
                            .map(DeepMutationRecord::from_table_mutation)
                            .collect(),
                    });
                }
                if let Some(sender) = self.wormdb_sender.as_ref() {
                    let _ = sender.try_enqueue(WormDbPushEvent::BlockReverted {
                        block_num,
                        block_id,
                        new_head_block_num,
                        new_head_block_id,
                        restore: if sender.keeps_restore() {
                            restore
                                .into_iter()
                                .map(WormDbMutationRecord::from)
                                .collect()
                        } else {
                            Vec::new()
                        },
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
            other => {
                // `DeepBlockEvent` is `#[non_exhaustive]`: a variant added by a newer core is
                // not mirrored to the deep archive or WormDB until this sink learns it.
                // Warn once so the gap is visible without logging every block.
                static WARNED: std::sync::atomic::AtomicBool =
                    std::sync::atomic::AtomicBool::new(false);
                if !WARNED.swap(true, Ordering::Relaxed) {
                    tracing::warn!(
                        event = ?other,
                        "unhandled deep block event; not forwarded to the deep archive or WormDB"
                    );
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
    /// PRR-044: the `get_accounts_by_authorizers` index and its seeder thread.
    account_query_index: Option<Arc<AccountQueryIndex>>,
    account_query_seeder: Option<AccountQuerySeeder>,
    finalizer_worker: Option<FinalizerWorkerProbe>,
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

/// Forwards the first critical thread failure to the monitor's [`TelemetryHub`] (PRR-062), so
/// `/healthz` turns `503` before the process exits. Ends on shutdown or once forwarded.
fn spawn_critical_failure_forwarder(
    mut failure_rx: watch::Receiver<Option<CriticalThreadFailure>>,
    telemetry: Arc<TelemetryHub>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            if let Some(failure) = failure_rx.borrow_and_update().clone() {
                telemetry.record_critical_failure(&failure.thread, &failure.message);
                return;
            }
            tokio::select! {
                // A failure that races the shutdown it causes must still be forwarded.
                biased;
                changed = failure_rx.changed() => {
                    if changed.is_err() {
                        return;
                    }
                }
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        if let Some(failure) = failure_rx.borrow().clone() {
                            telemetry.record_critical_failure(&failure.thread, &failure.message);
                        }
                        return;
                    }
                }
            }
        }
    })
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

    /// Waits until the local finalizer worker (PRR-069 phase 2) has processed the vote jobs of
    /// every block the chain writer committed before this call, and returns `true`; `false`
    /// on timeout. Returns `true` at once on a node without finalizer keys.
    pub async fn wait_local_finalizer_idle(&self, timeout: Duration) -> bool {
        let Some(probe) = self.finalizer_worker.clone() else {
            return true;
        };
        // Any writer command runs after the previous command's deferred vote submission.
        if self.writer.head_state().await.is_err() {
            return false;
        }
        tokio::task::spawn_blocking(move || probe.wait_idle(timeout))
            .await
            .unwrap_or(false)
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
    /// Fails while a vote round that started before the pause is still running (voting stays
    /// paused; retry once it ended before copying `safety.dat`).
    pub async fn producer_pause_finalizer(&self) -> Result<()> {
        let (reply, rx) = std_mpsc::sync_channel(1);
        self.writer
            .send_cmd_async(WriterCommand::ProducerPauseFinalizerSync { reply })
            .await?;
        rx.recv()
            .map_err(|_| anyhow!("chain writer dropped ProducerPauseFinalizerSync reply"))?
            .map_err(|msg| anyhow!(msg))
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
    /// `None`), broadcasting the signed block to all connected inbound and outbound peers. The
    /// local BLS12-381 finalizer votes on it are cast by the writer after this returns and
    /// gossiped separately (PRR-069 reply-then-vote).
    pub async fn produce_block_for_slot(
        &self,
        slot: Option<BlockSlot>,
    ) -> Result<Option<ProducedBlockOutcome>> {
        let Some(produced) = self.writer.produce_block(slot).await? else {
            return Ok(None);
        };
        self.gossip
            .broadcast_raw_signed_block(produced.raw_signed_block.clone());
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

    /// `get_accounts_by_authorizers` index gauges and counters (PRR-044), or `None` when
    /// account queries are disabled.
    #[must_use]
    pub fn account_query_index_stats(&self) -> Option<AccountQueryIndexStats> {
        self.account_query_index.as_ref().map(|index| index.stats())
    }

    /// Signals graceful shutdown to all networking tasks, servers, and the chain writer.
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(index) = &self.account_query_index {
            index.cancel();
        }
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
        // PRR-044: join the seeder so it no longer holds the backend (or a pinned read
        // snapshot) once the node has stopped. Shutdown already cancelled it; it may still
        // overlap the writer's shutdown, which is safe because the backend is shared and reads
        // are MVCC-pinned.
        if let Some(seeder) = self.account_query_seeder.take() {
            let _ = tokio::task::spawn_blocking(move || seeder.join()).await;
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
    published_chain_info: PublishedChainInfo,
    /// OS stack the writer thread runs on (PRR-075); `None` if not an execution thread.
    execution_stack_bytes: Option<usize>,
    /// Off-writer local finalizer voting thread, if this node has finalizer keys.
    finalizer_worker: Option<FinalizerWorkerProbe>,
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
        mut producer_cfg: ProducerNodeConfig,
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
        peer_registry.set_local_node_id(local_p2p_node_id);
        // Spring `p2p-keepalive-interval-ms` must be greater than 0.
        anyhow::ensure!(
            !config.p2p_keepalive_interval.is_zero(),
            "p2p keepalive interval must be greater than 0"
        );
        let p2p_keepalive_interval = config.p2p_keepalive_interval;

        fs::create_dir_all(&config.data_dir)
            .with_context(|| format!("failed creating data_dir {}", config.data_dir.display()))?;
        let blocks_dir = config.data_dir.join("blocks");
        let fork_db_path = config.data_dir.join("fork_db.dat");
        let allow_snapshot_api = config.enable_admin_snapshot_api;
        let allow_producer_api = producer_cfg.enable_producer_api;
        // PRR-044 / PRR-012: Spring `enable-account-queries`, `max-transaction-time` and
        // `read-only-threads`, resolved once here; the writer applies the same resolved values.
        let enable_account_queries = producer_cfg.enable_account_queries;
        // PRR-045: Spring `abi-serializer-max-time-ms` for the HTTP and Deep API decoders.
        let abi_serializer_max_time_ms = producer_cfg.abi_serializer_max_time_ms;
        anyhow::ensure!(
            abi_serializer_max_time_ms >= 1,
            "abi_serializer_max_time_ms must be >= 1 (got {abi_serializer_max_time_ms})"
        );
        crate::trx_time_limits::validate_max_transaction_time_ms(
            producer_cfg.runtime_options.max_transaction_time,
        )
        .map_err(|e| anyhow!("invalid producer runtime options: {e}"))?;
        // PRR-045: Spring `http-max-response-time-ms` and the whole-scope scan cap.
        crate::http_api::validate_http_max_response_time_ms(producer_cfg.http_max_response_time_ms)
            .map_err(|e| anyhow!("invalid HTTP API options: {e}"))?;
        let http_max_response_time =
            crate::http_api::http_max_response_time(producer_cfg.http_max_response_time_ms);
        anyhow::ensure!(
            producer_cfg.http_max_scanned_rows >= 1,
            "http max_scanned_rows must be >= 1"
        );
        let http_max_scanned_rows =
            usize::try_from(producer_cfg.http_max_scanned_rows).unwrap_or(usize::MAX);
        // PRR-045 phase 2: `irreversible` read mode reads finalized state from pinned backend
        // snapshots; the in-memory backend has none, so it is refused rather than torn.
        crate::read_view::validate_read_view_concurrency(producer_cfg.http_read_view_concurrency)
            .map_err(|e| anyhow!("invalid HTTP API options: {e}"))?;
        let http_read_mode = producer_cfg.http_read_mode;
        if http_read_mode == HttpReadMode::Irreversible
            && matches!(config.backend, ReplayBackendKind::Mem)
        {
            bail!(
                "[http] read_mode = \"irreversible\" needs the mdbx or redb state backend (the mem backend has no snapshot reads)"
            );
        }
        let read_only_trx = producer_cfg
            .read_only_trx
            .resolve(
                config.http_listen.is_some(),
                !producer_cfg.producer_names.is_empty(),
            )
            .map_err(|e| anyhow!("invalid read-only transaction options: {e}"))?;
        producer_cfg.read_only_trx.threads = Some(read_only_trx.threads);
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
        // PRR-012 / PRR-045: HTTP API work for the writer, prioritized below its commands.
        let api_queue = Arc::new(WriterApiQueue::new(
            ApiQueueCapacities::for_read_only_threads(read_only_trx.threads),
        ));
        telemetry.attach_api_queue_metrics(api_queue.metrics());
        let writer_api_queue = Arc::clone(&api_queue);
        let (ready_tx, ready_rx) = oneshot::channel::<Result<WriterStartupState>>();
        let (drain_trigger_tx, mut drain_trigger_rx) = watch::channel::<Option<Duration>>(None);
        let (drain_exit_tx, drain_exit_rx) = watch::channel(false);
        let (ha_handoff_ready_tx, mut ha_handoff_ready_rx) = watch::channel::<Option<String>>(None);
        let p2p_slot: Arc<RwLock<Option<P2pServerHandle>>> = Arc::new(RwLock::new(None));
        let gossip = GossipHub::new(Arc::clone(&peer_registry), config.max_frame_bytes);
        let fast_path_counters = Arc::new(FastPathCounters {
            peer_stats: Some(Arc::clone(&peer_registry)),
            ..FastPathCounters::default()
        });

        // Start optional Track P5 `[ha_mesh]` service BEFORE spawning the chain writer so
        // `FinalizerVoterPool<HaSafetyStore>` shares the exact same `FileSafetyStore` and
        // lock-free `HaSigningGate`.
        let (ha_mesh_handle, ha_role_rx, ha_gate, ha_safety_store, ha_threshold_signer) =
            match producer_cfg.ha_mesh.clone() {
                Some(mut ha_cfg) if ha_cfg.enabled => {
                    // PRR-068: cosigned and replicated vote timestamps are bounded by wall-clock
                    // time through the chain's own block timing.
                    ha_cfg
                        .bind_chain_timing(&config.spec.timing)
                        .context("invalid [ha_mesh] chain_timing")?;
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
        // PRR-068 Stage B: the validating cosigner's index, fed by the writer.
        let ha_block_index = ha_mesh_handle
            .as_ref()
            .and_then(HaMeshHandle::validated_block_index);

        let writer_cfg = config.clone();
        let writer_prod_cfg = producer_cfg.clone();
        let writer_storage_cfg = storage_cfg.clone();
        let snap_for_thread = snapshot_path.clone();
        let snap_dir_for_thread = default_snapshot_dir.clone();
        let writer_gossip = gossip.clone();
        // PRR-069: local finalizer votes are cast on the finalizer worker thread (and a
        // produced block is replied to before its vote); they are gossiped by a task spawned
        // once the writer is ready, off the writer thread.
        let (local_vote_tx, local_vote_rx) = tokio_mpsc::unbounded_channel::<WireVoteMessage>();
        let writer_telemetry = Arc::clone(&telemetry);
        let writer_fast_path_counters = Arc::clone(&fast_path_counters);
        let writer_deep_archive = deep_archive.clone();
        let writer_latest_commitment = Arc::clone(&latest_commitment);
        let writer_commitment_blocks = Arc::clone(&commitment_blocks_committed);
        // PRR-044: the authorizer index behind `get_accounts_by_authorizers`, maintained from
        // finalized write sets by the writer's commitment hook and seeded after startup.
        let account_query_index = (enable_account_queries && config.http_listen.is_some())
            .then(|| Arc::new(AccountQueryIndex::new()));
        let writer_account_query_index = account_query_index.clone();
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
                            local_vote_tx,
                            writer_telemetry,
                            writer_fast_path_counters,
                            writer_deep_archive,
                            wormdb_sender,
                            writer_latest_commitment,
                            writer_commitment_blocks,
                            writer_account_query_index,
                            drain_trigger_tx,
                            writer_ha_gate,
                            ha_safety_store,
                            ha_threshold_signer,
                            ha_block_index,
                            ha_handoff_ready_tx,
                            cmd_rx,
                            writer_api_queue,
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

        gossip.attach_chain(Arc::clone(&startup.provider));
        let pre_recovery = Arc::new(PreRecoveryPool::with_default_workers());
        let writer_client = WriterClient {
            tx: cmd_tx,
            provider: Arc::clone(&startup.provider),
            pre_recovery,
            chain_id: startup.active_chain_id,
            spec: Arc::new(config.spec.clone()),
            fast_path_counters,
            latest_header_state: Arc::clone(&startup.latest_header_state),
            published_chain_info: Arc::clone(&startup.published_chain_info),
            api_queue,
        };

        // PRR-068 Stage B: the threshold cosigning path reads the raw block a leader votes on
        // and lets a validating cosigner apply a block it lacks through the normal validation
        // path.
        if let Some(ha) = ha_mesh_handle.as_ref() {
            ha.set_block_ingest(Arc::new(NodeHaBlockIngest {
                writer: writer_client.clone(),
                gossip: gossip.clone(),
            }));
        }

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut background_tasks: Vec<JoinHandle<()>> = Vec::new();

        // PRR-044: seed the authorizer index from the finalized state on its own thread, now
        // that any snapshot import and the startup replay are done. The endpoint answers 503
        // until the seed completes. Shutdown cancels the seeder and `wait_stopped` joins it;
        // dropping the handle (an early start error below) cancels it too.
        let account_query_seeder = match &account_query_index {
            Some(index) => {
                telemetry.attach_account_query_index(Arc::clone(index));
                Some(
                    index
                        .spawn_seeder(
                            Arc::clone(&shared_backend),
                            crate::account_query_index::DEFAULT_RESEED_BACKOFF,
                        )
                        .context("failed spawning the account query index seeder thread")?,
                )
            }
            None => None,
        };

        // PRR-069: gossips the local finalizer votes. After each batch the writer is nudged to
        // aggregate the worker's own votes in its fork tree (at most one nudge waits in its
        // queue; if the queue is full the writer does so on its next command anyway). The
        // nudge sender is dropped on shutdown (or when `shutdown_tx` drops on a startup error),
        // so this task never keeps the writer alive; it then only gossips until the writer and
        // the finalizer worker drop their vote senders.
        //
        // Each vote is marked on its target in the off-writer vote verifier (PRR-046) before it
        // is broadcast: the worker hands it to the writer's aggregation first, so a copy a peer
        // relays back is a free duplicate, as in Spring, where the node aggregates its own vote
        // (`process_vote_message(0, ...)`) on the voting thread.
        {
            let mut local_vote_rx = local_vote_rx;
            let vote_gossip = gossip.clone();
            let own_vote_targets = Arc::clone(&startup.provider.vote_targets);
            let gossip_own_vote = move |vote: &WireVoteMessage| {
                own_vote_targets.mark_voted(
                    &vote.block_id,
                    antelope_crypto::BlsPublicKey::from(vote.finalizer_key),
                );
                vote_gossip.broadcast_vote(vote);
            };
            let mut nudge_writer = startup
                .finalizer_worker
                .clone()
                .map(|probe| (writer_client.tx.clone(), probe));
            let mut nudge_shutdown = shutdown_rx.clone();
            tokio::spawn(async move {
                loop {
                    let vote = tokio::select! {
                        changed = nudge_shutdown.changed(), if nudge_writer.is_some() => {
                            if changed.is_err() || *nudge_shutdown.borrow() {
                                nudge_writer = None;
                            }
                            continue;
                        }
                        vote = local_vote_rx.recv() => match vote {
                            Some(vote) => vote,
                            None => break,
                        }
                    };
                    gossip_own_vote(&vote);
                    while let Ok(vote) = local_vote_rx.try_recv() {
                        gossip_own_vote(&vote);
                    }
                    if let Some((writer_tx, probe)) = nudge_writer.as_ref()
                        && probe.claim_writer_nudge()
                        && writer_tx.try_send(WriterCommand::LocalVotesReady).is_err()
                    {
                        probe.release_writer_nudge();
                    }
                }
            });
        }

        // PRR-046: peer Savanna votes are verified on their own bounded thread pool (Spring
        // `vote_processor_t`), never on the chain writer. Verified votes are relayed at once
        // and handed to the writer for aggregation by this bridge task.
        let vote_processor = {
            let chain_provider = Arc::clone(&startup.provider);
            let relay_gossip = gossip.clone();
            let relay: VoteRelay = Arc::new(move |vote, from| {
                relay_gossip.broadcast_vote_except(
                    vote,
                    from.exclude_inbound(),
                    from.exclude_outbound(),
                );
            });
            let (processor, mut vote_rx) = VoteProcessor::start(
                VoteProcessorConfig {
                    threads: config.vote_threads,
                    ..VoteProcessorConfig::default()
                },
                Arc::clone(&startup.provider.vote_targets),
                Arc::new(move || {
                    let info = chain_provider.head_info();
                    (info.lib_block_num, info.head_block_num)
                }),
                Arc::clone(&peer_registry),
                relay,
            );
            let vote_writer = writer_client.clone();
            let vote_telemetry = Arc::clone(&telemetry);
            let mut vote_shutdown = shutdown_rx.clone();
            background_tasks.push(tokio::spawn(async move {
                loop {
                    let event = tokio::select! {
                        changed = vote_shutdown.changed() => {
                            if changed.is_err() || *vote_shutdown.borrow() {
                                break;
                            }
                            continue;
                        }
                        ev = vote_rx.recv() => match ev {
                            Some(ev) => ev,
                            None => break,
                        }
                    };
                    match event {
                        VoteEvent::Verified(verified) => {
                            hand_verified_vote_to_writer(&vote_writer, &vote_telemetry, verified)
                                .await;
                        }
                        VoteEvent::Rejected => {
                            record_vote_telemetry(
                                &vote_telemetry,
                                &ForkVoteOutcome::InvalidSignature,
                            );
                        }
                    }
                }
            }));
            processor
        };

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
            ship_cfg.max_concurrent_reads = storage_cfg.ship_max_concurrent_reads;
            ship_cfg.read_batch_max_blocks = storage_cfg.ship_read_batch_max_blocks;
            ship_cfg.read_batch_max_bytes = storage_cfg.ship_read_batch_max_bytes;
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
            p2p_cfg.keepalive_interval = p2p_keepalive_interval;
            p2p_cfg.idle_timeout = idle_timeout_for_keepalive(p2p_keepalive_interval);
            p2p_cfg.suppress_tx_gossip = config.p2p_suppress_tx_gossip;
            p2p_cfg.tx_isolated_peers = p2p_isolated_ips;
            p2p_cfg.tx_isolated_cidrs = p2p_isolated_cidrs;
            // PRR-048: inbound peers that are ahead of us are sync sources too.
            p2p_cfg.sync_from_inbound_peers = true;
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
            let pump_registry = Arc::clone(&peer_registry);
            let pump_votes = vote_processor.clone();
            let mut pump_shutdown = shutdown_rx.clone();
            let pump_task = tokio::spawn(async move {
                // Dedicated bounded pipeline consumer overlapping off-thread `PreRecoveryPool`
                // of inbound blocks `N+1..N+8` with the single chain writer applying block `N`.
                // Each block keeps its PRR-050 inbound byte budget charge until it is applied, so
                // blocks parked in this pipeline stay accounted for. Only blocks that passed the
                // PRR-047 admission checks are pre-recovered; duplicates wait for the first copy.
                let (in_blk_tx, mut in_blk_rx) =
                    tokio_mpsc::channel::<InboundBlockItem>(P2P_BLOCK_PIPELINE_DEPTH);
                let apply_writer = pump_writer.clone();
                let apply_gossip = pump_gossip.clone();
                let apply_registry = Arc::clone(&pump_registry);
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
                        apply_inbound_block_item(
                            item,
                            &apply_writer,
                            &apply_gossip,
                            &apply_registry,
                        )
                        .await;
                    }
                });
                // Transactions execute on the chain writer: a separate task, so a transaction
                // never holds up votes or block admission. The channel is unbounded but every
                // queued transaction still holds its inbound budget charge (PRR-050).
                let (trx_ev_tx, mut trx_ev_rx) =
                    tokio_mpsc::unbounded_channel::<(SocketAddr, Vec<u8>, InboundCharge)>();
                let trx_writer = pump_writer.clone();
                let trx_gossip = pump_gossip.clone();
                let inbound_trx_task = tokio::spawn(async move {
                    while let Some((peer_addr, raw_payload, charge)) = trx_ev_rx.recv().await {
                        if let Some((packed, canonical)) =
                            decode_canonical_packed_transaction(&raw_payload)
                            && let Ok((_, true)) =
                                trx_writer.push_transaction_async(packed, false).await
                        {
                            trx_gossip.broadcast_packed_transaction_except(
                                canonical,
                                Some(peer_addr),
                                None,
                            );
                        }
                        drop(charge);
                    }
                });
                let mut inbound_speculative_head: Option<Arc<SavannaBlockHeaderState>> = None;
                // Blocks received but not admitted yet because the apply pipeline is full. The
                // event channel keeps being drained meanwhile, so a vote is handed to the vote
                // processor at once instead of waiting behind blocks (PRR-050). Bounded by the
                // inbound byte budget: every queued block still holds its charge.
                let mut waiting_blocks: VecDeque<InboundP2pEvent> = VecDeque::new();
                loop {
                    let event = tokio::select! {
                        biased;
                        changed = pump_shutdown.changed() => {
                            if changed.is_err() || *pump_shutdown.borrow() {
                                break;
                            }
                            continue;
                        }
                        permit = in_blk_tx.reserve(), if !waiting_blocks.is_empty() => {
                            let Ok(permit) = permit else {
                                break;
                            };
                            if let Some(InboundP2pEvent::SignedBlock {
                                peer_addr,
                                raw_signed_block,
                                block,
                                charge,
                                peer,
                            }) = waiting_blocks.pop_front()
                                && let Some(item) = admit_inbound_block(
                                    &pump_writer,
                                    &pump_registry,
                                    peer_addr,
                                    raw_signed_block,
                                    *block,
                                    charge,
                                    peer,
                                    &mut inbound_speculative_head,
                                )
                            {
                                permit.send(item);
                            }
                            continue;
                        }
                        ev = inbound_rx.recv() => match ev {
                            Some(e) => e,
                            None => break,
                        }
                    };
                    match event {
                        block @ InboundP2pEvent::SignedBlock { .. } => {
                            waiting_blocks.push_back(block);
                        }
                        InboundP2pEvent::PackedTransaction {
                            peer_addr,
                            raw_payload,
                            charge,
                        } => {
                            let _ = trx_ev_tx.send((peer_addr, raw_payload, charge));
                        }
                        InboundP2pEvent::Vote {
                            peer_addr,
                            vote,
                            charge,
                            peer,
                        } => {
                            // PRR-046: never awaited here and never verified on the writer. The
                            // vote pool drops stale votes, enforces the per-connection quota,
                            // verifies the signature and closes the connection on a bad vote;
                            // only verified votes are relayed and aggregated. The charge is
                            // held until the vote is verified or parked for its block.
                            let _ = pump_votes.submit(
                                &VotePeer::inbound(peer_addr, peer),
                                vote,
                                Some(charge),
                            );
                        }
                    }
                }
                drop(trx_ev_tx);
                inbound_trx_task.abort();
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
            http_cfg.enable_account_queries = enable_account_queries;
            http_cfg.abi_serializer_max_time_ms = Some(abi_serializer_max_time_ms);
            http_cfg.read_only_trx_enabled = read_only_trx.enabled();
            http_cfg.max_response_time = http_max_response_time;
            if allow_snapshot_api {
                http_cfg.request_timeout = config.io_timeout.max(Duration::from_secs(10));
            }
            let read_view = match http_read_mode {
                HttpReadMode::Head => None,
                HttpReadMode::Irreversible => {
                    let headers: Arc<dyn HeaderSource> = Arc::new(RuntimeHeaderSource {
                        provider: Arc::clone(&writer_client.provider),
                        published_chain_info: Arc::clone(&writer_client.published_chain_info),
                        timing: config.spec.timing,
                    });
                    let view = FinalizedReadView::new(
                        Arc::clone(&shared_backend),
                        producer_cfg.http_read_view_concurrency,
                        config.spec.timing,
                        headers,
                    )
                    .map_err(|e| anyhow!("invalid HTTP API options: {e}"))?;
                    telemetry.attach_read_view_metrics(view.metrics());
                    Some(Arc::new(view))
                }
            };
            tracing::info!(
                read_mode = http_read_mode.as_str(),
                read_view_concurrency = read_view
                    .as_ref()
                    .map(|_| producer_cfg.http_read_view_concurrency),
                "HTTP chain reads: head reads run on the chain writer query lane; irreversible reads run off the writer on pinned finalized snapshots"
            );
            tracing::info!(
                max_response_time_ms = ?http_max_response_time.map(|d| d.as_millis()),
                max_scanned_rows = http_max_scanned_rows,
                request_timeout_ms = http_cfg.request_timeout.as_millis(),
                txn_lane_capacity = crate::api_queue::DEFAULT_TXN_LANE_CAPACITY,
                query_lane_capacity = crate::api_queue::DEFAULT_QUERY_LANE_CAPACITY,
                read_only_lane_capacity = ApiQueueCapacities::for_read_only_threads(read_only_trx.threads).read_only,
                "HTTP API writer queue configured: chain queries and transactions run between writer commands"
            );
            let api_service: Arc<dyn ChainApiService> = Arc::new(RuntimeChainApiService {
                timing: config.spec.timing,
                writer: writer_client.clone(),
                gossip: gossip.clone(),
                allow_snapshot_api,
                allow_producer_api,
                ha_mesh: ha_mesh_handle.clone(),
                rt_handle: tokio::runtime::Handle::current(),
                default_api_timeout: http_cfg.request_timeout,
                max_scanned_rows: http_max_scanned_rows,
                scan_time_limit: http_max_response_time,
                account_query_index: account_query_index.clone(),
                read_view,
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
            if let Some(mut deep_cfg) = config.deep_api.clone() {
                deep_cfg.server.abi_serializer_max_time_ms = Some(abi_serializer_max_time_ms);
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
        telemetry.attach_peer_registry(Arc::clone(&peer_registry));
        if let Some(archive) = startup.ship_archive.as_ref() {
            telemetry.attach_ship_archive(archive.clone());
        }
        // PRR-062: forward the first critical thread failure to the monitor (`/healthz` 503,
        // `antelope_critical_failure`) while the node is stopping.
        background_tasks.push(spawn_critical_failure_forwarder(
            critical_failure.subscribe(),
            Arc::clone(&telemetry),
            shutdown_rx.clone(),
        ));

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
            let sync_keepalive = p2p_keepalive_interval;
            let sync_peers_counter = Arc::clone(&outbound_connected_peers);
            let sync_peer_registry = Arc::clone(&peer_registry);
            let sync_suppress_tx = config.p2p_suppress_tx_gossip;
            let sync_isolated_cidrs = Arc::clone(&p2p_isolated_all_cidrs);
            let sync_telemetry = Arc::clone(&telemetry);
            let sync_votes = vote_processor.clone();
            let sync_shutdown = shutdown_rx.clone();
            let task = tokio::spawn(async move {
                run_outbound_p2p_peer(
                    peer,
                    sync_chain_id,
                    local_p2p_node_id,
                    sync_timeout,
                    sync_max_frame,
                    sync_batch,
                    sync_keepalive,
                    sync_writer,
                    sync_gossip,
                    sync_peers_counter,
                    sync_peer_registry,
                    sync_suppress_tx,
                    sync_isolated_cidrs,
                    sync_telemetry,
                    sync_votes,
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
            let prod_clock = Arc::clone(&producer_cfg.wall_clock);
            let mut prod_shutdown = shutdown_rx.clone();
            // Poll at `block_interval / 40` (5 ms on 200 ms Alcor, 12 ms on 500 ms chains)
            // so blocks start close to their Spring start times (PRR-043); a late start only
            // shrinks the block, because its deadline stays anchored to the round.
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
                                Ok(Some(produced)) => {
                                    let bn = produced.detailed.outcome.block_num;
                                    let prod_name = produced.signed_block.signed_header.header.producer;
                                    let slot = produced.detailed.outcome.slot.as_u32();
                                    let txs = produced.detailed.outcome.transactions_applied;
                                    let has_qc = extract_qc_from_signed_block(&produced.signed_block).is_some();
                                    let bytes = produced.raw_signed_block.len();
                                    let us = produced.detailed.profile.total_us;
                                    prod_gossip.broadcast_raw_signed_block(produced.raw_signed_block);
                                    // PRR-043: released before its timestamp, as in Spring.
                                    let lead_ms = prod_timing
                                        .slot_to_timestamp_us(produced.detailed.outcome.slot)
                                        .map_or(0, |ts| ts.saturating_sub(prod_clock()) / 1_000);
                                    let queue_wait = prod_telemetry.producer_writer_queue_wait_us();
                                    eprintln!(
                                        "PROD   #{bn} ({prod_name}) slot={slot} txs={txs} qc={has_qc} {bytes}B in {us}us lead={lead_ms}ms queue_wait={queue_wait}us"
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
            account_query_index,
            account_query_seeder,
            finalizer_worker: startup.finalizer_worker,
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
    local_vote_tx: tokio_mpsc::UnboundedSender<WireVoteMessage>,
    telemetry: Arc<TelemetryHub>,
    fast_path_counters: Arc<FastPathCounters>,
    deep_archive: Option<Arc<DeepDeltaArchive>>,
    wormdb_sender: Option<WormDbPushSender>,
    latest_commitment: Arc<RwLock<Option<(u32, Checksum256)>>>,
    commitment_blocks_committed: Arc<AtomicU64>,
    account_query_index: Option<Arc<AccountQueryIndex>>,
    drain_trigger_tx: watch::Sender<Option<Duration>>,
    ha_gate: HaSigningGate,
    ha_safety_store: Option<HaSafetyStore>,
    ha_threshold_signer: Option<Arc<dyn antelope_finality::FinalizerVoteSigner>>,
    ha_block_index: Option<HaValidatedBlockIndex>,
    ha_handoff_ready_tx: watch::Sender<Option<String>>,
    cmd_rx: std_mpsc::Receiver<WriterCommand>,
    api_queue: Arc<WriterApiQueue>,
    ready_tx: oneshot::Sender<Result<WriterStartupState>>,
    critical_failure: Arc<CriticalFailureSlot>,
) {
    // PRR-012: however the writer ends (return, startup failure or panic), API callers still
    // waiting in its queue are answered at once and later requests fail fast.
    let _api_queue_guard = ApiQueueCloseGuard(Arc::clone(&api_queue));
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
                local_vote_tx,
                telemetry,
                fast_path_counters,
                deep_archive,
                wormdb_sender,
                latest_commitment,
                commitment_blocks_committed,
                account_query_index,
                drain_trigger_tx,
                ha_gate,
                ha_safety_store,
                ha_threshold_signer,
                ha_block_index,
                ha_handoff_ready_tx,
                *state,
                cmd_rx,
                api_queue,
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
                local_vote_tx,
                telemetry,
                fast_path_counters,
                deep_archive,
                wormdb_sender,
                latest_commitment,
                commitment_blocks_committed,
                account_query_index,
                drain_trigger_tx,
                ha_gate,
                ha_safety_store,
                ha_threshold_signer,
                ha_block_index,
                ha_handoff_ready_tx,
                *state,
                cmd_rx,
                api_queue,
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
                local_vote_tx,
                telemetry,
                fast_path_counters,
                deep_archive,
                wormdb_sender,
                latest_commitment,
                commitment_blocks_committed,
                account_query_index,
                drain_trigger_tx,
                ha_gate,
                ha_safety_store,
                ha_threshold_signer,
                ha_block_index,
                ha_handoff_ready_tx,
                *state,
                cmd_rx,
                api_queue,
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
    /// Raw `signed_block`; always present when traces are enabled (the partial transactions
    /// come from it) and persisted only when [`ShipWriterOptions::store_raw_block`] is set.
    raw_block: Option<Arc<[u8]>>,
    /// Block timestamp in microseconds (rebuilds a pre-`NO_DUPLICATE_DEFERRED_ID` onblock).
    block_time_us: i64,
    /// `NO_DUPLICATE_DEFERRED_ID` active for this block (the post-block feature set, which is
    /// the set the onblock transaction was built with).
    no_dup_deferred_id_active: bool,
    onblock_trace: Option<TransactionTrace>,
    onblock_trace_extras: Option<ShipTraceExtras>,
    transaction_traces: Vec<TransactionTrace>,
    ship_trace_extras: Vec<ShipTraceExtras>,
    ship_deltas: Option<ShipBlockDeltas>,
    finality_data: Option<BlockFinalityData>,
    head: BlockPosition,
    last_irreversible: BlockPosition,
}

/// Static configuration of the `antelope-ship-writer` thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ShipWriterOptions {
    enable_traces: bool,
    enable_deltas: bool,
    enable_finality_data: bool,
    /// Persist `raw_block` in the SHiP record (false for the Spring format, which never stores
    /// `signed_block` and serves blocks from the block log).
    store_raw_block: bool,
    /// Spring `trace-history-debug-mode`.
    trace_debug_mode: bool,
}

/// Serializes one [`ShipWriterJob`] into its [`ShipBlockRecord`].
///
/// Any error is fatal for the SHiP writer (Spring `state_history_plugin.cpp:150-165` quits on a
/// state-history write failure): an entry must never be persisted with traces, deltas or
/// finality data silently missing.
fn build_ship_writer_record(
    job: &ShipWriterJob,
    opts: &ShipWriterOptions,
) -> std::result::Result<ShipBlockRecord, String> {
    let block_num = job.block_num;
    let traces = if opts.enable_traces {
        let raw = job.raw_block.as_deref().ok_or_else(|| {
            format!("SHiP traces for block #{block_num}: raw signed block not supplied")
        })?;
        let block = SignedBlock::from_fc_bytes(raw)
            .map_err(|e| format!("SHiP traces for block #{block_num}: decode signed block: {e}"))?;
        if block.block_num() != block_num {
            return Err(format!(
                "SHiP traces for block #{block_num}: raw signed block is block #{}",
                block.block_num()
            ));
        }
        let inputs = ShipBlockTraceInputs {
            block: &block,
            block_time_us: job.block_time_us,
            prev_block_id: &job.prev_block_id,
            no_dup_deferred_id_active: job.no_dup_deferred_id_active,
            onblock: job.onblock_trace.as_ref(),
            onblock_extras: job.onblock_trace_extras.as_ref(),
            traces: &job.transaction_traces,
            extras: Some(&job.ship_trace_extras),
            deltas: job.ship_deltas.as_ref(),
        };
        Some(
            pack_block_ship_traces(&inputs, opts.trace_debug_mode)
                .map_err(|e| format!("SHiP traces for block #{block_num}: {e}"))?,
        )
    } else {
        None
    };
    let deltas = match (opts.enable_deltas, job.ship_deltas.as_ref()) {
        (true, Some(d)) => Some(
            d.to_ship_bytes()
                .map_err(|e| format!("SHiP deltas for block #{block_num}: {e}"))?,
        ),
        _ => None,
    };
    let finality_data = match (opts.enable_finality_data, job.finality_data.as_ref()) {
        (true, Some(fd)) => Some(
            fd.to_ship_finality_data_bytes()
                .map_err(|e| format!("SHiP finality_data for block #{block_num}: {e}"))?,
        ),
        _ => None,
    };
    Ok(ShipBlockRecord {
        block_num,
        block_id: job.block_id,
        prev_block_id: Some(job.prev_block_id),
        raw_block: if opts.store_raw_block {
            job.raw_block.as_deref().map(<[u8]>::to_vec)
        } else {
            None
        },
        traces,
        deltas,
        finality_data,
    })
}

/// Dedicated bounded (`SHIP_WRITER_CHANNEL_CAPACITY = 128`), strictly-ordered background
/// SHiP writer thread (`antelope-ship-writer`).
struct ShipWriterHandle {
    tx: Option<std_mpsc::SyncSender<ShipWriterJob>>,
    barrier: Arc<ShipWriteBarrier>,
    thread: Option<ThreadJoinHandle<()>>,
    critical_failure: Arc<CriticalFailureSlot>,
    /// Background `NativeV1` retention compactor (PRR-081), stopped after the writer drains.
    compactor: Option<ShipCompactorHandle>,
}

impl ShipWriterHandle {
    fn spawn(
        archive: ShipArchive,
        barrier: Arc<ShipWriteBarrier>,
        opts: ShipWriterOptions,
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
                let loop_failure = Arc::clone(&thread_failure);
                let loop_barrier = Arc::clone(&thread_barrier);
                let returned =
                    run_supervised_critical("antelope-ship-writer", &thread_failure, move || {
                        while let Ok(job) = rx.recv() {
                            match write_ship_job(&archive, &loop_barrier, &job, &opts) {
                                Ok(()) => loop_barrier.mark_completed(job.seq),
                                Err(message) => {
                                    // Fail closed (PRR-059, PRR-062): record the failure, then
                                    // latch it so the chain writer stops before applying more
                                    // blocks, instead of persisting an entry with missing
                                    // traces, deltas or finality data, or leaving a gap.
                                    loop_failure.record("antelope-ship-writer", message.clone());
                                    loop_barrier.fail(message);
                                    break;
                                }
                            }
                        }
                    });
                // A panic is caught by `run_supervised_critical`, so the guard above cannot
                // tell it from a normal exit: latch it here (PRR-062).
                if !returned {
                    let message = thread_failure
                        .get()
                        .filter(|f| f.thread == "antelope-ship-writer")
                        .map_or_else(
                            || "antelope-ship-writer panicked".to_owned(),
                            |f| format!("antelope-ship-writer panicked: {}", f.message),
                        );
                    thread_barrier.fail(message);
                } else if !thread_barrier.shutdown_requested() && thread_barrier.failure().is_none()
                {
                    let message = "antelope-ship-writer exited unexpectedly".to_owned();
                    thread_failure.record("antelope-ship-writer", message.clone());
                    thread_barrier.fail(message);
                }
            })
            .context("failed spawning dedicated antelope-ship-writer OS thread")?;
        Ok(Self {
            tx: Some(tx),
            barrier,
            thread: Some(thread),
            critical_failure,
            compactor: None,
        })
    }

    /// Moves `NativeV1` retention compaction off the SHiP append path onto the
    /// `antelope-ship-compactor` thread (PRR-081). A swap failure that leaves the history
    /// inconsistent is a critical failure, like a SHiP write failure.
    fn start_compactor(&mut self, archive: &ShipArchive, min_interval: Duration) -> Result<()> {
        let failure = Arc::clone(&self.critical_failure);
        let on_fatal: ShipCompactorFatalHook =
            Arc::new(move |message: String| failure.record("antelope-ship-compactor", message));
        self.compactor = archive
            .start_background_compactor(min_interval, Some(on_fatal))
            .context("failed spawning dedicated antelope-ship-compactor OS thread")?;
        Ok(())
    }

    /// First latched SHiP writer failure (PRR-062).
    fn failure(&self) -> Option<String> {
        self.barrier.failure().map(str::to_owned)
    }

    /// Queues `job` for the SHiP writer. Fails once the writer has failed or stopped: the
    /// block cannot get a SHiP record, so the chain writer must stop (PRR-062).
    fn enqueue(&self, mut job: ShipWriterJob) -> std::result::Result<(), WriterUnavailableError> {
        if let Some(failure) = self.barrier.failure() {
            return Err(WriterUnavailableError(format!(
                "SHiP writer stopped: {failure}"
            )));
        }
        let Some(tx) = self.tx.as_ref() else {
            return Err(WriterUnavailableError(
                "SHiP writer stopped: already shut down".to_owned(),
            ));
        };
        let seq = self.barrier.begin_enqueue();
        job.seq = seq;
        if tx.send(job).is_err() {
            self.barrier.abandon_enqueue(seq);
            self.barrier.mark_closed();
            let reason = self
                .barrier
                .failure()
                .unwrap_or("writer thread exited")
                .to_owned();
            return Err(WriterUnavailableError(format!(
                "SHiP writer stopped: {reason}"
            )));
        }
        Ok(())
    }

    fn shutdown_and_join(mut self) {
        self.join_inner();
    }

    fn join_inner(&mut self) {
        self.barrier.request_shutdown();
        self.tx.take();
        if let Some(handle) = self.thread.take()
            && let Err(payload) = handle.join()
        {
            self.critical_failure.record(
                "antelope-ship-writer",
                panic_payload_message(payload.as_ref()),
            );
        }
        // Stop the compactor only once the writer has drained its queue (PRR-081): stopping
        // it hands retention compaction back to the append path, so a drain after that would
        // run a full inline compaction under the archive write lock during shutdown.
        if let Some(compactor) = self.compactor.take() {
            compactor.shutdown();
        }
    }
}

/// Serializes and persists one SHiP job (PRR-062): any error is fatal for the SHiP writer.
fn write_ship_job(
    archive: &ShipArchive,
    barrier: &ShipWriteBarrier,
    job: &ShipWriterJob,
    opts: &ShipWriterOptions,
) -> std::result::Result<(), String> {
    let block_num = job.block_num;
    match barrier.take_fault_for(block_num, |f| {
        !matches!(f, ShipWriterFault::AppendError { .. })
    }) {
        Some(ShipWriterFault::Panic { .. }) => {
            panic!("injected SHiP writer panic at block #{block_num}")
        }
        Some(ShipWriterFault::SerializeError { .. }) => {
            return Err(format!(
                "SHiP deltas for block #{block_num}: injected serialization failure"
            ));
        }
        Some(ShipWriterFault::DelayedAppendError { after_queued, .. }) => {
            barrier.wait_for_enqueued(job.seq.saturating_add(u64::from(after_queued)));
            return Err(format!(
                "SHiP persistence failed at block #{block_num}: injected delayed append failure"
            ));
        }
        _ => {}
    }
    let record = build_ship_writer_record(job, opts)?;
    archive
        .try_record_block_from_writer(record, job.head, job.last_irreversible)
        .map_err(|e| format!("SHiP persistence failed at block #{block_num}: {e}"))
}

impl Drop for ShipWriterHandle {
    fn drop(&mut self) {
        self.join_inner();
    }
}

#[cfg(test)]
mod prr059_ship_writer_tests {
    use super::*;
    use antelope_primitives::{
        Action, BlockHeader, CompressionType, PermissionLevel, SignedBlockHeader,
        SignedTransaction, TransactionHeader, TransactionReceipt, TransactionReceiptHeader,
        TransactionStatus, VarUint32, WireSignature,
    };

    fn id_for_num(num: u32, fill: u8) -> Checksum256 {
        let mut bytes = [fill; 32];
        bytes[..4].copy_from_slice(&num.to_be_bytes());
        Checksum256::from_bytes(bytes)
    }

    fn signed_packed_trx(nonce: u8) -> (PackedTransaction, Checksum256) {
        let trx = Transaction {
            header: TransactionHeader {
                expiration: 1_700_000_000,
                ref_block_num: 1,
                ref_block_prefix: 2,
                max_net_usage_words: VarUint32(0),
                max_cpu_usage_ms: 0,
                delay_sec: VarUint32(0),
            },
            context_free_actions: Vec::new(),
            actions: vec![Action {
                account: Name::from_raw(1),
                name: Name::from_raw(2),
                authorization: vec![PermissionLevel {
                    actor: Name::from_raw(3),
                    permission: Name::from_raw(4),
                }],
                data: vec![nonce],
            }],
            transaction_extensions: Vec::new(),
        };
        let id = trx.id().expect("trx id");
        let stx = SignedTransaction {
            transaction: trx,
            signatures: vec![WireSignature::K1([0x5C; 65])],
            context_free_data: Vec::new(),
        };
        let packed = PackedTransaction::from_signed_transaction(&stx, CompressionType::None)
            .expect("pack trx");
        (packed, id)
    }

    /// Block `block_num` carrying one signed input transaction, plus the trace core would emit.
    fn block_job(block_num: u32, with_trace: bool) -> ShipWriterJob {
        let (packed, trx_id) = signed_packed_trx(block_num as u8);
        let receipt = TransactionReceiptHeader {
            status: TransactionStatus::Executed,
            cpu_usage_us: 100,
            net_usage_words: VarUint32(12),
        };
        let prev = id_for_num(block_num - 1, 0x77);
        let block = SignedBlock {
            signed_header: SignedBlockHeader {
                header: BlockHeader {
                    previous: prev,
                    ..BlockHeader::default()
                },
                producer_signature: WireSignature::K1([0u8; 65]),
            },
            transactions: vec![TransactionReceipt {
                header: receipt,
                trx: TransactionReceiptTrx::Packed(Box::new(packed)),
            }],
            block_extensions: Vec::new(),
        };
        let block_id = block.block_id().expect("block id");
        let raw = block.to_fc_bytes().expect("encode block");
        let (traces, extras) = if with_trace {
            (
                vec![TransactionTrace {
                    id: trx_id,
                    block_num,
                    block_time: BlockSlot(0),
                    receipt: Some(receipt),
                    net_usage: 96,
                    scheduled: false,
                    action_traces: Vec::new(),
                }],
                vec![ShipTraceExtras::default()],
            )
        } else {
            (Vec::new(), Vec::new())
        };
        ShipWriterJob {
            seq: 0,
            block_num,
            block_id,
            prev_block_id: prev,
            raw_block: Some(Arc::from(raw.as_slice())),
            block_time_us: 0,
            no_dup_deferred_id_active: true,
            onblock_trace: None,
            onblock_trace_extras: None,
            transaction_traces: traces,
            ship_trace_extras: extras,
            ship_deltas: None,
            finality_data: None,
            head: BlockPosition {
                block_num,
                block_id,
            },
            last_irreversible: BlockPosition {
                block_num: block_num - 1,
                block_id: prev,
            },
        }
    }

    const OPTS: ShipWriterOptions = ShipWriterOptions {
        enable_traces: true,
        enable_deltas: true,
        enable_finality_data: true,
        store_raw_block: false,
        trace_debug_mode: false,
    };

    #[test]
    fn ship_writer_record_carries_signed_partial_without_storing_raw_block() {
        let job = block_job(10, true);
        let record = build_ship_writer_record(&job, &OPTS).expect("record");
        assert_eq!(
            record.raw_block, None,
            "Spring format never stores signed_block"
        );
        let traces = record.traces.expect("traces");
        let mut sig = vec![0x01, 0x00]; // 1 signature, K1
        sig.extend_from_slice(&[0x5C; 65]);
        sig.push(0x00); // no context-free data
        assert!(
            traces.ends_with(&sig),
            "trace must end with the partial carrying the block's signature"
        );

        let stored = build_ship_writer_record(
            &job,
            &ShipWriterOptions {
                store_raw_block: true,
                ..OPTS
            },
        )
        .expect("record");
        assert_eq!(stored.raw_block.as_deref(), job.raw_block.as_deref());
    }

    #[test]
    fn ship_writer_requires_raw_block_and_matching_traces() {
        let mut job = block_job(10, true);
        job.raw_block = None;
        assert!(build_ship_writer_record(&job, &OPTS).is_err());
        let no_traces = ShipWriterOptions {
            enable_traces: false,
            ..OPTS
        };
        assert!(build_ship_writer_record(&job, &no_traces).is_ok());
        assert!(build_ship_writer_record(&block_job(11, false), &OPTS).is_err());
    }

    #[test]
    fn ship_writer_pack_error_records_critical_failure() {
        let archive = ShipArchive::new(Checksum256::from_bytes([0x42; 32]), 16, true, true, true);
        archive.set_initial_head(
            BlockPosition {
                block_num: 9,
                block_id: id_for_num(9, 0x77),
            },
            BlockPosition {
                block_num: 9,
                block_id: id_for_num(9, 0x77),
            },
        );
        let barrier = ShipWriteBarrier::new();
        let archive = archive.with_write_barrier(Arc::clone(&barrier));
        let failure = CriticalFailureSlot::new();
        let writer = ShipWriterHandle::spawn(archive.clone(), barrier, OPTS, Arc::clone(&failure))
            .expect("spawn writer");
        writer.enqueue(block_job(10, true)).expect("enqueue #10");
        // Block 11 carries a receipt without a trace: Spring's "missing trace for transaction".
        writer.enqueue(block_job(11, false)).expect("enqueue #11");
        writer.shutdown_and_join();

        let recorded = failure.get().expect("critical failure recorded");
        assert_eq!(recorded.thread, "antelope-ship-writer");
        assert!(
            recorded.message.contains("block #11"),
            "{}",
            recorded.message
        );
        assert!(
            archive.get_block(10).and_then(|r| r.traces).is_some(),
            "block #10 is persisted with traces"
        );
        assert!(
            archive.get_block(11).is_none(),
            "no SHiP entry may be persisted for a block whose traces failed to serialize"
        );
    }

    fn spawn_test_writer(
        opts: ShipWriterOptions,
    ) -> (
        ShipArchive,
        Arc<ShipWriteBarrier>,
        Arc<CriticalFailureSlot>,
        ShipWriterHandle,
    ) {
        let archive = ShipArchive::new(Checksum256::from_bytes([0x42; 32]), 16, true, true, true);
        let tip = BlockPosition {
            block_num: 9,
            block_id: id_for_num(9, 0x77),
        };
        archive.set_initial_head(tip, tip);
        let barrier = ShipWriteBarrier::new();
        let archive = archive.with_write_barrier(Arc::clone(&barrier));
        let failure = CriticalFailureSlot::new();
        let writer = ShipWriterHandle::spawn(
            archive.clone(),
            Arc::clone(&barrier),
            opts,
            Arc::clone(&failure),
        )
        .expect("spawn writer");
        (archive, barrier, failure, writer)
    }

    /// PRR-062: a failed SHiP append latches the writer, so the next enqueue fails with
    /// [`WriterUnavailableError`] instead of the node silently running on without history.
    #[test]
    fn prr062_ship_append_failure_latches_and_rejects_enqueue() {
        let (archive, barrier, failure, writer) = spawn_test_writer(OPTS);
        archive.inject_writer_fault_for_test(ShipWriterFault::AppendError { block_num: 10 });
        writer.enqueue(block_job(10, true)).expect("enqueue #10");
        archive.flush();
        let latched = writer.failure().expect("SHiP failure latched");
        assert!(latched.contains("block #10"), "{latched}");
        assert!(
            latched.contains("injected SHiP append failure"),
            "{latched}"
        );
        assert_eq!(barrier.write_failures(), 1);
        assert!(archive.writer_progress().failed);
        assert_eq!(archive.writer_progress().head_block_num, 9);
        assert!(archive.get_block(10).is_none(), "nothing stored for #10");
        let err = writer
            .enqueue(block_job(11, true))
            .expect_err("a failed SHiP writer refuses jobs");
        assert!(err.to_string().contains("SHiP writer stopped"), "{err}");
        assert_eq!(
            failure.get().expect("critical failure").thread,
            "antelope-ship-writer"
        );
        writer.shutdown_and_join();
    }

    /// PRR-062: a writer panic is caught by `run_supervised_critical`, so it must still latch.
    #[test]
    fn prr062_ship_writer_panic_latches_failure() {
        let (archive, _barrier, failure, writer) = spawn_test_writer(OPTS);
        archive.inject_writer_fault_for_test(ShipWriterFault::Panic { block_num: 10 });
        writer.enqueue(block_job(10, true)).expect("enqueue #10");
        archive.flush();
        let latched = writer.failure().expect("panic latched");
        assert!(
            latched.contains("antelope-ship-writer panicked"),
            "{latched}"
        );
        assert!(latched.contains("injected SHiP writer panic"), "{latched}");
        assert!(writer.enqueue(block_job(11, true)).is_err());
        assert_eq!(
            failure.get().expect("critical failure").thread,
            "antelope-ship-writer"
        );
        writer.shutdown_and_join();
    }

    /// PRR-062: a serialization error stores no record at all (never one without deltas).
    #[test]
    fn prr062_ship_serialization_error_latches_without_partial_record() {
        let (archive, _barrier, _failure, writer) = spawn_test_writer(OPTS);
        archive.inject_writer_fault_for_test(ShipWriterFault::SerializeError { block_num: 11 });
        writer.enqueue(block_job(10, true)).expect("enqueue #10");
        writer.enqueue(block_job(11, true)).expect("enqueue #11");
        archive.flush();
        assert!(archive.get_block(10).is_some());
        assert!(archive.get_block(11).is_none());
        assert!(
            writer
                .failure()
                .is_some_and(|f| f.contains("injected serialization failure"))
        );
        writer.shutdown_and_join();
    }

    /// A requested shutdown is not a failure.
    #[test]
    fn prr062_requested_shutdown_does_not_latch() {
        let (archive, barrier, failure, writer) = spawn_test_writer(OPTS);
        writer.enqueue(block_job(10, true)).expect("enqueue #10");
        writer.shutdown_and_join();
        assert!(barrier.failure().is_none());
        assert!(failure.get().is_none());
        assert_eq!(archive.writer_progress().head_block_num, 10);
        assert_eq!(archive.writer_progress().queue_depth, 0);
    }

    /// PRR-081: at shutdown the SHiP writer drains its queue while the background compactor
    /// is still attached, so the drain never runs a full inline retention compaction under
    /// the archive write lock.
    #[test]
    fn prr081_shutdown_drain_never_compacts_inline() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let disk = ShipDiskStore::open_with_config(
            tmp.path(),
            crate::ship_store::ShipDiskStoreConfig {
                retain_blocks: Some(6),
                sync_on_append: false,
            },
        )
        .expect("open disk store")
        .with_compaction_slack(4);
        let barrier = ShipWriteBarrier::new();
        let archive = ShipArchive::with_disk_store(
            Checksum256::from_bytes([0x42; 32]),
            0,
            true,
            true,
            true,
            disk,
        )
        .with_write_barrier(Arc::clone(&barrier));
        let failure = CriticalFailureSlot::new();
        let mut writer = ShipWriterHandle::spawn(
            archive.clone(),
            Arc::clone(&barrier),
            OPTS,
            Arc::clone(&failure),
        )
        .expect("spawn writer");
        // One run now, then none for an hour: compaction stays pending through the drain.
        writer
            .start_compactor(&archive, Duration::from_secs(3600))
            .expect("start compactor");

        let append = |bn: u32| {
            let payload = |tag: u8| Some(vec![tag ^ (bn as u8); 512]);
            let record = ShipBlockRecord {
                block_num: bn,
                block_id: id_for_num(bn, 0x77),
                prev_block_id: (bn > 1).then(|| id_for_num(bn - 1, 0x77)),
                raw_block: payload(0x01),
                traces: payload(0x02),
                deltas: payload(0x03),
                finality_data: payload(0x04),
            };
            let pos = BlockPosition {
                block_num: bn,
                block_id: record.block_id,
            };
            archive
                .try_record_block(record, pos, pos)
                .expect("record block");
        };
        for bn in 1..=12 {
            append(bn);
        }
        let deadline = Instant::now() + Duration::from_secs(20);
        while archive.writer_progress().compactions_total == 0 {
            assert!(
                Instant::now() < deadline,
                "first background compaction never ran"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        let mut next = 13;
        while !archive.writer_progress().compaction_pending {
            append(next);
            next += 1;
            assert!(next < 100, "compaction never became due again");
        }
        assert_eq!(archive.writer_progress().compactions_total, 1);
        let first_before = archive.disk_stats().expect("disk stats").first_block_num;

        // Hold the queued job on the writer, after compression and before the write lock,
        // until the shutdown has started.
        let (entered_tx, entered_rx) = std_mpsc::channel::<u32>();
        let (release_tx, release_rx) = std_mpsc::channel::<()>();
        let entered_tx = std::sync::Mutex::new(entered_tx);
        let release_rx = std::sync::Mutex::new(release_rx);
        let job_block = next;
        archive.set_after_prepare_hook_for_test(Arc::new(move |bn: u32| {
            if bn == job_block {
                let _ = entered_tx.lock().unwrap().send(bn);
                let _ = release_rx
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(20));
            }
        }));
        writer
            .enqueue(block_job(job_block, true))
            .expect("enqueue job");
        assert_eq!(
            entered_rx
                .recv_timeout(Duration::from_secs(20))
                .expect("writer reached the job"),
            job_block
        );
        let shutdown = std::thread::spawn(move || writer.shutdown_and_join());
        let deadline = Instant::now() + Duration::from_secs(20);
        while !barrier.shutdown_requested() {
            assert!(Instant::now() < deadline, "shutdown never started");
            std::thread::sleep(Duration::from_millis(1));
        }
        release_tx.send(()).expect("release writer");
        shutdown.join().expect("shutdown thread");

        assert!(failure.get().is_none());
        assert!(archive.get_block(job_block).is_some(), "drained job stored");
        assert_eq!(
            archive.disk_stats().expect("disk stats").first_block_num,
            first_before,
            "the shutdown drain compacted inline"
        );
        assert_eq!(archive.writer_progress().compactions_total, 1);
    }

    /// PRR-062: the error returned for a fatal local SHiP or block log failure is a local
    /// writer failure, so the peer whose block was being applied is not disconnected.
    #[test]
    fn prr062_classify_ship_failure_is_local_not_peer_fault() {
        let err = local_writer_fatal(anyhow!("SHiP writer failed: disk full"));
        assert!(is_local_writer_failure(&err));
        assert!(format!("{err:#}").contains("disk full"));
        let mut status = OutboundBlockStatus::default();
        let reg = PeerRegistry::new();
        assert!(
            classify_outbound_block_rejection(&err, 200, 100, &mut status, &reg, || None).is_none()
        );
        // The raw error (as returned before PRR-062) is blamed on the peer.
        let raw = anyhow!("SHiP writer failed: disk full");
        assert!(
            classify_outbound_block_rejection(&raw, 200, 100, &mut status, &reg, || None).is_some()
        );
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
    onblock_trace_extras: Option<ShipTraceExtras>,
    transaction_traces: Vec<TransactionTrace>,
    ship_trace_extras: Vec<ShipTraceExtras>,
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
    /// Core's reason when the implicit `eosio::onblock` was rejected and rolled back (PRR-087).
    onblock_error: Option<String>,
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
            onblock_trace_extras: if need_traces {
                detailed.onblock_trace_extras
            } else {
                None
            },
            transaction_traces: if need_traces {
                detailed.transaction_traces
            } else {
                Vec::new()
            },
            ship_trace_extras: if need_traces {
                detailed.ship_trace_extras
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
            onblock_error: detailed.onblock_error,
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
            onblock_trace_extras: if need_traces {
                detailed.onblock_trace_extras.clone()
            } else {
                None
            },
            transaction_traces: if need_traces {
                detailed.transaction_traces.clone()
            } else {
                Vec::new()
            },
            ship_trace_extras: if need_traces {
                detailed.ship_trace_extras.clone()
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
            onblock_error: detailed.onblock_error.clone(),
        }
    }
}

struct WriterContext<B: FinalizedBackend> {
    ctrl: SavannaChainController<B>,
    spec: ChainSpec,
    fork_db: ForkDbStore,
    fork_tree: SavannaForkTree,
    mempool: PendingTrxPool,
    /// Local finalizer voting thread (Spring `async_voting`, PRR-069 phase 2); `None` without
    /// finalizer keys.
    finalizer_worker: Option<FinalizerWorker>,
    /// Sequence number of the newest vote job queued on [`Self::finalizer_worker`].
    last_local_vote_job: Option<u64>,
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
    /// Validated block index of the `[ha_mesh]` validating cosigner (PRR-068 Stage B), fed with
    /// every committed block's header state from the local finalizer job stream.
    ha_block_index: Option<HaValidatedBlockIndex>,
    /// `[ha_mesh]` production floor (PRR-067): on the first production attempt of a new lease
    /// epoch, wall-clock production skips every slot up to `slot_of(now + lease_ttl_ms)`, so
    /// a new leader never signs a slot the previous leader may still have been signing.
    ha_production_floor: HaProductionFloor,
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
    /// Spring `_production_enabled` (PRR-042): set from `enable_stale_production` at start,
    /// otherwise only by [`network_block_enables_production`] in
    /// `record_canonical_block_side_effects`. Never cleared while the node runs.
    synced_to_live: bool,
    /// When the current production gate reason was last logged (re-logged every
    /// [`PRODUCTION_GATE_LOG_INTERVAL`] while it holds).
    last_stale_prod_warn: Option<Instant>,
    /// Production gate reason last published to telemetry (`None` = not gated).
    production_gate: Option<&'static str>,
    replaying_startup_fork_db: bool,
    latest_header_state: Arc<RwLock<Arc<SavannaBlockHeaderState>>>,
    /// `get_info` snapshot republished with each new head (PRR-045).
    published_chain_info: PublishedChainInfo,
    /// Test-only record of every `get_info` head published before the provider could serve
    /// its block (PRR-045 regression tests).
    #[cfg(test)]
    unservable_chain_info_heads_for_test: std::sync::Mutex<Vec<(u32, Checksum256)>>,
    /// Spring `max-reversible-blocks` production cap (`0` = disabled).
    max_reversible_blocks: u32,
    /// Whether production is currently paused by `max_reversible_blocks` (edge-logged).
    production_paused_max_reversible: bool,
    /// Reversible depth at which the last "finality stalled" warning was logged (`0` = not
    /// currently alerting).
    reversible_depth_warned_at: u32,
    /// PRR-044: the `get_accounts_by_authorizers` index fed by the commitment hook.
    account_query_index: Option<Arc<AccountQueryIndex>>,
    /// Reversible write sets the controller may hold for an index-only commitment hook before
    /// the writer drops them (`0` = never dropped: a state commitment hook needs them all).
    account_query_hook_cap: usize,
    /// Head block at the last drop in the current finality stall (`None` once LIB passed it).
    account_query_hook_dropped_at: Option<u32>,
    /// First fatal block log failure, or failed finalized-state commit after a block log sync
    /// (PRR-054); once set the writer applies no further blocks and its command loop stops the
    /// node.
    fatal_error: Option<String>,
    /// Reports an active `wasm_config` that outgrows this thread's stack (PRR-075).
    exec_stack_monitor: crate::exec_stack::ExecutionStackMonitor,
    /// Spring `_producer_watermarks` double-sign protection (PRR-041): the highest block signed
    /// for each local producer, by this node or by another instance holding the same key.
    producer_watermarks: crate::producer::ProducerWatermarks,
    /// Wall-clock production refuses slots at or below this ceiling: slots this node may have
    /// signed before it restarted (PRR-041). Set only when the production loop runs.
    startup_signed_slot_ceiling: Option<BlockSlot>,
    /// Whether a restart ceiling refusal was already logged (once per start).
    startup_ceiling_logged: bool,
    /// Last refused `(producer, target slot, reason)`, so each refused slot is counted once.
    last_watermark_skip: Option<(Name, BlockSlot, &'static str)>,
    /// Last watermark refusal logged, so the error is logged once per producer and watermark.
    last_watermark_refusal_logged: Option<(Name, crate::producer::WatermarkRefusal)>,
    /// Wall clock behind every writer-side time decision (PRR-043); see [`WriterContext::clock_now`].
    clock: WallClock,
    /// Whether the wall-clock production loop runs (local producers configured and enabled).
    production_loop_enabled: bool,
    /// Spring per-block production effort for `runtime_options.produce_block_offset_ms`
    /// (PRR-043), recomputed when the offset is updated.
    produce_block_effort_us: i64,
    /// Spring `production-pause-vote-timeout-ms` tracker (PRR-043 F1).
    vote_pause: ProductionPauseVoteTracker,
    /// Best fork-switch target deferred while this node produces its round (PRR-043, Spring
    /// does not apply incoming blocks while producing). Re-evaluated once the round is over.
    deferred_fork_switch: Option<Checksum256>,
    /// Early votes drained for a produced block, gossiped after its reply by the local vote
    /// gossip task (PRR-069 reply-then-vote).
    local_vote_tx: tokio_mpsc::UnboundedSender<WireVoteMessage>,
    /// Vote step of the block just produced, submitted once its reply went out (PRR-069).
    deferred_local_vote: Option<LocalVoteJob>,
    /// Early votes drained for the block just produced, gossiped after its reply (PRR-069).
    deferred_vote_gossip: Vec<WireVoteMessage>,
}

impl<B: FinalizedBackend> WriterContext<B> {
    /// Unix microseconds from the injected [`WallClock`] (the system clock in production).
    fn clock_now(&self) -> i64 {
        (self.clock)()
    }
}

/// Wall-clock production follows Spring's `produce-block-offset-ms` schedule (PRR-043): the
/// legacy offset and effort options are parsed but no longer shape production timing.
fn warn_legacy_production_timing_options(opts: &ProducerRuntimeOptions) {
    let defaults = ProducerRuntimeOptions::default();
    if opts.produce_time_offset_us != defaults.produce_time_offset_us
        || opts.last_block_time_offset_us != defaults.last_block_time_offset_us
        || opts.cpu_effort_percent != defaults.cpu_effort_percent
        || opts.last_block_cpu_effort_percent != defaults.last_block_cpu_effort_percent
    {
        tracing::warn!(
            produce_time_offset_us = opts.produce_time_offset_us,
            last_block_time_offset_us = opts.last_block_time_offset_us,
            cpu_effort_percent = opts.cpu_effort_percent,
            last_block_cpu_effort_percent = opts.last_block_cpu_effort_percent,
            produce_block_offset_ms = opts.produce_block_offset_ms,
            "PROD   produce_time_offset_us, last_block_time_offset_us, cpu_effort_percent and last_block_cpu_effort_percent no longer affect block production timing; blocks follow Spring's produce-block-offset-ms schedule ({} ms)",
            opts.produce_block_offset_ms
        );
    }
}

/// `/v1/producer/update_runtime_options` on the writer (PRR-043): applies the update atomically
/// (`produce_block_offset_ms` validated against the chain timing), then re-derives the
/// production effort so the next block follows the new offset.
fn update_producer_runtime_options<B: FinalizedBackend>(
    ctx: &mut WriterContext<B>,
    update: &ProducerRuntimeOptionsUpdate,
) -> Result<()> {
    // `apply_update` validates every field on a copy and commits only a fully valid update
    // (PRR-012, PRR-043), so the options, the production effort and the controller's
    // speculative limit never diverge after a rejected request.
    ctx.runtime_options.apply_update(update, &ctx.timing)?;
    ctx.produce_block_effort_us = crate::producer::produce_block_cpu_effort_us(
        &ctx.timing,
        ctx.runtime_options.produce_block_offset_ms,
    )?;
    // Spring `update_runtime_options`: only the speculative limit follows
    // `max_transaction_time`; the read-only limit stays as computed at startup (PRR-012).
    if update.max_transaction_time.is_some() {
        crate::trx_time_limits::apply_updated_max_transaction_time(
            &mut ctx.ctrl,
            ctx.runtime_options.max_transaction_time,
        );
    }
    if update.produce_block_offset_ms.is_some() {
        tracing::info!(
            produce_block_offset_ms = ctx.runtime_options.produce_block_offset_ms,
            effort_us = ctx.produce_block_effort_us,
            "PROD   produce_block_offset_ms set to {} ms",
            ctx.runtime_options.produce_block_offset_ms
        );
    }
    Ok(())
}

/// Spring `implicit_production_pause_vote_tracker::on_vote` (PRR-043 F1): records a validated
/// vote (a peer vote the vote processor verified and the fork tree accepted, or this node's own
/// vote) for the production pause, classified by the voting finalizer's authority description in
/// the voted block's policies.
fn record_validated_vote_for_pause<B: FinalizedBackend>(
    ctx: &mut WriterContext<B>,
    vote: &antelope_finality::VoteMessage,
) {
    let now_us = ctx.clock_now();
    if let Some(description) = ctx
        .fork_tree
        .finalizer_description(&vote.block_id, &vote.finalizer_key)
    {
        ctx.vote_pause.on_vote(now_us, description);
    }
}

/// Early votes the fork tree buffered until their block arrived and aggregated when it was
/// inserted: validated votes for the vote-timeout production pause too (Spring
/// `vote_processor` retries a vote for an unknown block and emits it once the block is known).
fn record_drained_votes_for_pause<B: FinalizedBackend>(
    ctx: &mut WriterContext<B>,
    drained: &[antelope_finality::VoteMessage],
) {
    if ctx.replaying_startup_fork_db {
        return;
    }
    for vote in drained {
        record_validated_vote_for_pause(ctx, vote);
    }
}

/// Spring `implicit_production_pause_vote_tracker::record_received_block` (PRR-043 F1): an
/// accepted proper Savanna block with timestamp `block_slot`, received now. Spring records every
/// block header accepted into its fork database, so fork candidates count as well as canonical
/// blocks. Blocks replayed at startup are not recorded (Spring connects the tracker only after
/// the startup replay).
fn record_received_block_for_vote_pause<B: FinalizedBackend>(
    ctx: &mut WriterContext<B>,
    block_slot: BlockSlot,
) {
    if ctx.replaying_startup_fork_db {
        return;
    }
    if let Ok(block_timestamp_us) = ctx.timing.slot_to_timestamp_us(block_slot) {
        let now_us = ctx.clock_now();
        ctx.vote_pause
            .record_received_block(now_us, block_timestamp_us);
    }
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
            // Same tip `HybridShipStore::open` uses for its default cutoff.
            SpringShipStore::open_ro(spring_dir, scfg)
                .ok()
                .and_then(|spring_ro| spring_ro.max_catalog_tip())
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
    local_vote_tx: tokio_mpsc::UnboundedSender<WireVoteMessage>,
    telemetry: Arc<TelemetryHub>,
    fast_path_counters: Arc<FastPathCounters>,
    deep_archive: Option<Arc<DeepDeltaArchive>>,
    wormdb_sender: Option<WormDbPushSender>,
    latest_commitment: Arc<RwLock<Option<(u32, Checksum256)>>>,
    commitment_blocks_committed: Arc<AtomicU64>,
    account_query_index: Option<Arc<AccountQueryIndex>>,
    drain_trigger_tx: watch::Sender<Option<Duration>>,
    ha_gate: HaSigningGate,
    ha_safety_store: Option<HaSafetyStore>,
    ha_threshold_signer: Option<Arc<dyn antelope_finality::FinalizerVoteSigner>>,
    ha_block_index: Option<HaValidatedBlockIndex>,
    ha_handoff_ready_tx: watch::Sender<Option<String>>,
    mut state: ChainState<B>,
    cmd_rx: std_mpsc::Receiver<WriterCommand>,
    api_queue: Arc<WriterApiQueue>,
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
        // PRR-044: the controller has one hook slot, so the commitment hook and the account
        // query index updater share it through a fan-out.
        let commitment_hook: Option<Box<dyn StateCommitmentHook>> =
            config.state_commitment_hook.then(|| {
                Box::new(PublishedCommitmentHook {
                    inner: RollingSha256CommitmentHook::new(),
                    latest: Arc::clone(&latest_commitment),
                    blocks_committed: commitment_blocks_committed,
                }) as Box<dyn StateCommitmentHook>
            });
        // PRR-044: with no state commitment hook, the index is the hook's only consumer, so the
        // writer may drop the reversible write sets the controller keeps for it during a
        // finality stall (the index then answers 503 until it reseeds at or above the dropped
        // head). The bound follows the in-memory reversible block cap with a floor far above
        // normal finality lag, so a small cap never drops them in steady state. A state
        // commitment hook needs every write set, so it is not bounded here.
        let account_query_hook_cap = if config.state_commitment_hook {
            0
        } else {
            crate::account_query_index::account_query_hook_buffer_cap(
                ctrl.state().reversible_limits().max_in_memory_blocks,
            )
        };
        let writer_account_query_index = account_query_index.clone();
        if let Some(hook) = FanoutCommitmentHook::new(commitment_hook, account_query_index) {
            ctrl.set_commitment_hook(Some(Box::new(hook)));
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
        let mut fork_tree = SavannaForkTree::new_from_root(
            ctrl.header_state().clone(),
            ctrl.valid_state().clone(),
        )?;

        let mut custom_signers: Vec<Arc<dyn antelope_finality::FinalizerVoteSigner>> =
            ha_threshold_signer.into_iter().collect();
        let finalizer_worker = if key_store.finalizer_key_count() > 0 || !custom_signers.is_empty()
        {
            let mut bls_keys = Vec::with_capacity(key_store.finalizer_key_count());
            for (_, sk_bytes) in key_store.finalizer_bls_keys() {
                let sk = BlsSecretKey::from_bytes(*sk_bytes)
                    .map_err(|e| anyhow!("invalid BLS finalizer secret key: {e}"))?;
                if ha_gate.is_managed() {
                    // `[ha_mesh]`: re-check the lease right before each vote signature, after the
                    // safety record was persisted and replicated (PRR-067).
                    custom_signers.push(Arc::new(HaGatedLocalBlsSigner::new(sk, ha_gate.clone())));
                } else {
                    bls_keys.push(sk);
                }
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
            let pool = FinalizerVoterPool::new_with_signers(
                ha_store,
                ctrl.header_state(),
                bls_keys,
                custom_signers,
            )
            .context("failed initializing SavannaFinalityEngine pool")?;
            // PRR-069 phase 2 (Spring `async_voting`): local votes are persisted, replicated or
            // cosigned and signed on their own thread, never on the chain writer.
            let worker_failure = Arc::clone(&critical_failure);
            Some(
                FinalizerWorker::spawn(
                    pool,
                    ha_gate.clone(),
                    Arc::clone(&telemetry),
                    local_vote_tx.clone(),
                    Box::new(move |msg| worker_failure.record("antelope-finalizer", msg)),
                )
                .context("failed spawning the antelope-finalizer thread")?,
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
        fork_tree.attach_vote_targets(Arc::clone(&provider.vote_targets));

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
                // PRR-061: a damaged initial-state marker or sidecar would fail the open below,
                // so `--delete-state-history` removes them first; the history goes right after.
                if storage_cfg.ship_delete_state_history && ship_dir.is_dir() {
                    crate::ship_initial_state::remove_for_delete_state_history(ship_dir)
                        .with_context(|| {
                            format!(
                                "failed removing the SHiP initial-state entry at {} on --delete-state-history",
                                ship_dir.display()
                            )
                        })?;
                }
                let mut disk_store = ShipDiskStore::open_with_options(ship_dir, ship_opts)
                    .with_context(|| {
                        format!("failed opening SHiP disk store at {}", ship_dir.display())
                    })?;
                // PRR-074: `--delete-state-history` (Spring's flag) is the only full wipe of the
                // SHiP history; `--reset-from-snapshot` keeps it (see below).
                if storage_cfg.ship_delete_state_history {
                    delete_ship_state_history(&mut disk_store, ship_dir)?;
                } else {
                    // PRR-082: a crash between Spring catalog appends can leave the per-stream
                    // catalogs at different tips. Trim catalogs that are ahead back to the
                    // common tip (replay regenerates those blocks), or refuse to start when the
                    // common tip is below committed state.
                    disk_store
                        .reconcile_streams(base_head.block_num)
                        .with_context(|| {
                            format!(
                                "SHiP disk archive at {} cannot be reconciled with committed chain state #{}; pass --delete-state-history (this deletes the SHiP history), remove the lagging catalog's files so that stream restarts empty at the next block, or point --ship-dir at a fresh directory",
                                ship_dir.display(),
                                base_head.block_num,
                            )
                        })?;
                }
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
                if config.reset_from_snapshot && !storage_cfg.ship_delete_state_history {
                    keep_ship_history_through_snapshot_head(
                        &archive,
                        ship_dir,
                        base_head.block_num,
                        base_head.block_id,
                    )?;
                }
                if let Some(st) = archive.disk_stats()
                    && st.total_block_count > 0
                    && st.last_block_num < base_head.block_num
                {
                    bail!(
                        "SHiP disk archive at {} ends at block #{} which is behind committed chain state #{} (non-contiguous gap would block appending #{}). Restart with --snapshot <snapshot at or below #{}> --reset-from-snapshot to regenerate #{}.. without losing history, or pass --delete-state-history (this deletes the SHiP history)",
                        ship_dir.display(),
                        st.last_block_num,
                        base_head.block_num,
                        base_head.block_num.saturating_add(1),
                        st.last_block_num,
                        st.last_block_num.saturating_add(1),
                    );
                }
                // PRR-061: Spring stores the whole committed state as the first entry of an
                // empty chain_state log before it serves or records anything else.
                if storage_cfg.ship_chain_state_history {
                    write_ship_initial_state_at_startup(
                        &archive,
                        ctrl.state(),
                        &base_head,
                        ctrl.header_state().header().previous,
                        storage_cfg.ship_initial_state,
                        ship_dir,
                    )?;
                }
                // PRR-074: an empty store accepts only the block right above the committed
                // state as its first record, so it can never start above it with a hole.
                archive.set_expected_next_block(base_head.block_num.saturating_add(1));
                // The initial-state entry moves the head to `base_head` but carries no LIB, so
                // a store whose head is exactly `base_head` still takes the controller LIB
                // (Spring reports the controller LIB in get_status).
                let st = archive.status_v1().base;
                if st.head.block_num < base_head.block_num
                    || (st.head.block_num == base_head.block_num
                        && st.last_irreversible.block_num < base_lib_num)
                {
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
                if storage_cfg.ship_delete_state_history {
                    tracing::warn!(
                        "--delete-state-history has no effect: SHiP keeps its history only in memory (no SHiP directory)"
                    );
                }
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
            let mut writer = ShipWriterHandle::spawn(
                archive.clone(),
                barrier,
                ShipWriterOptions {
                    enable_traces: storage_cfg.ship_trace_history,
                    enable_deltas: storage_cfg.ship_chain_state_history,
                    enable_finality_data: config.finality_data_history,
                    store_raw_block: ship_store_raw_block,
                    trace_debug_mode: storage_cfg.ship_trace_history_debug_mode,
                },
                Arc::clone(&critical_failure),
            )?;
            writer.start_compactor(
                &archive,
                Duration::from_secs(storage_cfg.ship_compaction_min_interval_secs),
            )?;
            // SHIP-FRESH-STATE: Spring places every table row of the state in the first entry
            // of an empty chain_state log. PRR-061 writes it above for an on-disk archive; a
            // memory-only archive, `[ship] initial_state = "none"` or a history that already
            // holds blocks without chain state starts without it, so say so.
            if storage_cfg.ship_chain_state_history {
                let status = archive.status_v1().base;
                let missing_base = status.chain_state_begin_block >= status.chain_state_end_block;
                archive.set_chain_state_missing_base(missing_base);
                if missing_base {
                    tracing::warn!(
                        first_block = base_head.block_num.saturating_add(1),
                        "SHiP chain_state_history starts at #{} without an initial full-state entry; Spring-compatible indexers that need a base state must bootstrap from a snapshot",
                        base_head.block_num.saturating_add(1),
                    );
                }
            }
            (Some(archive), Some(writer))
        } else {
            (None, None)
        };

        let producer_names: HashSet<Name> = producer_cfg.producer_names.into_iter().collect();
        let active_chain_id = ctrl.chain_id();
        let latest_header_state = Arc::new(RwLock::new(Arc::new(ctrl.header_state().clone())));
        let published_chain_info: PublishedChainInfo = Arc::new(RwLock::new(None));
        let timing = config.spec.timing;
        let clock: WallClock = Arc::clone(&producer_cfg.wall_clock);
        let production_loop_enabled =
            producer_cfg.enable_production_loop && !producer_names.is_empty();
        // PRR-043: wall-clock production follows Spring's `produce-block-offset-ms` schedule,
        // validated against the chain timing (an out-of-range offset is a startup error).
        let mut runtime_options = producer_cfg.runtime_options;
        runtime_options.produce_block_offset_ms =
            crate::producer::resolve_startup_produce_block_offset_ms(
                &timing,
                runtime_options.produce_block_offset_ms,
            )?;
        let produce_block_effort_us = crate::producer::produce_block_cpu_effort_us(
            &timing,
            runtime_options.produce_block_offset_ms,
        )?;
        // PRR-041: any slot this node signed before it (re)started is at most this ceiling, so
        // the production loop never signs it again. In memory only, like Spring watermarks.
        // The lead allowed is the larger of the configured and the default offset.
        let startup_signed_slot_ceiling = production_loop_enabled.then(|| {
            crate::producer::signed_slot_ceiling(
                clock(),
                &timing,
                i64::from(runtime_options.produce_block_offset_ms)
                    .saturating_mul(1_000)
                    .max(crate::producer::default_produce_block_offset_us()),
            )
        });
        if production_loop_enabled {
            warn_legacy_production_timing_options(&runtime_options);
        }
        let vote_pause = ProductionPauseVoteTracker::new(
            &producer_names,
            producer_cfg.production_pause_vote_timeout_ms,
        );
        if let Some(ceiling) = startup_signed_slot_ceiling {
            tracing::info!(
                "PROD   restart signing ceiling: wall-clock production skips slots up to {}",
                ceiling.as_u32()
            );
        }
        let mut ctx = WriterContext {
            ctrl,
            spec: config.spec,
            fork_db,
            fork_tree,
            mempool: PendingTrxPool::new(
                producer_cfg.max_mempool_trxs,
                producer_cfg.max_mempool_bytes,
            ),
            finalizer_worker,
            last_local_vote_job: None,
            key_store,
            producer_names,
            runtime_options,
            paused: producer_cfg.start_paused || ha_gate.is_managed(),
            finalizer_paused: ha_gate.is_managed(),
            drain_state: ProducerDrainState::Idle,
            drain_min_quiet_seconds: DEFAULT_DRAIN_MIN_QUIET_SECONDS,
            drain_trigger_tx,
            ha_production_floor: HaProductionFloor::new(
                producer_cfg
                    .ha_mesh
                    .as_ref()
                    .filter(|c| c.enabled && ha_gate.is_managed())
                    .map_or(0, |c| c.lease_ttl_ms),
            ),
            ha_gate,
            ha_handoff_armed: None,
            ha_handoff_ready_tx,
            ha_block_index,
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
            production_gate: None,
            replaying_startup_fork_db: false,
            latest_header_state: Arc::clone(&latest_header_state),
            published_chain_info: Arc::clone(&published_chain_info),
            #[cfg(test)]
            unservable_chain_info_heads_for_test: std::sync::Mutex::new(Vec::new()),
            max_reversible_blocks: producer_cfg.max_reversible_blocks,
            production_paused_max_reversible: false,
            reversible_depth_warned_at: 0,
            account_query_index: writer_account_query_index,
            account_query_hook_cap,
            account_query_hook_dropped_at: None,
            fatal_error: None,
            exec_stack_monitor: crate::exec_stack::ExecutionStackMonitor::for_current_thread(
                "antelope-chain-writer",
            ),
            producer_watermarks: crate::producer::ProducerWatermarks::default(),
            startup_signed_slot_ceiling,
            startup_ceiling_logged: false,
            last_watermark_skip: None,
            last_watermark_refusal_logged: None,
            clock,
            production_loop_enabled,
            produce_block_effort_us,
            vote_pause,
            deferred_fork_switch: None,
            local_vote_tx,
            deferred_local_vote: None,
            deferred_vote_gossip: Vec::new(),
        };
        ctx.telemetry.set_production_enabled(ctx.synced_to_live);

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
        // the finalized state up to the durable block log and SHiP tips (`commit_finalized_state_through_durable_logs`),
        // so a crash can never leave committed state ahead of the block log. Enabled before the
        // startup replay below so replayed blocks follow the same order.
        ctx.ctrl.set_defer_lib_commit(true);
        let committed_lib = ctx.ctrl.committed_lib_block_num();
        publish_committed_lib(&ctx, committed_lib);
        ctx.ctrl
            .set_emit_ship_deltas(ctx.ship_archive.is_some() && ctx.ship_chain_state_history);
        // PRR-012: configure the subjective transaction limits (resolved and validated in
        // `start_with_producer_and_storage`). The read-only limit is computed once, as in Spring.
        let read_only_trx = crate::trx_time_limits::ResolvedReadOnlyTrx {
            threads: producer_cfg.read_only_trx.threads.unwrap_or(0),
            write_window_time_us: producer_cfg.read_only_trx.write_window_time_us,
            read_window_time_us: producer_cfg.read_only_trx.read_window_time_us,
        };
        let max_trx_ms = ctx.runtime_options.max_transaction_time;
        crate::trx_time_limits::apply_startup_trx_time_limits(
            &mut ctx.ctrl,
            max_trx_ms,
            &read_only_trx,
        );
        tracing::info!(
            max_transaction_time_ms = max_trx_ms,
            read_only_enabled = read_only_trx.enabled(),
            read_only_threads = read_only_trx.threads,
            // Only meaningful (and only configured) when read-only execution is enabled.
            read_only_max_trx_time_us = ?read_only_trx
                .enabled()
                .then(|| ctx.ctrl.read_only_max_transaction_time_us()),
            read_only_write_window_us = read_only_trx.write_window_time_us,
            read_only_read_window_us = read_only_trx.read_window_time_us,
            "transaction time limits configured (read-only transactions run serially on the chain writer)"
        );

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
        // PRR-062: a SHiP record that failed during startup replay fails startup, before any
        // finalized-state commit below (the Hybrid cutoff guard) can pass the failed record.
        drain_ship_writer_then_check(&mut ctx)?;
        if let Ok(mut guard) = ctx.latest_header_state.write() {
            *guard = Arc::new(ctx.ctrl.header_state().clone());
        }
        publish_chain_info(&ctx);
        let committed_lib = ctx.ctrl.state().committed_lib_block_num();
        if ctx.finalized_since_durable_sync > 0
            || committed_lib > ctx.provider.block_log_durable_tip()
        {
            ctx.provider.sync_block_log()?;
            if let Some(archive) = ctx.ship_archive.as_ref() {
                // PRR-062: a SHiP failure during startup replay fails startup.
                archive
                    .flush_irreversible(committed_lib)
                    .context("failed flushing the SHiP archive after startup replay")?;
                archive
                    .sync_disk()
                    .context("failed syncing the SHiP archive after startup replay")?;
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
                flush_state_through_durable_logs(&mut ctx).context(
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
            // PRR-082: compare the highest catalog tip, so a Spring catalog that is ahead of
            // the replayed head is trimmed even when the common tip is not.
            if archive
                .disk_stats()
                .is_some_and(|st| st.max_catalog_last_block_num > initial_head.block_num)
            {
                archive
                    .truncate_from(initial_head.block_num.saturating_add(1))
                    .with_context(|| {
                        format!(
                            "failed trimming the SHiP archive to the replayed head #{}",
                            initial_head.block_num
                        )
                    })?;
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
            published_chain_info,
            execution_stack_bytes: ctx.exec_stack_monitor.stack_bytes(),
            finalizer_worker: ctx.finalizer_worker.as_ref().map(FinalizerWorker::probe),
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

    // PRR-012 / PRR-045: HTTP API work waits in `api_queue` and runs only between writer
    // commands: when the channel is empty, or when a `DrainApiQueue` doorbell reaches the head
    // of the channel. A command that arrives during a drain is kept in `stashed` and runs next.
    let mut read_window = ReadWindowPolicy::new(
        Duration::from_micros(u64::from(producer_cfg.read_only_trx.write_window_time_us)),
        Duration::from_micros(u64::from(producer_cfg.read_only_trx.read_window_time_us)),
        Instant::now(),
    );
    let mut stashed: Option<WriterCommand> = None;
    // A drain or read window can end with query or transaction work left after consuming the
    // doorbell that asked for it (`WriterApiHost::main_pending`). Under a never-empty channel
    // nothing would ring again, so the writer re-arms itself: after the next writer command it
    // runs one more slice, keeping one API slice per writer command, as a doorbell would.
    let mut api_rearm = false;
    let mut command_since_drain = false;
    loop {
        // Spring's read window: once a write window has elapsed, waiting read-only
        // transactions run even while other writer commands wait; a waiting block ends the
        // window early, as Spring's `should_exit` does when `net_plugin` receives one.
        if api_queue.len(ApiLane::ReadOnly) > 0 && read_window.due(Instant::now()) {
            let mut host = WriterApiHost {
                ctx: &mut ctx,
                cmd_rx: &cmd_rx,
                api_queue: &api_queue,
                stashed: &mut stashed,
            };
            crate::api_queue::run_read_window(&api_queue, &mut host, &mut read_window, false);
            api_rearm |= api_queue.has_drain_work();
        }
        if api_rearm && command_since_drain {
            let mut host = WriterApiHost {
                ctx: &mut ctx,
                cmd_rx: &cmd_rx,
                api_queue: &api_queue,
                stashed: &mut stashed,
            };
            crate::api_queue::drain_slice(&api_queue, &mut host, &mut read_window, false);
            api_rearm = api_queue.has_drain_work();
            command_since_drain = false;
        }
        let cmd = if let Some(cmd) = stashed.take() {
            cmd
        } else {
            match cmd_rx.try_recv() {
                Ok(cmd) => cmd,
                Err(std_mpsc::TryRecvError::Disconnected) => break,
                Err(std_mpsc::TryRecvError::Empty) if !api_queue.is_empty() => {
                    let mut host = WriterApiHost {
                        ctx: &mut ctx,
                        cmd_rx: &cmd_rx,
                        api_queue: &api_queue,
                        stashed: &mut stashed,
                    };
                    crate::api_queue::drain_slice(&api_queue, &mut host, &mut read_window, true);
                    api_rearm = api_queue.has_drain_work();
                    command_since_drain = false;
                    continue;
                }
                Err(std_mpsc::TryRecvError::Empty) => match cmd_rx.recv() {
                    Ok(cmd) => cmd,
                    Err(_) => break,
                },
            }
        };
        // PRR-062: a failed SHiP writer stops the node before this command runs (no block is
        // applied after the failure has been observed).
        if latch_ship_writer_failure(&mut ctx, &critical_failure) {
            break;
        }
        command_since_drain |= !matches!(cmd, WriterCommand::DrainApiQueue);
        // Aggregate the finalizer worker's own votes before anything that may read the fork
        // tree's QCs (PRR-069 phase 2).
        if matches!(cmd, WriterCommand::LocalVotesReady)
            && let Some(worker) = ctx.finalizer_worker.as_ref()
        {
            worker.clear_writer_nudge();
        }
        ingest_own_finalizer_votes(&mut ctx);
        match cmd {
            WriterCommand::Shutdown => {
                break;
            }
            WriterCommand::DrainApiQueue => {
                let mut host = WriterApiHost {
                    ctx: &mut ctx,
                    cmd_rx: &cmd_rx,
                    api_queue: &api_queue,
                    stashed: &mut stashed,
                };
                crate::api_queue::drain_slice(&api_queue, &mut host, &mut read_window, false);
                api_rearm = api_queue.has_drain_work();
                command_since_drain = false;
            }
            #[cfg(test)]
            WriterCommand::ApiQueueStatsForTest { reply } => {
                let _ = reply.send(api_queue.metrics().snapshot());
            }
            WriterCommand::LocalVotesReady => {}
            #[cfg(test)]
            WriterCommand::PanicForTest(msg) => {
                panic!("{msg}");
            }
            #[cfg(test)]
            WriterCommand::HoldForTest(release) => {
                let _ = release.recv();
            }
            #[cfg(test)]
            WriterCommand::TrxTimeLimitsForTest { reply } => {
                let _ = reply.send((
                    ctx.ctrl.max_transaction_time_us(),
                    ctx.ctrl.read_only_max_transaction_time_us(),
                ));
            }
            #[cfg(test)]
            WriterCommand::BlockForTest { entered, release } => {
                let _ = entered.send(());
                let _ = release.recv();
            }
            #[cfg(test)]
            WriterCommand::UnservableChainInfoHeadsForTest { reply } => {
                let heads = ctx
                    .unservable_chain_info_heads_for_test
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone();
                let _ = reply.send(heads);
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
                // Spring `resume()`: an explicit resume also lifts a vote-timeout pause until
                // the timeout elapses again (PRR-043 F1).
                ctx.vote_pause.force_unpause();
                let _ = reply.send(());
            }
            WriterCommand::ProducerPausedSync { reply } => {
                // Spring `paused()`: `_pause_production || implicitly_paused()`, so a
                // vote-timeout pause is reported too (PRR-043 F1).
                let vote_paused = ctx.vote_pause.check_pause_status(ctx.clock_now()).is_some();
                let _ = reply.send(ctx.paused || vote_paused);
            }
            WriterCommand::ProducerGetOptionsSync { reply } => {
                let _ = reply.send(ctx.runtime_options.clone());
            }
            WriterCommand::ProducerUpdateOptionsSync { update, reply } => {
                let res = update_producer_runtime_options(&mut ctx, &update);
                let _ = reply.send(res);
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
                // Votes on the blocks committed so far are cast first; once an `Ok` reply goes
                // out no vote round can sign any more (a copied `safety.dat` holds every vote).
                // A round still running fails the pause closed (PRR-069, PRR-067).
                let res = pause_local_finalizer_voting(&mut ctx).map_err(|err| err.to_string());
                match &res {
                    Ok(()) => ctx.telemetry.record_event(
                        "info",
                        "finalizer",
                        "Local Savanna BLS finalizer voting paused via producer API".to_owned(),
                    ),
                    Err(msg) => ctx.telemetry.record_event(
                        "warn",
                        "finalizer",
                        format!("pause_finalizer not complete: {msg}"),
                    ),
                }
                let _ = reply.send(res);
            }
            WriterCommand::ProducerResumeFinalizerSync { reply } => {
                resume_local_finalizer_voting(&mut ctx);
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
                    // The reload runs on the finalizer worker after every job queued before
                    // the promotion, so no stale in-memory safety info can vote as leader.
                    if let Some(worker) = ctx.finalizer_worker.as_ref()
                        && let Err(err) = worker.reload_safety_blocking(HA_PROMOTION_RELOAD_TIMEOUT)
                    {
                        eprintln!("HA     failed reloading safety.dat before promotion: {err}");
                        ctx.paused = true;
                        ctx.finalizer_paused = true;
                        ctx.ha_gate.revoke();
                        continue;
                    }
                    ctx.ha_handoff_armed = None;
                    ctx.paused = false;
                    resume_local_finalizer_voting(&mut ctx);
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
                if let Some(worker) = ctx.finalizer_worker.as_ref() {
                    worker.reload_safety();
                }
            }
            WriterCommand::HaArmHandoff {
                target_id,
                min_quiet_seconds,
            } => {
                let now_slot = pending_block_slot_now(&ctx);
                let window = compute_producer_window(
                    ctx.ctrl.header_state(),
                    &ctx.producer_names,
                    now_slot,
                    &ctx.timing,
                );
                if is_safe_to_drain_now(ctx.paused, &window, min_quiet_seconds, &ctx.timing) {
                    complete_ha_handoff(&mut ctx, target_id, min_quiet_seconds);
                } else {
                    eprintln!(
                        "HA     coordinated handoff armed for '{target_id}'; finishing current round safely"
                    );
                    ctx.ha_handoff_armed = Some((target_id, min_quiet_seconds));
                }
            }
            WriterCommand::IngestVote { vote, reply } => {
                let fin_vote = wire_vote_to_finality(&vote);
                let res = ctx.fork_tree.ingest_vote(&fin_vote);
                if matches!(res, Ok(ForkVoteOutcome::Accepted { .. })) {
                    record_validated_vote_for_pause(&mut ctx, &fin_vote);
                }
                let _ = reply.send(res);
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
            WriterCommand::ProduceBlock {
                slot,
                enqueued_at,
                reply,
            } => {
                // Writer FIFO wait of a production request (PRR-043): a long queue in front of
                // it shrinks the block, because its deadline stays anchored to the round.
                ctx.telemetry.record_producer_writer_queue_wait(
                    u64::try_from(enqueued_at.elapsed().as_micros()).unwrap_or(u64::MAX),
                );
                let res = produce_block_in_writer(&mut ctx, slot);
                // PRR-069 reply-then-vote: the produced block is broadcast as soon as this reply
                // arrives; the local vote (safety persist, replication or cosign round trip)
                // runs only afterwards and can never hold the block back.
                let _ = reply.send(res);
                run_deferred_local_votes(&mut ctx);
            }
            WriterCommand::ExportSnapshotAsync { output_path, reply } => {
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
            WriterCommand::GetAbiSync { account, reply } => {
                let _ = reply.send(ctx.ctrl.get_abi_bytes(account));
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
        }
        // PRR-054 fail-stop: a block log append/sync failure halts the node instead of letting
        // it keep running without history.
        if let Some(msg) = ctx.fatal_error.clone() {
            critical_failure.record("antelope-chain-writer", msg);
            break;
        }
        if latch_ship_writer_failure(&mut ctx, &critical_failure) {
            break;
        }
    }
    // PRR-012: the writer runs no more API work. Answer queued callers and fail new requests
    // at once instead of letting them wait out their deadline during the shutdown flush.
    api_queue.close();

    // Graceful shutdown: durably flush BlockLog buffers FIRST, then commit every deferred
    // finalized block and sync the MDBX pages (so the durable backend LIB never passes the
    // durable block log tip, PRR-054), the async SHiP writer queue + disk store, and fork_db.dat
    // so restarts resume cleanly at the exact pre-shutdown head with zero lost reversible blocks.
    // After a fatal block log failure the backend LIB is NOT advanced, and fork_db.dat keeps
    // every block above the committed state and the durable block log tip so the next startup
    // replays (or repairs the log from) it.
    // PRR-062 / PRR-074: make the queued SHiP records durable first (drain, latch check,
    // fsync); a SHiP failure keeps the state below the SHiP tip and stops with an error.
    if ctx.fatal_error.is_none()
        && let Err(err) = make_ship_durable(&mut ctx)
        && !latch_ship_writer_failure(&mut ctx, &critical_failure)
    {
        let msg = format!("{err:#}");
        critical_failure.record("antelope-chain-writer", msg.clone());
        if ctx.fatal_error.is_none() {
            ctx.fatal_error = Some(msg);
        }
    }
    if ctx.fatal_error.is_none() {
        match ctx.provider.sync_block_log() {
            Ok(()) => {
                // Repeats the (now cheap) SHiP drain + fsync and caps the flush at the durable
                // block log and SHiP tips.
                if let Err(err) = flush_state_through_durable_logs(&mut ctx) {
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
        // Sealing follows the commit (PRR-074); a failure is reported, not discarded.
        let sealed = archive
            .flush_irreversible(committed_lib)
            .and_then(|_| archive.sync_disk());
        if let Err(err) = sealed {
            let msg = format!(
                "failed sealing and syncing SHiP history through committed LIB #{committed_lib} on shutdown: {err}"
            );
            tracing::error!("{msg}");
            critical_failure.record("antelope-chain-writer", msg.clone());
            if ctx.fatal_error.is_none() {
                ctx.fatal_error = Some(msg);
            }
        }
    }
    let prune_floor = fork_db_prune_floor(&ctx);
    let _ = ctx.fork_db.prune_irreversible(prune_floor);
    let _ = ctx.fork_db.persist();
}

/// How often the initial full-state SHiP write logs its progress (PRR-061).
const SHIP_INITIAL_STATE_PROGRESS_INTERVAL: Duration = Duration::from_secs(15);

/// Counts the bytes written through it into a shared cell, so a progress callback can read
/// the count while the writer is borrowed.
struct SharedCountingWriter<'a> {
    inner: &'a mut dyn Write,
    bytes: &'a std::cell::Cell<u64>,
}

impl Write for SharedCountingWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.bytes.set(self.bytes.get() + n as u64);
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// PRR-061, Spring `state_history_plugin::plugin_startup`: when chain state history is enabled
/// and its log is empty, store every row of every SHiP table of the committed state at
/// `base_head` as the first `chain_state_history` entry ("Storing initial state on startup"),
/// before the SHiP writer starts and before replay records `base_head + 1` onward. Blocks
/// startup for as long as the state takes to stream, with a progress log every 15 s.
///
/// Skipped, with a WARN, when the history already holds blocks other than through
/// `base_head` (a native store must be empty), or when the committed state still has
/// reversible changes. Returns whether the entry was written. A write failure fails startup.
fn write_ship_initial_state_at_startup<B: FinalizedBackend>(
    archive: &ShipArchive,
    state: &ChainState<B>,
    base_head: &HeadState,
    prev_block_id: Checksum256,
    mode: crate::config::ShipInitialStateMode,
    ship_dir: &Path,
) -> Result<bool> {
    let block_num = base_head.block_num;
    if mode == crate::config::ShipInitialStateMode::None
        || block_num == 0
        || archive.initial_state().is_some()
    {
        return Ok(false);
    }
    let status = archive.status_v1().base;
    if status.chain_state_begin_block < status.chain_state_end_block {
        return Ok(false);
    }
    let Some(stats) = archive.disk_stats() else {
        return Ok(false);
    };
    let spring = archive.disk_format() == Some(ShipStorageFormat::Spring);
    let eligible = stats.total_block_count == 0
        || (spring
            && stats.last_block_num == block_num
            && stats.max_catalog_last_block_num == block_num);
    if !eligible {
        tracing::warn!(
            block_num,
            ship_last_block = stats.last_block_num,
            "SHiP chain_state_history is empty but the SHiP history at {} already holds blocks; no initial full-state entry is written (pass --delete-state-history to rebuild the history with one)",
            ship_dir.display()
        );
        return Ok(false);
    }
    // The Spring path writes entry `block_num` next to trace/finality entries that already end
    // there; they must hold the committed block, not a block of another fork.
    if stats.total_block_count > 0 {
        let stored = archive.get_block_id(block_num);
        if stored != Some(base_head.block_id) {
            bail!(
                "the SHiP history at {} holds block #{block_num} with id {} but committed chain state has {}; refusing to write the initial full-state entry next to another fork's block (pass --delete-state-history to rebuild the history)",
                ship_dir.display(),
                stored.map_or_else(|| "<none>".to_owned(), |id| id.to_string()),
                base_head.block_id,
            );
        }
    }
    if !state.is_overlay_empty() {
        tracing::warn!(
            block_num,
            "the chain state at startup still holds reversible changes; no initial full-state SHiP entry is written"
        );
        return Ok(false);
    }
    tracing::info!(
        block_num,
        approx_state_bytes = state.backend().disk_bytes(),
        dir = %ship_dir.display(),
        "Storing initial state on startup, this can take a considerable amount of time"
    );
    let started = Instant::now();
    let mut last_log = started;
    let mut summary = None;
    let written =
        archive.write_initial_state(block_num, base_head.block_id, prev_block_id, &mut |out| {
            let bytes = std::cell::Cell::new(0u64);
            let mut sink = SharedCountingWriter {
                inner: out,
                bytes: &bytes,
            };
            let mut progress = |table: &'static str, rows: u64| {
                if last_log.elapsed() >= SHIP_INITIAL_STATE_PROGRESS_INTERVAL {
                    last_log = Instant::now();
                    tracing::info!(
                        block_num,
                        table,
                        rows,
                        uncompressed_bytes = bytes.get(),
                        elapsed_secs = started.elapsed().as_secs(),
                        "storing SHiP initial state"
                    );
                }
            };
            let result = antelope_chain::write_ship_full_state_deltas(
                state,
                block_num,
                &mut sink,
                &mut progress,
            )
            .map_err(|err| std::io::Error::other(err.to_string()))?;
            summary = Some(result);
            Ok(())
        });
    let written = written.with_context(|| {
        format!(
            "failed storing the initial full-state SHiP chain_state entry at #{block_num} in {} (free disk space, or set [ship] initial_state = \"none\" to start without it)",
            ship_dir.display()
        )
    })?;
    let rows: u64 = summary
        .as_ref()
        .map_or(0, |s| s.tables.iter().map(|(_, n)| *n).sum());
    tracing::info!(
        block_num,
        tables = summary.as_ref().map_or(0, |s| s.tables.len()),
        rows,
        uncompressed_bytes = written.uncompressed_len,
        stored_bytes = written.stored_len,
        elapsed_secs = started.elapsed().as_secs(),
        "Done storing initial state on startup"
    );
    Ok(true)
}

/// `--delete-state-history` (PRR-074, Spring `state_history_plugin`): removes every stored SHiP
/// block. The read-only Spring side of a `Hybrid` store cannot be deleted; only its writable
/// tail above the cutoff is removed.
fn delete_ship_state_history(disk_store: &mut ShipDiskStore, ship_dir: &Path) -> Result<()> {
    // PRR-061: the initial full-state entry goes with the history.
    disk_store.delete_initial_state().with_context(|| {
        format!(
            "failed deleting the SHiP initial-state entry at {} on --delete-state-history",
            ship_dir.display()
        )
    })?;
    let removed = match disk_store.truncate_from(1) {
        Err(crate::ship_store::ShipStoreError::RewindBelowCutoff { cutoff, .. }) => {
            tracing::warn!(
                cutoff,
                "--delete-state-history keeps the read-only Spring SHiP history at or below the Hybrid cutoff"
            );
            disk_store.truncate_from(cutoff.saturating_add(1))
        }
        other => other,
    }
    .with_context(|| {
        format!(
            "failed deleting the SHiP history at {} on --delete-state-history",
            ship_dir.display()
        )
    })?;
    disk_store.sync_all().with_context(|| {
        format!(
            "failed syncing the SHiP history at {} after --delete-state-history",
            ship_dir.display()
        )
    })?;
    tracing::warn!(
        dir = %ship_dir.display(),
        removed_blocks = removed,
        "deleted the SHiP history (--delete-state-history)"
    );
    Ok(())
}

/// `--reset-from-snapshot` keeps the SHiP history up to the snapshot head `S` (PRR-074,
/// Spring: only `--delete-state-history` removes history). When the store holds `#S`, its id
/// must be the snapshot head's id, otherwise the history belongs to another fork or chain and
/// startup fails without changing it. Blocks above `S` are removed (the replay regenerates
/// them). A store that ends below `S` is left to the gap check.
fn keep_ship_history_through_snapshot_head(
    archive: &ShipArchive,
    ship_dir: &Path,
    snapshot_block_num: u32,
    snapshot_block_id: Checksum256,
) -> Result<()> {
    let Some(stats) = archive.disk_stats() else {
        return Ok(());
    };
    if stats.total_block_count == 0 || stats.last_block_num < snapshot_block_num {
        return Ok(());
    }
    if let Some(stored) = archive.get_block_id(snapshot_block_num)
        && stored != snapshot_block_id
    {
        bail!(
            "SHiP history at {} holds block #{snapshot_block_num} with id {stored}, but the snapshot head #{snapshot_block_num} is {snapshot_block_id}: the SHiP history belongs to a different fork or chain; pass --delete-state-history to delete it or point --ship-dir at a fresh directory",
            ship_dir.display(),
        );
    }
    if stats.max_catalog_last_block_num <= snapshot_block_num {
        return Ok(());
    }
    match archive.truncate_from(snapshot_block_num.saturating_add(1)) {
        Ok(removed) => {
            tracing::info!(
                snapshot_block_num,
                removed_blocks = removed,
                "--reset-from-snapshot kept the SHiP history through the snapshot head and removed the blocks above it"
            );
            Ok(())
        }
        Err(crate::ship_store::ShipStoreError::RewindBelowCutoff { cutoff, .. })
            if stats.max_catalog_last_block_num <= cutoff =>
        {
            tracing::warn!(
                snapshot_block_num,
                cutoff,
                "--reset-from-snapshot keeps read-only Spring SHiP history above the snapshot head (at or below the Hybrid cutoff)"
            );
            Ok(())
        }
        Err(err) => Err(anyhow::Error::new(err).context(format!(
            "failed trimming the SHiP history at {} to the snapshot head #{snapshot_block_num} on --reset-from-snapshot",
            ship_dir.display()
        ))),
    }
}

/// Rewinds the SHiP archive to `from_block_num` for a fork switch. A failure is fatal for the
/// writer (PRR-062): Spring's state history log never keeps an abandoned branch ("missed a fork
/// change").
fn truncate_ship_for_fork_switch<B: FinalizedBackend>(
    ctx: &mut WriterContext<B>,
    from_block_num: Option<u32>,
) -> Result<()> {
    let (Some(archive), Some(from_bn)) = (ctx.ship_archive.clone(), from_block_num) else {
        return Ok(());
    };
    archive.truncate_from(from_bn).map(|_| ()).map_err(|err| {
        mark_writer_fatal(
            ctx,
            anyhow::Error::new(err).context(format!(
                "failed truncating SHiP archive from block #{from_bn} during fork switch"
            )),
        )
    })
}

/// Stops the chain writer once the SHiP writer has latched a failure (PRR-062): sets the fatal
/// error (so every later block command fails with [`WriterUnavailableError`]) and records the
/// critical failure. The SHiP writer has already recorded its own failure first, so the slot
/// names `antelope-ship-writer`. Returns `true` when the command loop must stop.
fn latch_ship_writer_failure<B: FinalizedBackend>(
    ctx: &mut WriterContext<B>,
    critical_failure: &CriticalFailureSlot,
) -> bool {
    let Some(failure) = ctx.ship_writer.as_ref().and_then(ShipWriterHandle::failure) else {
        return false;
    };
    let msg = format!("SHiP writer failed: {failure}");
    if ctx.fatal_error.is_none() {
        tracing::error!("chain writer stopping: {msg}");
        ctx.fatal_error = Some(msg.clone());
    }
    critical_failure.record("antelope-ship-writer", msg);
    true
}

/// Fsyncs the block log, then durably flushes the finalized state it covers (snapshot export),
/// keeping the durable backend LIB at or below the durable block log tip (PRR-054). A block log
/// sync failure is fatal; a state flush failure fails only the export.
fn flush_block_log_then_state<B: FinalizedBackend>(ctx: &mut WriterContext<B>) -> Result<()> {
    ensure_writer_not_halted(ctx)?;
    ensure_ship_writer_healthy(ctx)?;
    ctx.provider
        .sync_block_log()
        .map_err(|err| mark_writer_fatal(ctx, err))?;
    // PRR-074: makes SHiP durable first and never commits past its durable tip.
    flush_state_through_durable_logs(ctx)
        .context("failed flushing deferred irreversible blocks prior to snapshot export")?;
    Ok(())
}

fn handle_push_trx_in_writer<B: FinalizedBackend>(
    ctx: &mut WriterContext<B>,
    packed_trx: PackedTransaction,
    pre_recovered: Option<PreRecoveredTx>,
    read_only: bool,
) -> Result<(TransactionTrace, bool), ChainError> {
    handle_push_trx_in_writer_with_options(
        ctx,
        packed_trx,
        pre_recovered,
        &SpeculativeTrxOptions {
            read_only,
            ..SpeculativeTrxOptions::default()
        },
    )
}

/// Executes a speculative transaction with core's [`SpeculativeTrxOptions`] (PRR-012):
/// `hard_deadline` and `cancel` bound it, cold WASM compiles included, and a `dry_run`
/// (`compute_transaction`) is neither deduplicated against nor added to the mempool.
fn handle_push_trx_in_writer_with_options<B: FinalizedBackend>(
    ctx: &mut WriterContext<B>,
    packed_trx: PackedTransaction,
    pre_recovered: Option<PreRecoveredTx>,
    opts: &SpeculativeTrxOptions,
) -> Result<(TransactionTrace, bool), ChainError> {
    let read_only = opts.read_only;
    let queues = !read_only && !opts.dry_run;
    // Cheap pre-execution deduplication against mempool & recently included txs so P2P/HTTP
    // duplicate floods never burn single-writer ECDSA + WASM CPU.
    if queues {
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
    let trace = ctx.ctrl.push_transaction_speculative_with_options(
        &packed_trx,
        pre_recovered.as_ref(),
        opts,
    )?;
    let newly_queued = if !queues {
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

/// The chain writer as seen by an API queue drain (PRR-012, PRR-045).
struct WriterApiHost<'a, B: FinalizedBackend> {
    ctx: &'a mut WriterContext<B>,
    cmd_rx: &'a std_mpsc::Receiver<WriterCommand>,
    api_queue: &'a WriterApiQueue,
    /// A writer command received during the drain; the writer loop runs it next.
    stashed: &'a mut Option<WriterCommand>,
}

impl<B: FinalizedBackend> ApiDrainHost<WriterApiJob> for WriterApiHost<'_, B> {
    fn run(&mut self, envelope: ApiEnvelope<WriterApiJob>, window_end: Option<Instant>) {
        run_api_job(self.ctx, envelope, window_end);
    }

    fn main_pending(&mut self) -> bool {
        if self.stashed.is_some() {
            return true;
        }
        loop {
            match self.cmd_rx.try_recv() {
                // A doorbell asks for the drain that is already running: consume it (the next
                // enqueue rings again) instead of ending the drain for it.
                Ok(WriterCommand::DrainApiQueue) => self.api_queue.begin_drain(),
                Ok(cmd) => {
                    *self.stashed = Some(cmd);
                    return true;
                }
                Err(_) => return false,
            }
        }
    }

    fn block_pending(&mut self) -> bool {
        self.main_pending()
            && matches!(
                self.stashed.as_ref(),
                Some(WriterCommand::ApplyRawBlock { .. })
            )
    }

    fn read_only_trx_budget(&self) -> Duration {
        Duration::from_micros(self.ctx.ctrl.read_only_max_transaction_time_us())
    }

    fn now(&self) -> Instant {
        Instant::now()
    }
}

/// Spring walks at least one row before checking the response deadline
/// (`chain_plugin.hpp:658-666`); core checks before the first row. When the budget stopped a
/// walk before it returned anything, one row is read without the time limit so paging
/// clients always progress.
fn table_rows_with_progress<B: FinalizedBackend>(
    state: &ChainState<B>,
    req: &TableRowsRequest,
    budget: &QueryBudget,
) -> Result<TableRowsRawResult, ChainError> {
    let res = antelope_chain::get_table_rows_raw_budgeted(state, req, budget)?;
    if !res.rows.is_empty()
        || !res.more
        || budget
            .cancel
            .as_ref()
            .is_some_and(|c| c.load(Ordering::Relaxed))
    {
        return Ok(res);
    }
    let one = TableRowsRequest {
        limit: 1,
        ..req.clone()
    };
    antelope_chain::get_table_rows_raw(state, &one)
}

/// [`table_rows_with_progress`] for `get_producers`.
fn producers_with_progress<B: FinalizedBackend>(
    state: &ChainState<B>,
    req: &ProducersQueryRequest,
    budget: &QueryBudget,
) -> Result<ProducersQueryResult, ChainError> {
    let res = antelope_chain::get_producers_raw_budgeted(state, req, budget)?;
    if !res.rows.is_empty()
        || res.more.is_none()
        || budget
            .cancel
            .as_ref()
            .is_some_and(|c| c.load(Ordering::Relaxed))
    {
        return Ok(res);
    }
    antelope_chain::get_producers_raw(
        state,
        &ProducersQueryRequest {
            limit: 1,
            ..req.clone()
        },
    )
}

/// Runs one HTTP API job on the writer (PRR-012, PRR-045). Queries get a [`QueryBudget`]:
/// the request deadline (narrowed by Spring's row-walk limit for table and producer rows, and
/// by `max_response_time_ms` for whole-scope scans), the request's cancel flag and, for
/// whole-scope scans, `max_scanned_rows`. Transactions run
/// with the request deadline (and the read window end for read-only ones) as a hard cap.
fn run_api_job<B: FinalizedBackend>(
    ctx: &mut WriterContext<B>,
    envelope: ApiEnvelope<WriterApiJob>,
    window_end: Option<Instant>,
) {
    let ApiEnvelope {
        job,
        deadline,
        cancel,
        ..
    } = envelope;
    let started = Instant::now();
    let budget = |time_limit: Option<Duration>, max_scanned_rows: Option<usize>| QueryBudget {
        deadline: Some(time_limit.map_or(deadline, |limit| (started + limit).min(deadline))),
        max_scanned_rows,
        cancel: Some(Arc::clone(&cancel)),
    };
    match job {
        WriterApiJob::GetAccount { account, reply } => {
            let _ = reply.send(Ok(ctx.ctrl.get_account_info(account)));
        }
        WriterApiJob::GetAccountDetails { query, reply } => {
            let _ = reply.send(Ok(read_account_details(&ctx.ctrl, &query)));
        }
        WriterApiJob::GetAbi { account, reply } => {
            let _ = reply.send(Ok(ctx.ctrl.get_abi_bytes(account)));
        }
        WriterApiJob::GetCodeHash { account, reply } => {
            let _ = reply.send(Ok(ctx.ctrl.get_code_hash(account)));
        }
        WriterApiJob::GetRawCodeAndAbi { account, reply } => {
            let _ = reply.send(Ok(ctx.ctrl.get_raw_code_and_abi(account)));
        }
        WriterApiJob::GetTableRows {
            req,
            time_limit,
            reply,
        } => {
            let budget = budget(time_limit, None);
            let _ = reply.send(Ok(table_rows_with_progress(
                ctx.ctrl.state(),
                &req,
                &budget,
            )));
        }
        WriterApiJob::GetCurrencyBalance {
            code,
            account,
            symbol_filter,
            time_limit,
            max_scanned_rows,
            reply,
        } => {
            let _ = reply.send(Ok(ctx.ctrl.get_currency_balance_budgeted(
                code,
                account,
                symbol_filter.as_deref(),
                &budget(time_limit, Some(max_scanned_rows)),
            )));
        }
        WriterApiJob::GetCurrencyStats {
            code,
            symbol,
            time_limit,
            max_scanned_rows,
            reply,
        } => {
            let _ = reply.send(Ok(ctx.ctrl.get_currency_stats_budgeted(
                code,
                &symbol,
                &budget(time_limit, Some(max_scanned_rows)),
            )));
        }
        WriterApiJob::GetProducers {
            req,
            time_limit,
            reply,
        } => {
            let budget = budget(time_limit, None);
            let _ = reply.send(Ok(producers_with_progress(ctx.ctrl.state(), &req, &budget)));
        }
        WriterApiJob::GetRequiredKeys {
            trx,
            available_keys,
            reply,
        } => {
            let _ = reply.send(Ok(ctx.ctrl.get_required_keys(&trx, &available_keys)));
        }
        WriterApiJob::PushTransaction {
            packed_trx,
            pre_recovered,
            mode,
            reply,
        } => {
            let opts = SpeculativeTrxOptions {
                read_only: mode == ApiTrxMode::ReadOnly,
                dry_run: mode == ApiTrxMode::DryRun,
                hard_deadline: Some(window_end.map_or(deadline, |end| end.min(deadline))),
                cancel: Some(cancel),
            };
            let _ = reply.send(Ok(handle_push_trx_in_writer_with_options(
                ctx,
                packed_trx,
                pre_recovered,
                &opts,
            )));
        }
    }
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

/// Makes every queued SHiP record durable before a finalized-state commit (PRR-074): halts the
/// writer if the SHiP writer has latched a failure, drains its queue, checks the latch again,
/// fsyncs the SHiP disk store, and returns how far it is durable. Seals nothing: sealing runs
/// after the commit, so sealed chunks never pass the committed state. A sync failure is fatal.
/// The wait is recorded in `antelope_ship_durable_wait_seconds`.
fn make_ship_durable<B: FinalizedBackend>(ctx: &mut WriterContext<B>) -> Result<ShipDurableCap> {
    ensure_ship_writer_healthy(ctx)?;
    let Some(archive) = ctx.ship_archive.clone() else {
        return Ok(ShipDurableCap::NoDiskStore);
    };
    let t0 = Instant::now();
    archive.flush();
    ensure_ship_writer_healthy(ctx)?;
    let cap = archive.sync_disk_durable_cap().map_err(|err| {
        mark_writer_fatal(
            ctx,
            anyhow::Error::new(err).context("failed syncing the SHiP disk store before a commit"),
        )
    })?;
    archive.record_durable_wait(t0.elapsed());
    Ok(cap)
}

/// Highest block the finalized state may be committed through: the durable block log tip
/// (PRR-054) and the durable SHiP tip (PRR-074).
fn durable_commit_limit<B: FinalizedBackend>(
    ctx: &WriterContext<B>,
    ship_cap: ShipDurableCap,
) -> u32 {
    let block_log_tip = ctx.provider.block_log_durable_tip();
    ship_cap
        .commit_limit(ctx.ctrl.committed_lib_block_num())
        .map_or(block_log_tip, |ship_tip| block_log_tip.min(ship_tip))
}

/// Publishes how far the SHiP durable tip held a commit for `lib_num` back (PRR-074).
fn observe_ship_commit_cap<B: FinalizedBackend>(
    ctx: &WriterContext<B>,
    lib_num: u32,
    ship_cap: ShipDurableCap,
) {
    let Some(archive) = ctx.ship_archive.as_ref() else {
        return;
    };
    let lag = ship_cap
        .commit_limit(ctx.ctrl.committed_lib_block_num())
        .map_or(0, |ship_tip| lib_num.saturating_sub(ship_tip));
    if lag > 0 {
        tracing::warn!(
            lib_num,
            ?ship_cap,
            lag_blocks = lag,
            "finalized state commit held below LIB by the durable SHiP tip"
        );
    }
    archive.set_commit_cap_lag(lag);
}

/// Commits the deferred finalized state up to `lib_num`, clamped to the durable block log tip
/// (PRR-054) and to the durable SHiP tip `ship_cap` (PRR-074): the caller must have fsynced
/// the block log and made SHiP durable ([`make_ship_durable`]) first. `allow_periodic_sync`
/// keeps the existing periodic (async) backend `fsync` cadence; `false` defers that barrier
/// as well. Returns the new committed LIB, also published to the provider and the monitor.
fn commit_finalized_state_through_durable_logs<B: FinalizedBackend>(
    ctx: &mut WriterContext<B>,
    lib_num: u32,
    ship_cap: ShipDurableCap,
    allow_periodic_sync: bool,
) -> Result<u32> {
    observe_ship_commit_cap(ctx, lib_num, ship_cap);
    let target = lib_num.min(durable_commit_limit(ctx, ship_cap));
    let committed = ctx
        .ctrl
        .commit_irreversible_up_to(target, allow_periodic_sync)
        .with_context(|| {
            format!(
                "failed committing finalized state through block #{target} after the block log and SHiP"
            )
        })?;
    publish_committed_lib(ctx, committed);
    Ok(committed)
}

/// Durable finalized-state flush for graceful shutdown, snapshot exports, and the Hybrid cutoff
/// guard (PRR-054, PRR-074). The caller must have fsynced the block log first; this makes the
/// SHiP records durable ([`make_ship_durable`], a failure is fatal), then commits every deferred
/// finalized block up to the consensus LIB (never past the durable block log or SHiP tip) and
/// syncs the state backend. Returns the new committed LIB.
fn flush_state_through_durable_logs<B: FinalizedBackend>(
    ctx: &mut WriterContext<B>,
) -> Result<u32> {
    let ship_cap = make_ship_durable(ctx)?;
    let lib = ctx.ctrl.head().last_irreversible_block_num;
    observe_ship_commit_cap(ctx, lib, ship_cap);
    let cap = durable_commit_limit(ctx, ship_cap);
    if lib <= cap {
        ctx.ctrl.flush_irreversible()?;
    } else {
        tracing::warn!(
            lib,
            durable_cap = cap,
            block_log_durable_tip = ctx.provider.block_log_durable_tip(),
            ?ship_cap,
            "finalized state flush stops at the durable block log / SHiP tip, below LIB"
        );
        ctx.ctrl.commit_irreversible_up_to(cap, true)?;
        ctx.ctrl.sync_state_backend()?;
    }
    let committed = ctx.ctrl.committed_lib_block_num();
    publish_committed_lib(ctx, committed);
    Ok(committed)
}

/// Republishes the `/v1/chain/get_info` snapshot for the controller's current head (PRR-045).
/// Called wherever the head header state is published. On a state read error the previous
/// snapshot stays in place and a warning is logged.
fn publish_chain_info<B: FinalizedBackend>(ctx: &WriterContext<B>) {
    let earliest = ctx.provider.earliest_available_block_num();
    match ctx.ctrl.chain_info_snapshot(earliest) {
        Ok(info) => {
            #[cfg(test)]
            if ctx
                .provider
                .get_raw_block_by_id(&info.head_block_id)
                .is_none()
            {
                ctx.unservable_chain_info_heads_for_test
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push((info.head_block_num, info.head_block_id));
            }
            *ctx.published_chain_info
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Arc::new(info));
        }
        Err(e) => tracing::warn!(
            head_block_num = ctx.ctrl.head().block_num,
            error = %e,
            "failed refreshing the get_info snapshot; serving the previous one"
        ),
    }
}

/// Seals the SHiP chunks up to the committed LIB after a commit (PRR-074: never before it, so
/// sealed chunks never pass the committed state) and fsyncs what sealing wrote. A failure is
/// fatal for the writer.
fn seal_ship_through_committed_lib<B: FinalizedBackend>(ctx: &mut WriterContext<B>) -> Result<()> {
    let Some(archive) = ctx.ship_archive.clone() else {
        return Ok(());
    };
    let committed_lib = ctx.ctrl.committed_lib_block_num();
    let sealed = archive
        .flush_irreversible(committed_lib)
        .and_then(|sealed| {
            if sealed > 0 {
                archive.sync_disk()?;
            }
            Ok(sealed)
        });
    match sealed {
        Ok(_) => Ok(()),
        Err(err) => Err(mark_writer_fatal(
            ctx,
            anyhow::Error::new(err).context(format!(
                "failed sealing SHiP history through committed LIB #{committed_lib}"
            )),
        )),
    }
}

/// Publishes the committed state LIB to readers (handle, monitor).
fn publish_committed_lib<B: FinalizedBackend>(ctx: &WriterContext<B>, committed: u32) {
    ctx.provider.publish_committed_lib(committed);
    ctx.telemetry.record_committed_lib(committed);
}

/// Records a fail-stop block log error (PRR-054), a SHiP writer failure (PRR-062), or a failed
/// finalized-state commit that runs right after a block log sync. The writer refuses all
/// further block work and its command loop stops the node with this error (no silent
/// continuation without history).
///
/// The returned error carries [`WriterUnavailableError`] (with the original error chain), so a
/// P2P session never blames the peer whose block was being applied for a local disk failure.
fn mark_writer_fatal<B: FinalizedBackend>(
    ctx: &mut WriterContext<B>,
    err: anyhow::Error,
) -> anyhow::Error {
    let msg = format!("{err:#}");
    tracing::error!(
        "chain writer stopping after a fatal block log, SHiP or state commit failure: {msg}"
    );
    if ctx.fatal_error.is_none() {
        ctx.fatal_error = Some(msg);
    }
    local_writer_fatal(err)
}

/// Wraps a fatal local error in [`WriterUnavailableError`], keeping its chain (PRR-062).
fn local_writer_fatal(err: anyhow::Error) -> anyhow::Error {
    let msg = format!("chain writer halted: {err:#}");
    err.context(WriterUnavailableError(msg))
}

/// Halts the writer (through [`mark_writer_fatal`]) once the SHiP writer has latched a
/// failure (PRR-062).
fn ensure_ship_writer_healthy<B: FinalizedBackend>(ctx: &mut WriterContext<B>) -> Result<()> {
    if let Some(failure) = ctx.ship_writer.as_ref().and_then(ShipWriterHandle::failure) {
        return Err(mark_writer_fatal(
            ctx,
            anyhow!("SHiP writer failed: {failure}"),
        ));
    }
    Ok(())
}

/// Waits for the queued SHiP records, then halts the writer if any of them failed. Runs before
/// a finalized-state commit so the committed state never passes a failed SHiP record (PRR-062).
fn drain_ship_writer_then_check<B: FinalizedBackend>(ctx: &mut WriterContext<B>) -> Result<()> {
    if let Some(archive) = ctx.ship_archive.as_ref() {
        archive.flush();
    }
    ensure_ship_writer_healthy(ctx)
}

/// Fails fast once a fatal block log error has halted the writer.
fn ensure_writer_not_halted<B: FinalizedBackend>(ctx: &WriterContext<B>) -> Result<()> {
    if let Some(msg) = ctx.fatal_error.as_deref() {
        return Err(WriterUnavailableError(format!(
            "chain writer halted after a fatal block log, SHiP or state commit failure: {msg}"
        ))
        .into());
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

/// Spring `controller.cpp` `start_block`: a rejected implicit `eosio::onblock` is logged
/// ("onblock ... is REJECTING") and the block is still produced or accepted. Core has already
/// rolled the deterministic failure back (PRR-087); a non-deterministic one never reaches here
/// because core refuses to produce or apply the block.
fn report_onblock_failure<B: FinalizedBackend>(
    ctx: &WriterContext<B>,
    block_num: u32,
    error: &str,
    produced_locally: bool,
) {
    if produced_locally {
        ctx.telemetry.record_producer_onblock_failure();
        tracing::error!(
            block_num,
            error,
            "PROD   onblock is REJECTING for produced block #{block_num}; onblock rolled back and the block was produced without its effects (Spring parity)"
        );
        ctx.telemetry.record_event(
            "error",
            "producer",
            format!("onblock is REJECTING for produced block #{block_num}: {error}"),
        );
    } else {
        // Spring logs this with `wlog` for every block it applies.
        tracing::warn!(
            block_num,
            error,
            "CHAIN  onblock is REJECTING in block #{block_num}; onblock rolled back and the block was accepted (Spring parity)"
        );
    }
}

/// Records every side effect of a block already committed to `ctx.ctrl` (fork tree, block log,
/// finalized state, fork database, providers, SHiP, telemetry) and runs the local finalizer
/// vote. Any failure is ours, never the sender's: it surfaces as
/// [`PostCommitSideEffectError`] (or [`WriterUnavailableError`] once the writer halted), and a
/// vote failure never surfaces at all (PRR-069).
#[allow(clippy::too_many_arguments)]
fn record_canonical_block_side_effects<B: FinalizedBackend>(
    ctx: &mut WriterContext<B>,
    detailed: SideEffectDetailed,
    header_state: SavannaBlockHeaderState,
    valid_state: SavannaValidState,
    prev_id: Checksum256,
    raw_signed_block: Vec<u8>,
    received_qc: Option<&antelope_primitives::Qc>,
    received_qc_proof: Option<&VerifiedQcProof>,
    produced_locally: bool,
) -> Result<(BlockApplyOutcome, Vec<WireVoteMessage>)> {
    let block_num = detailed.outcome.block_num;
    let block_id = detailed.outcome.block_id;
    record_canonical_block_side_effects_inner(
        ctx,
        detailed,
        header_state,
        valid_state,
        prev_id,
        raw_signed_block,
        received_qc,
        received_qc_proof,
        produced_locally,
    )
    .map_err(|err| {
        if is_local_writer_failure(&err) {
            err
        } else {
            anyhow::Error::new(PostCommitSideEffectError(format!(
                "block #{block_num} {block_id} is committed but recording its side effects failed: {err:#}"
            )))
        }
    })
}

#[allow(clippy::too_many_arguments)]
fn record_canonical_block_side_effects_inner<B: FinalizedBackend>(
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
    if let Some(onblock_error) = detailed.onblock_error.take() {
        report_onblock_failure(ctx, block_num, &onblock_error, produced_locally);
    }
    let lib_num = header_state.last_final_block_num();
    let lib_id = header_state
        .core()
        .get_block_reference(lib_num)
        .map_or(block_id, |r| r.block_id);
    let header_timestamp = header_state.timestamp();
    let header_producer = header_state.header().producer;
    let finalizer_policy_gen = header_state.active_finalizer_policy().generation;

    // Spring `on_accepted_block_header` for a proper Savanna block (PRR-043 F1): follow the
    // head's finalizer policies and record the block for the vote-timeout production pause.
    // Startup replay is skipped: Spring connects the tracker in `producer_plugin` startup,
    // after `chain_plugin` replayed the block log and fork database, so replayed blocks
    // (old timestamps, no votes) never open a pause window.
    if !ctx.replaying_startup_fork_db && header_state.header().is_proper_svnn_block() {
        ctx.vote_pause.update_active_finalizers(
            header_state.active_finalizer_policy(),
            header_state.pending_finalizer_policy().map(|(_, p)| p),
        );
        record_received_block_for_vote_pause(ctx, header_timestamp);
    }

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
        // PRR-068 Stage B: blocks replayed from `fork_db.dat` were validated before the
        // restart (Spring treats them as validated), so the `[ha_mesh]` cosigner may cosign
        // them; they are not voted on locally.
        if let Some(index) = ctx.ha_block_index.as_ref() {
            index.insert(Arc::new(header_state.clone()));
        }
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
    record_drained_votes_for_pause(ctx, &drained_votes);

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
    debug_assert!(
        ctx.ctrl.defer_lib_commit(),
        "PRR-054: the chain writer must run with deferred finalized-state commits"
    );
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
        // PRR-054 / PRR-074: the block log (fsync), then SHiP (drain + latch check + fsync),
        // then the finalized state both cover; the finalized read view follows that commit.
        // Every queued SHiP record (blocks below this one) is persisted before the commit, and
        // the commit never passes the durable SHiP tip. This block's own job is queued in
        // step 5, so the cap stops a block that is final on itself (the Savanna
        // genesis/transition block) until the next checkpoint.
        ctx.provider
            .sync_block_log()
            .map_err(|err| mark_writer_fatal(ctx, err))?;
        let ship_cap = make_ship_durable(ctx)?;
        if lib_commit_due {
            let commit_t0 = Instant::now();
            commit_finalized_state_through_durable_logs(ctx, lib_num, ship_cap, !produced_locally)
                .map_err(|err| mark_writer_fatal(ctx, err))?;
            let commit_us = u64::try_from(commit_t0.elapsed().as_micros()).unwrap_or(u64::MAX);
            detailed.profile.lib_flush_us = detailed.profile.lib_flush_us.saturating_add(commit_us);
        }
        let prune_floor = fork_db_prune_floor(ctx);
        let _ = ctx.fork_db.prune_irreversible(prune_floor);
        // Sealing follows the commit (PRR-074), so sealed SHiP chunks never pass committed
        // state and a crash before the commit never re-appends into a sealed chunk.
        seal_ship_through_committed_lib(ctx)?;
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
    // The SHiP writer needs the signed block whenever it packs traces (PRR-059: the partial
    // transactions come from the block's receipts), not only when it stores `raw_block`.
    let ship_raw_block = (ctx.ship_writer.is_some()
        && (ctx.ship_store_raw_block || ctx.ship_trace_history))
        .then(|| Arc::clone(&raw_shared));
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
    // PRR-045: publish the `get_info` snapshot only now that the block is in the provider, so a
    // reported head is always servable by `get_block` (Spring: the head is always in fork_db).
    // A multi-block fork switch publishes once, at the entry that is the controller head.
    if !ctx.replaying_startup_fork_db && ctx.ctrl.head().block_id == block_id {
        publish_chain_info(ctx);
    }

    // 5. Offload exact Spring SHiP v1 trace/delta/finality serialization, compression, and
    //    `ShipDiskStore` persistence onto the bounded ordered `antelope-ship-writer` thread.
    //    PRR-062: a SHiP writer that failed or stopped cannot record this block, so the chain
    //    writer stops (Spring quits on a state-history write failure).
    let ship_enqueue = if let (Some(ship_writer), Some(payload)) =
        (ctx.ship_writer.as_ref(), detailed.ship_payload)
    {
        ship_writer.enqueue(ShipWriterJob {
            seq: 0,
            block_num,
            block_id,
            prev_block_id: prev_id,
            raw_block: ship_raw_block,
            // The block was applied with this conversion, so it cannot fail here; a wrong value
            // would only make the writer's onblock ID check fail closed.
            block_time_us: ctx
                .timing
                .slot_to_timestamp_us(header_timestamp)
                .unwrap_or_default(),
            no_dup_deferred_id_active: ctx
                .ctrl
                .features()
                .is_activated(ProtocolFeature::NoDuplicateDeferredId),
            onblock_trace: payload.onblock_trace,
            onblock_trace_extras: payload.onblock_trace_extras,
            transaction_traces: payload.transaction_traces,
            ship_trace_extras: payload.ship_trace_extras,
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
        })
    } else {
        Ok(())
    };
    ship_enqueue.map_err(|err| mark_writer_fatal(ctx, err.into()))?;

    // 5b. Spring `_production_enabled` latch (PRR-042): the only place production gets enabled
    //     (besides `enable_stale_production`). A live block from the network, i.e. not produced
    //     here and not replayed from the fork database, enables it. Peer-advertised heads play
    //     no part, and the latch is never cleared.
    if !ctx.synced_to_live
        && let Ok(block_timestamp_us) = ctx.timing.slot_to_timestamp_us(header_timestamp)
        && network_block_enables_production(
            ctx.replaying_startup_fork_db,
            produced_locally,
            block_timestamp_us,
            block_interval_us(&ctx.timing),
            ctx.clock_now(),
        )
    {
        ctx.synced_to_live = true;
        ctx.telemetry.set_production_enabled(true);
        if !ctx.producer_names.is_empty() {
            let age_ms = ctx.clock_now().saturating_sub(block_timestamp_us) / 1_000;
            let msg = format!(
                "production enabled: applied live block #{block_num} from the network ({age_ms} ms after its timestamp)"
            );
            tracing::info!("PROD   {msg}");
            ctx.telemetry.record_event("info", "producer", msg);
        }
    }

    // 6. Capture the local finalizer vote inputs before step 7 prunes the fork tree. The vote
    //    is queued after the prune (step 7b), runs on the finalizer worker and can never fail
    //    the block (PRR-069).
    let emitted_votes: Vec<WireVoteMessage> =
        drained_votes.iter().map(finality_vote_to_wire).collect();
    let vote_job = ctx.finalizer_worker.is_some().then(|| LocalVoteJob {
        block_num,
        header_timestamp,
        latest_hs,
        received_qc: received_qc.cloned(),
        qc_target_hs: received_qc.and_then(|qc| {
            ctx.fork_tree
                .find_ancestor_by_num(&block_id, qc.block_num)
                .cloned()
        }),
        produced_locally,
    });

    // 7. Prune reversible fork tree below new LIB, then report its size and the reversible
    //    depth (alerting when finality looks stalled).
    let _ = ctx.fork_tree.prune_irreversible(lib_num);
    publish_fork_tree_telemetry(ctx);
    update_reversible_depth_alert(ctx, block_num, lib_num);
    bound_account_query_hook_buffer(ctx, block_num, lib_num);

    // 7b. Local Savanna finalizer voting (`SB-04` persist-before-vote) runs on the finalizer
    //     worker, like Spring's `async_voting`: the writer only queues the job. Its votes are
    //     gossiped by the worker and aggregated by the writer on its next command. A produced
    //     block's job is queued once the block's reply went out (`run_deferred_local_votes`).
    if let Some(job) = vote_job {
        if produced_locally {
            ctx.deferred_local_vote = Some(job);
        } else {
            submit_local_finalizer_job(ctx, job);
        }
    }

    // 8. Optional periodic atomic Spring v8 snapshot export (only when `ctx.ctrl` is at `block_id`).
    ctx.applied_since_boot = ctx.applied_since_boot.saturating_add(1);
    if !ctx.replaying_startup_fork_db
        && let Some(interval) = ctx.snapshot_interval_blocks
        && interval > 0
        && ctx.applied_since_boot.is_multiple_of(interval)
        && ctx.ctrl.head().block_id == block_id
    {
        // PRR-062 / PRR-074: the state flush below commits up to LIB, so it first makes every
        // queued SHiP record durable (and fails if one failed). PRR-054: the block log must be
        // durable before the backend LIB covering it is.
        ensure_ship_writer_healthy(ctx)?;
        ctx.provider
            .sync_block_log()
            .map_err(|err| mark_writer_fatal(ctx, err))?;
        flush_state_through_durable_logs(ctx)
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

/// Inputs of the local finalizer vote on one committed block, captured before the fork tree is
/// pruned so the vote can run after the other side effects (PRR-069).
struct LocalVoteJob {
    block_num: u32,
    header_timestamp: BlockSlot,
    latest_hs: Option<Arc<SavannaBlockHeaderState>>,
    received_qc: Option<antelope_primitives::Qc>,
    qc_target_hs: Option<SavannaBlockHeaderState>,
    produced_locally: bool,
}

/// Longest wait for the finalizer worker's safety reload on `[ha_mesh]` promotion; a slower
/// reload fails the promotion closed (paused, gate revoked).
const HA_PROMOTION_RELOAD_TIMEOUT: Duration = Duration::from_secs(5);

/// Longest wait for the finalizer worker to finish its queued votes before a drain or HA
/// handoff pauses the finalizer and revokes the signing gate.
const LOCAL_VOTE_FLUSH_TIMEOUT: Duration = Duration::from_secs(2);

/// Queues the local finalizer job for `job` on the finalizer worker. Never fails and never
/// waits (PRR-069): like Spring, where `my_finalizers_t::maybe_vote` drops a vote whose safety
/// file cannot be saved, a vote failure (closed `[ha_mesh]` gate, quorum replication or
/// cosign timeout, monotonicity, I/O) only means "no vote" from that key; it never fails,
/// un-relays or un-broadcasts the block, and no vote escapes whose safety record was not
/// persisted first (`SB-04`).
///
/// During startup `fork_db.dat` replay, historical catch-up (> 15 s behind wall clock in live
/// mode) or a paused finalizer the job only fast-forwards the safety info from a verified
/// strong QC (`maybe_update_fsi_from_block_qc`) without casting stale votes; the worker does
/// the same when the `[ha_mesh]` gate is closed by the time the job runs.
fn submit_local_finalizer_job<B: FinalizedBackend>(ctx: &mut WriterContext<B>, job: LocalVoteJob) {
    // PRR-068 Stage B: every committed block's header state (a pointer copy) also reaches the
    // `[ha_mesh]` validating cosigner, which cosigns only blocks this node validated.
    if let (Some(index), Some(hs)) = (ctx.ha_block_index.as_ref(), job.latest_hs.as_ref()) {
        index.insert(Arc::clone(hs));
    }
    let vote_now_us = ctx.clock_now();
    let Some(worker) = ctx.finalizer_worker.as_ref() else {
        return;
    };
    let block_too_old_to_vote = ctx.vote_only_when_live
        && !job.produced_locally
        && ctx
            .timing
            .slot_to_timestamp_us(job.header_timestamp)
            .is_ok_and(|slot_us| vote_now_us.saturating_sub(slot_us) > 15_000_000);
    let vote_wanted =
        !(ctx.replaying_startup_fork_db || block_too_old_to_vote || ctx.finalizer_paused);
    if !vote_wanted
        && !(job.qc_target_hs.is_some()
            && job.received_qc.as_ref().is_some_and(|qc| qc.is_strong()))
    {
        // Nothing to fast-forward from and no vote wanted.
        return;
    }
    let seq = worker.submit(FinalizerJob {
        block_num: job.block_num,
        latest_hs: job.latest_hs,
        received_qc: job.received_qc,
        qc_target_hs: job.qc_target_hs,
        mode: if vote_wanted {
            FinalizerJobMode::Vote
        } else {
            FinalizerJobMode::FastForwardOnly
        },
    });
    if vote_wanted {
        ctx.last_local_vote_job = seq;
    }
}

/// Aggregates the votes the finalizer worker cast since the last call into the fork tree
/// (local QC formation).
fn ingest_own_finalizer_votes<B: FinalizedBackend>(ctx: &mut WriterContext<B>) {
    let Some(worker) = ctx.finalizer_worker.as_ref() else {
        return;
    };
    for v in worker.take_own_votes() {
        // Spring `voted_block`: this node's own vote counts for the vote-timeout production
        // pause like a peer vote (PRR-043 F1).
        record_validated_vote_for_pause(ctx, &v);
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
    }
}

/// A finalizer pause whose vote round did not end in time (PRR-069, PRR-067): local voting is
/// paused and that round can no longer sign, but its safety persist (or replication, or cosign
/// round trip) is still running, so `safety.dat` must not be copied or handed off yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FinalizerPauseNotQuiescent {
    timeout: Duration,
}

impl std::fmt::Display for FinalizerPauseNotQuiescent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "local finalizer voting is paused, but a vote round that started before the pause \
             was still running after {} ms (safety file persist, replication or cosign round \
             trip); it can no longer sign, but do not copy or hand off safety.dat until it \
             ended: retry the pause",
            self.timeout.as_millis()
        )
    }
}

/// Pauses `worker`'s local voting (`pause_finalizer`, drain, HA handoff; PRR-069, PRR-067):
/// waits (up to `timeout`) until the worker processed every queued job, so the votes on the
/// blocks committed so far are cast, then sets the hard pause and waits (up to `timeout`) for
/// the vote round running at that moment to end; that round re-checks the pause right before
/// each signature, so it persists its safety record but never signs. `Ok` once no round can
/// still sign: a `safety.dat` copied afterwards holds every vote the keys cast. `Err` if the
/// round is still running: voting stays paused, but the caller must not report ready nor copy
/// or hand off `safety.dat`.
///
/// Already hard-paused (a repeated pause, a drain or handoff retry, or the last block of a
/// drain or handoff round paused first): no queued job can vote any more, so this neither
/// flushes nor waits again and only reports whether the round running at the first pause
/// ended, which keeps the writer's idle-tick retries non-blocking.
fn pause_finalizer_worker(
    worker: Option<&FinalizerWorker>,
    timeout: Duration,
) -> Result<(), FinalizerPauseNotQuiescent> {
    let Some(worker) = worker else {
        return Ok(());
    };
    if worker.is_voting_paused() {
        return if worker.wait_vote_round_ended(Duration::ZERO) {
            Ok(())
        } else {
            Err(FinalizerPauseNotQuiescent { timeout })
        };
    }
    if !worker.wait_idle(timeout) {
        tracing::warn!(
            target: "finalizer",
            timeout_ms = timeout.as_millis() as u64,
            "local finalizer votes still pending while pausing the finalizer; queued votes are not cast"
        );
    }
    if worker.pause_voting_and_wait(timeout) {
        Ok(())
    } else {
        let err = FinalizerPauseNotQuiescent { timeout };
        tracing::warn!(target: "finalizer", "{err}");
        Err(err)
    }
}

/// Pauses local finalizer voting (`pause_finalizer`, drain, HA handoff) with
/// [`pause_finalizer_worker`] (at most [`LOCAL_VOTE_FLUSH_TIMEOUT`] for the queued votes and
/// as much for the running round) and aggregates the votes cast. Before the finalizer worker
/// existed votes were cast inline on the writer, which gave the same guarantee.
fn pause_local_finalizer_voting<B: FinalizedBackend>(
    ctx: &mut WriterContext<B>,
) -> Result<(), FinalizerPauseNotQuiescent> {
    ctx.finalizer_paused = true;
    let res = pause_finalizer_worker(ctx.finalizer_worker.as_ref(), LOCAL_VOTE_FLUSH_TIMEOUT);
    ingest_own_finalizer_votes(ctx);
    res
}

/// Clears the pause set by [`pause_local_finalizer_voting`].
fn resume_local_finalizer_voting<B: FinalizedBackend>(ctx: &mut WriterContext<B>) {
    ctx.finalizer_paused = false;
    if let Some(worker) = ctx.finalizer_worker.as_ref() {
        worker.set_voting_paused(false);
    }
}

/// Longest time production waits for the finalizer worker to finish the vote on the newest
/// committed block, so the next block can carry a QC that includes this node's own vote: a
/// tenth of the block interval. The wait only happens when that vote round is still running
/// when the next block is produced (vote latency above the block gap, e.g. a slow safety file
/// disk or an `[ha_mesh]` replication or cosigning round trip). Spring never waits for its own
/// asynchronous vote, its vote just lands in a later QC; the short wait never changes
/// consensus results either, it only keeps the own vote in the next QC on a fast disk.
fn local_vote_wait_before_produce<B: FinalizedBackend>(ctx: &WriterContext<B>) -> Duration {
    Duration::from_millis((ctx.timing.block_interval_ms / 10).max(1))
}

/// Before production: lets the finalizer worker finish the vote job of the newest committed
/// block and the jobs before it (at most [`local_vote_wait_before_produce`]) and aggregates the
/// votes.
fn await_local_votes_before_produce<B: FinalizedBackend>(ctx: &mut WriterContext<B>) {
    if let (Some(worker), Some(seq)) = (ctx.finalizer_worker.as_ref(), ctx.last_local_vote_job) {
        let _ = worker.wait_for_job(seq, local_vote_wait_before_produce(ctx));
    }
    ingest_own_finalizer_votes(ctx);
}

/// Queues the local finalizer vote of the block just produced, after its reply went out, and
/// hands the drained early votes to the local vote gossip task (PRR-069 reply-then-vote).
fn run_deferred_local_votes<B: FinalizedBackend>(ctx: &mut WriterContext<B>) {
    let votes = std::mem::take(&mut ctx.deferred_vote_gossip);
    if let Some(job) = ctx.deferred_local_vote.take() {
        submit_local_finalizer_job(ctx, job);
    }
    for vote in votes {
        let _ = ctx.local_vote_tx.send(vote);
    }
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
    let res = apply_block_in_writer_inner(ctx, raw_signed_block, parsed_block, pre_recovered)?;
    // Every block the writer accepts (canonical, fork-tree candidate, or already present) is
    // known to the P2P admission gate before the reply goes out, so later copies of it from
    // other peers are skipped without any pre-recovery (PRR-047).
    ctx.provider
        .block_gate
        .record_accepted(res.applied_block_id);
    // A fork switch deferred while producing (PRR-043) is re-evaluated after every apply, so it
    // happens as soon as our round is over.
    maybe_resolve_deferred_fork_switch(ctx);
    Ok(res)
}

fn apply_block_in_writer_inner<B: FinalizedBackend>(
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
    reject_block_from_the_future(ctx, &parsed, block_id)?;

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
        record_validated_block_watermark(
            ctx,
            hs_snap.header().producer,
            parsed.block_num(),
            hs_snap.timestamp(),
            hs_snap.fork_choice_key().0,
        );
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
        let block_num = parsed.block_num();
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
        )
        // The block already passed full validation: a failure to record it (block log, state
        // commit, fork database) is ours, not the peer's (PRR-051).
        // The full cause stays in the message so `{e}` log sites keep it.
        .map_err(|e| {
            anyhow::Error::new(LocalApplyError(format!(
                "block #{block_num} passed validation but recording it failed: {e:#}"
            )))
        })?;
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
    // The candidate passed header, producer signature and QC validation: a block signed with a
    // local producer's key counts toward its watermark even if it never becomes head (PRR-041).
    let candidate_qc_claim_slot = ctx
        .fork_tree
        .header_state(&block_id)
        .map_or(BlockSlot::ZERO, |hs| hs.fork_choice_key().0);
    record_validated_block_watermark(
        ctx,
        parsed.signed_header.header.producer,
        parsed.block_num(),
        parsed.signed_header.header.timestamp,
        candidate_qc_claim_slot,
    );
    let emitted_votes: Vec<WireVoteMessage> = drained.iter().map(finality_vote_to_wire).collect();
    record_drained_votes_for_pause(ctx, &drained);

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
            if parsed.signed_header.header.is_proper_svnn_block() {
                record_received_block_for_vote_pause(ctx, parsed.signed_header.header.timestamp);
            }
            // Never relay blocks locked out by SB-05; non-locked-out candidates already passed
            // body integrity (`transaction_mroot`), header/producer/QC & feature validation.
            non_head_block_result(
                ctx,
                block_id,
                received_qc.as_ref(),
                !locked_out_by_sb05,
                emitted_votes,
            )
        }
        BranchInsertOutcome::SwitchRequired {
            pop_count,
            apply_branch,
            common_ancestor_id,
            ..
        } => {
            // Spring `producer_plugin` does not apply incoming blocks while it produces (PRR-043):
            // a better branch arriving mid-round is kept as a relayable fork candidate and
            // switched to once our round is over, unless our head does not descend from the
            // candidate's last final block (Spring `is_head_descendant_of_pending_lib`).
            if defer_fork_switches_now(ctx)
                && ctx.fork_tree.head_descends_from_final_block_of(
                    &ctx.fork_tree.canonical_head_id(),
                    &block_id,
                )
            {
                defer_fork_switch(ctx, block_id);
                if parsed.signed_header.header.is_proper_svnn_block() {
                    record_received_block_for_vote_pause(
                        ctx,
                        parsed.signed_header.header.timestamp,
                    );
                }
                return non_head_block_result(
                    ctx,
                    block_id,
                    received_qc.as_ref(),
                    true,
                    emitted_votes,
                );
            }
            execute_branch_switch(
                ctx,
                block_id,
                pop_count,
                apply_branch,
                common_ancestor_id,
                pre_recovered.as_ref(),
                emitted_votes,
            )
        }
    }
}

/// Executes a planned fork switch to `block_id` (an inserted fork candidate, or a deferred
/// switch target, PRR-043): pops `pop_count` canonical blocks, applies `apply_branch`, and
/// publishes the new branch, rolling the old branch back atomically when a branch block fails.
fn execute_branch_switch<B: FinalizedBackend>(
    ctx: &mut WriterContext<B>,
    block_id: Checksum256,
    pop_count: usize,
    apply_branch: Vec<Vec<u8>>,
    common_ancestor_id: Checksum256,
    pre_recovered: Option<&PreRecoveredBlock>,
    mut emitted_votes: Vec<WireVoteMessage>,
) -> Result<WriterBlockApplyResult> {
    // Pre-flight check BEFORE mutating `ctx.ctrl` so a missing raw block or irreversible
    // boundary can NEVER leave `ctrl` partially popped.
    if pop_count > ctx.ctrl.reversible_history_len() {
        ctx.fork_tree.remove_branch(&block_id);
        return Err(LocalApplyError(format!(
            "cannot pop {pop_count} blocks (only {} reversible blocks available)",
            ctx.ctrl.reversible_history_len()
        ))
        .into());
    }
    let old_head_id = ctx.ctrl.head().block_id;
    let pre_switch_lib = ctx.ctrl.head().last_irreversible_block_num;
    let common_ancestor_slot = ctx
        .fork_tree
        .header_state(&common_ancestor_id)
        .map(SavannaBlockHeaderState::timestamp);
    let mut saved_old_branch: Vec<Vec<u8>> = Vec::with_capacity(pop_count);
    let mut saved_old_ids: Vec<Checksum256> = Vec::with_capacity(pop_count);
    let mut saved_old_meta: Vec<(Checksum256, String, BlockSlot)> = Vec::with_capacity(pop_count);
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
                LocalApplyError(format!(
                    "missing raw bytes for canonical block {cur_id} required for atomic fork switch"
                ))
            })?;
            let parsed_old = SignedBlock::from_fc_bytes(&raw).map_err(|e| {
                LocalApplyError(format!("decode canonical block {cur_id} for rollback: {e}"))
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
                return Err(LocalApplyError(
                    "failed popping reversible canonical branch during fork switch".to_owned(),
                )
                .into());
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
    let mut applied_entries: Vec<AppliedBranchBlock> = Vec::with_capacity(apply_branch.len());
    let mut failed_branch_block_id: Option<Checksum256> = None;
    let mut switch_err: Option<anyhow::Error> = None;

    for raw_branch_blk in apply_branch {
        let b_parsed = match SignedBlock::from_fc_bytes(&raw_branch_blk) {
            Ok(b) => b,
            Err(e) => {
                failed_branch_block_id = Some(block_id);
                switch_err = Some(anyhow!(
                    "decode fork switch branch block (branch tip {block_id}): {e}"
                ));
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
        let b_pre_recovered = pre_recovered.filter(|pre| pre.block_id() == Some(b_id));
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
                // Name the block that failed: it may be an earlier branch block relayed
                // by another peer than the one whose block completed the branch.
                // Typed: the branch's headers were validated when it was added to the fork
                // tree, so this is an execution-class failure (PRR-051).
                switch_err = Some(
                    BranchExecutionError(format!(
                        "fork switch block #{} {b_id} execution failed (branch tip {block_id}): {e}",
                        b_parsed.block_num()
                    ))
                    .into(),
                );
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
            publish_chain_info(ctx);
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
            // PRR-062: a failed SHiP rewind would leave the abandoned branch in the
            // archive (or a gap), so it halts the writer (logged by
            // `mark_writer_fatal`); the side effects below then fail fast and the
            // command loop stops the node.
            let _ = truncate_ship_for_fork_switch(
                ctx,
                applied_entries
                    .first()
                    .map(|e| e.detailed.outcome.block_num),
            );
            for entry in applied_entries {
                let side_effects = SideEffectDetailed::from_owned(
                    entry.detailed,
                    ctx.ship_writer.is_some(),
                    ctx.ship_trace_history,
                    ctx.ship_chain_state_history,
                    ctx.ship_finality_data_history,
                    ctx.monitor_enabled,
                );
                let entry_num = side_effects.outcome.block_num;
                match record_canonical_block_side_effects(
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
                    Ok((_, votes)) => emitted_votes.extend(votes),
                    Err(record_err) => {
                        // Votes can no longer fail here (PRR-069); what remains is a storage
                        // failure, which halts the writer.
                        tracing::error!(
                            block_num = entry_num,
                            error = %format!("{record_err:#}"),
                            "failed recording a finalized block of a partial fork switch"
                        );
                        if ctx.fatal_error.is_some() {
                            break;
                        }
                    }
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
    truncate_ship_for_fork_switch(
        ctx,
        applied_entries
            .first()
            .map(|e| e.detailed.outcome.block_num),
    )?;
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

/// Result for a validated fork candidate `block_id` that did not become head (a non-winning
/// branch, an `SB-05` locked-out branch, or a fork switch deferred while producing, PRR-043).
/// `relay` marks it relayable to peers.
fn non_head_block_result<B: FinalizedBackend>(
    ctx: &mut WriterContext<B>,
    block_id: Checksum256,
    received_qc: Option<&antelope_primitives::Qc>,
    relay: bool,
    emitted_votes: Vec<WireVoteMessage>,
) -> Result<WriterBlockApplyResult> {
    // Spring `controller.cpp:4318-4324`: fast-forward FSI from verified strong QCs even on
    // accepted non-head blocks before our first local vote after startup.
    // A failure here (e.g. persisting the finalizer safety file) is ours, not the peer's:
    // it is reported and counted, never returned (PRR-051, PRR-069).
    if let (Some(qc), Some(worker)) = (received_qc, ctx.finalizer_worker.as_ref())
        && qc.is_strong()
        && let Some(target_hs) = ctx.fork_tree.find_ancestor_by_num(&block_id, qc.block_num)
    {
        worker.submit(FinalizerJob {
            block_num: antelope_primitives::BlockHeader::num_from_id(&block_id),
            latest_hs: None,
            received_qc: Some(qc.clone()),
            qc_target_hs: Some(target_hs.clone()),
            mode: FinalizerJobMode::FastForwardOnly,
        });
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
        newly_applied: relay,
        emitted_votes,
    })
}

/// Spring `producer_plugin` keeps incoming blocks in the fork database without applying them
/// while it produces (`on_incoming_block` in producing mode). This node defers a fork switch
/// (PRR-043) while the wall-clock loop is producing its own round: production is not paused,
/// HA signing is allowed, no production gate holds, the head is a block of a local producer and
/// the pending block slot is scheduled to a local producer. Non-producer nodes never defer.
fn defer_fork_switches_now<B: FinalizedBackend>(ctx: &WriterContext<B>) -> bool {
    if !ctx.production_loop_enabled
        || ctx.paused
        || ctx.producer_names.is_empty()
        || ctx.production_paused_max_reversible
        || !ctx.ha_gate.is_signing_allowed_now()
    {
        return false;
    }
    let head_hs = ctx.ctrl.header_state();
    if !ctx.producer_names.contains(&head_hs.header().producer) {
        return false;
    }
    let now_us = ctx.clock_now();
    let head_slot = head_hs.timestamp();
    if wall_clock_production_gate(ctx, head_slot, now_us).is_some() {
        return false;
    }
    let pending = calculate_pending_block_slot(now_us, head_slot, &ctx.timing);
    scheduled_producer_at(head_hs, pending, &ctx.timing)
        .is_ok_and(|producer| ctx.producer_names.contains(&producer))
}

/// Records `block_id` as the deferred fork-switch target, keeping the better of it and an
/// already deferred target under Savanna fork choice.
fn defer_fork_switch<B: FinalizedBackend>(ctx: &mut WriterContext<B>, block_id: Checksum256) {
    let replace = match ctx.deferred_fork_switch {
        Some(existing) if existing != block_id => match (
            ctx.fork_tree.header_state(&existing),
            ctx.fork_tree.header_state(&block_id),
        ) {
            (Some(existing_hs), Some(new_hs)) => new_hs.is_better_fork_than(existing_hs),
            (None, _) => true,
            (Some(_), None) => false,
        },
        _ => true,
    };
    if replace {
        ctx.deferred_fork_switch = Some(block_id);
    }
    ctx.telemetry.record_deferred_fork_switch();
    let head_block_num = ctx.ctrl.head().block_num;
    let block_num = ctx
        .fork_tree
        .header_state(&block_id)
        .map_or(0, SavannaBlockHeaderState::block_num);
    tracing::info!(
        block_num,
        %block_id,
        head_block_num,
        "PROD   deferring fork switch to better branch #{block_num} {block_id} while producing (head #{head_block_num}); switching once the round is over (Spring parity)"
    );
}

/// Re-evaluates a fork switch deferred while producing (PRR-043) once production no longer
/// defers it. The target is re-checked against the current head (`SB-05`, fork choice), so a
/// branch our later blocks beat is dropped. Errors are logged; the switch code already rolls
/// the old branch back.
fn maybe_resolve_deferred_fork_switch<B: FinalizedBackend>(ctx: &mut WriterContext<B>) {
    let Some(target) = ctx.deferred_fork_switch else {
        return;
    };
    if defer_fork_switches_now(ctx) {
        return;
    }
    ctx.deferred_fork_switch = None;
    let plan = match ctx.fork_tree.plan_switch_to(&target) {
        Ok(Some(plan)) => plan,
        Ok(None) => {
            let head_block_num = ctx.ctrl.head().block_num;
            tracing::info!(
                %target,
                head_block_num,
                "PROD   deferred fork switch to {target} dropped: the branch is gone, locked out, or no longer better than head #{head_block_num}"
            );
            return;
        }
        Err(err) => {
            tracing::warn!(
                %target,
                error = %format!("{err:#}"),
                "PROD   deferred fork switch to {target} could not be planned"
            );
            return;
        }
    };
    let BranchInsertOutcome::SwitchRequired {
        pop_count,
        apply_branch,
        common_ancestor_id,
        ..
    } = plan
    else {
        return;
    };
    match execute_branch_switch(
        ctx,
        target,
        pop_count,
        apply_branch,
        common_ancestor_id,
        None,
        Vec::new(),
    ) {
        Ok(res) => {
            for vote in &res.emitted_votes {
                ctx.gossip.broadcast_vote(vote);
            }
            tracing::info!(
                %target,
                pop_count,
                "PROD   applied deferred fork switch: new head #{} {}",
                res.outcome.block_num,
                res.outcome.block_id
            );
        }
        Err(err) => {
            tracing::warn!(
                %target,
                error = %format!("{err:#}"),
                "PROD   deferred fork switch to {target} failed"
            );
        }
    }
}

/// Spring `calculate_pending_block_time` at the injected clock: the slot the wall-clock loop
/// produces next (PRR-043). Drain and HA handoff windows use it, so our round starts at its
/// production start (one interval before its first timestamp), not at the wall-clock slot.
fn pending_block_slot_now<B: FinalizedBackend>(ctx: &WriterContext<B>) -> BlockSlot {
    calculate_pending_block_slot(ctx.clock_now(), ctx.ctrl.head().slot, &ctx.timing)
}

/// Clock skew (µs) tolerated by the production latch on top of Spring's one-interval freshness
/// rule (PRR-042). Spring enables production when `head.timestamp().next() >= now`; Rust
/// producers may still release a block after its timestamp, so validators accept a block up to
/// this much later. Deviation from Spring, documented; it can drop to `0` once every producer
/// releases blocks ahead of their timestamp.
const LIVE_LATCH_CLOCK_SKEW_US: i64 = 500_000;

/// How often a production gate that keeps holding is logged again.
const PRODUCTION_GATE_LOG_INTERVAL: Duration = Duration::from_secs(30);

/// Block interval of `timing` in microseconds.
fn block_interval_us(timing: &TimingSpec) -> i64 {
    i64::try_from(timing.block_interval_ms)
        .unwrap_or(i64::MAX)
        .saturating_mul(1_000)
}

/// Spring `producer_plugin::on_incoming_block` production latch (PRR-042): `true` when a
/// canonical block enables production. Only a block from the network counts: one produced here
/// or replayed from the fork database at startup never does. The block must be live, i.e.
/// `now <= timestamp + block_interval` (Spring `head.timestamp().next() >= now`), plus
/// [`LIVE_LATCH_CLOCK_SKEW_US`]. Peer-advertised heads are not an input.
fn network_block_enables_production(
    replaying_startup_fork_db: bool,
    produced_locally: bool,
    block_timestamp_us: i64,
    block_interval_us: i64,
    now_us: i64,
) -> bool {
    !replaying_startup_fork_db
        && !produced_locally
        && now_us
            <= block_timestamp_us
                .saturating_add(block_interval_us)
                .saturating_add(LIVE_LATCH_CLOCK_SKEW_US)
}

/// Why wall-clock block production is held back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProductionGateReason {
    /// Startup replay of the fork database is still running.
    ReplayingForkDb,
    /// Spring "stale production not enabled": no live block from the network applied yet.
    StaleProductionNotEnabled { head_age_ms: i64 },
    /// Spring `max-irreversible-block-age`: the last irreversible block is too old.
    IrreversibleBlockTooOld { age_sec: i64, max_age_sec: i32 },
    /// Spring `production-pause-vote-timeout-ms`: no recent vote from the checked finalizers
    /// (PRR-043 F1).
    NoRecentVotes(VotePauseStatus),
}

impl ProductionGateReason {
    /// Label of the `antelope_production_gate` gauge (see `monitor::PRODUCTION_GATE_REASONS`).
    const fn metric_label(self) -> &'static str {
        match self {
            Self::ReplayingForkDb => "replaying_fork_db",
            Self::StaleProductionNotEnabled { .. } => "stale_not_enabled",
            Self::IrreversibleBlockTooOld { .. } => "irreversible_age",
            Self::NoRecentVotes(_) => "vote_timeout",
        }
    }
}

/// Spring stale-production gate (PRR-042), a pure check: production waits until
/// `synced_to_live` (Spring `_production_enabled`) is set, which only
/// [`network_block_enables_production`] or `enable_stale_production` do. The gate never sets
/// it, never looks at peers and has no head-age limit once enabled (Spring has none either).
/// `head_age_us` is only reported.
fn evaluate_stale_production_gate(
    enable_stale_production: bool,
    replaying_startup_fork_db: bool,
    synced_to_live: bool,
    head_age_us: i64,
) -> Option<ProductionGateReason> {
    if enable_stale_production {
        return None;
    }
    if replaying_startup_fork_db {
        return Some(ProductionGateReason::ReplayingForkDb);
    }
    if !synced_to_live {
        return Some(ProductionGateReason::StaleProductionNotEnabled {
            head_age_ms: head_age_us / 1_000,
        });
    }
    None
}

#[cfg(test)]
mod stale_production_gate_tests {
    use super::{
        LIVE_LATCH_CLOCK_SKEW_US, ProductionGateReason, evaluate_stale_production_gate,
        network_block_enables_production,
    };

    const INTERVAL_US: i64 = 500_000;
    const NOW_US: i64 = 1_800_000_000_000_000;

    #[test]
    fn restart_on_a_recent_fork_db_head_waits_for_a_network_block() {
        // Restart with a fork_db head 5 s old and no network block applied: the gate holds and
        // has no way to set the latch (the old gate latched itself because 5 s < 15 s).
        assert_eq!(
            evaluate_stale_production_gate(false, false, false, 5_000_000),
            Some(ProductionGateReason::StaleProductionNotEnabled { head_age_ms: 5_000 })
        );
        // Even a head from the current slot does not enable production by itself.
        assert_eq!(
            evaluate_stale_production_gate(false, false, false, 0),
            Some(ProductionGateReason::StaleProductionNotEnabled { head_age_ms: 0 })
        );
    }

    #[test]
    fn enabled_production_has_no_head_age_limit() {
        // After a network-wide gap of 40 s, a latched producer keeps producing (Spring has no
        // head-age gate; the old HeadTooOld stopped every Rust producer after 30 s).
        assert_eq!(
            evaluate_stale_production_gate(false, false, true, 40_000_000),
            None
        );
        assert_eq!(
            evaluate_stale_production_gate(false, false, true, 3_600_000_000),
            None
        );
    }

    #[test]
    fn enable_stale_production_overrides_and_replay_holds() {
        assert_eq!(
            evaluate_stale_production_gate(true, false, false, 40 * 60 * 1_000_000),
            None
        );
        assert_eq!(
            evaluate_stale_production_gate(false, true, true, 0),
            Some(ProductionGateReason::ReplayingForkDb)
        );
        assert_eq!(
            ProductionGateReason::StaleProductionNotEnabled { head_age_ms: 1 }.metric_label(),
            "stale_not_enabled"
        );
        assert_eq!(
            ProductionGateReason::ReplayingForkDb.metric_label(),
            "replaying_fork_db"
        );
    }

    #[test]
    fn only_a_live_network_block_enables_production() {
        let fresh_ts = NOW_US - INTERVAL_US;
        // Spring `head.timestamp().next() >= now`.
        assert!(network_block_enables_production(
            false,
            false,
            fresh_ts,
            INTERVAL_US,
            NOW_US
        ));
        // Released early (timestamp in the future) still counts.
        assert!(network_block_enables_production(
            false,
            false,
            NOW_US + INTERVAL_US,
            INTERVAL_US,
            NOW_US
        ));
        // Up to the documented skew past Spring's rule.
        assert!(network_block_enables_production(
            false,
            false,
            NOW_US - INTERVAL_US - LIVE_LATCH_CLOCK_SKEW_US,
            INTERVAL_US,
            NOW_US
        ));
        // One microsecond later it no longer does; nor does a 5 s old block (the old latch
        // accepted anything up to 15 s).
        assert!(!network_block_enables_production(
            false,
            false,
            NOW_US - INTERVAL_US - LIVE_LATCH_CLOCK_SKEW_US - 1,
            INTERVAL_US,
            NOW_US
        ));
        assert!(!network_block_enables_production(
            false,
            false,
            NOW_US - 5_000_000,
            INTERVAL_US,
            NOW_US
        ));
        // A block produced here, or replayed from the fork database, never enables production.
        assert!(!network_block_enables_production(
            false,
            true,
            fresh_ts,
            INTERVAL_US,
            NOW_US
        ));
        assert!(!network_block_enables_production(
            true,
            false,
            fresh_ts,
            INTERVAL_US,
            NOW_US
        ));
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

/// PRR-044: bounds the reversible write sets the controller keeps for an index-only commitment
/// hook. Past `account_query_hook_cap` blocks (a finality stall) they are dropped by
/// reinstalling the hook, instead of the node holding every reversible block's full write set
/// in memory. The drop fails closed: the index answers 503 until LIB reaches the head block of
/// the drop and a seed read at or above it installs, and the controller's deliveries resume
/// contiguously after that head.
fn bound_account_query_hook_buffer<B: FinalizedBackend>(
    ctx: &mut WriterContext<B>,
    head_block_num: u32,
    lib_block_num: u32,
) {
    let Some(index) = ctx.account_query_index.as_ref() else {
        return;
    };
    if ctx
        .account_query_hook_dropped_at
        .is_some_and(|at| lib_block_num >= at)
    {
        ctx.account_query_hook_dropped_at = None;
    }
    let buffered = ctx.ctrl.reversible_write_sets_len();
    if ctx.account_query_hook_cap > 0 && buffered > ctx.account_query_hook_cap {
        let hook = ctx.ctrl.take_commitment_hook();
        ctx.ctrl.set_commitment_hook(hook);
        index.invalidate_through(head_block_num);
        index.record_hook_buffer_dropped();
        if ctx.account_query_hook_dropped_at.is_none() {
            tracing::warn!(
                head_block_num,
                lib_block_num,
                dropped_blocks = buffered,
                cap = ctx.account_query_hook_cap,
                "finality stalled: dropping the reversible write sets held for the account query index; get_accounts_by_authorizers answers 503 until LIB reaches this head block and a reseed from finalized state completes"
            );
        } else {
            tracing::debug!(
                head_block_num,
                lib_block_num,
                dropped_blocks = buffered,
                "account query index: dropped the reversible write sets again"
            );
        }
        ctx.account_query_hook_dropped_at = Some(head_block_num);
    }
    index.record_hook_buffer(ctx.ctrl.reversible_write_sets_len());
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

/// `[ha_mesh]` wall-clock production floor (PRR-067).
///
/// The old leader's lease always ends before a new leader is elected, but it may have signed a
/// block for a slot that is still current (production runs ahead of the slot by up to one
/// block interval). On the first production attempt in a new lease epoch the floor is set to
/// `slot_of(now + lease_ttl_ms + block_interval)`, and every slot at or below it is skipped, so
/// two leaders never sign the same slot, whatever the ratio of `lease_ttl_ms` to the block
/// interval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HaProductionFloor {
    lease_ttl_ms: u64,
    epoch: u64,
    min_slot: BlockSlot,
}

impl HaProductionFloor {
    const fn new(lease_ttl_ms: u64) -> Self {
        Self {
            lease_ttl_ms,
            epoch: 0,
            min_slot: BlockSlot::ZERO,
        }
    }

    /// Whether wall-clock production may sign `target_slot` under lease `epoch` at `now_us`.
    fn allows(
        &mut self,
        epoch: u64,
        target_slot: BlockSlot,
        now_us: i64,
        timing: &TimingSpec,
    ) -> bool {
        if epoch != self.epoch {
            // The old leader may have produced up to one block interval ahead of the slot
            // that was current when its lease ended.
            let horizon_ms = self.lease_ttl_ms.saturating_add(timing.block_interval_ms);
            let horizon_us = i64::try_from(horizon_ms.saturating_mul(1_000)).unwrap_or(i64::MAX);
            self.epoch = epoch;
            self.min_slot = unix_us_to_slot(now_us.saturating_add(horizon_us), timing);
            tracing::info!(
                target: "ha_mesh",
                epoch,
                min_slot = self.min_slot.as_u32(),
                "new [ha_mesh] lease epoch: skipping production up to the slot the previous leader may still have signed"
            );
        }
        target_slot > self.min_slot
    }
}

#[cfg(test)]
mod ha_production_floor_tests {
    use super::*;

    #[test]
    fn new_lease_epoch_skips_slots_the_previous_leader_may_have_signed() {
        let timing = TimingSpec::ANTELOPE_500MS;
        let now_us = timing.slot_to_timestamp_us(BlockSlot::new(10_000)).unwrap() + 100_000;
        let now_slot = unix_us_to_slot(now_us, &timing);
        let mut floor = HaProductionFloor::new(1_200);
        // Promotion to epoch 3: slots up to now + 1.2 s + one block interval (3 slots ahead)
        // are skipped, including the current slot the old leader may have been signing and
        // the slot it may have produced ahead of its lease end.
        assert!(!floor.allows(3, now_slot, now_us, &timing));
        assert!(!floor.allows(3, BlockSlot::new(now_slot.as_u32() + 1), now_us, &timing));
        assert!(!floor.allows(3, BlockSlot::new(now_slot.as_u32() + 2), now_us, &timing));
        assert!(!floor.allows(3, BlockSlot::new(now_slot.as_u32() + 3), now_us, &timing));
        assert!(floor.allows(3, BlockSlot::new(now_slot.as_u32() + 4), now_us, &timing));
        // The floor is fixed for the epoch: later attempts do not move it.
        let later_us = now_us + 10_000_000;
        assert!(floor.allows(3, BlockSlot::new(now_slot.as_u32() + 4), later_us, &timing));
        // A new epoch re-arms it from the new promotion time.
        let later_slot = unix_us_to_slot(later_us, &timing);
        assert!(!floor.allows(4, later_slot, later_us, &timing));
        assert!(floor.allows(
            4,
            BlockSlot::new(later_slot.as_u32() + 4),
            later_us,
            &timing
        ));
    }

    #[test]
    fn floor_covers_one_block_interval_beyond_a_lease_shorter_than_a_block() {
        // A lease shorter than one block interval: the old leader may still have produced the
        // next slot ahead of time, so that slot must be skipped too.
        let timing = TimingSpec::ANTELOPE_500MS;
        let now_us = timing.slot_to_timestamp_us(BlockSlot::new(20_000)).unwrap() + 400_000;
        let now_slot = unix_us_to_slot(now_us, &timing);
        let mut floor = HaProductionFloor::new(60);
        assert!(!floor.allows(7, BlockSlot::new(now_slot.as_u32() + 1), now_us, &timing));
        assert!(floor.allows(7, BlockSlot::new(now_slot.as_u32() + 2), now_us, &timing));
    }
}

/// Subjective limits passed to core block production.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ProductionBudget {
    /// Node-side block CPU ceiling; `None` leaves core on the chain's `max_block_cpu_usage`.
    max_block_cpu_budget_us: Option<u64>,
    /// Wall-clock cutoff for candidate mempool transactions.
    production_deadline: Option<Instant>,
}

impl ProductionBudget {
    /// Explicit-slot production (tests, tooling): no wall-clock cutoff, chain CPU limit only.
    const UNBOUNDED: Self = Self {
        max_block_cpu_budget_us: None,
        production_deadline: None,
    };
}

/// Spring `producer_plugin` block budget for wall-clock production of a block whose Spring
/// deadline is `deadline_us` (Unix, [`plan_wall_clock_production`]), starting at `now_us` (Unix)
/// / `now` (monotonic).
///
/// The deadline is Spring's `calculate_producing_block_deadline` for the default
/// `produce-block-offset-ms`, anchored to the round, so a block that starts late shrinks instead
/// of pushing the rest of the round back; one that starts past its deadline packs no candidates
/// and is still produced, as in Spring. Core runs the implicit `eosio::onblock` with no deadline
/// (Spring `controller.cpp` pushes it with `time_point::maximum()`), so the deadline only stops
/// candidate transactions. There is no node-side block CPU clamp: core enforces the chain
/// `max_block_cpu_usage`, as Spring does.
fn wall_clock_production_budget(deadline_us: i64, now_us: i64, now: Instant) -> ProductionBudget {
    let remaining_us = u64::try_from(deadline_us.saturating_sub(now_us)).unwrap_or(0);
    ProductionBudget {
        max_block_cpu_budget_us: None,
        production_deadline: Some(now + Duration::from_micros(remaining_us)),
    }
}

/// Wall-clock production gates in Spring order (PRR-042): stale production (the
/// `_production_enabled` latch), then `max-irreversible-block-age`. No peer-reported data is
/// an input.
fn wall_clock_production_gate<B: FinalizedBackend>(
    ctx: &WriterContext<B>,
    head_slot: BlockSlot,
    now_us: i64,
) -> Option<ProductionGateReason> {
    let head_slot_us = ctx.timing.slot_to_timestamp_us(head_slot).unwrap_or(0);
    if let Some(reason) = evaluate_stale_production_gate(
        ctx.enable_stale_production,
        ctx.replaying_startup_fork_db,
        ctx.synced_to_live,
        now_us.saturating_sub(head_slot_us),
    ) {
        return Some(reason);
    }
    let max_age_sec = ctx.runtime_options.max_irreversible_block_age;
    if max_age_sec >= 0 {
        let lib_ts_us = ctx
            .timing
            .slot_to_timestamp_us(ctx.ctrl.header_state().core().last_final_block_timestamp())
            .unwrap_or(0);
        let age_sec = now_us.saturating_sub(lib_ts_us) / 1_000_000;
        if age_sec > i64::from(max_age_sec) {
            return Some(ProductionGateReason::IrreversibleBlockTooOld {
                age_sec,
                max_age_sec,
            });
        }
    }
    ctx.vote_pause
        .check_pause_status(now_us)
        .map(ProductionGateReason::NoRecentVotes)
}

/// Publishes the production gate reason to telemetry when it changes. A change also re-arms
/// the gate log, and lifting a wall-clock gate logs the resume.
fn publish_production_gate<B: FinalizedBackend>(
    ctx: &mut WriterContext<B>,
    reason: Option<&'static str>,
) {
    if ctx.production_gate == reason {
        return;
    }
    let previous = std::mem::replace(&mut ctx.production_gate, reason);
    ctx.telemetry.set_production_gate(reason);
    ctx.last_stale_prod_warn = None;
    // `paused` and `max_reversible` log their own transitions.
    if reason.is_none()
        && let Some(prev) = previous
        && matches!(
            prev,
            "stale_not_enabled" | "replaying_fork_db" | "irreversible_age" | "vote_timeout"
        )
    {
        let msg = format!("resuming block production: the {prev} production gate cleared");
        tracing::info!("PROD   {msg}");
        ctx.telemetry.record_event("info", "producer", msg);
    }
}

/// Logs a wall-clock production gate for one of our slots: at ERROR, in Spring's wording,
/// when the reason starts holding and again every [`PRODUCTION_GATE_LOG_INTERVAL`].
fn log_production_gate<B: FinalizedBackend>(
    ctx: &mut WriterContext<B>,
    reason: ProductionGateReason,
    scheduled: Name,
    target_slot: BlockSlot,
    head_block_num: u32,
) {
    let first = ctx.last_stale_prod_warn.is_none();
    if !ctx
        .last_stale_prod_warn
        .is_none_or(|t| t.elapsed() >= PRODUCTION_GATE_LOG_INTERVAL)
    {
        return;
    }
    ctx.last_stale_prod_warn = Some(Instant::now());
    let slot = target_slot.as_u32();
    let msg = match reason {
        ProductionGateReason::StaleProductionNotEnabled { head_age_ms } => format!(
            "Not producing block because stale production not enabled, block slot {slot} for {scheduled} (head #{head_block_num} is {head_age_ms} ms old; production starts once a live block from the network is applied, or set [producer].enable_stale_production = true)"
        ),
        ProductionGateReason::ReplayingForkDb => format!(
            "Not producing block slot {slot} for {scheduled} while the fork database replays (head #{head_block_num})"
        ),
        ProductionGateReason::IrreversibleBlockTooOld {
            age_sec,
            max_age_sec,
        } => format!(
            "Not producing block because the irreversible block is too old [age:{age_sec}s, max:{max_age_sec}s], block slot {slot} for {scheduled}"
        ),
        ProductionGateReason::NoRecentVotes(status) => {
            no_recent_votes_message(status, slot, scheduled)
        }
    };
    tracing::error!("PROD   {msg}");
    if first {
        ctx.telemetry.record_event("error", "producer", msg);
    }
}

/// Spring's "Not producing block because no recent votes" error (`production_pause_vote_tracker`
/// pause reasons), for the vote-timeout production pause (PRR-043 F1).
fn no_recent_votes_message(status: VotePauseStatus, slot: u32, scheduled: Name) -> String {
    let time = crate::http_api::format_time_point_us;
    let conflict =
        |t: crate::producer::VoteReceivedTimes| t.conflict_block_us.map_or_else(String::new, time);
    match status.reason {
        VotePauseReason::OldProducerVote => format!(
            "Not producing block because no recent votes received from configured producer, block slot {slot} for {scheduled}, last producer vote {}, conflict block {}",
            time(status.producer.latest_vote_us),
            conflict(status.producer)
        ),
        VotePauseReason::OldOtherVote => format!(
            "Not producing block because no recent votes received from others, block slot {slot} for {scheduled}, other votes {}, conflict block {}",
            time(status.other.latest_vote_us),
            conflict(status.other)
        ),
        VotePauseReason::OldVotes => format!(
            "Not producing block because no recent votes, block slot {slot} for {scheduled}, last producer vote {}, conflict block {}, other votes {}, conflict block {}",
            time(status.producer.latest_vote_us),
            conflict(status.producer),
            time(status.other.latest_vote_us),
            conflict(status.other)
        ),
    }
}

/// Spring `net_plugin` `block_from_the_future` (PRR-041): a block a producer node received
/// whose timestamp is at least [`crate::producer::ALLOWED_CLOCK_SKEW_US`] ahead of its clock.
/// Not a local failure, so the peer that sent it is disconnected, as in Spring.
#[derive(Debug, thiserror::Error)]
#[error(
    "received a block from the future, rejecting it: #{block_num} {block_id} (timestamp {block_timestamp_us} us, now {now_us} us)"
)]
pub(crate) struct BlockFromTheFutureError {
    pub block_num: u32,
    pub block_id: Checksum256,
    pub block_timestamp_us: i64,
    pub now_us: i64,
}

/// Rejects `block` on a producer node when its timestamp is too far ahead of the local clock
/// (Spring `net_plugin.cpp` `block_from_the_future`). Blocks replayed from the local fork database
/// at startup are not checked. This is the writer-side choke point for every block source.
fn reject_block_from_the_future<B: FinalizedBackend>(
    ctx: &WriterContext<B>,
    block: &SignedBlock,
    block_id: Checksum256,
) -> Result<()> {
    if ctx.producer_names.is_empty() || ctx.replaying_startup_fork_db {
        return Ok(());
    }
    let block_timestamp_us = ctx
        .timing
        .slot_to_timestamp_us(block.signed_header.header.timestamp)
        .unwrap_or(i64::MAX);
    let now_us = ctx.clock_now();
    if !crate::producer::is_block_from_the_future(block_timestamp_us, now_us) {
        return Ok(());
    }
    ctx.telemetry.record_block_from_future_rejected();
    let err = BlockFromTheFutureError {
        block_num: block.block_num(),
        block_id,
        block_timestamp_us,
        now_us,
    };
    tracing::warn!("PROD   {err}");
    Err(err.into())
}

/// Records a watermark for `producer` when it is a local producer (PRR-041). Returns `false`
/// when the block is beyond `max_slot` and was not recorded.
fn note_producer_watermark<B: FinalizedBackend>(
    ctx: &mut WriterContext<B>,
    producer: Name,
    block_num: u32,
    slot: BlockSlot,
    qc_claim_slot: BlockSlot,
    max_slot: BlockSlot,
) -> bool {
    if !ctx.producer_names.contains(&producer) {
        return true;
    }
    let before = ctx.producer_watermarks.get(producer);
    if !ctx
        .producer_watermarks
        .consider(producer, block_num, slot, qc_claim_slot, max_slot)
    {
        return false;
    }
    if ctx.producer_watermarks.get(producer) != before {
        publish_producer_watermarks(ctx);
    }
    true
}

/// Records the watermark of a validated block (canonical apply or fork-tree insert) carrying a
/// local producer's name, bounded by Spring's 15 s clock skew so a far-future block can never
/// stop production (PRR-041). Never called with unvalidated data (pre-recovery, P2P receive,
/// vote or QC ingest).
fn record_validated_block_watermark<B: FinalizedBackend>(
    ctx: &mut WriterContext<B>,
    producer: Name,
    block_num: u32,
    slot: BlockSlot,
    qc_claim_slot: BlockSlot,
) {
    if !ctx.producer_names.contains(&producer) {
        return;
    }
    let max_slot = unix_us_to_slot(
        ctx.clock_now()
            .saturating_add(crate::producer::ALLOWED_CLOCK_SKEW_US),
        &ctx.timing,
    );
    if !note_producer_watermark(ctx, producer, block_num, slot, qc_claim_slot, max_slot) {
        ctx.telemetry.record_producer_watermark_unrecorded_future();
        tracing::warn!(
            "PROD   validated block #{block_num} of local producer \"{producer}\" at slot {} is more than 15 s in the future; not recorded as a watermark",
            slot.as_u32()
        );
    }
}

fn publish_producer_watermarks<B: FinalizedBackend>(ctx: &WriterContext<B>) {
    ctx.telemetry.set_producer_watermarks(
        ctx.producer_watermarks
            .entries()
            .into_iter()
            .map(|(producer, wm)| crate::monitor::ProducerWatermarkView {
                producer: producer.to_string(),
                block_num: wm.block_num,
                slot: wm.slot.as_u32(),
                qc_claim_slot: wm.qc_claim_slot.as_u32(),
            })
            .collect(),
    );
}

/// Fork-choice QC claim (`latest_qc_block_timestamp`) of a block built on `head_id`, attaching
/// `qc` when one is due: the newer of the head's claim and the QC target's timestamp.
fn prospective_qc_claim_slot<B: FinalizedBackend>(
    ctx: &WriterContext<B>,
    head_id: Checksum256,
    qc: Option<&antelope_primitives::Qc>,
) -> BlockSlot {
    let head_claim = ctx.ctrl.header_state().fork_choice_key().0;
    qc.and_then(|qc| ctx.fork_tree.find_ancestor_by_num(&head_id, qc.block_num))
        .map_or(head_claim, |target| head_claim.max(target.timestamp()))
}

/// Counts a refused production slot once per `(producer, slot, reason)`; returns `true` the
/// first time.
fn count_watermark_skip<B: FinalizedBackend>(
    ctx: &mut WriterContext<B>,
    producer: Name,
    target_slot: BlockSlot,
    reason: &'static str,
) -> bool {
    let key = (producer, target_slot, reason);
    if ctx.last_watermark_skip == Some(key) {
        return false;
    }
    ctx.last_watermark_skip = Some(key);
    ctx.telemetry
        .record_producer_watermark_skip(&producer.to_string(), reason);
    true
}

fn refuse_by_watermark<B: FinalizedBackend>(
    ctx: &mut WriterContext<B>,
    producer: Name,
    target_slot: BlockSlot,
    target_qc_claim_slot: BlockSlot,
    refusal: crate::producer::WatermarkRefusal,
) {
    count_watermark_skip(ctx, producer, target_slot, refusal.metric_label());
    if ctx.last_watermark_refusal_logged == Some((producer, refusal)) {
        return;
    }
    ctx.last_watermark_refusal_logged = Some((producer, refusal));
    let wm = refusal.watermark();
    let msg = match refusal {
        crate::producer::WatermarkRefusal::Slot(_) => format!(
            "Not producing block because \"{producer}\" signed a block at the next block time or later ({}) than the pending block time ({})",
            wm.slot.as_u32(),
            target_slot.as_u32()
        ),
        crate::producer::WatermarkRefusal::QcClaim(_) => format!(
            "Not producing block because \"{producer}\" signed a block claiming a newer QC (QC block slot {}) than the pending block at slot {} would claim ({})",
            wm.qc_claim_slot.as_u32(),
            target_slot.as_u32(),
            target_qc_claim_slot.as_u32()
        ),
    };
    tracing::error!("PROD   {msg}");
    ctx.telemetry.record_event("error", "producer", msg);
}

fn refuse_within_restart_ceiling<B: FinalizedBackend>(
    ctx: &mut WriterContext<B>,
    producer: Name,
    target_slot: BlockSlot,
    ceiling: BlockSlot,
) {
    count_watermark_skip(ctx, producer, target_slot, "restart_ceiling");
    if ctx.startup_ceiling_logged {
        return;
    }
    ctx.startup_ceiling_logged = true;
    let msg = format!(
        "Not producing block for {} (\"{producer}\"): within restart signing ceiling {}; slots this node may have signed before it restarted are never signed again",
        target_slot.as_u32(),
        ceiling.as_u32()
    );
    tracing::warn!("PROD   {msg}");
    ctx.telemetry.record_event("warn", "producer", msg);
}

/// Production timing telemetry for a wall-clock block (PRR-043): its lead (slot timestamp minus
/// release time, positive when released early as in Spring) and whether it started after its
/// deadline, so no candidate transaction could be packed.
fn record_produced_block_timing<B: FinalizedBackend>(
    ctx: &WriterContext<B>,
    slot: BlockSlot,
    start_us: i64,
    deadline_us: i64,
) {
    let released_us = ctx.clock_now();
    let lead_ms = ctx
        .timing
        .slot_to_timestamp_us(slot)
        .map_or(0, |ts| ts.saturating_sub(released_us) / 1_000);
    let started_past_deadline = start_us > deadline_us;
    ctx.telemetry
        .record_produced_block_timing(lead_ms, started_past_deadline);
    if started_past_deadline {
        // Counted in `antelope_produced_blocks_past_deadline_total`; per block only at debug.
        tracing::debug!(
            slot = slot.as_u32(),
            late_us = start_us - deadline_us,
            "PROD   block for slot {} started {} us after its production deadline; produced without candidate transactions",
            slot.as_u32(),
            start_us - deadline_us
        );
    }
}

fn produce_block_in_writer<B: FinalizedBackend>(
    ctx: &mut WriterContext<B>,
    explicit_slot: Option<BlockSlot>,
) -> Result<Option<ProducedBlockOutcome>> {
    ensure_writer_not_halted(ctx)?;
    // PRR-043: a fork switch deferred during our round runs as soon as production no longer
    // defers it (this runs every production tick).
    if ctx.deferred_fork_switch.is_some() {
        maybe_resolve_deferred_fork_switch(ctx);
        ensure_writer_not_halted(ctx)?;
    }
    if ctx.paused || ctx.producer_names.is_empty() || !ctx.ha_gate.is_signing_allowed_now() {
        if ctx.paused && explicit_slot.is_none() && !ctx.producer_names.is_empty() {
            publish_production_gate(ctx, Some("paused"));
        }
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
        if explicit_slot.is_none() {
            publish_production_gate(ctx, Some("max_reversible"));
        }
        maybe_finish_armed_drain_on_idle(ctx, explicit_slot);
        return Ok(None);
    }
    // Wall-clock gates (PRR-042): Spring stale production and `max-irreversible-block-age`.
    // Evaluated before slot selection so the gauge also holds between our slots; logged only
    // when one of our slots is due, as in Spring. Explicit-slot production bypasses them.
    let plan_now_us = ctx.clock_now();
    let wall_clock_gate = if explicit_slot.is_none() {
        let gate = wall_clock_production_gate(ctx, head.slot, plan_now_us);
        publish_production_gate(ctx, gate.map(ProductionGateReason::metric_label));
        gate
    } else {
        None
    };
    // PRR-043: Spring's production schedule. The pending block is `max(floor(now), head) + 1`,
    // started at its round start time and cut off at its anchored deadline.
    let (target_slot, wall_clock_deadline_us) = match explicit_slot {
        Some(slot) => (slot, None),
        None => match plan_wall_clock_production(
            plan_now_us,
            head.slot,
            &ctx.timing,
            ctx.produce_block_effort_us,
        )? {
            ProductionPlan::WaitUntil { .. } => {
                maybe_finish_armed_drain_on_idle(ctx, None);
                return Ok(None);
            }
            ProductionPlan::Produce {
                slot,
                deadline_unix_us,
            } => (slot, Some(deadline_unix_us)),
        },
    };
    if target_slot <= head.slot {
        maybe_finish_armed_drain_on_idle(ctx, explicit_slot);
        return Ok(None);
    }
    if explicit_slot.is_none()
        && ctx.ha_gate.is_managed()
        && !ctx.ha_production_floor.allows(
            ctx.ha_gate.current_epoch(),
            target_slot,
            plan_now_us,
            &ctx.timing,
        )
    {
        maybe_finish_armed_drain_on_idle(ctx, None);
        return Ok(None);
    }

    let scheduled = scheduled_producer_at(ctx.ctrl.header_state(), target_slot, &ctx.timing)
        .context("failed resolving scheduled producer for target slot")?;
    if !ctx.producer_names.contains(&scheduled) {
        maybe_finish_armed_drain_on_idle(ctx, explicit_slot);
        return Ok(None);
    }

    if let Some(reason) = wall_clock_gate {
        log_production_gate(ctx, reason, scheduled, target_slot, head.block_num);
        maybe_finish_armed_drain_on_idle(ctx, None);
        return Ok(None);
    }

    // PRR-041 restart ceiling: the production loop never signs a slot this node may have signed
    // before it restarted. Explicit-slot production (tooling, tests) is not affected.
    if explicit_slot.is_none()
        && let Some(ceiling) = ctx.startup_signed_slot_ceiling
    {
        if target_slot <= ceiling {
            refuse_within_restart_ceiling(ctx, scheduled, target_slot, ceiling);
            maybe_finish_armed_drain_on_idle(ctx, None);
            return Ok(None);
        }
        ctx.startup_signed_slot_ceiling = None;
    }

    // Spring `async_voting`: the votes on the committed blocks run on the finalizer worker.
    // Give the latest round a moment so this block's QC can include this node's own votes.
    await_local_votes_before_produce(ctx);
    let (qc, qc_proof) = match ctx.fork_tree.best_qc_for_parent_with_proof(&head.block_id) {
        Some((qc, proof)) => (Some(qc), proof),
        None => (None, None),
    };
    // PRR-041 (Spring `producer_watermarks`): never sign a second block for a slot this producer
    // already signed, or an earlier one, nor a block claiming an older QC than one it signed.
    let target_qc_claim_slot = prospective_qc_claim_slot(ctx, head.block_id, qc.as_ref());
    if let Err(refusal) =
        ctx.producer_watermarks
            .check(scheduled, target_slot, target_qc_claim_slot)
    {
        refuse_by_watermark(ctx, scheduled, target_slot, target_qc_claim_slot, refusal);
        maybe_finish_armed_drain_on_idle(ctx, explicit_slot);
        return Ok(None);
    }
    let slot_sec = (ctx
        .timing
        .slot_to_timestamp_us(target_slot)
        .unwrap_or_else(|_| ctx.clock_now())
        / 1_000_000) as u32;
    let (candidates, pre_recovered_txs) = ctx
        .mempool
        .snapshot_candidates_with_pre_recovered(512, slot_sec);
    if !pre_recovered_txs.is_empty() {
        ctx.fast_path_counters
            .prerecover_mempool_hints_supplied
            .fetch_add(pre_recovered_txs.len() as u64, Ordering::Relaxed);
    }

    let max_transaction_time_us = (ctx.runtime_options.max_transaction_time > 0)
        .then_some((ctx.runtime_options.max_transaction_time as u64).saturating_mul(1_000));
    let start_us = ctx.clock_now();
    let ProductionBudget {
        max_block_cpu_budget_us,
        production_deadline,
    } = wall_clock_deadline_us.map_or(ProductionBudget::UNBOUNDED, |deadline_us| {
        wall_clock_production_budget(deadline_us, start_us, Instant::now())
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
    // In `[ha_mesh]` mode the lease is checked again immediately before the block signature
    // (PRR-067): production can outlive the lease that was valid when it started. The core
    // signs before it commits the block, so a refusal leaves the chain state untouched.
    let gated_signer = HaGatedBlockSigner::new(&ctx.key_store, &ctx.ha_gate);
    let block_signer: &dyn antelope_crypto::BlockSigner = if ctx.ha_gate.is_managed() {
        &gated_signer
    } else {
        &ctx.key_store
    };
    let produced = match ctx.ctrl.produce_block_with_pre_recovered(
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
        block_signer,
        None,
    ) {
        Ok(produced) => produced,
        Err(err) if gated_signer.refused() => {
            tracing::info!(
                target: "ha_mesh",
                slot = target_slot.as_u32(),
                producer = %scheduled,
                epoch = ctx.ha_gate.current_epoch(),
                error = %err,
                "block not produced: the [ha_mesh] signing lease expired during production"
            );
            return Ok(None);
        }
        Err(err) => return Err(err.into()),
    };
    if let Some(deadline_us) = wall_clock_deadline_us {
        record_produced_block_timing(ctx, target_slot, start_us, deadline_us);
    }
    // Record the signature before anything that can still fail (PRR-041). Own blocks are never
    // bounded by the clock.
    let signed_qc_claim_slot = ctx.ctrl.header_state().fork_choice_key().0;
    note_producer_watermark(
        ctx,
        scheduled,
        produced.detailed.outcome.block_num,
        target_slot,
        signed_qc_claim_slot,
        BlockSlot::new(u32::MAX),
    );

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
    // The local vote on the block is deferred until after the reply (PRR-069).
    let (_, drained_votes) = record_canonical_block_side_effects(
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
    ctx.deferred_vote_gossip.extend(drained_votes);

    // A graceful drain or a coordinated HA handoff that ends with this block pauses the
    // finalizer (and revokes the HA gate) below. Cast the vote on this final block first, while
    // voting is still allowed, so the key still votes on it and, in `[ha_mesh]` mode, the
    // safety file handed to the successor already holds that vote. Only this one block's
    // reply waits for its vote (and for the votes queued before it).
    if (ctx.drain_state == ProducerDrainState::Armed || ctx.ha_handoff_armed.is_some())
        && is_last_block_of_round(target_slot, &ctx.timing)
    {
        run_deferred_local_votes(ctx);
        // Both branches below pause the finalizer: flush and pause once here, so a stuck
        // worker delays this reply by one flush timeout (plus one for a running round), not
        // two. They re-check the outcome and only report ready once no round can still sign.
        let _ = pause_local_finalizer_voting(ctx);
    }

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
    if is_last_block_of_round(target_slot, &ctx.timing)
        && let Some((target_id, min_quiet_seconds)) = ctx.ha_handoff_armed.clone()
    {
        complete_ha_handoff(ctx, target_id, min_quiet_seconds);
    }

    Ok(Some(produced))
}

fn build_producer_drain_status<B: FinalizedBackend>(
    ctx: &WriterContext<B>,
    explicit_now_slot: Option<BlockSlot>,
) -> ProducerDrainStatus {
    let now_slot = explicit_now_slot.unwrap_or_else(|| pending_block_slot_now(ctx));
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

/// Starts the drain exit: pauses production and local voting, then exits only once no vote
/// round can still sign (PRR-069, PRR-067). Otherwise the drain stays armed, so the status
/// keeps reporting `armed` instead of `exiting`, and the next idle production tick retries.
fn trigger_drain_exit<B: FinalizedBackend>(
    ctx: &mut WriterContext<B>,
    grace: Duration,
    reason: String,
) {
    if ctx.drain_state == ProducerDrainState::Exiting {
        return;
    }
    ctx.paused = true;
    let pause = pause_local_finalizer_voting(ctx);
    let was_armed = ctx.drain_state == ProducerDrainState::Armed;
    match drain_exit_after_pause(pause, &mut ctx.drain_state, &ctx.drain_trigger_tx, grace) {
        Ok(()) => {
            eprintln!("DRAIN  {reason}");
            ctx.telemetry.record_event("info", "producer", reason);
        }
        Err(err) if !was_armed => {
            let msg = format!("Graceful drain waiting before exit: {err}");
            eprintln!("DRAIN  {msg}");
            ctx.telemetry.record_event("warn", "producer", msg);
        }
        Err(_) => {}
    }
}

/// Moves a drain to `exiting` and signals the exit only if `pause` found no vote round still
/// running; otherwise keeps it `armed` so it is retried (PRR-069, PRR-067).
fn drain_exit_after_pause(
    pause: Result<(), FinalizerPauseNotQuiescent>,
    drain_state: &mut ProducerDrainState,
    drain_trigger_tx: &watch::Sender<Option<Duration>>,
    grace: Duration,
) -> Result<(), FinalizerPauseNotQuiescent> {
    match pause {
        Ok(()) => {
            *drain_state = ProducerDrainState::Exiting;
            let _ = drain_trigger_tx.send(Some(grace));
            Ok(())
        }
        Err(err) => {
            *drain_state = ProducerDrainState::Armed;
            Err(err)
        }
    }
}

/// Completes a coordinated `[ha_mesh]` handoff to `target_id`: pauses production and local
/// voting, and only once no vote round can still sign revokes the signing gate and signals the
/// HA service to hand the lease and `safety.dat` over (PRR-069, PRR-067). Otherwise the handoff
/// stays armed, and the next idle production tick retries.
fn complete_ha_handoff<B: FinalizedBackend>(
    ctx: &mut WriterContext<B>,
    target_id: String,
    min_quiet_seconds: u32,
) {
    ctx.paused = true;
    let pause = pause_local_finalizer_voting(ctx);
    let retry = ctx
        .ha_handoff_armed
        .as_ref()
        .is_some_and(|(armed, _)| *armed == target_id);
    if let Err(err) = signal_ha_handoff_ready(
        pause,
        &ctx.ha_gate,
        &mut ctx.ha_handoff_armed,
        &ctx.ha_handoff_ready_tx,
        target_id,
        min_quiet_seconds,
    ) && !retry
    {
        let msg = format!("coordinated handoff waiting: {err}");
        eprintln!("HA     {msg}");
        ctx.telemetry.record_event("warn", "ha_mesh", msg);
    }
}

/// Revokes the signing gate and signals the handoff to `target_id` as ready only if `pause`
/// found no vote round still running; otherwise leaves the gate alone, sends nothing and keeps
/// the handoff armed (PRR-069, PRR-067).
fn signal_ha_handoff_ready(
    pause: Result<(), FinalizerPauseNotQuiescent>,
    gate: &HaSigningGate,
    armed: &mut Option<(String, u32)>,
    ready_tx: &watch::Sender<Option<String>>,
    target_id: String,
    min_quiet_seconds: u32,
) -> Result<(), FinalizerPauseNotQuiescent> {
    match pause {
        Ok(()) => {
            gate.revoke();
            *armed = None;
            let _ = ready_tx.send(Some(target_id));
            Ok(())
        }
        Err(err) => {
            *armed = Some((target_id, min_quiet_seconds));
            Err(err)
        }
    }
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

    let now_slot = explicit_now_slot.unwrap_or_else(|| pending_block_slot_now(ctx));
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
        let now_slot = explicit_now_slot.unwrap_or_else(|| pending_block_slot_now(ctx));
        let window = compute_producer_window(
            ctx.ctrl.header_state(),
            &ctx.producer_names,
            now_slot,
            &ctx.timing,
        );
        if is_safe_to_drain_now(ctx.paused, &window, min_quiet_seconds, &ctx.timing) {
            let tid = target_id.clone();
            complete_ha_handoff(ctx, tid, min_quiet_seconds);
        }
    }
    if ctx.drain_state != ProducerDrainState::Armed {
        return;
    }
    let now_slot = explicit_now_slot.unwrap_or_else(|| pending_block_slot_now(ctx));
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
    keepalive_interval: Duration,
    writer: WriterClient,
    gossip: GossipHub,
    connected_peers: Arc<AtomicUsize>,
    peer_registry: Arc<PeerRegistry>,
    suppress_tx_gossip: bool,
    isolated_cidrs: Arc<Vec<IpCidr>>,
    telemetry: Arc<TelemetryHub>,
    votes: VoteProcessor,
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
            keepalive_interval,
            &writer,
            &gossip,
            &connected_peers,
            &peer_registry,
            suppress_tx_gossip,
            &isolated_cidrs,
            &telemetry,
            &votes,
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
/// Hands a vote the vote pool verified to the chain writer for aggregation (PRR-046). The
/// pool's "already verified" mark for the vote's finalizer stands only if the writer aggregated
/// the vote or already had it; if the writer failed, or the block left the fork tree between
/// verification and aggregation, the mark is rolled back so the next copy of the vote from any
/// peer is verified and aggregated instead of being dropped as a duplicate.
async fn hand_verified_vote_to_writer(
    writer: &WriterClient,
    telemetry: &TelemetryHub,
    verified: VerifiedVote,
) {
    match writer.ingest_vote(verified.vote().clone()).await {
        Ok(outcome) => {
            record_vote_telemetry(telemetry, &outcome);
            if matches!(
                outcome,
                ForkVoteOutcome::Accepted { .. } | ForkVoteOutcome::Duplicate
            ) {
                verified.commit();
            } else {
                tracing::debug!(
                    "Savanna vote on {} verified but not aggregated ({outcome:?}); a later copy will be verified again",
                    verified.vote().block_id
                );
            }
        }
        Err(e) => {
            tracing::debug!(
                "Savanna vote on {} verified but the chain writer did not take it: {e:#}",
                verified.vote().block_id
            );
        }
    }
}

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

enum OutboundControlMsg {
    SyncRequest {
        start: u32,
        end: u32,
    },
    SendHandshake(ChainHeadInfo),
    TimeReply(TimeMessage),
    /// Sends a `notice_message` or `request_message` answering a re-handshake (Spring
    /// `sync_manager::recv_handshake` cases 2 and 4).
    Message(NetMessage),
    /// Sends a `go_away_message` and stops writing (the session is closing, PRR-051).
    GoAway(GoAwayReason),
}

/// Out-of-order block buffer byte budget per outbound session, in maximum-size frames (PRR-051).
const OUTBOUND_PENDING_BUDGET_FRAMES: usize = 4;

/// How far past `synced_to` an out-of-order block may be buffered while no sync range is in
/// flight (live gossip), in blocks (PRR-051).
const OUTBOUND_PENDING_LIVE_WINDOW: u32 = 32;

/// Consecutive unusable blocks after which an outbound peer is disconnected (PRR-051): unlinkable
/// blocks at the sync cursor, or blocks outside every range we requested that could not be
/// buffered. Any accepted block resets the count, like Spring `block_status_monitor`.
const MAX_CONSECUTIVE_REJECTED_BLOCKS: u32 = 32;

/// Byte budget of one outbound session's out-of-order buffer: a few maximum-size blocks.
fn outbound_pending_byte_budget(max_frame_bytes: usize) -> usize {
    max_frame_bytes.saturating_mul(OUTBOUND_PENDING_BUDGET_FRAMES)
}

/// Last block number an outbound session may buffer out of order (PRR-051): the end of the sync
/// range in flight, or [`OUTBOUND_PENDING_LIVE_WINDOW`] blocks past `synced_to` while none is.
/// Never more than one sync batch ahead.
fn outbound_pending_window_end(synced_to: u32, inflight_end: u32, batch_size: u32) -> u32 {
    let ahead = if inflight_end > synced_to {
        inflight_end - synced_to
    } else {
        OUTBOUND_PENDING_LIVE_WINDOW
    };
    synced_to.saturating_add(ahead.min(batch_size.max(OUTBOUND_PENDING_LIVE_WINDOW)))
}

/// Result of offering a block to [`OutboundPendingBlocks::insert`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PendingInsert {
    /// Buffered until the blocks before it are applied.
    Buffered,
    /// A block with this number is already buffered (the first one is kept).
    AlreadyBuffered,
    /// Not in `(synced_to + 1, window_end]`.
    OutsideWindow,
    /// Buffering it would exceed the byte or block budget.
    OverBudget,
}

/// Out-of-order blocks one outbound sync session holds until the blocks before them are applied
/// (PRR-051). Bounded by bytes, by count, and by a block-number window around the sync cursor;
/// the shared [`PeerRegistry`] gauge tracks the bytes held across sessions.
struct OutboundPendingBlocks {
    blocks: BTreeMap<u32, Vec<u8>>,
    bytes: usize,
    max_bytes: usize,
    max_blocks: usize,
    registry: Arc<PeerRegistry>,
}

impl OutboundPendingBlocks {
    fn new(max_bytes: usize, max_blocks: usize, registry: Arc<PeerRegistry>) -> Self {
        Self {
            blocks: BTreeMap::new(),
            bytes: 0,
            max_bytes,
            max_blocks,
            registry,
        }
    }

    /// Buffers `raw` as block `bnum` if it lies in `(synced_to + 1, window_end]` and fits the
    /// budgets. Block `synced_to + 1` is never buffered: it is applied (or rejected) directly.
    fn insert(
        &mut self,
        bnum: u32,
        raw: Vec<u8>,
        synced_to: u32,
        window_end: u32,
    ) -> PendingInsert {
        if bnum <= synced_to.saturating_add(1) || bnum > window_end {
            return PendingInsert::OutsideWindow;
        }
        if self.blocks.contains_key(&bnum) {
            return PendingInsert::AlreadyBuffered;
        }
        if self.blocks.len() >= self.max_blocks
            || self.bytes.saturating_add(raw.len()) > self.max_bytes
        {
            return PendingInsert::OverBudget;
        }
        self.bytes = self.bytes.saturating_add(raw.len());
        self.registry.add_outbound_pending_bytes(raw.len());
        self.blocks.insert(bnum, raw);
        PendingInsert::Buffered
    }

    /// Removes and returns buffered block `bnum`.
    fn take(&mut self, bnum: u32) -> Option<Vec<u8>> {
        let raw = self.blocks.remove(&bnum)?;
        self.release(raw.len());
        Some(raw)
    }

    /// Drops every buffered block at or below `synced_to` (already applied or superseded).
    fn prune_through(&mut self, synced_to: u32) {
        let keep = self.blocks.split_off(&synced_to.saturating_add(1));
        let stale = std::mem::replace(&mut self.blocks, keep);
        let freed: usize = stale.values().map(Vec::len).sum();
        self.release(freed);
    }

    fn clear(&mut self) {
        self.blocks.clear();
        let freed = self.bytes;
        self.release(freed);
    }

    fn release(&mut self, bytes: usize) {
        self.bytes = self.bytes.saturating_sub(bytes);
        self.registry.sub_outbound_pending_bytes(bytes);
    }

    #[cfg(test)]
    fn bytes(&self) -> usize {
        self.bytes
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.blocks.len()
    }
}

impl Drop for OutboundPendingBlocks {
    fn drop(&mut self) {
        self.clear();
    }
}

/// Consecutive unusable blocks from one outbound peer (PRR-051), mirroring Spring
/// `block_status_monitor`: an accepted block resets it, and reaching
/// [`MAX_CONSECUTIVE_REJECTED_BLOCKS`] closes the connection.
#[derive(Debug, Default)]
struct OutboundBlockStatus {
    consecutive_rejected: u32,
}

impl OutboundBlockStatus {
    fn accepted(&mut self) {
        self.consecutive_rejected = 0;
    }

    /// Records one rejected block; returns `true` once the peer must be disconnected.
    fn rejected(&mut self) -> bool {
        self.consecutive_rejected = self.consecutive_rejected.saturating_add(1);
        self.consecutive_rejected >= MAX_CONSECUTIVE_REJECTED_BLOCKS
    }

    const fn consecutive(&self) -> u32 {
        self.consecutive_rejected
    }
}

/// Resets an outbound session's solicited range with its sync window (PRR-051): returns the new
/// `(requested_hi, cancelled_hi)`. Nothing is requested any more, and what was requested
/// becomes cancelled (still solicited until a block from the peer is accepted again, see
/// [`is_solicited_block`]).
const fn reset_requested_range(requested_hi: u32, cancelled_hi: u32) -> (u32, u32) {
    let cancelled = if requested_hi > cancelled_hi {
        requested_hi
    } else {
        cancelled_hi
    };
    (0, cancelled)
}

/// `true` when block `bnum` belongs to a range requested from the peer: the current one
/// (`requested_hi`) or one cancelled by the last window reset and not yet superseded
/// (`cancelled_hi`). Unsolicited blocks that cannot be used count against the peer.
const fn is_solicited_block(bnum: u32, requested_hi: u32, cancelled_hi: u32) -> bool {
    bnum <= requested_hi || bnum <= cancelled_hi
}

/// Decodes a `packed_transaction` received from a peer and returns it with its canonical
/// `fc::raw` re-encoding, which is what gets relayed: like Spring, which re-packs the
/// transaction it unpacked, wire bytes that used non-canonical encodings (or carried trailing
/// bytes) are never forwarded as received.
fn decode_canonical_packed_transaction(raw: &[u8]) -> Option<(PackedTransaction, Vec<u8>)> {
    let packed = PackedTransaction::from_fc_bytes(raw).ok()?;
    let canonical = packed.to_fc_bytes().ok()?;
    Some((packed, canonical))
}

/// Completes once `shutdown_rx` reports shutdown (or its sender is gone).
async fn wait_for_shutdown(shutdown_rx: &mut watch::Receiver<bool>) {
    loop {
        if *shutdown_rx.borrow() {
            return;
        }
        if shutdown_rx.changed().await.is_err() {
            return;
        }
    }
}

/// `true` when a block apply failed for a local reason, not because of anything the peer sent:
/// our own chain writer is unavailable (stopped or halted), a local or capacity failure
/// ([`LocalApplyError`]), or a failure recording an already committed block
/// ([`PostCommitSideEffectError`], PRR-069).
fn is_local_writer_failure(err: &anyhow::Error) -> bool {
    err.downcast_ref::<WriterUnavailableError>().is_some()
        || err.downcast_ref::<LocalApplyError>().is_some()
        || err.downcast_ref::<PostCommitSideEffectError>().is_some()
        || err.chain().any(|cause| {
            cause.is::<WriterUnavailableError>()
                || cause.is::<LocalApplyError>()
                || cause.is::<PostCommitSideEffectError>()
        })
}

/// A block of a side branch failed while the chain writer executed the branch for a fork switch.
/// The branch's headers (producer, signature, QC, `transaction_mroot`, features) were validated
/// when it was added to the fork tree, so this is an execution-class failure (PRR-051).
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub(crate) struct BranchExecutionError(String);

/// How a peer block the chain writer rejected (not stale, not local, not unlinkable) is held
/// against the connection that sent it (PRR-051), following Spring `net_plugin`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BlockRejectionClass {
    /// A failure of the checks Spring's `controller::accept_block` makes before the block enters
    /// the fork database (scheduled producer, producer signature, `transaction_mroot`, QC claim
    /// and QC signature): the connection is closed at once (`closing_mode::immediately`).
    Header,
    /// The block passed those checks and failed afterwards, while its transactions were
    /// executed. Spring has already relayed such a block before applying it, so an honest peer
    /// can send one: it only counts in the peer's rejected-block window
    /// (`block_status_monitor`), like an unusable block.
    Execution,
}

/// Classifies a rejected peer block (PRR-051). `header_checks` is the result of re-running the
/// header checks on the block against the head it was applied on
/// ([`WriterClient::recheck_rejected_block_header`]); `None` when they could not run. Only a
/// block whose header was fully verified, or a side-branch block that failed during a fork
/// switch, is execution-class; QC and finality failures (Spring `invalid_qc_claim`) and anything
/// undecided stay header-class.
fn block_rejection_class(
    err: &anyhow::Error,
    header_checks: Option<Result<HeaderPrecheck, String>>,
) -> BlockRejectionClass {
    // PRR-041: Spring's `block_from_the_future` check runs before `accept_block` and closes the
    // connection at once, whatever the header checks say.
    if err
        .chain()
        .any(|cause| cause.is::<BlockFromTheFutureError>())
    {
        return BlockRejectionClass::Header;
    }
    if err.chain().any(|cause| cause.is::<BranchExecutionError>()) {
        return BlockRejectionClass::Execution;
    }
    if err.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<ChainError>(),
            Some(ChainError::Finality(_))
        )
    }) {
        return BlockRejectionClass::Header;
    }
    match header_checks {
        Some(Ok(HeaderPrecheck::Verified)) => BlockRejectionClass::Execution,
        _ => BlockRejectionClass::Header,
    }
}

/// Classifies a failed apply of buffered block `bnum` (PRR-051): a block that fails the header
/// checks disconnects the peer at once (Spring `closing_mode::immediately`); an unlinkable one,
/// or one that failed execution after its header checks passed (`header_checks`, see
/// [`block_rejection_class`]), counts toward [`MAX_CONSECUTIVE_REJECTED_BLOCKS`]; a local
/// failure is not held against it, nor is a stale block at or below LIB `lib` (Spring ignores
/// blocks at or below its fork database root).
fn classify_outbound_block_rejection(
    err: &anyhow::Error,
    bnum: u32,
    lib: u32,
    status: &mut OutboundBlockStatus,
    registry: &PeerRegistry,
    header_checks: impl FnOnce() -> Option<Result<HeaderPrecheck, String>>,
) -> Option<(GoAwayReason, String)> {
    if bnum <= lib || is_local_writer_failure(err) {
        return None;
    }
    if err.downcast_ref::<UnlinkableBlockError>().is_none() {
        return match block_rejection_class(err, header_checks()) {
            BlockRejectionClass::Header => Some((
                GoAwayReason::Validation,
                format!("buffered block #{bnum} failed validation: {err:#}"),
            )),
            BlockRejectionClass::Execution => {
                registry.record_peer_block_execution_rejected();
                status.rejected().then(|| {
                    (
                        GoAwayReason::Validation,
                        format!(
                            "{} consecutive unusable blocks, last buffered #{bnum} failed execution: {err:#}",
                            status.consecutive()
                        ),
                    )
                })
            }
        };
    }
    status.rejected().then(|| {
        (
            GoAwayReason::Unlinkable,
            format!(
                "{} consecutive unusable blocks, last buffered #{bnum} unlinkable",
                status.consecutive()
            ),
        )
    })
}

/// An outbound peer was disconnected for sending an invalid block or too many unusable ones
/// (PRR-051).
#[derive(Debug, thiserror::Error)]
#[error("outbound peer {peer} disconnected ({reason:?}): {detail}")]
struct OutboundPeerMisbehavior {
    peer: String,
    reason: GoAwayReason,
    detail: String,
}

/// An outbound peer was disconnected for sending an invalid Savanna vote, a vote from a key
/// outside the finalizer policy, or too many votes (PRR-046). No `go_away_message` is sent.
#[derive(Debug, thiserror::Error)]
#[error("outbound peer {peer} disconnected for invalid Savanna votes ({reason:?})")]
struct OutboundPeerVoteMisbehavior {
    peer: String,
    reason: GoAwayReason,
}

/// The chain writer cannot take the command (its thread stopped, or it halted after a fatal
/// block log or state commit failure). Typed so P2P sessions do not blame the peer whose block
/// was being applied (PRR-051).
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub(crate) struct WriterUnavailableError(String);

/// A block apply failed for a local or capacity reason (non-canonical fork tree budget full,
/// local fork-switch preconditions, recording an already validated block), not because the
/// block is invalid. Typed so P2P sessions do not blame the peer that sent it (PRR-051); Spring
/// closes a connection immediately only when the block itself fails validation.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub(crate) struct LocalApplyError(pub(crate) String);

/// The block is already committed to the chain controller, but recording one of its side
/// effects (fork tree, block log, state commit, fork database, snapshot) failed. Our failure,
/// never the peer's (PRR-069): P2P sessions must not penalise the sender for it.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub(crate) struct PostCommitSideEffectError(pub(crate) String);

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
    keepalive_interval: Duration,
    writer: &WriterClient,
    gossip: &GossipHub,
    connected_peers: &Arc<AtomicUsize>,
    peer_registry: &Arc<PeerRegistry>,
    suppress_tx_gossip: bool,
    isolated_cidrs: &[IpCidr],
    telemetry: &Arc<TelemetryHub>,
    votes: &VoteProcessor,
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
    if !handshake_is_valid(&peer_hs) {
        // Spring `connection::is_valid` (`go_away(fatal_other)`, then close): the advertised
        // LIB is never recorded, so it cannot hold this node in LIB catch-up (no vote relay).
        peer_registry.record_invalid_handshake();
        let _ = client.send_go_away(GoAwayReason::FatalOther, timeout).await;
        bail!(
            "peer {peer_addr} sent an invalid handshake: fork_db_root #{} above fork_db_head #{}",
            peer_hs.fork_db_root_num,
            peer_hs.fork_db_head_num
        );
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
    // Spring never syncs from a transaction-only (`:trx`) connection and ignores its
    // `sync_request_message`s (`is_blocks_connection`). Re-evaluated on every re-handshake.
    let blocks_connection = Arc::new(AtomicBool::new(!is_transactions_only_address(
        &peer_hs.p2p_address,
    )));
    let suppress_outbound_tx = suppress_tx_gossip
        || peer_hs.p2p_address.contains(":blk")
        || peer_ip.is_some_and(|ip| isolated_cidrs.iter().any(|cidr| cidr.contains(ip)));
    let _peer_guard = ConnectedPeerGuard::acquire(connected_peers);
    telemetry.peer_connected(
        peer_addr,
        peer_hs.fork_db_head_num,
        peer_hs.fork_db_root_num,
    );
    telemetry.peer_rtt(peer_addr, hs_t0.elapsed().as_millis() as u64);

    let peer_head_initial = peer_hs.fork_db_head_num;
    let mut inflight_end: u32 = 0;
    // Head and time of the last handshake this session sent in answer to a re-handshake (Spring
    // `populate_handshake` throttle, see `rehandshake_reply`), starting with the initial one.
    let mut last_handshake_sent = Some((head.head_block_id, Instant::now()));

    let peer_sock_addr = client
        .peer_socket_addr()
        .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
    let (mut rx_half, mut tx_half) = client.into_split();
    let (ctrl_tx, mut ctrl_rx) = tokio_mpsc::channel::<OutboundControlMsg>(64);
    // PRR-046: the vote pool closes this session on an invalid vote, an unknown finalizer key
    // or too many queued votes (Spring `on_voted` -> `close(false)`, no `go_away_message`).
    // PRR-049: the gossip broadcaster closes it through the same handle when its consensus
    // queue is full.
    let (vote_control, mut vote_close_rx) = InboundPeerControl::with_close_receiver();
    // PRR-049: per-peer bounded priority queues in the shared registry, as for inbound peers:
    // blocks and votes are never dropped in favour of transactions, and a full consensus queue
    // disconnects the session (it reconnects and resyncs) instead of silently skipping frames.
    let outbound_peer_id = outbound_node_guard.token();
    // Byte-weighted, as for inbound peers.
    let (consensus_tx, mut consensus_rx) = PeerQueue::channel(
        DEFAULT_PEER_CONSENSUS_QUEUE,
        DEFAULT_PEER_CONSENSUS_QUEUE_BYTES,
    );
    let (txq_tx, mut txq_rx) =
        PeerQueue::channel(DEFAULT_PEER_TX_QUEUE, DEFAULT_PEER_TX_QUEUE_BYTES);
    let (sync_tx, mut sync_rx) =
        PeerQueue::channel(DEFAULT_PEER_SYNC_QUEUE, DEFAULT_PEER_SYNC_QUEUE_BYTES);
    outbound_node_guard.attach_queues(
        peer_sock_addr,
        consensus_tx,
        txq_tx,
        PeerGossipPolicy {
            suppress_tx_gossip: suppress_outbound_tx,
        },
        vote_control.clone(),
        blocks_connection.load(Ordering::Acquire),
    );
    // PRR-049: serve the peer's `sync_request_message` / `request_message` exactly as the
    // listener does for inbound peers (Spring serves every connection regardless of direction).
    let sync_server = PeerSyncServer::spawn(
        Arc::clone(&writer.provider) as Arc<dyn BlockProvider>,
        sync_tx,
        max_frame_bytes,
        vote_control.clone(),
        local_node_id,
    );
    sync_server.set_blocks_connection(blocks_connection.load(Ordering::Acquire));
    sync_server.set_peer_fork_db_root(peer_hs.fork_db_root_num);
    // PRR-046: the peer's LIB decides whether we are syncing from it (no vote relay meanwhile).
    peer_registry.note_peer_fork_db_root(
        outbound_peer_id,
        blocks_connection
            .load(Ordering::Acquire)
            .then_some(peer_hs.fork_db_root_num),
    );
    let vote_peer = VotePeer::outbound(peer_addr, outbound_peer_id, vote_control.clone());
    let mut tx_shutdown = shutdown_rx.clone();

    // Spring `sync_manager::recv_handshake` on the peer's first handshake, as on listener
    // connections: a peer behind us gets the case 2 `last_irr_catch_up` or case 4 `catch_up`
    // notice (plus the 4.1 request) right after our handshake, which is already on the wire. A
    // Spring peer only starts LIB catch-up from us on that notice. The writer task serves the
    // control queue ahead of the block, sync and transaction queues.
    if blocks_connection.load(Ordering::Acquire) {
        let reply = rehandshake_reply(
            writer.provider.head_info(),
            &peer_hs,
            BlockProvider::earliest_available_block_num(writer.provider.as_ref()),
            min_blocks_distance(keepalive_interval),
            last_handshake_sent,
            Instant::now(),
            || sync_server.block_on_fork(&peer_hs.fork_db_head_id).0,
        );
        for msg in reply.into_sync_messages() {
            // The control queue is empty and far larger than the two messages.
            let _ = ctrl_tx.try_send(OutboundControlMsg::Message(msg));
        }
    }

    let cur_head_initial = writer.provider.head_info().head_block_num;
    if cur_head_initial < peer_head_initial && blocks_connection.load(Ordering::Acquire) {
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
    let (writer_dead_tx, mut writer_dead_rx) = oneshot::channel::<()>();
    let mut writer_task = tokio::spawn(async move {
        // Spring `p2p-keepalive-interval-ms`: a `time_message` ping every keepalive interval keeps
        // the peer's heartbeat check (twice its own interval) satisfied, and the peer's replies
        // keep ours satisfied whatever its own interval is.
        let mut keepalive_tick = tokio::time::interval(keepalive_interval);
        keepalive_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Consume the immediate 0ms tick; the first keepalive fires after one interval.
        keepalive_tick.tick().await;
        let (mut consensus_open, mut sync_open, mut tx_open) = (true, true, true);
        loop {
            // Biased: control replies first, then blocks and votes, then blocks served for the
            // peer's sync requests, then transactions (PRR-049).
            tokio::select! {
                biased;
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
                    Some(OutboundControlMsg::Message(msg)) => {
                        if tx_half.send_message(&msg, timeout).await.is_err() {
                            break;
                        }
                    }
                    Some(OutboundControlMsg::GoAway(reason)) => {
                        let _ = tx_half
                            .send_message(
                                &NetMessage::GoAway(GoAwayMessage {
                                    reason,
                                    node_id: local_node_id,
                                }),
                                timeout,
                            )
                            .await;
                        break;
                    }
                    None => break,
                },
                frame = consensus_rx.recv(), if consensus_open => match frame {
                    Some(frame) => {
                        if tx_half.send_raw_frame(frame.as_bytes(), timeout).await.is_err() {
                            break;
                        }
                    }
                    None => consensus_open = false,
                },
                frame = sync_rx.recv(), if sync_open => match frame {
                    Some(frame) => {
                        if tx_half.send_raw_frame(frame.as_bytes(), timeout).await.is_err() {
                            break;
                        }
                    }
                    None => sync_open = false,
                },
                frame = txq_rx.recv(), if tx_open => match frame {
                    Some(frame) => {
                        if tx_half.send_raw_frame(frame.as_bytes(), timeout).await.is_err() {
                            break;
                        }
                    }
                    None => tx_open = false,
                },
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
            /// `None` for a block already at or below LIB when it was read (stale, PRR-051),
            /// or one that failed the header pre-check (PRR-047).
            pre_pending: Option<Box<PreRecoverPending>>,
            /// In-flight slot of the first copy of this block (PRR-047), released after apply.
            in_flight: Option<InFlightToken>,
            /// Why the block failed the PRR-047 header pre-check, if it did.
            header_rejection: Option<String>,
            /// Inbound byte budget held by the block until it is processed (PRR-050).
            charge: Option<InboundCharge>,
        },
        PeerHeadUpdated {
            peer_head: u32,
            trigger_sync: bool,
        },
        /// The peer re-handshaked as transaction-only: cancel the range in flight (PRR-048).
        SyncStopped,
        TimeoutTick,
        /// Periodic check, independent of reads, that the sync range in flight is progressing:
        /// a peer that keeps the socket busy (pings) never lets a read time out.
        StallCheck,
    }

    let (apply_tx, mut apply_rx) =
        tokio_mpsc::channel::<OutboundApplyItem>(P2P_BLOCK_PIPELINE_DEPTH);
    let (apply_err_tx, mut apply_err_rx) = oneshot::channel::<anyhow::Error>();
    let apply_writer = writer.clone();
    let apply_gossip = gossip.clone();
    let apply_ctrl_tx = ctrl_tx.clone();
    let apply_peer_addr = peer_addr.to_owned();
    let apply_registry = Arc::clone(peer_registry);
    let apply_blocks_connection = Arc::clone(&blocks_connection);
    let mut apply_shutdown = shutdown_rx.clone();
    let apply_task = tokio::spawn(async move {
        let mut peer_head = peer_head_initial;
        // PRR-051: out-of-order blocks are buffered only inside the sync window and within a byte
        // budget of a few maximum-size frames, never 1024 arbitrary frames per peer.
        let mut pending = OutboundPendingBlocks::new(
            outbound_pending_byte_budget(max_frame_bytes),
            MAX_OUTBOUND_PENDING_BLOCKS,
            Arc::clone(&apply_registry),
        );
        let mut block_status = OutboundBlockStatus::default();
        // Highest block of the ranges requested from this peer since the sync window was last
        // reset: blocks up to it were solicited, so not buffering one is never held against the
        // peer. Reset with the window (recovery from LIB, or leaving a stale recovery).
        let mut requested_hi = inflight_end;
        // Highest block of the ranges cancelled by the last window reset. The peer may already
        // have queued blocks of a cancelled range, so they stay solicited until the next block
        // from it is accepted (it serves in order, so none of them follows that one).
        let mut cancelled_hi: u32 = 0;
        // Lowest solicited block that was dropped (over the byte budget): once everything below it
        // is applied the range is requested again, since the peer will not resend it on its own.
        let mut refetch_from: Option<u32> = None;
        // Highest block of the branch this session syncs from the peer. Normally our head; while
        // `recovering`, the peer's branch is a side branch of our fork tree (our reversible head is
        // on another fork), so the cursor follows the blocks we add to that branch, not our head.
        let mut synced_to = apply_writer.provider.head_info().head_block_num;
        let mut recovering = false;
        // Spring `sync_wait` / `sync_timeout`: when the range in flight was requested or last
        // advanced by a block from this peer, and the highest block of it the peer delivered.
        // A peer that advertises a high head and LIB but never serves the range is closed after
        // `SYNC_RESPONSE_TIMEOUT` (Spring `close(true)`), which also drops its LIB from the
        // known peer LIB (no vote relay while it counts) and recovers a request lost to a full
        // control queue.
        let mut range_progress_at = Instant::now();
        let mut delivered_hi: u32 = 0;
        let mut stall_check = tokio::time::interval(OUTBOUND_SYNC_STALL_CHECK);
        stall_check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let err_res: Result<()> = loop {
            // Biased: blocks already received are always processed before a stall check, so a
            // slow chain writer is never mistaken for a peer that does not serve.
            let item = tokio::select! {
                biased;
                changed = apply_shutdown.changed() => {
                    if changed.is_err() || *apply_shutdown.borrow() {
                        break Ok(());
                    }
                    continue;
                }
                it = apply_rx.recv() => match it {
                    Some(v) => v,
                    None => break Ok(()),
                },
                _ = stall_check.tick() => OutboundApplyItem::StallCheck,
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
                refetch_from = None;
                pending.clear();
                (requested_hi, cancelled_hi) = reset_requested_range(requested_hi, cancelled_hi);
            }
            // Other sessions may have moved our head past buffered blocks; they are stale now.
            pending.prune_through(synced_to);
            match item {
                OutboundApplyItem::Block {
                    bnum,
                    relay,
                    pre_pending,
                    mut in_flight,
                    header_rejection,
                    charge,
                } => {
                    if bnum > peer_head {
                        peer_head = bnum;
                    }
                    let synced_before = synced_to;
                    let mut misbehavior: Option<(GoAwayReason, String)> = None;
                    // Spring `net_plugin` ignores a block at or below its fork database root
                    // ("received block less than froot"): it is stale, not misbehavior, never
                    // counted by `block_status_monitor` and never buffered. Another session (or
                    // this peer's slower relay) already moved LIB past it.
                    let header_rejection =
                        header_rejection.filter(|_| bnum > loop_info.lib_block_num);
                    let apply_res = match pre_pending {
                        _ if header_rejection.is_some() => {
                            // PRR-047: the block extends our head but is not signed by the
                            // scheduled producer; Spring closes the connection immediately.
                            misbehavior = Some((
                                GoAwayReason::Validation,
                                format!(
                                    "block #{bnum} failed the header pre-check: {}",
                                    header_rejection.as_deref().unwrap_or_default()
                                ),
                            ));
                            None
                        }
                        Some(pre_pending) if bnum > loop_info.lib_block_num => {
                            // PRR-047: a deferred block gets its header pre-check now, and a
                            // duplicate whose in-flight copy is done is admitted again.
                            match apply_writer
                                .resolve_peer_block_at_turn(*pre_pending, &mut in_flight)
                                .await
                            {
                                TurnDispatch::Apply(pending) | TurnDispatch::Known(pending) => {
                                    let (raw, parsed_block, pre_recovered) = pending.finish().await;
                                    Some(
                                        apply_writer
                                            .apply_pre_recovered_block(
                                                raw,
                                                parsed_block,
                                                pre_recovered,
                                            )
                                            .await,
                                    )
                                }
                                TurnDispatch::Invalid(reason) => {
                                    apply_registry.record_peer_block_header_rejected();
                                    misbehavior = Some((
                                        GoAwayReason::Validation,
                                        format!(
                                            "block #{bnum} failed the header pre-check: {reason}"
                                        ),
                                    ));
                                    None
                                }
                                TurnDispatch::Skip => None,
                            }
                        }
                        _ => {
                            tracing::debug!(
                                "P2P    outbound peer {apply_peer_addr} sent block #{bnum} at or below LIB #{}; ignoring",
                                loop_info.lib_block_num
                            );
                            apply_registry.record_stale_block_ignored();
                            None
                        }
                    };
                    // The writer has replied (and recorded the block if it accepted it): release
                    // the in-flight slot now (PRR-047), before the buffered blocks below are
                    // drained. Another pipeline may be waiting for it while holding the next
                    // block this drain would apply.
                    drop(in_flight);
                    match apply_res {
                        None => {}
                        Some(Ok(res)) => {
                            block_status.accepted();
                            cancelled_hi = 0;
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
                            // Sync progress is a block from this peer that the chain accepted
                            // and that moved our cursor or is past every block it delivered
                            // before: re-sending a block we already have never counts.
                            if synced_to > synced_before || bnum > delivered_hi {
                                delivered_hi = delivered_hi.max(bnum);
                                range_progress_at = Instant::now();
                            }
                            while let Some(buf) = pending.take(synced_to.saturating_add(1)) {
                                let pnum = synced_to.saturating_add(1);
                                let r2 = buf.clone();
                                // PRR-047: the same admission checks as a block received in
                                // order, before any pre-recovery.
                                match apply_writer.apply_buffered_peer_block(buf).await {
                                    BufferedBlockApply::Skipped => break,
                                    BufferedBlockApply::HeaderRejected(reason) => {
                                        apply_registry.record_peer_block_header_rejected();
                                        misbehavior = Some((
                                            GoAwayReason::Validation,
                                            format!(
                                                "buffered block #{pnum} failed the header pre-check: {reason}"
                                            ),
                                        ));
                                        break;
                                    }
                                    BufferedBlockApply::Applied(Ok(r_res)) => {
                                        block_status.accepted();
                                        cancelled_hi = 0;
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
                                    }
                                    BufferedBlockApply::Applied(Err(e)) => {
                                        misbehavior = classify_outbound_block_rejection(
                                            &e,
                                            pnum,
                                            apply_writer.provider.head_info().lib_block_num,
                                            &mut block_status,
                                            &apply_registry,
                                            || apply_writer.recheck_rejected_block_header(&r2),
                                        );
                                        break;
                                    }
                                }
                            }
                            pending.prune_through(synced_to);
                        }
                        Some(Err(e)) => {
                            // LIB may have moved past `bnum` while it was being applied (the
                            // fork tree drops everything below LIB, so the block is unlinkable
                            // now): stale, exactly like the check above.
                            let lib_now = apply_writer.provider.head_info().lib_block_num;
                            if bnum <= lib_now {
                                tracing::debug!(
                                    "P2P    outbound peer {apply_peer_addr} block #{bnum} is at or below LIB #{lib_now}; ignoring"
                                );
                                apply_registry.record_stale_block_ignored();
                            } else if is_local_writer_failure(&e) {
                                // Our own chain writer is unavailable, or a local/capacity
                                // failure: not the peer's fault.
                                tracing::warn!(
                                    "P2P    outbound peer {apply_peer_addr} block #{bnum} not applied for a local reason: {e:#}"
                                );
                            } else if e.downcast_ref::<UnlinkableBlockError>().is_none() {
                                match block_rejection_class(
                                    &e,
                                    apply_writer.recheck_rejected_block_header(&relay),
                                ) {
                                    // Spring `net_plugin` closes the connection immediately on a
                                    // block that fails `accept_block` (`closing_mode::immediately`).
                                    BlockRejectionClass::Header => {
                                        misbehavior = Some((
                                            GoAwayReason::Validation,
                                            format!("block #{bnum} failed validation: {e:#}"),
                                        ));
                                    }
                                    // PRR-051: its header checks passed; an execution failure is
                                    // only counted, as Spring's `block_status_monitor` does.
                                    BlockRejectionClass::Execution => {
                                        apply_registry.record_peer_block_execution_rejected();
                                        tracing::warn!(
                                            "P2P    outbound peer {apply_peer_addr} block #{bnum} passed the header checks but failed execution: {e:#}"
                                        );
                                        if block_status.rejected() {
                                            misbehavior = Some((
                                                GoAwayReason::Validation,
                                                format!(
                                                    "{} consecutive unusable blocks, last #{bnum} failed execution: {e:#}",
                                                    block_status.consecutive()
                                                ),
                                            ));
                                        }
                                    }
                                }
                            } else if bnum > synced_to.saturating_add(1) {
                                let window_end = outbound_pending_window_end(
                                    synced_to,
                                    inflight_end,
                                    batch_size,
                                );
                                match pending.insert(bnum, relay, synced_to, window_end) {
                                    PendingInsert::Buffered | PendingInsert::AlreadyBuffered => {}
                                    rejected => {
                                        apply_registry.record_outbound_pending_drop();
                                        let solicited =
                                            is_solicited_block(bnum, requested_hi, cancelled_hi);
                                        if solicited
                                            && matches!(rejected, PendingInsert::OverBudget)
                                            && bnum <= inflight_end
                                        {
                                            refetch_from =
                                                Some(refetch_from.map_or(bnum, |r| r.min(bnum)));
                                        }
                                        if !solicited && block_status.rejected() {
                                            misbehavior = Some((
                                                GoAwayReason::Unlinkable,
                                                format!(
                                                    "{} consecutive unusable blocks, last #{bnum} outside the requested range (synced_to=#{synced_to}, requested up to #{requested_hi})",
                                                    block_status.consecutive()
                                                ),
                                            ));
                                        }
                                    }
                                }
                            } else {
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
                                    refetch_from = None;
                                    pending.clear();
                                    (requested_hi, cancelled_hi) =
                                        reset_requested_range(requested_hi, cancelled_hi);
                                }
                                // A block at or below LIB is stale, never held against the peer.
                                if bnum > lib && block_status.rejected() {
                                    misbehavior = Some((
                                        GoAwayReason::Unlinkable,
                                        format!(
                                            "{} consecutive unusable blocks, last unlinkable #{bnum} (synced_to=#{synced_to})",
                                            block_status.consecutive()
                                        ),
                                    ));
                                }
                            }
                        }
                    }

                    // The block is done with: release its share of the inbound budget (PRR-050).
                    drop(charge);

                    if let Some((reason, detail)) = misbehavior {
                        tracing::warn!(
                            "P2P    outbound peer {apply_peer_addr} disconnected ({reason:?}): {detail}"
                        );
                        apply_registry.record_misbehavior_disconnect();
                        // Best effort: tell the peer why (Spring logs the reason and closes).
                        let _ = apply_ctrl_tx.try_send(OutboundControlMsg::GoAway(reason));
                        break Err(OutboundPeerMisbehavior {
                            peer: apply_peer_addr.clone(),
                            reason,
                            detail,
                        }
                        .into());
                    }

                    if let Some(gap) = refetch_from
                        && synced_to.saturating_add(1) >= gap
                    {
                        // Everything below the dropped block is applied: cancel the range still in
                        // progress and request again from `synced_to + 1` below.
                        refetch_from = None;
                        if inflight_end > 0 {
                            if apply_ctrl_tx
                                .send(OutboundControlMsg::SyncRequest { start: 0, end: 0 })
                                .await
                                .is_err()
                            {
                                break Err(anyhow!(
                                    "outbound peer {apply_peer_addr} control channel closed"
                                ));
                            }
                            inflight_end = 0;
                        }
                    }

                    let cur_info = apply_writer.provider.head_info();
                    let may_sync = apply_blocks_connection.load(Ordering::Acquire);
                    if synced_to >= inflight_end {
                        if synced_to < peer_head && may_sync {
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
                            requested_hi = requested_hi.max(end);
                            range_progress_at = Instant::now();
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
                    if trigger_sync
                        && synced_to >= inflight_end
                        && synced_to < peer_head
                        && apply_blocks_connection.load(Ordering::Acquire)
                    {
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
                        requested_hi = requested_hi.max(end);
                        range_progress_at = Instant::now();
                    }
                }
                OutboundApplyItem::SyncStopped => {
                    if inflight_end > 0 {
                        if apply_ctrl_tx
                            .send(OutboundControlMsg::SyncRequest { start: 0, end: 0 })
                            .await
                            .is_err()
                        {
                            break Err(anyhow!(
                                "outbound peer {apply_peer_addr} control channel closed"
                            ));
                        }
                        inflight_end = 0;
                    }
                    refetch_from = None;
                    pending.clear();
                    (requested_hi, cancelled_hi) =
                        reset_requested_range(requested_hi, cancelled_hi);
                }
                OutboundApplyItem::StallCheck | OutboundApplyItem::TimeoutTick
                    if inflight_end > synced_to
                        && apply_blocks_connection.load(Ordering::Acquire)
                        && range_progress_at.elapsed() >= SYNC_RESPONSE_TIMEOUT =>
                {
                    // Spring `sync_timeout`: `sync_reassign_fetch`, then `close(true)` without a
                    // `go_away_message`. Ending the session unregisters the peer, so its LIB no
                    // longer keeps this node in LIB catch-up, and the reconnect loop dials again.
                    apply_registry.record_outbound_sync_stall();
                    tracing::warn!(
                        "P2P    outbound peer {apply_peer_addr} delivered nothing of sync range up to #{inflight_end} for {}s (synced to #{synced_to}); closing the session",
                        SYNC_RESPONSE_TIMEOUT.as_secs()
                    );
                    break Err(anyhow!(
                        "outbound peer {apply_peer_addr} sync range up to #{inflight_end} stalled (synced to #{synced_to})"
                    ));
                }
                OutboundApplyItem::StallCheck => {}
                OutboundApplyItem::TimeoutTick => {
                    if synced_to < peer_head
                        && synced_to >= inflight_end
                        && apply_blocks_connection.load(Ordering::Acquire)
                    {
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
                        requested_hi = requested_hi.max(end);
                        range_progress_at = Instant::now();
                    }
                }
            }
        };
        if let Err(e) = err_res {
            let _ = apply_err_tx.send(e);
        }
    });

    let mut outbound_speculative_head: Option<Arc<SavannaBlockHeaderState>> = None;
    // PRR-048: Spring closes a connection that sent nothing for its heartbeat timeout
    // (`2 * p2p-keepalive-interval-ms`); so do we.
    let idle_timeout = idle_timeout_for_keepalive(keepalive_interval);
    // Reads wake at least this often so the heartbeat timeout is checked on time.
    let read_timeout = timeout.min(idle_timeout);
    let mut last_msg_at = Instant::now();
    // PRR-050: `signed_block` frames from this operator-configured peer are decoded under the
    // same byte reservation and decode-slot discipline as frames from listener connections.
    let session_budget = SessionInboundBudget::new(peer_registry);
    // Transactions execute on the chain writer, after signature recovery: a separate task, so
    // the read loop never waits for them and the blocks and votes the peer sends after a
    // transaction are read at once (Spring hands transactions to the chain asynchronously and
    // keeps reading). Every queued transaction holds its share of the transaction sub-budget
    // (PRR-050), so the queue is byte-bounded; a transaction that does not fit is dropped and
    // counted, never waited for.
    let (session_trx_tx, mut session_trx_rx) =
        tokio_mpsc::unbounded_channel::<(Vec<u8>, InboundCharge)>();
    let trx_writer = writer.clone();
    let trx_gossip = gossip.clone();
    let session_trx_task = tokio::spawn(async move {
        while let Some((raw_payload, charge)) = session_trx_rx.recv().await {
            if let Some((packed, canonical)) = decode_canonical_packed_transaction(&raw_payload)
                && let Ok((_, true)) = trx_writer.push_transaction_async(packed, false).await
            {
                trx_gossip.broadcast_packed_transaction_except(
                    canonical,
                    None,
                    Some(outbound_peer_id),
                );
            }
            drop(charge);
        }
    });
    let read_res: Result<()> = loop {
        let raw_payload = tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break Ok(());
                }
                continue;
            }
            _ = &mut writer_dead_rx => {
                // A misbehavior disconnect makes the writer exit right after it sends the
                // `go_away`; report the apply task's typed error if it is (about to be) there,
                // so the reconnect loop sees `OutboundPeerMisbehavior` (PRR-051).
                match tokio::time::timeout(Duration::from_millis(100), &mut apply_err_rx).await {
                    Ok(Ok(err)) => break Err(err),
                    _ => break Err(anyhow!("outbound peer {peer_addr} writer task exited")),
                }
            }
            apply_err = &mut apply_err_rx => {
                match apply_err {
                    Ok(err) => break Err(err),
                    Err(_) => break Err(anyhow!("outbound peer {peer_addr} apply task exited")),
                }
            }
            changed = vote_close_rx.changed() => {
                let reason = if changed.is_ok() { *vote_close_rx.borrow_and_update() } else { None };
                if let Some(reason) = reason {
                    if vote_control.close_cause() == PeerCloseCause::SyncUnavailable {
                        // PRR-049: the sync serving task already sent `go_away(benign_other)`
                        // after the blocks it could serve (Spring `enqueue_sync_block`).
                        break Err(anyhow!(
                            "outbound peer {peer_addr} requested blocks we do not have; closed after go_away(benign_other)"
                        ));
                    }
                    if vote_control.close_cause() == PeerCloseCause::InvalidRequest {
                        // Spring `handle_message(request_message)` closes without a go_away.
                        peer_registry.record_misbehavior_disconnect();
                        break Err(anyhow!(
                            "outbound peer {peer_addr} sent an invalid request_message; closing"
                        ));
                    }
                    if vote_control.close_cause() == PeerCloseCause::ConsensusLag {
                        // PRR-049: counted and logged by the broadcaster. Reconnecting resyncs
                        // the peer from our head instead of leaving it with a silent gap.
                        break Err(anyhow!(
                            "outbound peer {peer_addr} fell behind on blocks and votes; reconnecting to resync"
                        ));
                    }
                    // The vote pool already logged why; Spring sends no go_away here.
                    peer_registry.record_misbehavior_disconnect();
                    break Err(OutboundPeerVoteMisbehavior {
                        peer: peer_addr.to_owned(),
                        reason,
                    }
                    .into());
                }
                continue;
            }
            m = rx_half.recv_frame_payload(read_timeout) => match m {
                Ok(payload) => {
                    last_msg_at = Instant::now();
                    payload
                }
                Err(P2pError::Timeout(_)) => {
                    if last_msg_at.elapsed() >= idle_timeout {
                        peer_registry.record_idle_timeout();
                        tracing::info!(
                            "P2P    outbound peer {peer_addr} sent nothing for {} ms; reconnecting (heartbeat timeout)",
                            idle_timeout.as_millis()
                        );
                        break Err(anyhow!("outbound peer {peer_addr} heartbeat timeout"));
                    }
                    if apply_tx.send(OutboundApplyItem::TimeoutTick).await.is_err() {
                        break Err(anyhow!("outbound peer {peer_addr} apply pipeline closed"));
                    }
                    continue;
                }
                Err(e) => break Err(e.into()),
            }
        };

        // The body starts after the tag as it was actually encoded (never at a fixed offset).
        let peeked = NetMessage::peek_payload_tag(&raw_payload);
        let tag_len = peeked.map_or(0, |(_, len)| len);
        // PRR-050: reserve the worst-case decoded weight and a decode slot before decoding a
        // block; reading this socket waits meanwhile (backpressure).
        let mut block_admission = None;
        if matches!(peeked, Some((7, _)))
            && let Some((_, bnum)) =
                crate::p2p::peek_signed_block_header(raw_payload.get(tag_len..).unwrap_or_default())
            && bnum <= writer.provider.head_info().lib_block_num
        {
            // A block at or below LIB, from its header alone (Spring "received block less than
            // froot"): never decoded, reserved or pre-recovered. It still goes to the apply
            // task, in order, for the sync range bookkeeping (PRR-051).
            telemetry.peer_block_received(
                peer_addr,
                bnum,
                raw_payload.len().saturating_sub(tag_len),
            );
            if apply_tx
                .send(OutboundApplyItem::Block {
                    bnum,
                    relay: Vec::new(),
                    pre_pending: None,
                    in_flight: None,
                    header_rejection: None,
                    charge: None,
                })
                .await
                .is_err()
            {
                break Err(anyhow!("outbound peer {peer_addr} apply pipeline closed"));
            }
            continue;
        }
        if matches!(peeked, Some((7, _))) {
            let admitted = tokio::select! {
                a = session_budget.admit_block_decode(raw_payload.len()) => a,
                () = wait_for_shutdown(shutdown_rx) => None,
            };
            match admitted {
                Some(a) => block_admission = Some(a),
                None => break Ok(()),
            }
        }
        let msg = match NetMessage::decode_payload(&raw_payload) {
            Ok(msg) => msg,
            Err(e) => break Err(P2pError::from(e).into()),
        };

        match msg {
            NetMessage::SignedBlock(sb) => {
                let bnum = sb.block_num();
                let raw_len = raw_payload.len().saturating_sub(tag_len);
                // Held until the apply task is done with the block (PRR-050).
                let charge = block_admission
                    .take()
                    .map(|admission| admission.decoded(raw_payload.len(), &sb));
                telemetry.peer_block_received(peer_addr, bnum, raw_len);
                // Like Spring `net_plugin` ("received block less than froot"), a block at or below
                // LIB is stale: skip its signature/QC pre-recovery and relay copy. It still goes
                // to the apply task (in order) so the sync range bookkeeping sees it (PRR-051).
                let mut in_flight = None;
                let mut header_rejection = None;
                let (relay, pre_pending) = if bnum <= writer.provider.head_info().lib_block_num {
                    (Vec::new(), None)
                } else {
                    // Store and relay the canonical encoding of what was decoded (Spring
                    // re-packs the block it unpacked), never non-canonical wire bytes.
                    let raw = match crate::p2p::canonical_signed_block_bytes(
                        raw_payload.get(tag_len..).unwrap_or_default(),
                        &sb,
                    ) {
                        Ok((canonical, differed)) => {
                            if differed {
                                peer_registry.record_noncanonical_block_frame();
                            }
                            canonical
                        }
                        Err(e) => {
                            break Err(anyhow!(
                                "outbound peer {peer_addr} block #{bnum} cannot be re-encoded: {e}"
                            ));
                        }
                    };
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
                    // PRR-047: cheap admission checks first. Only the first copy of a linkable
                    // block that passes the header pre-check launches off-thread
                    // `PreRecoveryPool` work (before the FIFO apply consumer, so blocks
                    // `N+1..N+8` overlap with the writer applying block `N`). Duplicates and
                    // unlinkable blocks still go to the apply task, without pre-recovery, so
                    // the sync-range bookkeeping and the PRR-051 out-of-order buffer see them.
                    let pending = match parsed {
                        Some(sb) => match writer.dispatch_peer_block(
                            raw,
                            sb,
                            Some(&mut outbound_speculative_head),
                        ) {
                            PeerBlockDispatch::Stale => None,
                            PeerBlockDispatch::Known(p) | PeerBlockDispatch::Duplicate(p) => {
                                peer_registry.record_peer_block_duplicate_skipped();
                                Some(p)
                            }
                            PeerBlockDispatch::Unlinkable(p) => Some(p),
                            PeerBlockDispatch::Invalid(reason) => {
                                peer_registry.record_peer_block_header_rejected();
                                header_rejection = Some(reason);
                                None
                            }
                            PeerBlockDispatch::Admitted(p, token) => {
                                in_flight = Some(token);
                                Some(p)
                            }
                            // Its parent is still in flight and its header did not verify
                            // against it: checked against our head at its turn (PRR-047).
                            PeerBlockDispatch::Deferred(raw, sb, token) => {
                                in_flight = Some(token);
                                Some(PreRecoverPending::Unchecked {
                                    raw_signed_block: raw,
                                    parsed_block: sb,
                                })
                            }
                        },
                        None => Some(PreRecoverPending::Ready {
                            raw_signed_block: raw,
                            parsed_block: None,
                            pre_recovered: None,
                        }),
                    };
                    (relay, pending.map(Box::new))
                };
                if apply_tx
                    .send(OutboundApplyItem::Block {
                        bnum,
                        relay,
                        pre_pending,
                        in_flight,
                        header_rejection,
                        charge,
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
                if !handshake_is_valid(&hs) {
                    // Spring `connection::is_valid` on every handshake: `go_away(fatal_other)`,
                    // then close. Its LIB is not recorded; ending the session forgets the one
                    // recorded from the previous handshake.
                    peer_registry.record_invalid_handshake();
                    peer_registry.note_peer_fork_db_root(outbound_peer_id, None);
                    let _ = ctrl_tx.try_send(OutboundControlMsg::GoAway(GoAwayReason::FatalOther));
                    break Err(OutboundPeerMisbehavior {
                        peer: peer_addr.to_owned(),
                        reason: GoAwayReason::FatalOther,
                        detail: format!(
                            "invalid re-handshake: fork_db_root #{} above fork_db_head #{}",
                            hs.fork_db_root_num, hs.fork_db_head_num
                        ),
                    }
                    .into());
                }
                if !outbound_node_guard.rebind(hs.node_id) {
                    break Err(anyhow!(
                        "peer {peer_addr} re-handshake duplicate node_id {}",
                        hs.node_id
                    ));
                }
                if hs.p2p_address.contains(":blk") {
                    peer_registry.tighten_tx_suppression(outbound_peer_id);
                }
                // A re-handshake may switch the connection between transaction-only and blocks
                // (PRR-048): stop or resume syncing from it and serving its block requests.
                let blocks = !is_transactions_only_address(&hs.p2p_address);
                sync_server.set_blocks_connection(blocks);
                sync_server.set_peer_fork_db_root(hs.fork_db_root_num);
                // Spring sends blocks and votes to block connections only.
                peer_registry.set_blocks_connection(outbound_peer_id, blocks);
                peer_registry.note_peer_fork_db_root(
                    outbound_peer_id,
                    blocks.then_some(hs.fork_db_root_num),
                );
                if blocks_connection.swap(blocks, Ordering::AcqRel)
                    && !blocks
                    && apply_tx.send(OutboundApplyItem::SyncStopped).await.is_err()
                {
                    break Err(anyhow!("outbound peer {peer_addr} apply pipeline closed"));
                }
                telemetry.peer_handshake_updated(
                    peer_addr,
                    hs.fork_db_head_num,
                    hs.fork_db_root_num,
                );
                // Spring `sync_manager::recv_handshake`, as on listener connections: our
                // handshake when we are behind the peer's LIB (case 1, throttled), a
                // `notice_message` when the peer is behind us (cases 2 and 4).
                if blocks {
                    let ours = writer.provider.head_info();
                    let reply = rehandshake_reply(
                        ours,
                        &hs,
                        BlockProvider::earliest_available_block_num(writer.provider.as_ref()),
                        min_blocks_distance(keepalive_interval),
                        last_handshake_sent,
                        Instant::now(),
                        || sync_server.block_on_fork(&hs.fork_db_head_id).0,
                    );
                    let controls = match reply {
                        RehandshakeReply::Nothing => Vec::new(),
                        RehandshakeReply::Handshake => {
                            last_handshake_sent = Some((ours.head_block_id, Instant::now()));
                            vec![OutboundControlMsg::SendHandshake(ours)]
                        }
                        reply @ (RehandshakeReply::Notice(..) | RehandshakeReply::Request(_)) => {
                            reply
                                .into_sync_messages()
                                .into_iter()
                                .map(OutboundControlMsg::Message)
                                .collect()
                        }
                    };
                    for control in controls {
                        // Best effort, like the writer's other replies: a full control queue
                        // only drops this answer.
                        if let Err(tokio_mpsc::error::TrySendError::Closed(_)) =
                            ctrl_tx.try_send(control)
                        {
                            break;
                        }
                    }
                }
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
                // Never awaited here (see `session_trx_task`).
                if let Some(charge) = session_budget.try_reserve_tx(raw_payload.len()) {
                    let _ = session_trx_tx.send((
                        raw_payload.get(tag_len..).unwrap_or_default().to_vec(),
                        charge,
                    ));
                }
            }
            NetMessage::Vote(vote) => {
                // PRR-046: verified off the chain writer; relayed only once verified. No inbound
                // vote sub-budget charge here: outbound peers are operator-configured, and their
                // queued votes are still bounded by the vote processor's per-connection quota.
                let _ = votes.submit(&vote_peer, vote, None);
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
            // PRR-049: serve the peer's sync requests on outbound sessions too, with the same
            // routine as the listener. Spring closes a sync source that answers nothing within
            // `resp_expected_period`, so ignoring them would make it drop us every few seconds.
            NetMessage::SyncRequest(sr) => sync_server.sync_request(sr),
            NetMessage::Request(req) => sync_server.request(&req),
            NetMessage::Notice(notice) => {
                // Spring announces its head with a catch-up notice: sync from it if it is ahead.
                if let Some(head) = notice_peer_head(&notice)
                    && apply_tx
                        .send(OutboundApplyItem::PeerHeadUpdated {
                            peer_head: head,
                            trigger_sync: true,
                        })
                        .await
                        .is_err()
                {
                    break Err(anyhow!("outbound peer {peer_addr} apply pipeline closed"));
                }
            }
            NetMessage::BlockNack { .. }
            | NetMessage::BlockNotice { .. }
            | NetMessage::GossipBpPeers { .. }
            | NetMessage::TransactionNotice { .. } => {}
        }
    };

    drop(sync_server);
    drop(session_trx_tx);
    session_trx_task.abort();
    drop(apply_tx);
    if *shutdown_rx.borrow() {
        apply_task.abort();
    }
    let _ = apply_task.await;
    drop(ctrl_tx);
    // A misbehavior disconnect queued a `go_away_message`; give the writer a moment to send it
    // (it exits right after) before tearing the connection down.
    let mut writer_finished = false;
    if read_res
        .as_ref()
        .err()
        .is_some_and(|e| e.downcast_ref::<OutboundPeerMisbehavior>().is_some())
    {
        writer_finished =
            tokio::time::timeout(timeout.min(Duration::from_secs(1)), &mut writer_task)
                .await
                .is_ok();
    }
    if !writer_finished {
        writer_task.abort();
        let _ = writer_task.await;
    }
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
            p2p_keepalive_interval: crate::p2p_server::DEFAULT_KEEPALIVE_INTERVAL,
            vote_threads: usize::from(crate::config::DEFAULT_VOTE_THREADS),
        };

        // `get_accounts_by_authorizers` is opt-in (Spring `enable-account-queries`, PRR-044).
        let handle = NodeRuntime::start_with_producer(
            cfg,
            ProducerNodeConfig {
                enable_account_queries: true,
                ..ProducerNodeConfig::default()
            },
        )
        .await
        .expect("start NodeRuntime");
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
        // Past the sync notices sent after the handshake (Spring `recv_handshake`).
        let m1 = loop {
            match p2p_client
                .recv_message(Duration::from_secs(5))
                .await
                .expect("recv 458494129")
            {
                NetMessage::Notice(_) | NetMessage::Request(_) => {}
                msg => break msg,
            }
        };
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

        // PRR-044: the endpoint answers 503 until the authorizer index is seeded, then serves
        // every query from the index without any chain writer work.
        let seed_deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let resp = http
                .post(format!("{base_url}/v1/chain/get_accounts_by_authorizers"))
                .json(&json!({ "keys": [bp_alcor_key] }))
                .send()
                .await
                .expect("get_accounts_by_authorizers while seeding");
            if resp.status() == reqwest::StatusCode::OK {
                break;
            }
            assert_eq!(
                resp.status(),
                reqwest::StatusCode::SERVICE_UNAVAILABLE,
                "only 503 is expected while the index seeds"
            );
            assert!(
                Instant::now() < seed_deadline,
                "account query index never became ready"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let query_lane_executed = || {
            handle
                .writer
                .api_queue
                .metrics()
                .snapshot()
                .lane(ApiLane::Query)
                .executed
        };
        let executed_before = query_lane_executed();
        let mut concurrent = tokio::task::JoinSet::new();
        for _ in 0..16 {
            let http = http.clone();
            let url = format!("{base_url}/v1/chain/get_accounts_by_authorizers");
            let body = json!({ "accounts": [{ "actor": "eosio" }], "keys": [bp_alcor_key] });
            concurrent.spawn(async move { http.post(url).json(&body).send().await });
        }
        while let Some(resp) = concurrent.join_next().await {
            assert_eq!(
                resp.expect("query task")
                    .expect("concurrent get_accounts_by_authorizers")
                    .status(),
                reqwest::StatusCode::OK
            );
        }
        assert_eq!(
            query_lane_executed(),
            executed_before,
            "get_accounts_by_authorizers must not queue chain writer work"
        );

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
            p2p_keepalive_interval: crate::p2p_server::DEFAULT_KEEPALIVE_INTERVAL,
            vote_threads: usize::from(crate::config::DEFAULT_VOTE_THREADS),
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
            p2p_keepalive_interval: crate::p2p_server::DEFAULT_KEEPALIVE_INTERVAL,
            vote_threads: usize::from(crate::config::DEFAULT_VOTE_THREADS),
        };

        let handle = NodeRuntime::start(boot_cfg.clone())
            .await
            .expect("start runtime with ship_dir + P2P isolation");

        // Verify shared PeerRegistry deduplicates inbound connections against an outbound reservation
        // AND enforces configured `p2p_tx_isolated_peers` on loopback inbound peers.
        let p2p_addr = handle.p2p_local_addr().expect("p2p addr");
        let registry = handle.peer_registry();
        // Lower than our own `node_id`, so under Spring's duplicate tie-break (PRR-048) an
        // inbound connection to a node we already reach outbound is the duplicate.
        let mut low_id = [0u8; 32];
        low_id[31] = 0xAB;
        let peer_node_id = Checksum256::from_bytes(low_id);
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
        // PRR-061: the initial full-state chain_state entry at the snapshot head #458,494,128
        // comes first.
        assert_eq!(disk_stats.total_block_count, 3);
        assert_eq!(disk_stats.begin_block_num, 458_494_128);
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
        // fails startup fast with an actionable error instead of silently bricking SHiP. PRR-074:
        // `--reset-from-snapshot` keeps the SHiP history, so it still refuses; only
        // `--delete-state-history` wipes it.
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
            p2p_keepalive_interval: crate::p2p_server::DEFAULT_KEEPALIVE_INTERVAL,
            vote_threads: usize::from(crate::config::DEFAULT_VOTE_THREADS),
        };
        let gap_err = match NodeRuntime::start(gapped_cfg.clone()).await {
            Ok(_) => panic!("non-contiguous ship_dir behind base_head must fail startup"),
            Err(err) => err,
        };
        let gap_msg = format!("{gap_err:#}");
        assert!(
            gap_msg.contains("non-contiguous gap")
                && gap_msg
                    .contains("--snapshot <snapshot at or below #458494100> --reset-from-snapshot")
                && gap_msg.contains("--delete-state-history"),
            "unexpected gapped ship_dir error: {gap_msg}"
        );

        let mut reset_gapped_cfg = gapped_cfg;
        reset_gapped_cfg.reset_from_snapshot = true;
        let reset_msg = match NodeRuntime::start(reset_gapped_cfg.clone()).await {
            Ok(_) => panic!("--reset-from-snapshot keeps the SHiP history, so the gap remains"),
            Err(err) => format!("{err:#}"),
        };
        assert!(reset_msg.contains("non-contiguous gap"), "{reset_msg}");
        let recovered = NodeRuntime::start_with_storage_options(
            reset_gapped_cfg,
            NodeStorageConfig {
                ship_delete_state_history: true,
                ..NodeStorageConfig::legacy_default()
            },
        )
        .await
        .expect("--delete-state-history must wipe the stale gapped ship_dir");
        recovered
            .apply_raw_block(raw_blocks[0].clone())
            .await
            .expect("apply block #458494129 after resetting gapped ship_dir");
        let st = recovered
            .ship_archive()
            .expect("ship archive")
            .disk_stats()
            .expect("disk stats");
        // PRR-061: the rebuilt history starts with a new initial full-state entry at #458,494,128.
        assert_eq!(st.total_block_count, 2);
        assert_eq!(st.begin_block_num, 458_494_128);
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
                p2p_keepalive_interval: crate::p2p_server::DEFAULT_KEEPALIVE_INTERVAL,
                vote_threads: usize::from(crate::config::DEFAULT_VOTE_THREADS),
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
                p2p_keepalive_interval: crate::p2p_server::DEFAULT_KEEPALIVE_INTERVAL,
                vote_threads: usize::from(crate::config::DEFAULT_VOTE_THREADS),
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

    pub(super) fn test_config(data_dir: PathBuf, backend: ReplayBackendKind) -> NodeRuntimeConfig {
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
            p2p_keepalive_interval: crate::p2p_server::DEFAULT_KEEPALIVE_INTERVAL,
            vote_threads: usize::from(crate::config::DEFAULT_VOTE_THREADS),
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

    #[test]
    fn prr043_wall_clock_production_budget_uses_spring_deadline_and_no_cpu_clamp() {
        let timing = TimingSpec {
            block_interval_ms: 500,
            epoch_ms: 946_684_800_000,
            blocks_per_round: 12,
        };
        let effort = crate::producer::default_produce_block_cpu_effort_us(&timing);
        let last = BlockSlot::new(1_200_000_011); // last block of a round
        let ts_last = timing.slot_to_timestamp_us(last).unwrap();
        let deadline =
            crate::producer::calculate_producing_block_deadline_us(&timing, effort, last).unwrap();
        assert_eq!(deadline, ts_last - 450_000);
        let now = Instant::now();

        // Spring start of the last block (= deadline of the previous one): a full effort window,
        // and core keeps the chain max_block_cpu_usage (no node-side CPU clamp).
        let spring_start = deadline - effort;
        let budget = wall_clock_production_budget(deadline, spring_start, now);
        assert_eq!(budget.max_block_cpu_budget_us, None);
        assert_eq!(
            budget.production_deadline,
            Some(now + Duration::from_micros(462_500))
        );
        // A late start shrinks the block: the deadline stays anchored to the round.
        let late = wall_clock_production_budget(deadline, spring_start + 300_000, now);
        assert_eq!(
            late.production_deadline,
            Some(now + Duration::from_micros(162_500))
        );
        // A start past the deadline gets no candidate window; the block is still produced.
        let overdue = wall_clock_production_budget(deadline, deadline + 1_000, now);
        assert_eq!(overdue.production_deadline, Some(now));

        // Explicit-slot production keeps no cutoff at all.
        assert_eq!(ProductionBudget::UNBOUNDED.production_deadline, None);
        assert_eq!(ProductionBudget::UNBOUNDED.max_block_cpu_budget_us, None);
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

#[cfg(test)]
mod prr050_prr051_p2p_tests {
    use super::*;
    use crate::p2p::{HandshakeMessage, IdListMode, NetMessage};
    use crate::replay::read_blocks_file;
    use antelope_primitives::{BlockHeader, Extension, Name, SignedBlockHeader, WireSignature};
    use std::net::{IpAddr, Ipv4Addr};
    use std::str::FromStr;
    use tempfile::TempDir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    pub(super) const FAKE_IO: Duration = Duration::from_secs(20);

    fn registry() -> Arc<PeerRegistry> {
        Arc::new(PeerRegistry::new())
    }

    #[test]
    fn prr051_pending_buffer_is_window_byte_and_count_bounded() {
        let reg = registry();
        let mut pending = OutboundPendingBlocks::new(1_000, 4, Arc::clone(&reg));
        // `synced_to + 1` is applied directly, never buffered; nor anything past the window.
        assert_eq!(
            pending.insert(101, vec![0; 10], 100, 116),
            PendingInsert::OutsideWindow
        );
        assert_eq!(
            pending.insert(117, vec![0; 10], 100, 116),
            PendingInsert::OutsideWindow
        );
        assert_eq!(
            pending.insert(100, vec![0; 10], 100, 116),
            PendingInsert::OutsideWindow
        );
        // In-window blocks are buffered until the byte budget is used up.
        assert_eq!(
            pending.insert(103, vec![3; 400], 100, 116),
            PendingInsert::Buffered
        );
        assert_eq!(
            pending.insert(102, vec![2; 400], 100, 116),
            PendingInsert::Buffered
        );
        assert_eq!(
            pending.insert(102, vec![9; 10], 100, 116),
            PendingInsert::AlreadyBuffered
        );
        assert_eq!(
            pending.insert(104, vec![4; 400], 100, 116),
            PendingInsert::OverBudget
        );
        assert_eq!(
            pending.insert(105, vec![5; 100], 100, 116),
            PendingInsert::Buffered
        );
        assert_eq!(
            pending.insert(106, vec![6; 50], 100, 116),
            PendingInsert::Buffered
        );
        // Count cap.
        assert_eq!(
            pending.insert(107, vec![7; 1], 100, 116),
            PendingInsert::OverBudget
        );
        assert_eq!(pending.bytes(), 950);
        assert_eq!(reg.stats().outbound_pending_bytes, 950);
        assert_eq!(reg.stats().outbound_pending_bytes_peak, 950);

        // Honest out-of-order delivery inside the window drains in order once the gap fills.
        assert_eq!(pending.take(101), None);
        assert_eq!(pending.take(102), Some(vec![2; 400]));
        assert_eq!(pending.take(103), Some(vec![3; 400]));
        assert_eq!(pending.take(104), None);
        assert_eq!(reg.stats().outbound_pending_bytes, 150);

        // Blocks at or below the cursor are pruned; dropping the buffer releases the gauge.
        pending.prune_through(105);
        assert_eq!(pending.len(), 1);
        assert_eq!(reg.stats().outbound_pending_bytes, 50);
        drop(pending);
        assert_eq!(reg.stats().outbound_pending_bytes, 0);
        assert_eq!(reg.stats().outbound_pending_bytes_peak, 950);
    }

    #[test]
    fn prr051_window_follows_the_requested_range_and_never_runs_far_ahead() {
        // Sync range in flight: window ends at the requested end.
        assert_eq!(outbound_pending_window_end(100, 116, 16), 116);
        assert_eq!(outbound_pending_window_end(100, 350, 250), 350);
        // Live gossip (no range in flight): a short window past the cursor.
        assert_eq!(
            outbound_pending_window_end(100, 0, 250),
            100 + OUTBOUND_PENDING_LIVE_WINDOW
        );
        // Never further ahead than one batch even if `inflight_end` is stale-high.
        assert_eq!(outbound_pending_window_end(100, 5_000, 250), 350);
        assert_eq!(
            outbound_pending_byte_budget(8 * 1024 * 1024),
            32 * 1024 * 1024
        );
    }

    #[test]
    fn prr051_block_status_disconnects_after_consecutive_rejections_only() {
        let reg = registry();
        let mut status = OutboundBlockStatus::default();
        for _ in 1..MAX_CONSECUTIVE_REJECTED_BLOCKS {
            assert!(!status.rejected());
        }
        status.accepted();
        for _ in 1..MAX_CONSECUTIVE_REJECTED_BLOCKS {
            assert!(!status.rejected());
        }
        assert!(status.rejected());

        // A local writer failure is never blamed on the peer; validation failures are.
        let mut status = OutboundBlockStatus::default();
        let local: anyhow::Error =
            WriterUnavailableError("chain writer thread has stopped".to_owned()).into();
        assert!(
            classify_outbound_block_rejection(&local, 5, 0, &mut status, &reg, || None).is_none()
        );
        let invalid = anyhow!("consensus validation failed after head #4");
        assert!(matches!(
            classify_outbound_block_rejection(&invalid, 5, 0, &mut status, &reg, || None),
            Some((GoAwayReason::Validation, _))
        ));
        let unlinkable: anyhow::Error = UnlinkableBlockError {
            block_num: 5,
            block_id: Checksum256::ZERO,
            prev_id: Checksum256::ZERO,
            head_block_num: 3,
        }
        .into();
        assert!(
            classify_outbound_block_rejection(&unlinkable, 5, 0, &mut status, &reg, || None)
                .is_none()
        );
        assert_eq!(status.consecutive(), 1);

        // A block at or below LIB is stale: never counted, whatever the error (Spring ignores
        // blocks at or below its fork database root).
        for _ in 0..MAX_CONSECUTIVE_REJECTED_BLOCKS {
            assert!(
                classify_outbound_block_rejection(&unlinkable, 5, 5, &mut status, &reg, || None)
                    .is_none()
            );
            assert!(
                classify_outbound_block_rejection(&invalid, 4, 5, &mut status, &reg, || None)
                    .is_none()
            );
        }
        assert_eq!(status.consecutive(), 1);

        // Local or capacity failures (fork tree budget, fork-switch preconditions, recording a
        // validated block) are not held against the peer either, even behind added context.
        let budget: anyhow::Error =
            LocalApplyError("non-canonical fork tree budget reached".to_owned()).into();
        assert!(
            classify_outbound_block_rejection(&budget, 5, 0, &mut status, &reg, || None).is_none()
        );
        let recording = anyhow!("block log append failed")
            .context(LocalApplyError(
                "block #5 passed validation but recording it failed".to_owned(),
            ))
            .context("outer context");
        assert!(is_local_writer_failure(&recording));
        assert!(
            classify_outbound_block_rejection(&recording, 5, 0, &mut status, &reg, || None)
                .is_none()
        );
        let halted = anyhow::Error::from(WriterUnavailableError("halted".to_owned()))
            .context("consensus validation failed after head #4");
        assert!(
            classify_outbound_block_rejection(&halted, 5, 0, &mut status, &reg, || None).is_none()
        );
        assert_eq!(status.consecutive(), 1);
    }

    #[test]
    fn prr069_outbound_session_does_not_goaway_on_local_post_commit_failure() {
        let reg = registry();
        let mut status = OutboundBlockStatus::default();
        let post_commit: anyhow::Error = PostCommitSideEffectError(
            "block #5 is committed but recording its side effects failed".to_owned(),
        )
        .into();
        assert!(is_local_writer_failure(&post_commit));
        assert!(
            classify_outbound_block_rejection(&post_commit, 5, 0, &mut status, &reg, || None)
                .is_none()
        );
        let wrapped = post_commit.context("fork switch to block #5");
        assert!(is_local_writer_failure(&wrapped));
        assert!(
            classify_outbound_block_rejection(&wrapped, 5, 0, &mut status, &reg, || None).is_none()
        );
        assert_eq!(status.consecutive(), 0);
    }

    // ---- In-process fake Spring peer driving a real outbound session -----------------------

    pub(super) fn garbage_prev(block_num_minus_one: u32, salt: u8) -> Checksum256 {
        let mut bytes = [salt; 32];
        bytes[0..4].copy_from_slice(&block_num_minus_one.to_be_bytes());
        Checksum256::from_bytes(bytes)
    }

    /// A syntactically valid signed block after `prev` padded with an opaque block extension.
    pub(super) fn raw_block(prev: Checksum256, slot: u32, pad: usize) -> Vec<u8> {
        antelope_primitives::SignedBlock {
            signed_header: SignedBlockHeader {
                header: BlockHeader {
                    timestamp: BlockSlot::new(slot),
                    producer: Name::from_str("eosio").unwrap(),
                    confirmed: 0,
                    previous: prev,
                    transaction_mroot: Checksum256::ZERO,
                    action_mroot: Checksum256::ZERO,
                    schedule_version: 1 << 31,
                    new_producers: None,
                    header_extensions: Vec::new(),
                },
                producer_signature: WireSignature::K1([0x1F; 65]),
            },
            transactions: Vec::new(),
            block_extensions: vec![Extension {
                kind: 0x7FFF,
                data: vec![0x5A; pad],
            }],
        }
        .to_fc_bytes()
        .unwrap()
    }

    pub(super) async fn read_msg(stream: &mut TcpStream, timeout: Duration) -> Option<NetMessage> {
        let mut hdr = [0u8; 4];
        match tokio::time::timeout(timeout, stream.read_exact(&mut hdr)).await {
            Ok(Ok(_)) => {}
            _ => return None,
        }
        let mut body = vec![0u8; u32::from_le_bytes(hdr) as usize];
        match tokio::time::timeout(timeout, stream.read_exact(&mut body)).await {
            Ok(Ok(_)) => NetMessage::decode_payload(&body).ok(),
            _ => None,
        }
    }

    pub(super) async fn write_payload(
        stream: &mut TcpStream,
        payload: &[u8],
    ) -> std::io::Result<()> {
        let len = u32::try_from(payload.len()).expect("frame fits u32");
        stream.write_all(&len.to_le_bytes()).await?;
        stream.write_all(payload).await?;
        stream.flush().await
    }

    pub(super) async fn send_block(stream: &mut TcpStream, raw: &[u8]) -> std::io::Result<()> {
        let mut payload = Vec::with_capacity(raw.len() + 1);
        payload.push(7);
        payload.extend_from_slice(raw);
        write_payload(stream, &payload).await
    }

    /// Accepts the node's outbound connection, reads its handshake, and answers with a
    /// handshake claiming a head `head_ahead` blocks past the node's.
    pub(super) async fn accept_fake_peer(
        listener: &TcpListener,
        chain_id: Checksum256,
        head_ahead: u32,
    ) -> (TcpStream, HandshakeMessage) {
        accept_fake_peer_as(
            listener,
            chain_id,
            head_ahead,
            Checksum256::from_bytes([0x77; 32]),
        )
        .await
    }

    /// [`accept_fake_peer`] answering with handshake `node_id`.
    pub(super) async fn accept_fake_peer_as(
        listener: &TcpListener,
        chain_id: Checksum256,
        head_ahead: u32,
        node_id: Checksum256,
    ) -> (TcpStream, HandshakeMessage) {
        // Under heavy CPU load the node's dial can time out and be retried: a connection it
        // closed before sending its handshake is dropped and the next dial accepted.
        let deadline = Instant::now() + FAKE_IO;
        let (mut stream, node_hs) = 'dial: loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let (mut stream, _) = tokio::time::timeout(left, listener.accept())
                .await
                .expect("node dials the fake peer")
                .expect("accept");
            loop {
                match read_msg(&mut stream, FAKE_IO).await {
                    Some(NetMessage::Handshake(hs)) => break 'dial (stream, *hs),
                    Some(_) => {}
                    None => {
                        assert!(
                            Instant::now() < deadline,
                            "node closed before its handshake"
                        );
                        continue 'dial;
                    }
                }
            }
        };
        let reply = HandshakeMessage::new_full_node(
            chain_id,
            node_id,
            node_hs.fork_db_root_num,
            node_hs.fork_db_root_id,
            node_hs.fork_db_head_num + head_ahead,
            Checksum256::from_bytes([0x78; 32]),
            1,
        );
        let payload = NetMessage::Handshake(Box::new(reply))
            .encode_payload()
            .expect("encode handshake");
        write_payload(&mut stream, &payload)
            .await
            .expect("reply handshake");
        (stream, node_hs)
    }

    pub(super) async fn expect_sync_request(stream: &mut TcpStream) -> (u32, u32) {
        loop {
            match read_msg(stream, FAKE_IO).await {
                Some(NetMessage::SyncRequest(sr)) if sr.end_block > 0 => {
                    return (sr.start_block, sr.end_block);
                }
                Some(_) => {}
                None => panic!("node closed before requesting blocks"),
            }
        }
    }

    /// Reads until the node sends a `go_away_message` and then closes the connection.
    pub(super) async fn expect_go_away_then_close(stream: &mut TcpStream) -> GoAwayReason {
        let reason = loop {
            match read_msg(stream, FAKE_IO).await {
                Some(NetMessage::GoAway(ga)) => break ga.reason,
                Some(_) => {}
                None => {
                    panic!("node never sent go_away (connection still open or closed silently)")
                }
            }
        };
        let mut buf = [0u8; 64];
        loop {
            match tokio::time::timeout(FAKE_IO, stream.read(&mut buf)).await {
                Ok(Ok(0) | Err(_)) => return reason,
                Ok(Ok(_)) => {}
                Err(_) => panic!("node did not close the connection after go_away"),
            }
        }
    }

    pub(super) async fn start_node_with_fake_peer(
        tmp: &TempDir,
        max_frame_bytes: usize,
    ) -> (NodeRuntimeHandle, TcpListener, Checksum256) {
        let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("bind fake peer");
        let mut cfg = super::prr052_prr078_runtime_tests::test_config(
            tmp.path().join("node"),
            ReplayBackendKind::Mem,
        );
        cfg.p2p_peers = vec![listener.local_addr().unwrap().to_string()];
        cfg.max_frame_bytes = max_frame_bytes;
        cfg.sync_batch_size = 16;
        let chain_id = cfg.chain_id;
        let handle = NodeRuntime::start(cfg).await.expect("start NodeRuntime");
        (handle, listener, chain_id)
    }

    pub(super) async fn wait_stats(
        reg: &PeerRegistry,
        what: &str,
        pred: impl Fn(&crate::p2p_server::P2pServerStats) -> bool,
    ) -> crate::p2p_server::P2pServerStats {
        let deadline = Instant::now() + FAKE_IO;
        loop {
            let s = reg.stats();
            if pred(&s) {
                return s;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for {what}: {s:?}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// PRR-051: a peer that answers our sync request with large garbage blocks gets at most the
    /// byte budget buffered, and the first block that fails validation closes the session with
    /// `go_away(validation)` (Spring closes immediately on an invalid block).
    #[tokio::test]
    async fn prr051_garbage_sync_blocks_are_byte_bounded_and_invalid_block_disconnects() {
        const MAX_FRAME: usize = 1024 * 1024;
        let tmp = TempDir::new().expect("temp dir");
        let (handle, listener, chain_id) = start_node_with_fake_peer(&tmp, MAX_FRAME).await;
        let reg = handle.peer_registry();
        let (mut peer, node_hs) = accept_fake_peer(&listener, chain_id, 1_000).await;
        let head = node_hs.fork_db_head_num;
        let (start, end) = expect_sync_request(&mut peer).await;
        assert_eq!((start, end), (head + 1, head + 16));

        // 15 in-range, unlinkable 512 KiB blocks: ~7.5 MiB offered vs a 4 MiB budget.
        for bn in head + 2..=head + 16 {
            let raw = raw_block(garbage_prev(bn - 1, 0xC3), 9_000 + bn, 512 * 1024);
            send_block(&mut peer, &raw)
                .await
                .expect("send garbage block");
        }
        // The block the node is waiting for links to its head but is not validly signed.
        let invalid = raw_block(node_hs.fork_db_head_id, 9_000 + head + 1, 16);
        send_block(&mut peer, &invalid)
            .await
            .expect("send invalid block");

        assert_eq!(
            expect_go_away_then_close(&mut peer).await,
            GoAwayReason::Validation
        );
        let stats = wait_stats(&reg, "pending released", |s| {
            s.peers_disconnected_misbehavior >= 1 && s.outbound_pending_bytes == 0
        })
        .await;
        let budget = outbound_pending_byte_budget(MAX_FRAME) as u64;
        assert!(stats.outbound_pending_bytes_peak > 0, "{stats:?}");
        assert!(
            stats.outbound_pending_bytes_peak <= budget,
            "buffered bytes must stay within {budget}: {stats:?}"
        );
        assert!(stats.outbound_pending_dropped_blocks >= 1, "{stats:?}");
        drop(peer);
        drop(listener);
        handle.wait_stopped().await.expect("clean shutdown");
    }

    /// Sends a `time_message` ping to the node and returns the notices and requests it sent
    /// before the reply (the session answers frames in order).
    async fn replies_until_ping_reply(stream: &mut TcpStream) -> Vec<NetMessage> {
        const XMT: i64 = 0x5151_5151;
        let ping = NetMessage::Time(TimeMessage {
            org: 0,
            rec: 0,
            xmt: XMT,
            dst: 0,
        })
        .encode_payload()
        .expect("encode ping");
        write_payload(stream, &ping).await.expect("send ping");
        let mut replies = Vec::new();
        loop {
            match read_msg(stream, FAKE_IO).await {
                Some(NetMessage::Time(tm)) if tm.org == XMT => return replies,
                Some(
                    msg @ (NetMessage::Notice(_)
                    | NetMessage::Request(_)
                    | NetMessage::Handshake(_)),
                ) => replies.push(msg),
                Some(NetMessage::GoAway(ga)) => panic!("go_away {:?}", ga.reason),
                Some(_) => {}
                None => panic!("node closed the session"),
            }
        }
    }

    /// Review (blocking): an outbound session answered no re-handshake at all. Like listener
    /// connections and Spring `sync_manager::recv_handshake`, a peer whose head is below our
    /// LIB now gets a `last_irr_catch_up` notice (case 2) and a peer at or behind our head a
    /// `catch_up` notice, plus a `catch_up` request when its head is not on our branch (case
    /// 4.1); neither gets our handshake.
    #[tokio::test]
    async fn prr048_outbound_rehandshakes_get_spring_notices() {
        let tmp = TempDir::new().expect("temp dir");
        let (handle, listener, chain_id) =
            start_node_with_fake_peer(&tmp, crate::p2p::DEFAULT_MAX_FRAME_BYTES).await;
        let (mut peer, node_hs) = accept_fake_peer(&listener, chain_id, 0).await;
        let (lib, head) = (node_hs.fork_db_root_num, node_hs.fork_db_head_num);
        assert!(lib > 20 && head >= lib, "lib #{lib} head #{head}");
        let earliest =
            crate::p2p_server::make_block_id(handle.writer.provider.earliest_available_block_num());
        // The fake peer's first handshake is at our head number on another branch: case 4.1
        // already on the first handshake (Spring, `protocol_version > base`).
        let replies = replies_until_ping_reply(&mut peer).await;
        let [NetMessage::Notice(notice), NetMessage::Request(request)] = replies.as_slice() else {
            panic!("expected a catch_up notice and request after the handshake: {replies:?}");
        };
        assert_eq!(notice.known_blocks.mode, IdListMode::CatchUp);
        assert_eq!(
            notice.known_blocks.ids,
            vec![node_hs.fork_db_head_id, earliest]
        );
        assert_eq!(request.req_blocks.mode, IdListMode::CatchUp);
        let rehandshake = |root: u32, head: u32, head_id: Checksum256, generation: i16| {
            NetMessage::Handshake(Box::new(HandshakeMessage::new_full_node(
                chain_id,
                Checksum256::from_bytes([0x77; 32]),
                root,
                Checksum256::ZERO,
                head,
                head_id,
                generation,
            )))
            .encode_payload()
            .expect("encode handshake")
        };

        // Case 2: the peer's head (5) is far below our LIB.
        write_payload(&mut peer, &rehandshake(0, 5, Checksum256::ZERO, 2))
            .await
            .expect("re-handshake");
        let replies = replies_until_ping_reply(&mut peer).await;
        let [NetMessage::Notice(notice)] = replies.as_slice() else {
            panic!("expected exactly one notice and no handshake: {replies:?}");
        };
        assert_eq!(notice.known_trx.mode, IdListMode::LastIrrCatchUp);
        assert_eq!(notice.known_trx.pending, lib);
        assert_eq!(notice.known_blocks.mode, IdListMode::LastIrrCatchUp);
        assert_eq!(notice.known_blocks.pending, head);
        assert_eq!(notice.known_blocks.ids.len(), 2);
        assert_eq!(notice.known_blocks.ids[0], node_hs.fork_db_head_id);
        assert_eq!(notice.known_blocks.ids[1], earliest);

        // Case 4.1: the peer is at our head number on another branch.
        write_payload(
            &mut peer,
            &rehandshake(lib, head, Checksum256::from_bytes([0x79; 32]), 3),
        )
        .await
        .expect("re-handshake");
        let replies = replies_until_ping_reply(&mut peer).await;
        let [NetMessage::Notice(notice), NetMessage::Request(request)] = replies.as_slice() else {
            panic!("expected a catch_up notice and request, no handshake: {replies:?}");
        };
        assert_eq!(notice.known_trx.mode, IdListMode::None);
        assert_eq!(notice.known_blocks.mode, IdListMode::CatchUp);
        assert_eq!(notice.known_blocks.pending, head);
        assert_eq!(
            notice.known_blocks.ids,
            vec![node_hs.fork_db_head_id, earliest]
        );
        assert_eq!(request.req_blocks.mode, IdListMode::CatchUp);
        assert!(request.req_blocks.ids.is_empty());
        drop(peer);
        drop(listener);
        handle.wait_stopped().await.expect("clean shutdown");
    }

    /// Accepts the node's dial, reads its handshake and answers with a first-generation
    /// handshake from a peer whose head (5) is far below the node's LIB, at `network_version`.
    async fn accept_fake_peer_behind_lib(
        listener: &TcpListener,
        chain_id: Checksum256,
        network_version: u16,
    ) -> (TcpStream, HandshakeMessage) {
        let (mut stream, _) = tokio::time::timeout(FAKE_IO, listener.accept())
            .await
            .expect("node dials the fake peer")
            .expect("accept");
        let node_hs = loop {
            match read_msg(&mut stream, FAKE_IO).await {
                Some(NetMessage::Handshake(hs)) => break *hs,
                Some(_) => {}
                None => panic!("node closed before its handshake"),
            }
        };
        let mut reply = HandshakeMessage::new_full_node(
            chain_id,
            Checksum256::from_bytes([0x7D; 32]),
            0,
            Checksum256::ZERO,
            5,
            Checksum256::from_bytes([0x7E; 32]),
            1,
        );
        reply.network_version = network_version;
        let payload = NetMessage::Handshake(Box::new(reply))
            .encode_payload()
            .expect("encode handshake");
        write_payload(&mut stream, &payload)
            .await
            .expect("reply handshake");
        (stream, node_hs)
    }

    /// Review (blocking): an outbound session sent a Spring peer behind our LIB no notice after
    /// the first handshake exchange, only on its re-handshakes. Spring sends the case 2
    /// `last_irr_catch_up` notice on the first handshake of every peer above
    /// `proto_version_t::base`, and a Spring peer starts LIB catch-up from us only on it. A peer
    /// at `proto_version_t::base` gets none.
    #[tokio::test]
    async fn outbound_first_handshake_from_spring_peer_behind_lib_gets_last_irr_catch_up_notice() {
        let tmp = TempDir::new().expect("temp dir");
        let (handle, listener, chain_id) =
            start_node_with_fake_peer(&tmp, crate::p2p::DEFAULT_MAX_FRAME_BYTES).await;
        let (mut peer, node_hs) = accept_fake_peer_behind_lib(
            &listener,
            chain_id,
            crate::p2p::LIGHT_CLIENT_NETWORK_VERSION,
        )
        .await;
        let (lib, head) = (node_hs.fork_db_root_num, node_hs.fork_db_head_num);
        assert!(lib > 20 && head >= lib, "lib #{lib} head #{head}");
        let earliest =
            crate::p2p_server::make_block_id(handle.writer.provider.earliest_available_block_num());
        let replies = replies_until_ping_reply(&mut peer).await;
        let [NetMessage::Notice(notice)] = replies.as_slice() else {
            panic!("expected exactly one notice and no handshake: {replies:?}");
        };
        assert_eq!(notice.known_trx.mode, IdListMode::LastIrrCatchUp);
        assert_eq!(notice.known_trx.pending, lib);
        assert!(notice.known_trx.ids.is_empty());
        assert_eq!(notice.known_blocks.mode, IdListMode::LastIrrCatchUp);
        assert_eq!(notice.known_blocks.pending, head);
        assert_eq!(
            notice.known_blocks.ids,
            vec![node_hs.fork_db_head_id, earliest]
        );

        // The node redials after the session ends; a peer at `proto_version_t::base` gets no
        // notice on its first handshake.
        drop(peer);
        let (mut peer, _) =
            accept_fake_peer_behind_lib(&listener, chain_id, crate::p2p::NET_VERSION_BASE).await;
        let replies = replies_until_ping_reply(&mut peer).await;
        assert!(replies.is_empty(), "{replies:?}");
        drop(peer);
        drop(listener);
        handle.wait_stopped().await.expect("clean shutdown");
    }

    /// PRR-051: blocks far outside any requested range are never buffered and the peer is
    /// disconnected with `go_away(unlinkable)` after a run of them (previously each was kept,
    /// up to 1024 frames per peer).
    #[tokio::test]
    async fn prr051_unsolicited_far_ahead_blocks_are_not_buffered_and_disconnect() {
        let tmp = TempDir::new().expect("temp dir");
        let (handle, listener, chain_id) =
            start_node_with_fake_peer(&tmp, crate::p2p::DEFAULT_MAX_FRAME_BYTES).await;
        let reg = handle.peer_registry();
        let (mut peer, node_hs) = accept_fake_peer(&listener, chain_id, 1_000).await;
        let head = node_hs.fork_db_head_num;
        let _ = expect_sync_request(&mut peer).await;

        // Exactly the number that triggers the disconnect, so the last frame written is the one
        // that does: the node has read everything when it closes. Unread frames in its receive
        // buffer make the close a reset, which can discard the `go_away` it already sent.
        let flood = MAX_CONSECUTIVE_REJECTED_BLOCKS;
        for i in 0..flood {
            let bn = head + 100_000 + i;
            let raw = raw_block(garbage_prev(bn - 1, 0xD4), 20_000 + i, 64 * 1024);
            if send_block(&mut peer, &raw).await.is_err() {
                break; // already disconnected
            }
        }
        assert_eq!(
            expect_go_away_then_close(&mut peer).await,
            GoAwayReason::Unlinkable
        );
        let stats = wait_stats(&reg, "misbehavior disconnect", |s| {
            s.peers_disconnected_misbehavior >= 1
        })
        .await;
        assert_eq!(stats.outbound_pending_bytes_peak, 0, "{stats:?}");
        assert!(
            stats.outbound_pending_dropped_blocks >= u64::from(MAX_CONSECUTIVE_REJECTED_BLOCKS),
            "{stats:?}"
        );
        drop(peer);
        drop(listener);
        handle.wait_stopped().await.expect("clean shutdown");
    }

    /// PRR-051 regression: blocks at or below LIB are stale, not misbehavior. Several sessions
    /// request the same range, so a slower peer (or a late live relay) keeps delivering blocks
    /// another session already moved LIB past; the fork tree no longer holds their parents, so
    /// applying them reports "unlinkable". Spring ignores them ("received block less than
    /// froot"); the session must neither count them nor send `go_away`, and must stay usable.
    #[tokio::test]
    async fn prr051_blocks_at_or_below_lib_are_ignored_not_counted_against_the_peer() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(|p| p.parent())
            .and_then(|p| p.parent())
            .expect("workspace root")
            .to_path_buf();
        let raw_blocks = read_blocks_file(&root.join(
            "crates/core/antelope-chain/tests/fixtures/telos_testnet_blocks_458494129_458494130.json",
        ))
        .expect("read golden blocks");

        let tmp = TempDir::new().expect("temp dir");
        let (handle, listener, chain_id) =
            start_node_with_fake_peer(&tmp, crate::p2p::DEFAULT_MAX_FRAME_BYTES).await;
        let reg = handle.peer_registry();
        let (mut peer, node_hs) = accept_fake_peer(&listener, chain_id, 2).await;
        let head = node_hs.fork_db_head_num;
        let lib = node_hs.fork_db_root_num;
        assert!(lib >= 64 && lib <= head, "lib #{lib} head #{head}");
        assert_eq!(expect_sync_request(&mut peer).await, (head + 1, head + 2));

        // More stale blocks than the misbehavior threshold, all numbered at or below LIB and
        // with garbage parents (none of them links to anything the node still has).
        let flood = MAX_CONSECUTIVE_REJECTED_BLOCKS + 8;
        for i in 0..flood {
            let bn = lib - (i % 48);
            let raw = raw_block(garbage_prev(bn - 1, 0xE5), 30_000 + i, 1024);
            send_block(&mut peer, &raw).await.expect("send stale block");
        }
        // The session is still up: the next real block applies after the flood.
        send_block(&mut peer, &raw_blocks[0])
            .await
            .expect("send next block");

        let deadline = Instant::now() + FAKE_IO;
        loop {
            let h = handle.head_state().await.expect("head state");
            if h.block_num > head {
                assert_eq!(h.block_num, head + 1);
                break;
            }
            assert!(
                Instant::now() < deadline,
                "the block after the stale flood was not applied (head #{}): {:?}",
                h.block_num,
                reg.stats()
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let stats = reg.stats();
        assert_eq!(stats.peers_disconnected_misbehavior, 0, "{stats:?}");
        assert_eq!(stats.outbound_pending_dropped_blocks, 0, "{stats:?}");
        assert_eq!(stats.outbound_pending_bytes_peak, 0, "{stats:?}");
        assert_eq!(
            stats.outbound_stale_blocks_ignored,
            u64::from(flood),
            "{stats:?}"
        );
        // Stale blocks are recognized from their header alone (Spring "received block less
        // than froot"): only the real block was decoded, under a reservation and a slot.
        assert_eq!(stats.outbound_block_decodes, 1, "{stats:?}");
        // No go_away was sent and the connection is still open.
        loop {
            match read_msg(&mut peer, Duration::from_millis(300)).await {
                Some(NetMessage::GoAway(ga)) => panic!("unexpected go_away {:?}", ga.reason),
                Some(_) => {}
                None => break,
            }
        }
        let mut probe = [0u8; 1];
        let still_open =
            match tokio::time::timeout(Duration::from_millis(200), peer.peek(&mut probe)).await {
                Err(_) => true,
                Ok(Ok(n)) => n > 0,
                Ok(Err(_)) => false,
            };
        assert!(still_open, "the node closed the session after stale blocks");
        drop(peer);
        drop(listener);
        handle.wait_stopped().await.expect("clean shutdown");
    }

    /// PRR-051: honest out-of-order delivery inside the requested range still works: the later
    /// block is buffered and applied as soon as the block before it arrives.
    #[tokio::test]
    async fn prr051_honest_out_of_order_blocks_inside_window_still_apply() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(|p| p.parent())
            .and_then(|p| p.parent())
            .expect("workspace root")
            .to_path_buf();
        let raw_blocks = read_blocks_file(&root.join(
            "crates/core/antelope-chain/tests/fixtures/telos_testnet_blocks_458494129_458494130.json",
        ))
        .expect("read golden blocks");
        assert_eq!(raw_blocks.len(), 2);

        let tmp = TempDir::new().expect("temp dir");
        let (handle, listener, chain_id) =
            start_node_with_fake_peer(&tmp, crate::p2p::DEFAULT_MAX_FRAME_BYTES).await;
        let reg = handle.peer_registry();
        let (mut peer, node_hs) = accept_fake_peer(&listener, chain_id, 2).await;
        let head = node_hs.fork_db_head_num;
        assert_eq!(expect_sync_request(&mut peer).await, (head + 1, head + 2));

        send_block(&mut peer, &raw_blocks[1])
            .await
            .expect("send #2 first");
        send_block(&mut peer, &raw_blocks[0])
            .await
            .expect("send #1 second");

        let deadline = Instant::now() + FAKE_IO;
        loop {
            let h = handle.head_state().await.expect("head state");
            if h.block_num >= head + 2 {
                assert_eq!(h.block_num, head + 2);
                break;
            }
            assert!(
                Instant::now() < deadline,
                "out-of-order blocks were not applied (head #{}): {:?}",
                h.block_num,
                reg.stats()
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let stats = reg.stats();
        assert_eq!(stats.peers_disconnected_misbehavior, 0, "{stats:?}");
        assert_eq!(stats.outbound_pending_dropped_blocks, 0, "{stats:?}");
        assert!(
            stats.outbound_pending_bytes_peak > 0,
            "#2 was buffered: {stats:?}"
        );
        assert_eq!(stats.outbound_pending_bytes, 0, "{stats:?}");
        drop(peer);
        drop(listener);
        handle.wait_stopped().await.expect("clean shutdown");
    }
}

#[cfg(test)]
mod prr047_p2p_tests {
    use super::prr050_prr051_p2p_tests::{
        FAKE_IO, accept_fake_peer, expect_sync_request, garbage_prev, read_msg, send_block,
        wait_stats, write_payload,
    };
    use super::*;
    use crate::p2p::{HandshakeMessage, NetMessage};
    use crate::p2p_server::MAX_INBOUND_CONSECUTIVE_REJECTED_WINDOWS;
    use crate::replay::read_blocks_file;
    use antelope_primitives::{
        BlockHeader, CompressionType, Name, SignedBlockHeader, TransactionReceipt,
        TransactionReceiptHeader, TransactionStatus, VarUint32, WireSignature,
    };
    use std::net::{IpAddr, Ipv4Addr};
    use std::str::FromStr;
    use tempfile::TempDir;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpStream;

    /// What [`poll_frame`] saw on a connection to the node.
    enum Polled {
        /// EOF or reset: the node closed the connection.
        Closed,
        /// Nothing arrived within the wait.
        Idle,
        /// One frame (`None` if it does not decode).
        Frame(Option<NetMessage>),
    }

    /// Waits up to `wait` for the next frame from the node. Unlike a timed-out `read_exact`, a
    /// timeout here never loses bytes: it only peeks until data is there.
    async fn poll_frame(stream: &mut TcpStream, wait: Duration) -> Polled {
        let mut probe = [0u8; 1];
        match tokio::time::timeout(wait, stream.peek(&mut probe)).await {
            Err(_) => return Polled::Idle,
            Ok(Ok(0) | Err(_)) => return Polled::Closed,
            Ok(Ok(_)) => {}
        }
        let mut hdr = [0u8; 4];
        match tokio::time::timeout(FAKE_IO, stream.read_exact(&mut hdr)).await {
            Ok(Ok(_)) => {}
            Ok(Err(_)) => return Polled::Closed,
            Err(_) => panic!("partial frame header from the node"),
        }
        let mut body = vec![0u8; u32::from_le_bytes(hdr) as usize];
        match tokio::time::timeout(FAKE_IO, stream.read_exact(&mut body)).await {
            Ok(Ok(_)) => Polled::Frame(NetMessage::decode_payload(&body).ok()),
            Ok(Err(_)) => Polled::Closed,
            Err(_) => panic!("partial frame from the node"),
        }
    }

    /// Waits until the node closes the connection (graceful EOF or reset both count) and
    /// checks that it sent no `go_away_message` first. Spring's `rejected_block` closes a
    /// misbehaving connection without one, and a Spring peer that receives
    /// `go_away(unlinkable)` or `go_away(validation)` never dials us again.
    pub(super) async fn expect_closed_without_go_away(stream: &mut TcpStream) {
        let deadline = Instant::now() + FAKE_IO;
        loop {
            match poll_frame(stream, deadline.saturating_duration_since(Instant::now())).await {
                Polled::Closed => return,
                Polled::Idle => panic!("node did not close the connection"),
                Polled::Frame(Some(NetMessage::GoAway(ga))) => panic!(
                    "node sent go_away({:?}): a Spring peer would never redial",
                    ga.reason
                ),
                Polled::Frame(_) => {}
            }
        }
    }

    pub(super) fn fixture_blocks() -> Vec<Vec<u8>> {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(|p| p.parent())
            .and_then(|p| p.parent())
            .expect("workspace root")
            .to_path_buf();
        let raw = read_blocks_file(&root.join(
            "crates/core/antelope-chain/tests/fixtures/telos_testnet_blocks_458494129_458494130.json",
        ))
        .expect("read golden blocks");
        assert_eq!(raw.len(), 2);
        raw
    }

    /// `txs` packed-transaction receipts with `sigs` K1 signatures each: before PRR-047 any
    /// block carrying them was dispatched to the `PreRecoveryPool` on arrival.
    fn heavy_receipts(txs: usize, sigs: usize) -> Vec<TransactionReceipt> {
        let packed = PackedTransaction {
            signatures: vec![WireSignature::K1([0x1F; 65]); sigs],
            compression: CompressionType::None,
            packed_context_free_data: Vec::new(),
            packed_trx: vec![0u8; 64],
        };
        let receipt = TransactionReceipt {
            header: TransactionReceiptHeader {
                status: TransactionStatus::Executed,
                cpu_usage_us: 100,
                net_usage_words: VarUint32(16),
            },
            trx: TransactionReceiptTrx::Packed(Box::new(packed)),
        };
        vec![receipt; txs]
    }

    /// A block after `prev` carrying [`heavy_receipts`].
    fn heavy_block(prev: Checksum256, slot: u32, txs: usize, sigs: usize) -> Vec<u8> {
        SignedBlock {
            signed_header: SignedBlockHeader {
                header: BlockHeader {
                    timestamp: BlockSlot::new(slot),
                    producer: Name::from_str("eosio").unwrap(),
                    confirmed: 0,
                    previous: prev,
                    transaction_mroot: Checksum256::ZERO,
                    action_mroot: Checksum256::ZERO,
                    schedule_version: 1 << 31,
                    new_producers: None,
                    header_extensions: Vec::new(),
                },
                producer_signature: WireSignature::K1([0x1F; 65]),
            },
            transactions: heavy_receipts(txs, sigs),
            block_extensions: Vec::new(),
        }
        .to_fc_bytes()
        .unwrap()
    }

    pub(super) async fn start_node_with_listener(
        tmp: &TempDir,
    ) -> (NodeRuntimeHandle, SocketAddr, Checksum256) {
        let mut cfg = super::prr052_prr078_runtime_tests::test_config(
            tmp.path().join("node"),
            ReplayBackendKind::Mem,
        );
        cfg.p2p_listen = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
        let chain_id = cfg.chain_id;
        let handle = NodeRuntime::start(cfg).await.expect("start NodeRuntime");
        let addr = handle.p2p_local_addr().expect("p2p listen addr");
        (handle, addr, chain_id)
    }

    /// Connects an inbound peer and completes the handshake; returns the node's handshake.
    pub(super) async fn connect_peer(
        addr: SocketAddr,
        chain_id: Checksum256,
        tag: u8,
    ) -> (TcpStream, HandshakeMessage) {
        let mut stream = TcpStream::connect(addr).await.expect("connect");
        let hs = HandshakeMessage::new_full_node(
            chain_id,
            Checksum256::from_bytes([tag; 32]),
            0,
            Checksum256::ZERO,
            0,
            Checksum256::ZERO,
            1,
        );
        let payload = NetMessage::Handshake(Box::new(hs))
            .encode_payload()
            .expect("encode handshake");
        write_payload(&mut stream, &payload)
            .await
            .expect("send handshake");
        let node_hs = loop {
            match read_msg(&mut stream, FAKE_IO).await {
                Some(NetMessage::Handshake(hs)) => break *hs,
                Some(_) => {}
                None => panic!("node closed before its handshake"),
            }
        };
        (stream, node_hs)
    }

    /// Blocks that went through the pre-recovery dispatch decision (pre-recovered, or skipped
    /// because they carried no packed transaction).
    fn prerecover_decisions(handle: &NodeRuntimeHandle) -> u64 {
        let s = handle.fast_path_stats();
        s.prerecover_block_dispatches + s.prerecover_block_empty_skips
    }

    pub(super) async fn wait_head(handle: &NodeRuntimeHandle, num: u32, reg: &PeerRegistry) {
        let deadline = Instant::now() + FAKE_IO;
        loop {
            let h = handle.head_state().await.expect("head state");
            if h.block_num >= num {
                assert_eq!(h.block_num, num);
                return;
            }
            assert!(
                Instant::now() < deadline,
                "head #{} never reached #{num}: {:?}",
                h.block_num,
                reg.stats()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    pub(super) async fn assert_still_open(stream: &mut TcpStream) {
        loop {
            match read_msg(stream, Duration::from_millis(300)).await {
                Some(NetMessage::GoAway(ga)) => panic!("unexpected go_away {:?}", ga.reason),
                Some(_) => {}
                None => break,
            }
        }
        let mut probe = [0u8; 1];
        let open =
            match tokio::time::timeout(Duration::from_millis(200), stream.peek(&mut probe)).await {
                Err(_) => true,
                Ok(Ok(n)) => n > 0,
                Ok(Err(_)) => false,
            };
        assert!(open, "the node closed an honest peer");
    }

    /// PRR-047: the same block relayed by many inbound peers goes through pre-recovery once;
    /// the other copies are skipped as duplicates, nobody is penalized, and live relay of the
    /// next block keeps working.
    #[tokio::test]
    async fn prr047_block_relayed_by_many_peers_is_pre_recovered_once() {
        const PEERS: u8 = 6;
        let blocks = fixture_blocks();
        let tmp = TempDir::new().expect("temp dir");
        let (handle, addr, chain_id) = start_node_with_listener(&tmp).await;
        let reg = handle.peer_registry();
        let mut peers = Vec::new();
        let mut head = 0;
        for tag in 0..PEERS {
            let (stream, node_hs) = connect_peer(addr, chain_id, 0x40 + tag).await;
            head = node_hs.fork_db_head_num;
            peers.push(stream);
        }
        let before = prerecover_decisions(&handle);

        for stream in &mut peers {
            send_block(stream, &blocks[0]).await.expect("relay block");
        }
        wait_head(&handle, head + 1, &reg).await;
        let stats = wait_stats(&reg, "all copies seen", |s| {
            s.peer_blocks_duplicate_skipped >= u64::from(PEERS - 1)
        })
        .await;
        assert_eq!(
            prerecover_decisions(&handle) - before,
            1,
            "only the first copy may be pre-recovered: {stats:?}"
        );

        // The next block from one peer applies, again with exactly one pre-recovery.
        send_block(&mut peers[3], &blocks[1])
            .await
            .expect("relay next block");
        wait_head(&handle, head + 2, &reg).await;
        assert_eq!(prerecover_decisions(&handle) - before, 2);
        let stats = reg.stats();
        assert_eq!(stats.peers_disconnected_misbehavior, 0, "{stats:?}");
        assert_eq!(stats.peer_blocks_unlinkable_dropped, 0, "{stats:?}");
        assert_eq!(stats.peer_blocks_header_rejected, 0, "{stats:?}");
        for stream in &mut peers {
            assert_still_open(stream).await;
        }
        drop(peers);
        handle.wait_stopped().await.expect("clean shutdown");
    }

    /// PRR-047: heavy unlinkable blocks are dropped without pre-recovery, and the sender is
    /// disconnected after a run of them spanning 13 rejected windows (Spring
    /// `block_status_monitor`). The node just closes the socket, like Spring's
    /// `rejected_block`: no `go_away`, so a Spring peer that is merely on a fork we do not know
    /// redials later.
    #[tokio::test]
    async fn prr047_unlinkable_heavy_blocks_skip_pre_recovery_and_disconnect_the_sender() {
        // Upper bound only; a few dozen blocks suffice unless the runtime is starved of CPU
        // (blocks it then processes in one burst share a rejected window).
        const MAX_FLOOD: u32 = 2_000;
        let tmp = TempDir::new().expect("temp dir");
        let (handle, addr, chain_id) = start_node_with_listener(&tmp).await;
        let reg = handle.peer_registry();
        let (mut peer, node_hs) = connect_peer(addr, chain_id, 0x51).await;
        let head = node_hs.fork_db_head_num;
        let before = prerecover_decisions(&handle);

        // One unlinkable block every few milliseconds (more than one rejected window apart)
        // until the node closes the connection; any go_away on the way fails the test.
        let mut sent = 0u32;
        loop {
            assert!(
                sent < MAX_FLOOD,
                "node never closed the flooding peer: {:?}",
                reg.stats()
            );
            let raw = heavy_block(
                garbage_prev(head, 0xA0 ^ (sent as u8)),
                50_000 + sent,
                8,
                16,
            );
            if send_block(&mut peer, &raw).await.is_err() {
                break;
            }
            sent += 1;
            match poll_frame(&mut peer, Duration::from_millis(4)).await {
                Polled::Closed => break,
                Polled::Idle => {}
                Polled::Frame(Some(NetMessage::GoAway(ga))) => {
                    panic!("node sent go_away({:?}) to the flooding peer", ga.reason)
                }
                Polled::Frame(_) => {}
            }
        }
        assert!(
            sent > MAX_INBOUND_CONSECUTIVE_REJECTED_WINDOWS,
            "closed after only {sent} blocks"
        );
        let stats = wait_stats(&reg, "misbehavior disconnect", |s| {
            s.peers_disconnected_misbehavior >= 1
        })
        .await;
        assert!(
            stats.peer_blocks_unlinkable_dropped
                > u64::from(MAX_INBOUND_CONSECUTIVE_REJECTED_WINDOWS),
            "{stats:?}"
        );
        assert_eq!(
            prerecover_decisions(&handle) - before,
            0,
            "unlinkable blocks must not be pre-recovered: {stats:?}"
        );
        assert_eq!(handle.head_state().await.expect("head").block_num, head);

        // An honest peer is unaffected.
        let blocks = fixture_blocks();
        let (mut honest, _) = connect_peer(addr, chain_id, 0x52).await;
        send_block(&mut honest, &blocks[0])
            .await
            .expect("send block");
        wait_head(&handle, head + 1, &reg).await;
        assert_still_open(&mut honest).await;
        drop(honest);
        handle.wait_stopped().await.expect("clean shutdown");
    }

    /// PRR-047: a block extending our head that is not from the scheduled producer, or whose
    /// producer signature is forged, is rejected by the header pre-check before any
    /// pre-recovery and the sender is disconnected at once (socket closed, no `go_away`, as
    /// Spring). A forged body under the real, correctly signed header costs no signature
    /// recovery either (its receipts do not hash to the header `transaction_mroot`). Forged
    /// copies of a real block (same id) do not stop the honest copy afterwards.
    #[tokio::test]
    async fn prr047_forged_blocks_fail_the_header_precheck_and_disconnect_immediately() {
        let blocks = fixture_blocks();
        let tmp = TempDir::new().expect("temp dir");
        let (handle, addr, chain_id) = start_node_with_listener(&tmp).await;
        let reg = handle.peer_registry();
        let before = prerecover_decisions(&handle);

        // 1. The real header with another producer, thousands of signatures in the body.
        let (mut forger, node_hs) = connect_peer(addr, chain_id, 0x61).await;
        let head = node_hs.fork_db_head_num;
        let real = SignedBlock::from_fc_bytes(&blocks[0]).expect("decode fixture");
        assert_eq!(real.signed_header.header.previous, node_hs.fork_db_head_id);
        let mut wrong_producer = real.clone();
        wrong_producer.signed_header.header.producer = Name::from_str("attacker").unwrap();
        wrong_producer.transactions = heavy_receipts(256, 16);
        send_block(&mut forger, &wrong_producer.to_fc_bytes().unwrap())
            .await
            .expect("send forged block");
        expect_closed_without_go_away(&mut forger).await;

        // 2. The real block with a forged producer signature (the block id does not cover it).
        let mut forged_sig = real.clone();
        let other = SignedBlock::from_fc_bytes(&blocks[1]).expect("decode fixture");
        forged_sig.signed_header.producer_signature = other.signed_header.producer_signature;
        assert_eq!(
            forged_sig.block_id().unwrap(),
            real.block_id().unwrap(),
            "same id"
        );
        let (mut forger2, _) = connect_peer(addr, chain_id, 0x62).await;
        send_block(&mut forger2, &forged_sig.to_fc_bytes().unwrap())
            .await
            .expect("send forged signature");
        expect_closed_without_go_away(&mut forger2).await;

        let stats = wait_stats(&reg, "both forgers disconnected", |s| {
            s.peers_disconnected_misbehavior >= 2
        })
        .await;
        assert_eq!(stats.peer_blocks_header_rejected, 2, "{stats:?}");
        assert_eq!(
            prerecover_decisions(&handle) - before,
            0,
            "forged blocks must not be pre-recovered: {stats:?}"
        );
        assert_eq!(handle.head_state().await.expect("head").block_num, head);

        // 3. The real, correctly signed header over a forged heavy body: the header pre-check
        // passes, but no signature is recovered and the writer's rejection closes the peer.
        let mismatch_before = handle
            .fast_path_stats()
            .prerecover_block_mroot_mismatch_skips;
        let mut forged_body = real.clone();
        forged_body.transactions = heavy_receipts(256, 16);
        assert_eq!(forged_body.block_id().unwrap(), real.block_id().unwrap());
        let (mut forger3, _) = connect_peer(addr, chain_id, 0x64).await;
        send_block(&mut forger3, &forged_body.to_fc_bytes().unwrap())
            .await
            .expect("send forged body");
        expect_closed_without_go_away(&mut forger3).await;
        let stats = wait_stats(&reg, "third forger disconnected", |s| {
            s.peers_disconnected_misbehavior >= 3
        })
        .await;
        assert_eq!(
            handle
                .fast_path_stats()
                .prerecover_block_mroot_mismatch_skips
                - mismatch_before,
            1,
            "the forged body must be skipped before any signature recovery: {stats:?}"
        );
        assert_eq!(
            reg.stats().prerecover_block_mroot_mismatch_skips,
            1,
            "the skip is exported with the P2P counters"
        );
        assert_eq!(handle.head_state().await.expect("head").block_num, head);

        // 4. The honest copy of the same block still applies.
        let (mut honest, _) = connect_peer(addr, chain_id, 0x63).await;
        send_block(&mut honest, &blocks[0])
            .await
            .expect("send block");
        wait_head(&handle, head + 1, &reg).await;
        assert_eq!(prerecover_decisions(&handle) - before, 2);
        assert_still_open(&mut honest).await;
        drop(honest);
        handle.wait_stopped().await.expect("clean shutdown");
    }

    /// PRR-047: a block extending our head under the scheduled producer's name, whose body is
    /// heavy and consistent with its header (`transaction_mroot` matches) but whose producer
    /// signature is random post-quantum bytes, is rejected by the header pre-check: the
    /// scheduled authority holds only classical keys, so no `key_hint` can match. It is never
    /// pre-recovered and the sender is closed at once. Before, any `ML-DSA`/`LMS` producer
    /// signature was left undecided and the whole body was pre-recovered on the shared pool.
    #[tokio::test]
    async fn prr047_forged_post_quantum_producer_signature_is_rejected_before_pre_recovery() {
        use antelope_primitives::{WIRE_MLDSA87_SIGNATURE_LEN, WIRE_PQ_KEY_HINT_LEN};
        let blocks = fixture_blocks();
        let tmp = TempDir::new().expect("temp dir");
        let (handle, addr, chain_id) = start_node_with_listener(&tmp).await;
        let reg = handle.peer_registry();
        let (mut forger, node_hs) = connect_peer(addr, chain_id, 0x66).await;
        let head = node_hs.fork_db_head_num;
        let before = prerecover_decisions(&handle);

        let real = SignedBlock::from_fc_bytes(&blocks[0]).expect("decode fixture");
        assert_eq!(real.signed_header.header.previous, node_hs.fork_db_head_id);
        assert!(matches!(
            real.signed_header.producer_signature,
            WireSignature::K1(_)
        ));
        let mut forged = real.clone();
        forged.transactions = heavy_receipts(256, 16);
        forged.signed_header.header.transaction_mroot =
            forged.compute_transaction_mroot().expect("mroot");
        forged.signed_header.producer_signature = WireSignature::MlDsa {
            key_hint: [0x5A; WIRE_PQ_KEY_HINT_LEN],
            sig: Box::new([0x33; WIRE_MLDSA87_SIGNATURE_LEN]),
        };
        assert!(receipts_match_transaction_mroot(&forged));
        send_block(&mut forger, &forged.to_fc_bytes().unwrap())
            .await
            .expect("send forged block");
        expect_closed_without_go_away(&mut forger).await;
        let stats = wait_stats(&reg, "forger disconnected", |s| {
            s.peers_disconnected_misbehavior >= 1
        })
        .await;
        assert_eq!(stats.peer_blocks_header_rejected, 1, "{stats:?}");
        assert_eq!(
            prerecover_decisions(&handle) - before,
            0,
            "a forged post-quantum producer signature must not be pre-recovered: {stats:?}"
        );
        assert_eq!(handle.head_state().await.expect("head").block_num, head);

        // The honest block still applies.
        let (mut honest, _) = connect_peer(addr, chain_id, 0x67).await;
        send_block(&mut honest, &blocks[0])
            .await
            .expect("send block");
        wait_head(&handle, head + 1, &reg).await;
        assert_still_open(&mut honest).await;
        drop(honest);
        handle.wait_stopped().await.expect("clean shutdown");
    }

    /// PRR-047: a block arriving both from an outbound sync session and from an inbound relay
    /// is pre-recovered once, and the sync session still completes its range.
    #[tokio::test]
    async fn prr047_sync_and_relay_copies_of_a_block_are_pre_recovered_once() {
        let blocks = fixture_blocks();
        let tmp = TempDir::new().expect("temp dir");
        let listener =
            tokio::net::TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
                .await
                .expect("bind fake peer");
        let mut cfg = super::prr052_prr078_runtime_tests::test_config(
            tmp.path().join("node"),
            ReplayBackendKind::Mem,
        );
        cfg.p2p_listen = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
        cfg.p2p_peers = vec![listener.local_addr().unwrap().to_string()];
        let chain_id = cfg.chain_id;
        let handle = NodeRuntime::start(cfg).await.expect("start NodeRuntime");
        let addr = handle.p2p_local_addr().expect("p2p listen addr");
        let reg = handle.peer_registry();

        let (mut sync_peer, node_hs) = accept_fake_peer(&listener, chain_id, 2).await;
        let head = node_hs.fork_db_head_num;
        assert_eq!(
            expect_sync_request(&mut sync_peer).await,
            (head + 1, head + 2)
        );
        let (mut relay_peer, _) = connect_peer(addr, chain_id, 0x71).await;
        let before = prerecover_decisions(&handle);

        send_block(&mut relay_peer, &blocks[0])
            .await
            .expect("relay block");
        send_block(&mut sync_peer, &blocks[0])
            .await
            .expect("sync block 1");
        send_block(&mut sync_peer, &blocks[1])
            .await
            .expect("sync block 2");
        wait_head(&handle, head + 2, &reg).await;
        let stats = wait_stats(&reg, "duplicate copy skipped", |s| {
            s.peer_blocks_duplicate_skipped >= 1
        })
        .await;
        assert_eq!(
            prerecover_decisions(&handle) - before,
            2,
            "one pre-recovery per distinct block: {stats:?}"
        );
        assert_eq!(stats.peers_disconnected_misbehavior, 0, "{stats:?}");
        assert_still_open(&mut relay_peer).await;
        drop(relay_peer);
        drop(sync_peer);
        drop(listener);
        handle.wait_stopped().await.expect("clean shutdown");
    }

    /// PRR-047: an inbound peer cannot get forged heavy blocks pre-recovered by chaining them
    /// onto a real block that is still in flight (so the header pre-check against our head
    /// cannot run yet): such blocks wait for their turn, fail the pre-check against the new
    /// head, and the sender is disconnected (socket closed without `go_away`, as Spring).
    #[tokio::test]
    async fn prr047_forged_children_of_an_in_flight_block_are_not_pre_recovered() {
        let blocks = fixture_blocks();
        let tmp = TempDir::new().expect("temp dir");
        let (handle, addr, chain_id) = start_node_with_listener(&tmp).await;
        let reg = handle.peer_registry();
        let (mut peer, node_hs) = connect_peer(addr, chain_id, 0x81).await;
        let head = node_hs.fork_db_head_num;
        let before = prerecover_decisions(&handle);

        let real_child = SignedBlock::from_fc_bytes(&blocks[1]).expect("decode fixture");
        send_block(&mut peer, &blocks[0])
            .await
            .expect("relay real block");
        for i in 0..3u8 {
            let mut forged = real_child.clone();
            forged.signed_header.header.producer = Name::from_str("attacker").unwrap();
            forged.signed_header.header.confirmed = u16::from(i);
            forged.transactions = heavy_receipts(256, 16);
            send_block(&mut peer, &forged.to_fc_bytes().unwrap())
                .await
                .expect("send forged child");
        }
        expect_closed_without_go_away(&mut peer).await;
        wait_head(&handle, head + 1, &reg).await;
        let stats = wait_stats(&reg, "forger disconnected", |s| {
            s.peers_disconnected_misbehavior >= 1
        })
        .await;
        assert!(stats.peer_blocks_header_rejected >= 1, "{stats:?}");
        assert_eq!(
            prerecover_decisions(&handle) - before,
            1,
            "only the real block may be pre-recovered: {stats:?}"
        );
        handle.wait_stopped().await.expect("clean shutdown");
    }

    /// A forged copy of `blocks[1]` (another producer, a heavy body): it fails the header
    /// pre-check against `blocks[0]`, and pre-recovering it would cost 4096 recoveries.
    fn forged_child(blocks: &[Vec<u8>]) -> Vec<u8> {
        let mut forged = SignedBlock::from_fc_bytes(&blocks[1]).expect("decode fixture");
        forged.signed_header.header.producer = Name::from_str("attacker").unwrap();
        forged.transactions = heavy_receipts(256, 16);
        forged.to_fc_bytes().unwrap()
    }

    /// PRR-047: an outbound session no longer pre-recovers a block whose parent is still in
    /// flight without checking its header first. The forged child is checked against the
    /// speculative state of its in-flight parent (and fails), waits for its turn, fails the
    /// header pre-check against the real head, and the session is closed for misbehavior.
    /// Before, `defer_unchecked == false` sent it straight to pre-recovery.
    #[tokio::test]
    async fn prr047_outbound_forged_child_of_an_in_flight_block_is_not_pre_recovered() {
        let blocks = fixture_blocks();
        let tmp = TempDir::new().expect("temp dir");
        let (handle, listener, chain_id) =
            super::prr050_prr051_p2p_tests::start_node_with_fake_peer(
                &tmp,
                crate::p2p::DEFAULT_MAX_FRAME_BYTES,
            )
            .await;
        let reg = handle.peer_registry();
        let (mut peer, node_hs) = accept_fake_peer(&listener, chain_id, 2).await;
        let head = node_hs.fork_db_head_num;
        assert_eq!(expect_sync_request(&mut peer).await, (head + 1, head + 2));
        let before = prerecover_decisions(&handle);

        send_block(&mut peer, &blocks[0])
            .await
            .expect("sync block 1");
        send_block(&mut peer, &forged_child(&blocks))
            .await
            .expect("forged block 2");
        wait_head(&handle, head + 1, &reg).await;
        let stats = wait_stats(&reg, "forged child rejected by the header pre-check", |s| {
            s.peer_blocks_header_rejected >= 1 && s.peers_disconnected_misbehavior >= 1
        })
        .await;
        assert_eq!(
            prerecover_decisions(&handle) - before,
            1,
            "only the real block may be pre-recovered: {stats:?}"
        );
        assert_eq!(handle.head_state().await.expect("head").block_num, head + 1);
        drop(peer);
        drop(listener);
        handle.wait_stopped().await.expect("clean shutdown");
    }

    /// PRR-047: an out-of-order block an outbound session buffered goes through the header
    /// pre-check when it is replayed after its parent, instead of straight to pre-recovery
    /// (`apply_raw_block`).
    #[tokio::test]
    async fn prr047_buffered_out_of_order_block_gets_the_header_precheck_before_pre_recovery() {
        let blocks = fixture_blocks();
        let tmp = TempDir::new().expect("temp dir");
        let (handle, listener, chain_id) =
            super::prr050_prr051_p2p_tests::start_node_with_fake_peer(
                &tmp,
                crate::p2p::DEFAULT_MAX_FRAME_BYTES,
            )
            .await;
        let reg = handle.peer_registry();
        let (mut peer, node_hs) = accept_fake_peer(&listener, chain_id, 2).await;
        let head = node_hs.fork_db_head_num;
        assert_eq!(expect_sync_request(&mut peer).await, (head + 1, head + 2));
        let before = prerecover_decisions(&handle);

        // #2 first: its parent is unknown, so it is buffered, not pre-recovered.
        send_block(&mut peer, &forged_child(&blocks))
            .await
            .expect("forged block 2 first");
        wait_stats(&reg, "forged #2 buffered", |s| s.outbound_pending_bytes > 0).await;
        send_block(&mut peer, &blocks[0]).await.expect("block 1");
        wait_head(&handle, head + 1, &reg).await;
        let stats = wait_stats(
            &reg,
            "buffered forged block rejected by the header pre-check",
            |s| s.peer_blocks_header_rejected >= 1 && s.peers_disconnected_misbehavior >= 1,
        )
        .await;
        assert_eq!(
            prerecover_decisions(&handle) - before,
            1,
            "only the real block may be pre-recovered: {stats:?}"
        );
        assert_eq!(handle.head_state().await.expect("head").block_num, head + 1);
        drop(peer);
        drop(listener);
        handle.wait_stopped().await.expect("clean shutdown");
    }

    /// PRR-047: a copy that waited for another copy of the same block id goes through the
    /// admission checks again once that copy is done, never straight to the chain writer:
    /// - the other copy was rejected and this one has a forged producer signature: the header
    ///   pre-check rejects it (before, it reached the writer);
    /// - the other copy was rejected and this one is honest: it takes over the in-flight slot
    ///   and is pre-recovered as the new first copy;
    /// - the other copy was accepted: this one is known, no work at all.
    #[tokio::test]
    async fn prr047_woken_duplicate_is_admitted_again_not_sent_to_the_writer() {
        let blocks = fixture_blocks();
        let tmp = TempDir::new().expect("temp dir");
        let (handle, _addr, _chain_id) = start_node_with_listener(&tmp).await;
        let writer = &handle.writer;
        let real = SignedBlock::from_fc_bytes(&blocks[0]).expect("decode fixture");
        let mut forged_sig = real.clone();
        forged_sig.signed_header.producer_signature = SignedBlock::from_fc_bytes(&blocks[1])
            .expect("decode fixture")
            .signed_header
            .producer_signature;
        let dispatch = |sb: &SignedBlock| {
            writer.dispatch_peer_block(sb.to_fc_bytes().unwrap(), sb.clone(), None)
        };

        // 1. First copy in flight, a forged-signature copy waits; the first copy is dropped.
        let PeerBlockDispatch::Admitted(first, token) = dispatch(&real) else {
            panic!("first copy must be admitted");
        };
        let PeerBlockDispatch::Duplicate(waiting) = dispatch(&forged_sig) else {
            panic!("second copy must wait for the first");
        };
        drop(first);
        drop(token);
        let mut slot = None;
        match writer.resolve_peer_block_at_turn(waiting, &mut slot).await {
            TurnDispatch::Invalid(_) => {}
            TurnDispatch::Apply(_) => panic!("a woken forged copy must not reach the writer"),
            _ => panic!("unexpected verdict for a woken forged copy"),
        }
        assert!(slot.is_none());

        // 2. Same, but the waiting copy is honest: it becomes the first copy.
        let PeerBlockDispatch::Admitted(first, token) = dispatch(&real) else {
            panic!("first copy must be admitted");
        };
        let PeerBlockDispatch::Duplicate(waiting) = dispatch(&real) else {
            panic!("second copy must wait for the first");
        };
        drop(first);
        drop(token);
        let mut slot = None;
        let TurnDispatch::Apply(pending) =
            writer.resolve_peer_block_at_turn(waiting, &mut slot).await
        else {
            panic!("a woken honest copy must be admitted");
        };
        assert!(slot.is_some(), "it owns the in-flight slot now");
        assert!(
            matches!(
                pending,
                PreRecoverPending::Running { .. } | PreRecoverPending::Ready { .. }
            ),
            "admitted and pre-checked"
        );
        let PeerBlockDispatch::Duplicate(waiting) = dispatch(&real) else {
            panic!("a third copy waits for the new first copy");
        };
        let (raw, parsed, pre) = pending.finish().await;
        writer
            .apply_pre_recovered_block(raw, parsed, pre)
            .await
            .expect("apply the honest copy");
        drop(slot);

        // 3. The first copy was accepted: the woken copy is known.
        let mut slot = None;
        assert!(matches!(
            writer.resolve_peer_block_at_turn(waiting, &mut slot).await,
            TurnDispatch::Known(_)
        ));
        assert!(slot.is_none());
        handle.wait_stopped().await.expect("clean shutdown");
    }

    /// Review (blocking): a copy waiting for another copy of its block waited without bound.
    /// When the first copy's in-flight slot is never released (its pipeline is stuck), the
    /// waiter now goes to the writer without pre-recovery after [`IN_FLIGHT_WAIT_TIMEOUT`]
    /// instead of hanging its pipeline forever.
    #[tokio::test]
    async fn prr047_in_flight_wait_is_bounded_when_the_first_copy_never_finishes() {
        let blocks = fixture_blocks();
        let tmp = TempDir::new().expect("temp dir");
        let (handle, _addr, _chain_id) = start_node_with_listener(&tmp).await;
        let writer = &handle.writer;
        let real = SignedBlock::from_fc_bytes(&blocks[0]).expect("decode fixture");
        let PeerBlockDispatch::Admitted(first, token) =
            writer.dispatch_peer_block(blocks[0].clone(), real.clone(), None)
        else {
            panic!("first copy must be admitted");
        };
        let PeerBlockDispatch::Duplicate(waiting) =
            writer.dispatch_peer_block(blocks[0].clone(), real, None)
        else {
            panic!("second copy must wait for the first");
        };
        // The first copy's slot is held for the whole test.
        const WAIT_LIMIT: Duration = Duration::from_millis(300);
        let mut slot = None;
        let verdict = tokio::time::timeout(
            WAIT_LIMIT * 10,
            writer.resolve_peer_block_at_turn_within(waiting, &mut slot, WAIT_LIMIT),
        )
        .await;
        let Ok(verdict) = verdict else {
            panic!("the wait for an in-flight copy must be bounded");
        };
        assert!(
            matches!(
                verdict,
                TurnDispatch::Apply(PreRecoverPending::Ready {
                    pre_recovered: None,
                    parsed_block: Some(_),
                    ..
                })
            ),
            "a timed-out waiter goes to the writer without pre-recovery"
        );
        assert!(slot.is_none(), "it does not take the slot it waited for");

        // A forged-signature copy that times out still gets the header pre-check: it never
        // reaches the writer for a full validation.
        let mut forged = SignedBlock::from_fc_bytes(&blocks[0]).expect("decode fixture");
        forged.signed_header.producer_signature = SignedBlock::from_fc_bytes(&blocks[1])
            .expect("decode fixture")
            .signed_header
            .producer_signature;
        let PeerBlockDispatch::Duplicate(waiting) =
            writer.dispatch_peer_block(forged.to_fc_bytes().unwrap(), forged, None)
        else {
            panic!("the forged copy waits for the first");
        };
        let verdict = tokio::time::timeout(
            WAIT_LIMIT * 10,
            writer.resolve_peer_block_at_turn_within(waiting, &mut slot, WAIT_LIMIT),
        )
        .await
        .expect("bounded");
        assert!(
            matches!(verdict, TurnDispatch::Invalid(_)),
            "a timed-out forged copy fails the header pre-check"
        );
        drop(first);
        drop(token);
        handle.wait_stopped().await.expect("clean shutdown");
    }

    /// Review (blocking): a woken copy re-dispatched at its turn waited again when yet another
    /// copy held the slot. That copy can have been admitted after the waiter, in the same
    /// pipeline, which then waited for itself forever. Now it never waits twice.
    #[tokio::test]
    async fn prr047_woken_copy_never_waits_for_a_copy_admitted_after_it() {
        let blocks = fixture_blocks();
        let tmp = TempDir::new().expect("temp dir");
        let (handle, _addr, _chain_id) = start_node_with_listener(&tmp).await;
        let writer = &handle.writer;
        let real = SignedBlock::from_fc_bytes(&blocks[0]).expect("decode fixture");
        let dispatch = || writer.dispatch_peer_block(blocks[0].clone(), real.clone(), None);
        let PeerBlockDispatch::Admitted(first, token) = dispatch() else {
            panic!("first copy must be admitted");
        };
        let PeerBlockDispatch::Duplicate(waiting) = dispatch() else {
            panic!("second copy must wait for the first");
        };
        // The first copy is dropped without a verdict (rejected forgery, closing peer, ...),
        // then a late copy is admitted behind the waiter.
        drop(first);
        drop(token);
        let PeerBlockDispatch::Admitted(late, late_token) = dispatch() else {
            panic!("the late copy takes the free slot");
        };
        let mut slot = None;
        let verdict = tokio::time::timeout(
            IN_FLIGHT_WAIT_TIMEOUT / 2,
            writer.resolve_peer_block_at_turn(waiting, &mut slot),
        )
        .await
        .unwrap_or_else(|_| panic!("the woken copy waited for a copy admitted after it"));
        assert!(
            matches!(
                verdict,
                TurnDispatch::Apply(PreRecoverPending::Ready {
                    pre_recovered: None,
                    ..
                })
            ),
            "it goes to the writer without pre-recovery"
        );
        assert!(slot.is_none());
        drop(late);
        drop(late_token);
        handle.wait_stopped().await.expect("clean shutdown");
    }

    /// Review (blocking): an outbound session drained its out-of-order buffer while still
    /// holding the in-flight slot of the block it had just applied, and a buffered block whose
    /// copy was in flight elsewhere waited for that copy. Two honest pipelines deadlocked:
    /// session A buffered N+1, then applied N (slot T_N) and waited on N+1 held by pipeline B,
    /// while B's next step waited for A to release T_N. Here B is simulated: it holds N+1 in
    /// flight and lets it go only once A released N. Both blocks must now apply.
    #[tokio::test]
    async fn prr047_outbound_buffer_drain_never_deadlocks_with_another_pipeline() {
        let blocks = fixture_blocks();
        let tmp = TempDir::new().expect("temp dir");
        let (handle, listener, chain_id) =
            super::prr050_prr051_p2p_tests::start_node_with_fake_peer(
                &tmp,
                crate::p2p::DEFAULT_MAX_FRAME_BYTES,
            )
            .await;
        let reg = handle.peer_registry();
        let (mut peer, node_hs) = accept_fake_peer(&listener, chain_id, 2).await;
        let head = node_hs.fork_db_head_num;
        assert_eq!(expect_sync_request(&mut peer).await, (head + 1, head + 2));
        let writer = &handle.writer;

        // Session A buffers N+1: its parent is unknown.
        send_block(&mut peer, &blocks[1]).await.expect("block N+1");
        wait_stats(&reg, "N+1 buffered", |s| s.outbound_pending_bytes > 0).await;

        // Pipeline B admits N and N+1, loses N without a verdict and keeps N+1 in flight.
        let n = SignedBlock::from_fc_bytes(&blocks[0]).expect("decode N");
        let n1 = SignedBlock::from_fc_bytes(&blocks[1]).expect("decode N+1");
        let PeerBlockDispatch::Admitted(b_n, b_n_token) =
            writer.dispatch_peer_block(blocks[0].clone(), n, None)
        else {
            panic!("B admits N");
        };
        let b_n1_token = match writer.dispatch_peer_block(blocks[1].clone(), n1, None) {
            PeerBlockDispatch::Admitted(_, token) | PeerBlockDispatch::Deferred(_, _, token) => {
                token
            }
            _ => panic!("B admits N+1 after its in-flight parent"),
        };
        drop(b_n);
        drop(b_n_token);
        let provider = Arc::clone(&writer.provider);
        let pipeline_b = tokio::spawn(async move {
            // B's next item waits for A's copy of N; it moves on (dropping N+1) only once A
            // has applied N and released its slot.
            loop {
                if provider.head_info().head_block_num > head
                    && provider.block_gate.in_flight_len() == 1
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            drop(b_n1_token);
        });

        send_block(&mut peer, &blocks[0]).await.expect("block N");
        wait_head(&handle, head + 2, &reg).await;
        tokio::time::timeout(FAKE_IO, pipeline_b)
            .await
            .expect("pipeline B released N+1")
            .expect("pipeline B task");
        drop(peer);
        drop(listener);
        handle.wait_stopped().await.expect("clean shutdown");
    }

    /// PRR-047: a fork-tree block whose id left [`BlockGate`]'s bounded cache (a long finality
    /// stall with many side branches) is still known through the fork tree's published node
    /// set, so its children are not declared unlinkable.
    #[tokio::test]
    async fn prr047_fork_tree_blocks_stay_linkable_after_leaving_the_gate_cache() {
        let tmp = TempDir::new().expect("temp dir");
        let (handle, _addr, _chain_id) = start_node_with_listener(&tmp).await;
        let writer = &handle.writer;
        let info = writer.provider.head_info();
        let side_num = info.head_block_num + 1;
        let mut side = [0xABu8; 32];
        side[..4].copy_from_slice(&side_num.to_be_bytes());
        let side_id = Checksum256::from_bytes(side);
        assert!(!writer.provider.block_gate.is_known(&side_id));
        let raw = heavy_block(side_id, 70_000, 1, 1);
        let child = SignedBlock::from_fc_bytes(&raw).expect("decode child");

        assert!(
            matches!(
                writer.dispatch_peer_block(raw.clone(), child.clone(), None),
                PeerBlockDispatch::Unlinkable(_)
            ),
            "an unknown parent is unlinkable"
        );

        // The side-branch block is in the fork tree (published there), not in the gate cache.
        let policy = Arc::new(
            writer
                .latest_header_state
                .read()
                .expect("head state")
                .active_finalizer_policy()
                .clone(),
        );
        let _ = writer.provider.vote_targets.publish(side_id, || {
            crate::vote_processor::VoteTarget::new(side_num, Checksum256::ZERO, policy, None)
        });
        assert!(!writer.provider.block_gate.is_known(&side_id));
        assert!(
            matches!(
                writer.dispatch_peer_block(raw.clone(), child.clone(), None),
                PeerBlockDispatch::Deferred(..)
            ),
            "a child of a fork-tree block is linkable (checked at its turn)"
        );

        // Pruned from the fork tree: unknown again.
        writer.provider.vote_targets.remove(&side_id);
        assert!(matches!(
            writer.dispatch_peer_block(raw, child, None),
            PeerBlockDispatch::Unlinkable(_)
        ));
        handle.wait_stopped().await.expect("clean shutdown");
    }

    /// PRR-047: like Spring's `rejected_block`, an unlinkable block that does not exhaust the
    /// sender's rejected-block budget is answered with a fresh handshake (so the peer learns
    /// where we are and resyncs) and the connection stays open.
    #[tokio::test]
    async fn prr047_unlinkable_block_from_an_inbound_peer_is_answered_with_a_handshake() {
        let tmp = TempDir::new().expect("temp dir");
        let (handle, addr, chain_id) = start_node_with_listener(&tmp).await;
        let reg = handle.peer_registry();
        let (mut peer, node_hs) = connect_peer(addr, chain_id, 0x93).await;
        let head = node_hs.fork_db_head_num;
        send_block(
            &mut peer,
            &heavy_block(garbage_prev(head, 0x5E), 60_000, 1, 1),
        )
        .await
        .expect("send unlinkable block");
        let deadline = Instant::now() + FAKE_IO;
        loop {
            match poll_frame(
                &mut peer,
                deadline.saturating_duration_since(Instant::now()),
            )
            .await
            {
                Polled::Frame(Some(NetMessage::Handshake(hs))) => {
                    assert_eq!(hs.fork_db_head_num, head);
                    assert!(hs.generation > node_hs.generation, "a new handshake");
                    break;
                }
                Polled::Frame(Some(NetMessage::GoAway(ga))) => {
                    panic!("unexpected go_away({:?})", ga.reason)
                }
                Polled::Frame(_) => {}
                Polled::Closed => panic!("node closed the peer after one unlinkable block"),
                Polled::Idle => panic!("no handshake after a rejected block: {:?}", reg.stats()),
            }
        }
        let stats = reg.stats();
        assert!(stats.peer_blocks_unlinkable_dropped >= 1, "{stats:?}");
        assert_eq!(stats.peers_disconnected_misbehavior, 0, "{stats:?}");
        assert_still_open(&mut peer).await;
        drop(peer);
        handle.wait_stopped().await.expect("clean shutdown");
    }
}

#[cfg(test)]
mod prr046_vote_tests {
    use super::prr047_p2p_tests::{
        assert_still_open, connect_peer, expect_closed_without_go_away, fixture_blocks,
        start_node_with_listener, wait_head,
    };
    use super::prr050_prr051_p2p_tests::{
        FAKE_IO, expect_go_away_then_close, expect_sync_request, read_msg, send_block, wait_stats,
        write_payload,
    };
    use super::*;
    use crate::p2p::{HandshakeMessage, NetMessage, TimeMessage};
    use antelope_finality::{BlsSecretKey, bls_sign_vote};
    use antelope_primitives::{WireBlsPublicKey, WireBlsSignature};
    use std::net::{IpAddr, Ipv4Addr};
    use tempfile::TempDir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::tcp::OwnedReadHalf;
    use tokio::net::{TcpListener, TcpStream};

    fn block_id_of(raw: &[u8]) -> Checksum256 {
        SignedBlock::from_fc_bytes(raw)
            .expect("decode fixture block")
            .signed_header
            .header
            .block_id()
            .expect("block id")
    }

    /// A well-formed vote on `block_id` from a real finalizer key, whose signature is a valid
    /// G2 point from another key: it decodes and passes the subgroup checks, then fails the
    /// pairing (the PRR-046 attack).
    fn forged_vote_payload(block_id: Checksum256, key: antelope_crypto::BlsPublicKey) -> Vec<u8> {
        let other = BlsSecretKey::from_seed(&[0x5Cu8; 32]).expect("bls key");
        let sig = bls_sign_vote(&other, &Checksum256([0x33u8; 32]), true).expect("sign");
        encode_vote_payload(&WireVoteMessage {
            block_id,
            strong: true,
            finalizer_key: WireBlsPublicKey::from(key),
            sig: WireBlsSignature::from(sig),
        })
        .expect("encode vote")
    }

    /// PRR-046: a peer flooding well-formed votes with invalid signatures is disconnected
    /// (without a go_away, as Spring `on_voted` closes it), its votes never reach the chain
    /// writer, and an honest peer's next block still applies. Before PRR-046 every such vote
    /// ran a pairing on the writer thread and the sender was never penalized.
    #[tokio::test]
    async fn prr046_invalid_vote_flood_closes_the_sender_and_blocks_keep_applying() {
        const FLOOD: usize = 2_000;
        let blocks = fixture_blocks();
        let tmp = TempDir::new().expect("temp dir");
        let (handle, addr, chain_id) = start_node_with_listener(&tmp).await;
        let reg = handle.peer_registry();
        let (mut honest, node_hs) = connect_peer(addr, chain_id, 0x61).await;
        let (mut attacker, _) = connect_peer(addr, chain_id, 0x62).await;
        let head = node_hs.fork_db_head_num;

        send_block(&mut honest, &blocks[0]).await.expect("block 1");
        wait_head(&handle, head + 1, &reg).await;
        let voted_id = block_id_of(&blocks[0]);
        let info = handle.writer.provider.head_info();
        assert!(
            antelope_primitives::BlockHeader::num_from_id(&voted_id) > info.lib_block_num,
            "the voted block must be above LIB: {info:?}"
        );
        let target = handle
            .writer
            .provider
            .vote_targets
            .get(&voted_id)
            .expect("applied block is a vote target");
        let key = target
            .active_policy()
            .finalizers
            .first()
            .expect("Savanna fixture has finalizers")
            .public_key;

        let payload = forged_vote_payload(voted_id, key);
        let flood = tokio::spawn(async move {
            for _ in 0..FLOOD {
                if write_payload(&mut attacker, &payload).await.is_err() {
                    break;
                }
            }
            attacker
        });
        let mut attacker = tokio::time::timeout(FAKE_IO, flood)
            .await
            .expect("flood finished or was cut off")
            .expect("flood task");
        expect_closed_without_go_away(&mut attacker).await;
        let stats = wait_stats(&reg, "attacker disconnected", |s| {
            s.peers_disconnected_misbehavior >= 1 && s.votes_rejected_invalid >= 1
        })
        .await;
        assert_eq!(stats.votes_verified, 0, "{stats:?}");
        assert!(
            stats.votes_rejected_invalid < FLOOD as u64,
            "votes of a closing connection are not verified: {stats:?}"
        );

        // Block apply was never queued behind the attacker's votes.
        send_block(&mut honest, &blocks[1]).await.expect("block 2");
        wait_head(&handle, head + 2, &reg).await;
        assert_still_open(&mut honest).await;
        drop(honest);
        handle.wait_stopped().await.expect("clean shutdown");
    }

    /// PRR-046: votes at or below LIB are dropped on arrival without verification or penalty
    /// (Spring `process_vote_message`), even with forged signatures.
    #[tokio::test]
    async fn prr046_votes_at_or_below_lib_are_dropped_without_verification() {
        const STALE: u64 = 64;
        let tmp = TempDir::new().expect("temp dir");
        let (handle, addr, chain_id) = start_node_with_listener(&tmp).await;
        let reg = handle.peer_registry();
        let (mut peer, _) = connect_peer(addr, chain_id, 0x63).await;
        let info = handle.writer.provider.head_info();
        let key = handle
            .writer
            .latest_header_state
            .read()
            .expect("head state")
            .active_finalizer_policy()
            .finalizers
            .first()
            .expect("Savanna fixture has finalizers")
            .public_key;
        for i in 0..STALE {
            let mut id = info.lib_block_id;
            if i % 2 == 1 {
                // A block number below LIB with an arbitrary id.
                let num = info.lib_block_num.saturating_sub(1 + i as u32);
                id.0[..4].copy_from_slice(&num.to_be_bytes());
                id.0[31] = i as u8;
            }
            write_payload(&mut peer, &forged_vote_payload(id, key))
                .await
                .expect("send stale vote");
        }
        let stats = wait_stats(&reg, "stale votes dropped", |s| {
            s.votes_dropped_below_lib == STALE
        })
        .await;
        assert_eq!(stats.votes_rejected_invalid, 0, "{stats:?}");
        assert_eq!(stats.peers_disconnected_misbehavior, 0, "{stats:?}");
        assert_eq!(stats.vote_verify_queue, 0, "{stats:?}");
        assert_eq!(stats.votes_early_buffered, 0, "{stats:?}");
        assert_still_open(&mut peer).await;
        drop(peer);
        handle.wait_stopped().await.expect("clean shutdown");
    }

    /// Connects an inbound full-node peer whose handshake advertises LIB and head `lib`.
    async fn connect_peer_at_lib(
        addr: SocketAddr,
        chain_id: Checksum256,
        tag: u8,
        lib: u32,
    ) -> tokio::net::TcpStream {
        let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
        let mut id = [tag; 32];
        id[..4].copy_from_slice(&lib.to_be_bytes());
        let hs = crate::p2p::HandshakeMessage::new_full_node(
            chain_id,
            Checksum256::from_bytes([tag; 32]),
            lib,
            Checksum256::from_bytes(id),
            lib,
            Checksum256::from_bytes(id),
            1,
        );
        let payload = crate::p2p::NetMessage::Handshake(Box::new(hs))
            .encode_payload()
            .expect("encode handshake");
        write_payload(&mut stream, &payload)
            .await
            .expect("send handshake");
        stream
    }

    async fn wait_known_root(reg: &PeerRegistry, root: u32) {
        let deadline = Instant::now() + FAKE_IO;
        while reg.known_peer_fork_db_root() != root {
            assert!(
                Instant::now() < deadline,
                "known peer LIB stayed {} (want {root})",
                reg.known_peer_fork_db_root()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// PRR-046: like Spring's `bcast_vote_message`, no vote (ours or a relayed one) is sent
    /// while we are syncing from a peer, i.e. while a current block connection advertised a
    /// LIB above our head; relaying resumes once no such peer is left.
    #[tokio::test]
    async fn prr046_votes_are_not_relayed_while_syncing_from_a_peer() {
        let tmp = TempDir::new().expect("temp dir");
        let (handle, addr, chain_id) = start_node_with_listener(&tmp).await;
        let reg = handle.peer_registry();
        let (mut listener_peer, node_hs) = connect_peer(addr, chain_id, 0x91).await;
        let head = node_hs.fork_db_head_num;
        let sk = BlsSecretKey::from_seed(&[0x4Du8; 32]).expect("bls key");
        let vote = WireVoteMessage {
            block_id: node_hs.fork_db_head_id,
            strong: true,
            finalizer_key: WireBlsPublicKey::from(sk.public_key()),
            sig: WireBlsSignature::from(
                bls_sign_vote(&sk, &Checksum256([0x21u8; 32]), true).expect("sign"),
            ),
        };

        let ahead = connect_peer_at_lib(addr, chain_id, 0x92, head + 1_000).await;
        wait_known_root(&reg, head + 1_000).await;
        handle.gossip.broadcast_vote(&vote);
        assert_eq!(reg.stats().votes_relay_suppressed_syncing, 1);
        while let Some(msg) = read_msg(&mut listener_peer, Duration::from_millis(300)).await {
            assert!(
                !matches!(msg, crate::p2p::NetMessage::Vote(_)),
                "a vote was relayed while syncing from a peer"
            );
        }

        drop(ahead);
        wait_known_root(&reg, 0).await;
        handle.gossip.broadcast_vote(&vote);
        let deadline = Instant::now() + FAKE_IO;
        loop {
            assert!(Instant::now() < deadline, "the vote was never relayed");
            match read_msg(&mut listener_peer, FAKE_IO).await {
                Some(crate::p2p::NetMessage::Vote(v)) => {
                    assert_eq!(v.block_id, vote.block_id);
                    break;
                }
                Some(_) => {}
                None => panic!("node closed the peer"),
            }
        }
        assert_eq!(reg.stats().votes_relay_suppressed_syncing, 1);
        drop(listener_peer);
        handle.wait_stopped().await.expect("clean shutdown");
    }

    /// A vote on `block_id` the gossip hub relays as is (relay does not verify it).
    fn relay_test_vote(block_id: Checksum256) -> WireVoteMessage {
        let sk = BlsSecretKey::from_seed(&[0x4Eu8; 32]).expect("bls key");
        WireVoteMessage {
            block_id,
            strong: true,
            finalizer_key: WireBlsPublicKey::from(sk.public_key()),
            sig: WireBlsSignature::from(
                bls_sign_vote(&sk, &Checksum256([0x22u8; 32]), true).expect("sign"),
            ),
        }
    }

    /// Broadcasts `vote` through the node's gossip hub until `peer` receives it, failing once
    /// `deadline` passes.
    async fn relay_vote_until_received(
        handle: &NodeRuntimeHandle,
        peer: &mut TcpStream,
        vote: &WireVoteMessage,
        deadline: Instant,
    ) {
        loop {
            assert!(
                Instant::now() < deadline,
                "vote relay did not resume in time: {:?}",
                handle.peer_registry().stats()
            );
            handle.gossip.broadcast_vote(vote);
            let until = Instant::now() + Duration::from_millis(250);
            while let Some(msg) =
                read_msg(peer, until.saturating_duration_since(Instant::now())).await
            {
                if let NetMessage::Vote(v) = msg
                    && v.block_id == vote.block_id
                {
                    return;
                }
            }
        }
    }

    /// One frame from `reader`: `Err` once the connection is closed, `Ok(None)` for a frame
    /// that does not decode.
    async fn read_frame(reader: &mut OwnedReadHalf) -> Result<Option<NetMessage>, ()> {
        let mut hdr = [0u8; 4];
        reader.read_exact(&mut hdr).await.map_err(|_| ())?;
        let mut body = vec![0u8; u32::from_le_bytes(hdr) as usize];
        reader.read_exact(&mut body).await.map_err(|_| ())?;
        Ok(NetMessage::decode_payload(&body).ok())
    }

    /// What a peer that never serves blocks saw until the node closed its connection.
    #[derive(Debug, Default)]
    struct NonServingPeer {
        /// The node asked it for a block range.
        sync_requested: bool,
        /// The `go_away_message` the node sent, if any.
        go_away: Option<GoAwayReason>,
    }

    /// Keeps `stream` alive the way a live but non-serving peer would: it answers the node's
    /// `time_message` pings and pings the node every 200 ms (so no read of the node ever times
    /// out), but never sends a block. Resolves once the node closes the connection.
    fn spawn_non_serving_peer(stream: TcpStream) -> tokio::task::JoinHandle<NonServingPeer> {
        let (mut reader, mut writer) = stream.into_split();
        let (reply_tx, mut reply_rx) = tokio::sync::mpsc::unbounded_channel::<NetMessage>();
        let pinger = tokio::spawn(async move {
            let mut ping = tokio::time::interval(Duration::from_millis(200));
            let mut xmt: i64 = 0;
            loop {
                let msg = tokio::select! {
                    reply = reply_rx.recv() => match reply {
                        Some(msg) => msg,
                        None => break,
                    },
                    _ = ping.tick() => {
                        xmt += 1;
                        NetMessage::Time(TimeMessage { org: 0, rec: 0, xmt, dst: 0 })
                    }
                };
                let payload = msg.encode_payload().expect("encode");
                let len = u32::try_from(payload.len()).expect("frame fits u32");
                if writer.write_all(&len.to_le_bytes()).await.is_err()
                    || writer.write_all(&payload).await.is_err()
                {
                    break;
                }
            }
        });
        tokio::spawn(async move {
            let mut seen = NonServingPeer::default();
            while let Ok(msg) = read_frame(&mut reader).await {
                match msg {
                    Some(NetMessage::Time(tm)) if tm.org == 0 && tm.xmt != 0 => {
                        let _ = reply_tx.send(NetMessage::Time(TimeMessage {
                            org: tm.xmt,
                            rec: tm.xmt,
                            xmt: tm.xmt,
                            dst: 0,
                        }));
                    }
                    Some(NetMessage::SyncRequest(sr)) if sr.end_block > 0 => {
                        seen.sync_requested = true;
                    }
                    Some(NetMessage::GoAway(ga)) => seen.go_away = Some(ga.reason),
                    _ => {}
                }
            }
            pinger.abort();
            seen
        })
    }

    /// Like Spring's `sync_timeout` (`close(true)`), an inbound sync source that delivers
    /// nothing of its range for the sync response timeout is closed without a go_away, so the
    /// LIB it advertised stops counting and vote relay (ours included) resumes. Before, the
    /// connection only stepped aside: a peer that advertised a high LIB, answered pings and
    /// never served kept every vote from being relayed for as long as it stayed connected.
    #[tokio::test]
    async fn prr046_inbound_high_lib_peer_that_never_serves_is_closed_and_vote_relay_resumes() {
        let tmp = TempDir::new().expect("temp dir");
        let (handle, addr, chain_id) = start_node_with_listener(&tmp).await;
        let reg = handle.peer_registry();
        let (mut listener_peer, node_hs) = connect_peer(addr, chain_id, 0x94).await;
        let head = node_hs.fork_db_head_num;
        let vote = relay_test_vote(node_hs.fork_db_head_id);

        let connected_at = Instant::now();
        let ahead = connect_peer_at_lib(addr, chain_id, 0x95, head + 1_000).await;
        wait_known_root(&reg, head + 1_000).await;
        let ahead = spawn_non_serving_peer(ahead);
        handle.gossip.broadcast_vote(&vote);
        assert!(reg.stats().votes_relay_suppressed_syncing >= 1);

        relay_vote_until_received(
            &handle,
            &mut listener_peer,
            &vote,
            connected_at + SYNC_RESPONSE_TIMEOUT + Duration::from_secs(3),
        )
        .await;
        let suppressed = reg.stats().votes_relay_suppressed_syncing;
        for _ in 0..3 {
            relay_vote_until_received(&handle, &mut listener_peer, &vote, Instant::now() + FAKE_IO)
                .await;
        }
        assert_eq!(reg.stats().votes_relay_suppressed_syncing, suppressed);
        assert_eq!(reg.known_peer_fork_db_root(), 0);

        let seen = tokio::time::timeout(FAKE_IO, ahead)
            .await
            .expect("the node closed the non-serving peer")
            .expect("peer task");
        assert!(seen.sync_requested, "{seen:?}");
        assert_eq!(
            seen.go_away, None,
            "Spring closes a timed-out sync source silently"
        );
        let stats = reg.stats();
        assert_eq!(stats.inbound_sync_stalls, 1, "{stats:?}");
        assert_eq!(stats.peers_disconnected_misbehavior, 0, "{stats:?}");
        drop(listener_peer);
        handle.wait_stopped().await.expect("clean shutdown");
    }

    /// Spring `connection::is_valid`: a handshake whose `fork_db_root_num` is above its own
    /// `fork_db_head_num` gets `go_away(fatal_other)` and the connection closes, on the first
    /// handshake and on a later one, and its LIB is never recorded. Before, it was recorded,
    /// and since the inbound driver never asks for blocks a peer does not claim to have, such
    /// a peer held the node in LIB catch-up (no vote relay) without ever having to serve.
    #[tokio::test]
    async fn prr046_handshake_with_lib_above_head_is_rejected_and_never_recorded() {
        let tmp = TempDir::new().expect("temp dir");
        let (handle, addr, chain_id) = start_node_with_listener(&tmp).await;
        let reg = handle.peer_registry();
        let head = handle.writer.provider.head_info().head_block_num;
        let bad_handshake = |tag: u8, root: u32, fhead: u32| {
            let hs = HandshakeMessage::new_full_node(
                chain_id,
                Checksum256::from_bytes([tag; 32]),
                root,
                Checksum256::from_bytes([0x5A; 32]),
                fhead,
                Checksum256::from_bytes([0x5B; 32]),
                1,
            );
            NetMessage::Handshake(Box::new(hs))
                .encode_payload()
                .expect("encode handshake")
        };

        let mut first = TcpStream::connect(addr).await.expect("connect");
        write_payload(&mut first, &bad_handshake(0x96, head + 2_000, head + 1_000))
            .await
            .expect("send handshake");
        assert_eq!(
            expect_go_away_then_close(&mut first).await,
            GoAwayReason::FatalOther
        );
        assert_eq!(reg.known_peer_fork_db_root(), 0);

        let (mut later, _) = connect_peer(addr, chain_id, 0x97).await;
        write_payload(&mut later, &bad_handshake(0x97, head + 1_000, head + 10))
            .await
            .expect("send re-handshake");
        assert_eq!(
            expect_go_away_then_close(&mut later).await,
            GoAwayReason::FatalOther
        );
        assert_eq!(reg.known_peer_fork_db_root(), 0);
        let stats = reg.stats();
        assert_eq!(stats.invalid_handshakes_rejected, 2, "{stats:?}");
        assert_eq!(stats.votes_relay_suppressed_syncing, 0, "{stats:?}");
        handle.wait_stopped().await.expect("clean shutdown");
    }

    /// Accepts the node's outbound connection and answers its handshake advertising a LIB
    /// `root_ahead` and a head `head_ahead` blocks past the node's head.
    async fn accept_fake_peer_with_lib(
        listener: &TcpListener,
        chain_id: Checksum256,
        root_ahead: u32,
        head_ahead: u32,
    ) -> (TcpStream, HandshakeMessage) {
        let deadline = Instant::now() + FAKE_IO;
        let (mut stream, node_hs) = 'dial: loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let (mut stream, _) = tokio::time::timeout(left, listener.accept())
                .await
                .expect("node dials the fake peer")
                .expect("accept");
            loop {
                match read_msg(&mut stream, FAKE_IO).await {
                    Some(NetMessage::Handshake(hs)) => break 'dial (stream, *hs),
                    Some(_) => {}
                    None => {
                        assert!(
                            Instant::now() < deadline,
                            "node closed before its handshake"
                        );
                        continue 'dial;
                    }
                }
            }
        };
        let reply = HandshakeMessage::new_full_node(
            chain_id,
            Checksum256::from_bytes([0x7A; 32]),
            node_hs.fork_db_head_num + root_ahead,
            Checksum256::from_bytes([0x7B; 32]),
            node_hs.fork_db_head_num + head_ahead,
            Checksum256::from_bytes([0x7C; 32]),
            1,
        );
        let payload = NetMessage::Handshake(Box::new(reply))
            .encode_payload()
            .expect("encode handshake");
        write_payload(&mut stream, &payload)
            .await
            .expect("reply handshake");
        (stream, node_hs)
    }

    /// Starts a node with a P2P listener and one configured outbound peer, `fake_listener`.
    async fn start_node_with_listener_and_peer(
        tmp: &TempDir,
        fake_listener: &TcpListener,
    ) -> (NodeRuntimeHandle, SocketAddr, Checksum256) {
        let mut cfg = super::prr052_prr078_runtime_tests::test_config(
            tmp.path().join("node"),
            ReplayBackendKind::Mem,
        );
        cfg.p2p_listen = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
        cfg.p2p_peers = vec![fake_listener.local_addr().expect("fake addr").to_string()];
        cfg.sync_batch_size = 16;
        let chain_id = cfg.chain_id;
        let handle = NodeRuntime::start(cfg).await.expect("start NodeRuntime");
        let addr = handle.p2p_local_addr().expect("p2p listen addr");
        (handle, addr, chain_id)
    }

    /// Spring `connection::is_valid` on an outbound connection: a peer whose handshake
    /// advertises a LIB above its own head gets `go_away(fatal_other)`, the session ends, and
    /// the LIB is never recorded.
    #[tokio::test]
    async fn prr046_outbound_handshake_with_lib_above_head_is_rejected_and_never_recorded() {
        let tmp = TempDir::new().expect("temp dir");
        let fake_listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("bind fake peer");
        let (handle, _addr, chain_id) =
            start_node_with_listener_and_peer(&tmp, &fake_listener).await;
        let reg = handle.peer_registry();
        let (mut fake, _) = accept_fake_peer_with_lib(&fake_listener, chain_id, 2_000, 1_000).await;
        assert_eq!(
            expect_go_away_then_close(&mut fake).await,
            GoAwayReason::FatalOther
        );
        assert_eq!(reg.known_peer_fork_db_root(), 0);
        let stats = reg.stats();
        assert_eq!(stats.invalid_handshakes_rejected, 1, "{stats:?}");
        drop(fake_listener);
        handle.wait_stopped().await.expect("clean shutdown");
    }

    /// Spring `connection::is_valid` on an outbound re-handshake: a later handshake whose
    /// `fork_db_root_num` is above its own `fork_db_head_num` gets `go_away(fatal_other)`, the
    /// session ends, and the LIB recorded from the first, valid handshake is forgotten. Before,
    /// the re-handshake's LIB was recorded (suppressing vote relay) and the session went on.
    #[tokio::test]
    async fn prr046_outbound_rehandshake_with_lib_above_head_is_rejected_and_forgotten() {
        let tmp = TempDir::new().expect("temp dir");
        let fake_listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("bind fake peer");
        let (handle, _addr, chain_id) =
            start_node_with_listener_and_peer(&tmp, &fake_listener).await;
        let reg = handle.peer_registry();
        // A valid first handshake: root = head = our head.
        let (mut fake, node_hs) = accept_fake_peer_with_lib(&fake_listener, chain_id, 0, 0).await;
        let node_head = node_hs.fork_db_head_num;
        wait_known_root(&reg, node_head).await;
        assert_eq!(reg.stats().invalid_handshakes_rejected, 0);

        // The re-handshake advertises a LIB above its own head.
        let rehandshake = HandshakeMessage::new_full_node(
            chain_id,
            Checksum256::from_bytes([0x7A; 32]),
            node_head + 1_000,
            Checksum256::from_bytes([0x7B; 32]),
            node_head + 10,
            Checksum256::from_bytes([0x7C; 32]),
            2,
        );
        let payload = NetMessage::Handshake(Box::new(rehandshake))
            .encode_payload()
            .expect("encode re-handshake");
        write_payload(&mut fake, &payload)
            .await
            .expect("send re-handshake");
        assert_eq!(
            expect_go_away_then_close(&mut fake).await,
            GoAwayReason::FatalOther
        );
        wait_known_root(&reg, 0).await;
        let stats = reg.stats();
        assert_eq!(stats.invalid_handshakes_rejected, 1, "{stats:?}");
        drop(fake_listener);
        handle.wait_stopped().await.expect("clean shutdown");
    }

    /// Like Spring's `sync_timeout` (`close(true)`), an outbound session whose peer delivers
    /// nothing of the requested range for the sync response timeout is closed, even while the
    /// peer keeps the socket busy with pings, so its LIB stops counting and vote relay resumes.
    /// Before, the stall was never detected (the range was only re-requested on a read timeout
    /// once it had arrived), and the session held the node in LIB catch-up indefinitely.
    #[tokio::test]
    async fn prr046_outbound_high_lib_peer_that_never_serves_is_closed_and_vote_relay_resumes() {
        let tmp = TempDir::new().expect("temp dir");
        let fake_listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("bind fake peer");
        let (handle, addr, chain_id) =
            start_node_with_listener_and_peer(&tmp, &fake_listener).await;
        let reg = handle.peer_registry();

        let (mut fake, node_hs) =
            accept_fake_peer_with_lib(&fake_listener, chain_id, 1_000, 2_000).await;
        let head = node_hs.fork_db_head_num;
        wait_known_root(&reg, head + 1_000).await;
        let (start, _) = expect_sync_request(&mut fake).await;
        let requested_at = Instant::now();
        assert_eq!(start, head + 1);
        let fake = spawn_non_serving_peer(fake);

        let (mut listener_peer, _) = connect_peer(addr, chain_id, 0x98).await;
        let vote = relay_test_vote(node_hs.fork_db_head_id);
        handle.gossip.broadcast_vote(&vote);
        assert!(reg.stats().votes_relay_suppressed_syncing >= 1);

        relay_vote_until_received(
            &handle,
            &mut listener_peer,
            &vote,
            requested_at + SYNC_RESPONSE_TIMEOUT + Duration::from_secs(3),
        )
        .await;
        let seen = tokio::time::timeout(FAKE_IO, fake)
            .await
            .expect("the node closed the non-serving session")
            .expect("peer task");
        assert_eq!(
            seen.go_away, None,
            "Spring closes a timed-out sync source silently"
        );
        let stats = reg.stats();
        assert_eq!(stats.outbound_sync_stalls, 1, "{stats:?}");
        assert_eq!(stats.peers_disconnected_misbehavior, 0, "{stats:?}");
        drop(listener_peer);
        drop(fake_listener);
        handle.wait_stopped().await.expect("clean shutdown");
    }
}

#[cfg(test)]
mod prr048_prr049_runtime_tests {
    use super::prr047_p2p_tests::{fixture_blocks, start_node_with_listener, wait_head};
    use super::prr050_prr051_p2p_tests::{
        FAKE_IO, accept_fake_peer, accept_fake_peer_as, expect_go_away_then_close,
        expect_sync_request, read_msg, send_block, wait_stats, write_payload,
    };
    use super::*;
    use crate::p2p::TimeMessage;
    use crate::p2p::{HandshakeMessage, NetMessage, SyncRequestMessage};
    use std::net::{IpAddr, Ipv4Addr};
    use tempfile::TempDir;
    use tokio::net::{TcpListener, TcpStream};

    /// `node_id` of the configured peer in the squatting test: lower than any `node_id` the node
    /// generates for itself in practice, so under Spring's tie-break the node's outbound session
    /// must take over from an inbound holder rather than run next to it.
    fn low_peer_node_id() -> Checksum256 {
        let mut id = [0u8; 32];
        id[31] = 1;
        Checksum256::from_bytes(id)
    }

    /// Connects to the node's listener and handshakes as `node_id` advertising `head`.
    async fn connect_inbound(
        addr: SocketAddr,
        chain_id: Checksum256,
        node_id: Checksum256,
        head: u32,
    ) -> TcpStream {
        let mut stream = TcpStream::connect(addr).await.expect("connect");
        let hs = HandshakeMessage::new_full_node(
            chain_id,
            node_id,
            0,
            Checksum256::ZERO,
            head,
            Checksum256::from_bytes([0x79; 32]),
            1,
        );
        let payload = NetMessage::Handshake(Box::new(hs))
            .encode_payload()
            .expect("encode handshake");
        write_payload(&mut stream, &payload)
            .await
            .expect("send handshake");
        loop {
            match read_msg(&mut stream, FAKE_IO).await {
                Some(NetMessage::Handshake(_)) => return stream,
                Some(NetMessage::GoAway(ga)) => panic!("go_away {:?}", ga.reason),
                Some(_) => {}
                None => panic!("node closed before its handshake"),
            }
        }
    }

    async fn node_head(handle: &NodeRuntimeHandle) -> u32 {
        handle.head_state().await.expect("head state").block_num
    }

    /// PRR-048: an inbound connection squatting the `node_id` of a configured peer no longer
    /// blocks the outbound session to that peer. Before, the outbound session was rejected as a
    /// duplicate for as long as the squatter stayed connected, and the node never synced.
    #[tokio::test]
    async fn prr048_inbound_squatter_does_not_block_configured_outbound_session() {
        let tmp = TempDir::new().expect("temp dir");
        let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("bind fake peer");
        let mut cfg = super::prr052_prr078_runtime_tests::test_config(
            tmp.path().join("node"),
            ReplayBackendKind::Mem,
        );
        cfg.p2p_listen = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
        cfg.p2p_peers = vec![listener.local_addr().unwrap().to_string()];
        let chain_id = cfg.chain_id;
        let handle = NodeRuntime::start(cfg).await.expect("start NodeRuntime");
        let reg = handle.peer_registry();
        let addr = handle.p2p_local_addr().expect("p2p listen addr");

        // The node already dialed the configured peer, which has not answered yet. A squatter
        // claims that peer's node_id on an inbound connection first.
        let fake_id = low_peer_node_id();
        assert!(reg.local_node_id().is_some_and(|local| local > fake_id));
        let mut squatter = connect_inbound(addr, chain_id, fake_id, 0).await;
        assert!(reg.contains_node_id(&fake_id));

        // The configured peer answers: the outbound session proceeds and syncs from it.
        let (mut peer, node_hs) = accept_fake_peer_as(&listener, chain_id, 2, fake_id).await;
        let head = node_hs.fork_db_head_num;
        assert_eq!(expect_sync_request(&mut peer).await, (head + 1, head + 2));

        // The squatter is evicted with go_away(duplicate).
        let mut evicted = false;
        while let Some(msg) = read_msg(&mut squatter, FAKE_IO).await {
            if let NetMessage::GoAway(ga) = msg {
                assert_eq!(ga.reason, GoAwayReason::Duplicate);
                evicted = true;
            }
        }
        assert!(evicted, "squatter must be told go_away(duplicate)");
        let stats = wait_stats(&reg, "squatter evicted", |s| s.duplicate_evictions == 1).await;
        assert_eq!(stats.peers_disconnected_misbehavior, 0, "{stats:?}");

        let blocks = fixture_blocks();
        send_block(&mut peer, &blocks[0]).await.expect("block 1");
        send_block(&mut peer, &blocks[1]).await.expect("block 2");
        wait_head(&handle, head + 2, &reg).await;
        drop(peer);
        handle.wait_stopped().await.expect("clean shutdown");
    }

    /// PRR-048: an inbound peer whose handshake shows it is ahead is used as a sync source.
    /// Before, inbound connections were never asked for blocks.
    #[tokio::test]
    async fn prr048_inbound_peer_ahead_is_used_for_sync() {
        let tmp = TempDir::new().expect("temp dir");
        let (handle, addr, chain_id) = start_node_with_listener(&tmp).await;
        let reg = handle.peer_registry();
        let head = node_head(&handle).await;
        let mut peer = connect_inbound(
            addr,
            chain_id,
            Checksum256::from_bytes([0x61; 32]),
            head + 2,
        )
        .await;
        assert_eq!(expect_sync_request(&mut peer).await, (head + 1, head + 2));
        let blocks = fixture_blocks();
        send_block(&mut peer, &blocks[0]).await.expect("block 1");
        send_block(&mut peer, &blocks[1]).await.expect("block 2");
        wait_head(&handle, head + 2, &reg).await;
        let stats = reg.stats();
        assert!(stats.inbound_sync_requests >= 1, "{stats:?}");
        assert_eq!(stats.peers_disconnected_misbehavior, 0, "{stats:?}");
        drop(peer);
        handle.wait_stopped().await.expect("clean shutdown");
    }

    /// Review (blocking): an inbound sync source that serves its whole range is not closed
    /// because our own chain writer is busy. Before, only blocks the writer validated counted
    /// as progress, so a writer busy for the sync response timeout (a snapshot, a long fork
    /// switch) made the driver cancel the range, close the connection as `SyncTimeout` and
    /// throw away the blocks it had already delivered. Spring resets `sync_wait` when a block
    /// is received, not when it is applied.
    #[tokio::test]
    async fn prr048_inbound_sync_source_is_not_timed_out_while_the_writer_is_busy() {
        let tmp = TempDir::new().expect("temp dir");
        let (handle, addr, chain_id) = start_node_with_listener(&tmp).await;
        let reg = handle.peer_registry();
        let head = node_head(&handle).await;
        let mut peer = connect_inbound(
            addr,
            chain_id,
            Checksum256::from_bytes([0x6A; 32]),
            head + 2,
        )
        .await;
        assert_eq!(expect_sync_request(&mut peer).await, (head + 1, head + 2));

        // The chain writer is busy (held) until `release` is dropped.
        let (release, hold) = std_mpsc::channel::<()>();
        handle
            .writer
            .send_cmd_async(WriterCommand::HoldForTest(hold))
            .await
            .expect("hold the writer");
        let blocks = fixture_blocks();
        send_block(&mut peer, &blocks[0]).await.expect("block 1");
        send_block(&mut peer, &blocks[1]).await.expect("block 2");

        // Well past the sync response timeout, the source must still be open and its range
        // never cancelled.
        let deadline = Instant::now() + SYNC_RESPONSE_TIMEOUT + Duration::from_secs(2);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            let mut probe = [0u8; 1];
            match tokio::time::timeout(left, peer.peek(&mut probe)).await {
                Err(_) => break,
                Ok(Ok(0) | Err(_)) => panic!(
                    "the node closed a serving sync source while its writer was busy: {:?}",
                    reg.stats()
                ),
                Ok(Ok(_)) => match read_msg(&mut peer, FAKE_IO).await {
                    Some(NetMessage::GoAway(ga)) => panic!("unexpected go_away {:?}", ga.reason),
                    Some(NetMessage::SyncRequest(SyncRequestMessage {
                        start_block: 0,
                        end_block: 0,
                    })) => panic!("the node cancelled the range: {:?}", reg.stats()),
                    Some(_) => {}
                    None => panic!("the node closed the connection: {:?}", reg.stats()),
                },
            }
        }
        let stats = reg.stats();
        assert_eq!(stats.inbound_sync_stalls, 0, "{stats:?}");
        assert_eq!(stats.peers_disconnected_misbehavior, 0, "{stats:?}");

        // Once the writer is free, the blocks it already has are applied.
        drop(release);
        wait_head(&handle, head + 2, &reg).await;
        assert_eq!(reg.stats().inbound_sync_stalls, 0);
        drop(peer);
        handle.wait_stopped().await.expect("clean shutdown");
    }

    /// PRR-048: an unlinkable block from an inbound peer (we missed its parent) makes the node
    /// request the gap from that peer instead of staying behind.
    #[tokio::test]
    async fn prr048_unlinkable_block_from_inbound_peer_requests_the_gap() {
        let tmp = TempDir::new().expect("temp dir");
        let (handle, addr, chain_id) = start_node_with_listener(&tmp).await;
        let reg = handle.peer_registry();
        let head = node_head(&handle).await;
        let mut peer =
            connect_inbound(addr, chain_id, Checksum256::from_bytes([0x62; 32]), head).await;
        let blocks = fixture_blocks();
        // Live relay of block head+2 while we never saw head+1.
        send_block(&mut peer, &blocks[1]).await.expect("block 2");
        assert_eq!(expect_sync_request(&mut peer).await, (head + 1, head + 2));
        send_block(&mut peer, &blocks[0]).await.expect("block 1");
        send_block(&mut peer, &blocks[1])
            .await
            .expect("block 2 again");
        wait_head(&handle, head + 2, &reg).await;
        drop(peer);
        handle.wait_stopped().await.expect("clean shutdown");
    }

    /// PRR-049: a Spring peer we dialed that sends `sync_request_message` (for example after it
    /// missed a block we relayed) is served on the outbound session. Before, outbound sessions
    /// ignored it and Spring's `sync_timeout` closed the connection every few seconds.
    #[tokio::test]
    async fn prr049_outbound_session_serves_peer_sync_request() {
        let tmp = TempDir::new().expect("temp dir");
        let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("bind fake peer");
        let mut cfg = super::prr052_prr078_runtime_tests::test_config(
            tmp.path().join("node"),
            ReplayBackendKind::Mem,
        );
        cfg.p2p_peers = vec![listener.local_addr().unwrap().to_string()];
        let chain_id = cfg.chain_id;
        let handle = NodeRuntime::start(cfg).await.expect("start NodeRuntime");
        let reg = handle.peer_registry();
        let (mut peer, node_hs) = accept_fake_peer(&listener, chain_id, 2).await;
        let head = node_hs.fork_db_head_num;
        assert_eq!(expect_sync_request(&mut peer).await, (head + 1, head + 2));
        let blocks = fixture_blocks();
        send_block(&mut peer, &blocks[0]).await.expect("block 1");
        send_block(&mut peer, &blocks[1]).await.expect("block 2");
        wait_head(&handle, head + 2, &reg).await;

        let payload = NetMessage::SyncRequest(SyncRequestMessage {
            start_block: head + 1,
            end_block: head + 2,
        })
        .encode_payload()
        .expect("encode sync_request");
        write_payload(&mut peer, &payload)
            .await
            .expect("send sync_request");
        let mut served = Vec::new();
        while served.len() < 2 {
            match read_msg(&mut peer, FAKE_IO).await {
                Some(NetMessage::SignedBlock(sb)) => served.push(sb.block_num()),
                Some(_) => {}
                None => panic!("outbound session never served the sync request: {served:?}"),
            }
        }
        assert_eq!(served, vec![head + 1, head + 2]);
        drop(peer);
        handle.wait_stopped().await.expect("clean shutdown");
    }

    /// Sends a `sync_request_message` and collects the block numbers served until `want` blocks
    /// arrived (or the connection goes quiet).
    async fn request_and_collect(
        stream: &mut TcpStream,
        start_block: u32,
        end_block: u32,
        want: usize,
    ) -> Vec<u32> {
        let payload = NetMessage::SyncRequest(SyncRequestMessage {
            start_block,
            end_block,
        })
        .encode_payload()
        .expect("encode sync_request");
        write_payload(stream, &payload)
            .await
            .expect("send sync_request");
        let mut served = Vec::new();
        while served.len() < want {
            match read_msg(stream, Duration::from_secs(2)).await {
                Some(NetMessage::SignedBlock(sb)) => served.push(sb.block_num()),
                Some(_) => {}
                None => break,
            }
        }
        served
    }

    /// PRR-049: a Spring peer asks for `sync-fetch-span` blocks (1000 by default) in one
    /// `sync_request_message` and closes the connection when the last block it can get never
    /// arrives. The range is served in full regardless of our own `sync_batch_size`, on inbound
    /// connections and outbound sessions alike. Before, both paths served only
    /// `sync_batch_size` blocks and went quiet. Past the last block we have, the connection is
    /// told `go_away(benign_other)` and closed, as Spring `enqueue_sync_block` does, instead of
    /// leaving the peer waiting.
    #[tokio::test]
    async fn prr049_spring_sized_sync_request_is_served_past_sync_batch_size() {
        let tmp = TempDir::new().expect("temp dir");
        let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("bind fake peer");
        let mut cfg = super::prr052_prr078_runtime_tests::test_config(
            tmp.path().join("node"),
            ReplayBackendKind::Mem,
        );
        cfg.p2p_listen = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
        cfg.p2p_peers = vec![listener.local_addr().unwrap().to_string()];
        // Smaller than the two blocks the node will hold past its root.
        cfg.sync_batch_size = 1;
        let chain_id = cfg.chain_id;
        let handle = NodeRuntime::start(cfg).await.expect("start NodeRuntime");
        let reg = handle.peer_registry();
        let addr = handle.p2p_local_addr().expect("p2p listen addr");

        let (mut peer, node_hs) = accept_fake_peer(&listener, chain_id, 2).await;
        let head = node_hs.fork_db_head_num;
        let (start, _) = expect_sync_request(&mut peer).await;
        assert_eq!(start, head + 1);
        let blocks = fixture_blocks();
        send_block(&mut peer, &blocks[0]).await.expect("block 1");
        send_block(&mut peer, &blocks[1]).await.expect("block 2");
        wait_head(&handle, head + 2, &reg).await;

        // Outbound session: the whole range we have is served.
        let served = request_and_collect(&mut peer, head + 1, head + 1000, 2).await;
        assert_eq!(served, vec![head + 1, head + 2], "outbound session");
        assert_eq!(
            expect_go_away_then_close(&mut peer).await,
            GoAwayReason::BenignOther,
            "outbound session"
        );

        // Inbound connection (behind us, so it is not a sync source): same.
        let mut inbound =
            connect_inbound(addr, chain_id, Checksum256::from_bytes([0x63; 32]), 0).await;
        let served = request_and_collect(&mut inbound, head + 1, head + 1000, 2).await;
        assert_eq!(served, vec![head + 1, head + 2], "inbound connection");
        assert_eq!(
            expect_go_away_then_close(&mut inbound).await,
            GoAwayReason::BenignOther,
            "inbound connection"
        );

        let stats = reg.stats();
        assert_eq!(stats.peers_disconnected_misbehavior, 0, "{stats:?}");
        drop(inbound);
        drop(peer);
        handle.wait_stopped().await.expect("clean shutdown");
    }

    /// Handshake payload of the fake configured peer `node_id`.
    fn fake_peer_handshake(
        chain_id: Checksum256,
        node_id: Checksum256,
        node_hs: &HandshakeMessage,
        head: u32,
        p2p_address: &str,
        generation: i16,
    ) -> Vec<u8> {
        let mut hs = HandshakeMessage::new_full_node(
            chain_id,
            node_id,
            node_hs.fork_db_root_num,
            node_hs.fork_db_root_id,
            head,
            Checksum256::from_bytes([0x78; 32]),
            generation,
        );
        hs.p2p_address = p2p_address.to_owned();
        NetMessage::Handshake(Box::new(hs))
            .encode_payload()
            .expect("encode handshake")
    }

    /// PRR-048 (Spring `is_blocks_connection`): a configured peer whose handshake marks it
    /// transaction-only (`:trx`) is never asked for blocks and its sync requests are ignored;
    /// once it re-handshakes as a blocks connection the outbound session syncs from it. Before,
    /// outbound sessions synced from (and served) every peer regardless of its mode.
    #[tokio::test]
    async fn prr048_outbound_transaction_only_peer_is_not_a_sync_source() {
        let tmp = TempDir::new().expect("temp dir");
        let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("bind fake peer");
        let mut cfg = super::prr052_prr078_runtime_tests::test_config(
            tmp.path().join("node"),
            ReplayBackendKind::Mem,
        );
        cfg.p2p_peers = vec![listener.local_addr().unwrap().to_string()];
        let chain_id = cfg.chain_id;
        let handle = NodeRuntime::start(cfg).await.expect("start NodeRuntime");
        let reg = handle.peer_registry();
        let peer_id = Checksum256::from_bytes([0x77; 32]);

        let (mut peer, _) = tokio::time::timeout(FAKE_IO, listener.accept())
            .await
            .expect("node dials the fake peer")
            .expect("accept");
        let node_hs = loop {
            match read_msg(&mut peer, FAKE_IO).await {
                Some(NetMessage::Handshake(hs)) => break *hs,
                Some(_) => {}
                None => panic!("node closed before its handshake"),
            }
        };
        let head = node_hs.fork_db_head_num;
        let trx = "192.0.2.7:9876:trx - 7777777";
        write_payload(
            &mut peer,
            &fake_peer_handshake(chain_id, peer_id, &node_hs, head + 2, trx, 1),
        )
        .await
        .expect("handshake");
        // A sync request of ours is ignored as well (no block, no go_away).
        let payload = NetMessage::SyncRequest(SyncRequestMessage {
            start_block: head,
            end_block: head,
        })
        .encode_payload()
        .expect("encode sync_request");
        write_payload(&mut peer, &payload)
            .await
            .expect("send sync_request");
        let deadline = Instant::now() + Duration::from_millis(1_500);
        while Instant::now() < deadline {
            match read_msg(&mut peer, Duration::from_millis(300)).await {
                Some(NetMessage::SyncRequest(sr)) if sr.end_block > 0 => {
                    panic!("transaction-only peer asked for blocks: {sr:?}")
                }
                Some(msg @ (NetMessage::SignedBlock(_) | NetMessage::GoAway(_))) => {
                    panic!("transaction-only peer's sync request answered: {msg:?}")
                }
                _ => {}
            }
        }
        // Blocks and votes are not broadcast to it either (Spring `for_each_block_connection`).
        let marker = |org: i64| {
            frame_payload(
                &NetMessage::Time(TimeMessage {
                    org,
                    rec: 0,
                    xmt: 0,
                    dst: 0,
                })
                .encode_payload()
                .expect("encode"),
                crate::p2p::DEFAULT_MAX_FRAME_BYTES,
            )
            .expect("frame")
        };
        assert_eq!(
            reg.broadcast_consensus_frame_except(marker(0x7771), None, None),
            0,
            "a :trx outbound session gets no blocks or votes"
        );

        // Re-handshake as a blocks connection: the session syncs from it.
        write_payload(
            &mut peer,
            &fake_peer_handshake(
                chain_id,
                peer_id,
                &node_hs,
                head + 2,
                "192.0.2.7:9876 - 7777777",
                2,
            ),
        )
        .await
        .expect("re-handshake");
        assert_eq!(expect_sync_request(&mut peer).await, (head + 1, head + 2));
        // Now a block connection: it gets blocks and votes again.
        assert_eq!(
            reg.broadcast_consensus_frame_except(marker(0x7772), None, None),
            1
        );
        loop {
            match read_msg(&mut peer, FAKE_IO).await {
                Some(NetMessage::Time(tm)) if tm.org == 0x7772 => break,
                Some(_) => {}
                None => panic!("broadcast frame never arrived"),
            }
        }
        let blocks = fixture_blocks();
        send_block(&mut peer, &blocks[0]).await.expect("block 1");
        send_block(&mut peer, &blocks[1]).await.expect("block 2");
        wait_head(&handle, head + 2, &reg).await;
        drop(peer);
        handle.wait_stopped().await.expect("clean shutdown");
    }

    /// Review (blocking): an outbound session ran each transaction from the peer inline on its
    /// read loop (signature recovery, then the chain writer), so the votes and blocks the
    /// configured peer sent after it were not read until the writer got to the transaction.
    /// Transactions now go to a session task: with the chain writer held busy, a vote sent
    /// right after a transaction still reaches the vote processor at once.
    #[tokio::test]
    async fn prr050_outbound_votes_are_read_while_a_transaction_waits_for_the_writer() {
        use antelope_finality::{BlsSecretKey, bls_sign_vote};
        let tmp = TempDir::new().expect("temp dir");
        let (handle, listener, chain_id) =
            super::prr050_prr051_p2p_tests::start_node_with_fake_peer(
                &tmp,
                crate::p2p::DEFAULT_MAX_FRAME_BYTES,
            )
            .await;
        let reg = handle.peer_registry();
        let (mut peer, _node_hs) = accept_fake_peer(&listener, chain_id, 0).await;

        // The chain writer is busy (held) until `release` is dropped.
        let (release, hold) = std_mpsc::channel::<()>();
        handle
            .writer
            .send_cmd_async(WriterCommand::HoldForTest(hold))
            .await
            .expect("hold the writer");

        let packed = PackedTransaction {
            signatures: Vec::new(),
            compression: antelope_primitives::CompressionType::None,
            packed_context_free_data: Vec::new(),
            packed_trx: vec![0x42; 64],
        };
        let mut payload = vec![8u8];
        payload.extend(packed.to_fc_bytes().expect("encode transaction"));
        write_payload(&mut peer, &payload)
            .await
            .expect("send transaction");

        // A vote right behind it (for a block at or below LIB, so the vote processor settles it
        // at once without the chain).
        let sk = BlsSecretKey::from_seed(&[0x5Au8; 32]).expect("bls key");
        let sig = bls_sign_vote(&sk, &Checksum256::ZERO, true).expect("sign");
        let vote = encode_vote_payload(&WireVoteMessage {
            block_id: Checksum256::ZERO,
            strong: true,
            finalizer_key: antelope_primitives::WireBlsPublicKey(*sk.public_key().as_bytes()),
            sig: antelope_primitives::WireBlsSignature(*sig.as_bytes()),
        })
        .expect("encode vote");
        write_payload(&mut peer, &vote).await.expect("send vote");
        let stats = wait_stats(&reg, "vote handed to the vote processor", |s| {
            s.votes_dropped_below_lib + s.votes_dropped_disabled >= 1
        })
        .await;
        assert_eq!(stats.peers_disconnected_misbehavior, 0, "{stats:?}");

        drop(release);
        drop(peer);
        handle.wait_stopped().await.expect("clean shutdown");
    }

    /// Counts the keepalive pings (`time_message` with `org == 0`) the node sends until it
    /// closes the connection.
    async fn count_pings_until_closed(stream: &mut TcpStream) -> u32 {
        let mut pings = 0;
        while let Some(msg) = read_msg(stream, FAKE_IO).await {
            if matches!(msg, NetMessage::Time(tm) if tm.org == 0 && tm.xmt != 0) {
                pings += 1;
            }
        }
        pings
    }

    /// PRR-048: `p2p-keepalive-interval-ms` applies to the listener and to outbound sessions:
    /// both ping every interval and close a peer that stayed silent for twice the interval,
    /// Spring's heartbeat timeout. Before, it was not configurable and outbound sessions used
    /// fixed 8 s pings and a 20 s idle timeout.
    #[tokio::test]
    async fn prr048_keepalive_interval_applies_to_listener_and_outbound_sessions() {
        let tmp = TempDir::new().expect("temp dir");
        let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("bind fake peer");
        let mut cfg = super::prr052_prr078_runtime_tests::test_config(
            tmp.path().join("node"),
            ReplayBackendKind::Mem,
        );
        cfg.p2p_listen = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
        cfg.p2p_peers = vec![listener.local_addr().unwrap().to_string()];
        cfg.p2p_keepalive_interval = Duration::from_millis(300);
        let chain_id = cfg.chain_id;
        let handle = NodeRuntime::start(cfg).await.expect("start NodeRuntime");
        let reg = handle.peer_registry();
        let addr = handle.p2p_local_addr().expect("p2p listen addr");

        // Neither peer ever sends anything after its handshake.
        let (mut outbound, _) = accept_fake_peer(&listener, chain_id, 0).await;
        let mut inbound =
            connect_inbound(addr, chain_id, Checksum256::from_bytes([0x64; 32]), 0).await;
        let started = Instant::now();
        let (outbound_pings, inbound_pings) = tokio::join!(
            count_pings_until_closed(&mut outbound),
            count_pings_until_closed(&mut inbound)
        );
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "silent peers are closed after twice the keepalive interval ({:?})",
            started.elapsed()
        );
        assert!(outbound_pings >= 1, "outbound session pings");
        assert!(inbound_pings >= 1, "listener pings");
        wait_stats(&reg, "both heartbeat timeouts", |s| s.idle_timeouts >= 2).await;
        handle.wait_stopped().await.expect("clean shutdown");
    }
}

#[cfg(test)]
mod prr050_prr051_framing_budget_tests {
    use super::prr047_p2p_tests::{fixture_blocks, wait_head};
    use super::prr050_prr051_p2p_tests::{
        accept_fake_peer, expect_sync_request, start_node_with_fake_peer, wait_stats, write_payload,
    };
    use super::*;
    use antelope_finality::FinalityError;
    use tempfile::TempDir;

    /// Review items 1 and 2: an outbound (operator-configured) peer's `signed_block` frame is
    /// decoded only under a decode slot of the node-wide budget, like a listener connection's,
    /// and the block it carried is stored in its canonical encoding even though the frame used
    /// a non-canonical tag and a non-canonical `transactions` length. Before, the outbound
    /// session decoded without any slot or reservation, and sliced the raw block at a fixed
    /// offset of one byte, so `[0x00, block..]` reached the writer.
    #[tokio::test]
    async fn prr050_outbound_blocks_wait_for_a_decode_slot_and_are_stored_canonically() {
        let blocks = fixture_blocks();
        let tmp = TempDir::new().expect("temp dir");
        let (handle, listener, chain_id) =
            start_node_with_fake_peer(&tmp, crate::p2p::DEFAULT_MAX_FRAME_BYTES).await;
        let reg = handle.peer_registry();
        let slots = reg.hold_all_block_decode_slots();
        let (mut peer, node_hs) = accept_fake_peer(&listener, chain_id, 1).await;
        let head = node_hs.fork_db_head_num;
        let _ = expect_sync_request(&mut peer).await;

        let sb = SignedBlock::from_fc_bytes(&blocks[0]).expect("decode fixture");
        assert_eq!(sb.signed_header.header.previous, node_hs.fork_db_head_id);
        let canonical = sb.to_fc_bytes().expect("encode fixture");
        assert_eq!(canonical, blocks[0], "fixture is canonical");
        let hdr_len = sb.signed_header.to_fc_bytes().expect("header").len();
        let count = canonical[hdr_len];
        assert!(count < 0x80, "transactions count fits one byte");
        let mut payload = vec![0x87, 0x00];
        payload.extend_from_slice(&canonical[..hdr_len]);
        payload.extend_from_slice(&[count | 0x80, 0x00]);
        payload.extend_from_slice(&canonical[hdr_len + 1..]);
        write_payload(&mut peer, &payload)
            .await
            .expect("send block");

        // No decode slot: the session must not decode (let alone apply) the block.
        tokio::time::sleep(Duration::from_millis(500)).await;
        let stats = reg.stats();
        assert_eq!(stats.outbound_block_decodes, 0, "{stats:?}");
        assert_eq!(handle.head_state().await.expect("head").block_num, head);

        drop(slots);
        wait_head(&handle, head + 1, &reg).await;
        let stats = wait_stats(&reg, "decode counted", |s| s.outbound_block_decodes >= 1).await;
        assert_eq!(stats.outbound_block_decodes, 1, "{stats:?}");
        assert_eq!(stats.noncanonical_block_frames, 1, "{stats:?}");
        assert_eq!(stats.peers_disconnected_misbehavior, 0, "{stats:?}");
        assert_eq!(
            handle.writer.provider.get_raw_block_by_num(head + 1),
            Some(canonical),
            "the stored block is the canonical encoding"
        );
        // The block's share of the budget was given back once it was applied.
        let stats = wait_stats(&reg, "budget released", |s| s.inbound_queued_bytes == 0).await;
        assert!(stats.inbound_queued_bytes_peak > 0, "{stats:?}");
        drop(peer);
        drop(listener);
        handle.wait_stopped().await.expect("clean shutdown");
    }

    /// Review item 1 (transactions): a relayed transaction is the canonical re-encoding of what
    /// was decoded, never the wire bytes (here a non-canonical signature count and trailing
    /// garbage).
    #[test]
    fn prr050_relayed_transactions_are_canonical() {
        let packed = PackedTransaction {
            signatures: Vec::new(),
            compression: antelope_primitives::CompressionType::None,
            packed_context_free_data: Vec::new(),
            packed_trx: vec![0x42; 24],
        };
        let canonical = packed.to_fc_bytes().unwrap();
        assert_eq!(canonical[0], 0, "empty signatures count");
        let mut wire = vec![0x80, 0x00];
        wire.extend_from_slice(&canonical[1..]);
        wire.extend_from_slice(&[0xEE, 0xEE]);
        let (decoded, relay) = decode_canonical_packed_transaction(&wire).expect("decodes");
        assert_eq!(decoded, packed);
        assert_eq!(relay, canonical);
        assert!(decode_canonical_packed_transaction(&[0x01]).is_none());
    }

    /// Review item 6 (PRR-051 a): Spring closes a connection at once only when a block fails
    /// `accept_block` (header, producer signature, `transaction_mroot`, QC); a block that passed
    /// those checks and then failed execution only counts in the `block_status_monitor` window.
    #[test]
    fn prr051_execution_failures_after_verified_header_checks_are_only_counted() {
        let reg = Arc::new(PeerRegistry::new());
        let exec = anyhow::Error::new(ChainError::ValidationFailed {
            block_num: 5,
            reason: "assertion failure in action".to_owned(),
        })
        .context("consensus validation failed after head #4");
        let verified = || Some(Ok(HeaderPrecheck::Verified));

        // Header checks verified: execution-class, counted, not closed.
        assert_eq!(
            block_rejection_class(&exec, verified()),
            BlockRejectionClass::Execution
        );
        let mut status = OutboundBlockStatus::default();
        for _ in 1..MAX_CONSECUTIVE_REJECTED_BLOCKS {
            assert!(
                classify_outbound_block_rejection(&exec, 5, 0, &mut status, &reg, verified)
                    .is_none()
            );
        }
        assert!(matches!(
            classify_outbound_block_rejection(&exec, 5, 0, &mut status, &reg, verified),
            Some((GoAwayReason::Validation, _))
        ));
        assert_eq!(
            reg.stats().peer_blocks_execution_rejected,
            u64::from(MAX_CONSECUTIVE_REJECTED_BLOCKS)
        );

        // Header checks failed, undecided or impossible: header-class, closes at once.
        for checks in [
            Some(Err("producer_signature is not from a key".to_owned())),
            Some(Ok(HeaderPrecheck::Undecided)),
            None,
        ] {
            assert_eq!(
                block_rejection_class(&exec, checks.clone()),
                BlockRejectionClass::Header
            );
            let mut status = OutboundBlockStatus::default();
            assert!(matches!(
                classify_outbound_block_rejection(&exec, 5, 0, &mut status, &reg, || checks),
                Some((GoAwayReason::Validation, _))
            ));
        }

        // A QC failure is header-class even when the producer checks passed (Spring
        // `invalid_qc_claim` closes immediately).
        let qc = anyhow::Error::new(ChainError::Finality(FinalityError::InvalidQcSignature {
            block_num: 4,
        }))
        .context("consensus validation failed after head #4");
        assert_eq!(
            block_rejection_class(&qc, verified()),
            BlockRejectionClass::Header
        );

        // PRR-041: a block from the future on a producer node closes at once, even when its
        // header checks pass (Spring `block_from_the_future`).
        let future = anyhow::Error::new(BlockFromTheFutureError {
            block_num: 5,
            block_id: Checksum256::ZERO,
            block_timestamp_us: 20_000_000,
            now_us: 0,
        });
        assert_eq!(
            block_rejection_class(&future, verified()),
            BlockRejectionClass::Header
        );
        let mut status = OutboundBlockStatus::default();
        assert!(matches!(
            classify_outbound_block_rejection(&future, 5, 0, &mut status, &reg, verified),
            Some((GoAwayReason::Validation, _))
        ));

        // A side branch that failed while executing for a fork switch: execution-class.
        let switch = anyhow::Error::new(BranchExecutionError(
            "fork switch block #6 execution failed".to_owned(),
        ));
        assert_eq!(
            block_rejection_class(&switch, None),
            BlockRejectionClass::Execution
        );

        // Local failures are never held against the peer, whatever the header checks say.
        let local: anyhow::Error = LocalApplyError("block log append failed".to_owned()).into();
        let mut status = OutboundBlockStatus::default();
        assert!(
            classify_outbound_block_rejection(&local, 5, 0, &mut status, &reg, verified).is_none()
        );
        assert_eq!(status.consecutive(), 0);
    }

    /// Review item 7: a reset of the sync window also resets the solicited range. Blocks of the
    /// cancelled range stay solicited only until a block from the peer is accepted again (the
    /// peer serves in order, so none of them can follow it); before, `requested_hi` only grew,
    /// so blocks above the new window stayed "solicited" forever and were never counted.
    #[test]
    fn prr051_requested_range_is_reset_with_the_window() {
        // Requested up to #500, then recovery resets the window to LIB.
        let (requested_hi, cancelled_hi) = reset_requested_range(500, 0);
        assert_eq!((requested_hi, cancelled_hi), (0, 500));
        // Blocks already queued from the cancelled range are still solicited.
        assert!(is_solicited_block(480, requested_hi, cancelled_hi));
        // New range from LIB + 1.
        let requested_hi = requested_hi.max(116);
        assert!(is_solicited_block(110, requested_hi, cancelled_hi));
        // After a block is accepted again the cancelled range is gone.
        let cancelled_hi = 0;
        assert!(is_solicited_block(116, requested_hi, cancelled_hi));
        assert!(
            !is_solicited_block(480, requested_hi, cancelled_hi),
            "a block above the new window is unsolicited now"
        );
        // Two resets in a row keep the highest cancelled range.
        assert_eq!(reset_requested_range(200, 500), (0, 500));
        assert_eq!(reset_requested_range(0, 0), (0, 0));
    }
}

#[cfg(test)]
mod prr012_prr044_read_path_tests {
    use super::prr052_prr078_runtime_tests::test_config;
    use super::*;
    use crate::trx_time_limits::ReadOnlyTrxOptions;
    use serde_json::{Value, json};
    use std::net::Ipv4Addr;
    use tempfile::TempDir;

    async fn probe_trx_limits(handle: &NodeRuntimeHandle) -> (u64, u64) {
        let (tx, rx) = oneshot::channel();
        handle
            .writer
            .send_cmd_async(WriterCommand::TrxTimeLimitsForTest { reply: tx })
            .await
            .expect("dispatch limits probe");
        rx.await.expect("limits probe reply")
    }

    fn api_node_config(tmp: &TempDir) -> NodeRuntimeConfig {
        let mut cfg = test_config(tmp.path().join("node-data"), ReplayBackendKind::Mem);
        cfg.http_listen = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
        cfg
    }

    #[tokio::test]
    async fn prr012_writer_applies_configured_trx_limits_and_runtime_updates() {
        let tmp = TempDir::new().expect("temp dir");
        let producer_cfg = ProducerNodeConfig {
            enable_producer_api: true,
            runtime_options: ProducerRuntimeOptions {
                max_transaction_time: 100,
                ..ProducerRuntimeOptions::default()
            },
            read_only_trx: ReadOnlyTrxOptions {
                read_window_time_us: 45_000,
                ..ReadOnlyTrxOptions::default()
            },
            ..ProducerNodeConfig::default()
        };
        let handle = NodeRuntime::start_with_producer(api_node_config(&tmp), producer_cfg)
            .await
            .expect("start NodeRuntime");

        // Before PRR-012 the node never configured the controller, which kept its built-in
        // (30_000, 30_000). Read-only: min(100 ms, 45 ms - 10 ms) = 35 ms (Spring formula).
        assert_eq!(probe_trx_limits(&handle).await, (100_000, 35_000));

        let base = format!("http://{}", handle.http_local_addr().expect("http addr"));
        let client = reqwest::Client::new();
        let update = |body: Value| {
            client
                .post(format!("{base}/v1/producer/update_runtime_options"))
                .json(&body)
                .send()
        };

        // Spring `update_runtime_options`: -1 is unlimited and only the speculative limit moves.
        let resp = update(json!({ "max_transaction_time": -1 }))
            .await
            .expect("update request");
        assert!(resp.status().is_success(), "{}", resp.status());
        assert_eq!(probe_trx_limits(&handle).await, (u64::MAX, 35_000));

        let resp = update(json!({ "max_transaction_time": 250 }))
            .await
            .expect("update request");
        assert!(resp.status().is_success(), "{}", resp.status());
        assert_eq!(probe_trx_limits(&handle).await, (250_000, 35_000));

        // 0 is rejected and leaves the limits unchanged.
        let resp = update(json!({ "max_transaction_time": 0 }))
            .await
            .expect("update request");
        assert_eq!(resp.status(), 400);
        assert_eq!(probe_trx_limits(&handle).await, (250_000, 35_000));

        // A valid `max_transaction_time` next to an invalid later field is rejected as a
        // whole: neither the reported/production options nor the controller limit move.
        let resp = update(json!({ "max_transaction_time": 500, "cpu_effort_percent": 0 }))
            .await
            .expect("update request");
        assert_eq!(resp.status(), 400);
        let opts: Value = client
            .post(format!("{base}/v1/producer/get_runtime_options"))
            .send()
            .await
            .expect("get_runtime_options request")
            .json()
            .await
            .expect("runtime options json");
        assert_eq!(opts["max_transaction_time"], 250, "{opts}");
        assert_eq!(probe_trx_limits(&handle).await, (250_000, 35_000));

        // One update carrying a produce-block offset (PRR-043) and an unlimited
        // `max_transaction_time` (PRR-012) applies both.
        let get_options = || async {
            client
                .post(format!("{base}/v1/producer/get_runtime_options"))
                .send()
                .await
                .expect("get_runtime_options request")
                .json::<Value>()
                .await
                .expect("runtime options json")
        };
        let resp = update(json!({ "produce_block_offset_ms": 300, "max_transaction_time": -1 }))
            .await
            .expect("update request");
        assert!(resp.status().is_success(), "{}", resp.status());
        let opts = get_options().await;
        assert_eq!(opts["produce_block_offset_ms"], 300, "{opts}");
        assert_eq!(opts["max_transaction_time"], -1, "{opts}");
        assert_eq!(probe_trx_limits(&handle).await, (u64::MAX, 35_000));

        // An out-of-range offset next to a valid `max_transaction_time` moves neither.
        let resp = update(json!({ "produce_block_offset_ms": 6_000, "max_transaction_time": 40 }))
            .await
            .expect("update request");
        assert_eq!(resp.status(), 400);
        let opts = get_options().await;
        assert_eq!(opts["produce_block_offset_ms"], 300, "{opts}");
        assert_eq!(opts["max_transaction_time"], -1, "{opts}");
        assert_eq!(probe_trx_limits(&handle).await, (u64::MAX, 35_000));

        handle.wait_stopped().await.expect("clean shutdown");
    }

    #[tokio::test]
    async fn prr012_prr044_runtime_http_gates_follow_spring_options() {
        let tmp = TempDir::new().expect("temp dir");
        let producer_cfg = ProducerNodeConfig {
            read_only_trx: ReadOnlyTrxOptions {
                threads: Some(0),
                ..ReadOnlyTrxOptions::default()
            },
            ..ProducerNodeConfig::default()
        };
        let handle = NodeRuntime::start_with_producer(api_node_config(&tmp), producer_cfg)
            .await
            .expect("start NodeRuntime");
        let base = format!("http://{}", handle.http_local_addr().expect("http addr"));
        let client = reqwest::Client::new();

        // PRR-044: account queries are off by default, so the route is an unknown endpoint.
        let resp = client
            .post(format!("{base}/v1/chain/get_accounts_by_authorizers"))
            .json(&json!({ "accounts": ["eosio"] }))
            .send()
            .await
            .expect("account query request");
        assert_eq!(resp.status(), 404);

        // PRR-012: read-only-threads = 0 keeps the route listed and fails with 3100008.
        let resp = client
            .post(format!("{base}/v1/chain/send_read_only_transaction"))
            .json(&json!({ "transaction": { "actions": [] } }))
            .send()
            .await
            .expect("read-only request");
        assert_eq!(resp.status(), 500);
        let err: Value = resp.json().await.expect("error json");
        assert_eq!(err["error"]["code"], 3_100_008);
        assert_eq!(err["error"]["name"], "unsupported_feature");

        let apis: Value = client
            .get(format!("{base}/v1/node/get_supported_apis"))
            .send()
            .await
            .expect("supported apis request")
            .json()
            .await
            .expect("supported apis json");
        let apis = apis["apis"].as_array().expect("apis array");
        assert!(
            apis.iter()
                .any(|v| v == "/v1/chain/send_read_only_transaction")
        );
        assert!(
            !apis
                .iter()
                .any(|v| v == "/v1/chain/get_accounts_by_authorizers")
        );

        // Read-only disabled: the controller's read-only limit is left untouched.
        assert_eq!(probe_trx_limits(&handle).await, (30_000, 30_000));
        handle.wait_stopped().await.expect("clean shutdown");
    }

    #[tokio::test]
    async fn prr012_producer_with_read_only_threads_fails_to_start() {
        let tmp = TempDir::new().expect("temp dir");
        let producer_cfg = ProducerNodeConfig {
            producer_names: vec!["proda".parse::<Name>().expect("name")],
            read_only_trx: ReadOnlyTrxOptions {
                threads: Some(2),
                ..ReadOnlyTrxOptions::default()
            },
            ..ProducerNodeConfig::default()
        };
        let err = NodeRuntime::start_with_producer(api_node_config(&tmp), producer_cfg)
            .await
            .err()
            .expect("producer with read-only threads must not start");
        assert!(
            format!("{err:#}").contains("read-only-threads not allowed on producer node"),
            "{err:#}"
        );

        let zero_max = ProducerNodeConfig {
            runtime_options: ProducerRuntimeOptions {
                max_transaction_time: 0,
                ..ProducerRuntimeOptions::default()
            },
            ..ProducerNodeConfig::default()
        };
        let tmp = TempDir::new().expect("temp dir");
        let err = NodeRuntime::start_with_producer(api_node_config(&tmp), zero_max)
            .await
            .err()
            .expect("max_transaction_time = 0 must not start");
        assert!(
            format!("{err:#}").contains("max_transaction_time"),
            "{err:#}"
        );
    }
}

#[cfg(test)]
mod prr045_prr064_read_path_tests {
    use super::prr047_p2p_tests::{fixture_blocks, wait_head};
    use super::prr050_prr051_p2p_tests::{accept_fake_peer, expect_sync_request, send_block};
    use super::*;
    use serde_json::{Value, json};
    use std::net::Ipv4Addr;
    use std::sync::atomic::AtomicBool;
    use tempfile::TempDir;
    use tokio::net::TcpListener;

    /// Parks the chain writer on a test barrier; it resumes when the returned sender fires or
    /// is dropped.
    async fn hold_writer(handle: &NodeRuntimeHandle) -> std_mpsc::SyncSender<()> {
        let (entered_tx, entered_rx) = oneshot::channel();
        let (release_tx, release_rx) = std_mpsc::sync_channel(1);
        handle
            .writer
            .send_cmd_async(WriterCommand::BlockForTest {
                entered: entered_tx,
                release: release_rx,
            })
            .await
            .expect("dispatch writer hold");
        entered_rx.await.expect("writer parked");
        release_tx
    }

    async fn get_info(client: &reqwest::Client, base: &str) -> (u16, Value) {
        let resp = client
            .post(format!("{base}/v1/chain/get_info"))
            .send()
            .await
            .expect("get_info request");
        let status = resp.status().as_u16();
        (status, resp.json().await.expect("get_info json"))
    }

    /// PRR-045: `get_info` is served from the snapshot the writer publishes with each head,
    /// so it answers while the writer is busy and still follows new blocks. Before, it was a
    /// writer round trip and returned 408 whenever the writer was held past the request
    /// timeout.
    #[tokio::test]
    async fn prr045_get_info_is_served_while_the_writer_is_busy() {
        let tmp = TempDir::new().expect("temp dir");
        let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("bind fake peer");
        let mut cfg = super::prr052_prr078_runtime_tests::test_config(
            tmp.path().join("node"),
            ReplayBackendKind::Mem,
        );
        cfg.http_listen = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
        cfg.p2p_listen = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
        cfg.p2p_peers = vec![listener.local_addr().unwrap().to_string()];
        let chain_id = cfg.chain_id;
        let handle = NodeRuntime::start(cfg).await.expect("start NodeRuntime");
        let reg = handle.peer_registry();
        let base = format!("http://{}", handle.http_local_addr().expect("http addr"));
        let client = reqwest::Client::new();

        let boot = handle.head_state().await.expect("head state");
        let (status, info) = get_info(&client, &base).await;
        assert_eq!(status, 200, "{info}");
        assert_eq!(info["head_block_num"], boot.block_num);
        assert_eq!(info["head_block_id"], boot.block_id.to_string());

        // The published snapshot follows applied blocks.
        let (mut peer, node_hs) = accept_fake_peer(&listener, chain_id, 2).await;
        let head = node_hs.fork_db_head_num;
        let _ = expect_sync_request(&mut peer).await;
        let blocks = fixture_blocks();
        send_block(&mut peer, &blocks[0]).await.expect("block 1");
        send_block(&mut peer, &blocks[1]).await.expect("block 2");
        wait_head(&handle, head + 2, &reg).await;
        let tip = handle.head_state().await.expect("head state");

        // Writer held well past the 500 ms request timeout: get_info still answers, with the
        // last published head.
        let release = hold_writer(&handle).await;
        for _ in 0..3 {
            let (status, info) = get_info(&client, &base).await;
            assert_eq!(status, 200, "{info}");
            assert_eq!(info["head_block_num"], tip.block_num);
            assert_eq!(info["head_block_id"], tip.block_id.to_string());
            assert_eq!(
                info["last_irreversible_block_num"],
                tip.last_irreversible_block_num
            );
            assert_eq!(info["chain_id"], chain_id.to_string());
        }
        // Account queries still go through the writer and time out while it is held.
        let resp = client
            .post(format!("{base}/v1/chain/get_account"))
            .json(&json!({ "account_name": "bp.alcor" }))
            .send()
            .await
            .expect("get_account request");
        assert_eq!(resp.status(), 408);
        release.send(()).expect("release writer");
        drop(peer);
        handle.wait_stopped().await.expect("clean shutdown");
    }

    async fn unservable_chain_info_heads(handle: &NodeRuntimeHandle) -> Vec<(u32, Checksum256)> {
        let (reply, rx) = oneshot::channel();
        handle
            .writer
            .send_cmd_async(WriterCommand::UnservableChainInfoHeadsForTest { reply })
            .await
            .expect("dispatch probe");
        rx.await.expect("probe reply")
    }

    /// PRR-045: the writer publishes a new `get_info` head only once `get_block` can serve it
    /// (the block is in the provider), as in Spring where the head is always in fork_db.
    /// Before, the snapshot was published ahead of the fork_db insert, the block log flush and
    /// the provider update, so `get_info` then `get_block(head)` could return `unknown_block`.
    #[tokio::test]
    async fn prr045_published_get_info_head_is_always_servable_by_get_block() {
        let tmp = TempDir::new().expect("temp dir");
        let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("bind fake peer");
        let mut cfg = super::prr052_prr078_runtime_tests::test_config(
            tmp.path().join("node"),
            ReplayBackendKind::Mem,
        );
        cfg.http_listen = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
        cfg.p2p_listen = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
        cfg.p2p_peers = vec![listener.local_addr().unwrap().to_string()];
        let chain_id = cfg.chain_id;
        let handle = NodeRuntime::start(cfg).await.expect("start NodeRuntime");
        let reg = handle.peer_registry();
        let base = format!("http://{}", handle.http_local_addr().expect("http addr"));
        let boot = handle.head_state().await.expect("head state");

        // Concurrent client: get_info, then get_block of the reported head, as indexers do.
        let stop = Arc::new(AtomicBool::new(false));
        let poller = {
            let stop = Arc::clone(&stop);
            let base = base.clone();
            tokio::spawn(async move {
                let client = reqwest::Client::new();
                let mut failures = Vec::new();
                while !stop.load(Ordering::Relaxed) {
                    let (status, info) = get_info(&client, &base).await;
                    assert_eq!(status, 200, "{info}");
                    let head_num = info["head_block_num"].as_u64().expect("head num");
                    if head_num <= u64::from(boot.block_num) {
                        tokio::task::yield_now().await;
                        continue;
                    }
                    let resp = client
                        .post(format!("{base}/v1/chain/get_block"))
                        .json(&json!({ "block_num_or_id": info["head_block_id"] }))
                        .send()
                        .await
                        .expect("get_block request");
                    if resp.status() != 200 {
                        failures.push((head_num, resp.status().as_u16()));
                    }
                }
                failures
            })
        };

        let (mut peer, node_hs) = accept_fake_peer(&listener, chain_id, 2).await;
        let head = node_hs.fork_db_head_num;
        let _ = expect_sync_request(&mut peer).await;
        let blocks = fixture_blocks();
        send_block(&mut peer, &blocks[0]).await.expect("block 1");
        send_block(&mut peer, &blocks[1]).await.expect("block 2");
        wait_head(&handle, head + 2, &reg).await;
        stop.store(true, Ordering::Relaxed);
        let failures = poller.await.expect("poller");
        assert!(
            failures.is_empty(),
            "get_block failed for a get_info head: {failures:?}"
        );

        // Deterministic check: every head the writer published above the boot head was
        // already servable by the provider at publish time.
        let unservable: Vec<_> = unservable_chain_info_heads(&handle)
            .await
            .into_iter()
            .filter(|(num, _)| *num > boot.block_num)
            .collect();
        assert!(
            unservable.is_empty(),
            "get_info published heads get_block could not serve yet: {unservable:?}"
        );
        let client = reqwest::Client::new();
        let (status, info) = get_info(&client, &base).await;
        assert_eq!(status, 200, "{info}");
        assert_eq!(info["head_block_num"], head + 2);
        drop(peer);
        handle.wait_stopped().await.expect("clean shutdown");
    }

    /// PRR-064: the runtime reads the account and its Spring system fields in one writer job.
    /// The fixture snapshot has no `eosio` account, hence no system ABI, so the system fields
    /// are null as when Spring's `abi_serializer::to_abi` fails,
    /// while `subjective_cpu_bill_limit` and `eosio_any_linked_actions` are always present.
    #[tokio::test]
    async fn prr064_runtime_get_account_reports_spring_fields() {
        let tmp = TempDir::new().expect("temp dir");
        let mut cfg = super::prr052_prr078_runtime_tests::test_config(
            tmp.path().join("node"),
            ReplayBackendKind::Mem,
        );
        cfg.http_listen = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
        let handle = NodeRuntime::start(cfg).await.expect("start NodeRuntime");
        let base = format!("http://{}", handle.http_local_addr().expect("http addr"));
        let client = reqwest::Client::new();

        let acct: Value = client
            .post(format!("{base}/v1/chain/get_account"))
            .json(&json!({ "account_name": "bp.alcor", "expected_core_symbol": "4,TLOS" }))
            .send()
            .await
            .expect("get_account request")
            .json()
            .await
            .expect("get_account json");
        assert_eq!(acct["account_name"], "bp.alcor", "{acct}");
        assert_eq!(acct["eosio_any_linked_actions"], json!([]), "{acct}");
        assert_eq!(acct["subjective_cpu_bill_limit"]["used"], 0, "{acct}");
        assert!(acct.get("core_liquid_balance").is_none(), "{acct}");
        assert_eq!(acct["voter_info"], Value::Null, "{acct}");

        let resp = client
            .post(format!("{base}/v1/chain/get_account"))
            .json(&json!({ "account_name": "nosuchacct" }))
            .send()
            .await
            .expect("get_account request");
        assert_eq!(resp.status(), 400);
        let resp = client
            .post(format!("{base}/v1/chain/get_account"))
            .json(&json!({ "account_name": "bp.alcor", "expected_core_symbol": "TLOS" }))
            .send()
            .await
            .expect("get_account request");
        assert_eq!(resp.status(), 400);
        handle.wait_stopped().await.expect("clean shutdown");
    }
}

/// PRR-012 / PRR-045: HTTP API work runs from the writer's API queue, below block and control
/// commands, with deadlines, cancellation, Spring row-walk limits and `compute_transaction`.
#[cfg(test)]
mod prr012_prr045_api_queue_tests {
    use super::prr052_prr078_runtime_tests::test_config;
    use super::*;
    use serde_json::{Value, json};
    use std::net::Ipv4Addr;
    use std::str::FromStr;
    use tempfile::TempDir;

    fn n(s: &str) -> Name {
        Name::from_str(s).expect("name")
    }

    async fn start(http: bool) -> (TempDir, NodeRuntimeHandle) {
        let tmp = TempDir::new().expect("temp dir");
        let mut cfg = test_config(tmp.path().join("node-data"), ReplayBackendKind::Mem);
        if http {
            cfg.http_listen = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
        }
        let handle = NodeRuntime::start(cfg).await.expect("start NodeRuntime");
        (tmp, handle)
    }

    /// The HTTP API adapter over `handle`'s writer, as the runtime builds it.
    fn api_service(
        handle: &NodeRuntimeHandle,
        timeout: Duration,
        max_scanned_rows: usize,
    ) -> Arc<RuntimeChainApiService> {
        api_service_with_scan_time_limit(handle, timeout, max_scanned_rows, None)
    }

    /// [`api_service`] with a whole-scope scan writer-time limit (`max_response_time_ms`).
    fn api_service_with_scan_time_limit(
        handle: &NodeRuntimeHandle,
        timeout: Duration,
        max_scanned_rows: usize,
        scan_time_limit: Option<Duration>,
    ) -> Arc<RuntimeChainApiService> {
        Arc::new(RuntimeChainApiService {
            timing: handle.writer.spec.timing,
            writer: handle.writer.clone(),
            gossip: handle.gossip.clone(),
            allow_snapshot_api: false,
            allow_producer_api: false,
            ha_mesh: None,
            rt_handle: tokio::runtime::Handle::current(),
            default_api_timeout: timeout,
            max_scanned_rows,
            scan_time_limit,
            account_query_index: None,
            read_view: None,
        })
    }

    /// Parks the writer on a barrier; it resumes when the returned sender fires or drops.
    async fn hold_writer(handle: &NodeRuntimeHandle) -> std_mpsc::SyncSender<()> {
        let (entered_tx, entered_rx) = oneshot::channel();
        let (release_tx, release_rx) = std_mpsc::sync_channel(1);
        handle
            .writer
            .send_cmd_async(WriterCommand::BlockForTest {
                entered: entered_tx,
                release: release_rx,
            })
            .await
            .expect("dispatch writer hold");
        entered_rx.await.expect("writer parked");
        release_tx
    }

    /// Queues a stats probe on the writer's command channel; it answers when the writer
    /// reaches it.
    async fn queue_stats_probe(
        handle: &NodeRuntimeHandle,
    ) -> oneshot::Receiver<crate::api_queue::ApiQueueStatsSnapshot> {
        let (tx, rx) = oneshot::channel();
        handle
            .writer
            .send_cmd_async(WriterCommand::ApiQueueStatsForTest { reply: tx })
            .await
            .expect("dispatch stats probe");
        rx
    }

    async fn wait_queued(handle: &NodeRuntimeHandle, lane: ApiLane, depth: usize) {
        let give_up = Instant::now() + Duration::from_secs(30);
        while handle.writer.api_queue.len(lane) < depth {
            assert!(Instant::now() < give_up, "API jobs were never queued");
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }

    /// A writer command queued behind 20 HTTP queries runs after at most one of them. Before,
    /// queries were FIFO writer commands, so all 20 ran first.
    #[tokio::test]
    async fn prr012_writer_commands_preempt_queued_api_queries() {
        const QUERIES: usize = 20;
        let (_tmp, handle) = start(false).await;
        let svc = api_service(&handle, Duration::from_secs(60), 100_000);
        let release = hold_writer(&handle).await;
        let calls: Vec<_> = (0..QUERIES)
            .map(|_| {
                let svc = Arc::clone(&svc);
                tokio::task::spawn_blocking(move || svc.get_account(n("bp.alcor")))
            })
            .collect();
        wait_queued(&handle, ApiLane::Query, QUERIES).await;
        let probe = queue_stats_probe(&handle).await;
        release.send(()).expect("release writer");

        let at_probe = probe.await.expect("probe answered").lane(ApiLane::Query);
        assert!(at_probe.executed <= 1, "{at_probe:?}");
        for call in calls {
            let info = call.await.expect("join").expect("get_account");
            assert_eq!(info.account_name, n("bp.alcor"));
        }
        let done = handle
            .writer
            .api_queue
            .metrics()
            .snapshot()
            .lane(ApiLane::Query);
        assert_eq!((done.executed, done.depth), (QUERIES as u64, 0));
        handle.wait_stopped().await.expect("clean shutdown");
    }

    /// A drain that stops for a waiting writer command leaves queries behind after consuming
    /// their doorbell; the writer re-arms itself and runs one more query slice after each
    /// command. Before, under a never-empty channel the remaining queries waited until the
    /// channel emptied: every probe below saw only the first query run.
    #[tokio::test]
    async fn prr012_writer_rearms_api_drain_after_each_command() {
        const QUERIES: usize = 3;
        let (_tmp, handle) = start(false).await;
        let svc = api_service(&handle, Duration::from_secs(60), 100_000);
        let release = hold_writer(&handle).await;
        let calls: Vec<_> = (0..QUERIES)
            .map(|_| {
                let svc = Arc::clone(&svc);
                tokio::task::spawn_blocking(move || svc.get_account(n("bp.alcor")))
            })
            .collect();
        wait_queued(&handle, ApiLane::Query, QUERIES).await;
        // Channel: [doorbell, probe 1, probe 2, probe 3]. Each probe preempts the slice that
        // runs before it, so query `i` runs just before probe `i` and the last probe sees all.
        let mut probes = Vec::new();
        for _ in 0..QUERIES {
            probes.push(queue_stats_probe(&handle).await);
        }
        release.send(()).expect("release writer");
        let mut seen = Vec::new();
        for probe in probes {
            seen.push(
                probe
                    .await
                    .expect("probe answered")
                    .lane(ApiLane::Query)
                    .executed,
            );
        }
        // Other writer commands can only make queries run earlier.
        assert_eq!(seen.last().copied(), Some(QUERIES as u64), "{seen:?}");
        assert!(seen.windows(2).all(|w| w[0] <= w[1]), "{seen:?}");
        for call in calls {
            call.await.expect("join").expect("get_account");
        }
        handle.wait_stopped().await.expect("clean shutdown");
    }

    /// A query whose caller timed out (408) is skipped when the writer reaches it. Before,
    /// it still ran on the writer after its caller had given up.
    #[tokio::test]
    async fn prr012_timed_out_api_query_is_skipped_by_the_writer() {
        let (_tmp, handle) = start(false).await;
        let svc = api_service(&handle, Duration::from_millis(200), 100_000);
        let release = hold_writer(&handle).await;
        let call = {
            let svc = Arc::clone(&svc);
            tokio::task::spawn_blocking(move || svc.get_account(n("eosio")))
        };
        let err = call
            .await
            .expect("join")
            .expect_err("writer held past the deadline");
        assert!(
            matches!(err, ApiError::Spring(SpringRpcError::DeadlineException(_))),
            "{err:?}"
        );
        let probe = queue_stats_probe(&handle).await;
        release.send(()).expect("release writer");
        let stats = probe.await.expect("probe answered").lane(ApiLane::Query);
        assert_eq!((stats.executed, stats.expired), (0, 1), "{stats:?}");
        handle.wait_stopped().await.expect("clean shutdown");
    }

    /// A request whose deadline passed before it was queued (the wait for an HTTP slot used up
    /// its budget) answers 408 without queueing anything. Before, it was queued, timed out at
    /// once and left a dead envelope holding a lane slot until the writer reached it.
    #[tokio::test]
    async fn prr012_request_past_its_deadline_is_not_queued() {
        let (_tmp, handle) = start(false).await;
        let svc = api_service(&handle, Duration::from_secs(60), 100_000);
        let release = hold_writer(&handle).await;
        let err = tokio::task::spawn_blocking(move || {
            let _ctx = crate::http_api::enter_request_context(crate::http_api::RequestContext {
                deadline: Instant::now(),
                cancel: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            });
            svc.get_account(n("eosio"))
        })
        .await
        .expect("join")
        .expect_err("deadline already passed");
        assert!(
            matches!(err, ApiError::Spring(SpringRpcError::DeadlineException(_))),
            "{err:?}"
        );
        assert_eq!(handle.writer.api_queue.len(ApiLane::Query), 0);
        release.send(()).expect("release writer");
        handle.wait_stopped().await.expect("clean shutdown");
    }

    /// A producer admin call made for an HTTP request stops waiting for a busy writer at the
    /// request deadline. Before, the blocking worker waited for the writer with no bound, long
    /// after the request had answered 408.
    #[tokio::test]
    async fn prr012_admin_call_stops_waiting_at_the_request_deadline() {
        let (_tmp, handle) = start(false).await;
        let svc = Arc::new(RuntimeChainApiService {
            timing: handle.writer.spec.timing,
            writer: handle.writer.clone(),
            gossip: handle.gossip.clone(),
            allow_snapshot_api: false,
            allow_producer_api: true,
            ha_mesh: None,
            rt_handle: tokio::runtime::Handle::current(),
            default_api_timeout: Duration::from_secs(60),
            max_scanned_rows: 100_000,
            scan_time_limit: None,
            account_query_index: None,
            read_view: None,
        });
        let release = hold_writer(&handle).await;
        let call = {
            let svc = Arc::clone(&svc);
            tokio::task::spawn_blocking(move || {
                let _ctx =
                    crate::http_api::enter_request_context(crate::http_api::RequestContext {
                        deadline: Instant::now() + Duration::from_millis(200),
                        cancel: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                    });
                svc.producer_paused()
            })
        };
        // The writer stays parked until the call has returned.
        let err = call
            .await
            .expect("join")
            .expect_err("writer held past the deadline");
        assert!(
            matches!(err, ApiError::Spring(SpringRpcError::DeadlineException(_))),
            "{err:?}"
        );
        release.send(()).expect("release writer");
        handle.wait_stopped().await.expect("clean shutdown");
    }

    /// A request that times out hands its reply channel to the late-reply hook, so a signed
    /// transaction the writer finishes after the deadline is still relayed. Before, the
    /// channel was dropped and such a transaction stayed in the local mempool unrelayed.
    #[tokio::test]
    async fn prr012_timed_out_call_hands_late_reply_to_hook() {
        let (_tmp, handle) = start(false).await;
        let svc = api_service(&handle, Duration::from_secs(60), 100_000);
        let release = hold_writer(&handle).await;
        let (late_tx, late_rx) = std_mpsc::sync_channel(1);
        let call = {
            let svc = Arc::clone(&svc);
            tokio::task::spawn_blocking(move || {
                let _ctx =
                    crate::http_api::enter_request_context(crate::http_api::RequestContext {
                        deadline: Instant::now() + Duration::from_millis(100),
                        cancel: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                    });
                svc.call_api_with_late_reply(
                    |reply| WriterApiJob::GetAccount {
                        account: n("bp.alcor"),
                        reply,
                    },
                    move |reply_rx| late_tx.send(reply_rx).expect("hand over"),
                )
            })
        };
        let err = call.await.expect("join").expect_err("writer held");
        assert!(
            matches!(err, ApiError::Spring(SpringRpcError::DeadlineException(_))),
            "{err:?}"
        );
        let reply_rx = late_rx.try_recv().expect("late hook got the reply channel");
        release.send(()).expect("release writer");
        // The writer answers the cancelled job instead of leaving the hook waiting.
        let answer =
            tokio::task::spawn_blocking(move || reply_rx.recv_timeout(Duration::from_secs(30)))
                .await
                .expect("join");
        assert!(matches!(answer, Ok(Err(ApiSkip::Expired))), "{answer:?}");
        handle.wait_stopped().await.expect("clean shutdown");
    }

    /// The late-reply hook relays exactly the signed transactions the writer newly queued.
    #[test]
    fn prr012_late_signed_trx_is_relayed_only_when_newly_queued() {
        let gossip = GossipHub::new(Arc::new(PeerRegistry::new()), 8 * 1024 * 1024);
        let packed = PackedTransaction {
            signatures: Vec::new(),
            compression: antelope_primitives::CompressionType::None,
            packed_context_free_data: Vec::new(),
            packed_trx: vec![0u8; 16],
        };
        let trace = TransactionTrace {
            id: Checksum256::default(),
            block_num: 1,
            block_time: BlockSlot::new(1),
            receipt: None,
            net_usage: 0,
            scheduled: false,
            action_traces: Vec::new(),
        };
        let relayed = |answer: Option<ApiTrxAnswer>| {
            let (tx, rx) = std_mpsc::sync_channel(1);
            if let Some(answer) = answer {
                tx.send(answer).expect("send");
            }
            drop(tx);
            relay_late_signed_trx(&rx, &gossip, &packed)
        };
        assert!(relayed(Some(Ok(Ok((trace.clone(), true))))));
        assert!(!relayed(Some(Ok(Ok((trace, false))))));
        assert!(!relayed(Some(Err(ApiSkip::Expired))));
        assert!(!relayed(None));
    }

    /// When the writer dies, a caller waiting in the API queue is answered at once instead of
    /// waiting out its deadline, and later calls fail immediately.
    #[tokio::test]
    async fn prr012_writer_exit_answers_queued_api_callers() {
        let (_tmp, handle) = start(false).await;
        let svc = api_service(&handle, Duration::from_secs(60), 100_000);
        let release = hold_writer(&handle).await;
        handle
            .writer
            .send_cmd_async(WriterCommand::PanicForTest(
                "injected chain writer panic".to_owned(),
            ))
            .await
            .expect("dispatch panic");
        let started = Instant::now();
        let call = {
            let svc = Arc::clone(&svc);
            tokio::task::spawn_blocking(move || svc.get_account(n("eosio")))
        };
        wait_queued(&handle, ApiLane::Query, 1).await;
        release.send(()).expect("release writer");
        let err = call.await.expect("join").expect_err("writer died");
        assert!(matches!(err, ApiError::Internal(_)), "{err:?}");
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "waited out its deadline"
        );

        let svc_after = Arc::clone(&svc);
        let err = tokio::task::spawn_blocking(move || svc_after.get_account(n("eosio")))
            .await
            .expect("join")
            .expect_err("queue closed");
        assert!(matches!(err, ApiError::Internal(_)), "{err:?}");
        assert!(handle.writer.api_queue.is_closed());
        let _ = handle.wait_stopped().await;
    }

    /// `get_currency_balance` scans stop at the `max_response_time_ms` writer time limit and
    /// answer 408 (here `0`, a value operators can set). Before, the scope was walked on the
    /// writer bounded only by the request deadline.
    #[tokio::test]
    async fn prr045_currency_balance_scan_time_limit_answers_deadline() {
        let (_tmp, handle) = start(false).await;
        let limited = api_service_with_scan_time_limit(
            &handle,
            Duration::from_secs(60),
            100_000,
            Some(Duration::ZERO),
        );
        let err = tokio::task::spawn_blocking(move || {
            limited.get_currency_balance(n("eosio.token"), n("bp.alcor"), Some("TLOS"))
        })
        .await
        .expect("join")
        .expect_err("time limit reached");
        assert!(
            matches!(err, ApiError::Spring(SpringRpcError::DeadlineException(ref m)) if m.contains("max_response_time_ms")),
            "{err:?}"
        );
        let svc = api_service(&handle, Duration::from_secs(60), 1);
        let balances = tokio::task::spawn_blocking(move || {
            svc.get_currency_balance(n("eosio.token"), n("bp.alcor"), Some("TLOS"))
        })
        .await
        .expect("join")
        .expect("balance");
        assert_eq!(balances.len(), 1);
        assert_eq!(balances[0].symbol, "TLOS");
        handle.wait_stopped().await.expect("clean shutdown");
    }

    /// PRR-044: `get_accounts_by_authorizers` is answered from the authorizer index on the
    /// HTTP worker. With the chain writer parked, 16 concurrent queries all succeed and no API
    /// work reaches the writer. Before, each query was a writer job walking the whole
    /// permission table, so they waited for the writer and timed out.
    #[tokio::test]
    async fn prr044_account_queries_need_no_writer_work() {
        let tmp = TempDir::new().expect("temp dir");
        let mut cfg = test_config(tmp.path().join("node-data"), ReplayBackendKind::Mem);
        cfg.http_listen = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
        let handle = NodeRuntime::start_with_producer(
            cfg,
            ProducerNodeConfig {
                enable_account_queries: true,
                ..ProducerNodeConfig::default()
            },
        )
        .await
        .expect("start NodeRuntime");
        let base = format!("http://{}", handle.http_local_addr().expect("http addr"));
        let route = "/v1/chain/get_accounts_by_authorizers";
        let body = json!({ "accounts": [{ "actor": "eosio" }], "limit": 5 });
        let client = reqwest::Client::new();

        let deadline = Instant::now() + Duration::from_secs(60);
        let first = loop {
            let (status, value) = post(&client, &base, route, body.clone()).await;
            if status == 200 {
                break value;
            }
            assert_eq!(status, 503, "only 503 is expected while seeding: {value}");
            assert!(
                Instant::now() < deadline,
                "account query index never became ready"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        assert!(
            first["accounts"].as_array().is_some_and(|a| !a.is_empty()),
            "eosio authorizes system accounts: {first}"
        );

        let executed = || {
            handle
                .writer
                .api_queue
                .metrics()
                .snapshot()
                .lane(ApiLane::Query)
                .executed
        };
        let executed_before = executed();
        let release = hold_writer(&handle).await;
        let mut queries = tokio::task::JoinSet::new();
        for _ in 0..16 {
            let client = client.clone();
            let base = base.clone();
            let body = body.clone();
            queries.spawn(async move { post(&client, &base, route, body).await });
        }
        while let Some(res) = queries.join_next().await {
            let (status, value) = res.expect("query task");
            assert_eq!(status, 200, "{value}");
            assert_eq!(value, first);
        }
        assert_eq!(
            executed(),
            executed_before,
            "no API work may reach the writer"
        );
        drop(release);
        handle.wait_stopped().await.expect("clean shutdown");
    }

    /// PRR-045 phase 2: with `[http] read_mode = "irreversible"` the chain reads come from the
    /// finalized backend on the HTTP worker. With the chain writer parked, `get_info`,
    /// `get_account`, `get_table_rows`, `get_currency_balance`, `get_abi`, `get_code_hash` and
    /// `get_producers` all answer, no API work reaches the writer, and every response reports
    /// the finalized block as head (Spring irreversible mode). Before, the node had no
    /// irreversible read mode and every one of these reads (but `get_info`) was writer work that
    /// timed out while the writer was busy.
    #[tokio::test]
    async fn prr045_irreversible_reads_need_no_writer_work() {
        for backend in [ReplayBackendKind::Mdbx, ReplayBackendKind::Redb] {
            let tmp = TempDir::new().expect("temp dir");
            let mut cfg = test_config(tmp.path().join("node-data"), backend);
            cfg.http_listen = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
            let handle = NodeRuntime::start_with_producer(
                cfg,
                ProducerNodeConfig {
                    http_read_mode: HttpReadMode::Irreversible,
                    ..ProducerNodeConfig::default()
                },
            )
            .await
            .expect("start NodeRuntime");
            let base = format!("http://{}", handle.http_local_addr().expect("http addr"));
            let client = reqwest::Client::new();

            let (status, info) = post(&client, &base, "/v1/chain/get_info", json!({})).await;
            assert_eq!(status, 200, "{backend:?}: {info}");
            assert_eq!(
                info["head_block_num"], info["last_irreversible_block_num"],
                "{backend:?}: the finalized block is head: {info}"
            );
            assert_eq!(info["head_block_id"], info["last_irreversible_block_id"]);
            let head = info["head_block_num"].as_u64().expect("head");
            assert!(
                info["fork_db_head_block_num"]
                    .as_u64()
                    .expect("fork db head")
                    >= head
            );

            let executed = || {
                handle
                    .writer
                    .api_queue
                    .metrics()
                    .snapshot()
                    .lane(ApiLane::Query)
                    .executed
            };
            let executed_before = executed();
            let release = hold_writer(&handle).await;
            let reads = [
                ("/v1/chain/get_info", json!({})),
                (
                    "/v1/chain/get_account",
                    json!({ "account_name": "bp.alcor" }),
                ),
                (
                    "/v1/chain/get_table_rows",
                    json!({ "code": "eosio", "scope": "eosio", "table": "producers", "limit": 10 }),
                ),
                (
                    "/v1/chain/get_currency_balance",
                    json!({ "code": "eosio.token", "account": "bp.alcor", "symbol": "TLOS" }),
                ),
                (
                    "/v1/chain/get_abi",
                    json!({ "account_name": "eosio.token" }),
                ),
                (
                    "/v1/chain/get_code_hash",
                    json!({ "account_name": "eosio.token" }),
                ),
                (
                    "/v1/chain/get_producers",
                    json!({ "json": true, "limit": 5 }),
                ),
            ];
            let mut answers = Vec::new();
            for (route, body) in reads {
                let (status, value) = post(&client, &base, route, body).await;
                assert_eq!(status, 200, "{backend:?} {route}: {value}");
                answers.push(value);
            }
            assert_eq!(answers[0]["head_block_num"].as_u64(), Some(head));
            assert_eq!(
                answers[1]["head_block_num"].as_u64(),
                Some(head),
                "get_account reports the finalized head: {}",
                answers[1]
            );
            assert_eq!(answers[1]["account_name"], "bp.alcor");
            assert!(
                answers[2]["rows"].as_array().is_some_and(|r| !r.is_empty()),
                "{}",
                answers[2]
            );
            assert!(
                answers[3].as_array().is_some_and(
                    |b| b.len() == 1 && b[0].as_str().is_some_and(|s| s.ends_with(" TLOS"))
                ),
                "{}",
                answers[3]
            );
            assert!(answers[4]["abi"]["tables"].is_array(), "{}", answers[4]);
            assert_eq!(answers[5]["account_name"], "eosio.token");
            assert_eq!(
                executed(),
                executed_before,
                "{backend:?}: no API work may reach the writer"
            );
            drop(release);
            handle.wait_stopped().await.expect("clean shutdown");
        }
    }

    /// The in-memory backend has no snapshot reads, so `irreversible` read mode refuses to
    /// start instead of serving head state, or torn reads, as finalized.
    #[tokio::test]
    async fn prr045_irreversible_read_mode_refuses_the_mem_backend() {
        let tmp = TempDir::new().expect("temp dir");
        let mut cfg = test_config(tmp.path().join("node-data"), ReplayBackendKind::Mem);
        cfg.http_listen = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
        let err = NodeRuntime::start_with_producer(
            cfg,
            ProducerNodeConfig {
                http_read_mode: HttpReadMode::Irreversible,
                ..ProducerNodeConfig::default()
            },
        )
        .await
        .err()
        .expect("mem backend refused");
        assert!(err.to_string().contains("read_mode"), "{err:#}");
    }

    async fn post(client: &reqwest::Client, base: &str, route: &str, body: Value) -> (u16, Value) {
        let resp = client
            .post(format!("{base}{route}"))
            .json(&body)
            .send()
            .await
            .expect("request");
        let status = resp.status().as_u16();
        (status, resp.json().await.expect("json body"))
    }

    /// Spring stops the table row walk at `http-max-response-time-ms` (or a tighter
    /// `time_limit_ms`) after at least one row, answering `more` and the key to resume from.
    /// Before, `time_limit_ms` was ignored and every row up to `limit` came back.
    #[tokio::test]
    async fn prr045_row_walk_stops_at_the_time_limit_with_more() {
        let (_tmp, handle) = start(true).await;
        let base = format!("http://{}", handle.http_local_addr().expect("http addr"));
        let client = reqwest::Client::new();
        let producers = json!({
            "code": "eosio", "scope": "eosio", "table": "producers", "limit": 1000
        });

        let (status, full) = post(
            &client,
            &base,
            "/v1/chain/get_table_rows",
            producers.clone(),
        )
        .await;
        assert_eq!(status, 200, "{full}");
        let total = full["rows"].as_array().expect("rows").len();
        assert!(total >= 2, "fixture has several producers: {full}");

        let mut limited = producers.clone();
        limited["time_limit_ms"] = json!(0);
        let (status, page) = post(&client, &base, "/v1/chain/get_table_rows", limited).await;
        assert_eq!(status, 200, "{page}");
        assert_eq!(page["rows"].as_array().expect("rows").len(), 1, "{page}");
        assert_eq!(page["rows"][0], full["rows"][0]);
        assert_eq!(page["more"], true);
        assert!(
            !page["next_key"].as_str().unwrap_or_default().is_empty(),
            "{page}"
        );

        handle.wait_stopped().await.expect("clean shutdown");
    }

    /// `compute_transaction` runs the golden block's (`eosio::claimrewards`) transaction with
    /// its signatures stripped as a Spring dry run: it executes against the snapshot head and
    /// answers its trace, but is never queued, while `push_transaction` refuses the same
    /// unsigned transaction. Before, the service had no dry-run path (the HTTP route is covered
    /// in `http_api`). The result must not depend on machine speed: the node runs with an
    /// unlimited speculative budget (`max-transaction-time = -1`, still capped by the
    /// validation deadline), since the 30 ms default can be exceeded by an interpreted
    /// debug-build `claimrewards` on a loaded machine, and the service is called with a
    /// generous request deadline (the dry run's hard deadline).
    #[tokio::test]
    async fn prr012_compute_transaction_dry_runs_an_unsigned_transaction() {
        let tmp = TempDir::new().expect("temp dir");
        let cfg = test_config(tmp.path().join("node-data"), ReplayBackendKind::Mem);
        let handle = NodeRuntime::start_with_producer(
            cfg,
            ProducerNodeConfig {
                runtime_options: ProducerRuntimeOptions {
                    max_transaction_time: -1,
                    ..ProducerRuntimeOptions::default()
                },
                ..ProducerNodeConfig::default()
            },
        )
        .await
        .expect("start NodeRuntime");
        let svc = api_service(&handle, Duration::from_secs(60), 100_000);
        // The first golden block's transaction is valid at the snapshot head (its TaPoS block
        // summary and permissions are in the minimal snapshot).
        let mut unsigned = super::prr047_p2p_tests::fixture_blocks()
            .iter()
            .flat_map(|raw| {
                SignedBlock::from_fc_bytes(raw)
                    .expect("golden block")
                    .transactions
            })
            .find_map(|receipt| match receipt.trx {
                TransactionReceiptTrx::Packed(packed) => Some(*packed),
                TransactionReceiptTrx::Id(_) => None,
            })
            .expect("a golden packed transaction");
        unsigned.signatures.clear();
        let trx_id = unsigned
            .unpack_transaction()
            .expect("unpack")
            .id()
            .expect("id");

        let trace = {
            let svc = Arc::clone(&svc);
            let unsigned = unsigned.clone();
            tokio::task::spawn_blocking(move || svc.compute_transaction(&unsigned))
                .await
                .expect("join")
                .expect("dry run")
        };
        assert_eq!(trace.id, trx_id);
        assert!(!trace.action_traces.is_empty(), "{trace:?}");
        assert_eq!(handle.mempool_len().await.expect("mempool"), 0);

        let pushed = {
            let svc = Arc::clone(&svc);
            tokio::task::spawn_blocking(move || svc.push_transaction(&unsigned, false))
                .await
                .expect("join")
        };
        assert!(
            pushed.is_err(),
            "an unsigned transaction must not be accepted"
        );
        assert_eq!(handle.mempool_len().await.expect("mempool"), 0);
        let stats = handle
            .writer
            .api_queue
            .metrics()
            .snapshot()
            .lane(ApiLane::Txn);
        assert_eq!(stats.executed, 2, "{stats:?}");
        handle.wait_stopped().await.expect("clean shutdown");
    }
}

/// PRR-044: `get_accounts_by_authorizers` is served from the authorizer index, with HTTP 503
/// while it seeds.
#[cfg(test)]
mod prr044_account_query_index_tests {
    use super::*;
    use crate::http_api::SpringErrorResponse;
    use antelope_chain::{ProducersQueryRequest, ProducersQueryResult};
    use std::net::Ipv4Addr;

    /// HTTP service whose only working method is the runtime's index-backed account query.
    struct IndexOnlyService(Option<Arc<AccountQueryIndex>>);

    fn unused<T>() -> Result<T, ApiError> {
        Err(ApiError::Internal("not used by this test".into()))
    }

    impl ChainApiService for IndexOnlyService {
        fn timing_spec(&self) -> TimingSpec {
            TimingSpec {
                block_interval_ms: 500,
                epoch_ms: 946_684_800_000,
                blocks_per_round: 12,
            }
        }
        fn get_info(&self) -> Result<ChainInfoSnapshot, ApiError> {
            unused()
        }
        fn get_signed_block(&self, _lookup: BlockLookup) -> Result<SignedBlock, ApiError> {
            unused()
        }
        fn get_account(&self, _account: Name) -> Result<AccountQueryInfo, ApiError> {
            unused()
        }
        fn get_abi_bytes(&self, _account: Name) -> Result<Vec<u8>, ApiError> {
            unused()
        }
        fn get_code_hash(&self, _account: Name) -> Result<Checksum256, ApiError> {
            unused()
        }
        fn get_raw_code_and_abi(&self, _account: Name) -> Result<RawCodeAndAbi, ApiError> {
            unused()
        }
        fn get_table_rows_raw(
            &self,
            _req: &TableRowsRequest,
        ) -> Result<TableRowsRawResult, ApiError> {
            unused()
        }
        fn get_currency_balance(
            &self,
            _code: Name,
            _account: Name,
            _symbol_filter: Option<&str>,
        ) -> Result<Vec<Asset>, ApiError> {
            unused()
        }
        fn get_currency_stats(
            &self,
            _code: Name,
            _symbol: &str,
        ) -> Result<BTreeMap<String, CurrencyStats>, ApiError> {
            unused()
        }
        fn get_producers_raw(
            &self,
            _req: &ProducersQueryRequest,
        ) -> Result<ProducersQueryResult, ApiError> {
            unused()
        }
        fn get_required_keys(
            &self,
            _trx: &Transaction,
            _available_keys: &[WirePublicKey],
        ) -> Result<Vec<WirePublicKey>, ApiError> {
            unused()
        }
        fn get_accounts_by_authorizers(
            &self,
            req: &AccountsByAuthorizersRequest,
        ) -> Result<AccountsByAuthorizersResult, ApiError> {
            account_queries_from_index(self.0.as_deref(), req)
        }
        fn push_transaction(
            &self,
            _packed_trx: &PackedTransaction,
            _read_only: bool,
        ) -> Result<TransactionTrace, ApiError> {
            unused()
        }
    }

    #[tokio::test]
    async fn prr044_endpoint_answers_503_while_the_index_seeds_then_serves_it() {
        let index = Arc::new(AccountQueryIndex::new());
        let mut cfg = HttpApiConfig::new(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
        cfg.enable_account_queries = true;
        let server = HttpApiServer::bind(cfg, Arc::new(IndexOnlyService(Some(Arc::clone(&index)))))
            .await
            .expect("bind HTTP API");
        let url = format!(
            "http://{}/v1/chain/get_accounts_by_authorizers",
            server.local_addr()
        );
        let body = serde_json::json!({ "accounts": [{ "actor": "eosio" }] });
        let http = Client::new();

        let resp = http.post(&url).json(&body).send().await.expect("request");
        assert_eq!(resp.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
        let err: SpringErrorResponse = resp.json().await.expect("Spring error body");
        assert_eq!(err.code, 503);
        assert_eq!(err.error.name, "chain_exception");
        assert!(
            err.error.details[0]
                .message
                .contains("account query index building"),
            "{err:?}"
        );

        index
            .seed_once(&MemBackend::new())
            .expect("seed empty state");
        let resp = http.post(&url).json(&body).send().await.expect("request");
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let ok: serde_json::Value = resp.json().await.expect("json");
        assert_eq!(ok, serde_json::json!({ "accounts": [] }));
        assert_eq!(index.stats().queries_ok, 1);
        assert_eq!(index.stats().queries_unavailable, 1);
        server.wait_stopped().await.expect("stop");
    }

    #[test]
    fn prr044_disabled_account_queries_are_unavailable() {
        let err = account_queries_from_index(None, &AccountsByAuthorizersRequest::default())
            .expect_err("no index");
        assert!(matches!(
            err,
            ApiError::Spring(SpringRpcError::ServiceUnavailable(_))
        ));
    }
}

#[cfg(test)]
mod finalizer_pause_tests {
    use super::*;
    use crate::finalizer_worker::FINALIZER_VOTE_QUEUE_CAPACITY;
    use crate::finalizer_worker::tests::{ack, chain, leader_store, spawn_worker, vote_job};

    /// PRR-069 / PRR-067: `pause_finalizer`, a drain and an HA handoff only report ready once
    /// no local vote round can still sign. A round blocked inside its safety persist (the
    /// quorum `safety.dat` replication ACK) past the pause deadline keeps the pause failed:
    /// the handoff stays armed with the gate open and nothing signalled, the drain stays
    /// `armed` without an exit. Before the fix the pause only logged the flush timeout and the
    /// handoff copied `safety.dat` while that round could still sign afterwards. Once the round
    /// ended (persisted, but refused its signature) the retries succeed.
    #[test]
    fn prr069_drain_and_handoff_wait_for_a_vote_round_blocked_in_its_safety_persist() {
        let timeout = Duration::from_millis(50);
        let grace = Duration::from_millis(150);
        let (gen_hs, blocks, fin_sks) = chain(1);
        let mut leader = leader_store();
        let pool = FinalizerVoterPool::new_with_store(
            leader.store.clone(),
            &gen_hs,
            vec![fin_sks[0].clone()],
        )
        .unwrap();
        let (worker, mut gossip, _hub) =
            spawn_worker(pool, leader.gate.clone(), FINALIZER_VOTE_QUEUE_CAPACITY);

        worker.submit(vote_job(&blocks[0]));
        let first = leader
            .replication
            .blocking_recv()
            .expect("replication of #101");

        // `pause_finalizer`: the queue does not drain and the round is still running.
        let err = pause_finalizer_worker(Some(&worker), timeout)
            .expect_err("a running vote round must fail the pause closed");
        assert!(
            err.to_string()
                .contains("do not copy or hand off safety.dat")
        );
        assert!(worker.is_voting_paused());

        // HA handoff: no gate revocation, no ready signal, the handoff stays armed.
        let (ready_tx, ready_rx) = watch::channel::<Option<String>>(None);
        let mut armed = None;
        assert!(
            signal_ha_handoff_ready(
                pause_finalizer_worker(Some(&worker), timeout),
                &leader.gate,
                &mut armed,
                &ready_tx,
                "prod-2".to_owned(),
                0,
            )
            .is_err()
        );
        assert!(ready_rx.borrow().is_none(), "handoff reported ready");
        assert!(leader.gate.is_signing_allowed_now());
        assert_eq!(armed, Some(("prod-2".to_owned(), 0)));

        // Drain: stays armed, no exit is triggered.
        let (drain_tx, drain_rx) = watch::channel::<Option<Duration>>(None);
        let mut drain_state = ProducerDrainState::Idle;
        assert!(
            drain_exit_after_pause(
                pause_finalizer_worker(Some(&worker), timeout),
                &mut drain_state,
                &drain_tx,
                grace,
            )
            .is_err()
        );
        assert_eq!(drain_state, ProducerDrainState::Armed);
        assert!(drain_rx.borrow().is_none(), "drain exit triggered");

        // The round ends: its record is persisted, its signature refused.
        ack(first);
        assert!(worker.wait_idle(Duration::from_secs(10)));
        assert!(worker.take_own_votes().is_empty() && gossip.try_recv().is_err());

        // The retries now report ready.
        pause_finalizer_worker(Some(&worker), timeout).expect("pause complete");
        signal_ha_handoff_ready(
            pause_finalizer_worker(Some(&worker), timeout),
            &leader.gate,
            &mut armed,
            &ready_tx,
            "prod-2".to_owned(),
            0,
        )
        .expect("handoff ready");
        assert_eq!(ready_rx.borrow().as_deref(), Some("prod-2"));
        assert!(!leader.gate.is_signing_allowed_now());
        assert_eq!(armed, None);
        drain_exit_after_pause(
            pause_finalizer_worker(Some(&worker), timeout),
            &mut drain_state,
            &drain_tx,
            grace,
        )
        .expect("drain exits");
        assert_eq!(drain_state, ProducerDrainState::Exiting);
        assert_eq!(*drain_rx.borrow(), Some(grace));
    }

    /// Without finalizer keys there is nothing to wait for.
    #[test]
    fn prr069_pause_without_finalizer_worker_is_ready_at_once() {
        assert!(pause_finalizer_worker(None, Duration::ZERO).is_ok());
    }
}
