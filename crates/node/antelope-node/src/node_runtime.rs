//! Single-writer full-node runtime (`antelope-node run`) orchestrating:
//! - Dedicated single-threaded OS chain writer owning [`SavannaChainController`]
//!   (`Mem` / `Redb` / `Mdbx`, `Wasmi` / `Winch` / `Cranelift` / `Lockstep`),
//!   [`ForkDbStore`], and durable append-only [`BlockLog`] progression,
//! - Inbound binary P2P server ([`P2pServer`]) + outbound P2P sync peers ([`P2pClient`]),
//! - Off-thread HTTP/1.1 Spring `chain_api_plugin` server ([`HttpApiServer`], keeping
//!   all JSON & `rs_abieos` ABI work strictly off the consensus writer thread),
//! - Pure-Rust RFC 6455 SHiP v1 WebSocket server ([`ShipServer`] + [`ShipArchive`]),
//! - Periodic and on-demand atomic 25-section Spring v8 portable snapshot export.
//!
//! Zero `unsafe` code throughout.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::{BufWriter, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock, mpsc as std_mpsc};
use std::thread::JoinHandle as ThreadJoinHandle;
use std::time::Duration;

use antelope_chain::{
    AccountQueryInfo, Asset, BlockApplyOutcome, ChainController, ChainError, ChainInfoSnapshot,
    CurrencyStats, ExecutionTier, HeadState, ProducersQueryRequest, ProducersQueryResult,
    RawCodeAndAbi, SavannaChainController, TableRowsRawResult, TableRowsRequest, TransactionTrace,
};
use antelope_primitives::{
    ChainSpec, Checksum256, FcDecode, FcEncode, Name, PackedTransaction, SignedBlock, TimingSpec,
    Transaction, WirePublicKey,
};
use antelope_state::{
    ChainState, DurabilityMode, FinalizedBackend, ReversibleLimits, SnapshotInput,
};
use anyhow::{Context, Result, anyhow, bail};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;

use crate::block_log::{BlockLog, ForkDbEntry, ForkDbStore};
use crate::http_api::{
    ApiError, BlockLookup, ChainApiService, HttpApiConfig, HttpApiHandle, HttpApiServer,
    SnapshotCreatedInfo,
};
use crate::p2p::{DEFAULT_SYNC_BATCH_SIZE, NetMessage, P2pClient, P2pError};
use crate::p2p_server::{
    BlockProvider, ChainHeadInfo, InboundP2pEvent, P2pServer, P2pServerConfig, P2pServerHandle,
};
use crate::replay::ReplayBackendKind;
use crate::shadow::export_snapshot_v8_atomic;
use crate::ship_server::{
    BlockPosition, DEFAULT_SHIP_ARCHIVE_CAPACITY, ShipArchive, ShipBlockRecord, ShipServer,
    ShipServerConfig, ShipServerHandle, pack_ship_traces,
};

/// Bounded command channel depth between async networking/API tasks and the single chain writer.
const WRITER_CHANNEL_CAPACITY: usize = 256;

/// Maximum buffered out-of-order blocks per outbound P2P peer sync session.
const MAX_OUTBOUND_PENDING_BLOCKS: usize = 1_024;

/// Maximum consecutive reversible blocks kept in the lock-minimal P2P/HTTP read cache.
const MAX_REVERSIBLE_CACHE_BLOCKS: usize = 2_048;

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
    pub snapshot: String,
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
    /// WASM execution tier (`wasmi`, `winch`, `cranelift`, or `lockstep`).
    pub engine: ExecutionTier,
    /// Optional local TCP address for inbound binary Antelope P2P server (`--p2p-listen`).
    pub p2p_listen: Option<SocketAddr>,
    /// Outbound P2P peers (`HOST:PORT`) to sync and follow (`--p2p-peer`, repeatable).
    pub p2p_peers: Vec<String>,
    /// Optional local TCP address for off-thread HTTP/1.1 Chain API server (`--http-listen`).
    pub http_listen: Option<SocketAddr>,
    /// Optional local TCP address for pure-Rust RFC 6455 SHiP v1 WebSocket server (`--ship-listen`).
    pub ship_listen: Option<SocketAddr>,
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

#[derive(Debug, Default)]
struct ReversibleBlockCache {
    head: ChainHeadInfo,
    by_num: BTreeMap<u32, (Checksum256, Vec<u8>)>,
    by_id: HashMap<Checksum256, Vec<u8>>,
}

/// Lock-minimal [`BlockProvider`] shared across `P2pServer`, `HttpApiServer`, and the
/// dedicated chain writer thread.
///
/// Serves reversible tip blocks from an in-memory bounded cache and finalized historical
/// blocks from the crash-safe [`BlockLog`], never blocking on consensus execution.
pub(crate) struct RuntimeBlockProvider {
    chain_id: Checksum256,
    cache: RwLock<ReversibleBlockCache>,
    block_log: RwLock<BlockLog>,
}

impl RuntimeBlockProvider {
    fn new(chain_id: Checksum256, block_log: BlockLog, initial_head: ChainHeadInfo) -> Self {
        Self {
            chain_id,
            cache: RwLock::new(ReversibleBlockCache {
                head: initial_head,
                by_num: BTreeMap::new(),
                by_id: HashMap::new(),
            }),
            block_log: RwLock::new(block_log),
        }
    }

    fn record_applied_block(
        &self,
        block_num: u32,
        block_id: Checksum256,
        raw_signed_block: Vec<u8>,
        new_head: ChainHeadInfo,
    ) {
        let mut guard = self
            .cache
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.head = new_head;
        guard
            .by_num
            .insert(block_num, (block_id, raw_signed_block.clone()));
        guard.by_id.insert(block_id, raw_signed_block);

        while guard.by_num.len() > MAX_REVERSIBLE_CACHE_BLOCKS {
            let Some(oldest) = guard.by_num.keys().next().copied() else {
                break;
            };
            if let Some((old_id, _)) = guard.by_num.remove(&oldest) {
                guard.by_id.remove(&old_id);
            }
        }
    }

    fn append_finalized_to_log(
        &self,
        block_num: u32,
        block_id: Checksum256,
        raw_signed_block: &[u8],
    ) -> Result<()> {
        let mut log = self
            .block_log
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let last = log.last_block_num().unwrap_or(0);
        if last == 0 || block_num == last.saturating_add(1) {
            log.append_raw(block_num, block_id, raw_signed_block)
                .with_context(|| {
                    format!("failed appending finalized block #{block_num} to BlockLog")
                })?;
        }
        Ok(())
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
                return Some(raw.clone());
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
                return Some(raw.clone());
            }
        }
        let log = self
            .block_log
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        log.get_raw_block_by_id(block_id).ok().flatten()
    }
}

/// Typed command messages processed sequentially on the dedicated single-writer OS thread.
enum WriterCommand {
    ApplyRawBlock {
        raw_signed_block: Vec<u8>,
        reply: oneshot::Sender<Result<BlockApplyOutcome>>,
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
    PushTransactionAsync {
        packed_trx: PackedTransaction,
        read_only: bool,
        reply: oneshot::Sender<Result<TransactionTrace, ChainError>>,
    },
    PushTransactionSync {
        packed_trx: PackedTransaction,
        read_only: bool,
        reply: std_mpsc::SyncSender<Result<TransactionTrace, ChainError>>,
    },
    Shutdown,
}

/// Dispatch client wrapping a bounded `std::sync::mpsc::SyncSender` to the dedicated
/// single-writer OS thread, safe from both async Tokio tasks and blocking HTTP worker threads.
#[derive(Clone)]
struct WriterClient {
    tx: std_mpsc::SyncSender<WriterCommand>,
    provider: Arc<RuntimeBlockProvider>,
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

    async fn apply_raw_block(&self, raw_signed_block: Vec<u8>) -> Result<BlockApplyOutcome> {
        let (reply, rx) = oneshot::channel();
        self.send_cmd_async(WriterCommand::ApplyRawBlock {
            raw_signed_block,
            reply,
        })
        .await?;
        rx.await
            .map_err(|_| anyhow!("chain writer dropped ApplyRawBlock reply"))?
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
    ) -> Result<TransactionTrace, ChainError> {
        let (reply, rx) = oneshot::channel();
        self.send_cmd_async(WriterCommand::PushTransactionAsync {
            packed_trx,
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
    p2p_broadcaster: Option<Arc<RwLock<Option<P2pServerHandle>>>>,
    allow_snapshot_api: bool,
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

    fn push_transaction(
        &self,
        packed_trx: &PackedTransaction,
        read_only: bool,
    ) -> Result<TransactionTrace, ApiError> {
        let trace = self
            .call_sync(|reply| WriterCommand::PushTransactionSync {
                packed_trx: packed_trx.clone(),
                read_only,
                reply,
            })?
            .map_err(ApiError::from)?;

        if !read_only
            && let Some(slot) = &self.p2p_broadcaster
            && let Ok(raw_trx) = packed_trx.to_fc_bytes()
            && let Ok(guard) = slot.read()
            && let Some(p2p) = guard.as_ref()
        {
            let _ = p2p.broadcast_packed_transaction(raw_trx);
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
}

/// Top-level orchestrator for `antelope-node run`.
pub struct NodeRuntime;

/// Live handle to a running full node spawned by [`NodeRuntime::start`].
pub struct NodeRuntimeHandle {
    writer: WriterClient,
    p2p_slot: Arc<RwLock<Option<P2pServerHandle>>>,
    p2p_local_addr: Option<SocketAddr>,
    http_handle: Option<HttpApiHandle>,
    http_local_addr: Option<SocketAddr>,
    ship_handle: Option<ShipServerHandle>,
    ship_local_addr: Option<SocketAddr>,
    ship_archive: Option<ShipArchive>,
    shutdown_tx: watch::Sender<bool>,
    background_tasks: Vec<JoinHandle<()>>,
    writer_thread: Option<ThreadJoinHandle<()>>,
}

impl NodeRuntimeHandle {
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

    /// Reference to the live [`ShipArchive`], if SHiP serving is enabled.
    #[must_use]
    pub const fn ship_archive(&self) -> Option<&ShipArchive> {
        self.ship_archive.as_ref()
    }

    /// Submits a raw `fc::raw`-encoded `SignedBlock` directly to the single chain writer,
    /// updating `BlockLog`, `ForkDbStore`, `ShipArchive`, and broadcasting to P2P peers.
    pub async fn apply_raw_block(&self, raw_signed_block: Vec<u8>) -> Result<BlockApplyOutcome> {
        let broadcast_bytes = raw_signed_block.clone();
        let outcome = self.writer.apply_raw_block(raw_signed_block).await?;
        if let Ok(guard) = self.p2p_slot.read()
            && let Some(p2p) = guard.as_ref()
        {
            let _ = p2p.broadcast_raw_signed_block(broadcast_bytes);
        }
        Ok(outcome)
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
        let _ = self.writer.tx.try_send(WriterCommand::Shutdown);
    }

    /// Signals graceful shutdown and awaits complete teardown of every background task,
    /// server listener, and the dedicated chain writer OS thread.
    pub async fn wait_stopped(mut self) -> Result<()> {
        self.shutdown();
        let _ = self.writer.send_cmd_async(WriterCommand::Shutdown).await;

        for task in self.background_tasks.drain(..) {
            let _ = task.await;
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
        if let Some(thread) = self.writer_thread.take() {
            let _ = tokio::task::spawn_blocking(move || thread.join()).await;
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
    initial_lib_id: Checksum256,
}

impl NodeRuntime {
    /// Bootstraps state from `config.snapshot`, starts the dedicated single-writer OS chain
    /// thread, and binds configured P2P, HTTP, and SHiP servers + outbound P2P sync peers.
    pub async fn start(config: NodeRuntimeConfig) -> Result<NodeRuntimeHandle> {
        config
            .spec
            .validate()
            .context("invalid chain specification")?;
        anyhow::ensure!(
            config.chain_id != Checksum256::ZERO,
            "chain_id must not be all zeros"
        );
        if !config.allow_chain_id_override && config.chain_id != config.spec.network.chain_id {
            bail!(
                "chain_id mismatch against ChainSpec '{}': expected {}, got {} (pass --chain-id to override)",
                config.spec.network.name,
                config.spec.network.chain_id,
                config.chain_id
            );
        }

        fs::create_dir_all(&config.data_dir)
            .with_context(|| format!("failed creating data_dir {}", config.data_dir.display()))?;
        let blocks_dir = config.data_dir.join("blocks");
        let fork_db_path = config.data_dir.join("fork_db.dat");
        let allow_snapshot_api = config.enable_admin_snapshot_api;
        let default_snapshot_dir = config
            .snapshot_dir
            .clone()
            .unwrap_or_else(|| config.data_dir.join("snapshots"));

        let (snapshot_path, _tmp_snap_guard) = resolve_runtime_snapshot(
            &config.snapshot,
            config.snapshot_sha256,
            config.allow_insecure_http,
            config.io_timeout,
        )
        .await?;

        let (cmd_tx, cmd_rx) = std_mpsc::sync_channel::<WriterCommand>(WRITER_CHANNEL_CAPACITY);
        let (ready_tx, ready_rx) = oneshot::channel::<Result<WriterStartupState>>();

        let writer_cfg = config.clone();
        let snap_for_thread = snapshot_path.clone();
        let snap_dir_for_thread = default_snapshot_dir.clone();

        let writer_thread = std::thread::Builder::new()
            .name("antelope-chain-writer".to_owned())
            .spawn(move || {
                run_writer_thread(
                    writer_cfg,
                    snap_for_thread,
                    blocks_dir,
                    fork_db_path,
                    snap_dir_for_thread,
                    cmd_rx,
                    ready_tx,
                );
            })
            .context("failed spawning dedicated antelope-chain-writer OS thread")?;

        let startup = ready_rx
            .await
            .map_err(|_| anyhow!("antelope-chain-writer exited before completing bootstrap"))??;

        let writer_client = WriterClient {
            tx: cmd_tx,
            provider: Arc::clone(&startup.provider),
        };

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut background_tasks: Vec<JoinHandle<()>> = Vec::new();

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
        let p2p_slot: Arc<RwLock<Option<P2pServerHandle>>> = Arc::new(RwLock::new(None));
        let mut p2p_local_addr: Option<SocketAddr> = None;
        if let Some(listen_addr) = config.p2p_listen {
            let mut p2p_cfg = P2pServerConfig::for_chain(listen_addr, config.chain_id);
            p2p_cfg.max_frame_bytes = config.max_frame_bytes;
            p2p_cfg.io_timeout = config.io_timeout;
            p2p_cfg.max_sync_batch_blocks = config.sync_batch_size.max(1);
            let provider_dyn: Arc<dyn BlockProvider> =
                Arc::clone(&startup.provider) as Arc<dyn BlockProvider>;
            let (handle, mut inbound_rx) = P2pServer::bind(p2p_cfg, provider_dyn)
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
            let pump_p2p = Arc::clone(&p2p_slot);
            let mut pump_shutdown = shutdown_rx.clone();
            let pump_task = tokio::spawn(async move {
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
                            raw_signed_block,
                            block,
                            ..
                        } => {
                            let head_num = pump_writer.provider.head_info().head_block_num;
                            if block.block_num() == head_num.saturating_add(1) {
                                let relay = raw_signed_block.clone();
                                if pump_writer.apply_raw_block(raw_signed_block).await.is_ok()
                                    && let Ok(guard) = pump_p2p.read()
                                    && let Some(p2p) = guard.as_ref()
                                {
                                    let _ = p2p.broadcast_raw_signed_block(relay);
                                }
                            }
                        }
                        InboundP2pEvent::PackedTransaction { raw_payload, .. } => {
                            if let Ok(packed) = PackedTransaction::from_fc_bytes(&raw_payload)
                                && pump_writer
                                    .push_transaction_async(packed, false)
                                    .await
                                    .is_ok()
                                && let Ok(guard) = pump_p2p.read()
                                && let Some(p2p) = guard.as_ref()
                            {
                                let _ = p2p.broadcast_packed_transaction(raw_payload);
                            }
                        }
                        InboundP2pEvent::Vote { vote, .. } => {
                            if let Ok(guard) = pump_p2p.read()
                                && let Some(p2p) = guard.as_ref()
                            {
                                let _ = p2p.broadcast_vote(&vote);
                            }
                        }
                    }
                }
            });
            background_tasks.push(pump_task);
            p2p_local_addr = Some(addr);
        }

        // 3. Bind off-thread HTTP/1.1 Spring Chain API server if requested.
        let (http_handle, http_local_addr) = if let Some(listen_addr) = config.http_listen {
            let mut http_cfg = HttpApiConfig::new(listen_addr);
            http_cfg.enable_admin_snapshot_api = allow_snapshot_api;
            // Allow enough request budget for atomic snapshot creation when enabled.
            if allow_snapshot_api {
                http_cfg.request_timeout = config.io_timeout.max(Duration::from_secs(10));
            }
            let api_service: Arc<dyn ChainApiService> = Arc::new(RuntimeChainApiService {
                timing: config.spec.timing,
                writer: writer_client.clone(),
                p2p_broadcaster: Some(Arc::clone(&p2p_slot)),
                allow_snapshot_api,
            });
            let handle = HttpApiServer::bind(http_cfg, api_service)
                .await
                .with_context(|| format!("failed binding HTTP API server on {listen_addr}"))?;
            let addr = handle.local_addr();
            (Some(handle), Some(addr))
        } else {
            (None, None)
        };

        // 4. Spawn outbound P2P sync tasks for each configured peer.
        for peer_addr in &config.p2p_peers {
            let peer = peer_addr.clone();
            let sync_writer = writer_client.clone();
            let sync_p2p = Arc::clone(&p2p_slot);
            let sync_chain_id = config.chain_id;
            let sync_timeout = config.io_timeout;
            let sync_max_frame = config.max_frame_bytes;
            let sync_batch = config.sync_batch_size.clamp(1, DEFAULT_SYNC_BATCH_SIZE * 4);
            let sync_shutdown = shutdown_rx.clone();
            let task = tokio::spawn(async move {
                run_outbound_p2p_peer(
                    peer,
                    sync_chain_id,
                    sync_timeout,
                    sync_max_frame,
                    sync_batch,
                    sync_writer,
                    sync_p2p,
                    sync_shutdown,
                )
                .await;
            });
            background_tasks.push(task);
        }

        println!(
            "antelope-node run: READY network={} head={} lib={} lib_id={} p2p={:?} http={:?} ship={:?}",
            config.spec.network.name,
            startup.initial_head.block_num,
            startup.initial_head.last_irreversible_block_num,
            startup.initial_lib_id,
            p2p_local_addr,
            http_local_addr,
            ship_local_addr,
        );

        Ok(NodeRuntimeHandle {
            writer: writer_client,
            p2p_slot,
            p2p_local_addr,
            http_handle,
            http_local_addr,
            ship_handle,
            ship_local_addr,
            ship_archive: startup.ship_archive,
            shutdown_tx,
            background_tasks,
            writer_thread: Some(writer_thread),
        })
    }
}

fn run_writer_thread(
    config: NodeRuntimeConfig,
    snapshot_path: PathBuf,
    blocks_dir: PathBuf,
    fork_db_path: PathBuf,
    snapshot_dir: PathBuf,
    cmd_rx: std_mpsc::Receiver<WriterCommand>,
    ready_tx: oneshot::Sender<Result<WriterStartupState>>,
) {
    match config.backend {
        ReplayBackendKind::Mem => {
            let state = ChainState::new_in_memory(ReversibleLimits::default());
            run_writer_loop(
                config,
                snapshot_path,
                blocks_dir,
                fork_db_path,
                snapshot_dir,
                state,
                cmd_rx,
                ready_tx,
            );
        }
        ReplayBackendKind::Redb => {
            let path = config
                .redb_path
                .clone()
                .unwrap_or_else(|| config.data_dir.join("state.redb"));
            match ChainState::open_redb(
                &path,
                DurabilityMode::Deferred,
                ReversibleLimits::default(),
            ) {
                Ok(state) => run_writer_loop(
                    config,
                    snapshot_path,
                    blocks_dir,
                    fork_db_path,
                    snapshot_dir,
                    state,
                    cmd_rx,
                    ready_tx,
                ),
                Err(e) => {
                    let _ = ready_tx.send(Err(anyhow!(
                        "failed opening redb state at {}: {e}",
                        path.display()
                    )));
                }
            }
        }
        ReplayBackendKind::Mdbx => {
            let path = config
                .mdbx_path
                .clone()
                .unwrap_or_else(|| config.data_dir.join("state-mdbx"));
            match ChainState::open_mdbx(
                &path,
                DurabilityMode::NoMetaSync,
                ReversibleLimits::default(),
            ) {
                Ok(state) => run_writer_loop(
                    config,
                    snapshot_path,
                    blocks_dir,
                    fork_db_path,
                    snapshot_dir,
                    state,
                    cmd_rx,
                    ready_tx,
                ),
                Err(e) => {
                    let _ = ready_tx.send(Err(anyhow!(
                        "failed opening mdbx state at {}: {e}",
                        path.display()
                    )));
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_writer_loop<B: FinalizedBackend + Send>(
    config: NodeRuntimeConfig,
    snapshot_path: PathBuf,
    blocks_dir: PathBuf,
    fork_db_path: PathBuf,
    snapshot_dir: PathBuf,
    mut state: ChainState<B>,
    cmd_rx: std_mpsc::Receiver<WriterCommand>,
    ready_tx: oneshot::Sender<Result<WriterStartupState>>,
) {
    let init_res = (|| -> Result<(SavannaChainController<B>, ForkDbStore, WriterStartupState)> {
        let _summary = state
            .load_from_v8_snapshot(SnapshotInput::Path(&snapshot_path))
            .with_context(|| {
                format!(
                    "failed loading Spring v8 snapshot from {}",
                    snapshot_path.display()
                )
            })?;

        if let Some(gp) = state.get_global_property()? {
            let snap_cid = Checksum256::from_bytes(gp.chain_id);
            if snap_cid != Checksum256::ZERO && snap_cid != config.chain_id {
                bail!(
                    "snapshot chain_id mismatch: expected {}, snapshot has {}",
                    config.chain_id,
                    snap_cid
                );
            }
        }

        let mut ctrl = SavannaChainController::from_chain_state_with_tier(
            config.spec.clone(),
            state,
            config.engine,
        )
        .context("failed initializing SavannaChainController from v8 snapshot")?;
        ctrl.set_contracts_console(config.contracts_console);

        let block_log = BlockLog::open(&blocks_dir)
            .with_context(|| format!("failed opening BlockLog at {}", blocks_dir.display()))?;
        let fork_db = ForkDbStore::open(&fork_db_path)
            .with_context(|| format!("failed opening ForkDbStore at {}", fork_db_path.display()))?;

        let initial_head = ctrl.head();
        let initial_lib_num = initial_head.last_irreversible_block_num;
        let initial_lib_id = ctrl
            .header_state()
            .core()
            .get_block_reference(initial_lib_num)
            .map_or(initial_head.block_id, |r| r.block_id);

        let head_info = ChainHeadInfo {
            lib_block_num: initial_lib_num,
            lib_block_id: initial_lib_id,
            head_block_num: initial_head.block_num,
            head_block_id: initial_head.block_id,
        };
        let provider = Arc::new(RuntimeBlockProvider::new(
            config.chain_id,
            block_log,
            head_info,
        ));

        let ship_archive = config.ship_listen.map(|_| {
            let cap = if config.ship_retain_blocks == 0 {
                DEFAULT_SHIP_ARCHIVE_CAPACITY
            } else {
                config.ship_retain_blocks
            };
            let archive = ShipArchive::new(
                config.chain_id,
                cap,
                true,
                true,
                config.finality_data_history,
            );
            archive.set_initial_head(
                BlockPosition {
                    block_num: initial_head.block_num,
                    block_id: initial_head.block_id,
                },
                BlockPosition {
                    block_num: initial_lib_num,
                    block_id: initial_lib_id,
                },
            );
            archive
        });

        Ok((
            ctrl,
            fork_db,
            WriterStartupState {
                provider,
                ship_archive,
                initial_head,
                initial_lib_id,
            },
        ))
    })();

    let (mut ctrl, mut fork_db, startup) = match init_res {
        Ok(tuple) => tuple,
        Err(e) => {
            let _ = ready_tx.send(Err(e));
            return;
        }
    };

    let provider = Arc::clone(&startup.provider);
    let ship_archive = startup.ship_archive.clone();
    if ready_tx.send(Ok(startup)).is_err() {
        return;
    }

    let mut applied_since_boot: u64 = 0;

    while let Ok(cmd) = cmd_rx.recv() {
        match cmd {
            WriterCommand::Shutdown => {
                let _ = fork_db.persist();
                let _ = ctrl.state().backend().sync();
                break;
            }
            WriterCommand::HeadState { reply } => {
                let _ = reply.send(ctrl.head());
            }
            WriterCommand::ApplyRawBlock {
                raw_signed_block,
                reply,
            } => {
                let res = apply_block_in_writer(
                    &mut ctrl,
                    &mut fork_db,
                    &provider,
                    ship_archive.as_ref(),
                    &snapshot_dir,
                    config.snapshot_interval_blocks,
                    &mut applied_since_boot,
                    raw_signed_block,
                );
                let _ = reply.send(res);
            }
            WriterCommand::ExportSnapshotAsync { output_path, reply } => {
                let res = perform_snapshot_export(&mut ctrl, &snapshot_dir, output_path)
                    .map(|(summary, _)| summary);
                let _ = reply.send(res);
            }
            WriterCommand::ExportSnapshotSync { output_path, reply } => {
                let res = perform_snapshot_export(&mut ctrl, &snapshot_dir, output_path);
                let _ = reply.send(res);
            }
            WriterCommand::ChainInfoSync { reply } => {
                let earliest = provider.earliest_available_block_num();
                let _ = reply.send(ctrl.chain_info_snapshot(earliest));
            }
            WriterCommand::GetAccountSync { account, reply } => {
                let _ = reply.send(ctrl.get_account_info(account));
            }
            WriterCommand::GetAbiSync { account, reply } => {
                let _ = reply.send(ctrl.get_abi_bytes(account));
            }
            WriterCommand::GetCodeHashSync { account, reply } => {
                let _ = reply.send(ctrl.get_code_hash(account));
            }
            WriterCommand::GetRawCodeAndAbiSync { account, reply } => {
                let _ = reply.send(ctrl.get_raw_code_and_abi(account));
            }
            WriterCommand::GetTableRowsSync { req, reply } => {
                let _ = reply.send(ctrl.get_table_rows_raw(&req));
            }
            WriterCommand::GetCurrencyBalanceSync {
                code,
                account,
                symbol_filter,
                reply,
            } => {
                let _ =
                    reply.send(ctrl.get_currency_balance(code, account, symbol_filter.as_deref()));
            }
            WriterCommand::GetCurrencyStatsSync {
                code,
                symbol,
                reply,
            } => {
                let _ = reply.send(ctrl.get_currency_stats(code, &symbol));
            }
            WriterCommand::GetProducersSync { req, reply } => {
                let _ = reply.send(ctrl.get_producers_raw(&req));
            }
            WriterCommand::GetRequiredKeysSync {
                trx,
                available_keys,
                reply,
            } => {
                let _ = reply.send(ctrl.get_required_keys(&trx, &available_keys));
            }
            WriterCommand::PushTransactionAsync {
                packed_trx,
                read_only,
                reply,
            } => {
                let _ = reply.send(ctrl.push_transaction_speculative(&packed_trx, read_only));
            }
            WriterCommand::PushTransactionSync {
                packed_trx,
                read_only,
                reply,
            } => {
                let _ = reply.send(ctrl.push_transaction_speculative(&packed_trx, read_only));
            }
        }
    }
}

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

#[allow(clippy::too_many_arguments)]
fn apply_block_in_writer<B: FinalizedBackend>(
    ctrl: &mut SavannaChainController<B>,
    fork_db: &mut ForkDbStore,
    provider: &RuntimeBlockProvider,
    ship_archive: Option<&ShipArchive>,
    snapshot_dir: &Path,
    snapshot_interval_blocks: Option<u64>,
    applied_since_boot: &mut u64,
    raw_signed_block: Vec<u8>,
) -> Result<BlockApplyOutcome> {
    let prev_id = SignedBlock::from_fc_bytes(&raw_signed_block)
        .ok()
        .map(|sb| sb.signed_header.header.previous);

    let detailed = ctrl
        .apply_block_detailed(&raw_signed_block)
        .with_context(|| {
            format!(
                "consensus validation failed after head #{}",
                ctrl.head().block_num
            )
        })?;

    let head = ctrl.head();
    let block_num = detailed.outcome.block_num;
    let block_id = detailed.outcome.block_id;
    let lib_num = head.last_irreversible_block_num;
    let lib_id = ctrl
        .header_state()
        .core()
        .get_block_reference(lib_num)
        .map_or(block_id, |r| r.block_id);

    // 1. Update reversible ForkDbStore and flush contiguous finalized blocks into BlockLog.
    let _ = fork_db.insert(ForkDbEntry {
        block_num,
        block_id,
        previous_id: prev_id.unwrap_or(Checksum256::ZERO),
        raw_signed_block: raw_signed_block.clone(),
    });
    let mut next_log_num = provider.block_log_last_num();
    let mut ready_finalized: Vec<(u32, Checksum256, Vec<u8>)> = fork_db
        .entries()
        .filter(|e| e.block_num <= lib_num)
        .map(|e| (e.block_num, e.block_id, e.raw_signed_block.clone()))
        .collect();
    ready_finalized.sort_by_key(|(n, _, _)| *n);
    for (num, id, bytes) in ready_finalized {
        if next_log_num == 0 || num == next_log_num.saturating_add(1) {
            let _ = provider.append_finalized_to_log(num, id, &bytes);
            next_log_num = num;
        }
    }
    let pruned = fork_db.prune_irreversible(lib_num);
    if pruned > 0 {
        let _ = fork_db.persist();
    }

    // 2. Publish block to lock-minimal P2P/HTTP BlockProvider cache.
    provider.record_applied_block(
        block_num,
        block_id,
        raw_signed_block.clone(),
        ChainHeadInfo {
            lib_block_num: lib_num,
            lib_block_id: lib_id,
            head_block_num: block_num,
            head_block_id: block_id,
        },
    );

    // 3. Publish exact Spring SHiP v1 block, traces, 19-table LIFO deltas, and Savanna finality_data.
    if let Some(archive) = ship_archive {
        let traces_bytes = pack_ship_traces(
            detailed.onblock_trace.as_ref(),
            &detailed.transaction_traces,
            false,
        )
        .ok();
        let deltas_bytes = detailed.ship_deltas.to_ship_bytes().ok();
        let finality_bytes = detailed.finality_data.to_ship_finality_data_bytes().ok();
        archive.record_block(
            ShipBlockRecord {
                block_num,
                block_id,
                prev_block_id: prev_id,
                raw_block: Some(raw_signed_block),
                traces: traces_bytes,
                deltas: deltas_bytes,
                finality_data: finality_bytes,
            },
            BlockPosition {
                block_num,
                block_id,
            },
            BlockPosition {
                block_num: lib_num,
                block_id: lib_id,
            },
        );
    }

    // 4. Optional periodic atomic Spring v8 snapshot export.
    *applied_since_boot = applied_since_boot.saturating_add(1);
    if let Some(interval) = snapshot_interval_blocks
        && interval > 0
        && applied_since_boot.is_multiple_of(interval)
    {
        let id_hex = block_id.to_string();
        let short = &id_hex[..id_hex.len().min(12)];
        let snap_path = snapshot_dir.join(format!("snapshot-h{block_num}-{short}.bin"));
        let _ = export_snapshot_v8_atomic(ctrl, &snap_path);
    }

    Ok(detailed.outcome)
}

#[allow(clippy::too_many_arguments)]
async fn run_outbound_p2p_peer(
    peer_addr: String,
    chain_id: Checksum256,
    timeout: Duration,
    max_frame_bytes: usize,
    batch_size: u32,
    writer: WriterClient,
    p2p_slot: Arc<RwLock<Option<P2pServerHandle>>>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut backoff_ms: u64 = 250;
    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        let res = run_outbound_p2p_session(
            &peer_addr,
            chain_id,
            timeout,
            max_frame_bytes,
            batch_size,
            &writer,
            &p2p_slot,
            &mut shutdown_rx,
        )
        .await;
        if *shutdown_rx.borrow() {
            break;
        }
        match res {
            Ok(()) => backoff_ms = 250,
            Err(_) => {
                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    _ = tokio::time::sleep(Duration::from_millis(backoff_ms)) => {}
                }
                backoff_ms = (backoff_ms.saturating_mul(2)).min(5_000);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_outbound_p2p_session(
    peer_addr: &str,
    chain_id: Checksum256,
    timeout: Duration,
    max_frame_bytes: usize,
    batch_size: u32,
    writer: &WriterClient,
    p2p_slot: &Arc<RwLock<Option<P2pServerHandle>>>,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<()> {
    let mut client = P2pClient::connect(peer_addr, chain_id, timeout, max_frame_bytes).await?;
    let head = writer.provider.head_info();
    let peer_hs = client
        .handshake(
            chain_id,
            head.lib_block_num,
            head.lib_block_id,
            head.head_block_num,
            head.head_block_id,
            timeout,
        )
        .await?;

    let mut peer_head = peer_hs.fork_db_head_num;
    let mut pending: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
    let mut inflight_end: u32 = 0;

    let mut cur_head = writer.provider.head_info().head_block_num;
    if cur_head < peer_head {
        let start = cur_head.saturating_add(1);
        let end = start
            .saturating_add(batch_size.saturating_sub(1))
            .min(peer_head);
        client.request_sync_blocks(start, end, timeout).await?;
        inflight_end = end;
    }

    loop {
        let msg = tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    return Ok(());
                }
                continue;
            }
            m = client.recv_message(timeout) => match m {
                Ok(msg) => msg,
                Err(P2pError::Timeout(_)) => {
                    cur_head = writer.provider.head_info().head_block_num;
                    if cur_head < peer_head && cur_head >= inflight_end {
                        let start = cur_head.saturating_add(1);
                        let end = start.saturating_add(batch_size.saturating_sub(1)).min(peer_head);
                        client.request_sync_blocks(start, end, timeout).await?;
                        inflight_end = end;
                    }
                    continue;
                }
                Err(e) => return Err(e.into()),
            }
        };

        match msg {
            NetMessage::SignedBlock(sb) => {
                let bnum = sb.block_num();
                if bnum > peer_head {
                    peer_head = bnum;
                }
                cur_head = writer.provider.head_info().head_block_num;
                let expected = cur_head.saturating_add(1);
                if bnum < expected {
                    continue;
                }
                let raw = sb.to_fc_bytes()?;
                if bnum == expected {
                    let relay = raw.clone();
                    let _ = writer.apply_raw_block(raw).await?;
                    if let Ok(guard) = p2p_slot.read()
                        && let Some(p2p) = guard.as_ref()
                    {
                        let _ = p2p.broadcast_raw_signed_block(relay);
                    }
                    cur_head = writer.provider.head_info().head_block_num;
                    while let Some(buf) = pending.remove(&cur_head.saturating_add(1)) {
                        let relay = buf.clone();
                        let _ = writer.apply_raw_block(buf).await?;
                        if let Ok(guard) = p2p_slot.read()
                            && let Some(p2p) = guard.as_ref()
                        {
                            let _ = p2p.broadcast_raw_signed_block(relay);
                        }
                        cur_head = writer.provider.head_info().head_block_num;
                    }
                } else if pending.len() < MAX_OUTBOUND_PENDING_BLOCKS {
                    pending.entry(bnum).or_insert(raw);
                }

                if cur_head >= inflight_end && cur_head < peer_head {
                    let start = cur_head.saturating_add(1);
                    let end = start
                        .saturating_add(batch_size.saturating_sub(1))
                        .min(peer_head);
                    client.request_sync_blocks(start, end, timeout).await?;
                    inflight_end = end;
                }
            }
            NetMessage::Time(tm) => {
                let _ = client.send_time_reply(&tm, timeout).await;
            }
            NetMessage::ChainSize(cs) if cs.last_irreversible_block_num > peer_head => {
                peer_head = cs.last_irreversible_block_num;
            }
            NetMessage::GoAway(ga) => {
                bail!("peer {peer_addr} sent go_away: {:?}", ga.reason);
            }
            _ => {}
        }
    }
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
            snapshot: snap_path.display().to_string(),
            snapshot_sha256: None,
            allow_insecure_http: false,
            backend: ReplayBackendKind::Mem,
            data_dir: tmp.path().join("node-data"),
            redb_path: None,
            mdbx_path: None,
            engine: ExecutionTier::Wasmi,
            p2p_listen: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)),
            p2p_peers: Vec::new(),
            http_listen: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)),
            ship_listen: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)),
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
}
